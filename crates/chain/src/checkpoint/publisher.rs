use arc_swap::ArcSwapOption;

use crate::chain::{BlockTree, TipSnapshot};

use bitcoin_rs_consensus::primitives::Hash256;

use bitcoin_rs_storage::DisconnectPhase;
use bitcoin_rs_storage::block_body::BlockBodyStore;

use bitcoin_rs_storage::utxo::stats::CoinStatsListener;

use bitcoin_rs_storage::recovery_evidence::{AppliedTipWitness, write_witness};

use crate::{
    ApplyAdmission, UndoStore,
    checkpoint::{self, CheckpointError, CheckpointWrite},
    events::ChainEventPublisher,
};

use parking_lot::{Mutex, RwLock, RwLockWriteGuard};

use std::{
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
};

fn retire_full_revalidation_marker(data_dir: &std::path::Path) -> Result<(), CheckpointError> {
    bitcoin_rs_storage::recovery_evidence::clear_full_revalidation_marker_at(data_dir).map_err(
        |error| match error {
            bitcoin_rs_storage::recovery_evidence::EvidenceError::Io(io) => {
                CheckpointError::FullRevalidationMarker(io)
            }
            other => CheckpointError::Store(
                bitcoin_rs_storage::checkpoint::CheckpointError::Invalid(other.to_string()),
            ),
        },
    )
}

#[cfg(test)]
thread_local! {
    static FENCE_ACQUIRED: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
    static FENCE_RELEASED: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
    static DISCONNECT_RETIREMENT_GATE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static FULL_MARKER_RETIREMENT_GATE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn gate_next_disconnect_retirement(gate: impl FnOnce() + 'static) {
    DISCONNECT_RETIREMENT_GATE.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(gate));
    });
}

#[cfg(test)]
pub(crate) fn gate_next_full_marker_retirement(gate: impl FnOnce() + 'static) {
    FULL_MARKER_RETIREMENT_GATE.with(|cell| {
        *cell.borrow_mut() = Some(Box::new(gate));
    });
}

#[cfg(test)]
fn pass_disconnect_retirement_gate() {
    if let Some(gate) = DISCONNECT_RETIREMENT_GATE.with(|cell| cell.borrow_mut().take()) {
        gate();
    }
}

#[cfg(test)]
fn pass_full_marker_retirement_gate() {
    if let Some(gate) = FULL_MARKER_RETIREMENT_GATE.with(|cell| cell.borrow_mut().take()) {
        gate();
    }
}

#[derive(Clone, Copy)]
enum DisconnectRetirement {
    Ordinary,
    Recovered,
    /// Boot replay is still below the durable head. Publish a compaction base
    /// without retiring either recovery marker; a crash must resume recovery,
    /// not treat this progress checkpoint as a completed repair.
    #[expect(dead_code)]
    RecoveryProgress,
}

pub(crate) struct CheckpointPublisher {
    pub(crate) admission: Arc<ApplyAdmission>,
    pub(crate) undo_store: Arc<dyn UndoStore>,
    pub(crate) durable_head: Arc<dyn bitcoin_rs_storage::DurableHeadStore>,
    pub(crate) block_body_store: Arc<dyn BlockBodyStore>,
    pub(crate) applied_tip: Arc<ArcSwapOption<TipSnapshot>>,
    pub(crate) checkpoint_data_dir: cap_std::fs::Dir,
    pub(crate) network: bitcoin_rs_consensus::primitives::Network,
    pub(crate) genesis_hash: Hash256,
    pub(crate) block_tree: Arc<RwLock<BlockTree>>,
    pub(crate) coin_stats: Arc<CoinStatsListener>,

    pub(crate) data_dir: PathBuf,
    pub(crate) chain_events: Arc<ChainEventPublisher>,
    pub(crate) durable_tip_height: Arc<std::sync::atomic::AtomicU32>,
    pub(crate) store: Arc<dyn bitcoin_rs_storage::KvStore>,
    pub(crate) retry_full_marker: std::sync::atomic::AtomicBool,
    pub(crate) on_published: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl CheckpointPublisher {
    pub(crate) fn publish(&self) -> core::result::Result<CheckpointWrite, CheckpointError> {
        self.publish_ordinary(None)
    }

    pub(crate) fn publish_unless_shutdown(
        &self,
        shutdown: &bitcoin_rs_consensus::latch::LatchReader,
    ) -> core::result::Result<CheckpointWrite, CheckpointError> {
        self.publish_ordinary(Some(shutdown))
    }

    fn publish_ordinary(
        &self,
        shutdown: Option<&bitcoin_rs_consensus::latch::LatchReader>,
    ) -> core::result::Result<CheckpointWrite, CheckpointError> {
        let result = self.publish_transaction(DisconnectRetirement::Ordinary, shutdown);
        if matches!(result, Ok(CheckpointWrite::Published { .. })) {
            let hook = {
                let guard = self.on_published.lock();
                guard.clone()
            };
            if let Some(hook) = hook {
                hook();
            }
        }
        result
    }

    pub(crate) fn set_on_published(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.on_published.lock() = Some(Arc::new(hook));
    }
}

impl crate::Chainstate {
    pub fn set_checkpoint_published_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        if let Some(publisher) = &self.checkpoint_publisher {
            publisher.set_on_published(hook);
        }
    }
}

impl CheckpointPublisher {
    pub(crate) fn publish_recovered(
        &self,
    ) -> core::result::Result<CheckpointWrite, CheckpointError> {
        self.publish_transaction(DisconnectRetirement::Recovered, None)
    }

    #[expect(dead_code)]
    pub(crate) fn publish_recovery_progress(
        &self,
    ) -> core::result::Result<CheckpointWrite, CheckpointError> {
        self.publish_transaction(DisconnectRetirement::RecoveryProgress, None)
    }

    fn publish_transaction(
        &self,
        retirement: DisconnectRetirement,
        shutdown: Option<&bitcoin_rs_consensus::latch::LatchReader>,
    ) -> core::result::Result<CheckpointWrite, CheckpointError> {
        let exclusive_apply = self.admission.pause();
        #[cfg(test)]
        FENCE_ACQUIRED.set(Some(std::time::Instant::now()));
        let _publication = self.admission.publication.lock();
        if self.admission.is_closed() {
            return Err(CheckpointError::ClosedForRecovery);
        }
        {
            let _shutdown_gate = self.admission.shutdown_gate.lock();
            if shutdown.is_some_and(bitcoin_rs_consensus::latch::LatchReader::is_triggered) {
                return Err(CheckpointError::ShutdownRequested);
            }
        }
        let applied_tip = self.applied_tip.load_full();
        self.publish_frozen(applied_tip.as_deref(), retirement, exclusive_apply)
    }

    pub(crate) fn full_marker_retirement_pending(&self) -> bool {
        self.retry_full_marker.load(Ordering::Acquire)
    }

    pub(crate) fn settle_disconnect_debt(
        &self,
        shutdown: &bitcoin_rs_consensus::latch::LatchReader,
    ) -> core::result::Result<bool, CheckpointError> {
        let Some(marker) = self.undo_store.load_disconnect_marker()? else {
            return Ok(false);
        };
        if marker.phase == DisconnectPhase::InFlight {
            return Ok(false);
        }
        if shutdown.is_triggered() {
            return Ok(false);
        }
        match self.publish_unless_shutdown(shutdown) {
            Ok(crate::checkpoint::CheckpointWrite::Published { .. }) => Ok(true),
            Ok(crate::checkpoint::CheckpointWrite::SkippedNoAppliedTip) => Ok(false),
            Err(CheckpointError::ShutdownRequested) => Ok(false),
            Err(error) => Err(error),
        }
    }

    #[expect(dead_code)]
    fn tip_prev_hash(&self, tip: &TipSnapshot) -> core::result::Result<Hash256, CheckpointError> {
        let tree = self.block_tree.read();
        let node = tree.node(tip.tip_id).map_err(|error| {
            CheckpointError::Store(bitcoin_rs_storage::checkpoint::CheckpointError::Invalid(
                format!("checkpoint tip is absent from block tree: {error}"),
            ))
        })?;
        let Some(parent_id) = node.parent else {
            return Ok(Hash256::default());
        };
        tree.node(parent_id)
            .map(|parent| parent.hash)
            .map_err(|error| {
                CheckpointError::Store(bitcoin_rs_storage::checkpoint::CheckpointError::Invalid(
                    format!("checkpoint tip parent is absent: {error}"),
                ))
            })
    }

    /// The disconnect marker is the recovery latch: it retires only once the
    /// checkpoint publication succeeded.
    ///
    /// The durable head is the chain's commit point and publication follows it, so a
    /// checkpoint — which freezes the published state — can never legitimately name a
    /// tip the head has not certified. The two authorities must not disagree about the
    /// durable tip.
    ///
    /// Apply resumes after the capture only when no disconnect marker can retire, so
    /// the publication equals one at the captured tip followed by the later applies.
    fn publish_frozen(
        &self,
        applied_tip: Option<&TipSnapshot>,
        retirement: DisconnectRetirement,
        exclusive_apply: RwLockWriteGuard<'_, ()>,
    ) -> core::result::Result<CheckpointWrite, CheckpointError> {
        let marker = self.undo_store.load_disconnect_marker()?;
        if let Some(marker) = &marker
            && marker.phase == DisconnectPhase::InFlight
            && matches!(retirement, DisconnectRetirement::Ordinary)
        {
            return Err(CheckpointError::DisconnectInFlight {
                hash: marker.hash,
                height: marker.height,
            });
        }
        if let (Some(head), Some(tip)) = (
            self.durable_head.load().map_err(|error| {
                CheckpointError::Store(bitcoin_rs_storage::checkpoint::CheckpointError::Invalid(
                    format!("durable head unreadable: {error}"),
                ))
            })?,
            applied_tip,
        ) {
            let same_tip = head.tip == tip.hash;
            let diverged = head.height < tip.height || (head.height == tip.height && !same_tip);
            if diverged {
                return Err(CheckpointError::AheadOfDurableHead {
                    tip: tip.hash,
                    tip_height: tip.height,
                    head: head.tip,
                    head_height: head.height,
                });
            }
        }
        self.block_body_store.sync()?;
        self.block_body_store.flush_index()?;
        let Some(tip) = applied_tip else {
            self.durable_tip_height.store(0, Ordering::Release);
            return Ok(CheckpointWrite::SkippedNoAppliedTip);
        };
        let captured = checkpoint::capture_checkpoint_with_store(
            &self.checkpoint_data_dir,
            checkpoint::headers::HeaderCheckpointConfig {
                network: self.network,
                genesis: self.genesis_hash,
            },
            &self.block_tree,
            &self.coin_stats,
            tip,
            checkpoint::CheckpointStoreTarget {
                store: self.store.as_ref(),
                host_data_dir: &self.data_dir,
            },
        )?;
        let _exclusive_apply =
            if marker.is_none() && matches!(retirement, DisconnectRetirement::Ordinary) {
                drop(exclusive_apply);
                #[cfg(test)]
                FENCE_RELEASED.set(Some(std::time::Instant::now()));
                None
            } else {
                Some(exclusive_apply)
            };
        #[cfg(feature = "test-seam")]
        bitcoin_rs_consensus::test_gate::point_in("chain::checkpoint::publish", &self.data_dir);
        let reference = captured.publish()?;
        let witness = AppliedTipWitness::new(
            self.genesis_hash.to_string_be(),
            self.chain_events.epoch(),
            tip.height,
            tip.hash.to_string_be(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        );
        write_witness(&self.data_dir, &witness).map_err(|e| {
            CheckpointError::Store(bitcoin_rs_storage::checkpoint::CheckpointError::Invalid(
                e.to_string(),
            ))
        })?;
        if !matches!(retirement, DisconnectRetirement::RecoveryProgress) {
            #[cfg(test)]
            pass_disconnect_retirement_gate();
            if let Err(error) = match retirement {
                DisconnectRetirement::Ordinary if marker.is_some() => {
                    self.undo_store.disarm_disconnect()
                }
                DisconnectRetirement::Recovered => self.undo_store.retire_disconnect_marker(),
                DisconnectRetirement::Ordinary | DisconnectRetirement::RecoveryProgress => Ok(()),
            } {
                return Err(CheckpointError::Store(
                    bitcoin_rs_storage::checkpoint::CheckpointError::Invalid(error.to_string()),
                ));
            }
            #[cfg(test)]
            pass_full_marker_retirement_gate();
            let cleared = retire_full_revalidation_marker(&self.data_dir);
            self.retry_full_marker
                .store(cleared.is_err(), Ordering::Release);
            cleared?;
        }
        self.durable_tip_height.store(tip.height, Ordering::Release);
        #[cfg(test)]
        if let Some(guard) = _exclusive_apply {
            drop(guard);
            FENCE_RELEASED.set(Some(std::time::Instant::now()));
        }
        Ok(CheckpointWrite::Published { reference })
    }
}

#[cfg(test)]
mod tests {
    use super::{CheckpointPublisher, retire_full_revalidation_marker};
    use crate::UndoStore;
    use crate::chain::regtest_fixture::mined_regtest_child_at;
    use crate::checkpoint::{CheckpointError, CheckpointLoad, CheckpointWrite};
    use bitcoin_rs_consensus::primitives::{Block, BlockImage, Hash256, Network};
    use bitcoin_rs_storage::block_body::{BlockBodyStore, IndexedBlockBodyStore};
    use bitcoin_rs_storage::recovery_evidence::FULL_REVALIDATION_MARKER;
    use bitcoin_rs_storage::utxo::UtxoSet;
    use bitcoin_rs_storage::{ColumnFamily, FlatFileBlockStore, KvStore};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use crate::test_fixtures::{TestError, TestResult};

    struct RocksChain {
        _dir: tempfile::TempDir,
        data_dir: std::path::PathBuf,
        store: Arc<bitcoin_rs_storage::RocksDbStore>,
        chain: crate::Chainstate,
        blocks: Vec<Block>,
    }

    fn rocks_chain(applied_height: u32) -> TestResult<RocksChain> {
        let dir = tempfile::tempdir()?;
        let data_dir = dir.path().to_path_buf();
        crate::events::initialize_data_dir(
            &data_dir,
            bitcoin_rs_consensus::verify_block::RuleProfile::BITCOIN,
        )?;
        let store = Arc::new(bitcoin_rs_storage::RocksDbStore::open(
            data_dir.join("live-engine"),
        )?);
        let mut chain = crate::test_fixtures::handles_with_store(
            Network::Regtest,
            Arc::new(UtxoSet::new()),
            Arc::clone(&store),
        );
        let bodies = Arc::new(FlatFileBlockStore::open(&data_dir)?);
        chain.block_body_store = Some(Arc::new(IndexedBlockBodyStore::new(
            Arc::clone(&store),
            bodies,
        )));
        let genesis = Network::Regtest.genesis_block();
        chain.apply_block(&BlockImage::from_local(genesis.clone()))?;
        let mut blocks = vec![genesis];
        for height in 1..=applied_height + 1 {
            let previous = blocks.last().ok_or(TestError::Missing("parent block"))?;
            blocks.push(mined_regtest_child_at(previous.block_hash(), height)?);
        }
        for block in blocks.iter().skip(1).take(usize::try_from(applied_height)?) {
            chain.apply_block(&BlockImage::from_local(block.clone()))?;
        }
        chain.configure_checkpointing(&data_dir, Arc::new(AtomicU32::new(0)))?;
        Ok(RocksChain {
            _dir: dir,
            data_dir,
            store,
            chain,
            blocks,
        })
    }

    struct GatedPublication {
        publisher: std::thread::JoinHandle<Result<Option<u64>, CheckpointError>>,
        release: mpsc::Sender<()>,
        fence_held_during_digest: bool,
    }

    impl GatedPublication {
        fn finish(self) -> TestResult<Option<u64>> {
            self.release
                .send(())
                .map_err(|_| TestError::Missing("gated publication"))?;
            Ok(self
                .publisher
                .join()
                .map_err(|_| TestError::WorkerPanicked("checkpoint thread panicked"))??)
        }
    }

    fn publish_with_gated_digest(chain: &crate::Chainstate) -> TestResult<GatedPublication> {
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let publishing = chain.clone();
        let admission = Arc::clone(&chain.admission);
        let publisher = std::thread::spawn(move || {
            crate::checkpoint::gate_next_engine_digest(move || {
                let _ = entered_tx.send(admission.barrier.is_locked_exclusive());
                let _ = release_rx.recv();
            });
            publishing.publish_checkpoint()
        });
        let Ok(fence_held_during_digest) = entered_rx.recv_timeout(Duration::from_secs(10)) else {
            let _ = release_tx.send(());
            return Err(TestError::Missing(
                "publication never reached the engine digest",
            ));
        };
        Ok(GatedPublication {
            publisher,
            release: release_tx,
            fence_held_during_digest,
        })
    }

    fn apply_in_background(
        chain: &crate::Chainstate,
        block: &Block,
    ) -> (
        std::thread::JoinHandle<Result<(), crate::ApplyError>>,
        mpsc::Receiver<()>,
    ) {
        let applying = chain.clone();
        let image = BlockImage::from_local(block.clone());
        let (done_tx, done_rx) = mpsc::channel();
        let applier = std::thread::spawn(move || {
            let outcome = applying.apply_block(&image).map(|_| ());
            let _ = done_tx.send(());
            outcome
        });
        (applier, done_rx)
    }

    fn coinbase_key(block: &Block) -> TestResult<[u8; 32]> {
        let coinbase = block.txs.first().ok_or(TestError::Missing("coinbase"))?;
        Ok(coinbase.txid().0.to_le_bytes())
    }

    struct RetireFailingUndoStore {
        inner: Arc<dyn UndoStore>,
        fail_retirement: Arc<AtomicBool>,
    }

    impl UndoStore for RetireFailingUndoStore {
        fn persist_undo(
            &self,
            height: u32,
            hash: Hash256,
            record: &[u8],
        ) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.inner.persist_undo(height, hash, record)
        }

        fn load_undo(
            &self,
            height: u32,
            hash: Hash256,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::StorageError> {
            self.inner.load_undo(height, hash)
        }

        fn load_undo_bounded(
            &self,
            height: u32,
            hash: Hash256,
            max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::BoundedReadError> {
            self.inner.load_undo_bounded(height, hash, max_bytes)
        }

        fn remove_archived(
            &self,
            height: u32,
            hash: Hash256,
        ) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.inner.remove_archived(height, hash)
        }

        fn load_disconnect_marker(
            &self,
        ) -> Result<Option<bitcoin_rs_storage::DisconnectMarker>, bitcoin_rs_storage::StorageError>
        {
            self.inner.load_disconnect_marker()
        }

        fn arm_disconnect(
            &self,
            height: u32,
            hash: Hash256,
        ) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.inner.arm_disconnect(height, hash)
        }

        fn complete_disconnect(
            &self,
            height: u32,
            hash: Hash256,
        ) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.inner.complete_disconnect(height, hash)
        }

        fn disarm_disconnect(&self) -> Result<(), bitcoin_rs_storage::StorageError> {
            if self.fail_retirement.load(Ordering::SeqCst) {
                return Err(bitcoin_rs_storage::StorageError::Backend(
                    "injected disconnect retirement failure".to_owned(),
                ));
            }
            self.inner.disarm_disconnect()
        }

        fn retire_disconnect_marker(&self) -> Result<(), bitcoin_rs_storage::StorageError> {
            if self.fail_retirement.load(Ordering::SeqCst) {
                return Err(bitcoin_rs_storage::StorageError::Backend(
                    "injected disconnect retirement failure".to_owned(),
                ));
            }
            self.inner.retire_disconnect_marker()
        }
    }

    fn publisher_with_undo_store(
        base: &CheckpointPublisher,
        undo_store: Arc<dyn UndoStore>,
        admission: Arc<crate::ApplyAdmission>,
    ) -> TestResult<CheckpointPublisher> {
        Ok(CheckpointPublisher {
            admission,
            undo_store,
            durable_head: Arc::clone(&base.durable_head),
            block_body_store: Arc::clone(&base.block_body_store),
            applied_tip: Arc::clone(&base.applied_tip),
            checkpoint_data_dir: cap_std::fs::Dir::open_ambient_dir(
                &base.data_dir,
                cap_std::ambient_authority(),
            )?,
            network: base.network,
            genesis_hash: base.genesis_hash,
            block_tree: Arc::clone(&base.block_tree),
            coin_stats: Arc::clone(&base.coin_stats),
            data_dir: base.data_dir.clone(),
            chain_events: Arc::clone(&base.chain_events),
            durable_tip_height: Arc::clone(&base.durable_tip_height),
            store: Arc::clone(&base.store),
            retry_full_marker: std::sync::atomic::AtomicBool::new(
                base.full_marker_retirement_pending(),
            ),
            on_published: parking_lot::Mutex::new(base.on_published.lock().clone()),
        })
    }

    struct PhaseGatedPublication {
        publisher: std::thread::JoinHandle<Result<Option<u64>, CheckpointError>>,
        capture_entered: mpsc::Receiver<bool>,
        capture_release: mpsc::Sender<()>,
        digest_entered: mpsc::Receiver<bool>,
        digest_release: mpsc::Sender<()>,
    }

    impl PhaseGatedPublication {
        fn await_capture(&self) -> TestResult<bool> {
            self.capture_entered
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| TestError::Missing("checkpoint capture gate was never entered"))
        }

        fn release_capture(&self) -> TestResult<()> {
            self.capture_release
                .send(())
                .map_err(|_| TestError::Missing("checkpoint capture gate is gone"))?;
            Ok(())
        }

        fn await_digest(&self) -> TestResult<bool> {
            self.digest_entered
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| TestError::Missing("checkpoint engine digest gate was never entered"))
        }

        fn finish(self) -> TestResult<Option<u64>> {
            let _ = self.capture_release.send(());
            let _ = self.digest_release.send(());
            Ok(self
                .publisher
                .join()
                .map_err(|_| TestError::WorkerPanicked("checkpoint thread panicked"))??)
        }
    }

    fn publish_with_phase_gates(chain: &crate::Chainstate) -> TestResult<PhaseGatedPublication> {
        let (capture_entered_tx, capture_entered_rx) = mpsc::sync_channel(1);
        let (capture_release_tx, capture_release_rx) = mpsc::channel::<()>();
        let (digest_entered_tx, digest_entered_rx) = mpsc::sync_channel(1);
        let (digest_release_tx, digest_release_rx) = mpsc::channel::<()>();
        let publishing = chain.clone();
        let capture_admission = Arc::clone(&chain.admission);
        let digest_admission = Arc::clone(&chain.admission);
        let publisher = std::thread::spawn(move || {
            crate::checkpoint::gate_next_capture(move || {
                let _ = capture_entered_tx.send(capture_admission.barrier.is_locked_exclusive());
                let _ = capture_release_rx.recv();
            });
            crate::checkpoint::gate_next_engine_digest(move || {
                let _ = digest_entered_tx.send(digest_admission.barrier.is_locked_exclusive());
                let _ = digest_release_rx.recv();
            });
            publishing.publish_checkpoint()
        });
        Ok(PhaseGatedPublication {
            publisher,
            capture_entered: capture_entered_rx,
            capture_release: capture_release_tx,
            digest_entered: digest_entered_rx,
            digest_release: digest_release_tx,
        })
    }

    // RCV-10, RCV-14, SYNC-03
    #[test]
    fn apply_proceeds_while_the_engine_image_digest_runs() -> TestResult {
        let fixture = rocks_chain(1)?;
        let captured = fixture.blocks[1].clone();
        let next = fixture.blocks[2].clone();
        let gated = publish_with_gated_digest(&fixture.chain)?;
        let fence_held_during_digest = gated.fence_held_during_digest;
        let (applier, applied) = apply_in_background(&fixture.chain, &next);
        let applied_during_digest = applied.recv_timeout(Duration::from_secs(10)).is_ok();
        fixture.store.flush()?;
        let published = gated.finish()?;
        applier
            .join()
            .map_err(|_| TestError::WorkerPanicked("apply thread panicked"))??;
        assert!(
            !fence_held_during_digest,
            "the digest of the captured engine image must run without the apply fence"
        );
        assert!(
            applied_during_digest,
            "apply must not wait for the digest of the captured engine image"
        );
        assert!(published.is_some());
        assert_eq!(
            fixture.chain.applied_tip_snapshot().map(|tip| tip.height),
            Some(2)
        );

        let config = crate::checkpoint::headers::HeaderCheckpointConfig {
            network: Network::Regtest,
            genesis: Network::Regtest.genesis_block_hash(),
        };
        let CheckpointLoad::Complete(restored) =
            crate::checkpoint::load_checkpoint(&fixture.data_dir, config)?
        else {
            return Err(TestError::UnexpectedSuccess(
                "published checkpoint did not load",
            ));
        };
        assert_eq!(restored.applied_tip.height, 1);
        assert_eq!(
            restored.applied_tip.hash,
            Hash256::from(captured.block_hash())
        );
        assert_eq!(restored.coin_stats.height, 1);
        let engine = restored
            .engine
            .as_ref()
            .ok_or(TestError::Missing("engine image"))?;
        assert!(
            engine
                .get(ColumnFamily::Coins, &coinbase_key(&captured)?)?
                .is_some()
        );
        assert!(
            engine
                .get(ColumnFamily::Coins, &coinbase_key(&next)?)?
                .is_none()
        );
        assert!(
            fixture
                .store
                .get(ColumnFamily::Coins, &coinbase_key(&next)?)?
                .is_some()
        );
        Ok(())
    }

    // RCV-14, RCV-15
    #[test]
    fn a_captured_disconnect_marker_keeps_apply_paused_until_retirement() -> TestResult {
        let fixture = rocks_chain(1)?;
        let child = fixture.blocks[1].clone();
        fixture.chain.disconnect_block(&child)?;
        let hash = Hash256::from(child.block_hash());
        fixture.chain.undo_store.arm_disconnect(1, hash)?;
        fixture.chain.undo_store.complete_disconnect(1, hash)?;
        std::fs::write(
            fixture.data_dir.join(FULL_REVALIDATION_MARKER),
            b"required\n",
        )?;
        let gated = publish_with_gated_digest(&fixture.chain)?;
        let fence_held_during_digest = gated.fence_held_during_digest;
        let published = gated.finish()?;
        assert!(
            fence_held_during_digest,
            "a publication that retires a disconnect marker must hold the apply fence"
        );
        assert!(published.is_some());
        assert!(fixture.chain.undo_store.load_disconnect_marker()?.is_none());
        assert!(!fixture.data_dir.join(FULL_REVALIDATION_MARKER).exists());
        Ok(())
    }

    fn publish_while_a_disconnect_starts(
        settle: bool,
    ) -> TestResult<(Option<u64>, Option<bitcoin_rs_storage::DisconnectMarker>)> {
        let fixture = rocks_chain(1)?;
        let hash = Hash256::from(fixture.blocks[1].block_hash());
        let gated = publish_with_gated_digest(&fixture.chain)?;
        let started = fixture
            .chain
            .undo_store
            .arm_disconnect(1, hash)
            .and_then(|()| {
                if settle {
                    fixture.chain.undo_store.complete_disconnect(1, hash)
                } else {
                    Ok(())
                }
            });
        let published = gated.finish()?;
        started?;
        Ok((
            published,
            fixture.chain.undo_store.load_disconnect_marker()?,
        ))
    }

    // RCV-14, RCV-15
    #[test]
    fn an_in_flight_disconnect_that_starts_after_the_capture_stays_armed() -> TestResult {
        let (published, marker) = publish_while_a_disconnect_starts(false)?;
        assert!(published.is_some());
        let marker = marker.ok_or(TestError::Missing("in-flight disconnect marker"))?;
        assert_eq!(marker.phase, bitcoin_rs_storage::DisconnectPhase::InFlight);
        assert_eq!(marker.height, 1);
        Ok(())
    }

    // RCV-14, RCV-15
    #[test]
    fn a_rolled_back_disconnect_that_starts_after_the_capture_keeps_its_marker() -> TestResult {
        let (published, marker) = publish_while_a_disconnect_starts(true)?;
        assert!(published.is_some());
        let marker = marker.ok_or(TestError::Missing("rolled-back disconnect marker"))?;
        assert_eq!(
            marker.phase,
            bitcoin_rs_storage::DisconnectPhase::RolledBack
        );
        assert_eq!(marker.height, 1);
        Ok(())
    }

    // RCV-14, SYNC-04
    #[test]
    fn an_apply_permit_taken_during_the_digest_closes_only_after_the_publication() -> TestResult {
        let fixture = rocks_chain(1)?;
        let gated = publish_with_gated_digest(&fixture.chain)?;
        let closing = fixture.chain.clone();
        let (permit_tx, permit_rx) = mpsc::channel();
        let (closed_tx, closed_rx) = mpsc::channel();
        let closer = std::thread::spawn(move || {
            let Ok(_permit) = closing.admission.enter() else {
                return;
            };
            let _ = permit_tx.send(());
            closing.fail_closed_for_recovery();
            let _ = closed_tx.send(());
        });
        let permit_during_digest = permit_rx.recv_timeout(Duration::from_secs(10)).is_ok();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while permit_during_digest
            && !fixture
                .chain
                .admission
                .close_attempted
                .load(std::sync::atomic::Ordering::Acquire)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        let publication_locked = fixture.chain.admission.publication.is_locked();
        let closed_during_digest = fixture.chain.is_closed_for_recovery();
        let close_returned_during_digest = closed_rx.try_recv().is_ok();
        let published = gated.finish()?;
        closer
            .join()
            .map_err(|_| TestError::WorkerPanicked("recovery closure thread panicked"))?;
        assert!(
            permit_during_digest,
            "an apply permit must be admitted while the digest runs"
        );
        assert!(publication_locked);
        assert!(!closed_during_digest);
        assert!(!close_returned_during_digest);
        assert!(published.is_some());
        assert!(fixture.chain.is_closed_for_recovery());
        let config = crate::checkpoint::headers::HeaderCheckpointConfig {
            network: Network::Regtest,
            genesis: Network::Regtest.genesis_block_hash(),
        };
        let CheckpointLoad::Complete(restored) =
            crate::checkpoint::load_checkpoint(&fixture.data_dir, config)?
        else {
            return Err(TestError::UnexpectedSuccess(
                "the admitted publication did not complete before closure",
            ));
        };
        assert_eq!(restored.applied_tip.height, 1);
        assert!(matches!(
            fixture.chain.publish_checkpoint(),
            Err(CheckpointError::ClosedForRecovery)
        ));
        Ok(())
    }

    #[test]
    fn full_revalidation_marker_clears_after_checkpoint_publication() -> TestResult {
        let dir = tempfile::tempdir()?;
        let marker = dir.path().join(FULL_REVALIDATION_MARKER);
        std::fs::write(&marker, b"force full validation\n")?;

        retire_full_revalidation_marker(dir.path())?;

        assert!(!marker.exists());
        Ok(())
    }

    #[test]
    fn marker_clear_io_is_classified_as_retryable_marker_error() -> TestResult {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir(dir.path().join(FULL_REVALIDATION_MARKER))?;

        let error = match retire_full_revalidation_marker(dir.path()) {
            Err(error) => error,
            Ok(()) => {
                return Err(TestError::UnexpectedSuccess(
                    "removing a directory at the marker path must fail",
                ));
            }
        };
        assert!(matches!(error, CheckpointError::FullRevalidationMarker(_)));
        Ok(())
    }

    // RCV-14, RCV-15, SYNC-04
    #[test]
    fn failed_disconnect_retirement_retains_both_markers_until_recovery_publication() -> TestResult
    {
        let fixture = rocks_chain(1)?;
        let child = fixture.blocks[1].clone();
        fixture.chain.disconnect_block(&child)?;
        let hash = Hash256::from(child.block_hash());
        fixture.chain.undo_store.arm_disconnect(1, hash)?;
        fixture.chain.undo_store.complete_disconnect(1, hash)?;
        let full_marker = fixture.data_dir.join(FULL_REVALIDATION_MARKER);
        std::fs::write(&full_marker, b"required\n")?;

        let base_publisher = fixture
            .chain
            .checkpoint_publisher
            .as_ref()
            .ok_or(TestError::Missing("checkpoint publisher"))?;
        let fail_retirement = Arc::new(AtomicBool::new(true));
        let failing_store: Arc<dyn UndoStore> = Arc::new(RetireFailingUndoStore {
            inner: Arc::clone(&fixture.chain.undo_store),
            fail_retirement: Arc::clone(&fail_retirement),
        });
        let publisher = publisher_with_undo_store(
            base_publisher,
            Arc::clone(&failing_store),
            Arc::clone(&fixture.chain.admission),
        )?;

        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let digest_admission = Arc::clone(&fixture.chain.admission);
        let publisher_thread = std::thread::spawn(move || {
            crate::checkpoint::gate_next_engine_digest(move || {
                let _ = entered_tx.send(digest_admission.barrier.is_locked_exclusive());
                let _ = release_rx.recv();
            });
            publisher.publish()
        });
        let fence_held_during_digest = entered_rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| TestError::Missing("publication never reached the engine digest"))?;
        assert!(
            fence_held_during_digest,
            "a publication that retires a disconnect marker must hold the apply fence"
        );

        let closing = fixture.chain.clone();
        let closer = std::thread::spawn(move || {
            closing.fail_closed_for_recovery();
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !fixture
            .chain
            .admission
            .close_attempted
            .load(Ordering::Acquire)
            && std::time::Instant::now() < deadline
        {
            std::thread::yield_now();
        }
        assert!(
            fixture
                .chain
                .admission
                .close_attempted
                .load(Ordering::Acquire),
            "recovery closure was never attempted while publication was gated"
        );

        release_tx
            .send(())
            .map_err(|_| TestError::Missing("gated publication"))?;
        let publish_outcome = publisher_thread
            .join()
            .map_err(|_| TestError::WorkerPanicked("checkpoint thread panicked"))?;
        closer
            .join()
            .map_err(|_| TestError::WorkerPanicked("recovery closure thread panicked"))?;
        assert!(fixture.chain.is_closed_for_recovery());

        let assert_retirement_failed =
            |outcome: Result<CheckpointWrite, CheckpointError>| -> TestResult {
                assert!(matches!(
                    outcome,
                    Err(CheckpointError::Store(
                        bitcoin_rs_storage::checkpoint::CheckpointError::Invalid(reason)
                    )) if reason.contains("injected disconnect retirement failure")
                ));
                assert_eq!(
                    fixture.chain.undo_store.load_disconnect_marker()?,
                    Some(bitcoin_rs_storage::DisconnectMarker {
                        hash,
                        height: 1,
                        phase: bitcoin_rs_storage::DisconnectPhase::RolledBack,
                    })
                );
                assert_eq!(std::fs::read(&full_marker)?, b"required\n");
                Ok(())
            };
        assert_retirement_failed(publish_outcome)?;
        assert!(fixture.data_dir.join("applied-tip-witness.json").exists());

        let config = crate::checkpoint::headers::HeaderCheckpointConfig {
            network: Network::Regtest,
            genesis: Network::Regtest.genesis_block_hash(),
        };
        let CheckpointLoad::Complete(restored) =
            crate::checkpoint::load_checkpoint(&fixture.data_dir, config)?
        else {
            return Err(TestError::UnexpectedSuccess(
                "published checkpoint did not load",
            ));
        };
        assert_eq!(restored.applied_tip.height, 0);
        assert_eq!(
            restored.applied_tip.hash,
            Network::Regtest.genesis_block_hash()
        );
        let witness = bitcoin_rs_storage::recovery_evidence::read_witness(
            &fixture.data_dir,
            &Network::Regtest.genesis_block_hash().to_string_be(),
        )
        .map_err(std::io::Error::other)?
        .ok_or(TestError::Missing("applied tip witness"))?;
        assert_eq!(witness.height, restored.applied_tip.height);
        assert_eq!(witness.block_hash, restored.applied_tip.hash.to_string_be());

        let chain_with_fresh_admission = crate::test_fixtures::handles_with_store(
            Network::Regtest,
            Arc::new(UtxoSet::new()),
            Arc::clone(&fixture.store),
        );
        let reopened_publisher = publisher_with_undo_store(
            base_publisher,
            Arc::clone(&failing_store),
            Arc::clone(&chain_with_fresh_admission.admission),
        )?;
        assert_retirement_failed(reopened_publisher.publish_recovered())?;

        fail_retirement.store(false, Ordering::SeqCst);
        let recovered = reopened_publisher.publish_recovered()?;
        assert!(matches!(recovered, CheckpointWrite::Published { .. }));
        assert!(fixture.chain.undo_store.load_disconnect_marker()?.is_none());
        assert!(!full_marker.exists());
        Ok(())
    }

    // RCV-14, SYNC-03
    #[test]
    fn ordinary_publication_holds_the_fence_for_capture_but_not_for_the_digest() -> TestResult {
        let fixture = rocks_chain(1)?;
        let gated = publish_with_phase_gates(&fixture.chain)?;
        let fence_held_at_capture = gated.await_capture()?;
        gated.release_capture()?;
        let fence_held_at_digest = gated.await_digest()?;
        let published = gated.finish()?;
        assert!(
            fence_held_at_capture,
            "an ordinary publication must hold the apply fence for capture"
        );
        assert!(
            !fence_held_at_digest,
            "an ordinary publication must release the apply fence for the digest"
        );
        assert!(published.is_some());
        Ok(())
    }

    // RCV-14, RCV-15, SYNC-03
    #[test]
    fn ordinary_pending_full_marker_retry_releases_the_fence_for_the_digest() -> TestResult {
        let fixture = rocks_chain(1)?;
        assert!(fixture.chain.undo_store.load_disconnect_marker()?.is_none());
        std::fs::write(
            fixture.data_dir.join(FULL_REVALIDATION_MARKER),
            b"required\n",
        )?;
        let publisher = fixture
            .chain
            .checkpoint_publisher
            .as_ref()
            .ok_or(TestError::Missing("checkpoint publisher"))?;
        publisher.retry_full_marker.store(true, Ordering::Release);
        assert!(publisher.full_marker_retirement_pending());
        let next = fixture.blocks[2].clone();
        let gated = publish_with_phase_gates(&fixture.chain)?;
        let fence_held_at_capture = gated.await_capture()?;
        gated.release_capture()?;
        let fence_held_at_digest = gated.await_digest()?;
        let (applier, applied) = apply_in_background(&fixture.chain, &next);
        let applied_during_digest = applied.recv_timeout(Duration::from_secs(10)).is_ok();
        let published = gated.finish()?;
        applier
            .join()
            .map_err(|_| TestError::WorkerPanicked("apply thread panicked"))??;
        assert!(
            fence_held_at_capture,
            "an ordinary pending-retry publication must hold the apply fence for capture"
        );
        assert!(
            !fence_held_at_digest,
            "an ordinary pending-retry publication without a disconnect marker must release the apply fence for the digest"
        );
        assert!(
            applied_during_digest,
            "apply must not wait for the digest of a pending-retry publication that captured no disconnect marker"
        );
        assert!(published.is_some());
        assert_eq!(
            fixture.chain.applied_tip_snapshot().map(|tip| tip.height),
            Some(2)
        );
        assert!(fixture.chain.undo_store.load_disconnect_marker()?.is_none());
        assert!(!fixture.data_dir.join(FULL_REVALIDATION_MARKER).exists());
        assert!(!publisher.full_marker_retirement_pending());
        Ok(())
    }

    // RCV-14, RCV-15, SYNC-03
    #[test]
    fn marker_retiring_publication_holds_the_fence_for_capture_and_the_digest() -> TestResult {
        let fixture = rocks_chain(1)?;
        let child = fixture.blocks[1].clone();
        fixture.chain.disconnect_block(&child)?;
        let hash = Hash256::from(child.block_hash());
        fixture.chain.undo_store.arm_disconnect(1, hash)?;
        fixture.chain.undo_store.complete_disconnect(1, hash)?;
        let gated = publish_with_phase_gates(&fixture.chain)?;
        let fence_held_at_capture = gated.await_capture()?;
        gated.release_capture()?;
        let fence_held_at_digest = gated.await_digest()?;
        let published = gated.finish()?;
        assert!(
            fence_held_at_capture,
            "a marker-retiring publication must hold the apply fence for capture"
        );
        assert!(
            fence_held_at_digest,
            "a marker-retiring publication must hold the apply fence for the digest"
        );
        assert!(published.is_some());
        assert!(fixture.chain.undo_store.load_disconnect_marker()?.is_none());
        Ok(())
    }

    const VIRTUAL_CAPTURE_MS: u64 = 250;
    const VIRTUAL_DIGEST_MS: u64 = 250;
    const GATE_TIMEOUT: Duration = Duration::from_secs(10);

    #[derive(Clone, Copy)]
    struct Stamp {
        virtual_ms: u64,
        at: std::time::Instant,
    }

    impl Stamp {
        fn now(clock: &VirtualClock) -> Self {
            Self {
                virtual_ms: clock.now_ms(),
                at: std::time::Instant::now(),
            }
        }
    }

    struct VirtualClock {
        now_ms: AtomicU64,
    }

    impl VirtualClock {
        fn new() -> Self {
            Self {
                now_ms: AtomicU64::new(0),
            }
        }

        fn now_ms(&self) -> u64 {
            self.now_ms.load(Ordering::SeqCst)
        }

        fn advance_ms(&self, delta_ms: u64) {
            self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
        }
    }

    struct Boundary {
        fence_held: bool,
        stamp: Stamp,
    }

    struct WaiterBoundary {
        boundary: Boundary,
        waiter: Waiter,
    }

    struct Waiter {
        handle: std::thread::JoinHandle<TestResult<()>>,
        attempt_rx: mpsc::Receiver<Stamp>,
        acquired_rx: mpsc::Receiver<Stamp>,
    }

    impl Waiter {
        fn spawn(admission: Arc<crate::ApplyAdmission>, clock: Arc<VirtualClock>) -> Self {
            let (attempt_tx, attempt_rx) = mpsc::sync_channel(1);
            let (acquired_tx, acquired_rx) = mpsc::sync_channel(1);
            let handle = std::thread::spawn(move || -> TestResult<()> {
                let attempt = Stamp::now(&clock);
                let _ = attempt_tx.send(attempt);
                let _permit = admission.enter().map_err(|_| {
                    TestError::Missing("apply admission closed during the timing trial")
                })?;
                let acquired = Stamp::now(&clock);
                let _ = acquired_tx.send(acquired);
                Ok(())
            });
            Self {
                handle,
                attempt_rx,
                acquired_rx,
            }
        }

        fn await_attempt(&self) -> TestResult<Stamp> {
            self.attempt_rx
                .recv_timeout(GATE_TIMEOUT)
                .map_err(|_| TestError::Missing("apply waiter never attempted to enter"))
        }

        fn await_acquired(&self) -> TestResult<Stamp> {
            self.acquired_rx
                .recv_timeout(GATE_TIMEOUT)
                .map_err(|_| TestError::Missing("apply waiter never acquired admission"))
        }

        fn assert_blocked(&self) -> TestResult<()> {
            match self.acquired_rx.try_recv() {
                Err(mpsc::TryRecvError::Empty) => Ok(()),
                Err(mpsc::TryRecvError::Disconnected) => {
                    Err(TestError::WorkerPanicked("apply waiter thread panicked"))
                }
                Ok(_) => Err(TestError::UnexpectedSuccess(
                    "apply waiter entered while a gate held the fence",
                )),
            }
        }

        fn join(self) -> TestResult<()> {
            self.handle
                .join()
                .map_err(|_| TestError::WorkerPanicked("apply waiter thread panicked"))?
        }

        fn finish(self) -> TestResult<(Stamp, Stamp)> {
            let joined = self.handle.join();
            let attempt = self.attempt_rx.recv();
            let acquired = self.acquired_rx.recv();
            joined.map_err(|_| TestError::WorkerPanicked("apply waiter thread panicked"))??;
            let attempt =
                attempt.map_err(|_| TestError::WorkerPanicked("apply waiter thread panicked"))?;
            let acquired =
                acquired.map_err(|_| TestError::WorkerPanicked("apply waiter thread panicked"))?;
            Ok((attempt, acquired))
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SyncPhase {
        Sync,
        FlushIndex,
    }

    struct SyncRecord {
        phase: SyncPhase,
        fence_held: bool,
        stamp: Stamp,
        elapsed: Duration,
    }

    struct TimingBodies {
        inner: Arc<dyn BlockBodyStore>,
        admission: Arc<crate::ApplyAdmission>,
        clock: Arc<VirtualClock>,
        records: Arc<parking_lot::Mutex<Vec<SyncRecord>>>,
    }

    impl TimingBodies {
        fn call(&self, phase: SyncPhase) -> Result<(), bitcoin_rs_storage::StorageError> {
            let fence_held = self.admission.barrier.is_locked_exclusive();
            let stamp = Stamp::now(&self.clock);
            let result = match phase {
                SyncPhase::Sync => self.inner.sync(),
                SyncPhase::FlushIndex => self.inner.flush_index(),
            };
            self.records.lock().push(SyncRecord {
                phase,
                fence_held,
                stamp,
                elapsed: stamp.at.elapsed(),
            });
            result
        }
    }

    impl BlockBodyStore for TimingBodies {
        fn persist_block_body(
            &self,
            height: u32,
            hash: Hash256,
            body: &[u8],
        ) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.inner.persist_block_body(height, hash, body)
        }

        fn load_block_body(
            &self,
            height: u32,
            hash: Hash256,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::StorageError> {
            self.inner.load_block_body(height, hash)
        }

        fn load_block_body_bounded(
            &self,
            height: u32,
            hash: Hash256,
            max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::BoundedReadError> {
            self.inner.load_block_body_bounded(height, hash, max_bytes)
        }

        fn sync(&self) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.call(SyncPhase::Sync)
        }

        fn flush_index(&self) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.call(SyncPhase::FlushIndex)
        }
    }

    fn setup_publication_state(fixture: &RocksChain, marker_present: bool) -> TestResult<()> {
        if marker_present {
            let hash = Hash256::from(fixture.blocks[1].block_hash());
            fixture.chain.undo_store.arm_disconnect(1, hash)?;
            fixture.chain.undo_store.complete_disconnect(1, hash)?;
            std::fs::write(
                fixture.data_dir.join(FULL_REVALIDATION_MARKER),
                b"required\n",
            )?;
        } else if fixture.chain.undo_store.load_disconnect_marker()?.is_some() {
            return Err(TestError::UnexpectedSuccess(
                "unexpected disconnect marker for a publication without a marker",
            ));
        } else {
            let full_marker = fixture.data_dir.join(FULL_REVALIDATION_MARKER);
            if full_marker.exists() {
                std::fs::remove_file(full_marker)?;
            }
        }
        Ok(())
    }

    fn timed_publisher(
        fixture: &RocksChain,
        clock: Arc<VirtualClock>,
    ) -> TestResult<(
        CheckpointPublisher,
        Arc<parking_lot::Mutex<Vec<SyncRecord>>>,
    )> {
        let base_publisher = fixture
            .chain
            .checkpoint_publisher
            .as_ref()
            .ok_or(TestError::Missing("checkpoint publisher"))?;
        let mut publisher = publisher_with_undo_store(
            base_publisher,
            Arc::clone(&fixture.chain.undo_store),
            Arc::clone(&fixture.chain.admission),
        )?;
        let records = Arc::new(parking_lot::Mutex::new(Vec::new()));
        publisher.block_body_store = Arc::new(TimingBodies {
            inner: Arc::clone(&base_publisher.block_body_store),
            admission: Arc::clone(&fixture.chain.admission),
            clock,
            records: Arc::clone(&records),
        });
        Ok((publisher, records))
    }

    struct GateControl {
        capture_release_tx: mpsc::Sender<()>,
        digest_release_tx: mpsc::Sender<()>,
        capture_release_rx: Option<mpsc::Receiver<()>>,
        digest_release_rx: Option<mpsc::Receiver<()>>,
    }

    impl GateControl {
        fn blocked() -> Self {
            let (capture_release_tx, capture_release_rx) = mpsc::channel::<()>();
            let (digest_release_tx, digest_release_rx) = mpsc::channel::<()>();
            Self {
                capture_release_tx,
                digest_release_tx,
                capture_release_rx: Some(capture_release_rx),
                digest_release_rx: Some(digest_release_rx),
            }
        }

        fn free() -> Self {
            let (capture_release_tx, _capture_release_rx) = mpsc::channel::<()>();
            let (digest_release_tx, _digest_release_rx) = mpsc::channel::<()>();
            Self {
                capture_release_tx,
                digest_release_tx,
                capture_release_rx: None,
                digest_release_rx: None,
            }
        }
    }

    fn waiter_gate(
        admission: Arc<crate::ApplyAdmission>,
        clock: Arc<VirtualClock>,
        boundary_tx: mpsc::SyncSender<WaiterBoundary>,
        release_rx: Option<mpsc::Receiver<()>>,
    ) -> impl FnOnce() + Send {
        move || {
            let boundary = Boundary {
                fence_held: admission.barrier.is_locked_exclusive(),
                stamp: Stamp::now(&clock),
            };
            let waiter = Waiter::spawn(Arc::clone(&admission), Arc::clone(&clock));
            let _ = boundary_tx.send(WaiterBoundary { boundary, waiter });
            if let Some(release_rx) = release_rx {
                let _ = release_rx.recv();
            }
        }
    }

    fn boundary_gate(
        admission: Arc<crate::ApplyAdmission>,
        clock: Arc<VirtualClock>,
        boundary_tx: mpsc::SyncSender<Boundary>,
    ) -> impl FnOnce() + Send {
        move || {
            let _ = boundary_tx.send(Boundary {
                fence_held: admission.barrier.is_locked_exclusive(),
                stamp: Stamp::now(&clock),
            });
        }
    }

    fn await_gate<T>(rx: &mpsc::Receiver<T>, label: &'static str) -> TestResult<T> {
        rx.recv_timeout(GATE_TIMEOUT)
            .map_err(|_| TestError::Missing(label))
    }

    struct FinishedRun {
        started_at: std::time::Instant,
        publisher_elapsed: Duration,
        fence: Option<(std::time::Instant, std::time::Instant)>,
        result: Result<CheckpointWrite, CheckpointError>,
        records: Vec<SyncRecord>,
    }

    struct Run {
        publisher: std::thread::JoinHandle<FinishedRun>,
        capture_rx: mpsc::Receiver<WaiterBoundary>,
        digest_rx: mpsc::Receiver<WaiterBoundary>,
        disconnect_rx: mpsc::Receiver<Boundary>,
        full_marker_rx: mpsc::Receiver<Boundary>,
        capture_release_tx: mpsc::Sender<()>,
        digest_release_tx: mpsc::Sender<()>,
    }

    impl Run {
        fn await_capture(&self) -> TestResult<WaiterBoundary> {
            await_gate(
                &self.capture_rx,
                "checkpoint capture gate was never entered",
            )
        }

        fn await_digest(&self) -> TestResult<WaiterBoundary> {
            await_gate(
                &self.digest_rx,
                "checkpoint engine digest gate was never entered",
            )
        }

        fn await_disconnect(&self) -> TestResult<Boundary> {
            await_gate(
                &self.disconnect_rx,
                "checkpoint disconnect retirement gate was never entered",
            )
        }

        fn await_full_marker(&self) -> TestResult<Boundary> {
            await_gate(
                &self.full_marker_rx,
                "checkpoint full marker retirement gate was never entered",
            )
        }

        fn finish(self) -> TestResult<FinishedRun> {
            let _ = self.capture_release_tx.send(());
            let _ = self.digest_release_tx.send(());
            self.publisher
                .join()
                .map_err(|_| TestError::WorkerPanicked("checkpoint thread panicked"))
        }
    }

    fn spawn_publication(
        fixture: &RocksChain,
        marker_present: bool,
        clock: Arc<VirtualClock>,
        gates: GateControl,
    ) -> TestResult<Run> {
        setup_publication_state(fixture, marker_present)?;
        let (publisher, records) = timed_publisher(fixture, Arc::clone(&clock))?;
        let (capture_tx, capture_rx) = mpsc::sync_channel(1);
        let (digest_tx, digest_rx) = mpsc::sync_channel(1);
        let (disconnect_tx, disconnect_rx) = mpsc::sync_channel(1);
        let (full_marker_tx, full_marker_rx) = mpsc::sync_channel(1);
        let GateControl {
            capture_release_tx,
            digest_release_tx,
            capture_release_rx,
            digest_release_rx,
        } = gates;
        let publisher_clock = Arc::clone(&clock);
        let publisher_handle = std::thread::spawn(move || {
            crate::checkpoint::gate_next_capture(waiter_gate(
                Arc::clone(&publisher.admission),
                Arc::clone(&publisher_clock),
                capture_tx,
                capture_release_rx,
            ));
            crate::checkpoint::gate_next_engine_digest(waiter_gate(
                Arc::clone(&publisher.admission),
                Arc::clone(&publisher_clock),
                digest_tx,
                digest_release_rx,
            ));
            super::gate_next_disconnect_retirement(boundary_gate(
                Arc::clone(&publisher.admission),
                Arc::clone(&publisher_clock),
                disconnect_tx,
            ));
            super::gate_next_full_marker_retirement(boundary_gate(
                Arc::clone(&publisher.admission),
                Arc::clone(&publisher_clock),
                full_marker_tx,
            ));
            let started_at = std::time::Instant::now();
            let result = publisher.publish();
            FinishedRun {
                started_at,
                publisher_elapsed: started_at.elapsed(),
                fence: super::FENCE_ACQUIRED
                    .take()
                    .zip(super::FENCE_RELEASED.take()),
                result,
                records: std::mem::take(&mut *records.lock()),
            }
        });
        Ok(Run {
            publisher: publisher_handle,
            capture_rx,
            digest_rx,
            disconnect_rx,
            full_marker_rx,
            capture_release_tx,
            digest_release_tx,
        })
    }

    fn sync_waiter_attempt(waiter: &Waiter, boundary: &Boundary) -> TestResult<Stamp> {
        let attempt = waiter.await_attempt()?;
        if attempt.virtual_ms != boundary.stamp.virtual_ms {
            return Err(TestError::UnexpectedSuccess(
                "apply waiter attempt stamp must equal its gate boundary virtual time",
            ));
        }
        Ok(attempt)
    }

    fn find_sync_record(records: &[SyncRecord], phase: SyncPhase) -> TestResult<&SyncRecord> {
        let label = match phase {
            SyncPhase::Sync => "sync phase record",
            SyncPhase::FlushIndex => "flush index phase record",
        };
        records
            .iter()
            .find(|record| record.phase == phase)
            .ok_or(TestError::Missing(label))
    }

    fn record_stamp(
        error: &mut Option<TestError>,
        slot: &mut Option<Stamp>,
        result: TestResult<Stamp>,
    ) {
        match result {
            Ok(stamp) => *slot = Some(stamp),
            Err(e) => {
                if error.is_none() {
                    *error = Some(e);
                }
            }
        }
    }

    fn record_error(error: &mut Option<TestError>, result: TestResult<()>) {
        if let Err(e) = result
            && error.is_none()
        {
            *error = Some(e);
        }
    }

    struct VirtualTrial {
        fence_at_sync: bool,
        fence_at_flush_index: bool,
        fence_at_capture: bool,
        fence_at_digest: bool,
        fence_at_disconnect_retirement: bool,
        fence_at_full_marker_retirement: bool,
        sync_virtual_ms: u64,
        capture_virtual_ms: u64,
        digest_virtual_ms: u64,
        hold_virtual_ms: u64,
        capture_wait_virtual_ms: u64,
        digest_wait_virtual_ms: u64,
    }

    fn virtual_trial(fixture: &RocksChain, marker_present: bool) -> TestResult<VirtualTrial> {
        let clock = Arc::new(VirtualClock::new());
        let run = spawn_publication(
            fixture,
            marker_present,
            Arc::clone(&clock),
            GateControl::blocked(),
        )?;
        let mut error: Option<TestError> = None;
        let mut capture_boundary: Option<Boundary> = None;
        let mut digest_boundary: Option<Boundary> = None;
        let mut disconnect_boundary: Option<Boundary> = None;
        let mut full_marker_boundary: Option<Boundary> = None;
        let mut capture_waiter: Option<Waiter> = None;
        let mut digest_waiter: Option<Waiter> = None;
        let mut capture_attempt: Option<Stamp> = None;
        let mut capture_acquired: Option<Stamp> = None;
        let mut digest_attempt: Option<Stamp> = None;
        let mut digest_acquired: Option<Stamp> = None;

        match run.await_capture() {
            Ok(gated) => {
                capture_boundary = Some(gated.boundary);
                let waiter = gated.waiter;
                if let Some(boundary) = &capture_boundary {
                    record_stamp(
                        &mut error,
                        &mut capture_attempt,
                        sync_waiter_attempt(&waiter, boundary),
                    );
                }
                record_error(&mut error, waiter.assert_blocked());
                capture_waiter = Some(waiter);
            }
            Err(e) => error = Some(e),
        }
        clock.advance_ms(VIRTUAL_CAPTURE_MS);
        let _ = run.capture_release_tx.send(());

        match run.await_digest() {
            Ok(gated) => {
                digest_boundary = Some(gated.boundary);
                let waiter = gated.waiter;
                if let Some(boundary) = &digest_boundary {
                    record_stamp(
                        &mut error,
                        &mut digest_attempt,
                        sync_waiter_attempt(&waiter, boundary),
                    );
                }
                if marker_present {
                    record_error(&mut error, waiter.assert_blocked());
                } else {
                    record_stamp(&mut error, &mut digest_acquired, waiter.await_acquired());
                    match &capture_waiter {
                        Some(capture_waiter) => record_stamp(
                            &mut error,
                            &mut capture_acquired,
                            capture_waiter.await_acquired(),
                        ),
                        None => record_error(
                            &mut error,
                            Err(TestError::Missing("capture apply waiter")),
                        ),
                    }
                }
                digest_waiter = Some(waiter);
            }
            Err(e) => record_error(&mut error, Err(e)),
        }
        clock.advance_ms(VIRTUAL_DIGEST_MS);
        let _ = run.digest_release_tx.send(());

        match run.await_disconnect() {
            Ok(boundary) => disconnect_boundary = Some(boundary),
            Err(e) => record_error(&mut error, Err(e)),
        }
        match run.await_full_marker() {
            Ok(boundary) => full_marker_boundary = Some(boundary),
            Err(e) => record_error(&mut error, Err(e)),
        }

        let finished = run.finish();
        if finished.is_ok() && marker_present {
            if capture_acquired.is_none()
                && let Some(waiter) = &capture_waiter
            {
                record_stamp(&mut error, &mut capture_acquired, waiter.await_acquired());
            }
            if digest_acquired.is_none()
                && let Some(waiter) = &digest_waiter
            {
                record_stamp(&mut error, &mut digest_acquired, waiter.await_acquired());
            }
        }
        if let Some(waiter) = capture_waiter.take() {
            record_error(&mut error, waiter.join());
        }
        if let Some(waiter) = digest_waiter.take() {
            record_error(&mut error, waiter.join());
        }
        if let Some(e) = error {
            return Err(e);
        }
        let finished = finished?;
        match finished.result {
            Ok(CheckpointWrite::Published { .. }) => {}
            Ok(_) => return Err(TestError::Missing("published checkpoint write")),
            Err(e) => return Err(TestError::from(e)),
        }
        let capture_boundary = capture_boundary.ok_or(TestError::Missing(
            "checkpoint capture gate was never entered",
        ))?;
        let digest_boundary = digest_boundary.ok_or(TestError::Missing(
            "checkpoint engine digest gate was never entered",
        ))?;
        let disconnect_boundary = disconnect_boundary.ok_or(TestError::Missing(
            "checkpoint disconnect retirement gate was never entered",
        ))?;
        let full_marker_boundary = full_marker_boundary.ok_or(TestError::Missing(
            "checkpoint full marker retirement gate was never entered",
        ))?;
        let capture_attempt =
            capture_attempt.ok_or(TestError::Missing("capture apply waiter attempt"))?;
        let capture_acquired =
            capture_acquired.ok_or(TestError::Missing("capture apply waiter acquisition"))?;
        let digest_attempt =
            digest_attempt.ok_or(TestError::Missing("digest apply waiter attempt"))?;
        let digest_acquired =
            digest_acquired.ok_or(TestError::Missing("digest apply waiter acquisition"))?;
        let sync_record = find_sync_record(&finished.records, SyncPhase::Sync)?;
        let flush_record = find_sync_record(&finished.records, SyncPhase::FlushIndex)?;
        let capture_virtual_ms = digest_boundary
            .stamp
            .virtual_ms
            .saturating_sub(capture_boundary.stamp.virtual_ms);
        let digest_virtual_ms = disconnect_boundary
            .stamp
            .virtual_ms
            .saturating_sub(digest_boundary.stamp.virtual_ms);
        let retirement_virtual_ms = full_marker_boundary
            .stamp
            .virtual_ms
            .saturating_sub(disconnect_boundary.stamp.virtual_ms);
        let sync_segment_virtual_ms = capture_boundary
            .stamp
            .virtual_ms
            .saturating_sub(sync_record.stamp.virtual_ms);
        let hold_virtual_ms = sync_segment_virtual_ms
            + capture_virtual_ms
            + if digest_boundary.fence_held {
                digest_virtual_ms
            } else {
                0
            }
            + if disconnect_boundary.fence_held {
                retirement_virtual_ms
            } else {
                0
            };
        Ok(VirtualTrial {
            fence_at_sync: sync_record.fence_held,
            fence_at_flush_index: flush_record.fence_held,
            fence_at_capture: capture_boundary.fence_held,
            fence_at_digest: digest_boundary.fence_held,
            fence_at_disconnect_retirement: disconnect_boundary.fence_held,
            fence_at_full_marker_retirement: full_marker_boundary.fence_held,
            sync_virtual_ms: flush_record
                .stamp
                .virtual_ms
                .saturating_sub(sync_record.stamp.virtual_ms),
            capture_virtual_ms,
            digest_virtual_ms,
            hold_virtual_ms,
            capture_wait_virtual_ms: capture_acquired
                .virtual_ms
                .saturating_sub(capture_attempt.virtual_ms),
            digest_wait_virtual_ms: digest_acquired
                .virtual_ms
                .saturating_sub(digest_attempt.virtual_ms),
        })
    }

    struct MeasuredTrial {
        fence_at_sync: bool,
        fence_at_flush_index: bool,
        fence_at_capture: bool,
        fence_at_digest: bool,
        fence_at_disconnect_retirement: bool,
        fence_at_full_marker_retirement: bool,
        sync_elapsed: Duration,
        flush_index_elapsed: Duration,
        capture_elapsed: Duration,
        digest_elapsed: Duration,
        retirement_elapsed: Duration,
        publisher_elapsed: Duration,
        pause_and_publication_mutex_wait: Duration,
        hold_elapsed: Duration,
        capture_wait: Duration,
        digest_wait: Duration,
    }

    fn measured_trial(fixture: &RocksChain, marker_present: bool) -> TestResult<MeasuredTrial> {
        let clock = Arc::new(VirtualClock::new());
        let run = spawn_publication(
            fixture,
            marker_present,
            Arc::clone(&clock),
            GateControl::free(),
        )?;
        let mut drive_error: Option<TestError> = None;
        let mut capture_boundary: Option<Boundary> = None;
        let mut digest_boundary: Option<Boundary> = None;
        let mut disconnect_boundary: Option<Boundary> = None;
        let mut full_marker_boundary: Option<Boundary> = None;
        let mut capture_waiter: Option<Waiter> = None;
        let mut digest_waiter: Option<Waiter> = None;
        match run.await_capture() {
            Ok(gated) => {
                capture_boundary = Some(gated.boundary);
                capture_waiter = Some(gated.waiter);
            }
            Err(e) => drive_error = Some(e),
        }
        match run.await_digest() {
            Ok(gated) => {
                digest_boundary = Some(gated.boundary);
                digest_waiter = Some(gated.waiter);
            }
            Err(e) => record_error(&mut drive_error, Err(e)),
        }
        match run.await_disconnect() {
            Ok(boundary) => disconnect_boundary = Some(boundary),
            Err(e) => record_error(&mut drive_error, Err(e)),
        }
        match run.await_full_marker() {
            Ok(boundary) => full_marker_boundary = Some(boundary),
            Err(e) => record_error(&mut drive_error, Err(e)),
        }
        let finished = run.finish();
        let capture_data = capture_boundary
            .as_ref()
            .map(|boundary| (boundary.stamp.at, boundary.fence_held));
        let digest_data = digest_boundary
            .as_ref()
            .map(|boundary| (boundary.stamp.at, boundary.fence_held));
        let disconnect_data = disconnect_boundary
            .as_ref()
            .map(|boundary| (boundary.stamp.at, boundary.fence_held));
        let full_marker_data = full_marker_boundary
            .as_ref()
            .map(|boundary| (boundary.stamp.at, boundary.fence_held));
        let mut waiter_error: Option<TestError> = None;
        let mut capture_wait = Duration::ZERO;
        let mut digest_wait = Duration::ZERO;
        if let Some(waiter) = capture_waiter.take() {
            match waiter.finish() {
                Ok((attempt, acquired)) => {
                    capture_wait = acquired.at.saturating_duration_since(attempt.at);
                }
                Err(e) => record_error(&mut waiter_error, Err(e)),
            }
        }
        if let Some(waiter) = digest_waiter.take() {
            match waiter.finish() {
                Ok((attempt, acquired)) => {
                    digest_wait = acquired.at.saturating_duration_since(attempt.at);
                }
                Err(e) => record_error(&mut waiter_error, Err(e)),
            }
        }
        if let Some(error) = drive_error {
            return Err(error);
        }
        if let Some(error) = waiter_error {
            return Err(error);
        }
        let finished = finished?;
        match finished.result {
            Ok(CheckpointWrite::Published { .. }) => {}
            Ok(_) => return Err(TestError::Missing("published checkpoint write")),
            Err(error) => return Err(TestError::from(error)),
        }
        let (capture_at, fence_at_capture) = capture_data.ok_or(TestError::Missing(
            "checkpoint capture gate was never entered",
        ))?;
        let (digest_at, fence_at_digest) = digest_data.ok_or(TestError::Missing(
            "checkpoint engine digest gate was never entered",
        ))?;
        let (disconnect_at, fence_at_disconnect_retirement) = disconnect_data.ok_or(
            TestError::Missing("checkpoint disconnect retirement gate was never entered"),
        )?;
        let (full_marker_at, fence_at_full_marker_retirement) = full_marker_data.ok_or(
            TestError::Missing("checkpoint full marker retirement gate was never entered"),
        )?;
        let sync_record = find_sync_record(&finished.records, SyncPhase::Sync)?;
        let flush_record = find_sync_record(&finished.records, SyncPhase::FlushIndex)?;
        let capture_elapsed = digest_at.saturating_duration_since(capture_at);
        let digest_elapsed = disconnect_at.saturating_duration_since(digest_at);
        let retirement_elapsed = full_marker_at.saturating_duration_since(disconnect_at);
        let (acquired_at, released_at) = finished
            .fence
            .ok_or(TestError::Missing("published apply fence interval"))?;
        if acquired_at > sync_record.stamp.at
            || released_at < capture_at
            || (marker_present && released_at < full_marker_at)
            || (!marker_present && released_at > digest_at)
        {
            return Err(TestError::Missing(
                "apply fence release outside publication phase",
            ));
        }
        let hold_elapsed = released_at.duration_since(acquired_at);
        Ok(MeasuredTrial {
            fence_at_sync: sync_record.fence_held,
            fence_at_flush_index: flush_record.fence_held,
            fence_at_capture,
            fence_at_digest,
            fence_at_disconnect_retirement,
            fence_at_full_marker_retirement,
            sync_elapsed: sync_record.elapsed,
            flush_index_elapsed: flush_record.elapsed,
            capture_elapsed,
            digest_elapsed,
            retirement_elapsed,
            publisher_elapsed: finished.publisher_elapsed,
            pause_and_publication_mutex_wait: sync_record
                .stamp
                .at
                .saturating_duration_since(finished.started_at),
            hold_elapsed,
            capture_wait,
            digest_wait,
        })
    }

    fn median_ms(samples: &[Duration]) -> f64 {
        if samples.is_empty() {
            return 0.0;
        }
        let mut values: Vec<f64> = samples
            .iter()
            .map(|sample| sample.as_secs_f64() * 1000.0)
            .collect();
        values.sort_by(|left, right| left.total_cmp(right));
        let middle = values.len() / 2;
        if values.len() % 2 == 1 {
            values[middle]
        } else {
            (values[middle - 1] + values[middle]) / 2.0
        }
    }

    fn variance_ms2(samples: &[Duration]) -> f64 {
        if samples.is_empty() {
            return 0.0;
        }
        let mut count = 0.0;
        let mut mean = 0.0;
        let mut sum_squared_deviations = 0.0;
        for sample in samples {
            let value = sample.as_secs_f64() * 1000.0;
            count += 1.0;
            let delta = value - mean;
            mean += delta / count;
            sum_squared_deviations += delta * (value - mean);
        }
        sum_squared_deviations / count
    }

    // RCV-14, RCV-15, SYNC-03
    #[test]
    fn checkpoint_fence_hold_follows_virtual_capture_and_digest_boundaries() -> TestResult {
        let fixture = rocks_chain(1)?;
        let ordinary = virtual_trial(&fixture, false)?;
        assert!(
            ordinary.fence_at_sync,
            "S10 ordinary publication must hold the fence during sync"
        );
        assert!(
            ordinary.fence_at_flush_index,
            "S10 ordinary publication must hold the fence during flush_index"
        );
        assert!(
            ordinary.fence_at_capture,
            "S10 ordinary publication must hold the fence for capture"
        );
        assert!(
            !ordinary.fence_at_digest,
            "S10 ordinary publication must release the fence for the digest"
        );
        assert!(
            !ordinary.fence_at_disconnect_retirement,
            "S10 ordinary publication must not hold the fence at disconnect retirement"
        );
        assert!(
            !ordinary.fence_at_full_marker_retirement,
            "S10 ordinary publication must not hold the fence at full marker retirement"
        );
        assert_eq!(
            ordinary.sync_virtual_ms, 0,
            "S10 ordinary sync virtual time must stay zero"
        );
        assert_eq!(
            ordinary.capture_virtual_ms, VIRTUAL_CAPTURE_MS,
            "S10 ordinary capture interval must equal the virtual capture advance"
        );
        assert_eq!(
            ordinary.digest_virtual_ms, VIRTUAL_DIGEST_MS,
            "S10 ordinary digest interval must equal the virtual digest advance"
        );
        assert_eq!(
            ordinary.hold_virtual_ms, VIRTUAL_CAPTURE_MS,
            "S10 ordinary hold must include capture and exclude digest"
        );
        assert_eq!(
            ordinary.capture_wait_virtual_ms, VIRTUAL_CAPTURE_MS,
            "S10 ordinary capture waiter must wait for the virtual capture interval only"
        );
        assert_eq!(
            ordinary.digest_wait_virtual_ms, 0,
            "S10 ordinary digest waiter must not wait"
        );
        assert!(fixture.chain.undo_store.load_disconnect_marker()?.is_none());
        assert!(!fixture.data_dir.join(FULL_REVALIDATION_MARKER).exists());
        let marker = virtual_trial(&fixture, true)?;
        assert!(
            marker.fence_at_sync,
            "S10 marker publication must hold the fence during sync"
        );
        assert!(
            marker.fence_at_flush_index,
            "S10 marker publication must hold the fence during flush_index"
        );
        assert!(
            marker.fence_at_capture,
            "S10 marker publication must hold the fence for capture"
        );
        assert!(
            marker.fence_at_digest,
            "S10 marker publication must hold the fence for the digest"
        );
        assert!(
            marker.fence_at_disconnect_retirement,
            "S10 marker publication must hold the fence at disconnect retirement"
        );
        assert!(
            marker.fence_at_full_marker_retirement,
            "S10 marker publication must hold the fence at full marker retirement"
        );
        assert_eq!(
            marker.sync_virtual_ms, 0,
            "S10 marker sync virtual time must stay zero"
        );
        assert_eq!(
            marker.capture_virtual_ms, VIRTUAL_CAPTURE_MS,
            "S10 marker capture interval must equal the virtual capture advance"
        );
        assert_eq!(
            marker.digest_virtual_ms, VIRTUAL_DIGEST_MS,
            "S10 marker digest interval must equal the virtual digest advance"
        );
        assert_eq!(
            marker.hold_virtual_ms,
            VIRTUAL_CAPTURE_MS + VIRTUAL_DIGEST_MS,
            "S10 marker hold must include capture and digest"
        );
        assert_eq!(
            marker.capture_wait_virtual_ms,
            VIRTUAL_CAPTURE_MS + VIRTUAL_DIGEST_MS,
            "S10 marker capture waiter must wait for capture and digest"
        );
        assert_eq!(
            marker.digest_wait_virtual_ms, VIRTUAL_DIGEST_MS,
            "S10 marker digest waiter must wait for the virtual digest interval"
        );
        assert!(fixture.chain.undo_store.load_disconnect_marker()?.is_none());
        assert!(!fixture.data_dir.join(FULL_REVALIDATION_MARKER).exists());
        Ok(())
    }
    // RCV-14, RCV-15, SYNC-03
    #[test]
    #[ignore = "S10 matched timing measurement; run explicitly"]
    fn checkpoint_fence_timing_measurement() -> TestResult {
        let fixture = rocks_chain(1)?;
        let trials = 7;
        for marker_present in [false, true] {
            let mut sync_calls: Vec<Duration> = Vec::new();
            let mut flush_index_calls: Vec<Duration> = Vec::new();
            let mut capture_spans: Vec<Duration> = Vec::new();
            let mut digest_spans: Vec<Duration> = Vec::new();
            let mut retirement_spans: Vec<Duration> = Vec::new();
            let mut publisher_totals: Vec<Duration> = Vec::new();
            let mut capture_waits: Vec<Duration> = Vec::new();
            let mut digest_waits: Vec<Duration> = Vec::new();
            let mut hold_spans: Vec<Duration> = Vec::new();
            let mut mutex_waits: Vec<Duration> = Vec::new();
            for _trial in 0..trials {
                let result = measured_trial(&fixture, marker_present)?;
                assert!(
                    result.fence_at_sync,
                    "S10 measurement marker={marker_present} must hold the fence during sync"
                );
                assert!(
                    result.fence_at_flush_index,
                    "S10 measurement marker={marker_present} must hold the fence during flush_index"
                );
                assert!(
                    result.fence_at_capture,
                    "S10 measurement marker={marker_present} must hold the fence at capture"
                );
                assert_eq!(
                    result.fence_at_digest, marker_present,
                    "S10 measurement marker={marker_present} fence at digest must equal marker presence"
                );
                assert_eq!(
                    result.fence_at_disconnect_retirement, marker_present,
                    "S10 measurement marker={marker_present} fence at disconnect retirement must equal marker presence"
                );
                assert_eq!(
                    result.fence_at_full_marker_retirement, marker_present,
                    "S10 measurement marker={marker_present} fence at full marker retirement must equal marker presence"
                );
                assert!(fixture.chain.undo_store.load_disconnect_marker()?.is_none());
                assert!(!fixture.data_dir.join(FULL_REVALIDATION_MARKER).exists());
                sync_calls.push(result.sync_elapsed);
                flush_index_calls.push(result.flush_index_elapsed);
                capture_spans.push(result.capture_elapsed);
                digest_spans.push(result.digest_elapsed);
                retirement_spans.push(result.retirement_elapsed);
                publisher_totals.push(result.publisher_elapsed);
                capture_waits.push(result.capture_wait);
                digest_waits.push(result.digest_wait);
                hold_spans.push(result.hold_elapsed);
                mutex_waits.push(result.pause_and_publication_mutex_wait);
            }
            println!(
                "S10 marker={marker_present} trials={trials} sync_call_median_ms={:.3} sync_call_variance_ms2={:.3} flush_index_call_median_ms={:.3} flush_index_call_variance_ms2={:.3} capture_gate_to_digest_gate_median_ms={:.3} capture_gate_to_digest_gate_variance_ms2={:.3} digest_gate_to_disconnect_retirement_median_ms={:.3} digest_gate_to_disconnect_retirement_variance_ms2={:.3} disconnect_retirement_to_full_marker_median_ms={:.3} disconnect_retirement_to_full_marker_variance_ms2={:.3} publisher_total_median_ms={:.3} publisher_total_variance_ms2={:.3} capture_gate_waiter_wait_median_ms={:.3} capture_gate_waiter_wait_variance_ms2={:.3} digest_gate_waiter_wait_median_ms={:.3} digest_gate_waiter_wait_variance_ms2={:.3} hold_median_ms={:.3} hold_variance_ms2={:.3} pause_publication_mutex_wait_median_ms={:.3} pause_publication_mutex_wait_variance_ms2={:.3}",
                median_ms(&sync_calls),
                variance_ms2(&sync_calls),
                median_ms(&flush_index_calls),
                variance_ms2(&flush_index_calls),
                median_ms(&capture_spans),
                variance_ms2(&capture_spans),
                median_ms(&digest_spans),
                variance_ms2(&digest_spans),
                median_ms(&retirement_spans),
                variance_ms2(&retirement_spans),
                median_ms(&publisher_totals),
                variance_ms2(&publisher_totals),
                median_ms(&capture_waits),
                variance_ms2(&capture_waits),
                median_ms(&digest_waits),
                variance_ms2(&digest_waits),
                median_ms(&hold_spans),
                variance_ms2(&hold_spans),
                median_ms(&mutex_waits),
                variance_ms2(&mutex_waits),
            );
        }
        println!(
            "S10 measured phases: sync_call measures the flat-file block store sync and flush_index_call measures the RocksDB body index flush; capture_gate_to_digest_gate spans the capture gate to the digest gate over the real RocksDB store; digest_gate_to_disconnect_retirement includes the engine digest, manifest commit and witness write; waits are admission enter waits from attempt stamp to acquisition stamp for waiters spawned at the capture and digest gates; hold measures exclusive apply acquisition through release, including full-marker removal and directory sync when retiring a marker; pause_publication_mutex_wait spans publisher start to the sync stamp and includes pause, publication lock acquisition and pre-sync checks; no wall-time bound is asserted"
        );
        Ok(())
    }
}
