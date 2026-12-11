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
            retire_full_revalidation_marker(&self.data_dir)?;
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
        }
        self.durable_tip_height.store(tip.height, Ordering::Release);
        Ok(CheckpointWrite::Published { reference })
    }
}

#[cfg(test)]
mod tests {
    use super::retire_full_revalidation_marker;
    use crate::chain::regtest_fixture::mined_regtest_child_at;
    use crate::checkpoint::{CheckpointError, CheckpointLoad};
    use bitcoin_rs_consensus::primitives::{Block, BlockImage, Hash256, Network};
    use bitcoin_rs_storage::recovery_evidence::FULL_REVALIDATION_MARKER;
    use bitcoin_rs_storage::utxo::UtxoSet;
    use bitcoin_rs_storage::{ColumnFamily, KvStore};
    use std::sync::Arc;
    use std::sync::atomic::AtomicU32;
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
        chain.block_body_store = Some(Arc::new(crate::test_support::MemoryBodies::default()));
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
        let gated = publish_with_gated_digest(&fixture.chain)?;
        let fence_held_during_digest = gated.fence_held_during_digest;
        let published = gated.finish()?;
        assert!(
            fence_held_during_digest,
            "a publication that retires a disconnect marker must hold the apply fence"
        );
        assert!(published.is_some());
        assert!(fixture.chain.undo_store.load_disconnect_marker()?.is_none());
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
}
