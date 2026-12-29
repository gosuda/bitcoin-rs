use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::checkpoint::publisher::CheckpointPublisher;
use crate::checkpoint::{CheckpointError, CheckpointWrite};
use crate::quarantine::ConsensusQuarantine;

#[derive(Debug, thiserror::Error)]
pub enum MaintenanceError {
    #[error("maintenance requires checkpoint configuration")]
    MissingCheckpointConfiguration,
    #[error(transparent)]
    Spawn(#[from] std::io::Error),
}

const CHECKPOINT_PUBLICATION_CADENCE: Duration = Duration::from_secs(600);

fn should_publish_checkpoint(
    elapsed_since_attempt: Duration,
    applied_height: u32,
    published_height: u32,
) -> bool {
    elapsed_since_attempt >= CHECKPOINT_PUBLICATION_CADENCE && applied_height > published_height
}

fn spawn_chainstate_maintenance_worker(
    publisher: Arc<CheckpointPublisher>,
    quarantine: Arc<ConsensusQuarantine>,
    shutdown: bitcoin_rs_consensus::latch::LatchReader,
) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("bitcoin-rs-chain-maintenance".into())
        .spawn(move || maintenance_loop(&publisher, &quarantine, &shutdown))
}

fn maintenance_loop(
    publisher: &CheckpointPublisher,
    quarantine: &ConsensusQuarantine,
    shutdown: &bitcoin_rs_consensus::latch::LatchReader,
) {
    let ticker = crossbeam_channel::tick(Duration::from_secs(1));
    let mut last_attempt: Option<Instant> = None;
    loop {
        crossbeam_channel::select! {
            recv(shutdown.closed()) -> _ => break,
            recv(ticker) -> _ => {
                if shutdown.is_triggered() {
                    break;
                }
                quarantine.retry_unsaved();
                let elapsed = last_attempt.map_or(Duration::MAX, |attempt| attempt.elapsed());
                if maintenance_step(publisher, elapsed, shutdown) {
                    last_attempt = Some(Instant::now());
                }
            }
        }
    }
}

fn maintenance_step(
    publisher: &CheckpointPublisher,
    elapsed: Duration,
    shutdown: &bitcoin_rs_consensus::latch::LatchReader,
) -> bool {
    if shutdown.is_triggered() {
        return true;
    }
    if elapsed < CHECKPOINT_PUBLICATION_CADENCE {
        return false;
    }
    match publisher.settle_disconnect_debt(shutdown) {
        Ok(true) => {
            log::info!("maintenance settled completed disconnect debt with a checkpoint");
            return true;
        }
        Ok(false) => {}
        Err(CheckpointError::DisconnectInFlight { hash, height }) => {
            log::debug!(
                "maintenance publication deferred: disconnect in flight at {hash} height {height}"
            );
            return true;
        }
        Err(error) => {
            log::warn!(
                "maintenance disconnect settlement failed; will retry on a later cadence tick: {error}"
            );
            return true;
        }
    }
    if shutdown.is_triggered() {
        return true;
    }
    let applied_height = publisher
        .applied_tip
        .load_full()
        .as_ref()
        .map_or(0, |tip| tip.height);
    let published_height = publisher.durable_tip_height.load(Ordering::Acquire);
    if !publisher.full_marker_retirement_pending()
        && !should_publish_checkpoint(elapsed, applied_height, published_height)
    {
        return false;
    }
    match publisher.publish_unless_shutdown(shutdown) {
        Ok(CheckpointWrite::Published { reference }) => log::info!(
            "maintenance published a chainstate checkpoint generation {} at applied height {applied_height}",
            reference.generation
        ),
        Ok(CheckpointWrite::SkippedNoAppliedTip) => {
            log::debug!("maintenance publication skipped: no applied tip");
        }
        Err(CheckpointError::DisconnectInFlight { hash, height }) => {
            log::debug!(
                "maintenance publication deferred: disconnect in flight at {hash} height {height}"
            );
        }
        Err(CheckpointError::ShutdownRequested) => {
            log::debug!("maintenance publication skipped: shutdown was requested");
        }
        Err(error) => {
            log::warn!(
                "maintenance publication failed; will retry on a later cadence tick: {error}"
            );
        }
    }
    true
}

impl crate::Chainstate {
    pub fn start_maintenance(&self) -> Result<JoinHandle<()>, MaintenanceError> {
        let publisher = self
            .checkpoint_publisher
            .clone()
            .ok_or(MaintenanceError::MissingCheckpointConfiguration)?;
        Ok(spawn_chainstate_maintenance_worker(
            publisher,
            Arc::clone(&self.consensus_quarantine),
            self.shutdown_reader(),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Network};
    use bitcoin_rs_storage::KvStore;
    use bitcoin_rs_storage::block_body::BlockBodyStore;
    use bitcoin_rs_storage::checkpoint::CHECKPOINT_ROOT;
    use bitcoin_rs_storage::utxo::UtxoSet;
    use bitcoin_rs_storage::{DisconnectMarker, StorageError, UndoStore};

    use crate::chain::regtest_fixture::mined_regtest_child_at;
    use crate::checkpoint::publisher::{CheckpointPublisher, gate_next_full_marker_retirement};
    use crate::checkpoint::{CheckpointError, CheckpointWrite};
    use crate::test_fixtures::{TestError, TestResult};
    use bitcoin_rs_consensus::latch::LatchWriter;

    use bitcoin_rs_storage::recovery_evidence::{
        ConsensusQuarantineEvidence, ConsensusQuarantineRead, FULL_REVALIDATION_MARKER,
        read_consensus_quarantine,
    };

    use crate::quarantine::{ConsensusQuarantine, QuarantineState};

    use super::{CHECKPOINT_PUBLICATION_CADENCE, maintenance_loop, should_publish_checkpoint};

    struct UnsupportedBody;
    impl BlockBodyStore for UnsupportedBody {
        fn persist_block_body(
            &self,
            _height: u32,
            _hash: bitcoin_rs_consensus::primitives::Hash256,
            _body: &[u8],
        ) -> Result<(), bitcoin_rs_storage::StorageError> {
            Ok(())
        }
        fn load_block_body(
            &self,
            _height: u32,
            _hash: bitcoin_rs_consensus::primitives::Hash256,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::StorageError> {
            Ok(None)
        }
        fn sync(&self) -> Result<(), bitcoin_rs_storage::StorageError> {
            Ok(())
        }
    }

    fn test_publisher(dir: &std::path::Path) -> Result<CheckpointPublisher, std::io::Error> {
        let checkpoint_data_dir =
            cap_std::fs::Dir::open_ambient_dir(dir, cap_std::ambient_authority())?;
        let network = bitcoin_rs_consensus::primitives::Network::Regtest;
        Ok(CheckpointPublisher {
            admission: Arc::new(crate::ApplyAdmission::new()),
            undo_store: Arc::new(bitcoin_rs_storage::InMemoryUndoStore::default()),
            durable_head: Arc::new(bitcoin_rs_storage::InMemoryDurableHeadStore::new()),
            block_body_store: Arc::new(UnsupportedBody),
            applied_tip: Arc::new(arc_swap::ArcSwapOption::empty()),
            checkpoint_data_dir,
            network,
            genesis_hash: network.genesis_block_hash(),
            block_tree: Arc::new(parking_lot::RwLock::new(crate::chain::BlockTree::new())),
            coin_stats: Arc::new(bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(
                bitcoin_rs_storage::utxo::stats::CoinStats::default(),
            )),
            data_dir: dir.to_path_buf(),
            chain_events: Arc::new(crate::events::ChainEventPublisher::detached(0)),
            durable_tip_height: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            store: Arc::new(bitcoin_rs_storage::memory_kv::MemoryKvStore::default()),
            retry_full_marker: AtomicBool::new(false),
            on_published: parking_lot::Mutex::new(None),
        })
    }

    #[test]
    fn maintenance_loop_cancels_within_500ms_on_latch_trigger() -> crate::test_fixtures::TestResult
    {
        let dir = tempfile::tempdir()?;
        let publisher = test_publisher(dir.path())?;
        let quarantine = ConsensusQuarantine::detached(Network::Regtest);
        let writer = LatchWriter::new();
        let reader = writer.reader();
        let (join_tx, join_rx) = crossbeam_channel::bounded(1);
        let worker = std::thread::spawn(move || {
            maintenance_loop(&publisher, &quarantine, &reader);
            let _ = join_tx.send(());
        });
        let started = Instant::now();
        writer.trigger();
        let joined = join_rx.recv_timeout(Duration::from_secs(5));
        assert!(
            joined.is_ok(),
            "maintenance loop did not exit within 5s deadline"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "maintenance loop did not cancel promptly within deadline, elapsed: {:?}",
            started.elapsed()
        );
        let _ = worker.join();
        Ok(())
    }

    // ARCH-09, RCV-16
    #[test]
    fn maintenance_writes_an_unsaved_quarantine_record_once_the_fault_clears() -> TestResult {
        let dir = tempfile::tempdir()?;
        let publisher = test_publisher(dir.path())?;
        let quarantine = Arc::new(ConsensusQuarantine::open(dir.path(), Network::Regtest));
        let staging = dir.path().join("consensus-quarantine.json.tmp");
        std::fs::create_dir(&staging)?;
        let unsaved = quarantine.set(
            ConsensusQuarantineEvidence {
                source: "monitor".to_owned(),
                reason: "reference rejects a local block".to_owned(),
                block_hash: None,
                block_height: Some(9),
                detail: String::new(),
            },
            5,
        );
        assert!(unsaved.is_err(), "the blocked staging path fails the write");
        std::fs::remove_dir(&staging)?;
        let writer = LatchWriter::new();
        let reader = writer.reader();
        let worker = {
            let quarantine = Arc::clone(&quarantine);
            std::thread::spawn(move || maintenance_loop(&publisher, &quarantine, &reader))
        };

        let genesis = Network::Regtest.genesis_block_hash().to_string_be();
        let deadline = Instant::now() + Duration::from_secs(60);
        let record = loop {
            if let ConsensusQuarantineRead::Set(record) =
                read_consensus_quarantine(dir.path(), &genesis)
            {
                break Some(record);
            }
            if Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        writer.trigger();
        worker
            .join()
            .map_err(|_| TestError::WorkerPanicked("maintenance loop"))?;
        let record = record.ok_or(TestError::Exhausted("the retry never wrote the record"))?;

        assert_eq!(
            (
                record.source.as_str(),
                record.reason.as_str(),
                record.block_height,
                record.set_at
            ),
            ("monitor", "reference rejects a local block", Some(9), 5)
        );
        assert!(matches!(
            *quarantine.reader().state(),
            QuarantineState::Set(_)
        ));
        Ok(())
    }

    #[test]
    fn publication_decision_refuses_before_the_cadence() -> TestResult {
        assert!(
            !should_publish_checkpoint(
                CHECKPOINT_PUBLICATION_CADENCE.saturating_sub(Duration::from_secs(1)),
                289,
                0
            ),
            "a tip above the frontier is not due before the cadence"
        );
        Ok(())
    }

    #[test]
    fn publication_decision_publishes_when_due_and_the_tip_is_above_the_frontier() -> TestResult {
        assert!(should_publish_checkpoint(
            CHECKPOINT_PUBLICATION_CADENCE,
            289,
            0
        ));
        assert!(should_publish_checkpoint(
            CHECKPOINT_PUBLICATION_CADENCE + Duration::from_secs(1),
            289,
            288
        ));
        Ok(())
    }

    #[test]
    fn publication_decision_publishes_nothing_when_the_tip_meets_the_frontier() -> TestResult {
        assert!(!should_publish_checkpoint(
            CHECKPOINT_PUBLICATION_CADENCE,
            289,
            289
        ));
        assert!(!should_publish_checkpoint(
            CHECKPOINT_PUBLICATION_CADENCE + Duration::from_secs(600),
            289,
            289
        ));
        Ok(())
    }

    const APPLIED_HEIGHT: u32 = 289;
    const PRUNE_HEIGHT: u32 = 1;

    fn checkpoint_generation_dirs(root: &std::path::Path) -> TestResult<Vec<String>> {
        let mut dirs = Vec::new();
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                dirs.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        dirs.sort();
        Ok(dirs)
    }

    fn seed_prunable_body_row(
        store: &bitcoin_rs_storage::memory_kv::MemoryKvStore,
        hash: Hash256,
    ) -> TestResult {
        let mut batch = store.new_batch();
        batch.put(
            bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
            &bitcoin_rs_storage::pruning::block_body_key(0, hash),
            &bitcoin_rs_storage::BlockFilePosition {
                file_no: 0,
                offset: 0,
                len: 1,
            }
            .encode(),
        );
        batch.put(
            bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
            &bitcoin_rs_storage::block_file_max_height_key(0),
            &bitcoin_rs_storage::encode_block_file_max_height(0),
        );
        store.write(batch)?;
        Ok(())
    }

    fn prune_to(
        store: &bitcoin_rs_storage::memory_kv::MemoryKvStore,
        block_files: &bitcoin_rs_storage::FlatFileBlockStore,
        retention: &Arc<bitcoin_rs_storage::RetentionRegistry>,
        applied_height: u32,
        durable_tip_height: u32,
    ) -> TestResult<bitcoin_rs_storage::pruning::StagedPrune> {
        bitcoin_rs_storage::pruning::prune_to_height(
            store,
            block_files,
            retention,
            applied_height,
            durable_tip_height,
            PRUNE_HEIGHT,
            |_| Ok(()),
        )
        .map_err(|error| {
            TestError::Storage(bitcoin_rs_storage::StorageError::backend(error.to_string()))
        })
    }

    // RCV-10, SYNC-07
    #[test]
    fn maintenance_worker_publishes_the_frontier_and_advances_the_prune_line() -> TestResult {
        let dir = tempfile::tempdir()?;
        let network = Network::Regtest;
        let store = Arc::new(bitcoin_rs_storage::memory_kv::MemoryKvStore::default());
        let mut chain = crate::test_fixtures::handles_with_store(
            network,
            Arc::new(UtxoSet::new()),
            Arc::clone(&store),
        );
        chain.block_body_store = Some(Arc::new(crate::test_support::MemoryBodies::default()));
        let genesis = network.genesis_block();
        chain.apply_block(&BlockImage::from_local(genesis.clone()))?;
        let mut previous = genesis.block_hash();
        for height in 1..=APPLIED_HEIGHT {
            let block = mined_regtest_child_at(previous, height)?;
            previous = block.block_hash();
            chain.apply_block(&BlockImage::from_local(block))?;
        }
        let applied = chain
            .applied_tip_snapshot()
            .ok_or(TestError::Missing("applied tip"))?;
        assert_eq!(applied.height, APPLIED_HEIGHT);

        let durable_tip_height = Arc::new(AtomicU32::new(0));
        chain.configure_checkpointing(dir.path(), Arc::clone(&durable_tip_height))?;

        let block_files = Arc::new(bitcoin_rs_storage::FlatFileBlockStore::open(dir.path())?);
        let retention = Arc::new(bitcoin_rs_storage::RetentionRegistry::new());
        seed_prunable_body_row(&store, Hash256::from(genesis.block_hash()))?;

        let withheld = prune_to(
            &store,
            &block_files,
            &retention,
            applied.height,
            durable_tip_height.load(Ordering::Acquire),
        )?;
        assert_eq!(
            withheld.pruned_below, 0,
            "a stale checkpoint frontier reclaims nothing"
        );

        let worker = chain.start_maintenance().map_err(|error| {
            TestError::Storage(bitcoin_rs_storage::StorageError::backend(error.to_string()))
        })?;
        let deadline = Instant::now() + Duration::from_secs(60);
        while durable_tip_height.load(Ordering::Acquire) != applied.height
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(
            durable_tip_height.load(Ordering::Acquire),
            applied.height,
            "the maintenance worker must publish the applied tip on its first due tick"
        );

        let generations = checkpoint_generation_dirs(&dir.path().join(CHECKPOINT_ROOT))?;
        assert_eq!(generations.len(), 1, "one checkpoint generation published");
        std::thread::sleep(Duration::from_millis(2500));
        assert_eq!(
            checkpoint_generation_dirs(&dir.path().join(CHECKPOINT_ROOT))?,
            generations,
            "an unmoved tip must not publish again"
        );
        assert_eq!(durable_tip_height.load(Ordering::Acquire), applied.height);

        let advanced = prune_to(
            &store,
            &block_files,
            &retention,
            applied.height,
            durable_tip_height.load(Ordering::Acquire),
        )?;
        assert_eq!(
            advanced.pruned_below, 1,
            "the published frontier makes the requested line eligible"
        );

        chain.request_shutdown();
        worker
            .join()
            .map_err(|_| TestError::WorkerPanicked("maintenance worker panicked"))?;
        Ok(())
    }

    // RCV-15
    #[test]
    fn maintenance_retires_completed_disconnect_debt_at_same_or_lower_height() -> TestResult {
        for publish_child in [false, true] {
            let dir = tempfile::tempdir()?;
            let network = Network::Regtest;
            let mut chain = crate::test_fixtures::handles(network, Arc::new(UtxoSet::new()));
            chain.block_body_store = Some(Arc::new(crate::test_support::MemoryBodies::default()));
            let genesis = network.genesis_block();
            chain.apply_block(&BlockImage::from_local(genesis.clone()))?;
            chain.configure_checkpointing(dir.path(), Arc::new(AtomicU32::new(0)))?;
            chain.publish_checkpoint()?;
            let child = mined_regtest_child_at(genesis.block_hash(), 1)?;
            chain.apply_block(&BlockImage::from_local(child.clone()))?;
            if publish_child {
                chain.publish_checkpoint()?;
            }
            chain.disconnect_block(&child)?;
            let hash = Hash256::from(child.block_hash());
            chain.undo_store.arm_disconnect(1, hash)?;
            chain.undo_store.complete_disconnect(1, hash)?;
            let publisher = chain
                .checkpoint_publisher
                .as_ref()
                .ok_or(TestError::Missing("checkpoint publisher"))?;
            let root = dir.path().join(CHECKPOINT_ROOT);
            let current = std::fs::read(root.join("CURRENT"))?;
            assert!(!super::maintenance_step(
                publisher,
                Duration::ZERO,
                &chain.shutdown_reader()
            ));
            assert!(chain.undo_store.load_disconnect_marker()?.is_some());
            assert_eq!(std::fs::read(root.join("CURRENT"))?, current);
            assert!(super::maintenance_step(
                publisher,
                CHECKPOINT_PUBLICATION_CADENCE,
                &chain.shutdown_reader()
            ));
            assert!(chain.undo_store.load_disconnect_marker()?.is_none());
            assert_ne!(std::fs::read(root.join("CURRENT"))?, current);
            assert_eq!(publisher.durable_tip_height.load(Ordering::Acquire), 0);
            assert!(!super::maintenance_step(
                publisher,
                Duration::ZERO,
                &chain.shutdown_reader()
            ));
            assert!(!super::maintenance_step(
                publisher,
                CHECKPOINT_PUBLICATION_CADENCE,
                &chain.shutdown_reader()
            ));
        }
        Ok(())
    }

    fn sabotage_full_marker_retirement(data_dir: &std::path::Path) {
        let marker = data_dir.join(FULL_REVALIDATION_MARKER);
        gate_next_full_marker_retirement(move || {
            assert!(std::fs::remove_file(&marker).is_ok());
            assert!(std::fs::create_dir(&marker).is_ok());
        });
    }

    fn repair_full_marker(marker: &std::path::Path) -> TestResult<()> {
        std::fs::remove_dir(marker)?;
        std::fs::write(marker, b"required\n")?;
        Ok(())
    }

    fn chain_with_interrupted_full_marker_retirement() -> TestResult<(
        tempfile::TempDir,
        crate::Chainstate,
        Arc<AtomicU32>,
        std::path::PathBuf,
    )> {
        let dir = tempfile::tempdir()?;
        let network = Network::Regtest;
        let mut chain = crate::test_fixtures::handles(network, Arc::new(UtxoSet::new()));
        chain.block_body_store = Some(Arc::new(crate::test_support::MemoryBodies::default()));
        let genesis = network.genesis_block();
        chain.apply_block(&BlockImage::from_local(genesis.clone()))?;
        let durable_tip_height = Arc::new(AtomicU32::new(0));
        chain.configure_checkpointing(dir.path(), Arc::clone(&durable_tip_height))?;
        chain.publish_checkpoint()?;
        let child = mined_regtest_child_at(genesis.block_hash(), 1)?;
        chain.apply_block(&BlockImage::from_local(child.clone()))?;
        chain.publish_checkpoint()?;
        chain.disconnect_block(&child)?;
        let hash = Hash256::from(child.block_hash());
        chain.undo_store.arm_disconnect(1, hash)?;
        chain.undo_store.complete_disconnect(1, hash)?;
        let marker = dir.path().join(FULL_REVALIDATION_MARKER);
        std::fs::write(&marker, b"required\n")?;
        sabotage_full_marker_retirement(dir.path());
        let result = chain.publish_checkpoint();
        assert!(matches!(
            result,
            Err(CheckpointError::FullRevalidationMarker(_))
        ));
        assert!(chain.undo_store.load_disconnect_marker()?.is_none());
        assert_eq!(durable_tip_height.load(Ordering::Acquire), 1);
        Ok((dir, chain, durable_tip_height, marker))
    }

    // RCV-14, RCV-15, SYNC-04
    #[test]
    fn maintenance_retries_interrupted_full_marker_retirement_without_height_advance() -> TestResult
    {
        let (dir, chain, durable_tip_height, marker) =
            chain_with_interrupted_full_marker_retirement()?;
        let publisher = chain
            .checkpoint_publisher
            .as_ref()
            .ok_or(TestError::Missing("checkpoint publisher"))?;
        assert!(publisher.full_marker_retirement_pending());
        repair_full_marker(&marker)?;
        assert!(super::maintenance_step(
            publisher,
            CHECKPOINT_PUBLICATION_CADENCE,
            &chain.shutdown_reader()
        ));
        assert!(!publisher.full_marker_retirement_pending());
        assert!(!marker.exists());
        assert!(chain.undo_store.load_disconnect_marker()?.is_none());
        assert_eq!(durable_tip_height.load(Ordering::Acquire), 0);
        let root = dir.path().join(CHECKPOINT_ROOT);
        let current = std::fs::read(root.join("CURRENT"))?;
        assert!(!super::maintenance_step(
            publisher,
            CHECKPOINT_PUBLICATION_CADENCE,
            &chain.shutdown_reader()
        ));
        assert_eq!(std::fs::read(root.join("CURRENT"))?, current);
        Ok(())
    }

    // RCV-14, RCV-15, SYNC-04
    #[test]
    fn maintenance_keeps_full_marker_retry_pending_when_the_clear_fails_again() -> TestResult {
        let (_dir, chain, durable_tip_height, marker) =
            chain_with_interrupted_full_marker_retirement()?;
        let publisher = chain
            .checkpoint_publisher
            .as_ref()
            .ok_or(TestError::Missing("checkpoint publisher"))?;
        assert!(super::maintenance_step(
            publisher,
            CHECKPOINT_PUBLICATION_CADENCE,
            &chain.shutdown_reader()
        ));
        assert!(publisher.full_marker_retirement_pending());
        assert!(marker.is_dir());
        assert!(chain.undo_store.load_disconnect_marker()?.is_none());
        assert_eq!(durable_tip_height.load(Ordering::Acquire), 1);
        repair_full_marker(&marker)?;
        assert!(super::maintenance_step(
            publisher,
            CHECKPOINT_PUBLICATION_CADENCE,
            &chain.shutdown_reader()
        ));
        assert!(!publisher.full_marker_retirement_pending());
        assert!(!marker.exists());
        assert_eq!(durable_tip_height.load(Ordering::Acquire), 0);
        Ok(())
    }

    // RCV-14, RCV-15, SYNC-04
    #[test]
    fn maintenance_does_not_republish_for_an_in_progress_full_revalidation_marker() -> TestResult {
        let dir = tempfile::tempdir()?;
        let network = Network::Regtest;
        let mut chain = crate::test_fixtures::handles(network, Arc::new(UtxoSet::new()));
        chain.block_body_store = Some(Arc::new(crate::test_support::MemoryBodies::default()));
        let genesis = network.genesis_block();
        chain.apply_block(&BlockImage::from_local(genesis.clone()))?;
        chain.configure_checkpointing(dir.path(), Arc::new(AtomicU32::new(0)))?;
        chain.publish_checkpoint()?;
        let marker = dir.path().join(FULL_REVALIDATION_MARKER);
        std::fs::write(&marker, b"required\n")?;
        let publisher = chain
            .checkpoint_publisher
            .as_ref()
            .ok_or(TestError::Missing("checkpoint publisher"))?;
        assert!(!publisher.full_marker_retirement_pending());
        let root = dir.path().join(CHECKPOINT_ROOT);
        let current = std::fs::read(root.join("CURRENT"))?;
        assert!(!super::maintenance_step(
            publisher,
            CHECKPOINT_PUBLICATION_CADENCE,
            &chain.shutdown_reader()
        ));
        assert!(marker.is_file());
        assert!(!publisher.full_marker_retirement_pending());
        assert_eq!(std::fs::read(root.join("CURRENT"))?, current);
        Ok(())
    }

    fn gated_publisher(
        base: &CheckpointPublisher,
        undo_store: Arc<dyn UndoStore>,
        dir: &std::path::Path,
    ) -> Result<CheckpointPublisher, std::io::Error> {
        Ok(CheckpointPublisher {
            admission: Arc::clone(&base.admission),
            undo_store,
            durable_head: Arc::clone(&base.durable_head),
            block_body_store: Arc::clone(&base.block_body_store),
            applied_tip: Arc::clone(&base.applied_tip),
            checkpoint_data_dir: cap_std::fs::Dir::open_ambient_dir(
                dir,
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
            retry_full_marker: AtomicBool::new(false),
            on_published: parking_lot::Mutex::new(base.on_published.lock().clone()),
        })
    }

    struct GatedUndoStore {
        inner: Arc<dyn UndoStore>,
        entered: crossbeam_channel::Sender<()>,
        release: crossbeam_channel::Receiver<()>,
        armed: AtomicBool,
        loads: AtomicUsize,
    }

    impl UndoStore for GatedUndoStore {
        fn persist_undo(
            &self,
            height: u32,
            hash: Hash256,
            record: &[u8],
        ) -> Result<(), StorageError> {
            self.inner.persist_undo(height, hash, record)
        }

        fn load_undo(&self, height: u32, hash: Hash256) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.load_undo(height, hash)
        }

        fn remove_archived(&self, height: u32, hash: Hash256) -> Result<(), StorageError> {
            self.inner.remove_archived(height, hash)
        }

        fn arm_disconnect(&self, height: u32, hash: Hash256) -> Result<(), StorageError> {
            self.inner.arm_disconnect(height, hash)
        }

        fn complete_disconnect(&self, height: u32, hash: Hash256) -> Result<(), StorageError> {
            self.inner.complete_disconnect(height, hash)
        }

        fn disarm_disconnect(&self) -> Result<(), StorageError> {
            self.inner.disarm_disconnect()
        }

        fn retire_disconnect_marker(&self) -> Result<(), StorageError> {
            self.inner.retire_disconnect_marker()
        }

        fn load_disconnect_marker(&self) -> Result<Option<DisconnectMarker>, StorageError> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            if self.armed.swap(false, Ordering::SeqCst) {
                let _ = self.entered.try_send(());
                let _ = self.release.recv();
            }
            self.inner.load_disconnect_marker()
        }
    }

    #[test]
    fn shutdown_requested_during_settle_skips_publication_and_keeps_current() -> TestResult {
        let dir = tempfile::tempdir()?;
        let network = Network::Regtest;
        let mut chain = crate::test_fixtures::handles(network, Arc::new(UtxoSet::new()));
        chain.block_body_store = Some(Arc::new(crate::test_support::MemoryBodies::default()));
        let genesis = network.genesis_block();
        chain.apply_block(&BlockImage::from_local(genesis.clone()))?;
        chain.configure_checkpointing(dir.path(), Arc::new(AtomicU32::new(0)))?;
        chain.publish_checkpoint()?;
        let child = mined_regtest_child_at(genesis.block_hash(), 1)?;
        chain.apply_block(&BlockImage::from_local(child.clone()))?;
        chain.disconnect_block(&child)?;
        let hash = Hash256::from(child.block_hash());
        chain.undo_store.arm_disconnect(1, hash)?;
        chain.undo_store.complete_disconnect(1, hash)?;
        let root = dir.path().join(CHECKPOINT_ROOT);
        let current = std::fs::read(root.join("CURRENT"))?;
        let base = chain
            .checkpoint_publisher
            .as_ref()
            .ok_or(TestError::Missing("checkpoint publisher"))?;
        let (entered_tx, entered_rx) = crossbeam_channel::bounded(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(1);
        let gate = Arc::new(GatedUndoStore {
            inner: Arc::clone(&base.undo_store),
            entered: entered_tx,
            release: release_rx,
            armed: AtomicBool::new(true),
            loads: AtomicUsize::new(0),
        });
        let gated = gated_publisher(base, gate.clone(), dir.path())?;
        let (done_tx, done_rx) = crossbeam_channel::bounded(1);
        let reader = chain.shutdown_reader();
        let worker = std::thread::spawn(move || {
            let outcome =
                super::maintenance_step(&gated, super::CHECKPOINT_PUBLICATION_CADENCE, &reader);
            let _ = done_tx.send(outcome);
        });
        entered_rx
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| TestError::Missing("settle did not start"))?;
        chain.request_shutdown();
        release_tx
            .send(())
            .map_err(|_| TestError::Missing("step exited before release"))?;
        done_rx
            .recv_timeout(Duration::from_secs(60))
            .map_err(|_| TestError::Missing("step did not return after release"))?;
        worker
            .join()
            .map_err(|_| TestError::WorkerPanicked("maintenance step panicked"))?;
        assert_eq!(
            gate.loads.load(Ordering::SeqCst),
            1,
            "publication must not run after shutdown"
        );
        assert_eq!(
            std::fs::read(root.join("CURRENT"))?,
            current,
            "CURRENT must not flip after shutdown"
        );
        assert_eq!(
            base.durable_tip_height.load(Ordering::Acquire),
            0,
            "no checkpoint height may advance after shutdown"
        );
        Ok(())
    }

    #[test]
    fn shutdown_request_returns_while_an_admitted_publication_finishes_and_refuses_later_ones()
    -> TestResult {
        let dir = tempfile::tempdir()?;
        let network = Network::Regtest;
        let mut chain = crate::test_fixtures::handles(network, Arc::new(UtxoSet::new()));
        chain.block_body_store = Some(Arc::new(crate::test_support::MemoryBodies::default()));
        let genesis = network.genesis_block();
        chain.apply_block(&BlockImage::from_local(genesis.clone()))?;
        chain.configure_checkpointing(dir.path(), Arc::new(AtomicU32::new(0)))?;
        let base = chain
            .checkpoint_publisher
            .as_ref()
            .ok_or(TestError::Missing("checkpoint publisher"))?;
        let (entered_tx, entered_rx) = crossbeam_channel::bounded(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(1);
        let gate = Arc::new(GatedUndoStore {
            inner: Arc::clone(&base.undo_store),
            entered: entered_tx,
            release: release_rx,
            armed: AtomicBool::new(true),
            loads: AtomicUsize::new(0),
        });
        let gated = Arc::new(gated_publisher(base, gate.clone(), dir.path())?);
        let publisher = Arc::clone(&gated);
        let publishing_reader = chain.shutdown_reader();
        let publishing =
            std::thread::spawn(move || publisher.publish_unless_shutdown(&publishing_reader));
        entered_rx
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| TestError::Missing("publication did not start"))?;
        let observer = chain.shutdown_reader();
        let (done_tx, done_rx) = crossbeam_channel::bounded::<()>(1);
        let (request_returned, triggered_during_publication) = std::thread::scope(|scope| {
            let request = scope.spawn(|| {
                chain.request_shutdown();
                let _ = done_tx.send(());
            });
            let request_returned = done_rx.recv_timeout(Duration::from_secs(10)).is_ok();
            let triggered_during_publication = observer.is_triggered();
            let _ = release_tx.send(());
            let _ = request.join();
            (request_returned, triggered_during_publication)
        });
        assert!(
            request_returned,
            "shutdown request must not wait for an admitted publication's I/O"
        );
        assert!(
            triggered_during_publication,
            "shutdown must be observed while an admitted publication is in flight"
        );
        let first = publishing
            .join()
            .map_err(|_| TestError::WorkerPanicked("publication panicked"))??;
        assert!(matches!(first, CheckpointWrite::Published { .. }));
        assert!(observer.is_triggered());
        let root = dir.path().join(CHECKPOINT_ROOT);
        let current = std::fs::read(root.join("CURRENT"))?;
        let refused = gated.publish_unless_shutdown(&observer);
        assert!(
            matches!(refused, Err(CheckpointError::ShutdownRequested)),
            "expected a shutdown refusal, got {refused:?}"
        );
        assert_eq!(
            gate.loads.load(Ordering::SeqCst),
            1,
            "a publication after shutdown must not start"
        );
        assert_eq!(
            std::fs::read(root.join("CURRENT"))?,
            current,
            "CURRENT must not flip after shutdown"
        );
        Ok(())
    }
}
