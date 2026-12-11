use crate::NodeConfig;
use crate::config::ConfigError;
use crate::run::RunError;
#[cfg(any(test, feature = "test-seam"))]
use bitcoin_rs_chain::chain::TipSnapshot;
use bitcoin_rs_chain::events::ChainEventPublisher;
#[cfg(test)]
pub(crate) use bitcoin_rs_chain::recovery::ResumeSource;
use bitcoin_rs_index::runtime::DEFAULT_BATCH_LIMITS;
use bitcoin_rs_index::runtime::OpenDerivedIndex;
use bitcoin_rs_index::runtime::open_derived_index_store_with_scratch;
#[cfg(any(test, feature = "test-seam"))]
use bitcoin_rs_mempool::Mempool;
use bitcoin_rs_storage::KvStore;
use bitcoin_rs_storage::block_body::BlockBodySource;
use bitcoin_rs_wire::context::PruneService;
use crossbeam_channel::Receiver;
use crossbeam_channel::Sender;
use parking_lot::Mutex;
#[cfg(any(test, feature = "test-seam"))]
use parking_lot::RwLock;
use std::path::Path;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use storage::NodeStorage;
use storage::StoredBlockBodySource;

#[cfg(feature = "pool")]
pub(crate) fn lock_pool_directory(
    path: &std::path::Path,
) -> core::result::Result<bitcoin_rs_storage::StoreGuard, DataDirLockError> {
    Ok(Arc::new(
        bitcoin_rs_storage::data_dir_lock::DataDirLock::acquire(path)?,
    ))
}
mod index;
pub(crate) mod open;
mod storage;

pub use bitcoin_rs_storage::data_dir_lock::DataDirLockError;
pub use index::IndexWorkerError;
pub(crate) use storage::PruneWorkerError;

struct IndexChainCursorSource(Arc<ChainEventPublisher>);

impl bitcoin_rs_index::reconcile::ChainCursorSource for IndexChainCursorSource {
    fn cursor(&self) -> bitcoin_rs_index::reconcile::ConsumerCursor {
        let snapshot = self.0.snapshot();
        bitcoin_rs_index::reconcile::ConsumerCursor {
            epoch: snapshot.epoch,
            sequence: snapshot.sequence,
            height: snapshot.tip_height,
            hash: snapshot.tip_hash,
        }
    }
}

pub(crate) const P2P_OUTBOUND_FULL_RELAY_SLOTS: usize = 8;

pub(crate) const P2P_OUTBOUND_BLOCK_RELAY_SLOTS: usize = 2;

pub(crate) const INBOUND_BLOCK_CHANNEL_LIMIT: usize = 512;
pub(crate) const TXINDEX_NAMESPACE: &str = "txindex";

pub(crate) const INBOUND_TX_CHANNEL_LIMIT: usize = 1_024;

pub(crate) const PACKAGE_INGRESS_MAX_BYTES: u64 =
    1_024 * bitcoin_rs_mempool::standardness::MAX_PACKAGE_WEIGHT;

mod bounds_assert {
    use super::*;
    const _: () = assert!(PACKAGE_INGRESS_MAX_BYTES == 413_696_000);
    const _: () = assert!(INBOUND_TX_CHANNEL_LIMIT == 1_024);
}

pub struct NodeState {
    config: NodeConfig,
    #[cfg(test)]
    resume_source: ResumeSource,
    storage: NodeStorage,
    derived_index: index::DerivedIndexHost,
    prune_service: Option<Arc<dyn PruneService>>,
    prune_trigger: Option<Arc<storage::AutomaticPruneTrigger>>,
    mempool_gateway: Arc<bitcoin_rs_mempool::MempoolGateway>,
    p2p: Arc<bitcoin_rs_p2p::P2pService>,
    inbound_tx_tx: Sender<crate::p2p::tx_policy::ingress::InboundBody>,
    inbound_tx_rx: Mutex<Option<Receiver<crate::p2p::tx_policy::ingress::InboundBody>>>,
    package_capacity: crate::p2p::tx_policy::ingress::PackageCapacity,
    pub tx_policy: Arc<crate::p2p::tx_policy::NodeTxPolicy>,
    transition: bitcoin_rs_chain::chain::TransitionDomain,
    chainstate: Arc<bitcoin_rs_chain::Chainstate>,
    followers: crate::chain_effects::ChainFollowers,
    sync: Arc<crate::p2p::sync::BlockSync>,
    recovery_reporter: Arc<storage::RecoveryReporter>,
    pub(crate) snapshots: Arc<crate::snapshot::SnapshotControl>,
    block_announce_rx: Mutex<Option<crate::p2p::block_announce::BlockAnnounceReceiver>>,
    shutdown: Arc<bitcoin_rs_consensus::latch::LatchWriter>,
    _p2p_shutdown_guard: bitcoin_rs_consensus::latch::HookGuard,
    mining_block_memory: Arc<bitcoin_rs_p2p::inbound::block_memory::BlockMemory>,
    block_memory: Arc<bitcoin_rs_p2p::inbound::block_memory::BlockMemory>,
    budget: Arc<crate::budget::NodeBudget>,
}

impl Drop for NodeState {
    fn drop(&mut self) {
        self.shutdown.trigger();
        self.sync.close_epoch_now("node state dropped");
        if let Err(error) = self
            .derived_index
            .shutdown(core::time::Duration::from_secs(5))
        {
            tracing::warn!(%error, "failed to shut down derived index during node state drop");
        }
        self.chainstate.fail_closed_for_recovery();
        let prune_timed_out = match self
            .shutdown_prune_worker(std::time::Instant::now() + core::time::Duration::from_secs(5))
        {
            Ok(()) => false,
            Err(error) => {
                log::warn!("failed to join automatic prune worker during node state drop: {error}");
                matches!(error, PruneWorkerError::JoinTimeout)
            }
        };
        let _admission = (!prune_timed_out).then(|| self.chainstate.close());
        self.p2p.shutdown();
        if let Err(error) = self
            .p2p
            .join(std::time::Instant::now() + core::time::Duration::from_secs(5))
        {
            tracing::warn!(%error, "failed to join p2p workers during node state drop");
        }
        self.storage.retention().shutdown();
    }
}

impl NodeState {
    #[must_use]
    pub const fn config(&self) -> &NodeConfig {
        &self.config
    }

    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.config.data_dir
    }

    #[must_use]
    pub fn block_memory(&self) -> Arc<bitcoin_rs_p2p::inbound::block_memory::BlockMemory> {
        Arc::clone(&self.block_memory)
    }

    pub(crate) fn mining_block_memory(
        &self,
    ) -> Arc<bitcoin_rs_p2p::inbound::block_memory::BlockMemory> {
        Arc::clone(&self.mining_block_memory)
    }

    pub(crate) fn staged_image_headroom(&self) -> u64 {
        self.budget
            .available(bitcoin_rs_storage::budget::BudgetOwner::StagedImages)
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[doc(hidden)]
    #[must_use]
    pub fn budget(&self) -> Arc<crate::budget::NodeBudget> {
        Arc::clone(&self.budget)
    }
    #[cfg(test)]
    pub(crate) const fn resume_source(&self) -> ResumeSource {
        self.resume_source
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub const fn storage_kind(&self) -> &'static str {
        self.storage.kind()
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[doc(hidden)]
    #[must_use]
    pub fn undo_store(&self) -> Arc<dyn bitcoin_rs_chain::UndoStore> {
        self.storage.undo_store()
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[doc(hidden)]
    #[must_use]
    pub fn durable_head(&self) -> Arc<dyn bitcoin_rs_storage::DurableHeadStore> {
        self.storage.durable_head()
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[doc(hidden)]
    #[must_use]
    pub fn coins(&self) -> Arc<bitcoin_rs_storage::CoinStore> {
        self.storage.coins()
    }

    #[must_use]
    pub fn prune_service(&self) -> Option<Arc<dyn PruneService>> {
        self.prune_service.as_ref().map(Arc::clone)
    }

    #[must_use]
    pub(crate) fn zmq_publisher(&self) -> Arc<dyn crate::ZmqPublisher> {
        self.followers.zmq_publisher()
    }

    #[must_use]
    pub fn mempool_reader(&self) -> bitcoin_rs_mempool::MempoolReader {
        self.mempool_gateway.reader()
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub fn mempool(&self) -> Arc<RwLock<Mempool>> {
        Arc::clone(self.mempool_gateway.pool())
    }

    #[must_use]
    pub fn mempool_gateway(&self) -> Arc<bitcoin_rs_mempool::MempoolGateway> {
        Arc::clone(&self.mempool_gateway)
    }

    #[must_use]
    pub(crate) fn mining_generation_signal(&self) -> Arc<crate::mining::MiningGenerationSignal> {
        Arc::clone(self.followers.mining())
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn attach_mining_coordinator(&self, coordinator: &Arc<crate::MiningCoordinator>) {
        let signal = self.mining_generation_signal();
        let control: Arc<dyn bitcoin_rs_wire::mining::MiningControl> = coordinator.clone();
        signal.attach(&control);
        let wake: Arc<dyn bitcoin_rs_wire::mining::MempoolSequenceWake> = coordinator.clone();
        signal.attach_sequence_wake(&wake);
    }

    #[must_use]
    pub fn block_log_reader(&self) -> bitcoin_rs_index::BlockLogReader {
        self.followers.block_log_reader()
    }

    pub(crate) fn block_body_source(
        &self,
    ) -> core::result::Result<Arc<dyn BlockBodySource>, RunError> {
        let store = self
            .chainstate
            .block_body_store_handle()
            .ok_or(RunError::NoBlockBodyStore)?;
        Ok(Arc::new(StoredBlockBodySource::new(store)))
    }

    #[must_use]
    pub fn p2p(&self) -> Arc<bitcoin_rs_p2p::P2pService> {
        Arc::clone(&self.p2p)
    }

    #[must_use]
    pub fn peer_table(&self) -> Arc<bitcoin_rs_p2p::PeerTable> {
        self.p2p.table()
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn inbound_blocks_sender(&self) -> Sender<bitcoin_rs_p2p::InboundBlock> {
        self.p2p.inbound_blocks_sender()
    }

    #[must_use]
    pub(crate) fn recovery_reporter(&self) -> Arc<storage::RecoveryReporter> {
        Arc::clone(&self.recovery_reporter)
    }

    pub fn inbound_tx_sender(&self) -> Sender<crate::p2p::tx_policy::ingress::InboundBody> {
        self.inbound_tx_tx.clone()
    }

    #[must_use]
    pub fn take_inbound_tx_receiver(
        &self,
    ) -> Option<Receiver<crate::p2p::tx_policy::ingress::InboundBody>> {
        self.inbound_tx_rx.lock().take()
    }

    #[must_use]
    pub fn package_capacity(&self) -> crate::p2p::tx_policy::ingress::PackageCapacity {
        self.package_capacity.clone()
    }

    #[must_use]
    pub fn take_block_announce_receiver(
        &self,
    ) -> Option<crate::p2p::block_announce::BlockAnnounceReceiver> {
        self.block_announce_rx.lock().take()
    }

    #[must_use]
    pub fn sync(&self) -> Arc<crate::p2p::sync::BlockSync> {
        Arc::clone(&self.sync)
    }

    #[must_use]
    pub(crate) fn ibd(&self) -> Arc<bitcoin_rs_chain::chain::InitialBlockDownload> {
        self.chainstate.ibd_latch()
    }

    #[must_use]
    pub fn shutdown_reader(&self) -> bitcoin_rs_consensus::latch::LatchReader {
        self.shutdown.reader()
    }

    #[must_use]
    pub fn shutdown_writer(&self) -> Arc<bitcoin_rs_consensus::latch::LatchWriter> {
        Arc::clone(&self.shutdown)
    }

    pub fn request_shutdown(&self) {
        self.shutdown.trigger();
        self.chainstate.request_shutdown();
    }

    pub(crate) fn shutdown_prune_worker(
        &self,
        deadline: std::time::Instant,
    ) -> Result<(), PruneWorkerError> {
        match &self.prune_trigger {
            Some(trigger) => trigger.close_and_join(deadline),
            None => Ok(()),
        }
    }

    #[cfg(all(test, feature = "pool"))]
    pub(crate) fn install_prune_trigger_for_test(
        &mut self,
        service: &Arc<dyn PruneService>,
    ) -> std::io::Result<()> {
        let trigger = Arc::new(storage::AutomaticPruneTrigger::spawn(Arc::downgrade(
            service,
        ))?);
        trigger.request();
        self.prune_trigger = Some(trigger);
        Ok(())
    }

    #[must_use]
    pub fn chainstate(&self) -> Arc<bitcoin_rs_chain::Chainstate> {
        Arc::clone(&self.chainstate)
    }

    #[must_use]
    pub fn stable_read(&self) -> bitcoin_rs_chain::chain::StableRead {
        self.transition.stable_read()
    }

    #[must_use]
    pub fn chain_followers(&self) -> crate::chain_effects::ChainFollowers {
        self.followers.clone()
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn apply_block(
        &self,
        payload: &bitcoin_rs_consensus::primitives::BlockImage,
    ) -> core::result::Result<TipSnapshot, crate::chain_effects::ConnectMutationError> {
        let outcome = self.followers.apply_connect(&self.chainstate, payload)?;
        Ok(outcome.tip)
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[doc(hidden)]
    #[must_use]
    pub fn window_len(&self, serialized_sizes: &mut dyn Iterator<Item = usize>) -> usize {
        bitcoin_rs_chain::window_len_within(serialized_sizes, self.budget.script_batch_limits())
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[doc(hidden)]
    pub fn apply_window(
        &self,
        payloads: &[&bitcoin_rs_consensus::primitives::BlockImage],
    ) -> core::result::Result<usize, crate::sync::WindowStop> {
        self.sync.chain.connect_and_close_epoch(payloads)
    }

    pub fn publish_checkpoint(
        &self,
    ) -> core::result::Result<Option<u64>, bitcoin_rs_chain::CheckpointError> {
        self.chainstate.publish_checkpoint()
    }

    pub fn start_chainstate_maintenance(
        &self,
    ) -> core::result::Result<std::thread::JoinHandle<()>, bitcoin_rs_chain::MaintenanceError> {
        self.chainstate.start_maintenance()
    }

    #[must_use]
    pub fn derived_index_query(
        &self,
    ) -> Option<Arc<dyn bitcoin_rs_wire::context::DerivedIndexQuery>> {
        if !self.config.indexes.txindex {
            return None;
        }
        self.esplora_derived_index_query()
    }

    #[must_use]
    pub(crate) fn esplora_derived_index_query(
        &self,
    ) -> Option<Arc<dyn bitcoin_rs_wire::context::DerivedIndexQuery>> {
        self.derived_index.adapter().map(|adapter| {
            let q: Arc<dyn bitcoin_rs_wire::context::DerivedIndexQuery> = adapter.clone();
            q
        })
    }

    pub(crate) fn historical_index_adapter(
        &self,
    ) -> Option<Arc<bitcoin_rs_index::runtime::DerivedIndexQueryAdapter>> {
        self.derived_index.adapter().cloned()
    }

    #[must_use]
    pub fn compact_filter_query(&self) -> Option<Arc<dyn bitcoin_rs_index::CompactFilterQuery>> {
        if !self.config.indexes.blockfilterindex {
            return None;
        }
        self.derived_index.adapter().map(|adapter| {
            let query: Arc<dyn bitcoin_rs_index::CompactFilterQuery> = adapter.clone();
            query
        })
    }

    #[must_use]
    pub fn script_index_query(
        &self,
    ) -> Option<Arc<dyn bitcoin_rs_wire::context::ScriptIndexQuery>> {
        if !self.config.indexes.script_index.is_enabled() {
            return None;
        }
        self.derived_index.adapter().map(|adapter| {
            let q: Arc<dyn bitcoin_rs_wire::context::ScriptIndexQuery> = adapter.clone();
            q
        })
    }

    pub fn start_index_workers(&mut self) -> core::result::Result<(), IndexWorkerError> {
        let history = self.storage.bounded_history();
        self.derived_index.start(&self.chainstate, history)
    }

    #[must_use]
    pub fn derived_index_status(&self) -> Arc<dyn bitcoin_rs_index::DerivedIndexCapabilitySource> {
        self.derived_index.status()
    }

    pub(crate) fn readiness(&self) -> Readiness {
        use bitcoin_rs_index::IndexCapability::{ScriptHistory, ScriptLive, TxLookup};
        let configured = derived_index_capabilities(&self.config);
        let required: bitcoin_rs_index::IndexCapabilities = [TxLookup, ScriptHistory, ScriptLive]
            .into_iter()
            .filter(|capability| configured.contains(*capability))
            .collect();
        Readiness {
            chain: Arc::clone(&self.chainstate),
            index: (!required.is_empty())
                .then(|| self.derived_index.readiness_projection(required)),
        }
    }

    pub(crate) fn bounded_index_shutdown(
        &mut self,
        deadline: Duration,
    ) -> core::result::Result<(), IndexWorkerError> {
        self.derived_index.shutdown(deadline)
    }

    #[cfg(test)]
    pub(crate) fn index_worker_joined(&self) -> Arc<AtomicBool> {
        self.derived_index.worker_joined()
    }
}

fn derived_index_capabilities(config: &NodeConfig) -> bitcoin_rs_index::IndexCapabilities {
    config
        .indexes
        .script_index
        .enabled_capabilities(config.indexes.txindex)
        .with_compact_filters(config.indexes.blockfilterindex)
}

pub(crate) struct Readiness {
    chain: Arc<bitcoin_rs_chain::Chainstate>,
    index: Option<bitcoin_rs_index::runtime::DerivedIndexCapability>,
}

impl Readiness {
    pub(crate) fn is_ready(&self) -> bool {
        ready_at_target(&self.chain, |height, hash| {
            self.index
                .as_ref()
                .is_none_or(|index| index.ready_at(height, hash))
        })
    }
}

fn ready_at_target(
    chain: &bitcoin_rs_chain::Chainstate,
    index_ready: impl FnOnce(u32, bitcoin_rs_consensus::primitives::Hash256) -> bool,
) -> bool {
    let Some(head) = chain.ready_head() else {
        return false;
    };
    index_ready(head.height, head.tip) && chain.ready_head() == Some(head)
}

fn build_derived_index_open_spec(
    config: &NodeConfig,
    cache: crate::storage_backend::EngineCache,
    epoch: u64,
    guard: &bitcoin_rs_storage::StoreGuard,
    budget: &Arc<crate::budget::NodeBudget>,
) -> core::result::Result<Option<bitcoin_rs_index::runtime::DerivedIndexOpenSpec>, ConfigError> {
    let enabled = derived_index_capabilities(config);
    if enabled.is_empty() {
        return Ok(None);
    }
    if config.storage.prune_target_mb > 0 {
        return Err(ConfigError::PruneWithIndexes);
    }
    let canonical_data_root = config
        .data_dir
        .canonicalize()
        .unwrap_or_else(|_| config.data_dir.clone());
    let backend = config.storage.backend;
    let build_charge = bitcoin_rs_storage::budget::ChargeHandle::new(
        budget.clone(),
        bitcoin_rs_storage::budget::BudgetOwner::IndexBuilder,
    );
    let guard = Arc::clone(guard);
    let seal_scratch = config.data_dir.join("seal-scratch");
    Ok(Some(bitcoin_rs_index::runtime::DerivedIndexOpenSpec {
        scripthash_limit: config.indexes.scripthash_limit,
        data_dir: config.data_dir.clone(),
        namespace: TXINDEX_NAMESPACE,
        storage_backend: config.storage.backend,
        epoch,
        enabled,
        rollback_rebuild_cutover: bitcoin_rs_index::runtime::DEFAULT_ROLLBACK_REBUILD_CUTOVER,
        canonical_data_root,
        open_store: Arc::new(move |dir| {
            crate::storage_backend::open_generic(
                TXINDEX_NAMESPACE,
                backend,
                dir,
                cache.clone(),
                &guard,
                DerivedIndexComposer {
                    epoch,
                    seal_scratch: seal_scratch.clone(),
                    build_charge: build_charge.clone(),
                },
            )
        }),
        bundle: index_bundle_directive(config)?,
        facts_rx: None,
        facts_charge: None,
        query_charge: Some(bitcoin_rs_storage::budget::ChargeHandle::new(
            budget.clone(),
            bitcoin_rs_storage::budget::BudgetOwner::QueryViews,
        )),
        facts_gap: None,
        cpu: None,
    }))
}

fn index_bundle_directive(
    config: &NodeConfig,
) -> core::result::Result<bitcoin_rs_index::portable::IndexBundleDirective, ConfigError> {
    use bitcoin_rs_index::portable::{IndexBundleDirective, IndexBundleRequest};
    let request = |dir: &std::path::PathBuf| IndexBundleRequest {
        dir: dir.clone(),
        network: config.network,
    };
    match (&config.indexes.bundle_import, &config.indexes.bundle_export) {
        (None, None) => Ok(IndexBundleDirective::None),
        (Some(dir), None) => Ok(IndexBundleDirective::Restore(request(dir))),
        (None, Some(dir)) => Ok(IndexBundleDirective::Export(request(dir))),
        (Some(_), Some(_)) => Err(ConfigError::IndexBundleImportExportExclusive),
    }
}

struct DerivedIndexComposer {
    epoch: u64,
    seal_scratch: std::path::PathBuf,
    build_charge: bitcoin_rs_storage::budget::ChargeHandle,
}

impl crate::storage_backend::StoreConsumer for DerivedIndexComposer {
    type Output = OpenDerivedIndex;
    type Error = bitcoin_rs_index::runtime::DerivedIndexWorkerError;

    fn consume<S>(self, store: Arc<S>) -> Result<Self::Output, Self::Error>
    where
        S: KvStore,
    {
        let batch_limits = DEFAULT_BATCH_LIMITS;
        open_derived_index_store_with_scratch(store, batch_limits, self.epoch, self.seal_scratch)
            .map(|opened| opened.with_build_charge(self.build_charge))
    }
}

struct TxIndexSpawn {
    spec: bitcoin_rs_index::runtime::DerivedIndexOpenSpec,
    generation: bitcoin_rs_index::runtime::Generation,
    body_source: Arc<dyn BlockBodySource>,
    wake_rx: Receiver<()>,
    recovery_reporter: Arc<storage::RecoveryReporter>,
}

#[cfg(test)]
mod tests {
    mod checkpoint {
        use super::*;
        use crate::test_support::TestError;
        use sonic_rs::JsonValueTrait as _;

        use bitcoin_rs_consensus::primitives::BlockImage;

        #[test]
        fn node_datadir_gate_holds_spawned_checkpoint_publication_until_release()
        -> Result<(), TestError> {
            use std::time::Duration;

            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            let data_dir = config.data_dir.clone();
            let state = NodeState::open(config, None)?;
            let genesis = crate::Network::Regtest.genesis_block();
            let child = bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at(
                genesis.block_hash(),
                1,
            )?;
            let genesis_hash = state.config().network.genesis_block_hash().to_string_be();
            state.apply_block(&BlockImage::from_local(genesis))?;
            let _ = state.publish_checkpoint()?;
            let child_hash = child.block_hash().0.to_string_be();
            state.apply_block(&BlockImage::from_local(child))?;
            let durable_witness = || -> Result<_, TestError> {
                bitcoin_rs_storage::recovery_evidence::read_witness(&data_dir, &genesis_hash)?
                    .ok_or(TestError::Missing("published checkpoint witness"))
            };
            let (published_tx, published_rx) = crossbeam_channel::bounded(1);
            state.chainstate().set_checkpoint_published_hook(move || {
                let _ = published_tx.try_send(());
            });
            let mut gate =
                bitcoin_rs_consensus::test_gate::arm_in("chain::checkpoint::publish", &data_dir);
            let worker = state
                .start_chainstate_maintenance()
                .map_err(std::io::Error::other)?;
            let result = (|| -> Result<_, TestError> {
                gate.wait_reached(Duration::from_secs(30))
                    .map_err(std::io::Error::other)?;
                let paused = durable_witness()?;
                gate.release();
                published_rx.recv_timeout(Duration::from_secs(30))?;
                Ok((paused, durable_witness()?))
            })();
            drop(gate);
            state.request_shutdown();
            worker.join().map_err(|_| TestError::ThreadPanicked)?;
            let (paused, witness) = result?;
            assert_eq!(
                (paused.height, paused.block_hash),
                (0, genesis_hash),
                "background maintenance cannot publish the child checkpoint before release"
            );
            assert_eq!((witness.height, witness.block_hash), (1, child_hash));
            Ok(())
        }

        #[test]
        fn the_chain_transaction_count_survives_a_checkpoint_restart() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();

            let expected = {
                let state = NodeState::open(config.clone(), None)?;
                assert_eq!(
                    applied_chain_tx_count(&state),
                    bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
                    "a node that has applied nothing cannot know the count"
                );

                let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
                let genesis_tx_count = u64::try_from(genesis.txs.len())?;
                let _tip = state.apply_block(&BlockImage::from_local(genesis))?;
                let counted = applied_chain_tx_count(&state);
                assert_eq!(
                    counted,
                    bitcoin_rs_chain::chain::ChainTxCount::established(genesis_tx_count),
                    "genesis establishes the count"
                );

                assert!(state.publish_checkpoint()?.is_some());
                counted
            };

            let resumed = NodeState::open(config, None)?;
            assert_eq!(resumed.resume_source(), ResumeSource::Checkpoint);
            assert!(
                resumed.block_log_reader().read().is_empty(),
                "the record log really does start empty; the count cannot come from it"
            );
            assert_eq!(applied_chain_tx_count(&resumed), expected);
            Ok(())
        }

        #[test]
        fn clean_checkpoint_reopens_and_applies_the_next_block() -> Result<(), TestError> {
            fn stable_hash(
                view: &bitcoin_rs_storage::utxo::UtxoSetView<'_>,
            ) -> Result<
                bitcoin_rs_consensus::primitives::Hash256,
                bitcoin_rs_storage::utxo::UtxoError,
            > {
                view.hash_serialized_3()
            }
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir.clone();
            config.p2p.listen.clear();
            let state = NodeState::open(config, None)?;
            let genesis = BlockImage::from_local(
                bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
            );
            let genesis_tip = state.apply_block(&genesis)?;
            let expected_utxo_hash = state
                .chainstate()
                .utxo_reader()
                .with_stable_view(stable_hash)??;
            let expected_stats = state.chainstate().coin_stats_handle().snapshot();
            assert!(state.publish_checkpoint()?.is_some());
            drop(state);

            let mut reopen_config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            reopen_config.data_dir = data_dir.clone();
            reopen_config.p2p.listen.clear();
            let resumed = NodeState::open(reopen_config.clone(), None)?;
            assert_eq!(resumed.resume_source(), ResumeSource::Checkpoint);
            let applied = resumed
                .chainstate()
                .applied_tip_snapshot()
                .ok_or_else(|| std::io::Error::other("checkpoint did not publish applied tip"))?;
            assert_eq!(applied.height, genesis_tip.height);
            assert_eq!(applied.hash, genesis_tip.hash);
            assert_eq!(
                resumed.chainstate().header_tip().as_deref(),
                Some(applied.as_ref())
            );
            assert_eq!(
                resumed
                    .chainstate()
                    .utxo_reader()
                    .with_stable_view(stable_hash)??,
                expected_utxo_hash
            );
            assert_eq!(
                resumed.chainstate().coin_stats_handle().snapshot(),
                expected_stats
            );
            assert!(resumed.block_log_reader().read().is_empty());
            assert!(resumed.mempool().read().is_empty());

            let next = BlockImage::from_local(regtest_fixture::mined_regtest_child_at(
                genesis.block_hash(),
                1,
            )?);
            let next_tip = resumed.apply_block(&next)?;
            assert_eq!(next_tip.height, 1);
            assert_eq!(
                next_tip.hash.to_le_bytes(),
                next.block_hash().0.to_le_bytes()
            );
            let listener_after_apply = resumed.chainstate().coin_stats_handle().snapshot();
            let mut rescanned = resumed
                .chainstate()
                .utxo_reader()
                .with_stable_view(|view| {
                    bitcoin_rs_storage::utxo::stats::scan_coin_stats(view, next_tip.height, true)
                })??;
            rescanned.tx_count = listener_after_apply.tx_count;
            assert_eq!(
                listener_after_apply.total_amount, rescanned.total_amount,
                "checkpoint resume must keep rolling CoinStats attached to UTXO commits"
            );
            let _ = resumed.publish_checkpoint()?;

            let root = data_dir.join("chainstate-checkpoints");
            let current: sonic_rs::Value =
                sonic_rs::from_slice(&std::fs::read(root.join("CURRENT"))?)?;
            let directory = current
                .get("directory")
                .and_then(|value| value.as_str())
                .ok_or_else(|| std::io::Error::other("CURRENT has no generation directory"))?;
            let manifest_bytes = std::fs::read(root.join(directory).join("manifest-v1.json"))?;
            let manifest: sonic_rs::Value = sonic_rs::from_slice(&manifest_bytes)?;
            assert!(manifest.get("utxo").is_none_or(|v| v.is_null()));
            let inspection_dir = tempfile::tempdir()?;
            for entry in std::fs::read_dir(root.join(directory).join("chainstate"))? {
                let entry = entry?;
                std::fs::copy(entry.path(), inspection_dir.path().join(entry.file_name()))?;
            }
            let image = bitcoin_rs_storage::open_checkpoint_store(inspection_dir.path())?;
            let image_coins = image
                .iter_prefix(bitcoin_rs_storage::ColumnFamily::Coins, &[])?
                .collect::<Result<Vec<_>, _>>()?;
            drop(image);
            let committed_coins = resumed
                .chainstate()
                .coins()
                .scan_snapshot()?
                .iter_prefix(bitcoin_rs_storage::ColumnFamily::Coins, &[])?
                .collect::<Result<Vec<_>, _>>()?;
            assert!(
                !committed_coins.is_empty(),
                "the committed set must hold the next block's coinbase"
            );
            assert_eq!(
                image_coins, committed_coins,
                "the checkpoint generation must carry exactly the committed coin rows"
            );
            drop(resumed);

            let resumed_again = NodeState::open(reopen_config, None)?;
            assert_eq!(resumed_again.resume_source(), ResumeSource::Checkpoint);
            assert_eq!(
                resumed_again.chainstate().coin_stats_handle().snapshot(),
                rescanned
            );
            Ok(())
        }

        #[test]
        fn clean_checkpoint_lifecycle_is_backend_neutral() -> Result<(), TestError> {
            let backends: Vec<&str> = vec!["rocksdb"];

            for backend in backends {
                let dir = tempfile::tempdir()?;
                let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
                config.data_dir = dir.path().join(backend);
                config.storage.backend = match backend {
                    "rocksdb" => bitcoin_rs_storage::StorageBackend::RocksDb,
                    _ => {
                        return Err(TestError::ExpectationFailed(
                            "a compiled-in storage backend",
                        ));
                    }
                };
                config.p2p.listen.clear();
                let genesis = BlockImage::from_local(
                    bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
                );
                let state = NodeState::open(config.clone(), None)?;
                state.apply_block(&genesis)?;
                let _ = state.publish_checkpoint()?;
                drop(state);

                let resumed = NodeState::open(config, None)?;
                assert_eq!(resumed.resume_source(), ResumeSource::Checkpoint);
                resumed.apply_block(&BlockImage::from_local(
                    regtest_fixture::mined_regtest_child_at(genesis.block_hash(), 1)?,
                ))?;
            }
            Ok(())
        }

        #[test]
        fn durable_head_replay_restores_state_above_checkpoint() -> Result<(), TestError> {
            fn stable_hash(
                view: &bitcoin_rs_storage::utxo::UtxoSetView<'_>,
            ) -> Result<
                bitcoin_rs_consensus::primitives::Hash256,
                bitcoin_rs_storage::utxo::UtxoError,
            > {
                view.hash_serialized_3()
            }

            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("checkpoint-resume");
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir;
            config.p2p.listen.clear();

            let genesis = BlockImage::from_local(
                bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
            );
            let first = NodeState::open(config.clone(), None)?;
            first.apply_block(&genesis)?;
            let _ = first.publish_checkpoint()?;
            drop(first);

            let base = NodeState::open(config.clone(), None)?;
            assert_eq!(base.resume_source(), ResumeSource::Checkpoint);
            let child = regtest_fixture::mined_regtest_child_at(genesis.block_hash(), 1)?;
            let expected_tip = base.apply_block(&BlockImage::from_local(child))?;
            let expected_utxo = base
                .chainstate()
                .utxo_handle()
                .with_stable_view(stable_hash)?;
            let expected_stats = base.chainstate().coin_stats_handle().snapshot();
            let expected_tx_count = expected_tip.chain_tx_count;
            drop(base);

            let resumed = NodeState::open(config, None)?;
            assert_eq!(resumed.resume_source(), ResumeSource::Checkpoint);
            let resumed_tip = resumed
                .chainstate()
                .applied_tip_snapshot()
                .ok_or_else(|| std::io::Error::other("checkpoint replay did not publish a tip"))?;
            assert_eq!(resumed_tip.as_ref(), &expected_tip);
            assert_eq!(
                resumed
                    .chainstate()
                    .utxo_handle()
                    .with_stable_view(stable_hash)?,
                expected_utxo
            );
            assert_eq!(
                resumed.chainstate().coin_stats_handle().snapshot(),
                expected_stats
            );
            assert_eq!(resumed_tip.chain_tx_count, expected_tx_count);
            Ok(())
        }

        // RCV-19
        #[test]
        fn durable_head_replay_scans_coins_when_the_stats_row_is_absent() -> Result<(), TestError> {
            use bitcoin_rs_consensus::primitives::{Amount, OutPoint, Script, TxOut, Txid};
            use bitcoin_rs_storage::utxo::contract::{
                BlockChanges, UtxoAdd, populate_block_changes,
            };

            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("checkpoint-resume-without-stats-row");
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir;
            config.p2p.listen.clear();

            let genesis = BlockImage::from_local(
                bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
            );
            let first = NodeState::open(config.clone(), None)?;
            first.apply_block(&genesis)?;
            let _ = first.publish_checkpoint()?;
            drop(first);

            let child = regtest_fixture::mined_regtest_child_at(genesis.block_hash(), 1)?;
            let funded_outputs = [7_500, 1_250].map(|sats| TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: Script::from_bytes(vec![0x51]),
            });
            let expected_outputs: Vec<u64> = child
                .txs
                .iter()
                .flat_map(|tx| &tx.outputs)
                .chain(&funded_outputs)
                .map(|output| output.value.to_sat())
                .collect();
            let expected_amount = expected_outputs.iter().sum::<u64>();
            let expected_count = u64::try_from(expected_outputs.len())?;

            let base = NodeState::open(config.clone(), None)?;
            assert_eq!(base.resume_source(), ResumeSource::Checkpoint);
            let expected_tip = base.apply_block(&BlockImage::from_local(child))?;
            let head = base
                .durable_head()
                .load()?
                .ok_or_else(|| std::io::Error::other("applied block published no durable head"))?;
            let funded_txid = Txid::from(Hash256::from_le_bytes(&[0xA5; 32]));
            let mut funded = BlockChanges::with_capacity(funded_outputs.len(), 0);
            for (vout, txout) in funded_outputs.iter().enumerate() {
                funded.add(UtxoAdd::new(
                    OutPoint::new(funded_txid, u32::try_from(vout)?),
                    txout.clone(),
                    false,
                    expected_tip.height,
                ));
            }
            assert!(
                base.coins().committed_stats(&head)?.is_some(),
                "an applied head publishes its coin statistics row"
            );
            populate_block_changes(&base.coins(), &funded)?;
            assert!(
                base.coins().committed_stats(&head)?.is_none(),
                "a fixture coin write removes the derived coin statistics row"
            );
            drop(base);

            let resumed = NodeState::open(config, None)?;
            assert_eq!(resumed.resume_source(), ResumeSource::Checkpoint);
            let resumed_tip = resumed
                .chainstate()
                .applied_tip_snapshot()
                .ok_or_else(|| std::io::Error::other("checkpoint replay did not publish a tip"))?;
            assert_eq!(resumed_tip.as_ref(), &expected_tip);
            let resumed_head = resumed.durable_head().load()?;
            assert_eq!(
                resumed_head,
                Some(head),
                "the gap replay must keep the durable head"
            );
            assert!(
                resumed.coins().committed_stats(&head)?.is_none(),
                "a gap replay batch must not write a coin statistics row"
            );
            let served = resumed.chainstate().coin_stats_handle().snapshot();
            assert_eq!(
                (served.height, served.total_amount, served.utxo_count),
                (expected_tip.height, expected_amount, expected_count),
                "recovery must scan the committed coins when the coin statistics row is absent"
            );
            Ok(())
        }

        #[test]
        fn publish_checkpoint_returns_none_when_no_applied_tip() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            let state = NodeState::open(config, None)?;
            assert_eq!(
                state.publish_checkpoint()?,
                None,
                "a node that applied no block has no tip to checkpoint"
            );
            Ok(())
        }

        #[test]
        fn publish_checkpoint_returns_generation_and_reopens() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir;
            config.p2p.listen.clear();
            let state = NodeState::open(config.clone(), None)?;
            let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            let tip = state.apply_block(&BlockImage::from_local(genesis))?;
            let generation = state.publish_checkpoint()?;
            assert!(
                generation.is_some_and(|published| published > 0),
                "published checkpoint must have a positive generation"
            );
            drop(state);

            let resumed = NodeState::open(config, None)?;
            assert_eq!(resumed.resume_source(), ResumeSource::Checkpoint);
            let applied = resumed
                .chainstate()
                .applied_tip_snapshot()
                .ok_or_else(|| std::io::Error::other("checkpoint did not publish applied tip"))?;
            assert_eq!(applied.height, tip.height);
            assert_eq!(applied.hash, tip.hash);
            Ok(())
        }
    }
    mod construction {
        use super::*;
        use crate::state::open::NodeOpenError;
        use crate::test_support::TestError;

        #[test]
        fn runtime_accessors_borrow_their_subsystem_owner() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            let state = NodeState::open(config, None)?;
            let p2p = state.p2p();
            let followers = state.chain_followers();

            assert!(Arc::ptr_eq(&state.peer_table(), &p2p.table()));
            assert!(Arc::ptr_eq(&state.p2p(), &p2p));
            assert!(
                state
                    .inbound_blocks_sender()
                    .same_channel(&p2p.inbound_blocks_sender())
            );
            assert!(Arc::ptr_eq(
                state.block_log_reader().raw_handle(),
                followers.block_log()
            ));
            assert!(Arc::ptr_eq(
                &state.mining_generation_signal(),
                followers.mining()
            ));
            assert!(Arc::ptr_eq(&state.ibd(), &state.chainstate().ibd_latch()));
            Ok(())
        }

        #[cfg(feature = "zmq")]
        #[test]
        fn zmq_publisher_handle_reports_active_metadata() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.notifications.zmq = vec![
                bitcoin_rs_wire::zmq::ZmqEndpointConfig {
                    endpoint: "inproc://state-zmq-block".to_owned(),
                    topics: vec![
                        bitcoin_rs_wire::zmq::ZmqTopic::HashBlock,
                        bitcoin_rs_wire::zmq::ZmqTopic::RawBlock,
                    ],
                    hwm: Some(17),
                },
                bitcoin_rs_wire::zmq::ZmqEndpointConfig {
                    endpoint: "inproc://state-zmq-tx".to_owned(),
                    topics: vec![
                        bitcoin_rs_wire::zmq::ZmqTopic::HashTx,
                        bitcoin_rs_wire::zmq::ZmqTopic::RawTx,
                    ],
                    hwm: Some(20),
                },
            ];
            let state = NodeState::open(config, None)?;

            let notifications = state.zmq_publisher().active_notifiers();
            let notification_types: Vec<_> = notifications
                .iter()
                .map(|notification| notification.topic.notifier_type())
                .collect();
            let hwms: Vec<_> = notifications
                .iter()
                .map(|notification| notification.hwm)
                .collect();
            assert_eq!(
                notification_types,
                ["pubhashblock", "pubrawblock", "pubhashtx", "pubrawtx"]
            );
            assert_eq!(hwms, [17, 17, 20, 20]);
            Ok(())
        }

        #[test]
        fn inbound_blocks_channel_is_bounded_against_flood() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            let state = NodeState::open(config, None)?;
            let tx = state.inbound_blocks_sender();
            let block = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            for _ in 0..super::INBOUND_BLOCK_CHANNEL_LIMIT {
                tx.try_send(bitcoin_rs_p2p::InboundBlock::from_local(block.clone()))
                    .unwrap_or_else(|e| panic!("send within the bound must succeed: {e}"));
            }
            let overflow = tx.try_send(bitcoin_rs_p2p::InboundBlock::from_local(block));
            assert!(
                matches!(overflow, Err(crossbeam_channel::TrySendError::Full(_))),
                "channel must reject blocks past INBOUND_BLOCK_CHANNEL_LIMIT, got {overflow:?}",
            );
            Ok(())
        }

        #[test]
        fn inbound_tx_channel_is_bounded_against_flood() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            let state = NodeState::open(config, None)?;
            let sender = state.inbound_tx_sender();
            let (lease_tx, _lease_rx) = crossbeam_channel::unbounded();
            let lease = bitcoin_rs_p2p::PeerLease::new(lease_tx);
            let source = lease.source_ip(std::net::SocketAddr::from(([127, 0, 0, 1], 8333)));
            let tx = bitcoin_rs_consensus::primitives::Tx {
                version: 1,
                inputs: Vec::new(),
                outputs: Vec::new(),
                lock_time: LockTime::ZERO,
            };
            for _ in 0..super::INBOUND_TX_CHANNEL_LIMIT {
                sender
                    .try_send(crate::p2p::InboundBody::from(
                        bitcoin_rs_p2p::InboundTx::new(tx.clone(), source),
                    ))
                    .unwrap_or_else(|error| panic!("send within the bound must succeed: {error}"));
            }
            let overflow = sender.try_send(crate::p2p::InboundBody::from(
                bitcoin_rs_p2p::InboundTx::new(tx, source),
            ));
            assert!(
                matches!(overflow, Err(crossbeam_channel::TrySendError::Full(_))),
                "channel must reject txs past INBOUND_TX_CHANNEL_LIMIT, got {overflow:?}",
            );
            Ok(())
        }

        #[test]
        fn new_datadir_initializes_current_schema_before_storage() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            std::fs::create_dir_all(&config.data_dir)?;
            std::fs::write(config.data_dir.join(".CURRENT_SCHEMA.tmp"), b"partial")?;

            let data_dir = config.data_dir.clone();
            let _state = NodeState::open(config, None)?;
            assert_eq!(
                std::fs::read(
                    data_dir.join(bitcoin_rs_storage::checkpoint::fs::CURRENT_SCHEMA_FILE)
                )?,
                bitcoin_rs_storage::checkpoint::fs::current_schema_bytes()
            );
            assert!(!data_dir.join(".CURRENT_SCHEMA.tmp").exists());
            assert!(data_dir.join("chainstate").exists());
            Ok(())
        }

        // RCV-09
        #[test]
        fn unmarked_nonempty_datadir_is_refused_without_modification() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("legacy-node");
            config.p2p.listen.clear();
            std::fs::create_dir_all(&config.data_dir)?;
            std::fs::write(config.data_dir.join("legacy-state"), b"old")?;

            let data_dir = config.data_dir.clone();
            let Err(NodeOpenError::DataDir(
                bitcoin_rs_chain::events::DataDirError::ValidateSchema { source, .. },
            )) = NodeState::open(config, None)
            else {
                return Err(TestError::ExpectationFailed(
                    "unmarked legacy datadir is refused with ValidateSchema",
                ));
            };
            let error = source.to_string();
            assert!(error.contains("implicitly schema epoch 0"));
            assert!(error.contains("resync"));
            assert!(
                !data_dir
                    .join(bitcoin_rs_storage::checkpoint::fs::CURRENT_SCHEMA_FILE)
                    .exists()
            );
            assert!(!data_dir.join("chainstate").exists());
            assert!(!data_dir.join("process-epoch").exists());
            assert_eq!(std::fs::read(data_dir.join("legacy-state"))?, b"old");
            Ok(())
        }

        #[test]
        fn overlay_identity_dir_is_rooted_in_data_dir() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;

            let mut config_a = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config_a.data_dir = dir.path().join("node-a");
            config_a.p2p.listen.clear();
            let relative = config_a.p2p.overlay.identity_dir.clone();
            assert!(
                relative.is_relative(),
                "overlay identity leaf must stay relative, got {}",
                relative.display()
            );
            let state_a = NodeState::open(config_a, None)?;
            let rooted_a = state_a.p2p().overlay_config().identity_dir.clone();
            assert_eq!(rooted_a, dir.path().join("node-a").join(&relative));

            let mut config_b = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config_b.data_dir = dir.path().join("node-b");
            config_b.p2p.listen.clear();
            let state_b = NodeState::open(config_b, None)?;
            let rooted_b = state_b.p2p().overlay_config().identity_dir.clone();
            assert_eq!(rooted_b, dir.path().join("node-b").join(&relative));
            assert_ne!(
                rooted_a, rooted_b,
                "separate data dirs must not share overlay identities"
            );
            Ok(())
        }

        // RCV-09
        #[test]
        fn mismatched_datadir_schema_is_refused_before_storage_opens() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("old-node");
            config.p2p.listen.clear();
            std::fs::create_dir_all(&config.data_dir)?;
            std::fs::write(
                config
                    .data_dir
                    .join(bitcoin_rs_storage::checkpoint::fs::CURRENT_SCHEMA_FILE),
                b"0\n",
            )?;

            let data_dir = config.data_dir.clone();
            let Err(NodeOpenError::DataDir(
                bitcoin_rs_chain::events::DataDirError::ValidateSchema { source, .. },
            )) = NodeState::open(config, None)
            else {
                return Err(TestError::ExpectationFailed(
                    "mismatched datadir schema is refused with ValidateSchema",
                ));
            };
            assert_eq!(
                source.kind(),
                std::io::ErrorKind::InvalidData,
                "a stale schema epoch is refused as invalid datadir data: {source}"
            );
            assert!(!data_dir.join("chainstate").exists());
            Ok(())
        }

        #[test]
        fn datadir_refusal_when_path_is_a_regular_file_is_typed() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("occupied");
            config.p2p.listen.clear();
            std::fs::write(&config.data_dir, b"not a directory")?;

            let Err(error) = NodeState::open(config, None) else {
                return Err(TestError::message(
                    "a regular file as data_dir must refuse to open",
                ));
            };
            assert!(
                matches!(error, NodeOpenError::CreateDataDir { .. }),
                "datadir creation failure must be NodeOpenError::CreateDataDir, got: {error:?}"
            );
            Ok(())
        }
    }
    mod data_dir_lock {
        use super::*;

        use crate::test_support::TestError;

        use crate::lifecycle::start_node;
        use crate::state::open::NodeOpenError;
        use bitcoin_rs_storage::data_dir_lock::{DataDirLock, DataDirLockError};
        use std::net::SocketAddr;

        const CHILD_DIR_ENV: &str = "BITCOIN_RS_TEST_DATA_DIR_LOCK_CHILD_DIR";
        const CHILD_KIND_ENV: &str = "BITCOIN_RS_TEST_DATA_DIR_LOCK_CHILD_KIND";
        const KIND_OPEN: &str = "open";
        const KIND_NODE: &str = "node";
        const CHILD_READY_DEADLINE: std::time::Duration = std::time::Duration::from_mins(1);
        const BASIC_AUTH: &str = "dXNlcjpwYXNzd29yZA==";

        fn lock_config(data_dir: &std::path::Path) -> crate::NodeConfig {
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir.to_path_buf();
            config.rpc.bind = SocketAddr::from(([127, 0, 0, 1], 0));
            config.rpc.auth = crate::Auth::basic("user", "password");
            config.indexes.script_index = crate::config::ScriptIndexMode::Disabled;
            config.p2p.listen.clear();
            config.observability.metrics_bind = None;
            config
        }

        fn assert_directory_locked(data_dir: &std::path::Path) {
            match DataDirLock::acquire(data_dir) {
                Err(DataDirLockError::InUse { path }) => assert_eq!(path, data_dir),
                other => panic!("expected the directory to be locked, got: {other:?}"),
            }
        }

        fn assert_in_use(error: &NodeOpenError, expected_dir: &std::path::Path) {
            let NodeOpenError::DataDirLock(lock_error) = error else {
                panic!("expected NodeOpenError::DataDirLock, got: {error:#}");
            };
            match lock_error {
                DataDirLockError::InUse { path } => {
                    assert_eq!(
                        path, expected_dir,
                        "the refusal must name the contended dir"
                    );
                }
                other => panic!("expected InUse, got: {other:?}"),
            }
        }

        #[test]
        fn second_open_while_first_lives_refuses_and_reopen_succeeds_after_drop()
        -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let config = lock_config(&data_dir);

            let first = NodeState::open(config.clone(), None)?;

            let Err(error) = NodeState::open(config.clone(), None) else {
                panic!("the held directory must refuse a second open");
            };
            assert_in_use(&error, &data_dir);

            drop(first);
            let reopened = NodeState::open(config, None)?;
            drop(reopened);
            Ok(())
        }

        #[cfg(unix)]
        #[test]
        fn fork_exec_window_cannot_hold_the_directory_lock() -> Result<(), TestError> {
            use std::io::Read;
            use std::io::Write;
            use std::os::unix::net::UnixStream;

            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            std::fs::create_dir_all(&data_dir)?;

            let first = DataDirLock::acquire(&data_dir)?;

            let (arrived_tx, mut arrived_rx) = UnixStream::pair()?;
            let (mut release_tx, release_rx) = UnixStream::pair()?;
            let spawner = std::thread::spawn(move || {
                let mut command = std::process::Command::new(std::env::current_exe()?);
                command.args(["--list"]);
                let mut arrived = arrived_tx;
                let mut release = release_rx;
                // SAFETY: the closure only writes and reads one byte on inherited sockets.
                unsafe {
                    use std::os::unix::process::CommandExt;
                    command.pre_exec(move || {
                        arrived.write_all(&[1])?;
                        release.read_exact(&mut [0_u8; 1])?;
                        Ok(())
                    });
                }
                command.spawn()
            });

            let mut signal = [0_u8; 1];
            arrived_rx.read_exact(&mut signal)?;

            drop(first);
            let second = DataDirLock::acquire(&data_dir);
            release_tx.write_all(&[1])?;
            let second = second?;
            drop(second);
            let mut child = spawner
                .join()
                .map_err(|_| TestError::ExpectationFailed("child spawner thread panicked"))??;
            let status = child.wait()?;
            assert!(status.success(), "listed child must exit cleanly");
            Ok(())
        }

        #[test]
        fn running_node_refuses_open_until_shutdown_releases() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let config = lock_config(&data_dir);

            let node = start_node(config.clone(), crate::RuntimeInputs::default(), false)?;

            let Err(error) = NodeState::open(config.clone(), None) else {
                panic!("the running node's directory must refuse a second open");
            };
            assert_in_use(&error, &data_dir);

            node.shutdown_blocking()?;
            let reopened = NodeState::open(config, None)?;
            drop(reopened);
            Ok(())
        }

        fn idle_keepalive_rpc_connection(
            addr: SocketAddr,
        ) -> Result<std::net::TcpStream, TestError> {
            use std::io::{BufRead as _, BufReader, Read as _, Write as _};

            let mut stream = std::net::TcpStream::connect(addr)?;
            stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
            stream.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;
            let body = r#"{"jsonrpc":"1.0","id":"keepalive","method":"uptime","params":[]}"#;
            write!(
                stream,
                "POST / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {BASIC_AUTH}\r\n\
     Content-Type: application/json\r\nContent-Length: {}\r\n\
     Connection: keep-alive\r\n\r\n{body}",
                body.len()
            )?;
            stream.flush()?;

            let mut reader = BufReader::new(&stream);
            let mut status = String::new();
            reader.read_line(&mut status)?;
            if !status.starts_with("HTTP/1.1 200") {
                return Err(TestError::ExpectationFailed("RPC status is HTTP/1.1 200"));
            }
            let mut content_length = None;
            let mut keep_alive = false;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line)?;
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                let Some((name, value)) = line.split_once(':') else {
                    continue;
                };
                let value = value.trim().to_ascii_lowercase();
                match name.trim().to_ascii_lowercase().as_str() {
                    "content-length" => content_length = Some(value.parse::<usize>()?),
                    "connection" => keep_alive = value == "keep-alive",
                    _ => {}
                }
            }
            if !keep_alive {
                return Err(TestError::ExpectationFailed(
                    "the server keeps the connection open",
                ));
            }
            let length = content_length.ok_or(TestError::Missing("RPC Content-Length"))?;
            reader.read_exact(&mut vec![0_u8; length])?;
            drop(reader);
            Ok(stream)
        }

        // EMB-01
        #[test]
        fn idle_keepalive_rpc_connection_releases_the_directory_lock_at_shutdown()
        -> Result<(), TestError> {
            use std::io::Read as _;

            const SHUTDOWN_TRIGGER_HANG_GUARD: std::time::Duration =
                std::time::Duration::from_secs(60);
            const SHUTDOWN_FINISH_HANG_GUARD: std::time::Duration =
                std::time::Duration::from_secs(60);
            const IDLE_CONNECTION_RELEASE_BOUND: std::time::Duration =
                std::time::Duration::from_secs(5);

            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let config = lock_config(&data_dir);
            let node = start_node(config.clone(), crate::RuntimeInputs::default(), false)?;
            let address = node
                .services
                .as_ref()
                .ok_or(TestError::Missing("node services"))?
                .rpc_address(bitcoin_rs_wire::RpcSurface::Shared)
                .ok_or(TestError::Missing("shared rpc address"))?;
            let mut client = idle_keepalive_rpc_connection(address)?;
            let idle_since = std::time::Instant::now();

            let shutdown_observed = node.state.shutdown_reader();

            let (done_tx, done_rx) = crossbeam_channel::bounded(1);
            let shutdown_thread = std::thread::spawn(move || {
                let _ = done_tx.send(node.shutdown_blocking());
            });
            let probe_result: Result<(), TestError> = (|| {
                let trigger = shutdown_observed
                    .closed()
                    .recv_timeout(SHUTDOWN_TRIGGER_HANG_GUARD);
                if matches!(trigger, Err(crossbeam_channel::RecvTimeoutError::Timeout)) {
                    return Err(TestError::Timeout("node shutdown never triggered"));
                }
                if idle_since.elapsed() + IDLE_CONNECTION_RELEASE_BOUND
                    >= crate::lifecycle::RPC_IDLE_TIMEOUT
                {
                    return Err(TestError::Liveness(
                        "shutdown trigger arrived after the RPC idle timeout; the close reason is ambiguous"
                            .to_owned(),
                    ));
                }
                client.set_read_timeout(Some(IDLE_CONNECTION_RELEASE_BOUND))?;
                let mut probe = [0_u8; 1];
                match client.read(&mut probe) {
                    Ok(0) => Ok(()),
                    Ok(_) => Err(TestError::ExpectationFailed(
                        "the server closed the idle connection without sending",
                    )),
                    Err(error) => Err(TestError::message(format!(
                        "the server kept the idle connection past shutdown: {error}"
                    ))),
                }
            })();
            let finish_result = done_rx.recv_timeout(SHUTDOWN_FINISH_HANG_GUARD);
            let join_result = if matches!(
                finish_result,
                Err(crossbeam_channel::RecvTimeoutError::Timeout)
            ) {
                None
            } else {
                Some(
                    shutdown_thread
                        .join()
                        .map_err(|_| TestError::ThreadPanicked),
                )
            };
            probe_result?;
            if let Some(join_result) = join_result {
                join_result?;
            }
            finish_result.map_err(|_| TestError::Timeout("node shutdown never finished"))??;

            let reopened = NodeState::open(config, None)?;
            drop(reopened);
            drop(client);
            Ok(())
        }

        #[test]
        fn retained_chainstate_handle_keeps_the_directory_locked_until_dropped()
        -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let config = lock_config(&data_dir);

            let state = NodeState::open(config.clone(), None)?;
            let retained = state.chainstate();
            drop(state);

            let Err(error) = NodeState::open(config.clone(), None) else {
                panic!("a retained chainstate handle must keep the directory locked");
            };
            assert_in_use(&error, &data_dir);

            drop(retained);
            drop(NodeState::open(config, None)?);
            Ok(())
        }

        #[test]
        fn retained_block_body_store_keeps_the_directory_locked_until_dropped()
        -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let config = lock_config(&data_dir);

            let state = NodeState::open(config.clone(), None)?;
            let body_store = state.storage.block_body_store();
            drop(state);

            let Err(error) = NodeState::open(config.clone(), None) else {
                panic!("a retained block-body store must keep the directory locked");
            };
            assert_in_use(&error, &data_dir);

            drop(body_store);
            drop(NodeState::open(config, None)?);
            Ok(())
        }

        #[test]
        fn block_files_alone_keep_the_directory_locked_until_dropped() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let config = lock_config(dir.path());
            let guard: bitcoin_rs_storage::StoreGuard = Arc::new(DataDirLock::acquire(dir.path())?);

            let cache_allocation = bitcoin_rs_storage::split_chainstate_cache_budget(32 << 20);
            let budget = Arc::new(crate::budget::NodeBudget::from_chainstate_cache_budget(
                cache_allocation,
                4,
            ));
            let (storage, block_files) = crate::state::storage::NodeStorage::open(
                &config,
                cache_allocation,
                &guard,
                budget,
                crate::storage_backend::EngineCache {
                    bytes: Some(cache_allocation.engine_bytes),
                    ..crate::storage_backend::EngineCache::default()
                },
            )?;
            drop(storage);
            drop(guard);
            assert_directory_locked(dir.path());

            drop(block_files);
            drop(DataDirLock::acquire(dir.path())?);
            Ok(())
        }

        #[test]
        fn retained_index_query_adapter_keeps_the_directory_locked_until_dropped()
        -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let mut config = lock_config(&data_dir);
            config.indexes.txindex = true;

            let mut state = NodeState::open(config.clone(), None)?;
            state.start_index_workers()?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while state.derived_index.lifecycle_is_opening() {
                if std::time::Instant::now() >= deadline {
                    return Err(TestError::Timeout("txindex lifecycle left Opening"));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if state.derived_index.lifecycle_is_failed() {
                return Err(TestError::ExpectationFailed(
                    "txindex worker serves after opening",
                ));
            }
            let adapter = state
                .derived_index
                .adapter()
                .cloned()
                .ok_or(TestError::Missing("txindex query adapter"))?;
            state.bounded_index_shutdown(std::time::Duration::from_secs(5))?;
            drop(state);

            let Err(error) = NodeState::open(config.clone(), None) else {
                panic!("a retained index query adapter must keep the directory locked");
            };
            assert_in_use(&error, &data_dir);

            drop(adapter);
            let mut reopened = NodeState::open(config, None)?;
            reopened.start_index_workers()?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while reopened.derived_index.lifecycle_is_opening() {
                if std::time::Instant::now() >= deadline {
                    return Err(TestError::Timeout(
                        "replacement txindex worker left Opening",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if reopened.derived_index.lifecycle_is_failed() {
                return Err(TestError::ExpectationFailed(
                    "released index store reopens cleanly",
                ));
            }
            Ok(())
        }

        #[test]
        fn index_open_spec_and_opened_store_each_keep_the_directory_locked() -> Result<(), TestError>
        {
            let dir = tempfile::tempdir()?;
            let mut config = lock_config(dir.path());
            config.indexes.txindex = true;
            let guard: bitcoin_rs_storage::StoreGuard = Arc::new(DataDirLock::acquire(dir.path())?);

            let cache_allocation = bitcoin_rs_storage::split_chainstate_cache_budget(32 << 20);
            let budget = Arc::new(crate::budget::NodeBudget::from_chainstate_cache_budget(
                cache_allocation,
                4,
            ));
            let spec = crate::state::build_derived_index_open_spec(
                &config,
                crate::storage_backend::EngineCache {
                    bytes: Some(32 << 20),
                    ..crate::storage_backend::EngineCache::default()
                },
                1,
                &guard,
                &budget,
            )?
            .ok_or(TestError::Missing("txindex open spec"))?;
            drop(guard);
            assert_directory_locked(dir.path());

            let index_dir = dir.path().join("txindex");
            std::fs::create_dir_all(&index_dir)?;
            let opened = (spec.open_store)(&index_dir).map_err(TestError::from)?;
            drop(spec);
            assert_directory_locked(dir.path());

            drop(opened);
            drop(DataDirLock::acquire(dir.path())?);
            Ok(())
        }

        #[test]
        fn symlinked_lock_file_refuses_start_without_following() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            std::fs::create_dir_all(&data_dir)?;
            let outside = dir.path().join("outside.lock");
            std::fs::write(&outside, b"")?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&outside, data_dir.join(".lock"))?;
            #[cfg(windows)]
            std::os::windows::fs::symlink_file(&outside, data_dir.join(".lock"))?;

            let Err(error) = NodeState::open(lock_config(&data_dir), None) else {
                panic!("a symlinked lock entry must refuse startup");
            };
            let lowered = error.to_string().to_lowercase();
            assert!(
                matches!(
                    error,
                    NodeOpenError::DataDirLock(DataDirLockError::Io { .. })
                ) || lowered.contains("cannot write to directory"),
                "expected the Io refusal for a symlinked lock, got: {error:#}"
            );
            Ok(())
        }

        #[test]
        #[ignore = "spawned explicitly by the contender tests in this file"]
        fn data_dir_lock_subprocess_contender() -> Result<(), TestError> {
            let Some(data_dir) = std::env::var_os(CHILD_DIR_ENV) else {
                return Ok(());
            };
            let data_dir = std::path::PathBuf::from(data_dir);
            let kind = std::env::var(CHILD_KIND_ENV).unwrap_or_else(|_| KIND_OPEN.to_owned());
            let held_marker = data_dir.join("lock-child-held");
            let done_marker = data_dir.join("lock-parent-done");
            if kind == KIND_NODE {
                let node = start_node(
                    lock_config(&data_dir),
                    crate::RuntimeInputs::default(),
                    false,
                )?;
                std::fs::write(&held_marker, b"node")?;
                let deadline = std::time::Instant::now() + CHILD_READY_DEADLINE;
                while !done_marker.exists() {
                    if std::time::Instant::now() >= deadline {
                        return Err(TestError::Timeout("lock child saw the parent release"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                node.shutdown_blocking()?;
            } else {
                let state = NodeState::open(lock_config(&data_dir), None)?;
                std::fs::write(&held_marker, b"open")?;
                let deadline = std::time::Instant::now() + CHILD_READY_DEADLINE;
                while !done_marker.exists() {
                    if std::time::Instant::now() >= deadline {
                        return Err(TestError::Timeout("lock child saw the parent release"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                drop(state);
            }
            std::process::exit(0);
        }

        fn wait_for_child_marker(
            child: &mut std::process::Child,
            marker: &std::path::Path,
        ) -> Result<(), TestError> {
            let deadline = std::time::Instant::now() + CHILD_READY_DEADLINE;
            while !marker.exists() {
                if child.try_wait()?.is_some() {
                    return Err(TestError::Timeout("lock child holds the data directory"));
                }
                if std::time::Instant::now() >= deadline {
                    child.kill()?;
                    let _ = child.wait();
                    return Err(TestError::Timeout("lock child writes its held marker"));
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Ok(())
        }

        struct LockChild(std::process::Child);

        impl LockChild {
            fn finish(&mut self) -> Result<(), TestError> {
                use std::io::Read as _;
                let mut stderr = String::new();
                if let Some(mut pipe) = self.0.stderr.take() {
                    pipe.read_to_string(&mut stderr)?;
                }
                let status = self.0.wait()?;
                if !status.success() {
                    return Err(TestError::ExpectationFailed(
                        "lock child exits successfully",
                    ));
                }
                Ok(())
            }
        }

        impl Drop for LockChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        #[test]
        fn second_process_is_refused_while_first_holds_its_node() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");

            let test_name = concat!(module_path!(), "::data_dir_lock_subprocess_contender")
                .split("::")
                .skip(1)
                .collect::<Vec<_>>()
                .join("::");
            let exe = std::env::current_exe()?;

            let mut child = LockChild(
                std::process::Command::new(&exe)
                    .args(["--exact", &test_name, "--ignored"])
                    .env(CHILD_DIR_ENV, &data_dir)
                    .env(CHILD_KIND_ENV, KIND_NODE)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::piped())
                    .spawn()?,
            );

            wait_for_child_marker(&mut child.0, &data_dir.join("lock-child-held"))?;

            let Err(error) = NodeState::open(lock_config(&data_dir), None) else {
                panic!("the child process's directory must refuse this open");
            };
            assert_in_use(&error, &data_dir);

            std::fs::write(data_dir.join("lock-parent-done"), b"")?;
            child.finish()?;

            drop(NodeState::open(lock_config(&data_dir), None)?);
            Ok(())
        }
    }
    mod events {
        use super::*;

        use crate::test_support::TestError;
        use bitcoin_rs_consensus::primitives::BlockImage;

        // EVT-01
        #[test]
        fn process_epoch_is_strictly_monotonic_across_restart() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();

            let first = NodeState::open(config.clone(), None)?
                .chainstate()
                .chain_snapshot()
                .epoch;
            let second = NodeState::open(config.clone(), None)?
                .chainstate()
                .chain_snapshot()
                .epoch;
            let third = NodeState::open(config, None)?
                .chainstate()
                .chain_snapshot()
                .epoch;
            assert!(first > 0, "a fresh data dir allocates epoch 1, got {first}");
            assert!(
                second > first,
                "restart must never reuse an epoch: {first} -> {second}"
            );
            assert!(
                third > second,
                "restart must never reuse an epoch: {second} -> {third}"
            );
            Ok(())
        }

        // EVT-01
        #[test]
        fn active_chain_snapshot_starts_at_genesis_on_fresh_node() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();

            let state = NodeState::open(config.clone(), None)?;
            let epoch = state.chainstate().chain_events_handle().epoch();
            assert_eq!(
                state.chainstate().chain_snapshot(),
                ChainSnapshot {
                    epoch,
                    sequence: 0,
                    tip_hash: config.network.genesis_block_hash(),
                    tip_height: 0,
                },
                "a node that committed nothing anchors at genesis with sequence 0"
            );
            Ok(())
        }

        #[test]
        fn active_chain_snapshot_anchors_at_restored_tip_after_restart() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();

            let (tip, first_epoch) = {
                let state = NodeState::open(config.clone(), None)?;
                let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
                let tip = state.apply_block(&BlockImage::from_local(genesis))?;
                assert!(state.publish_checkpoint()?.is_some());
                (tip, state.chainstate().chain_snapshot().epoch)
            };

            let resumed = NodeState::open(config, None)?;
            assert_eq!(resumed.resume_source(), ResumeSource::Checkpoint);
            let snapshot = resumed.chainstate().chain_snapshot();
            assert_eq!(snapshot.tip_hash, tip.hash);
            assert_eq!(snapshot.tip_height, tip.height);
            assert_eq!(
                snapshot.sequence, 0,
                "a restart resets the sequence, never the epoch"
            );
            assert!(
                snapshot.epoch > first_epoch,
                "restart must advance the epoch: {} -> {}",
                first_epoch,
                snapshot.epoch
            );
            Ok(())
        }

        // EVT-01
        #[test]
        fn record_returns_hints_in_commit_order_and_advances_the_snapshot() {
            let publisher = ChainEventPublisher::detached(7);
            let epoch = publisher.epoch();
            let hash_a = Hash256::from_le_bytes(&[0xAA; 32]);
            let hash_b = Hash256::from_le_bytes(&[0xBB; 32]);

            let first = publisher.record(HintKind::Connected, 1, hash_a);
            let second = publisher.record(HintKind::Disconnected, 0, hash_b);

            let expected_first = ChainEventHint {
                kind: HintKind::Connected,
                height: 1,
                hash: hash_a,
                epoch,
                sequence: 1,
            };
            let expected_second = ChainEventHint {
                kind: HintKind::Disconnected,
                height: 0,
                hash: hash_b,
                epoch,
                sequence: 2,
            };
            assert_eq!(first, expected_first);
            assert_eq!(second, expected_second);
            assert_eq!(
                publisher.snapshot(),
                ChainSnapshot {
                    epoch,
                    sequence: 2,
                    tip_hash: hash_b,
                    tip_height: 0,
                },
                "the last committed event wins the snapshot cell"
            );
        }

        #[test]
        fn corrupt_process_epoch_file_refuses_start() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            std::fs::create_dir_all(&data_dir)?;
            std::fs::write(data_dir.join("process-epoch"), b"seven\n")?;
            std::fs::write(
                data_dir.join("CURRENT_SCHEMA"),
                bitcoin_rs_storage::checkpoint::fs::current_schema_bytes(),
            )?;

            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir;
            config.p2p.listen.clear();

            let Err(error) = NodeState::open(config, None) else {
                return Err(TestError::message(
                    "a corrupt process-epoch file must refuse startup",
                ));
            };
            assert!(
                error.to_string().contains("process-epoch"),
                "the refusal names the corrupt file: {error}"
            );
            assert_eq!(
                std::fs::read(dir.path().join("node").join("process-epoch"))?,
                b"seven\n",
                "the refusal must not reset the persisted epoch"
            );
            Ok(())
        }

        #[cfg(unix)]
        #[test]
        fn symlinked_epoch_lock_refuses_start() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            std::fs::create_dir_all(&data_dir)?;
            std::fs::write(data_dir.join("process-epoch"), b"41\n")?;
            std::fs::write(
                data_dir.join("CURRENT_SCHEMA"),
                bitcoin_rs_storage::checkpoint::fs::current_schema_bytes(),
            )?;
            std::os::unix::fs::symlink("process-epoch", data_dir.join(".process-epoch.lock"))?;

            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir.clone();
            config.p2p.listen.clear();

            let Err(error) = NodeState::open(config, None) else {
                return Err(TestError::message(
                    "a symlinked epoch lock must refuse startup",
                ));
            };
            assert!(
                error.to_string().contains("process epoch lock"),
                "the refusal names the lock target: {error:#}"
            );
            assert_eq!(
                std::fs::read_to_string(data_dir.join("process-epoch"))?,
                "41\n",
                "the symlink must not be followed and the epoch must not reset"
            );
            Ok(())
        }

        #[cfg(all(unix, not(target_vendor = "apple")))]
        #[test]
        #[cfg(not(target_vendor = "apple"))]
        fn non_regular_epoch_lock_refuses_start() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            std::fs::create_dir_all(&data_dir)?;
            std::fs::write(data_dir.join("process-epoch"), b"7\n")?;
            std::fs::write(
                data_dir.join("CURRENT_SCHEMA"),
                bitcoin_rs_storage::checkpoint::fs::current_schema_bytes(),
            )?;
            let lock_dir =
                cap_std::fs::Dir::open_ambient_dir(&data_dir, cap_std::ambient_authority())?;
            rustix::fs::mkfifoat(
                &lock_dir,
                ".process-epoch.lock",
                rustix::fs::Mode::from_raw_mode(0o600),
            )
            .map_err(std::io::Error::from)?;

            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir.clone();
            config.p2p.listen.clear();

            let Err(crate::NodeOpenError::DataDir(
                bitcoin_rs_chain::events::DataDirError::LockNotRegularFile,
            )) = NodeState::open(config, None)
            else {
                return Err(TestError::message(
                    "a non-regular epoch lock must refuse startup",
                ));
            };
            assert_eq!(
                std::fs::read_to_string(data_dir.join("process-epoch"))?,
                "7\n",
                "the refusal must not reset the persisted epoch"
            );
            Ok(())
        }
    }
    mod index {
        use super::*;

        use crate::test_support::TestError;

        // IDX-01
        #[test]
        fn script_index_capabilities_match_the_storage_contract() {
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.indexes.txindex = false;

            config.indexes.script_index = crate::config::ScriptIndexMode::Disabled;
            assert_eq!(derived_index_capabilities(&config), IndexCapabilities::NONE);
            assert!(!config.indexes.blockfilterindex);
            config.indexes.blockfilterindex = true;
            assert_eq!(
                derived_index_capabilities(&config),
                IndexCapabilities::COMPACT_FILTERS
            );
            config.indexes.blockfilterindex = false;

            config.indexes.script_index = crate::config::ScriptIndexMode::Utxo;
            assert_eq!(
                derived_index_capabilities(&config),
                IndexCapabilities::SCRIPT_LIVE,
                "utxo mode owns only the compact live-output view"
            );

            config.indexes.script_index = crate::config::ScriptIndexMode::Full;
            assert_eq!(
                derived_index_capabilities(&config),
                IndexCapabilities::TX_AND_SCRIPTS
            );

            config.indexes.txindex = true;
            config.indexes.script_index = crate::config::ScriptIndexMode::Disabled;
            assert_eq!(
                derived_index_capabilities(&config),
                IndexCapabilities::TX_LOOKUP
            );

            config.indexes.script_index = crate::config::ScriptIndexMode::Utxo;
            assert_eq!(
                derived_index_capabilities(&config),
                IndexCapabilities::TX_LOOKUP_SCRIPT_LIVE
            );
        }

        // IDX-01
        #[test]
        fn open_skips_tx_index_when_disabled() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            let state = NodeState::open(config, None)?;

            assert!(state.chain_followers().derived_index().is_none());
            assert!(state.compact_filter_query().is_none());
            assert!(
                state.derived_index_query().is_none(),
                "txindex disabled by default"
            );
            assert!(
                !state.data_dir().join("txindex").exists(),
                "disabled txindex must not create storage"
            );
            Ok(())
        }

        #[test]
        fn index_workers_start_only_when_asked() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.indexes.txindex = true;
            let mut state = NodeState::open(config, None)?;

            assert!(state.chain_followers().derived_index().is_some());
            assert!(state.derived_index.lifecycle_is_opening());
            assert!(
                !state.derived_index.is_running(),
                "no worker may exist before start_index_workers"
            );

            state.start_index_workers()?;
            assert!(state.derived_index.is_running());
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while state.derived_index.lifecycle_is_opening() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "txindex lifecycle remained Opening"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(())
        }

        #[test]
        fn start_index_workers_twice_is_idempotent() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.indexes.txindex = true;
            let mut state = NodeState::open(config, None)?;

            state.start_index_workers()?;
            assert!(state.derived_index.is_running());
            state.start_index_workers()?;
            assert!(
                state.derived_index.is_running(),
                "the second call must leave the one worker running"
            );
            assert_eq!(
                state.derived_index.spawn_count(),
                1,
                "the second call must not have spawned another worker"
            );
            Ok(())
        }

        #[test]
        fn derived_index_status_answers_when_disabled() -> Result<(), TestError> {
            use bitcoin_rs_index::CapabilityState;

            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.indexes.txindex = false;
            config.indexes.script_index = crate::config::ScriptIndexMode::Disabled;
            let state = NodeState::open(config, None)?;

            let status = state.derived_index_status();
            assert_eq!(
                status.capability().state,
                CapabilityState::Disabled,
                "a disabled config must answer a concrete Disabled row"
            );
            Ok(())
        }

        // SYNC-01, SYNC-05
        #[test]
        fn readiness_rejects_incomplete_chain_index_and_stale_target() -> Result<(), TestError> {
            use bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at_time;
            use bitcoin_rs_consensus::primitives::{BlockImage, Network, unix_time_secs};

            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
            config.data_dir = dir.path().join("node");
            let state = NodeState::open(config, None)?;
            let chain = state.chainstate();
            let genesis = Network::Regtest.genesis_block();
            let now = u32::try_from(unix_time_secs())?;
            let first = mined_regtest_child_at_time(genesis.block_hash(), now, 1)?;
            let second = mined_regtest_child_at_time(first.block_hash(), now.saturating_add(1), 2)?;
            let expected = first.block_hash().0;
            let covered = |height, hash| height == 1 && hash == expected;
            state.apply_block(&BlockImage::from_local(genesis))?;
            chain
                .admit_headers(&[first.header])
                .map_err(|error| TestError::message(error.to_string()))?;
            assert!(!crate::state::ready_at_target(&chain, covered));

            state.apply_block(&BlockImage::from_local(first))?;
            assert!(!crate::state::ready_at_target(&chain, |_, _| false));
            assert!(crate::state::ready_at_target(&chain, covered));

            let mut raised_target = None;
            assert!(!crate::state::ready_at_target(&chain, |height, hash| {
                raised_target = Some(chain.admit_headers(&[second.header]));
                covered(height, hash)
            }));
            raised_target
                .ok_or(TestError::Missing("index read at the applied target"))?
                .map_err(|error| TestError::message(error.to_string()))?;
            assert!(!crate::state::ready_at_target(&chain, covered));
            Ok(())
        }

        // BUD-05, IDX-01
        #[test]
        fn index_builder_can_reserve_one_maximum_replay_with_the_engine_open()
        -> Result<(), TestError> {
            use bitcoin_rs_index::runtime::REPLAY_BUILD_CAPACITY_BYTES;
            use bitcoin_rs_storage::budget::{BudgetError, BudgetOwner, ChargeHandle};

            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.indexes.script_index = crate::config::ScriptIndexMode::Full;
            let state = NodeState::open(config, None)?;
            let budget = state.budget();
            let builder = ChargeHandle::new(budget.clone(), BudgetOwner::IndexBuilder);
            assert!(budget.charged_bytes(BudgetOwner::EngineCache) > 0);
            assert_eq!(builder.charge(REPLAY_BUILD_CAPACITY_BYTES), Ok(()));
            assert_eq!(
                builder.charge(REPLAY_BUILD_CAPACITY_BYTES),
                Err(BudgetError::BudgetExhausted)
            );
            builder.release(REPLAY_BUILD_CAPACITY_BYTES);
            assert_eq!(builder.charge(REPLAY_BUILD_CAPACITY_BYTES), Ok(()));
            builder.release(REPLAY_BUILD_CAPACITY_BYTES);
            Ok(())
        }

        #[test]
        fn bounded_shutdown_stops_the_worker_and_allows_reopen() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.indexes.txindex = true;
            let mut state = NodeState::open(config.clone(), None)?;
            state.start_index_workers()?;
            assert!(state.derived_index.is_running());
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while state.derived_index.lifecycle_is_opening() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "txindex lifecycle remained Opening"
                );
                std::thread::sleep(Duration::from_millis(20));
            }

            state.bounded_index_shutdown(Duration::from_secs(5))?;
            assert!(!state.derived_index.is_running());
            state.bounded_index_shutdown(Duration::from_secs(5))?;
            drop(state);

            let mut reopened = NodeState::open(config, None)?;
            reopened.start_index_workers()?;
            assert!(reopened.derived_index.is_running());
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while reopened.derived_index.lifecycle_is_opening() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "replacement txindex worker remained Opening"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                !reopened.derived_index.lifecycle_is_failed(),
                "the replacement worker must open the reclaimed namespace"
            );
            Ok(())
        }

        // EMB-01
        #[test]
        fn abandoned_index_worker_reclaims_the_namespace_for_restart() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.indexes.txindex = true;

            let (entered_tx, entered_rx) = crossbeam_channel::bounded::<()>(1);
            let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(1);
            let mut state =
                NodeState::open_with_index_open_interceptor(config.clone(), None, move |open| {
                    Arc::new(move |path: &std::path::Path| {
                        let _ = entered_tx.send(());
                        let _ = release_rx.recv();
                        open(path)
                    })
                })?;
            state.start_index_workers()?;
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .map_err(|_| TestError::Timeout("txindex worker blocked in open"))?;

            let Err(error) = state.bounded_index_shutdown(Duration::from_millis(500)) else {
                return Err(TestError::ExpectationFailed(
                    "blocked worker must exceed the host deadline",
                ));
            };
            assert!(
                matches!(
                    error,
                    super::super::index::IndexWorkerError::JoinDeadlineExceeded
                ),
                "host must record the teardown error"
            );
            assert!(
                state.derived_index.lifecycle_is_failed(),
                "abandoned worker must surface ShutdownAbandoned"
            );
            drop(state);

            let Err(reopen) = NodeState::open(config.clone(), None) else {
                return Err(TestError::ExpectationFailed(
                    "detached worker must retain the data-dir lock",
                ));
            };
            assert!(
                matches!(reopen, super::super::open::NodeOpenError::DataDirLock(_)),
                "restart must stay blocked while the abandoned worker still runs"
            );

            let _ = release_tx.send(());
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            let mut reopened = loop {
                match NodeState::open(config.clone(), None) {
                    Ok(state) => break state,
                    Err(super::super::open::NodeOpenError::DataDirLock(_)) => {
                        if std::time::Instant::now() >= deadline {
                            return Err(TestError::Timeout(
                                "detached worker kept the data-dir lock",
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => return Err(TestError::Open(Box::new(error))),
                }
            };
            reopened.start_index_workers()?;
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while reopened.derived_index.lifecycle_is_opening() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "replacement txindex worker remained Opening"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                !reopened.derived_index.lifecycle_is_failed(),
                "the replacement worker must open the reclaimed namespace"
            );
            Ok(())
        }

        #[test]
        fn script_index_builds_without_advertising_core_txindex() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.indexes.txindex = false;
            config.indexes.script_index = crate::config::ScriptIndexMode::Full;

            let mut state = NodeState::open(config, None)?;
            state.start_index_workers()?;

            assert!(state.chain_followers().derived_index().is_some());
            assert!(state.derived_index_query().is_none());
            assert!(state.esplora_derived_index_query().is_some());
            assert!(state.script_index_query().is_some());
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while !state.data_dir().join("txindex").exists() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "script-index worker did not create storage within 30s"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(())
        }

        #[test]
        fn script_index_modes_give_concrete_unspent_outputs_answers() -> Result<(), TestError> {
            use bitcoin_rs_index::{IndexCapability, ScriptHash};
            use bitcoin_rs_wire::context::{TxQueryError, TxUnavailableCause};

            let scripthash = ScriptHash::from_script_bytes(&[0x51, 0x01]);

            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.indexes.txindex = false;
            config.indexes.script_index = crate::config::ScriptIndexMode::Disabled;
            let state = NodeState::open(config, None)?;
            let _ =
                state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                    crate::Network::Regtest.genesis_block(),
                ))?;
            assert!(
                state.script_index_query().is_none(),
                "disabled must not hand out a script-index query adapter"
            );
            drop(state);

            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.indexes.txindex = false;
            config.indexes.script_index = crate::config::ScriptIndexMode::Utxo;
            let mut state = NodeState::open(config, None)?;
            state.start_index_workers()?;
            let _ =
                state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                    crate::Network::Regtest.genesis_block(),
                ))?;
            let Some(query) = state.script_index_query() else {
                panic!("utxo mode must hand out a script-index query adapter")
            };
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            loop {
                match query.unspent_outputs(scripthash) {
                    Ok(records) => {
                        assert!(records.is_empty(), "an unfunded script has no outputs");
                        match query.history_snapshot(scripthash) {
                            Err(TxQueryError::Unavailable(
                                TxUnavailableCause::CapabilityDisabled(
                                    IndexCapability::ScriptHistory,
                                ),
                            )) => {}
                            other => {
                                panic!("utxo mode must fail history as disabled, got {other:?}")
                            }
                        }
                        break;
                    }
                    Err(TxQueryError::Retry(_) | TxQueryError::Unavailable(_)) => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "utxo mode must converge on the live view"
                        );
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => panic!("unexpected script-index error: {error}"),
                }
            }

            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.indexes.txindex = false;
            config.indexes.script_index = crate::config::ScriptIndexMode::Full;
            let mut state = NodeState::open(config, None)?;
            state.start_index_workers()?;
            let _ =
                state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                    crate::Network::Regtest.genesis_block(),
                ))?;
            let Some(query) = state.script_index_query() else {
                panic!("full mode must hand out a script-index query adapter")
            };

            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            loop {
                match query.unspent_outputs(scripthash) {
                    Ok(records) => {
                        assert!(
                            records.is_empty(),
                            "an unfunded script has no unspent outputs"
                        );
                        break;
                    }
                    Err(TxQueryError::Retry(_) | TxQueryError::Unavailable(_)) => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "full mode must converge on a concrete answer, not retry forever"
                        );
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) => panic!("unexpected script-index error: {error}"),
                }
            }
            Ok(())
        }

        #[test]
        fn drop_joins_txindex_worker_before_reopen() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.indexes.txindex = true;

            {
                let mut state = NodeState::open(config.clone(), None)?;
                state.start_index_workers()?;
                assert!(state.derived_index_query().is_some());
            }

            let reopened = NodeState::open(config, None)?;
            assert!(reopened.derived_index_query().is_some());
            Ok(())
        }

        #[test]
        fn open_rejects_txindex_with_pruning() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.indexes.txindex = true;
            config.storage.prune_target_mb = 1;

            let error = match NodeState::open(config, None) {
                Ok(_) => {
                    return Err(TestError::message("txindex with pruning must be rejected"));
                }
                Err(error) => error,
            };
            assert!(
                matches!(
                    error,
                    crate::state::open::NodeOpenError::Config(
                        crate::config::ConfigError::PruneWithIndexes
                    )
                ),
                "unexpected error: {error:#}"
            );
            Ok(())
        }
    }
    mod open {
        use super::*;
        use crate::test_support::TestError;
        // BUD-02
        #[test]
        fn open_wires_peer_outbound_ledger_to_node_budget() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            let state = NodeState::open(config, None)?;
            let budget = state.budget();
            let shared = state.p2p().shared_outbound_budget();
            assert_eq!(
                budget.charged_bytes(bitcoin_rs_storage::budget::BudgetOwner::PeerOutbound),
                0
            );
            assert!(shared.test_try_charge(4096));
            assert_eq!(
                budget.charged_bytes(bitcoin_rs_storage::budget::BudgetOwner::PeerOutbound),
                4096
            );
            shared.test_release(4096);
            assert_eq!(
                budget.charged_bytes(bitcoin_rs_storage::budget::BudgetOwner::PeerOutbound),
                0
            );
            Ok(())
        }
    }
    mod pow_valid_hook {
        #![expect(
            clippy::expect_used,
            reason = "poisoned test-recorder locks must fail the test"
        )]

        use super::*;

        use crate::test_support::TestError;
        use std::sync::Mutex;

        type HookFires = Arc<Mutex<Vec<(Hash256, u32)>>>;

        fn open_hook_chain(
            heights: u32,
        ) -> Result<(tempfile::TempDir, NodeState, HookFires), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            let state = NodeState::open(config, None)?;
            let fires: HookFires = Arc::new(Mutex::new(Vec::new()));
            let recorder = Arc::clone(&fires);
            state
                .chainstate()
                .set_pow_valid_block(Arc::new(move |_block, hash, height| {
                    recorder
                        .lock()
                        .expect("hook recorder poisoned")
                        .push((hash, height));
                }))
                .map_err(|_| TestError::message("pow-valid hook installs once"))?;
            let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                genesis.clone(),
            ))?;
            let mut previous = genesis.block_hash();
            let mut time = genesis.header.time;
            for height in 1..=heights {
                time += 1;
                let block = regtest_fixture::mined_regtest_child_at_time(previous, time, height)?;
                state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                    block.clone(),
                ))?;
                previous = block.block_hash();
            }
            fires.lock().expect("hook recorder poisoned").clear();
            Ok((dir, state, fires))
        }

        #[test]
        fn connect_failure_after_early_send_keeps_tip_and_sends_nothing_more()
        -> Result<(), TestError> {
            let (_dir, state, fires) = open_hook_chain(2)?;
            let tip_before = state
                .chainstate()
                .applied_tip_snapshot()
                .ok_or_else(|| TestError::message("no applied tip"))?;

            let valid = regtest_fixture::mined_regtest_child_at_time(
                tip_before.hash.into(),
                tip_before_time(&state)? + 1,
                tip_before.height + 1,
            )?;
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                valid.clone(),
            ))?;
            let fired = fires.lock().expect("hook recorder poisoned").clone();
            assert_eq!(fired.len(), 1, "one early fire per committed tip child");
            assert_eq!(fired[0].0, Hash256::from(valid.block_hash()));
            assert_eq!(fired[0].1, tip_before.height + 1);

            let tip = state
                .chainstate()
                .applied_tip_snapshot()
                .ok_or_else(|| TestError::message("no applied tip"))?;
            let mut falling = regtest_fixture::mined_regtest_child_at_time(
                tip.hash.into(),
                tip_before_time(&state)? + 2,
                tip.height + 1,
            )?;
            let coinbase = falling
                .txs
                .first_mut()
                .ok_or_else(|| TestError::message("no coinbase"))?
                .outputs
                .first_mut()
                .ok_or_else(|| TestError::message("no coinbase output"))?;
            coinbase.value = bitcoin_rs_consensus::primitives::Amount::from_sat(
                coinbase
                    .value
                    .to_sat()
                    .checked_add(1)
                    .ok_or_else(|| TestError::message("value overflow"))?,
            );
            falling.header.merkle_root = regtest_fixture::merkle_root(&falling.txs)
                .ok_or_else(|| TestError::message("no root"))?;
            regtest_fixture::mine_block_to_declared_target(&mut falling).map_err(|error| {
                TestError::message(format!("regrind overspend block: {error:?}"))
            })?;
            assert!(
                state
                    .apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                        falling.clone(),
                    ))
                    .is_err(),
                "an overspent coinbase must fail connect after rules"
            );
            let fired = fires.lock().expect("hook recorder poisoned").clone();
            assert_eq!(
                fired.len(),
                2,
                "exactly the rules-boundary fire, nothing after the failure"
            );
            assert_eq!(fired[1].0, Hash256::from(falling.block_hash()));
            let tip_after = state
                .chainstate()
                .applied_tip_snapshot()
                .ok_or_else(|| TestError::message("no applied tip"))?;
            assert_eq!(tip_after.height, tip.height);
            assert_eq!(tip_after.hash, tip.hash);
            Ok(())
        }

        fn tip_before_time(state: &NodeState) -> Result<u32, TestError> {
            let tip = state
                .chainstate()
                .applied_tip_snapshot()
                .ok_or_else(|| TestError::message("no applied tip"))?;
            let tree = state.chainstate().block_tree_reader();
            let guard = tree.read();
            let node = guard
                .node(tip.tip_id)
                .map_err(|error| TestError::message(format!("tip node missing: {error:?}")))?;
            Ok(node.header.time)
        }
    }
    mod prune {
        use super::*;

        use crate::test_support::TestError;
        use bitcoin_rs_consensus::primitives::BlockImage;

        #[test]
        fn apply_block_persists_body_under_pruning_key_when_pruning_disabled()
        -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.storage.prune_target_mb = 0;
            let state = NodeState::open(config, None)?;
            let payload = BlockImage::from_local(
                bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
            );
            let hash = Hash256::from_le_bytes(payload.block_hash().as_bytes());

            assert!(state.prune_service().is_none());
            state.apply_block(&payload)?;

            assert_eq!(
                state
                    .block_log_reader()
                    .read()
                    .first()
                    .map(|record| record.body_size),
                Some(payload.bytes().len())
            );
            assert_eq!(
                state
                    .chainstate()
                    .block_body_store()
                    .ok_or_else(|| TestError::message("running node has no body store"))?
                    .load_block_body(0, hash)?
                    .as_deref(),
                Some(payload.bytes().as_ref())
            );
            Ok(())
        }

        #[test]
        fn prune_one_keeps_manual_pruning_without_an_automatic_target() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.storage.prune_target_mb = 1;
            let state = NodeState::open(config, None)?;
            assert!(
                state.prune_trigger.is_none(),
                "manual pruning must not spawn an automatic prune worker"
            );
            let Some(service) = state.prune_service() else {
                return Err(TestError::message(
                    "manual pruning must serve pruneblockchain",
                ));
            };
            let status = service.status();
            assert!(status.pruned);
            assert_eq!(status.automatic_pruning, Some(false));
            assert_eq!(status.prune_target_size, None);
            assert!(
                matches!(service.prune_to_target(), Ok(None)),
                "manual pruning must run no automatic pass"
            );
            assert_eq!(service.status().pruneheight, status.pruneheight);
            Ok(())
        }

        #[test]
        fn manual_prune_open_reclaims_orphaned_flat_block_files() -> Result<(), TestError> {
            use bitcoin_rs_storage::ColumnFamily;

            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.storage.prune_target_mb = 1;

            let blocks_dir = config.data_dir.join("blocks");
            let reclaimable_path = blocks_dir.join("blk00001.dat");
            let stuck_path = blocks_dir.join("blk00002.dat");
            let retained_path = blocks_dir.join("blk00003.dat");
            let current_path = blocks_dir.join("blk00004.dat");
            let reclaimable_key = bitcoin_rs_storage::block_file_max_height_key(1);
            let stuck_key = bitcoin_rs_storage::block_file_max_height_key(2);
            let retained_key = bitcoin_rs_storage::block_file_max_height_key(3);

            {
                let seeded = NodeState::open(config.clone(), None)?;
                let authority = seeded.storage.commit_authority();
                let store = authority.store();
                let mut batch = store.new_batch();
                batch.put(
                    ColumnFamily::UtxoMeta,
                    b"node:pruneheight",
                    &60_u32.to_be_bytes(),
                );
                batch.put(
                    ColumnFamily::UtxoMeta,
                    b"node:prune_executed",
                    &60_u32.to_be_bytes(),
                );
                batch.put(
                    bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                    &reclaimable_key,
                    &bitcoin_rs_storage::encode_block_file_max_height(59),
                );
                batch.put(
                    bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                    &stuck_key,
                    &bitcoin_rs_storage::encode_block_file_max_height(58),
                );
                batch.put(
                    bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                    &retained_key,
                    &bitcoin_rs_storage::encode_block_file_max_height(60),
                );
                store.write(batch)?;
                std::fs::write(&reclaimable_path, b"orphaned-flat-file")?;
                std::fs::create_dir(&stuck_path)?;
                std::fs::write(&retained_path, b"retained-flat-file")?;
                std::fs::write(&current_path, b"")?;
            }

            let reopened = NodeState::open(config, None)?;
            assert!(
                reopened.prune_trigger.is_none(),
                "manual pruning must not spawn an automatic prune worker"
            );
            assert!(
                std::fs::metadata(&reclaimable_path).is_err(),
                "manual prune open must reclaim orphaned flat block files below the executed frontier"
            );
            assert!(
                retained_path.exists(),
                "files at or above the executed frontier must remain"
            );
            let authority = reopened.storage.commit_authority();
            let store = authority.store();
            assert!(
                store
                    .get(bitcoin_rs_storage::pruning::BLOCK_DATA_CF, &reclaimable_key)?
                    .is_none(),
                "reclaimed orphan metadata must be deleted"
            );
            assert!(
                store
                    .get(bitcoin_rs_storage::pruning::BLOCK_DATA_CF, &stuck_key)?
                    .is_some(),
                "unlinkable orphan metadata must remain queued for retry"
            );
            assert!(
                store
                    .get(bitcoin_rs_storage::pruning::BLOCK_DATA_CF, &retained_key)?
                    .is_some(),
                "retained file metadata must remain"
            );
            Ok(())
        }

        #[test]
        fn preserved_bytes_apply_matches_lazy_serialization() -> Result<(), TestError> {
            let local = BlockImage::from_local(
                bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
            );
            let hash = Hash256::from_le_bytes(local.block_hash().as_bytes());
            let preserved = BlockImage::from_raw(local.bytes().clone()).map_err(|error| {
                TestError::message(format!("genesis bytes are canonical: {error}"))
            })?;

            let dir_a = tempfile::tempdir()?;
            let mut config_a = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config_a.data_dir = dir_a.path().join("node-a");
            config_a.p2p.listen.clear();
            config_a.storage.prune_target_mb = 0;
            let state_a = NodeState::open(config_a, None)?;
            state_a.apply_block(&local)?;

            let dir_b = tempfile::tempdir()?;
            let mut config_b = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config_b.data_dir = dir_b.path().join("node-b");
            config_b.p2p.listen.clear();
            config_b.storage.prune_target_mb = 0;
            let state_b = NodeState::open(config_b, None)?;
            state_b.chainstate().apply_block(&preserved)?;

            let body_a = state_a
                .chainstate()
                .block_body_store()
                .ok_or_else(|| TestError::message("running node has no body store"))?
                .load_block_body(0, hash)?
                .ok_or_else(|| TestError::message("apply_block body missing"))?;
            let body_b = state_b
                .chainstate()
                .block_body_store()
                .ok_or_else(|| TestError::message("running node has no body store"))?
                .load_block_body(0, hash)?
                .ok_or_else(|| TestError::message("preserved-byte apply body missing"))?;
            assert_eq!(body_a, body_b);
            Ok(())
        }

        #[test]
        fn prune_waits_for_chain_transition_and_revalidates_applied_tip() -> Result<(), TestError> {
            use std::time::Duration;

            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.storage.prune_target_mb = 1;
            let state = NodeState::open(config.clone(), None)?;
            publish_applied_tip_height(&state, 11 + CORE_REORG_SAFETY_MARGIN);
            let Some(service) = state.prune_service() else {
                return Err(TestError::message(
                    "prune service should exist when prune_target_mb > 0",
                ));
            };

            let handles = state.chainstate();
            let barrier = state.stable_read();
            let transition = barrier.lock();
            let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
            let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
            let (done_while_locked, result) =
                std::thread::scope(|scope| -> Result<_, TestError> {
                    let service = Arc::clone(&service);
                    let worker = scope.spawn(move || {
                        let _ = started_tx.send(());
                        let result = service.prune_to_height(11);
                        let _ = done_tx.send(());
                        result
                    });
                    started_rx.recv_timeout(Duration::from_secs(5))?;
                    let done_while_locked = done_rx.recv_timeout(Duration::from_millis(100));
                    publish_applied_tip_height(&state, 10 + CORE_REORG_SAFETY_MARGIN);
                    drop(transition);
                    let result = worker
                        .join()
                        .map_err(|_| TestError::message("prune worker panicked"))?;
                    Ok((done_while_locked, result))
                })?;
            let status_after = service.status();
            drop(service);
            drop(handles);
            drop(state);
            let reopened = NodeState::open(config, None)?;
            let Some(reopened_service) = reopened.prune_service() else {
                return Err(TestError::message(
                    "prune service should exist after reopen",
                ));
            };

            assert!(
                matches!(
                    done_while_locked,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ),
                "pruning entered while another chain transition held authority"
            );
            assert!(
                matches!(
                    &result,
                    Err(PruneServiceError::Failed(message))
                        if message == "prune height is within reorg safety margin"
                ),
                "pruning did not reject the tip observed under authority: {result:?}"
            );
            assert_eq!(status_after.pruneheight, None);
            assert_eq!(reopened_service.status().pruneheight, None);
            Ok(())
        }

        #[test]
        fn prune_refuses_after_apply_admission_closes() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.storage.prune_target_mb = 1;
            let state = NodeState::open(config, None)?;
            publish_applied_tip_height(&state, 11 + CORE_REORG_SAFETY_MARGIN);
            let Some(service) = state.prune_service() else {
                return Err(TestError::message(
                    "prune service should exist when prune_target_mb > 0",
                ));
            };

            state.chainstate().fail_closed_for_recovery();
            let result = service.prune_to_height(11);

            assert!(
                matches!(
                    &result,
                    Err(PruneServiceError::Failed(message))
                        if message == "block apply rejected because clean shutdown has begun"
                ),
                "pruning ignored closed chain-mutation admission: {result:?}"
            );
            assert_eq!(service.status().pruneheight, None);
            Ok(())
        }

        #[test]
        fn prune_to_height_advances_published_height() -> Result<(), TestError> {
            use bitcoin_rs_storage::FlatFileBlockStore;
            use bitcoin_rs_storage::KvStore;
            use bitcoin_rs_storage::pruning::load_pruneheight;
            use bitcoin_rs_wire::context::PruneService;
            use std::sync::atomic::AtomicU32;

            let dir = tempfile::tempdir()?;
            let mut authority_config =
                crate::NodeConfig::default_for_network(crate::Network::Regtest);
            authority_config.data_dir = dir.path().join("authority");
            authority_config.p2p.listen.clear();
            let authority_state = NodeState::open(authority_config, None)?;
            publish_applied_tip_height(&authority_state, 12 + CORE_REORG_SAFETY_MARGIN);
            let data_dir = dir.path().join("node");
            std::fs::create_dir_all(data_dir.join("chainstate"))?;
            let store = Arc::new(bitcoin_rs_storage::RocksDbStore::open_with_cache(
                data_dir.join("chainstate"),
                0,
            )?);
            let block_files = Arc::new(FlatFileBlockStore::open(&data_dir)?);
            let hash = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[10_u8; 32]);
            let mut seed = store.new_batch();
            seed.put(
                bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                &bitcoin_rs_storage::pruning::block_body_key(10, hash),
                &bitcoin_rs_storage::BlockFilePosition {
                    file_no: 0,
                    offset: 0,
                    len: 1,
                }
                .encode(),
            );
            seed.put(
                bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                &bitcoin_rs_storage::block_file_max_height_key(0),
                &bitcoin_rs_storage::encode_block_file_max_height(10),
            );
            store.write(seed)?;
            let service = Arc::new(super::super::storage::NodePruneService::new(
                Arc::clone(&store),
                Arc::clone(&block_files),
                authority_state.chainstate(),
                Arc::new(AtomicU32::new(11 + CORE_REORG_SAFETY_MARGIN)),
                Arc::new(bitcoin_rs_storage::RetentionRegistry::new()),
            )?);

            let lower_result = service
                .prune_to_height(11)
                .map_err(|err| TestError::message(format!("lower prune failed: {err}")))?;
            let higher_result = service
                .prune_to_height(12)
                .map_err(|err| TestError::message(format!("higher prune failed: {err}")))?;
            assert_eq!(lower_result.pruneheight, 11);
            assert_eq!(higher_result.pruneheight, 12);

            assert_eq!(service.status().pruneheight, Some(12));
            assert_eq!(load_pruneheight(&*store)?, Some(12));
            let reopened = super::super::storage::NodePruneService::new(
                store,
                block_files,
                authority_state.chainstate(),
                Arc::new(AtomicU32::new(11 + CORE_REORG_SAFETY_MARGIN)),
                Arc::new(bitcoin_rs_storage::RetentionRegistry::new()),
            )?;
            assert_eq!(reopened.status().pruneheight, Some(12));
            Ok(())
        }

        #[test]
        fn automatic_prune_executes_only_its_selected_height() -> Result<(), TestError> {
            use std::sync::atomic::{AtomicU32, Ordering};

            let dir = tempfile::tempdir()?;
            let mut authority_config =
                crate::NodeConfig::default_for_network(crate::Network::Regtest);
            authority_config.data_dir = dir.path().join("authority");
            authority_config.p2p.listen.clear();
            let authority_state = NodeState::open(authority_config, None)?;
            publish_applied_tip_height(&authority_state, 400);
            let data_dir = dir.path().join("node");
            std::fs::create_dir_all(data_dir.join("chainstate"))?;
            let store = Arc::new(bitcoin_rs_storage::MemoryKvStore::default());
            let block_files = Arc::new(bitcoin_rs_storage::FlatFileBlockStore::open(&data_dir)?);
            let hash = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[1_u8; 32]);
            let mut seed = store.new_batch();
            for height in 1..=400_u32 {
                seed.put(
                    bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                    &bitcoin_rs_storage::pruning::block_body_key(height, hash),
                    &bitcoin_rs_storage::BlockFilePosition {
                        file_no: 0,
                        offset: u64::from(height) * 64,
                        len: 3000,
                    }
                    .encode(),
                );
            }
            seed.put(
                bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                &bitcoin_rs_storage::block_file_max_height_key(0),
                &bitcoin_rs_storage::encode_block_file_max_height(400),
            );
            store.write(seed)?;
            let durable_tip_height = Arc::new(AtomicU32::new(120));
            let service = Arc::new(super::super::storage::NodePruneService::new_with_target(
                Arc::clone(&store),
                block_files,
                authority_state.chainstate(),
                Arc::clone(&durable_tip_height),
                Arc::new(bitcoin_rs_storage::RetentionRegistry::new()),
                Some(1024 * 1024),
            )?);
            let manual = service.prune_to_height(100).map_err(|error| {
                TestError::message(format!("capped manual prune failed: {error}"))
            })?;
            assert_eq!(manual.pruneheight, 100);
            durable_tip_height.store(400, Ordering::SeqCst);
            let automatic = service
                .prune_to_target()
                .map_err(|error| TestError::message(format!("automatic prune failed: {error}")))?
                .ok_or_else(|| TestError::message("automatic prune selected nothing"))?;
            assert_eq!(automatic.pruneheight, 52);
            assert_eq!(service.status().pruneheight, Some(52));
            let body_key = |height| bitcoin_rs_storage::pruning::block_body_key(height, hash);
            assert!(
                store
                    .get(bitcoin_rs_storage::pruning::BLOCK_DATA_CF, &body_key(70))?
                    .is_some(),
                "automatic prune must retain bodies at and above its selected cutoff"
            );
            assert!(
                store
                    .get(bitcoin_rs_storage::pruning::BLOCK_DATA_CF, &body_key(50))?
                    .is_none()
            );
            assert_eq!(
                bitcoin_rs_storage::pruning::load_pruneheight(&*store)?,
                Some(100)
            );
            Ok(())
        }

        #[test]
        fn automatic_prune_recovers_orphans_without_a_new_selection() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut authority_config =
                crate::NodeConfig::default_for_network(crate::Network::Regtest);
            authority_config.data_dir = dir.path().join("authority");
            authority_config.p2p.listen.clear();
            let authority_state = NodeState::open(authority_config, None)?;
            publish_applied_tip_height(&authority_state, 400);
            let data_dir = dir.path().join("node");
            std::fs::create_dir_all(data_dir.join("chainstate"))?;
            let store = Arc::new(bitcoin_rs_storage::MemoryKvStore::default());
            let block_files = Arc::new(bitcoin_rs_storage::FlatFileBlockStore::open(&data_dir)?);
            let hash = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[2_u8; 32]);
            let mut seed = store.new_batch();
            for height in 1..=400_u32 {
                seed.put(
                    bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                    &bitcoin_rs_storage::pruning::block_body_key(height, hash),
                    &bitcoin_rs_storage::BlockFilePosition {
                        file_no: 0,
                        offset: u64::from(height) * 64,
                        len: 10,
                    }
                    .encode(),
                );
            }
            seed.put(
                bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                &bitcoin_rs_storage::block_file_max_height_key(0),
                &bitcoin_rs_storage::encode_block_file_max_height(400),
            );
            store.write(seed)?;
            let service = Arc::new(super::super::storage::NodePruneService::new_with_target(
                Arc::clone(&store),
                block_files,
                authority_state.chainstate(),
                Arc::new(std::sync::atomic::AtomicU32::new(400)),
                Arc::new(bitcoin_rs_storage::RetentionRegistry::new()),
                Some(1024 * 1024),
            )?);
            service
                .prune_to_height(60)
                .map_err(|error| TestError::message(format!("manual prune failed: {error}")))?;
            let orphan_path = data_dir.join("blocks").join("blk00001.dat");
            std::fs::write(&orphan_path, b"orphaned-flat-file")?;
            let orphan_max_key = bitcoin_rs_storage::block_file_max_height_key(1);
            let mut orphaned = store.new_batch();
            orphaned.put(
                bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                &orphan_max_key,
                &bitcoin_rs_storage::encode_block_file_max_height(59),
            );
            store.write(orphaned)?;
            let selected = service
                .prune_to_target()
                .map_err(|error| TestError::message(format!("automatic prune failed: {error}")))?;
            assert!(
                selected.is_none(),
                "remaining bodies already fit the target"
            );
            assert!(
                std::fs::metadata(&orphan_path).is_err(),
                "automatic prune must reclaim orphaned files without a new selection"
            );
            assert!(
                store
                    .get(bitcoin_rs_storage::pruning::BLOCK_DATA_CF, &orphan_max_key)?
                    .is_none()
            );
            assert!(
                store
                    .get(
                        bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                        &bitcoin_rs_storage::pruning::block_body_key(60, hash)
                    )?
                    .is_some()
            );
            assert_eq!(
                bitcoin_rs_storage::pruning::load_pruneheight(&*store)?,
                Some(60)
            );
            Ok(())
        }

        #[test]
        fn drop_bounds_shutdown_while_a_pass_holds_the_prune_fence() -> Result<(), TestError> {
            use bitcoin_rs_wire::context::{PruneResult, PruneServiceError, PruneStatus};
            use std::time::Duration;

            struct StalledPruneService {
                chainstate: Arc<bitcoin_rs_chain::Chainstate>,
                entered_tx: crossbeam_channel::Sender<()>,
                release_rx: crossbeam_channel::Receiver<()>,
            }

            impl PruneService for StalledPruneService {
                fn prune_to_height(
                    &self,
                    _requested_height: u32,
                ) -> core::result::Result<PruneResult, PruneServiceError> {
                    Ok(PruneResult { pruneheight: 0 })
                }

                fn prune_to_target(
                    &self,
                ) -> core::result::Result<Option<PruneResult>, PruneServiceError> {
                    let _ = self.chainstate.prune_at_applied_tip(|_tip| {
                        let _ = self.entered_tx.send(());
                        let _ = self.release_rx.recv();
                    });
                    Ok(None)
                }

                fn status(&self) -> PruneStatus {
                    PruneStatus {
                        pruned: true,
                        pruneheight: None,
                        automatic_pruning: Some(true),
                        prune_target_size: None,
                    }
                }
            }

            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.storage.prune_target_mb = 0;
            let mut state = NodeState::open(config, None)?;
            let (entered_tx, entered_rx) = crossbeam_channel::bounded::<()>(1);
            let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(1);
            let chainstate = state.chainstate();
            let stalled = Arc::new(StalledPruneService {
                chainstate,
                entered_tx,
                release_rx,
            });
            let stalled_erase: Arc<dyn PruneService> = stalled.clone();
            let trigger = Arc::new(super::super::storage::AutomaticPruneTrigger::spawn(
                Arc::downgrade(&stalled_erase),
            )?);
            drop(stalled_erase);
            trigger.request();
            state.prune_trigger = Some(Arc::clone(&trigger));
            if entered_rx.recv_timeout(Duration::from_secs(5)).is_err() {
                let _ = release_tx.send(());
                drop(state);
                drop(stalled);
                return Err(TestError::message(
                    "stalled prune pass did not enter prune fence",
                ));
            }

            let (dropped_tx, dropped_rx) = crossbeam_channel::bounded::<()>(1);
            let drop_thread = std::thread::spawn(move || {
                drop(state);
                let _ = dropped_tx.send(());
            });
            let completed = matches!(dropped_rx.recv_timeout(Duration::from_secs(9)), Ok(()));
            let _ = release_tx.send(());
            let drop_joined = drop_thread.join();
            drop_joined.map_err(|_| TestError::message("node state drop thread panicked"))?;
            let release_deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                if Arc::strong_count(&stalled) == 1 {
                    let _ = Arc::try_unwrap(stalled).map_err(|_| {
                        TestError::message("automatic prune worker did not release its reference")
                    })?;
                    break;
                }
                if std::time::Instant::now() >= release_deadline {
                    drop(stalled);
                    return Err(TestError::message(
                        "automatic prune worker did not release its reference",
                    ));
                }
                std::thread::yield_now();
            }
            if !completed {
                return Err(TestError::message(
                    "NodeState::drop waited past the shutdown deadline on a stalled prune pass",
                ));
            }
            Ok(())
        }

        fn body_rows(
            data_dir: &std::path::Path,
            body_len: u32,
        ) -> Result<
            (
                Arc<bitcoin_rs_storage::MemoryKvStore>,
                Arc<bitcoin_rs_storage::FlatFileBlockStore>,
            ),
            TestError,
        > {
            std::fs::create_dir_all(data_dir.join("chainstate"))?;
            let store = Arc::new(bitcoin_rs_storage::MemoryKvStore::default());
            let block_files = Arc::new(bitcoin_rs_storage::FlatFileBlockStore::open(data_dir)?);
            let hash = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[3_u8; 32]);
            let mut seed = store.new_batch();
            for height in 1..=400_u32 {
                seed.put(
                    bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                    &bitcoin_rs_storage::pruning::block_body_key(height, hash),
                    &bitcoin_rs_storage::BlockFilePosition {
                        file_no: 0,
                        offset: u64::from(height) * 8192,
                        len: body_len,
                    }
                    .encode(),
                );
            }
            seed.put(
                bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                &bitcoin_rs_storage::block_file_max_height_key(0),
                &bitcoin_rs_storage::encode_block_file_max_height(400),
            );
            store.write(seed)?;
            Ok((store, block_files))
        }

        #[test]
        fn automatic_prune_continues_past_an_unlinkable_orphan() -> Result<(), TestError> {
            use bitcoin_rs_storage::KvStore;
            use bitcoin_rs_storage::pruning::block_body_key;
            use std::sync::atomic::AtomicU32;

            let dir = tempfile::tempdir()?;
            let mut authority_config =
                crate::NodeConfig::default_for_network(crate::Network::Regtest);
            authority_config.data_dir = dir.path().join("authority");
            authority_config.p2p.listen.clear();
            let authority_state = NodeState::open(authority_config, None)?;
            publish_applied_tip_height(&authority_state, 400);
            let data_dir = dir.path().join("node");
            let (store, block_files) = body_rows(&data_dir, 6000)?;
            let service = Arc::new(super::super::storage::NodePruneService::new_with_target(
                Arc::clone(&store),
                Arc::clone(&block_files),
                authority_state.chainstate(),
                Arc::new(AtomicU32::new(400)),
                Arc::new(bitcoin_rs_storage::RetentionRegistry::new()),
                Some(2 * 1024 * 1024),
            )?);
            service
                .prune_to_height(10)
                .map_err(|error| TestError::message(format!("seed prune failed: {error}")))?;

            let stuck_path = block_files.file_path(1);
            let reclaimable_path = block_files.file_path(2);
            std::fs::create_dir(&stuck_path)?;
            std::fs::write(&reclaimable_path, b"orphaned-flat-file")?;
            let stuck_key = bitcoin_rs_storage::block_file_max_height_key(1);
            let reclaimable_key = bitcoin_rs_storage::block_file_max_height_key(2);
            let mut orphans = store.new_batch();
            orphans.put(
                bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                &stuck_key,
                &bitcoin_rs_storage::encode_block_file_max_height(5),
            );
            orphans.put(
                bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                &reclaimable_key,
                &bitcoin_rs_storage::encode_block_file_max_height(6),
            );
            store.write(orphans)?;

            let result = service
                .prune_to_target()
                .map_err(|error| TestError::message(format!("automatic prune failed: {error}")))?
                .ok_or_else(|| TestError::message("automatic prune selected nothing"))?;
            let hash = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[3_u8; 32]);
            assert!(result.pruneheight > 10);
            assert!(
                std::fs::metadata(&reclaimable_path).is_err(),
                "reclaimable orphan must still be unlinked past a stuck sibling"
            );
            assert!(
                store
                    .get(bitcoin_rs_storage::pruning::BLOCK_DATA_CF, &reclaimable_key)?
                    .is_none()
            );
            assert!(
                store
                    .get(bitcoin_rs_storage::pruning::BLOCK_DATA_CF, &stuck_key)?
                    .is_some(),
                "unlinkable orphan metadata must stay queued for retry"
            );
            assert!(
                store
                    .get(
                        bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                        &block_body_key(20, hash)
                    )?
                    .is_none(),
                "automatic pass must still prune over-target bodies past a stuck orphan"
            );
            Ok(())
        }

        #[test]
        fn manual_prune_reads_the_standing_height_under_the_transition_fence()
        -> Result<(), TestError> {
            use bitcoin_rs_storage::KvStore;
            use bitcoin_rs_storage::pruning::block_body_key;
            use std::sync::atomic::AtomicU32;

            let dir = tempfile::tempdir()?;
            let mut authority_config =
                crate::NodeConfig::default_for_network(crate::Network::Regtest);
            authority_config.data_dir = dir.path().join("authority");
            authority_config.p2p.listen.clear();
            let authority_state = NodeState::open(authority_config, None)?;
            publish_applied_tip_height(&authority_state, 400);
            let (store, block_files) = body_rows(&dir.path().join("node"), 10)?;
            let retention = Arc::new(bitcoin_rs_storage::RetentionRegistry::new());
            let lease = retention
                .acquire(6)
                .map_err(|error| TestError::message(error.to_string()))?;
            let service = Arc::new(super::super::storage::NodePruneService::new(
                Arc::clone(&store),
                block_files,
                authority_state.chainstate(),
                Arc::new(AtomicU32::new(400)),
                Arc::clone(&retention),
            )?);
            let later_request = Arc::downgrade(&service);
            service.set_before_execute(move || {
                let Some(service) = later_request.upgrade() else {
                    panic!("prune service released");
                };
                let later = service
                    .prune_to_height(10)
                    .unwrap_or_else(|error| panic!("later manual prune failed: {error}"));
                assert_eq!(later.pruneheight, 10, "the later request prunes first");
                drop(lease);
            });

            let first = service
                .prune_to_height(5)
                .map_err(|error| TestError::message(error.to_string()))?;
            let hash = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[3_u8; 32]);

            assert_eq!(
                first.pruneheight, 10,
                "a request that enters the fence after a higher one reports the higher prune height"
            );
            assert_eq!(service.status().pruneheight, Some(10));
            assert!(
                store
                    .get(
                        bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                        &block_body_key(9, hash)
                    )?
                    .is_none(),
                "manual prune entering the fence second must execute the standing height 10"
            );
            Ok(())
        }

        #[test]
        fn automatic_prune_publishes_the_executed_frontier() -> Result<(), TestError> {
            use bitcoin_rs_storage::KvStore;
            use bitcoin_rs_storage::pruning::{ExecutedFrontier, block_body_key, load_pruneheight};
            use std::sync::atomic::AtomicU32;

            const BODY_LEN: u32 = 6000;
            const LEASE_FLOOR: u32 = 30;

            let dir = tempfile::tempdir()?;
            let mut authority_config =
                crate::NodeConfig::default_for_network(crate::Network::Regtest);
            authority_config.data_dir = dir.path().join("authority");
            authority_config.p2p.listen.clear();
            let authority_state = NodeState::open(authority_config, None)?;
            publish_applied_tip_height(&authority_state, 400);
            let (store, block_files) = body_rows(&dir.path().join("node"), BODY_LEN)?;
            let retention = Arc::new(bitcoin_rs_storage::RetentionRegistry::new());
            let lease = retention
                .acquire(LEASE_FLOOR)
                .map_err(|error| TestError::message(error.to_string()))?;
            let service = Arc::new(super::super::storage::NodePruneService::new_with_target(
                Arc::clone(&store),
                Arc::clone(&block_files),
                authority_state.chainstate(),
                Arc::new(AtomicU32::new(400)),
                Arc::clone(&retention),
                Some(2 * 1024 * 1024),
            )?);

            let result = service
                .prune_to_target()
                .map_err(|error| TestError::message(error.to_string()))?
                .ok_or_else(|| TestError::message("automatic prune selected nothing"))?;
            let hash = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[3_u8; 32]);
            let frontier = ExecutedFrontier::reconstruct(&*store)
                .map_err(|error| TestError::message(error.to_string()))?
                .height();
            let selected = load_pruneheight(&*store)
                .map_err(|error| TestError::message(error.to_string()))?
                .ok_or_else(|| TestError::message("no requested prune height"))?;
            drop(lease);

            assert!(
                frontier > 0 && frontier < selected,
                "the lease must limit deletion: executed {frontier}, requested {selected}"
            );
            assert_eq!(frontier, LEASE_FLOOR);
            assert_eq!(result.pruneheight, frontier);
            assert_eq!(service.status().pruneheight, Some(frontier));
            assert!(selected > LEASE_FLOOR);
            assert!(
                store
                    .get(
                        bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                        &block_body_key(LEASE_FLOOR, hash)
                    )?
                    .is_some()
            );
            assert!(
                store
                    .get(
                        bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                        &block_body_key(LEASE_FLOOR - 1, hash)
                    )?
                    .is_none()
            );

            let reopened = super::super::storage::NodePruneService::new_with_target(
                Arc::clone(&store),
                block_files,
                authority_state.chainstate(),
                Arc::new(AtomicU32::new(400)),
                Arc::new(bitcoin_rs_storage::RetentionRegistry::seeded(
                    ExecutedFrontier::new(frontier),
                )),
                Some(2 * 1024 * 1024),
            )?;
            assert_eq!(reopened.status().pruneheight, Some(frontier));
            Ok(())
        }
    }
    mod recovery {
        use super::*;
        use crate::state::open::NodeOpenError;
        use crate::test_support::TestError;
        use sonic_rs::JsonValueTrait as _;

        const CRASH_TEST_BACKEND_ENV: &str = "BITCOIN_RS_CRASH_TEST_BACKEND";

        fn crash_test_backend(
            default: bitcoin_rs_storage::StorageBackend,
        ) -> bitcoin_rs_storage::StorageBackend {
            let value = match std::env::var(CRASH_TEST_BACKEND_ENV) {
                Ok(value) => value,
                Err(std::env::VarError::NotPresent) => return default,
                Err(error) => panic!("invalid {CRASH_TEST_BACKEND_ENV}: {error}"),
            };
            let backend: bitcoin_rs_storage::StorageBackend = match value.parse() {
                Ok(backend) => backend,
                Err(error) => panic!("invalid {CRASH_TEST_BACKEND_ENV} {value:?}: {error}"),
            };
            assert!(
                backend.is_compiled_in(),
                "BITCOIN_RS_CRASH_TEST_BACKEND {value:?} is not compiled into this test binary"
            );
            backend
        }

        #[test]
        fn full_revalidation_marker_is_sticky_in_the_datadir() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            std::fs::create_dir_all(&config.data_dir)?;
            let marker = config
                .data_dir
                .join(bitcoin_rs_storage::recovery_evidence::FULL_REVALIDATION_MARKER);
            std::fs::write(&marker, b"force full validation\n")?;

            assert!(requires_full_revalidation(&config.data_dir));
            Ok(())
        }

        #[test]
        fn invalidate_block_settles_disconnect_debt() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir.clone();
            config.p2p.listen.clear();
            config.storage.backend = crash_test_backend(config.storage.backend);
            let state = NodeState::open(config.clone(), None)?;
            let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                genesis.clone(),
            ))?;
            let block_one = regtest_fixture::mined_regtest_child_at_time(
                genesis.block_hash(),
                genesis.header.time + 1,
                1,
            )?;
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block_one.clone(),
            ))?;
            state.publish_checkpoint()?;

            let block_two = regtest_fixture::mined_regtest_child_at_time(
                block_one.block_hash(),
                genesis.header.time + 2,
                2,
            )?;
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block_two.clone(),
            ))?;

            crate::reorg::invalidate_block(
                &state.chainstate(),
                &state.chain_followers(),
                Hash256::from(block_two.block_hash()),
            )?;

            let head = state
                .storage
                .durable_head()
                .load()?
                .ok_or(TestError::Missing("durable head"))?;
            assert_eq!(head.height, 1);
            assert_eq!(head.tip, Hash256::from(block_one.block_hash()));
            assert!(
                state.undo_store().load_disconnect_marker()?.is_none(),
                "settling debt against the engine disarms the disconnect marker"
            );
            let tip = state
                .chainstate()
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("applied tip after invalidation"))?;
            assert_eq!(tip.height, 1);
            assert_eq!(tip.hash, Hash256::from(block_one.block_hash()));

            drop(state);
            let reopened = NodeState::open(config, None)?;
            let reopened_tip = reopened
                .chainstate()
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("reopened tip"))?;
            assert_eq!(reopened_tip.height, 1);
            assert_eq!(reopened_tip.hash, Hash256::from(block_one.block_hash()));
            Ok(())
        }

        #[test]
        fn below_base_invalidate_settles_debt_against_engine() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir.clone();
            config.p2p.listen.clear();
            config.storage.backend = crash_test_backend(config.storage.backend);
            let state = NodeState::open(config.clone(), None)?;
            let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                genesis.clone(),
            ))?;
            let block_one = regtest_fixture::mined_regtest_child_at_time(
                genesis.block_hash(),
                genesis.header.time + 1,
                1,
            )?;
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block_one.clone(),
            ))?;
            state.publish_checkpoint()?;
            let block_two = regtest_fixture::mined_regtest_child_at_time(
                block_one.block_hash(),
                genesis.header.time + 2,
                2,
            )?;
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block_two,
            ))?;

            crate::reorg::invalidate_block(
                &state.chainstate(),
                &state.chain_followers(),
                Hash256::from(block_one.block_hash()),
            )?;

            let head = state
                .storage
                .durable_head()
                .load()?
                .ok_or(TestError::Missing("durable head"))?;
            assert_eq!(
                (head.height, head.tip),
                (0, Hash256::from(genesis.block_hash())),
                "settlement must record the rolled-back head in the engine"
            );
            assert!(
                state.undo_store().load_disconnect_marker()?.is_none(),
                "settling debt against the engine disarms the disconnect marker"
            );
            let tip = state
                .chainstate()
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("applied tip after invalidation"))?;
            assert_eq!(
                (tip.height, tip.hash),
                (0, Hash256::from(genesis.block_hash()))
            );

            let mut previous = genesis.block_hash();
            for height in 1..=2 {
                let replacement = regtest_fixture::mined_regtest_child_at_time(
                    previous,
                    genesis.header.time + 10 + height,
                    height,
                )?;
                previous = replacement.block_hash();
                state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                    replacement,
                ))?;
            }
            let tip = state
                .chainstate()
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("rebuilt tip"))?;
            assert_eq!(tip.height, 2);

            drop(state);
            let reopened = NodeState::open(config, None)?;
            let reopened_tip = reopened
                .chainstate()
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("reopened tip"))?;
            assert_eq!(
                (reopened_tip.height, reopened_tip.hash),
                (2, Hash256::from(previous)),
            );
            Ok(())
        }

        #[test]
        fn invalidate_preflights_first_replacement_body_before_disconnect() -> Result<(), TestError>
        {
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node-invalidate-preflight");
            config.p2p.listen.clear();
            config.storage.backend = crash_test_backend(config.storage.backend);
            let state = NodeState::open(config, None)?;
            let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                genesis.clone(),
            ))?;
            let block_one = regtest_fixture::mined_regtest_child_at_time(
                genesis.block_hash(),
                genesis.header.time + 1,
                1,
            )?;
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block_one.clone(),
            ))?;
            let block_two = regtest_fixture::mined_regtest_child_at_time(
                block_one.block_hash(),
                genesis.header.time + 2,
                2,
            )?;
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block_two,
            ))?;
            let before = state
                .chainstate()
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("active tip"))?;

            let replacement = regtest_fixture::mined_regtest_child_at_time(
                genesis.block_hash(),
                genesis.header.time + 20,
                1,
            )?;
            let genesis_id = state
                .chainstate()
                .block_tree()
                .read()
                .lookup(Hash256::from(genesis.block_hash()))
                .ok_or(TestError::Missing("genesis node"))?;
            crate::sync::fixture_insert_header_node(
                &state.chainstate(),
                genesis_id,
                replacement.header,
                bitcoin_rs_chain::chain::node::NodeStatus::HeaderValid,
            )?;

            let result = crate::reorg::invalidate_block(
                &state.chainstate(),
                &state.chain_followers(),
                Hash256::from(block_one.block_hash()),
            );

            assert!(matches!(
                result,
                Err(crate::reorg::ReorgError::MissingBody {
                    hash,
                    height: 1,
                }) if hash == Hash256::from(replacement.block_hash())
            ));
            assert_eq!(
                state
                    .chainstate()
                    .applied_tip()
                    .load_full()
                    .map(|tip| tip.hash),
                Some(before.hash),
                "missing first replacement body must be discovered before disconnect"
            );
            Ok(())
        }

        #[test]
        fn switch_to_branch_settles_disconnect_debt() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir.clone();
            config.p2p.listen.clear();
            config.storage.backend = crash_test_backend(config.storage.backend);
            let state = NodeState::open(config.clone(), None)?;
            let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                genesis.clone(),
            ))?;
            let block_one = regtest_fixture::mined_regtest_child_at_time(
                genesis.block_hash(),
                genesis.header.time + 1,
                1,
            )?;
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block_one,
            ))?;
            state.publish_checkpoint()?;

            let genesis_id = state
                .chainstate()
                .block_tree()
                .read()
                .lookup(Hash256::from(genesis.block_hash()))
                .ok_or(TestError::Missing("genesis node"))?;
            let mut parent = genesis_id;
            let mut previous_hash = genesis.block_hash();
            let mut fork_bodies = HashMap::new();
            for height in 1..=2 {
                let block = regtest_fixture::mined_regtest_child_at_time(
                    previous_hash,
                    genesis.header.time + 10 + height,
                    height,
                )?;
                let node_id = crate::sync::fixture_insert_header_node(
                    &state.chainstate(),
                    parent,
                    block.header,
                    bitcoin_rs_chain::chain::node::NodeStatus::HeaderValid,
                )?;
                fork_bodies.insert(
                    Hash256::from(block.block_hash()),
                    bitcoin_rs_consensus::primitives::BlockImage::from_local(block.clone()),
                );
                parent = node_id;
                previous_hash = block.block_hash();
            }

            let handles = state.chainstate();
            crate::reorg::switch_to_branch(
                &handles,
                &state.chain_followers(),
                parent,
                |hash| fork_bodies.get(&hash).cloned(),
                |_| {},
            )?;

            let head = state
                .storage
                .durable_head()
                .load()?
                .ok_or(TestError::Missing("durable head"))?;
            assert_eq!(head.height, 2);
            assert_eq!(head.tip, Hash256::from(previous_hash));
            assert!(state.undo_store().load_disconnect_marker()?.is_none());
            let tip = handles
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("applied tip after branch switch"))?;
            assert_eq!(tip.height, 2);
            assert_eq!(tip.hash, Hash256::from(previous_hash));

            drop(handles);
            drop(state);
            let reopened = NodeState::open(config, None)?;
            let reopened_tip = reopened
                .chainstate()
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("reopened tip"))?;
            assert_eq!(reopened_tip.height, 2);
            assert_eq!(reopened_tip.hash, Hash256::from(previous_hash));
            Ok(())
        }

        #[test]
        fn witness_is_published_only_after_current_root_sync() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir.clone();
            config.p2p.listen.clear();
            config.storage.backend = crash_test_backend(config.storage.backend);

            let state = NodeState::open(config.clone(), None)?;
            let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            let tip = state.apply_block(
                &bitcoin_rs_consensus::primitives::BlockImage::from_local(genesis),
            )?;

            state.publish_checkpoint()?;
            let witness_path = bitcoin_rs_storage::recovery_evidence::witness_path(&data_dir);
            assert!(
                witness_path.exists(),
                "witness file must exist after checkpoint publication"
            );
            let genesis_hex = config.network.genesis_block_hash().to_string_be();
            let witness =
                bitcoin_rs_storage::recovery_evidence::read_witness(&data_dir, &genesis_hex)?
                    .ok_or(TestError::Missing("durable witness"))?;
            assert_eq!(witness.height, tip.height);
            assert_eq!(witness.block_hash, tip.hash.to_string_be());
            drop(state);

            Ok(())
        }

        #[test]
        fn stale_checkpoint_restore_surfaces_warning_not_silence() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir.clone();
            config.p2p.listen.clear();
            config.storage.backend = crash_test_backend(config.storage.backend);
            config.indexes.script_index = crate::config::ScriptIndexMode::Disabled;

            let state = NodeState::open(config.clone(), None)?;
            let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                genesis,
            ))?;
            assert!(state.publish_checkpoint()?.is_some());
            drop(state);

            let genesis_hex = config.network.genesis_block_hash().to_string_be();
            let stale_witness = bitcoin_rs_storage::recovery_evidence::AppliedTipWitness::new(
                genesis_hex,
                1,
                5000,
                "cccc",
                1000,
            );
            bitcoin_rs_storage::recovery_evidence::write_witness(&data_dir, &stale_witness)?;

            let resumed = NodeState::open(config.clone(), None)?;
            let warnings = resumed.recovery_reporter().0.warnings();
            assert!(
                !warnings.is_empty(),
                "a stale checkpoint restore 5000 blocks behind the witness must \
     produce at least one rollback warning, not silence"
            );
            assert!(
                warnings.iter().any(|w| w.contains("height 5000")),
                "the warning must name the witness height; got: {warnings:?}"
            );
            assert_eq!(
                resumed.resume_source(),
                ResumeSource::Checkpoint,
                "the checkpoint is still accepted — it is valid, just stale"
            );
            Ok(())
        }

        type ForkFixture = (
            tempfile::TempDir,
            NodeState,
            bitcoin_rs_chain::chain::NodeId,
            HashMap<
                bitcoin_rs_consensus::primitives::Hash256,
                bitcoin_rs_consensus::primitives::BlockImage,
            >,
        );

        fn forked_regtest_state() -> Result<ForkFixture, TestError> {
            let dir = tempfile::tempdir()?;
            let data_dir = dir.path().join("node");
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = data_dir;
            config.p2p.listen.clear();
            config.storage.backend = crash_test_backend(config.storage.backend);
            let state = NodeState::open(config, None)?;
            let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                genesis.clone(),
            ))?;
            let block_one = regtest_fixture::mined_regtest_child_at_time(
                genesis.block_hash(),
                genesis.header.time + 1,
                1,
            )?;
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block_one,
            ))?;
            state.publish_checkpoint()?;

            let genesis_id = state
                .chainstate()
                .block_tree()
                .read()
                .lookup(Hash256::from(genesis.block_hash()))
                .ok_or(TestError::Missing("genesis node"))?;
            let mut parent = genesis_id;
            let mut previous_hash = genesis.block_hash();
            let mut fork_bodies = HashMap::new();
            for height in 1..=2 {
                let block = regtest_fixture::mined_regtest_child_at_time(
                    previous_hash,
                    genesis.header.time + 10 + height,
                    height,
                )?;
                let node_id = crate::sync::fixture_insert_header_node(
                    &state.chainstate(),
                    parent,
                    block.header,
                    bitcoin_rs_chain::chain::node::NodeStatus::HeaderValid,
                )?;
                fork_bodies.insert(
                    Hash256::from(block.block_hash()),
                    bitcoin_rs_consensus::primitives::BlockImage::from_local(block.clone()),
                );
                parent = node_id;
                previous_hash = block.block_hash();
            }
            Ok((dir, state, parent, fork_bodies))
        }

        #[test]
        fn switch_to_branch_releases_retention_authority_once() -> Result<(), TestError> {
            let (_dir, state, fork_tip, fork_bodies) = forked_regtest_state()?;
            let handles = state.chainstate();
            assert_eq!(state.storage.retention().active_leases(), 0);

            crate::reorg::switch_to_branch(
                &handles,
                &state.chain_followers(),
                fork_tip,
                |hash| fork_bodies.get(&hash).cloned(),
                |_| {},
            )?;

            assert_eq!(state.storage.retention().active_leases(), 0);
            Ok(())
        }

        #[test]
        fn switch_to_branch_refuses_history_the_prune_line_crossed() -> Result<(), TestError> {
            let (_dir, state, fork_tip, fork_bodies) = forked_regtest_state()?;
            let handles = state.chainstate();
            let tip_before = handles.applied_tip().load_full().map(|tip| tip.hash);
            let reservation = state.storage.retention().reserve(5);
            reservation.commit(5);

            let outcome = crate::reorg::switch_to_branch(
                &handles,
                &state.chain_followers(),
                fork_tip,
                |hash| fork_bodies.get(&hash).cloned(),
                |_| {},
            );

            assert!(matches!(
                outcome,
                Err(crate::reorg::ReorgError::RetentionUnavailable { floor: 1, .. })
            ));
            assert_eq!(
                handles.applied_tip().load_full().map(|tip| tip.hash),
                tip_before
            );
            assert_eq!(state.storage.retention().active_leases(), 0);
            assert!(handles.prune_at_applied_tip(|_| ()).is_ok());
            Ok(())
        }

        fn applied_regtest_chain(
            heights: u32,
            checkpoint_height: u32,
        ) -> Result<(tempfile::TempDir, NodeState, crate::NodeConfig), TestError> {
            assert!((1..=heights).contains(&checkpoint_height));
            let dir = tempfile::tempdir()?;
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.path().join("node");
            config.p2p.listen.clear();
            config.storage.backend = crash_test_backend(config.storage.backend);
            config.storage.prune_target_mb = 1;
            let state = NodeState::open(config.clone(), None)?;
            let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                genesis.clone(),
            ))?;
            let mut previous = genesis.block_hash();
            let mut time = genesis.header.time;
            for height in 1..=heights {
                time += 1;
                let block = regtest_fixture::mined_regtest_child_at_time(previous, time, height)?;
                state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                    block.clone(),
                ))?;
                previous = block.block_hash();
                if height == checkpoint_height {
                    state.publish_checkpoint()?;
                }
            }
            Ok((dir, state, config))
        }

        // RCV-19
        #[test]
        fn gap_replay_keeps_the_coin_statistics_row_of_the_head() -> Result<(), TestError> {
            use bitcoin_rs_storage::ColumnFamily::UtxoMeta;

            let (_dir, state, config) = applied_regtest_chain(3, 1)?;
            let head = state
                .durable_head()
                .load()?
                .ok_or(TestError::Missing("durable head"))?;
            assert_eq!(head.height, 3);
            assert!(state.storage.coins.committed_stats(&head)?.is_some());
            let key = b"node:coin-stats";
            let unreadable_row = b"unreadable coin statistics";
            let store = state.storage.coins.store();
            let mut batch = store.new_batch();
            batch.put(UtxoMeta, key, unreadable_row);
            store.write_durable(batch)?;
            assert!(
                state.storage.coins.committed_stats(&head)?.is_none(),
                "the sentinel must replace the head's readable statistics row"
            );
            drop(state);

            let reopened = NodeState::open(config, None)?;
            assert_eq!(reopened.resume_source(), ResumeSource::Checkpoint);
            assert_eq!(reopened.durable_head().load()?, Some(head));
            let applied = reopened
                .chainstate()
                .applied_tip_snapshot()
                .ok_or(TestError::Missing("replayed applied tip"))?;
            assert_eq!((applied.height, applied.hash), (head.height, head.tip));
            assert_eq!(
                reopened
                    .storage
                    .coins
                    .store()
                    .get(UtxoMeta, key)?
                    .as_deref(),
                Some(unreadable_row.as_slice()),
                "gap replay must leave even an unreadable statistics row untouched"
            );
            let listener = reopened.chainstate().coin_stats_handle().snapshot();
            let scanned = reopened
                .chainstate()
                .utxo_reader()
                .with_stable_view(|view| {
                    bitcoin_rs_storage::utxo::stats::scan_coin_stats(view, head.height, true)
                })??;
            assert_eq!(
                (
                    listener.muhash.finalize_hash(),
                    listener.total_amount,
                    listener.utxo_count,
                    listener.bogo_size
                ),
                (
                    scanned.muhash.finalize_hash(),
                    scanned.total_amount,
                    scanned.utxo_count,
                    scanned.bogo_size
                ),
                "recovery reseeds the listener at the head after the replay"
            );
            Ok(())
        }

        #[test]
        fn missing_checkpoint_replays_durable_head_chain_at_startup() -> Result<(), TestError> {
            let (_dir, state, config) = applied_regtest_chain(2, 1)?;
            let remembered_tip = state
                .chainstate()
                .applied_tip_snapshot()
                .ok_or(TestError::Missing("applied tip"))?;
            let committed_coins = state
                .chainstate()
                .coins()
                .scan_snapshot()?
                .iter_prefix(bitcoin_rs_storage::ColumnFamily::Coins, &[])?
                .collect::<Result<Vec<_>, _>>()?;
            let root = config.data_dir.join("chainstate-checkpoints");
            let current: sonic_rs::Value =
                sonic_rs::from_slice(&std::fs::read(root.join("CURRENT"))?)?;
            let directory = current
                .get("directory")
                .and_then(|value| value.as_str())
                .ok_or_else(|| std::io::Error::other("CURRENT has no generation directory"))?;
            let image = root.join(directory).join("chainstate");
            let missing_image = root.join(directory).join("chainstate.missing");
            std::fs::rename(&image, &missing_image)?;
            drop(state);

            let open_result = NodeState::open(config.clone(), None);
            std::fs::rename(&missing_image, &image)?;
            let error = open_result.err().ok_or(TestError::UnexpectedSuccess(
                "missing checkpoint engine image was accepted",
            ))?;
            assert!(
                matches!(
                    &error,
                    NodeOpenError::Recovery(source)
                        if matches!(
                            source.as_ref(),
                            bitcoin_rs_chain::recovery::RecoveryError::CheckpointEngineImageMissing
                        )
                ),
                "unexpected missing-image refusal: {error:#}"
            );

            std::fs::remove_dir_all(root)?;
            let reopened = NodeState::open(config, None)?;
            let tip = reopened
                .chainstate()
                .applied_tip_snapshot()
                .ok_or(TestError::Missing("replayed applied tip"))?;
            assert_eq!(
                (tip.hash, tip.height),
                (remembered_tip.hash, remembered_tip.height),
                "a missing checkpoint must replay the durable head chain from genesis"
            );
            let reopened_coins = reopened
                .chainstate()
                .coins()
                .scan_snapshot()?
                .iter_prefix(bitcoin_rs_storage::ColumnFamily::Coins, &[])?
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(
                reopened_coins, committed_coins,
                "newer committed coin rows must survive the missing-image refusal"
            );
            Ok(())
        }

        #[test]
        fn committed_frame_corruption_refuses_startup_and_preserves_all_bytes()
        -> Result<(), TestError> {
            for keep_checkpoint in [false, true] {
                for corrupt_length in [false, true] {
                    let (_dir, state, config) = applied_regtest_chain(2, 2)?;
                    drop(state);
                    if !keep_checkpoint {
                        std::fs::remove_dir_all(config.data_dir.join("chainstate-checkpoints"))?;
                    }
                    let path = config.data_dir.join("blocks/blk00000.dat");
                    let mut damaged = std::fs::read(&path)?;
                    let genesis_stored = u32::from_le_bytes(damaged[44..48].try_into()?);
                    let middle = 48 + usize::try_from(genesis_stored)?;
                    assert_eq!(&damaged[middle..middle + 4], b"BRSZ");
                    if corrupt_length {
                        damaged[middle + 44..middle + 48].copy_from_slice(&u32::MAX.to_le_bytes());
                    } else {
                        damaged[middle] ^= 0xff;
                    }
                    std::fs::write(&path, &damaged)?;
                    let error =
                        NodeState::open(config, None)
                            .err()
                            .ok_or(TestError::UnexpectedSuccess(
                                "committed corruption was accepted",
                            ))?;
                    assert!(
                        matches!(
                            error,
                            NodeOpenError::Storage(
                                bitcoin_rs_storage::StorageError::IncompatibleData(_)
                            )
                        ),
                        "unexpected refusal: {error:#}"
                    );
                    assert_eq!(std::fs::read(path)?, damaged);
                }
            }
            Ok(())
        }

        #[test]
        fn startup_verification_refuses_a_corrupt_tip_body() -> Result<(), TestError> {
            use bitcoin_rs_chain::verify::VerifyError;

            let (_dir, state, config) = applied_regtest_chain(2, 2)?;
            drop(state);
            let data_dir = config.data_dir.clone();
            let path = data_dir.join("blocks/blk00000.dat");
            let mut damaged = std::fs::read(&path)?;
            *damaged.last_mut().ok_or(TestError::Missing("block file"))? ^= 0xff;
            std::fs::write(&path, &damaged)?;

            let error = NodeState::open(config, None)
                .err()
                .ok_or(TestError::UnexpectedSuccess(
                    "a damaged tip body was accepted",
                ))?;
            let NodeOpenError::StartupVerification { paths, source, .. } = &error else {
                return Err(TestError::ExpectationFailed(
                    "a damaged tip body must refuse startup verification",
                ));
            };
            assert!(
                matches!(source, VerifyError::Binding { height: 2, .. }),
                "unexpected refusal: {error:#}"
            );
            assert_eq!(
                paths.checkpoints,
                data_dir.join(bitcoin_rs_storage::checkpoint::CHECKPOINT_ROOT),
                "the operator must be pointed at the checkpoint root that holds the files"
            );
            assert!(
                paths.checkpoints.is_dir(),
                "the named checkpoint directory must exist: {}",
                paths.checkpoints.display()
            );
            assert_eq!(
                paths.txindex,
                data_dir.join(crate::state::TXINDEX_NAMESPACE),
                "the operator must be pointed at the txindex namespace directory"
            );
            assert_eq!(
                std::fs::read(&path)?,
                damaged,
                "refusing to start must not repair or truncate the block file"
            );
            Ok(())
        }

        #[test]
        fn checkpoint_resume_discards_only_incomplete_uncommitted_tail() -> Result<(), TestError> {
            use std::io::Write as _;

            let (_dir, state, config) = applied_regtest_chain(2, 2)?;
            let tip = state
                .chainstate()
                .applied_tip_snapshot()
                .ok_or(TestError::Missing("fixture tip"))?;
            drop(state);
            let path = config.data_dir.join("blocks/blk00000.dat");
            let committed = std::fs::read(&path)?;
            std::fs::OpenOptions::new()
                .append(true)
                .open(&path)?
                .write_all(b"BR")?;
            let reopened = NodeState::open(config, None)?;
            assert_eq!(std::fs::read(&path)?, committed);
            assert_eq!(
                reopened
                    .chainstate()
                    .applied_tip_snapshot()
                    .map(|tip| tip.hash),
                Some(tip.hash)
            );
            Ok(())
        }

        #[test]
        fn full_revalidation_marker_resumes_on_durable_head() -> Result<(), TestError> {
            let (_dir, state, config) = applied_regtest_chain(2, 1)?;
            let remembered_tip = state
                .chainstate()
                .applied_tip_snapshot()
                .ok_or(TestError::Missing("applied tip"))?;
            drop(state);
            std::fs::write(
                config
                    .data_dir
                    .join(bitcoin_rs_storage::recovery_evidence::FULL_REVALIDATION_MARKER),
                b"force full validation\n",
            )?;

            let reopened = NodeState::open(config, None)?;
            let tip = reopened
                .chainstate()
                .applied_tip_snapshot()
                .ok_or(TestError::Missing("replayed applied tip"))?;
            assert_eq!(
                (tip.hash, tip.height),
                (remembered_tip.hash, remembered_tip.height),
                "forced full revalidation must rebuild on the durable head chain"
            );
            Ok(())
        }
        // SYNC-05
        #[test]
        fn full_revalidation_cold_open_wipes_stale_engine_coins() -> Result<(), TestError> {
            let (_dir, state, config) = applied_regtest_chain(2, 1)?;
            let remembered_tip = state
                .chainstate()
                .applied_tip_snapshot()
                .ok_or(TestError::Missing("applied tip"))?;
            let stale = bitcoin_rs_storage::CoinKey([0xA5; 32]);
            assert!(
                state.chainstate().coins().get(&stale)?.is_none(),
                "the probe key must start absent from the engine coin namespace"
            );
            state.chainstate().coins().ingest_sorted(std::iter::once((
                stale,
                bitcoin_rs_storage::Bytes::from_static(b"stale"),
            )))?;
            assert!(
                state.chainstate().coins().get(&stale)?.is_some(),
                "the seeded row must read back before the cold reopen"
            );
            drop(state);
            std::fs::write(
                config
                    .data_dir
                    .join(bitcoin_rs_storage::recovery_evidence::FULL_REVALIDATION_MARKER),
                b"force full validation\n",
            )?;
            let reopened = NodeState::open(config, None)?;
            assert!(
                reopened.chainstate().coins().get(&stale)?.is_none(),
                "a cold open with no engine image must wipe stale engine coin rows before replay"
            );
            let tip = reopened
                .chainstate()
                .applied_tip_snapshot()
                .ok_or(TestError::Missing("replayed applied tip"))?;
            assert_eq!(
                (tip.hash, tip.height),
                (remembered_tip.hash, remembered_tip.height),
                "the wipe must keep the durable head chain that replay rebuilds"
            );
            Ok(())
        }

        type ForkPlan = (
            bitcoin_rs_chain::chain::NodeId,
            HashMap<
                bitcoin_rs_consensus::primitives::Hash256,
                bitcoin_rs_consensus::primitives::BlockImage,
            >,
            Vec<(u32, bitcoin_rs_consensus::primitives::Hash256)>,
        );

        fn plan_fork(
            state: &NodeState,
            fork_height: u32,
            depth: u32,
            time_base: u32,
        ) -> Result<ForkPlan, TestError> {
            let ancestor = {
                let tree = state.chainstate().block_tree_reader();
                let tree = tree.read();
                let tip = tree.tip().ok_or(TestError::Missing("chain tip"))?;
                tree.node_at_height_from(tip.tip_id, fork_height)
                    .ok_or(TestError::Missing("active node at the fork height"))?
            };
            let ancestor_hash = state.chainstate().block_tree().read().node(ancestor)?.hash;
            let mut parent = ancestor;
            let mut previous = BlockHash::from(ancestor_hash);
            let mut bodies = HashMap::new();
            let mut ordered = Vec::new();
            for height in fork_height + 1..=fork_height + depth {
                let block = regtest_fixture::mined_regtest_child_at_time(
                    previous,
                    time_base.wrapping_add(height),
                    height,
                )?;
                let hash = Hash256::from(block.block_hash());
                let node_id = crate::sync::fixture_insert_header_node(
                    &state.chainstate(),
                    parent,
                    block.header,
                    bitcoin_rs_chain::chain::node::NodeStatus::HeaderValid,
                )?;
                bodies.insert(
                    hash,
                    bitcoin_rs_consensus::primitives::BlockImage::from_local(block.clone()),
                );
                ordered.push((height, hash));
                parent = node_id;
                previous = block.block_hash();
            }
            Ok((parent, bodies, ordered))
        }

        #[test]
        fn prune_then_reorg_refuses_deleted_history_but_keeps_retained_reorgs()
        -> Result<(), TestError> {
            let (_dir, state, _config) = applied_regtest_chain(620, 320)?;
            let (deep_tip, deep_bodies, _deep_order) = plan_fork(&state, 20, 2, 1_400_000_000)?;
            let (shallow_tip, shallow_bodies, _shallow_order) =
                plan_fork(&state, 400, 2, 1_500_000_000)?;
            let Some(service) = state.prune_service() else {
                return Err(TestError::Missing("prune service with prune_target_mb > 0"));
            };

            service.prune_to_height(30).map_err(TestError::from)?;
            let handles = state.chainstate();
            assert_eq!(state.storage.retention().pruned_below(), 30);

            let outcome = crate::reorg::switch_to_branch(
                &handles,
                &state.chain_followers(),
                deep_tip,
                |hash| deep_bodies.get(&hash).cloned(),
                |_| {},
            );
            let Err(error) = outcome else {
                panic!("a reorg rooted in pruned history must be refused");
            };
            assert!(
                matches!(
                    &error,
                    crate::reorg::ReorgError::RetentionUnavailable { floor: 21, .. }
                ),
                "deep reorg must refuse deleted history, got: {error:?}"
            );
            assert_eq!(state.storage.retention().active_leases(), 0);

            crate::reorg::switch_to_branch(
                &handles,
                &state.chain_followers(),
                shallow_tip,
                |hash| shallow_bodies.get(&hash).cloned(),
                |_| {},
            )?;
            let landed = handles
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("reorg-published tip"))?;
            assert_eq!(landed.height, 402);
            assert_eq!(state.storage.retention().active_leases(), 0);
            Ok(())
        }

        #[test]
        fn deep_reorg_streams_bounded_prefixes_to_the_exact_reference() -> Result<(), TestError> {
            const STAGED_PREFIX: u32 = 16;
            let (_dir, state, _config) = applied_regtest_chain(320, 1)?;
            let (fork_tip, fork_bodies, ordered) = plan_fork(&state, 20, 300, 1_600_000_000)?;
            let height_of: HashMap<bitcoin_rs_consensus::primitives::Hash256, u32> = ordered
                .iter()
                .map(|(height, hash)| (*hash, *height))
                .collect();
            let height_of = std::sync::Arc::new(height_of);

            let (_ref_dir, reference, _ref_config) = applied_regtest_chain(20, 1)?;
            for (_height, hash) in &ordered {
                let block = fork_bodies
                    .get(hash)
                    .ok_or(TestError::Missing("fork body in the plan"))?;
                reference.apply_block(block)?;
            }

            let handles = state.chainstate();
            let mut switches = 0_u32;
            loop {
                switches += 1;
                assert!(
                    switches <= 48,
                    "bounded stepping did not converge after {switches} switches"
                );
                let ceiling = 20 + STAGED_PREFIX * switches;
                let outcome = crate::reorg::switch_to_branch(
                    &handles,
                    &state.chain_followers(),
                    fork_tip,
                    |hash| match height_of.get(&hash) {
                        Some(height) if *height <= ceiling => fork_bodies.get(&hash).cloned(),
                        _ => None,
                    },
                    |_| {},
                );
                match outcome {
                    Ok(()) => break,
                    Err(crate::reorg::ReorgError::MissingBody { .. }) => continue,
                    Err(error) => return Err(error.into()),
                }
            }

            let landed = handles
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("reorg-published tip"))?;
            let reference_tip = reference
                .chainstate()
                .applied_tip_snapshot()
                .ok_or(TestError::Missing("reference-published tip"))?;
            assert_eq!(landed.hash, reference_tip.hash);
            assert_eq!(landed.height, reference_tip.height);
            let restored = state
                .chainstate()
                .applied_tip_reader()
                .load_full()
                .ok_or(TestError::Missing("restored-node published tip"))?;
            assert_eq!(restored.chain_tx_count, reference_tip.chain_tx_count);
            assert_eq!(state.storage.retention().active_leases(), 0);
            Ok(())
        }

        #[test]
        fn restart_without_periodic_publication_restores_tip_and_commit_id() -> Result<(), TestError>
        {
            let (_dir, state, config) = applied_regtest_chain(4, 1)?;
            let head = state
                .storage
                .durable_head()
                .load()?
                .ok_or(TestError::Missing("durable head"))?;
            let pre_tip = state
                .chainstate()
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("applied tip before restart"))?;
            assert_eq!(pre_tip.height, 4);
            drop(state);

            let reopened = NodeState::open(config.clone(), None)?;
            let landed = reopened
                .chainstate()
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("restart-published tip"))?;
            assert_eq!(landed.as_ref(), pre_tip.as_ref());
            assert_eq!(landed.height, head.height);
            let restored = reopened
                .storage
                .durable_head()
                .load()?
                .ok_or(TestError::Missing("surviving durable head"))?;
            assert_eq!(restored.tip, head.tip);
            assert_eq!(restored.commit_id, head.commit_id);
            assert!(matches!(reopened.resume_source(), ResumeSource::Checkpoint));

            drop(reopened);
            let second = NodeState::open(config, None)?;
            let landed = second
                .chainstate()
                .applied_tip()
                .load_full()
                .ok_or(TestError::Missing("second-restart published tip"))?;
            assert_eq!(landed.hash, head.tip);
            assert_eq!(landed.height, head.height);
            Ok(())
        }

        // RCV-02
        #[test]
        fn stored_prune_height_comes_from_the_datadir_not_the_config() -> Result<(), TestError> {
            let (_dir, state, config) = applied_regtest_chain(620, 320)?;
            let service = state
                .prune_service()
                .ok_or(TestError::Missing("prune service with prune_target_mb > 0"))?;
            service.prune_to_height(30).map_err(TestError::from)?;
            drop(service);
            drop(state);

            let mut reopen = config;
            reopen.storage.prune_target_mb = 0;
            let state = NodeState::open(reopen, None)?;
            assert_eq!(
                state.storage.stored_prune_height(),
                Some(30),
                "a datadir pruned before keeps its prune height after the config drops it"
            );
            Ok(())
        }
    }

    #[cfg(feature = "p2mr-pqsig")]
    mod bip360_p2mr_experiment {
        use super::*;
        use crate::state::open::NodeOpenError;
        use crate::test_support::TestError;
        use bitcoin::hashes::{Hash as _, sha256d};
        use bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
        use bitcoin_rs_chain::ApplyError;
        use bitcoin_rs_chain::chain::NodeId;
        use bitcoin_rs_consensus::primitives::{
            Amount, Block, BlockImage, CompactTarget, Header, OutPoint, Script, Sequence, Tx, TxIn,
            TxOut, Witness,
        };
        use bitcoin_rs_consensus::script::{ScriptErrCode, ScriptError};
        use bitcoin_rs_consensus::{ConsensusError, ScriptEngine};

        const OP_TRUE: u8 = 0x51;
        const OP_2: u8 = 0x52;
        const OP_RETURN: u8 = 0x6a;
        const P2MR_CONTROL_BYTE: u8 = 0xc1;
        const P2MR_OUTPUT_SATS: u64 = 1_000_000_000;
        const SPEND_FEE_SATS: u64 = 10_000;

        struct Spends {
            two_leaf: OutPoint,
            depth_zero: OutPoint,
            after_restart: OutPoint,
            control: Vec<u8>,
            wrong_control: Vec<u8>,
        }

        impl Spends {
            fn valid(&self, outpoint: OutPoint) -> Tx {
                spend(outpoint, vec![vec![OP_TRUE], self.control.clone()])
            }

            fn wrong_path(&self, outpoint: OutPoint) -> Tx {
                spend(outpoint, vec![vec![OP_TRUE], self.wrong_control.clone()])
            }

            fn depth_zero(&self) -> Tx {
                spend(
                    self.depth_zero,
                    vec![vec![OP_RETURN], vec![P2MR_CONTROL_BYTE]],
                )
            }
        }

        struct Observed {
            tip: Option<Arc<TipSnapshot>>,
            utxo_hash: Hash256,
            coin_stats: (Vec<u8>, u32, u64, u64, u64, u64),
            durable_head: Option<bitcoin_rs_storage::DurableHead>,
            block_log_len: usize,
        }

        fn observe(state: &NodeState) -> Result<Observed, TestError> {
            Ok(Observed {
                tip: state.chainstate().applied_tip_snapshot(),
                utxo_hash: utxo_hash(state)?,
                coin_stats: {
                    let stats = state.chainstate().coin_stats_handle().snapshot();
                    (
                        stats.muhash.finalize().to_vec(),
                        stats.height,
                        stats.total_amount,
                        stats.bogo_size,
                        stats.tx_count,
                        stats.utxo_count,
                    )
                },
                durable_head: state.storage.durable_head().load()?,
                block_log_len: state.block_log_reader().read().len(),
            })
        }

        fn assert_unchanged(before: &Observed, after: &Observed) {
            assert_same_chain(before, after);
            assert_eq!(after.durable_head, before.durable_head);
            assert_eq!(after.block_log_len, before.block_log_len);
        }

        fn assert_same_chain(before: &Observed, after: &Observed) {
            assert_eq!(after.tip, before.tip);
            assert_eq!(after.utxo_hash, before.utxo_hash);
            assert_eq!(after.coin_stats, before.coin_stats);
            assert_eq!(
                after.durable_head.map(|head| (head.height, head.tip)),
                before.durable_head.map(|head| (head.height, head.tip))
            );
        }

        fn utxo_hash(state: &NodeState) -> Result<Hash256, TestError> {
            Ok(state
                .chainstate()
                .utxo_reader()
                .with_stable_view(|view| view.hash_serialized_3())??)
        }

        fn config(dir: &std::path::Path, experiment: bool) -> crate::NodeConfig {
            let mut config = crate::NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = dir.join("node");
            config.p2p.listen.clear();
            config.validation.bip360_p2mr_experiment = experiment;
            config
        }

        fn tap_leaf(script: &[u8]) -> TapLeafHash {
            TapLeafHash::from_script(bitcoin::Script::from_bytes(script), LeafVersion::TapScript)
        }

        fn p2mr_output(root: TapNodeHash) -> TxOut {
            let mut script = vec![OP_2, 0x20];
            script.extend_from_slice(&root.to_byte_array());
            TxOut {
                value: Amount::from_sat(P2MR_OUTPUT_SATS),
                script_pubkey: Script::from_bytes(script),
            }
        }

        fn spend(previous_output: OutPoint, witness: Vec<Vec<u8>>) -> Tx {
            Tx {
                version: 2,
                lock_time: bitcoin_rs_consensus::primitives::LockTime::ZERO,
                inputs: vec![TxIn {
                    previous_output,
                    script_sig: Script::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::from(witness),
                }],
                outputs: vec![TxOut {
                    value: Amount::from_sat(P2MR_OUTPUT_SATS - SPEND_FEE_SATS),
                    script_pubkey: Script::from_bytes(vec![OP_TRUE]),
                }],
            }
        }

        fn witness_merkle_root(mut level: Vec<[u8; 32]>) -> [u8; 32] {
            while level.len() > 1 {
                if level.len() % 2 == 1
                    && let Some(last) = level.last().copied()
                {
                    level.push(last);
                }
                level = level
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| sha256d::Hash::hash(&pair.concat()).to_byte_array())
                    .collect();
            }
            level.first().copied().unwrap_or([0; 32])
        }

        fn block(
            prev: Hash256,
            height: u32,
            branch: u32,
            txs: Vec<Tx>,
        ) -> Result<Block, TestError> {
            let mut coinbase = regtest_fixture::coinbase(height);
            for output in &mut coinbase.outputs {
                output.script_pubkey = Script::from_bytes(vec![OP_TRUE]);
            }
            if txs
                .iter()
                .any(|tx| tx.inputs.iter().any(|input| !input.witness.is_empty()))
            {
                let reserved = [0_u8; 32];
                coinbase.inputs[0].witness = Witness::from(vec![reserved.to_vec()]);
                let leaves = std::iter::once([0_u8; 32])
                    .chain(txs.iter().map(|tx| *tx.wtxid().as_bytes()))
                    .collect();
                let root = witness_merkle_root(leaves);
                let commitment = sha256d::Hash::hash(&[root, reserved].concat());
                let mut script = vec![OP_RETURN, 0x24, 0xaa, 0x21, 0xa9, 0xed];
                script.extend_from_slice(&commitment.to_byte_array());
                coinbase.outputs.push(TxOut {
                    value: Amount::from_sat(0),
                    script_pubkey: Script::from_bytes(script),
                });
            }
            let mut block = Block {
                header: Header {
                    version: 4,
                    prev_blockhash: BlockHash::from(prev),
                    merkle_root: Hash256::default(),
                    time: regtest_fixture::genesis_time() + height + branch * 10_000,
                    bits: CompactTarget::from_consensus(0x207f_ffff),
                    nonce: 0,
                },
                txs: std::iter::once(coinbase).chain(txs).collect(),
            };
            block.header.merkle_root = regtest_fixture::merkle_root(&block.txs)
                .ok_or(TestError::Missing("block merkle root"))?;
            regtest_fixture::mine_block_to_declared_target(&mut block)?;
            Ok(block)
        }

        fn hash_of(block: &Block) -> Hash256 {
            Hash256::from(block.block_hash())
        }

        fn apply(state: &NodeState, block: &Block) -> Result<TipSnapshot, TestError> {
            Ok(state.apply_block(&BlockImage::from_local(block.clone()))?)
        }

        fn funded_prefix() -> Result<(Vec<Block>, Spends), TestError> {
            let genesis = hash_of(&crate::Network::Regtest.genesis_block());
            let first = block(genesis, 1, 0, Vec::new())?;
            let mut blocks = vec![first];
            for height in 2..=101 {
                let parent = blocks
                    .last()
                    .map(hash_of)
                    .ok_or(TestError::Missing("parent"))?;
                blocks.push(block(parent, height, 0, Vec::new())?);
            }
            let spent_leaf = tap_leaf(&[OP_TRUE]);
            let sibling_leaf = tap_leaf(&[OP_2]);
            let depth_zero_leaf = tap_leaf(&[OP_RETURN]);
            let two_leaf_root =
                TapNodeHash::from_node_hashes(spent_leaf.into(), sibling_leaf.into());
            let funding = Tx {
                version: 2,
                lock_time: bitcoin_rs_consensus::primitives::LockTime::ZERO,
                inputs: vec![TxIn {
                    previous_output: OutPoint::new(blocks[0].txs[0].txid(), 0),
                    script_sig: Script::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                outputs: vec![
                    p2mr_output(two_leaf_root),
                    p2mr_output(depth_zero_leaf.into()),
                    p2mr_output(two_leaf_root),
                ],
            };
            let two_leaf = OutPoint::new(funding.txid(), 0);
            let depth_zero = OutPoint::new(funding.txid(), 1);
            let after_restart = OutPoint::new(funding.txid(), 2);
            let parent = blocks
                .last()
                .map(hash_of)
                .ok_or(TestError::Missing("parent"))?;
            blocks.push(block(parent, 102, 0, vec![funding])?);

            let mut control = vec![P2MR_CONTROL_BYTE];
            control.extend_from_slice(&sibling_leaf.to_byte_array());
            let mut wrong_control = control.clone();
            wrong_control[1] ^= 0x01;
            Ok((
                blocks,
                Spends {
                    two_leaf,
                    depth_zero,
                    after_restart,
                    control,
                    wrong_control,
                },
            ))
        }

        fn open_with(config: crate::NodeConfig, blocks: &[Block]) -> Result<NodeState, TestError> {
            let state = NodeState::open(config, None)?;
            apply(&state, &crate::Network::Regtest.genesis_block())?;
            for block in blocks {
                apply(&state, block)?;
            }
            Ok(state)
        }

        fn coin_exists(state: &NodeState, outpoint: &OutPoint) -> Result<bool, TestError> {
            Ok(state
                .chainstate()
                .utxo_reader()
                .get_entry(outpoint)?
                .is_some())
        }

        fn node_id(state: &NodeState, hash: Hash256) -> Result<NodeId, TestError> {
            state
                .chainstate()
                .block_tree_reader()
                .read()
                .lookup(hash)
                .ok_or(TestError::Missing("block in the header tree"))
        }

        fn switch_to(
            state: &NodeState,
            fork_parent: Hash256,
            branch: &[Block],
        ) -> Result<(), TestError> {
            switch_to_recording(state, fork_parent, branch, &mut Vec::new())
        }

        fn switch_to_recording(
            state: &NodeState,
            fork_parent: Hash256,
            branch: &[Block],
            connected: &mut Vec<Hash256>,
        ) -> Result<(), TestError> {
            let mut parent = node_id(state, fork_parent)?;
            let mut bodies = HashMap::new();
            for block in branch {
                let hash = hash_of(block);
                let known = state.chainstate().block_tree_reader().read().lookup(hash);
                parent = match known {
                    Some(id) => id,
                    None => crate::sync::fixture_insert_header_node(
                        &state.chainstate(),
                        parent,
                        block.header,
                        bitcoin_rs_chain::chain::node::NodeStatus::HeaderValid,
                    )?,
                };
                bodies.insert(hash, BlockImage::from_local(block.clone()));
            }
            crate::reorg::switch_to_branch(
                &state.chainstate(),
                &state.chain_followers(),
                parent,
                |hash| bodies.get(&hash).cloned(),
                |hash| connected.push(hash),
            )?;
            Ok(())
        }

        fn assert_p2mr_mismatch(error: &ApplyError) {
            let expected = ScriptError::Invalid {
                code: ScriptErrCode::WitnessProgramMismatch,
            }
            .to_string();
            match error {
                ApplyError::Consensus(ConsensusError::Script {
                    input_index: 0,
                    reason,
                    engine: ScriptEngine::Native,
                }) => assert_eq!(reason, &expected),
                other => panic!("expected the P2MR script failure, got {other:?}"),
            }
        }

        fn assert_wrong_path_refused(outcome: Result<TipSnapshot, TestError>) {
            match outcome {
                Err(TestError::Connect(error)) => match *error {
                    crate::ConnectMutationError::NotCommitted(error) => {
                        assert_p2mr_mismatch(&error);
                    }
                    other => panic!("expected the P2MR script failure, got {other:?}"),
                },
                other => panic!("the wrong Merkle path must be refused, got {other:?}"),
            }
        }

        // RCV-09, RCV-11
        #[test]
        fn the_experiment_enforces_p2mr_across_connect_restart_and_reorg() -> Result<(), TestError>
        {
            let dir = tempfile::tempdir()?;
            let (prefix, spends) = funded_prefix()?;
            let tip_102 = prefix
                .last()
                .map(hash_of)
                .ok_or(TestError::Missing("tip"))?;
            let state = open_with(config(dir.path(), true), &prefix)?;

            let wrong_path = block(tip_102, 103, 0, vec![spends.wrong_path(spends.two_leaf)])?;
            let before = observe(&state)?;
            match state
                .chainstate()
                .validate_block(&BlockImage::from_local(wrong_path.clone()))
            {
                Err(error) => assert_p2mr_mismatch(&error),
                Ok(()) => panic!("a block proposal with a wrong Merkle path must be refused"),
            }
            assert_unchanged(&before, &observe(&state)?);
            assert_wrong_path_refused(apply(&state, &wrong_path));
            assert_unchanged(&before, &observe(&state)?);
            assert_eq!(
                state.undo_store().load_undo(103, hash_of(&wrong_path))?,
                None
            );
            assert!(coin_exists(&state, &spends.two_leaf)?);

            let window_wrong_path =
                block(tip_102, 103, 3, vec![spends.wrong_path(spends.two_leaf)])?;
            state
                .chainstate()
                .admit_headers(&[window_wrong_path.header])?;
            let window_wrong_path = BlockImage::from_local(window_wrong_path);
            match state.chainstate().apply_window(&[&window_wrong_path]) {
                Err(error) => {
                    assert_eq!(error.applied, 0);
                    assert_eq!(
                        error.disposition,
                        bitcoin_rs_chain::WindowApplyDisposition::Permanent
                    );
                    assert_p2mr_mismatch(&error.source);
                }
                Ok(outcomes) => {
                    panic!("the window must refuse the wrong Merkle path: {outcomes:?}")
                }
            }
            assert_unchanged(&before, &observe(&state)?);

            let spent = block(
                tip_102,
                103,
                0,
                vec![spends.valid(spends.two_leaf), spends.depth_zero()],
            )?;
            assert_eq!(apply(&state, &spent)?.hash, hash_of(&spent));
            assert!(!coin_exists(&state, &spends.two_leaf)?);
            assert!(!coin_exists(&state, &spends.depth_zero)?);
            let mut branch_a = vec![spent];
            for height in 104..=105 {
                let parent = branch_a
                    .last()
                    .map(hash_of)
                    .ok_or(TestError::Missing("parent"))?;
                let next = block(parent, height, 0, Vec::new())?;
                apply(&state, &next)?;
                branch_a.push(next);
            }
            let restarted_tip = state.chainstate().applied_tip_snapshot();
            let restarted_utxo = utxo_hash(&state)?;
            drop(state);

            let state = NodeState::open(config(dir.path(), true), None)?;
            assert_eq!(
                state
                    .chainstate()
                    .applied_tip_snapshot()
                    .map(|tip| tip.hash),
                restarted_tip.map(|tip| tip.hash)
            );
            assert_eq!(utxo_hash(&state)?, restarted_utxo);
            let parent = branch_a
                .last()
                .map(hash_of)
                .ok_or(TestError::Missing("parent"))?;
            let wrong_after_restart = block(
                parent,
                106,
                0,
                vec![spends.wrong_path(spends.after_restart)],
            )?;
            let before = observe(&state)?;
            assert_wrong_path_refused(apply(&state, &wrong_after_restart));
            assert_unchanged(&before, &observe(&state)?);
            let after_restart = block(parent, 106, 0, vec![spends.valid(spends.after_restart)])?;
            apply(&state, &after_restart)?;
            assert!(!coin_exists(&state, &spends.after_restart)?);
            branch_a.push(after_restart);

            let mut invalid_branch = vec![block(
                tip_102,
                103,
                2,
                vec![spends.wrong_path(spends.two_leaf)],
            )?];
            for height in 104..=107 {
                let parent = invalid_branch
                    .last()
                    .map(hash_of)
                    .ok_or(TestError::Missing("parent"))?;
                invalid_branch.push(block(parent, height, 2, Vec::new())?);
            }
            let before = observe(&state)?;
            let invalid_hash = invalid_branch
                .first()
                .map(hash_of)
                .ok_or(TestError::Missing("invalid branch"))?;
            match switch_to(&state, tip_102, &invalid_branch) {
                Err(TestError::Reorg(bitcoin_rs_chain::reorg::ReorgError::ConnectFailed {
                    hash,
                    source,
                    disposition,
                    ..
                })) => {
                    assert_eq!(hash, invalid_hash);
                    assert_eq!(
                        disposition,
                        bitcoin_rs_chain::WindowApplyDisposition::Permanent
                    );
                    assert_p2mr_mismatch(&source);
                }
                other => panic!("the reorg must stop at the wrong Merkle path, got {other:?}"),
            }
            assert_same_chain(&before, &observe(&state)?);

            let mut branch_b = Vec::new();
            for height in 103..=107 {
                let parent = branch_b.last().map_or(tip_102, hash_of);
                branch_b.push(block(parent, height, 1, Vec::new())?);
            }
            switch_to(&state, tip_102, &branch_b)?;
            assert_eq!(
                state
                    .chainstate()
                    .applied_tip_snapshot()
                    .map(|tip| tip.hash),
                branch_b.last().map(hash_of)
            );
            assert!(coin_exists(&state, &spends.two_leaf)?);
            assert!(coin_exists(&state, &spends.depth_zero)?);

            for height in 107..=108 {
                let parent = branch_a
                    .last()
                    .map(hash_of)
                    .ok_or(TestError::Missing("parent"))?;
                branch_a.push(block(parent, height, 0, Vec::new())?);
            }
            switch_to(&state, tip_102, &branch_a)?;
            assert_eq!(
                state
                    .chainstate()
                    .applied_tip_snapshot()
                    .map(|tip| tip.hash),
                branch_a.last().map(hash_of)
            );
            assert!(!coin_exists(&state, &spends.two_leaf)?);
            assert!(!coin_exists(&state, &spends.depth_zero)?);

            let reference_dir = tempfile::tempdir()?;
            let linear: Vec<Block> = prefix.iter().chain(&branch_a).cloned().collect();
            let reference = open_with(config(reference_dir.path(), true), &linear)?;
            assert_eq!(utxo_hash(&state)?, utxo_hash(&reference)?);
            drop(state);

            let refused = NodeState::open(config(dir.path(), false), None);
            assert!(
                matches!(
                    &refused,
                    Err(NodeOpenError::DataDir(
                        bitcoin_rs_chain::events::DataDirError::RuleProfileMismatch {
                            recorded: "bip360-p2mr-pqsig",
                            configured: "bitcoin",
                            ..
                        }
                    ))
                ),
                "an experiment datadir must refuse the default rules: {:?}",
                refused.err()
            );
            Ok(())
        }

        fn assert_pq_sig_failure(error: &ApplyError) {
            let expected = ScriptError::Invalid {
                code: ScriptErrCode::PqSig,
            }
            .to_string();
            match error {
                ApplyError::Consensus(ConsensusError::Script {
                    input_index: 0,
                    reason,
                    engine: ScriptEngine::Native,
                }) => assert_eq!(reason, &expected),
                other => panic!("expected the post-quantum signature failure, got {other:?}"),
            }
        }

        fn block_log_hashes(state: &NodeState) -> Vec<BlockHash> {
            state
                .block_log_reader()
                .read()
                .iter()
                .map(|record| record.hash)
                .collect()
        }

        // SCR-07, SYNC-04
        #[test]
        fn a_heavier_branch_with_a_forged_post_quantum_signature_leaves_the_old_tip()
        -> Result<(), TestError> {
            let signer = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa44>::from_seed(
                &ml_dsa::Seed::from([0x42; 32]),
            );
            let leaf = ml_dsa_leaf(&signer.verifying_key().encode())?;
            let sibling = tap_leaf(&[OP_2]);
            let mut control = vec![P2MR_CONTROL_BYTE];
            control.extend_from_slice(&sibling.to_byte_array());
            let pq_output = p2mr_output(TapNodeHash::from_node_hashes(
                tap_leaf(&leaf).into(),
                sibling.into(),
            ));
            let (prefix, _) = funded_prefix()?;
            let tip_102 = prefix
                .last()
                .map(hash_of)
                .ok_or(TestError::Missing("tip"))?;
            let funding = Tx {
                version: 2,
                lock_time: bitcoin_rs_consensus::primitives::LockTime::ZERO,
                inputs: vec![TxIn {
                    previous_output: OutPoint::new(prefix[1].txs[0].txid(), 0),
                    script_sig: Script::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                outputs: vec![pq_output.clone()],
            };
            let pq_coin = OutPoint::new(funding.txid(), 0);
            let funded = block(tip_102, 103, 0, vec![funding])?;
            let funded_hash = hash_of(&funded);
            let sighash = ml_dsa_sighash(&spend(pq_coin, Vec::new()), &pq_output, &leaf)?;
            let signature = signer
                .sign_deterministic(&sighash, &[])
                .map_err(|_| TestError::Missing("ML-DSA signature"))?
                .encode()
                .to_vec();
            let mut forged_signature = signature.clone();
            forged_signature[1_000] ^= 0x01;
            let signed = spend(pq_coin, vec![signature, leaf.clone(), control.clone()]);
            let forged = spend(pq_coin, vec![forged_signature, leaf, control]);
            let spent_output = OutPoint::new(signed.txid(), 0);

            let old_104 = block(funded_hash, 104, 0, vec![signed])?;
            let old_105 = block(hash_of(&old_104), 105, 0, Vec::new())?;
            let old_branch = [funded.clone(), old_104, old_105];
            let mut heavier = vec![block(funded_hash, 104, 1, vec![forged.clone()])?];
            for height in 105..=106 {
                let parent = heavier
                    .last()
                    .map(hash_of)
                    .ok_or(TestError::Missing("parent"))?;
                heavier.push(block(parent, height, 1, Vec::new())?);
            }
            let heavier_hashes: Vec<Hash256> = heavier.iter().map(hash_of).collect();
            let forged_hash = heavier_hashes[0];

            let dir = tempfile::tempdir()?;
            let state = open_with(config(dir.path(), true), &prefix)?;
            for block in &old_branch {
                apply(&state, block)?;
            }
            let before = observe(&state)?;
            let log_before = block_log_hashes(&state);
            let mempool_before = state.mempool().read().len();
            let mut announced = Vec::new();
            match switch_to_recording(&state, funded_hash, &heavier, &mut announced) {
                Err(TestError::Reorg(bitcoin_rs_chain::reorg::ReorgError::ConnectFailed {
                    disconnected,
                    connected,
                    hash,
                    source,
                    disposition,
                    invalidated,
                    ..
                })) => {
                    assert_eq!((disconnected, connected), (2, 0));
                    assert_eq!(hash, forged_hash);
                    assert_eq!(
                        disposition,
                        bitcoin_rs_chain::WindowApplyDisposition::Permanent
                    );
                    assert_pq_sig_failure(&source);
                    for hash in &heavier_hashes {
                        assert!(invalidated.contains(hash), "{hash:?} stays valid");
                    }
                }
                other => panic!("the reorg must stop at the forged signature, got {other:?}"),
            }
            assert_same_chain(&before, &observe(&state)?);
            assert_eq!(
                announced,
                old_branch[1..].iter().map(hash_of).collect::<Vec<_>>()
            );
            assert_eq!(block_log_hashes(&state), log_before);
            assert_eq!(state.mempool().read().len(), mempool_before);
            assert_eq!(state.undo_store().load_undo(104, forged_hash)?, None);
            assert!(!coin_exists(&state, &pq_coin)?);
            assert!(coin_exists(&state, &spent_output)?);
            for block in [&heavier[0], &heavier[2]] {
                assert!(!coin_exists(
                    &state,
                    &OutPoint::new(block.txs[0].txid(), 0)
                )?);
            }
            assert!(!state.mempool().read().contains_txid(&forged.txid()));
            drop(state);

            let default_dir = tempfile::tempdir()?;
            let default_state = open_with(config(default_dir.path(), false), &prefix)?;
            for block in &old_branch {
                apply(&default_state, block)?;
            }
            switch_to(&default_state, funded_hash, &heavier)?;
            assert_eq!(
                default_state
                    .chainstate()
                    .applied_tip_snapshot()
                    .map(|tip| tip.hash),
                heavier_hashes.last().copied()
            );
            assert!(!coin_exists(&default_state, &pq_coin)?);
            Ok(())
        }

        // RCV-09, RCV-11
        #[test]
        fn default_regtest_still_connects_a_wrong_p2mr_path() -> Result<(), TestError> {
            let dir = tempfile::tempdir()?;
            let (prefix, spends) = funded_prefix()?;
            let tip_102 = prefix
                .last()
                .map(hash_of)
                .ok_or(TestError::Missing("tip"))?;
            let state = open_with(config(dir.path(), false), &prefix)?;
            let wrong_path = block(tip_102, 103, 0, vec![spends.wrong_path(spends.two_leaf)])?;
            assert_eq!(apply(&state, &wrong_path)?.hash, hash_of(&wrong_path));
            assert!(!coin_exists(&state, &spends.two_leaf)?);
            drop(state);

            let refused = NodeState::open(config(dir.path(), true), None);
            assert!(
                matches!(
                    &refused,
                    Err(NodeOpenError::DataDir(
                        bitcoin_rs_chain::events::DataDirError::RuleProfileMismatch {
                            recorded: "bitcoin",
                            configured: "bip360-p2mr-pqsig",
                            ..
                        }
                    ))
                ),
                "a default datadir must refuse the experiment: {:?}",
                refused.err()
            );
            Ok(())
        }

        const OP_CHECKMLSIG: u8 = 0xd0;

        fn ml_dsa_leaf(pubkey: &[u8]) -> Result<Vec<u8>, TestError> {
            let len = u16::try_from(pubkey.len()).map_err(|_| TestError::Missing("key length"))?;
            let mut leaf = vec![0x4d];
            leaf.extend_from_slice(&len.to_le_bytes());
            leaf.extend_from_slice(pubkey);
            leaf.push(OP_CHECKMLSIG);
            Ok(leaf)
        }

        fn ml_dsa_sighash(tx: &Tx, prevout: &TxOut, leaf: &[u8]) -> Result<Vec<u8>, TestError> {
            use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
            let oracle: bitcoin::Transaction = bitcoin::consensus::deserialize(
                &bitcoin_rs_consensus::primitives::consensus_bytes(tx),
            )
            .map_err(|_| TestError::Missing("oracle transaction"))?;
            let spent = bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(prevout.value.to_sat()),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(
                    prevout.script_pubkey.as_slice().to_vec(),
                ),
            };
            let leaf_hash = tap_leaf(leaf);
            let mut message = Vec::new();
            SighashCache::new(&oracle)
                .taproot_encode_signing_data_to(
                    &mut message,
                    0,
                    &Prevouts::All(std::slice::from_ref(&spent)),
                    None,
                    Some((leaf_hash, u32::MAX)),
                    TapSighashType::Default,
                )
                .map_err(|_| TestError::Missing("BIP342 signing data"))?;
            let schnorr = SighashCache::new(&oracle)
                .taproot_script_spend_signature_hash(
                    0,
                    &Prevouts::All(std::slice::from_ref(&spent)),
                    leaf_hash,
                    TapSighashType::Default,
                )
                .map_err(|_| TestError::Missing("BIP342 digest"))?;
            assert_eq!(
                bitcoin::TapSighash::hash(&message),
                schnorr,
                "key_version 0 oracle"
            );
            let key_version_at = message.len() - 5;
            message[key_version_at] = 1;
            Ok(bitcoin::TapSighash::hash(&message).to_byte_array().to_vec())
        }

        fn taproot_op_success_output() -> Result<(TxOut, Vec<Vec<u8>>), TestError> {
            use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
            use bitcoin::taproot::TaprootBuilder;
            let secp = Secp256k1::new();
            let key = SecretKey::from_slice(&[0x31; 32])
                .map_err(|_| TestError::Missing("fixture key"))?;
            let internal = Keypair::from_secret_key(&secp, &key).x_only_public_key().0;
            let leaf = bitcoin::ScriptBuf::from_bytes(vec![OP_CHECKMLSIG]);
            let tree = TaprootBuilder::new()
                .add_leaf(0, leaf.clone())
                .map_err(|_| TestError::Missing("taproot leaf"))?
                .finalize(&secp, internal)
                .map_err(|_| TestError::Missing("taproot tree"))?;
            let control = tree
                .control_block(&(leaf.clone(), LeafVersion::TapScript))
                .ok_or(TestError::Missing("control block"))?
                .serialize();
            let output = TxOut {
                value: Amount::from_sat(P2MR_OUTPUT_SATS),
                script_pubkey: Script::from_bytes(
                    bitcoin::ScriptBuf::new_p2tr_tweaked(tree.output_key()).to_bytes(),
                ),
            };
            Ok((output, vec![vec![0x01; 64], leaf.to_bytes(), control]))
        }

        // SCR-07
        #[test]
        fn a_post_quantum_signed_p2mr_spend_connects_and_a_forged_one_changes_nothing()
        -> Result<(), TestError> {
            let pq = PqCoin::new()?;
            let (taproot_output, taproot_witness) = taproot_op_success_output()?;

            let (prefix, _) = funded_prefix()?;
            let tip_102 = prefix
                .last()
                .map(hash_of)
                .ok_or(TestError::Missing("tip"))?;
            let funding = Tx {
                version: 2,
                lock_time: bitcoin_rs_consensus::primitives::LockTime::ZERO,
                inputs: vec![TxIn {
                    previous_output: OutPoint::new(prefix[1].txs[0].txid(), 0),
                    script_sig: Script::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                outputs: vec![pq.output.clone(), taproot_output],
            };
            let pq_coin = OutPoint::new(funding.txid(), 0);
            let taproot_coin = OutPoint::new(funding.txid(), 1);
            let funded = block(tip_102, 103, 0, vec![funding])?;
            let funded_hash = hash_of(&funded);

            let witness = pq.witness(&spend(pq_coin, Vec::new()))?;
            let mut forged_witness = witness.clone();
            forged_witness[0][1_000] ^= 0x01;
            let signed = spend(pq_coin, witness);
            let forged = spend(pq_coin, forged_witness);
            let taproot_spend = spend(taproot_coin, taproot_witness);

            let dir = tempfile::tempdir()?;
            let state = open_with(config(dir.path(), true), &prefix)?;
            apply(&state, &funded)?;
            let before = observe(&state)?;
            let forged_block = block(funded_hash, 104, 1, vec![forged.clone()])?;
            match apply(&state, &forged_block) {
                Err(TestError::Connect(error)) => match *error {
                    crate::ConnectMutationError::NotCommitted(ApplyError::Consensus(
                        ConsensusError::Script {
                            input_index: 0,
                            reason,
                            engine: ScriptEngine::Native,
                        },
                    )) => assert_eq!(
                        reason,
                        ScriptError::Invalid {
                            code: ScriptErrCode::PqSig
                        }
                        .to_string()
                    ),
                    other => panic!("expected the post-quantum signature failure, got {other:?}"),
                },
                other => panic!("the forged signature must be refused, got {other:?}"),
            }
            assert_unchanged(&before, &observe(&state)?);
            assert!(coin_exists(&state, &pq_coin)?);

            let spent = block(funded_hash, 104, 0, vec![signed, taproot_spend.clone()])?;
            assert_eq!(apply(&state, &spent)?.hash, hash_of(&spent));
            assert!(!coin_exists(&state, &pq_coin)?);
            assert!(!coin_exists(&state, &taproot_coin)?);
            drop(state);

            let default_dir = tempfile::tempdir()?;
            let default_state = open_with(config(default_dir.path(), false), &prefix)?;
            apply(&default_state, &funded)?;
            let anyone = block(funded_hash, 104, 2, vec![forged, taproot_spend])?;
            assert_eq!(apply(&default_state, &anyone)?.hash, hash_of(&anyone));
            assert!(!coin_exists(&default_state, &pq_coin)?);
            assert!(!coin_exists(&default_state, &taproot_coin)?);
            Ok(())
        }
        fn admission_view(state: &NodeState) -> bitcoin_rs_wire::context::ChainAdmissionView {
            bitcoin_rs_wire::context::ChainAdmissionView::new(
                state.chainstate().utxo_reader(),
                state.chainstate().applied_tip_reader(),
                state.chainstate().block_tree_reader(),
                state.chainstate().network(),
                state.chainstate().rule_profile(),
            )
        }

        fn submit(
            state: &NodeState,
            tx: &Tx,
        ) -> Result<bitcoin_rs_mempool::SubmitOutcome, bitcoin_rs_mempool::SubmitError> {
            state.mempool_gateway().submit_transaction(
                Arc::new(tx.clone()),
                bitcoin_rs_mempool::AdmissionOrigin::Rpc,
                None,
                bitcoin_rs_consensus::primitives::unix_time_secs(),
                &admission_view(state),
            )
        }

        fn paying_to(
            previous_output: OutPoint,
            witness: Vec<Vec<u8>>,
            script_pubkey: &Script,
        ) -> Tx {
            let mut tx = spend(previous_output, witness);
            tx.outputs[0].script_pubkey = script_pubkey.clone();
            tx
        }

        fn p2wpkh() -> Script {
            let mut script = vec![0x00, 0x14];
            script.extend_from_slice(&[0x11; 20]);
            Script::from_bytes(script)
        }

        fn miner(state: &NodeState) -> crate::mining::MiningCoordinator {
            crate::mining::MiningCoordinator::new(
                state.mempool_reader(),
                state.chainstate(),
                state.block_memory(),
                state.stable_read(),
                state.chain_followers(),
                vec![OP_TRUE],
                bitcoin_rs_wire::mining::CoinbaseReserve::default(),
            )
        }

        fn test_template(
            state: &NodeState,
            tx: &Tx,
        ) -> Result<
            Vec<bitcoin_rs_wire::mining::GeneratedBlock>,
            bitcoin_rs_wire::mining::MiningControlError,
        > {
            use bitcoin_rs_wire::mining::{
                GenerateRequest, GenerateSelection, GenerateTx, MiningControl as _,
            };
            miner(state).generate(GenerateRequest {
                payout: vec![OP_TRUE],
                count: 1,
                max_tries: GenerateRequest::DEFAULT_MAX_TRIES,
                selection: GenerateSelection::Ordered(vec![GenerateTx::Raw(tx.clone())]),
                submit: false,
            })
        }

        fn template_txids(
            state: &NodeState,
            tx: &Tx,
        ) -> Result<Vec<bitcoin_rs_consensus::primitives::Txid>, TestError> {
            use bitcoin::hex::FromHex as _;
            let generated = test_template(state, tx)?;
            let [block] = generated.as_slice() else {
                return Err(TestError::Missing("one generated block"));
            };
            let raw = Vec::<u8>::from_hex(&block.hex)?;
            Ok(
                bitcoin_rs_consensus::primitives::BlockImage::from_raw(raw.into())?
                    .materialize()
                    .txids(),
            )
        }

        struct PqCoin {
            signer: ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa44>,
            leaf: Vec<u8>,
            control: Vec<u8>,
            output: TxOut,
        }

        impl PqCoin {
            fn new() -> Result<Self, TestError> {
                let signer = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa44>::from_seed(
                    &ml_dsa::Seed::from([0x42; 32]),
                );
                let leaf = ml_dsa_leaf(&signer.verifying_key().encode())?;
                let sibling = tap_leaf(&[OP_2]);
                let mut control = vec![P2MR_CONTROL_BYTE];
                control.extend_from_slice(&sibling.to_byte_array());
                let output = p2mr_output(TapNodeHash::from_node_hashes(
                    tap_leaf(&leaf).into(),
                    sibling.into(),
                ));
                Ok(Self {
                    signer,
                    leaf,
                    control,
                    output,
                })
            }

            fn witness(&self, unsigned: &Tx) -> Result<Vec<Vec<u8>>, TestError> {
                let sighash = ml_dsa_sighash(unsigned, &self.output, &self.leaf)?;
                let signature = self
                    .signer
                    .sign_deterministic(&sighash, &[])
                    .map_err(|_| TestError::Missing("ML-DSA signature"))?
                    .encode()
                    .to_vec();
                Ok(vec![signature, self.leaf.clone(), self.control.clone()])
            }
        }

        // POL-07, SCR-07
        #[test]
        fn the_experiment_relays_and_mines_p2mr_and_post_quantum_spends() -> Result<(), TestError> {
            use bitcoin_rs_mempool::standardness::{AcceptanceRejectReason, StandardnessError};
            use bitcoin_rs_mempool::{SubmitError, SubmitOutcome};
            use bitcoin_rs_wire::mining::{
                GenerateRequest, GenerateSelection, MiningControl as _, MiningControlError,
            };

            let non_standard = |error| {
                Err::<SubmitOutcome, _>(SubmitError::Policy(AcceptanceRejectReason::NonStandard(
                    error,
                )))
            };
            let pq = PqCoin::new()?;
            let (prefix, spends) = funded_prefix()?;
            let tip_102 = prefix
                .last()
                .map(hash_of)
                .ok_or(TestError::Missing("tip"))?;
            let funding = Tx {
                version: 2,
                lock_time: bitcoin_rs_consensus::primitives::LockTime::ZERO,
                inputs: vec![TxIn {
                    previous_output: OutPoint::new(prefix[1].txs[0].txid(), 0),
                    script_sig: Script::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                outputs: vec![pq.output.clone()],
            };
            let pq_outpoint = OutPoint::new(funding.txid(), 0);
            let funded = block(tip_102, 103, 0, vec![funding])?;

            let unsigned = paying_to(pq_outpoint, Vec::new(), &p2wpkh());
            let witness = pq.witness(&unsigned)?;
            let mut forged_witness = witness.clone();
            forged_witness[0][1_000] ^= 0x01;
            let pq_spend = paying_to(pq_outpoint, witness, &p2wpkh());
            let forged = paying_to(pq_outpoint, forged_witness, &p2wpkh());
            let p2mr_spend = paying_to(
                spends.two_leaf,
                vec![vec![OP_TRUE], spends.control.clone()],
                &p2mr_output(tap_leaf(&[OP_TRUE]).into()).script_pubkey,
            );

            let default_dir = tempfile::tempdir()?;
            let default_state = open_with(config(default_dir.path(), false), &prefix)?;
            apply(&default_state, &funded)?;
            assert_eq!(
                submit(&default_state, &p2mr_spend),
                non_standard(StandardnessError::NonStandardOutput)
            );
            assert_eq!(
                submit(&default_state, &pq_spend),
                non_standard(StandardnessError::NonStandardInput)
            );
            assert_eq!(
                template_txids(&default_state, &forged)?.get(1..),
                Some(&[forged.txid()][..])
            );
            drop(default_state);

            let dir = tempfile::tempdir()?;
            let state = open_with(config(dir.path(), true), &prefix)?;
            apply(&state, &funded)?;
            assert_eq!(submit(&state, &forged), Err(SubmitError::Consensus));
            assert!(!state.mempool().read().contains_txid(&forged.txid()));
            assert!(matches!(
                test_template(&state, &forged),
                Err(MiningControlError::Rejected(_))
            ));
            assert_eq!(
                template_txids(&state, &pq_spend)?.get(1..),
                Some(&[pq_spend.txid()][..])
            );
            for admitted in [&pq_spend, &p2mr_spend] {
                let outcome = submit(&state, admitted);
                assert!(
                    matches!(outcome, Ok(SubmitOutcome::Committed(_))),
                    "the experiment relays the spend: {outcome:?}"
                );
            }
            let generated = miner(&state).generate(GenerateRequest {
                payout: vec![OP_TRUE],
                count: 1,
                max_tries: GenerateRequest::DEFAULT_MAX_TRIES,
                selection: GenerateSelection::Mempool,
                submit: true,
            })?;
            let [mined] = generated.as_slice() else {
                return Err(TestError::Missing("one generated block"));
            };
            let mined_hash: Hash256 = mined.hash.into();
            let tip = state
                .chainstate()
                .applied_tip_snapshot()
                .ok_or(TestError::Missing("tip"))?;
            assert_eq!((tip.height, tip.hash), (104, mined_hash));
            assert!(!coin_exists(&state, &pq_outpoint)?);
            assert!(!coin_exists(&state, &spends.two_leaf)?);
            assert!(coin_exists(&state, &OutPoint::new(pq_spend.txid(), 0))?);
            assert!(coin_exists(&state, &OutPoint::new(p2mr_spend.txid(), 0))?);
            Ok(())
        }

        // POL-07
        #[test]
        fn the_experiment_allows_one_consensus_sized_item_per_post_quantum_signature_opcode()
        -> Result<(), TestError> {
            use bitcoin_rs_mempool::standardness::{StandardnessError, is_standard_spend};

            let Ok(profile) = bitcoin_rs_consensus::verify_block::RuleProfile::bip360_p2mr(
                crate::Network::Regtest,
            ) else {
                return Err(TestError::Missing("the regtest bip360-p2mr-pqsig profile"));
            };
            let rules = bitcoin_rs_consensus::verify_flags(
                crate::Network::Regtest,
                profile,
                1,
                Hash256::default(),
                bitcoin_rs_consensus::SoftforkState {
                    csv_active: true,
                    segwit_active: true,
                },
            );
            let pq = PqCoin::new()?;
            let coin = OutPoint::new(
                bitcoin_rs_consensus::primitives::Txid(Hash256::from_le_bytes(&[3; 32])),
                0,
            );
            let small = vec![0x01; 80];
            for (label, mut arguments, expected) in [
                ("one 8,000-byte item", vec![vec![0x01; 8_000]], Ok(())),
                (
                    "one 8,001-byte item",
                    vec![vec![0x01; 8_001]],
                    Err(StandardnessError::NonStandardWitness),
                ),
                (
                    "one large item and 80-byte items",
                    vec![
                        small.clone(),
                        small.clone(),
                        vec![0x01; 8_000],
                        small.clone(),
                    ],
                    Ok(()),
                ),
                (
                    "two large items for one signature opcode",
                    vec![vec![0x01; 81], vec![0x01; 8_000]],
                    Err(StandardnessError::NonStandardWitness),
                ),
            ] {
                arguments.extend([pq.leaf.clone(), pq.control.clone()]);
                let tx = paying_to(coin, arguments, &p2wpkh());
                assert_eq!(
                    is_standard_spend(&tx, &[(coin, pq.output.clone())], rules),
                    expected,
                    "{label}"
                );
            }
            let mut two_key_leaf = pq.leaf.clone();
            two_key_leaf.extend_from_slice(&pq.leaf);
            for (label, large_items, expected) in [
                ("two large items for two signature opcodes", 2, Ok(())),
                (
                    "three large items for two signature opcodes",
                    3,
                    Err(StandardnessError::NonStandardWitness),
                ),
            ] {
                let mut arguments = vec![vec![0x01; 8_000]; large_items];
                arguments.extend([two_key_leaf.clone(), pq.control.clone()]);
                let tx = paying_to(coin, arguments, &p2wpkh());
                assert_eq!(
                    is_standard_spend(&tx, &[(coin, pq.output.clone())], rules),
                    expected,
                    "{label}"
                );
            }
            Ok(())
        }
    }

    #[test]
    fn startup_refuses_the_experiment_off_regtest_or_on_the_kernel_engine() -> Result<(), TestError>
    {
        use crate::state::open::NodeOpenError;
        let dir = tempfile::tempdir()?;
        for network in [
            crate::Network::Mainnet,
            crate::Network::Testnet3,
            crate::Network::Testnet4,
            crate::Network::Signet,
        ] {
            let mut config = crate::NodeConfig::default_for_network(network);
            config.data_dir = dir.path().join(network.identity_name());
            config.p2p.listen.clear();
            config.validation.bip360_p2mr_experiment = true;
            assert!(matches!(
                NodeState::open(config.clone(), None),
                Err(NodeOpenError::Config(
                    crate::config::ConfigError::ExperimentProfile(
                        bitcoin_rs_consensus::verify_block::ExperimentProfileError::Network { .. }
                    )
                ))
            ));
            assert!(!config.data_dir.exists());
        }
        let mut kernel = crate::NodeConfig::default_for_network(crate::Network::Regtest);
        kernel.data_dir = dir.path().join("node");
        kernel.p2p.listen.clear();
        kernel.validation.bip360_p2mr_experiment = true;
        kernel.validation.engine = bitcoin_rs_consensus::ValidationEngine::Kernel;
        assert!(matches!(
            NodeState::open(kernel.clone(), None),
            Err(NodeOpenError::Config(
                crate::config::ConfigError::ExperimentRequiresNativeEngine {
                    engine: bitcoin_rs_consensus::ValidationEngine::Kernel,
                }
            ))
        ));
        assert!(!kernel.data_dir.exists());
        Ok(())
    }

    use crate::test_support::TestError;

    use bitcoin_rs_chain::chain::{TipSnapshot, regtest_fixture};

    use bitcoin_rs_consensus::primitives::{Hash256, chain_constants::CORE_REORG_SAFETY_MARGIN};

    use bitcoin_rs_wire::context::PruneServiceError;

    use core::mem::size_of;

    use hashbrown::HashMap;

    use bitcoin_rs_chain::{events::*, recovery::*};

    use std::{sync::Arc, time::Duration};

    use super::*;
    use bitcoin_rs_consensus::primitives::LockTime;

    fn applied_chain_tx_count(state: &NodeState) -> bitcoin_rs_chain::chain::ChainTxCount {
        state
            .chainstate()
            .applied_tip_reader()
            .load_full()
            .map_or(bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN, |tip| {
                tip.chain_tx_count
            })
    }

    use bitcoin_rs_index::IndexCapabilities;

    use bitcoin_rs_consensus::primitives::BlockHash;

    fn publish_applied_tip_height(state: &NodeState, height: u32) {
        let mut hash = [0_u8; 32];
        hash[..size_of::<u32>()].copy_from_slice(&height.to_le_bytes());
        state
            .chainstate()
            .applied_tip()
            .store(Some(Arc::new(TipSnapshot {
                tip_id: bitcoin_rs_chain::chain::node::NodeId::new(height),
                height,
                chainwork: bitcoin_rs_consensus::header_rules::ChainWork::ZERO,
                hash: bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&hash),
                chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
            })));
    }

    fn dir_listing(data_dir: &std::path::Path) -> String {
        match std::fs::read_dir(data_dir) {
            Ok(entries) => entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(","),
            Err(error) => format!("(listing failed: {error})"),
        }
    }

    #[test]
    fn process_epoch_allocation_is_unique_across_processes() -> Result<(), TestError> {
        const CHILD_DIR_ENV: &str = "BITCOIN_RS_TEST_EPOCH_CHILD_DIR";
        const CHILDREN: usize = 8;
        if let Ok(data_dir) = std::env::var(CHILD_DIR_ENV) {
            let data_dir = std::path::PathBuf::from(data_dir);
            let dir = cap_std::fs::Dir::open_ambient_dir(&data_dir, cap_std::ambient_authority())?;
            std::fs::write(data_dir.join(format!("ready-{}", std::process::id())), b"")?;
            let go = data_dir.join("go");
            let deadline = std::time::Instant::now() + std::time::Duration::from_mins(1);
            while !go.exists() {
                if std::time::Instant::now() >= deadline {
                    return Err(TestError::message(
                        "epoch child never saw the start barrier",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let epoch = allocate_process_epoch(&dir)?;
            std::fs::write(
                data_dir.join(format!("epoch-{}", std::process::id())),
                format!("{epoch}\n"),
            )?;
            std::process::exit(0);
        }

        let dir = tempfile::tempdir()?;
        let data_dir = dir.path().join("node");
        std::fs::create_dir_all(&data_dir)?;

        let test_name = concat!(
            module_path!(),
            "::process_epoch_allocation_is_unique_across_processes"
        )
        .split("::")
        .skip(1)
        .collect::<Vec<_>>()
        .join("::");
        let exe = std::env::current_exe()?;
        let mut children = Vec::new();
        for _ in 0..CHILDREN {
            children.push(
                std::process::Command::new(&exe)
                    .args(["--exact", &test_name])
                    .env(CHILD_DIR_ENV, &data_dir)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()?,
            );
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_mins(1);
        loop {
            let ready = std::fs::read_dir(&data_dir)?
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().starts_with("ready-"))
                .count();
            if ready == CHILDREN {
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err(TestError::message(format!(
                    "epoch children never became ready: {ready}/{CHILDREN}"
                )));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        std::fs::write(data_dir.join("go"), b"")?;

        let mut epochs = Vec::new();
        for (index, child) in children.into_iter().enumerate() {
            let output = child.wait_with_output()?;
            if !output.status.success() {
                return Err(TestError::message(format!(
                    "epoch child {index} failed: data_dir={data_dir:?} listing={} stderr={}",
                    dir_listing(&data_dir),
                    String::from_utf8_lossy(&output.stderr)
                )));
            }
        }
        for entry in std::fs::read_dir(&data_dir)? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with("epoch-") {
                let text = std::fs::read_to_string(entry.path())?;
                epochs.push(text.trim().parse::<u64>()?);
            }
        }
        epochs.sort_unstable();
        assert_eq!(
            epochs.len(),
            CHILDREN,
            "each child reports exactly one epoch"
        );
        for (index, epoch) in epochs.iter().enumerate() {
            assert_eq!(
                *epoch,
                u64::try_from(index)? + 1,
                "concurrent children must each own one distinct epoch: {epochs:?}"
            );
        }
        assert_eq!(
            std::fs::read_to_string(data_dir.join("process-epoch"))?,
            format!("{}\n", epochs[CHILDREN - 1]),
            "the persisted file must name the highest allocated epoch"
        );
        Ok(())
    }
}
