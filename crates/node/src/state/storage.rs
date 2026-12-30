use crate::NodeConfig;
use bitcoin_rs_consensus::primitives::BlockBodyMetadata;
use bitcoin_rs_storage::DurableHeadStore as _;
use bitcoin_rs_storage::FlatFileBlockStore;
use bitcoin_rs_storage::KvStore;
use bitcoin_rs_storage::StorageBackend;
use bitcoin_rs_storage::StorageError;
use bitcoin_rs_storage::StoreGuard;
use bitcoin_rs_storage::block_body::BlockBodySource;
use bitcoin_rs_storage::pruning::PruneError;
use bitcoin_rs_storage::recovery_evidence::RecoveryEvidencePublisher;
use bitcoin_rs_wire::context::{PruneResult, PruneService, PruneServiceError, PruneStatus};
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use super::open::NodeOpenError;

mod prune_target;
mod prune_worker;
mod snapshot_admission;
pub(super) use prune_worker::AutomaticPruneTrigger;
pub(crate) use prune_worker::PruneWorkerError;

pub(super) struct NodeStorage {
    backend: StorageBackend,
    pub(super) admitted_checkpoint: Option<Box<bitcoin_rs_chain::recovery::RestoredState>>,
    undo_store: Arc<dyn bitcoin_rs_chain::UndoStore>,
    durable_head: Arc<dyn bitcoin_rs_storage::DurableHeadStore>,
    block_body_store: Arc<dyn bitcoin_rs_storage::block_body::BlockBodyStore>,
    retention: Arc<bitcoin_rs_storage::RetentionRegistry>,
    prune_height: Option<u32>,
    pub(super) deferred: Arc<dyn DeferredChainstateServices>,
    pub(super) coins: Arc<bitcoin_rs_storage::CoinStore>,
    pub(super) commit_authority: Arc<bitcoin_rs_storage::CommitAuthority>,
}

struct ChainstateComposer<'a> {
    backend: StorageBackend,
    config: &'a NodeConfig,
    guard: &'a StoreGuard,
    cache_allocation: bitcoin_rs_storage::ChainstateCacheBudget,
    budget: Arc<crate::budget::NodeBudget>,
}

impl crate::storage_backend::StoreConsumer for ChainstateComposer<'_> {
    type Output = (NodeStorage, Arc<FlatFileBlockStore>);
    type Error = bitcoin_rs_storage::StorageError;

    fn consume<S>(
        self,
        store: Arc<S>,
    ) -> core::result::Result<Self::Output, bitcoin_rs_storage::StorageError>
    where
        S: KvStore + 'static,
    {
        let durable_head = Arc::new(bitcoin_rs_storage::KvDurableHeadStore::new(Arc::clone(
            &store,
        )));
        let pending_retirement = snapshot_admission::admit(&*store, &*durable_head, self.config)?;
        let dyn_store: Arc<dyn bitcoin_rs_storage::KvStore> = store.clone();
        let coin_charge = bitcoin_rs_storage::budget::ChargeHandle::new(
            self.budget.clone(),
            bitcoin_rs_storage::budget::BudgetOwner::CoinCache,
        );
        let coins = Arc::new(bitcoin_rs_storage::CoinStore::open_with_charge(
            Arc::clone(&dyn_store),
            self.cache_allocation.coin_bytes,
            Some(coin_charge),
        ));
        let commit_authority = Arc::new(bitcoin_rs_storage::CommitAuthority::new(
            dyn_store,
            Arc::clone(&coins),
        ));
        let committed = match &pending_retirement {
            Some(pending) => pending.head.body_extent,
            None => durable_head.load()?.and_then(|head| head.body_extent),
        };
        let retention = Arc::new(bitcoin_rs_storage::RetentionRegistry::seeded(
            bitcoin_rs_storage::pruning::ExecutedFrontier::reconstruct(&*store)?,
        ));
        let prune_height = bitcoin_rs_storage::pruning::load_pruneheight(&*store)?;
        let block_files = Arc::new(
            match committed {
                Some(extent) => FlatFileBlockStore::open_with_committed_extent(
                    &self.config.data_dir,
                    extent,
                    &*store,
                )?,
                None => FlatFileBlockStore::open(&self.config.data_dir)?,
            }
            .guarded_by(Arc::clone(self.guard)),
        );
        let admitted_checkpoint = pending_retirement
            .map(|pending| pending.retire(&*store))
            .transpose()?;
        let deferred: Arc<dyn DeferredChainstateServices> = Arc::new(ChainstateStoreServices {
            store: Arc::clone(&store),
        });
        let storage = NodeStorage {
            backend: self.backend,
            admitted_checkpoint,
            undo_store: Arc::new(bitcoin_rs_chain::KvUndoStore::new(Arc::clone(&store))),
            durable_head,
            block_body_store: Arc::new(bitcoin_rs_storage::block_body::IndexedBlockBodyStore::new(
                Arc::clone(&store),
                Arc::clone(&block_files),
            )),
            retention,
            prune_height,
            deferred,
            coins,
            commit_authority,
        };
        Ok((storage, block_files))
    }
}

impl NodeStorage {
    pub(super) fn open(
        config: &NodeConfig,
        cache_allocation: bitcoin_rs_storage::ChainstateCacheBudget,
        guard: &StoreGuard,
        budget: Arc<crate::budget::NodeBudget>,
        cache: crate::storage_backend::EngineCache,
    ) -> Result<(Self, Arc<FlatFileBlockStore>), NodeOpenError> {
        let chainstate_dir = config.data_dir.join("chainstate");
        std::fs::create_dir_all(&chainstate_dir).map_err(|source| {
            NodeOpenError::CreateChainstateDir {
                path: chainstate_dir.clone(),
                source,
            }
        })?;

        let backend = config.storage.backend;
        let opened = crate::storage_backend::open_generic(
            "chainstate",
            backend,
            &chainstate_dir,
            cache,
            guard,
            ChainstateComposer {
                backend,
                config,
                guard,
                cache_allocation,
                budget,
            },
        )?;
        Ok(opened)
    }

    pub(super) const fn kind(&self) -> &'static str {
        self.backend.as_str()
    }

    pub(super) const fn stored_prune_height(&self) -> Option<u32> {
        self.prune_height
    }

    pub(super) fn block_body_store(
        &self,
    ) -> Arc<dyn bitcoin_rs_storage::block_body::BlockBodyStore> {
        Arc::clone(&self.block_body_store)
    }

    pub(super) fn undo_store(&self) -> Arc<dyn bitcoin_rs_chain::UndoStore> {
        Arc::clone(&self.undo_store)
    }

    pub(super) fn durable_head(&self) -> Arc<dyn bitcoin_rs_storage::DurableHeadStore> {
        Arc::clone(&self.durable_head)
    }

    pub(super) fn coins(&self) -> Arc<bitcoin_rs_storage::CoinStore> {
        Arc::clone(&self.coins)
    }

    pub(super) fn commit_authority(&self) -> Arc<bitcoin_rs_storage::CommitAuthority> {
        Arc::clone(&self.commit_authority)
    }

    pub(super) fn retention(&self) -> Arc<bitcoin_rs_storage::RetentionRegistry> {
        Arc::clone(&self.retention)
    }

    pub(super) fn mandatory_retention(&self) -> bitcoin_rs_storage::MandatoryRetention {
        bitcoin_rs_storage::MandatoryRetention::new(Arc::clone(&self.retention))
    }

    pub(super) fn bounded_history(&self) -> bitcoin_rs_storage::pruning::HistoryAccess {
        bitcoin_rs_storage::pruning::HistoryAccess::new(
            Arc::clone(&self.retention),
            bitcoin_rs_storage::pruning::RetentionBudget::from_blocks(
                bitcoin_rs_consensus::primitives::chain_constants::CORE_REORG_SAFETY_MARGIN,
            ),
        )
    }
}

pub(super) trait DeferredChainstateServices: Send + Sync {
    fn prune_service(
        &self,
        block_files: Arc<FlatFileBlockStore>,
        authority: Arc<bitcoin_rs_chain::Chainstate>,
        durable_tip_height: Arc<AtomicU32>,
        retention: Arc<bitcoin_rs_storage::RetentionRegistry>,
        automatic_target_bytes: Option<u64>,
    ) -> Result<Arc<dyn PruneService>, NodeOpenError>;

    fn reclaim_pruned_flat_block_files(
        &self,
        block_files: &FlatFileBlockStore,
    ) -> Result<(), PruneError>;
}

struct ChainstateStoreServices<S> {
    store: Arc<S>,
}

impl<S: KvStore> DeferredChainstateServices for ChainstateStoreServices<S> {
    fn prune_service(
        &self,
        block_files: Arc<FlatFileBlockStore>,
        authority: Arc<bitcoin_rs_chain::Chainstate>,
        durable_tip_height: Arc<AtomicU32>,
        retention: Arc<bitcoin_rs_storage::RetentionRegistry>,
        automatic_target_bytes: Option<u64>,
    ) -> Result<Arc<dyn PruneService>, NodeOpenError> {
        Ok(Arc::new(NodePruneService::new_with_target(
            Arc::clone(&self.store),
            block_files,
            authority,
            durable_tip_height,
            retention,
            automatic_target_bytes,
        )?))
    }

    fn reclaim_pruned_flat_block_files(
        &self,
        block_files: &FlatFileBlockStore,
    ) -> Result<(), PruneError> {
        bitcoin_rs_storage::pruning::reclaim_pruned_flat_block_files(&*self.store, block_files)
    }
}

pub(super) struct StoredBlockBodySource {
    store: Arc<dyn bitcoin_rs_storage::block_body::BlockBodyStore>,
}

impl StoredBlockBodySource {
    pub(super) fn new(store: Arc<dyn bitcoin_rs_storage::block_body::BlockBodyStore>) -> Self {
        Self { store }
    }
}

impl BlockBodySource for StoredBlockBodySource {
    fn block_body(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::BlockHash,
    ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::block_body::BlockBodyReadError> {
        self.store
            .load_block_body_for_verification_bounded(
                height,
                hash.0,
                usize::try_from(bitcoin_rs_consensus::MAX_BLOCK_SERIALIZED_SIZE)
                    .unwrap_or(usize::MAX),
            )
            .map_err(|error| match error {
                bitcoin_rs_storage::BoundedReadError::CorruptFrame(_)
                | bitcoin_rs_storage::BoundedReadError::Limit { .. } => {
                    bitcoin_rs_storage::block_body::BlockBodyReadError::Corrupt(error.to_string())
                }
                _ => bitcoin_rs_storage::block_body::BlockBodyReadError::Read(error.to_string()),
            })
    }

    fn has_block_body(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::BlockHash,
    ) -> Result<bool, bitcoin_rs_storage::block_body::BlockBodyReadError> {
        self.store
            .load_block_body_range_bounded(height, hash.0, 0, 0)
            .map(|bytes| bytes.is_some())
            .map_err(|error| match error {
                bitcoin_rs_storage::BoundedReadError::CorruptFrame(_)
                | bitcoin_rs_storage::BoundedReadError::Limit { .. } => {
                    bitcoin_rs_storage::block_body::BlockBodyReadError::Corrupt(error.to_string())
                }
                _ => bitcoin_rs_storage::block_body::BlockBodyReadError::Read(error.to_string()),
            })
    }

    fn disk_usage(&self) -> Option<u64> {
        self.store.disk_usage()
    }

    fn block_body_range(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::BlockHash,
        offset: u32,
        len: u32,
    ) -> Option<Vec<u8>> {
        match self
            .store
            .load_block_body_range_bounded(height, hash.0, offset, len)
        {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::debug!(
                    %error,
                    height,
                    offset,
                    len,
                    "ranged block body read failed; falling back to the whole body"
                );
                None
            }
        }
    }

    fn block_body_metadata(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::BlockHash,
    ) -> Option<BlockBodyMetadata> {
        self.store
            .block_body_metadata_bounded(height, hash.0)
            .ok()
            .flatten()
    }
}

#[derive(Clone, Copy)]
enum PruneSelection {
    Manual(u32),
    Automatic(u32),
}

struct PruneHeights {
    requested: Option<u32>,
    executed: u32,
}

type ReclaimScanKey = (u32, Vec<u32>, Option<u64>);

pub(super) struct NodePruneService<S: KvStore> {
    store: Arc<S>,
    block_files: Arc<FlatFileBlockStore>,
    authority: Arc<bitcoin_rs_chain::Chainstate>,
    heights: Mutex<PruneHeights>,
    durable_tip_height: Arc<AtomicU32>,
    retention: Arc<bitcoin_rs_storage::RetentionRegistry>,
    automatic_target_bytes: Option<u64>,
    reclaim_scan_cache: Mutex<Option<ReclaimScanKey>>,
    #[cfg(test)]
    before_execute: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl<S: KvStore> NodePruneService<S> {
    #[cfg(test)]
    pub(super) fn new(
        store: Arc<S>,
        block_files: Arc<FlatFileBlockStore>,
        authority: Arc<bitcoin_rs_chain::Chainstate>,
        durable_tip_height: Arc<AtomicU32>,
        retention: Arc<bitcoin_rs_storage::RetentionRegistry>,
    ) -> Result<Self, NodeOpenError> {
        Self::new_with_target(
            store,
            block_files,
            authority,
            durable_tip_height,
            retention,
            None,
        )
    }

    pub(super) fn new_with_target(
        store: Arc<S>,
        block_files: Arc<FlatFileBlockStore>,
        authority: Arc<bitcoin_rs_chain::Chainstate>,
        durable_tip_height: Arc<AtomicU32>,
        retention: Arc<bitcoin_rs_storage::RetentionRegistry>,
        automatic_target_bytes: Option<u64>,
    ) -> Result<Self, NodeOpenError> {
        let requested = bitcoin_rs_storage::pruning::load_pruneheight(&*store)?;
        let executed =
            bitcoin_rs_storage::pruning::ExecutedFrontier::reconstruct(&*store)?.height();
        Ok(Self {
            store,
            block_files,
            authority,
            heights: Mutex::new(PruneHeights {
                requested,
                executed,
            }),
            durable_tip_height,
            retention,
            automatic_target_bytes,
            reclaim_scan_cache: Mutex::new(None),
            #[cfg(test)]
            before_execute: Mutex::new(None),
        })
    }

    #[cfg(test)]
    fn set_before_execute(&self, hook: impl FnOnce() + Send + 'static) {
        *self.before_execute.lock() = Some(Box::new(hook));
    }

    fn execute_prune(
        &self,
        selection: PruneSelection,
    ) -> core::result::Result<PruneResult, PruneServiceError> {
        #[cfg(test)]
        {
            let hook = self.before_execute.lock().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        self.authority
            .prune_at_applied_tip(|tip| {
                let applied_tip_height =
                    tip.ok_or_else(|| PruneServiceError::failed("applied tip is unavailable"))?;
                let height = match selection {
                    PruneSelection::Manual(requested_height) => {
                        let published = self.heights.lock().requested;
                        let stored = bitcoin_rs_storage::pruning::load_pruneheight(&*self.store)
                            .map_err(|error| PruneServiceError::failed(error.to_string()))?;
                        if stored > published {
                            let reclaim_error = self
                                .retention
                                .confirm_unpublished_prune(&*self.store, &self.block_files)
                                .map_err(|error| PruneServiceError::failed(error.to_string()))?;
                            if let Some(error) = reclaim_error {
                                log::warn!(
                                    "failed to reclaim flat block files after prune recovery; files remain queued: {error}"
                                );
                            }
                            let mut heights = self.heights.lock();
                            heights.requested = stored;
                            heights.executed = heights.executed.max(self.retention.pruned_below());
                        }
                        published
                            .max(stored)
                            .map_or(requested_height, |standing| standing.max(requested_height))
                    }
                    PruneSelection::Automatic(selected_height) => selected_height,
                };
                let durable_tip_height = self.durable_tip_height.load(Ordering::Acquire);
                let staged = bitcoin_rs_storage::pruning::prune_to_height(
                    &*self.store,
                    &self.block_files,
                    &self.retention,
                    applied_tip_height,
                    durable_tip_height,
                    height,
                    |_pruned_below| Ok(()),
                )
                .map_err(|err| match err {
                    PruneError::Storage(StorageError::InvalidOperation(message)) => {
                        PruneServiceError::failed(message)
                    }
                    other => PruneServiceError::failed(other.to_string()),
                })?;
                if let Some(error) = staged.reclaim_error {
                    log::warn!(
                        "failed to reclaim staged flat block files after prune commit; files remain queued: {error}"
                    );
                }
                let mut heights = self.heights.lock();
                heights.requested =
                    Some(heights.requested.map_or(height, |stored| stored.max(height)));
                heights.executed = heights.executed.max(self.retention.pruned_below());
                let pruneheight = match selection {
                    PruneSelection::Manual(_) => height,
                    PruneSelection::Automatic(_) => heights.executed,
                };
                Ok(PruneResult { pruneheight })
            })
            .map_err(|error| PruneServiceError::failed(error.to_string()))?
    }
}

impl<S: KvStore> PruneService for NodePruneService<S> {
    fn prune_to_height(
        &self,
        requested_height: u32,
    ) -> core::result::Result<PruneResult, PruneServiceError> {
        self.execute_prune(PruneSelection::Manual(requested_height))
    }

    fn prune_to_target(&self) -> core::result::Result<Option<PruneResult>, PruneServiceError> {
        let Some(target_bytes) = self.automatic_target_bytes.filter(|&bytes| bytes > 0) else {
            return Ok(None);
        };
        let shutdown = self.authority.shutdown_reader();
        if shutdown.is_triggered() {
            return Ok(None);
        }
        if self.retention.has_pending_prune() {
            if let Err(error) = self
                .retention
                .reclaim_pruned_flat_block_files(&*self.store, &self.block_files)
            {
                log::warn!(
                    "failed to reclaim orphaned pruned block files; continuing automatic prune pass: {error}"
                );
            }
        } else {
            match bitcoin_rs_storage::pruning::pruned_flat_block_file_candidates(
                &*self.store,
                &self.block_files,
            ) {
                Ok((frontier_height, file_numbers, locator_generation)) => {
                    let scan_key = (frontier_height, file_numbers, locator_generation);
                    let unchanged = scan_key.2.is_some()
                        && self
                            .reclaim_scan_cache
                            .lock()
                            .as_ref()
                            .is_some_and(|cached| *cached == scan_key);
                    if !unchanged {
                        match bitcoin_rs_storage::pruning::reclaim_scanned_pruned_flat_block_files(
                            &*self.store,
                            &self.block_files,
                            frontier_height,
                            &scan_key.1,
                        ) {
                            Ok(()) => {
                                *self.reclaim_scan_cache.lock() = Some(scan_key);
                            }
                            Err(error) => {
                                log::warn!(
                                    "failed to reclaim orphaned pruned block files; continuing automatic prune pass: {error}"
                                );
                            }
                        }
                    }
                }
                Err(error) => {
                    log::warn!(
                        "failed to inspect orphaned pruned block files; continuing automatic prune pass: {error}"
                    );
                }
            }
        }
        {
            let mut heights = self.heights.lock();
            heights.executed = heights.executed.max(self.retention.pruned_below());
        }
        if self.authority.block_body_store().is_none() {
            return Ok(None);
        }
        let applied_tip_height = self
            .authority
            .applied_tip_snapshot()
            .ok_or_else(|| PruneServiceError::failed("applied tip is unavailable"))?
            .height;
        let durable_tip_height = self.durable_tip_height.load(Ordering::Acquire);
        let selected_height = prune_target::select_target_height(
            &*self.store,
            applied_tip_height,
            durable_tip_height,
            target_bytes,
            &shutdown,
        )?;
        if shutdown.is_triggered() {
            return Ok(None);
        }
        match selected_height {
            Some(height) => self
                .execute_prune(PruneSelection::Automatic(height))
                .map(Some),
            None => Ok(None),
        }
    }

    fn status(&self) -> PruneStatus {
        let heights = self.heights.lock();
        PruneStatus {
            pruned: true,
            pruneheight: if self.automatic_target_bytes.is_some() {
                (heights.executed > 0).then_some(heights.executed)
            } else {
                heights.requested
            },
            automatic_pruning: Some(self.automatic_target_bytes.is_some()),
            prune_target_size: self.automatic_target_bytes,
        }
    }
}

pub(crate) struct RecoveryReporter(pub(crate) RecoveryEvidencePublisher);

impl bitcoin_rs_index::runtime::IndexAheadSink for RecoveryReporter {
    fn report_index_ahead(
        &self,
        capability: &str,
        index_height: u32,
        tip_height: u32,
        tip_hash_be: &str,
        index_hash_be: &str,
        depth: u32,
        unix_secs: u64,
    ) -> Result<(), bitcoin_rs_index::runtime::IndexAheadError> {
        self.0
            .publish_index_ahead(
                capability,
                index_height,
                tip_height,
                tip_hash_be,
                index_hash_be,
                depth,
                unix_secs,
            )
            .map_err(Into::into)
    }
}

impl bitcoin_rs_index::RollbackWarningSource for RecoveryReporter {
    fn rollback_warnings(&self) -> Vec<String> {
        self.0.warnings()
    }
}

#[cfg(test)]
mod prune {
    use super::*;
    use crate::state::NodeState;
    use crate::test_support::TestError;
    use bitcoin_rs_storage::pruning::{ExecutedFrontier, block_body_key, load_pruneheight};

    fn prune_authority(root: &std::path::Path) -> Result<NodeState, TestError> {
        let mut config = NodeConfig::default_for_network(crate::Network::Regtest);
        config.data_dir = root.join("authority");
        config.p2p.listen.clear();
        let state = NodeState::open(config, None)?;
        let tip = bitcoin_rs_chain::chain::TipSnapshot {
            tip_id: bitcoin_rs_chain::chain::node::NodeId::new(400),
            height: 400,
            chainwork: bitcoin_rs_consensus::header_rules::ChainWork::ZERO,
            hash: bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[3_u8; 32]),
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        };
        state.chainstate().applied_tip().store(Some(Arc::new(tip)));
        Ok(state)
    }

    fn body_rows_memory(
        data_dir: &std::path::Path,
        body_len: u32,
    ) -> Result<
        (
            bitcoin_rs_storage::MemoryKvStore,
            Arc<bitcoin_rs_storage::FlatFileBlockStore>,
        ),
        TestError,
    > {
        std::fs::create_dir_all(data_dir.join("chainstate"))?;
        let store = bitcoin_rs_storage::MemoryKvStore::default();
        let block_files = Arc::new(bitcoin_rs_storage::FlatFileBlockStore::open(data_dir)?);
        let hash = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[3_u8; 32]);
        let mut seed = store.new_batch();
        for height in 1..=400_u32 {
            seed.put(
                bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                &block_body_key(height, hash),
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
        let (store, block_files) = body_rows_memory(data_dir, body_len)?;
        Ok((Arc::new(store), block_files))
    }

    struct BodyScanCountingStore {
        inner: bitcoin_rs_storage::MemoryKvStore,
        body_scans: std::sync::atomic::AtomicUsize,
    }

    impl BodyScanCountingStore {
        fn new(inner: bitcoin_rs_storage::MemoryKvStore) -> Self {
            Self {
                inner,
                body_scans: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn body_scans(&self) -> usize {
            self.body_scans.load(Ordering::Relaxed)
        }

        fn reset_body_scans(&self) {
            self.body_scans.store(0, Ordering::Relaxed);
        }
    }

    impl KvStore for BodyScanCountingStore {
        fn get(
            &self,
            cf: bitcoin_rs_storage::ColumnFamily,
            key: &[u8],
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::StorageError> {
            self.inner.get(cf, key)
        }

        fn iter_prefix<'a>(
            &'a self,
            cf: bitcoin_rs_storage::ColumnFamily,
            prefix: &[u8],
        ) -> Result<bitcoin_rs_storage::KvIter<'a>, bitcoin_rs_storage::StorageError> {
            if cf == bitcoin_rs_storage::pruning::BLOCK_DATA_CF && prefix == b"b" {
                self.body_scans.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.iter_prefix(cf, prefix)
        }

        fn scan_prefix_from_bounded(
            &self,
            cf: bitcoin_rs_storage::ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            limit: bitcoin_rs_storage::PrefixScanLimit,
        ) -> Result<bitcoin_rs_storage::PrefixScan, bitcoin_rs_storage::StorageError> {
            self.inner
                .scan_prefix_from_bounded(cf, prefix, start, limit)
        }

        fn new_batch(&self) -> bitcoin_rs_storage::BufferedWriteBatch {
            self.inner.new_batch()
        }

        fn block_body_locator_generation(&self) -> Option<u64> {
            self.inner.block_body_locator_generation()
        }

        fn write(
            &self,
            batch: bitcoin_rs_storage::BufferedWriteBatch,
        ) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.inner.write(batch)
        }

        fn write_durable_if(
            &self,
            conditions: &[bitcoin_rs_storage::WriteCondition<'_>],
            batch: bitcoin_rs_storage::BufferedWriteBatch,
        ) -> Result<bool, bitcoin_rs_storage::StorageError> {
            self.inner.write_durable_if(conditions, batch)
        }

        fn flush(&self) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.inner.flush()
        }

        fn snapshot(
            &self,
        ) -> Result<Box<dyn bitcoin_rs_storage::KvSnapshot + '_>, bitcoin_rs_storage::StorageError>
        {
            self.inner.snapshot()
        }

        fn multi_get(
            &self,
            cf: bitcoin_rs_storage::ColumnFamily,
            keys: &[&[u8]],
        ) -> Result<Vec<Option<bitcoin_rs_storage::Bytes>>, bitcoin_rs_storage::StorageError>
        {
            self.inner.multi_get(cf, keys)
        }

        fn ingest_sorted(
            &self,
            cf: bitcoin_rs_storage::ColumnFamily,
            rows: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
            scratch: &std::path::Path,
        ) -> Result<u64, bitcoin_rs_storage::StorageError> {
            self.inner.ingest_sorted(cf, rows, scratch)
        }

        fn delete_range(
            &self,
            cf: bitcoin_rs_storage::ColumnFamily,
            start: &[u8],
            end: &[u8],
        ) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.inner.delete_range(cf, start, end)
        }

        fn checkpoint(
            &self,
            dir: &std::path::Path,
        ) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.inner.checkpoint(dir)
        }

        fn engine_cache_bytes(&self) -> u64 {
            self.inner.engine_cache_bytes()
        }

        fn arm_persist_fault(&self, fault: bitcoin_rs_storage::PersistFault) {
            self.inner.arm_persist_fault(fault);
        }
    }

    #[test]
    fn automatic_reclaim_caches_only_until_a_body_locator_changes() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let authority_state = prune_authority(dir.path())?;
        let data_dir = dir.path().join("node");
        let (memory, block_files) = body_rows_memory(&data_dir, 10)?;
        let store = Arc::new(BodyScanCountingStore::new(memory));
        let hash = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[3_u8; 32]);
        store.put(
            bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
            &block_body_key(350, hash),
            &bitcoin_rs_storage::BlockFilePosition {
                file_no: 1,
                offset: 0,
                len: 10,
            }
            .encode(),
        )?;
        store.put(
            bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
            &bitcoin_rs_storage::block_file_max_height_key(1),
            &bitcoin_rs_storage::encode_block_file_max_height(5),
        )?;
        let service = Arc::new(NodePruneService::new_with_target(
            Arc::clone(&store),
            Arc::clone(&block_files),
            authority_state.chainstate(),
            Arc::new(AtomicU32::new(400)),
            Arc::new(bitcoin_rs_storage::RetentionRegistry::new()),
            Some(u64::MAX),
        )?);
        service
            .prune_to_height(10)
            .map_err(|error| TestError::message(format!("seed prune failed: {error}")))?;
        store.reset_body_scans();

        assert!(
            service
                .prune_to_target()
                .map_err(|error| TestError::message(format!(
                    "first automatic pass failed: {error}"
                )))?
                .is_none(),
            "the oversized target must select no new prune"
        );
        assert_eq!(store.body_scans(), 2);
        assert!(
            service
                .prune_to_target()
                .map_err(|error| TestError::message(format!(
                    "second automatic pass failed: {error}"
                )))?
                .is_none(),
            "the oversized target must still select no new prune"
        );
        assert_eq!(store.body_scans(), 3);
        assert!(
            store
                .get(
                    bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                    &bitcoin_rs_storage::block_file_max_height_key(1)
                )?
                .is_some(),
            "the retained file must remain queued rather than being reclaimed"
        );

        let mut remove_retained = store.new_batch();
        remove_retained.delete(
            bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
            &block_body_key(350, hash),
        );
        store.write(remove_retained)?;
        assert!(
            service
                .prune_to_target()
                .map_err(|error| TestError::message(format!(
                    "automatic pass after locator removal failed: {error}"
                )))?
                .is_none(),
            "the oversized target must still select no new prune"
        );
        assert_eq!(store.body_scans(), 5);
        assert!(
            store
                .get(
                    bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                    &bitcoin_rs_storage::block_file_max_height_key(1)
                )?
                .is_none(),
            "the unreferenced file must be reclaimed after its locator changes"
        );
        Ok(())
    }

    #[test]
    fn automatic_prune_continues_past_an_unlinkable_orphan() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let authority_state = prune_authority(dir.path())?;
        let data_dir = dir.path().join("node");
        let (store, block_files) = body_rows(&data_dir, 6000)?;
        let service = Arc::new(NodePruneService::new_with_target(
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
    fn lower_manual_retry_recovers_an_unpublished_request_and_its_rotated_file()
    -> Result<(), TestError> {
        use bitcoin_rs_storage::ColumnFamily::UtxoMeta;
        use bitcoin_rs_storage::pruning::BLOCK_DATA_CF;

        let dir = tempfile::tempdir()?;
        let authority = prune_authority(dir.path())?;
        let data_dir = dir.path().join("node");
        std::fs::create_dir_all(data_dir.join("chainstate"))?;
        let store = Arc::new(bitcoin_rs_storage::RocksDbStore::open_with_cache(
            data_dir.join("chainstate"),
            0,
        )?);
        let blocks = data_dir.join("blocks");
        std::fs::create_dir_all(&blocks)?;
        let rotated = blocks.join("blk00000.dat");
        let current = blocks.join("blk00001.dat");
        std::fs::write(&rotated, b"pruned-flat-file")?;
        std::fs::write(&current, b"")?;
        let block_files = Arc::new(FlatFileBlockStore::open(&data_dir)?);
        let retention = Arc::new(bitcoin_rs_storage::RetentionRegistry::new());
        let service = NodePruneService::new(
            Arc::clone(&store),
            block_files,
            authority.chainstate(),
            Arc::new(AtomicU32::new(400)),
            Arc::clone(&retention),
        )?;

        let file_key = bitcoin_rs_storage::block_file_max_height_key(0);
        {
            let barrier = authority.stable_read();
            let _transition = barrier.lock();
            let mut unpublished_prune = store.new_batch();
            unpublished_prune.put(UtxoMeta, b"node:pruneheight", &100_u32.to_be_bytes());
            unpublished_prune.put(UtxoMeta, b"node:prune_executed", &91_u32.to_be_bytes());
            unpublished_prune.put(
                BLOCK_DATA_CF,
                &file_key,
                &bitcoin_rs_storage::encode_block_file_max_height(90),
            );
            store.write(unpublished_prune)?;
        }
        assert_eq!(service.status().pruneheight, None);
        assert_eq!(retention.pruned_below(), 0);
        assert!(rotated.try_exists()?);

        for lower in [50, 20] {
            let result = service
                .prune_to_height(lower)
                .map_err(|error| TestError::message(error.to_string()))?;
            assert_eq!(result.pruneheight, 100);
            assert_eq!(service.status().pruneheight, Some(100));
            assert_eq!(load_pruneheight(&*store)?, Some(100));
            assert_eq!(retention.pruned_below(), 91);
            assert_eq!(ExecutedFrontier::reconstruct(&*store)?.height(), 91);
            assert!(!rotated.try_exists()?);
            assert!(store.get(BLOCK_DATA_CF, &file_key)?.is_none());
            assert!(current.try_exists()?);
        }
        Ok(())
    }

    // ARCH-08, SYNC-07
    #[test]
    fn manual_prune_requires_sync_but_advances_past_an_unlinkable_file() -> Result<(), TestError> {
        use bitcoin_rs_storage::block_body::{BlockBodyStore, IndexedBlockBodyStore};
        use bitcoin_rs_storage::pruning::BLOCK_DATA_CF;
        use bitcoin_rs_storage::{PersistFault, RocksDbStore};

        let dir = tempfile::tempdir()?;
        let authority = prune_authority(dir.path())?;
        let data_dir = dir.path().join("node");
        std::fs::create_dir_all(data_dir.join("chainstate"))?;
        let store = Arc::new(RocksDbStore::open_with_cache(
            data_dir.join("chainstate"),
            0,
        )?);
        let hash = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[3; 32]);
        let file_key = bitcoin_rs_storage::block_file_max_height_key(0);
        let blocks = data_dir.join("blocks");
        let rotated = blocks.join("blk00000.dat");
        {
            let files = Arc::new(FlatFileBlockStore::open(&data_dir)?);
            let bodies = IndexedBlockBodyStore::new(Arc::clone(&store), files);
            bodies.persist_block_body(99, hash, &[1; 16])?;
            bodies.sync()?;
        }
        let original = std::fs::read(&rotated)?;
        std::fs::write(blocks.join("blk00001.dat"), b"")?;
        let block_files = Arc::new(FlatFileBlockStore::open(&data_dir)?);
        let bodies = IndexedBlockBodyStore::new(Arc::clone(&store), Arc::clone(&block_files));
        bodies.persist_block_body(109, hash, &[2; 16])?;
        bodies.persist_block_body(110, hash, &[3; 16])?;
        bodies.sync()?;
        let retention = Arc::new(bitcoin_rs_storage::RetentionRegistry::new());
        let service = NodePruneService::new(
            Arc::clone(&store),
            block_files,
            authority.chainstate(),
            Arc::new(AtomicU32::new(400)),
            Arc::clone(&retention),
        )?;

        for (fault, height) in [
            (PersistFault::FailSync, 100),
            (PersistFault::FailFlush, 110),
        ] {
            store.arm_persist_fault(fault);
            assert!(service.prune_to_height(height).is_err());
            assert_eq!(service.status().pruneheight, None);
            assert_eq!(retention.pruned_below(), 0);
            assert!(retention.acquire(99).is_err());
            assert_eq!(load_pruneheight(&*store)?, Some(100));
            assert_eq!(ExecutedFrontier::reconstruct(&*store)?.height(), 100);
            assert!(
                store
                    .get(BLOCK_DATA_CF, &block_body_key(99, hash))?
                    .is_none()
            );
            assert!(
                store
                    .get(BLOCK_DATA_CF, &block_body_key(109, hash))?
                    .is_some()
            );
            assert!(store.get(BLOCK_DATA_CF, &file_key)?.is_some());
            assert_eq!(std::fs::read(&rotated)?, original);
        }

        let held = blocks.join("held");
        std::fs::rename(&rotated, &held)?;
        std::fs::create_dir(&rotated)?;
        for (request, standing) in [(50, 100), (110, 110)] {
            let result = service
                .prune_to_height(request)
                .map_err(|error| TestError::message(error.to_string()))?;
            assert_eq!(result.pruneheight, standing);
            assert_eq!(service.status().pruneheight, Some(standing));
            assert_eq!(load_pruneheight(&*store)?, Some(standing));
            assert_eq!(ExecutedFrontier::reconstruct(&*store)?.height(), standing);
            assert_eq!(retention.pruned_below(), standing);
            assert!(rotated.is_dir());
            assert!(store.get(BLOCK_DATA_CF, &file_key)?.is_some());
        }
        assert!(
            store
                .get(BLOCK_DATA_CF, &block_body_key(109, hash))?
                .is_none()
        );
        assert!(
            store
                .get(BLOCK_DATA_CF, &block_body_key(110, hash))?
                .is_some()
        );

        std::fs::remove_dir(&rotated)?;
        std::fs::rename(&held, &rotated)?;
        let result = service
            .prune_to_height(20)
            .map_err(|error| TestError::message(error.to_string()))?;
        assert_eq!(result.pruneheight, 110);
        assert_eq!(service.status().pruneheight, Some(110));
        assert_eq!(retention.pruned_below(), 110);
        assert!(!rotated.try_exists()?);
        assert!(store.get(BLOCK_DATA_CF, &file_key)?.is_none());
        assert_eq!(bodies.load_block_body(110, hash)?, Some(vec![3; 16]));
        Ok(())
    }

    #[test]
    fn manual_prune_honors_a_higher_request_that_finished_first() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let authority_state = prune_authority(dir.path())?;
        let (store, block_files) = body_rows(&dir.path().join("node"), 10)?;
        let retention = Arc::new(bitcoin_rs_storage::RetentionRegistry::new());
        let lease = retention
            .acquire(6)
            .map_err(|error| TestError::message(error.to_string()))?;
        let service = Arc::new(NodePruneService::new(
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
            "the lower request reports the higher standing height"
        );
        assert_eq!(service.status().pruneheight, Some(10));
        assert!(
            store
                .get(
                    bitcoin_rs_storage::pruning::BLOCK_DATA_CF,
                    &block_body_key(9, hash)
                )?
                .is_none(),
            "the lower request must prune through height 10 after lease release"
        );
        Ok(())
    }

    #[test]
    fn automatic_prune_publishes_the_executed_frontier() -> Result<(), TestError> {
        const BODY_LEN: u32 = 6000;
        const LEASE_FLOOR: u32 = 30;

        let dir = tempfile::tempdir()?;
        let authority_state = prune_authority(dir.path())?;
        let (store, block_files) = body_rows(&dir.path().join("node"), BODY_LEN)?;
        let retention = Arc::new(bitcoin_rs_storage::RetentionRegistry::new());
        let lease = retention
            .acquire(LEASE_FLOOR)
            .map_err(|error| TestError::message(error.to_string()))?;
        let service = Arc::new(NodePruneService::new_with_target(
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

        let reopened = NodePruneService::new_with_target(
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

#[cfg(test)]
mod body_read_tests {
    use super::*;
    use bitcoin_rs_consensus::primitives::Hash256;
    use bitcoin_rs_storage::block_body::BlockBodyStore;

    struct UnreadableStore;

    impl BlockBodyStore for UnreadableStore {
        fn persist_block_body(&self, _: u32, _: Hash256, _: &[u8]) -> Result<(), StorageError> {
            panic!("a read must not repair or rewrite storage");
        }

        fn load_block_body(&self, _: u32, _: Hash256) -> Result<Option<Vec<u8>>, StorageError> {
            Err(StorageError::InvalidOperation("injected body read failure"))
        }

        fn load_block_body_for_verification_bounded(
            &self,
            height: u32,
            hash: Hash256,
            _: usize,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::BoundedReadError> {
            self.load_block_body(height, hash).map_err(Into::into)
        }

        fn load_block_body_range(
            &self,
            _: u32,
            _: Hash256,
            _: u32,
            _: u32,
        ) -> Result<Option<Vec<u8>>, StorageError> {
            panic!("the source must not fall back to a legacy range read")
        }

        fn block_body_metadata(
            &self,
            _: u32,
            _: Hash256,
        ) -> Result<Option<BlockBodyMetadata>, StorageError> {
            panic!("the source must not fall back to legacy metadata")
        }

        fn sync(&self) -> Result<(), StorageError> {
            panic!("a read must not commit storage");
        }
    }

    #[test]
    fn stored_body_read_preserves_failure_instead_of_reporting_absence() {
        let source = StoredBlockBodySource::new(Arc::new(UnreadableStore));
        assert!(
            matches!(source.block_body(1, Hash256::default().into()), Err(bitcoin_rs_storage::block_body::BlockBodyReadError::Read(error)) if error.contains("injected body read failure"))
        );
    }

    #[test]
    fn stored_range_and_metadata_refuse_legacy_only_reads() {
        let source = StoredBlockBodySource::new(Arc::new(UnreadableStore));
        let hash = Hash256::default().into();
        assert_eq!(source.block_body_range(1, hash, 0, 1), None);
        assert_eq!(source.block_body_metadata(1, hash), None);
    }

    #[test]
    fn stored_body_above_the_consensus_size_is_corruption_and_not_a_served_body()
    -> crate::test_support::TestResult {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(bitcoin_rs_storage::block_body::IndexedBlockBodyStore::new(
            Arc::new(bitcoin_rs_storage::memory_kv::MemoryKvStore::default()),
            Arc::new(bitcoin_rs_storage::FlatFileBlockStore::open(dir.path())?),
        ));
        let hash = Hash256::from_le_bytes(&[1; 32]);
        store.persist_block_body(
            1,
            hash,
            &vec![0x5a; usize::try_from(bitcoin_rs_consensus::MAX_BLOCK_SERIALIZED_SIZE)? + 1],
        )?;
        let source = StoredBlockBodySource::new(store);
        assert!(matches!(
            source.block_body(1, hash.into()),
            Err(bitcoin_rs_storage::block_body::BlockBodyReadError::Corrupt(
                _
            ))
        ));
        assert!(matches!(
            source.block_body(1, Hash256::from_le_bytes(&[2; 32]).into()),
            Ok(None)
        ));
        Ok(())
    }

    #[test]
    fn stored_range_and_metadata_resolve_bounded_reads() -> crate::test_support::TestResult {
        use bitcoin_rs_consensus::primitives::{Network, consensus_bytes};

        let dir = tempfile::tempdir()?;
        let store = Arc::new(bitcoin_rs_storage::block_body::IndexedBlockBodyStore::new(
            Arc::new(bitcoin_rs_storage::memory_kv::MemoryKvStore::default()),
            Arc::new(bitcoin_rs_storage::FlatFileBlockStore::open(dir.path())?),
        ));
        let block = Network::Regtest.genesis_block();
        let body = consensus_bytes(&block);
        let hash = block.block_hash();
        store.persist_block_body(0, hash.0, &body)?;
        let source = StoredBlockBodySource::new(store);
        assert_eq!(
            source.block_body_range(0, hash, 80, 4).as_deref(),
            Some(&body[80..84])
        );
        assert_eq!(
            source.block_body_metadata(0, hash),
            Some(BlockBodyMetadata {
                body_size: body.len(),
                tx_count: block.txs.len(),
            })
        );
        Ok(())
    }

    #[test]
    fn has_block_body_requires_a_valid_stored_frame_and_preserves_read_errors()
    -> crate::test_support::TestResult {
        use bitcoin_rs_consensus::primitives::{Network, consensus_bytes};

        let unreadable = StoredBlockBodySource::new(Arc::new(UnreadableStore));
        assert!(matches!(
            unreadable.has_block_body(1, Hash256::default().into()),
            Err(bitcoin_rs_storage::block_body::BlockBodyReadError::Read(_))
        ));

        let dir = tempfile::tempdir()?;
        let store = Arc::new(bitcoin_rs_storage::block_body::IndexedBlockBodyStore::new(
            Arc::new(bitcoin_rs_storage::memory_kv::MemoryKvStore::default()),
            Arc::new(bitcoin_rs_storage::FlatFileBlockStore::open(dir.path())?),
        ));
        let block = Network::Regtest.genesis_block();
        let body = consensus_bytes(&block);
        let hash = block.block_hash();
        store.persist_block_body(0, hash.0, &body)?;
        let source = StoredBlockBodySource::new(store);
        assert!(matches!(source.has_block_body(0, hash), Ok(true)));

        let block_file = dir.path().join("blocks").join("blk00000.dat");
        let mut damaged = std::fs::read(&block_file)?;
        damaged[0] ^= 0xff;
        std::fs::write(&block_file, damaged)?;
        assert!(matches!(source.has_block_body(0, hash), Ok(false)));

        std::fs::remove_file(&block_file)?;
        assert!(matches!(source.has_block_body(0, hash), Ok(false)));
        Ok(())
    }
}
