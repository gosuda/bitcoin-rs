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
    published: Option<u32>,
}

pub(super) struct NodePruneService<S: KvStore> {
    store: Arc<S>,
    block_files: Arc<FlatFileBlockStore>,
    authority: Arc<bitcoin_rs_chain::Chainstate>,
    heights: Mutex<PruneHeights>,
    durable_tip_height: Arc<AtomicU32>,
    retention: Arc<bitcoin_rs_storage::RetentionRegistry>,
    automatic_target_bytes: Option<u64>,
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
        let published = (executed > 0).then_some(executed);
        Ok(Self {
            store,
            block_files,
            authority,
            heights: Mutex::new(PruneHeights {
                requested,
                published,
            }),
            durable_tip_height,
            retention,
            automatic_target_bytes,
            #[cfg(test)]
            before_execute: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub(in crate::state) fn set_before_execute(&self, hook: impl FnOnce() + Send + 'static) {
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
                    PruneSelection::Manual(requested_height) => self
                        .heights
                        .lock()
                        .requested
                        .map_or(requested_height, |standing| standing.max(requested_height)),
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
                let reported = {
                    let mut heights = self.heights.lock();
                    heights.requested =
                        Some(heights.requested.map_or(height, |stored| stored.max(height)));
                    match selection {
                        PruneSelection::Manual(_) => {
                            heights.published = Some(
                                heights
                                    .published
                                    .map_or(height, |stored| stored.max(height)),
                            );
                            height
                        }
                        PruneSelection::Automatic(_) => {
                            let executed = self.retention.pruned_below();
                            if executed > 0 {
                                heights.published = Some(
                                    heights
                                        .published
                                        .map_or(executed, |stored| stored.max(executed)),
                                );
                            }
                            executed
                        }
                    }
                };
                Ok(PruneResult {
                    pruneheight: reported,
                })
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
        if let Err(error) = bitcoin_rs_storage::pruning::reclaim_pruned_flat_block_files(
            &*self.store,
            &self.block_files,
        ) {
            log::warn!(
                "failed to reclaim orphaned pruned block files; continuing automatic prune pass: {error}"
            );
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
        PruneStatus {
            pruned: true,
            pruneheight: self.heights.lock().published,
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
}
