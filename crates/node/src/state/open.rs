use super::INBOUND_BLOCK_CHANNEL_LIMIT;
use super::INBOUND_TX_CHANNEL_LIMIT;
use super::NodeState;
use super::P2P_OUTBOUND_BLOCK_RELAY_SLOTS;
use super::P2P_OUTBOUND_FULL_RELAY_SLOTS;
use super::PACKAGE_INGRESS_MAX_BYTES;
use super::TxIndexSpawn;
use super::build_derived_index_open_spec;
use super::derived_index_capabilities;
use super::storage::AutomaticPruneTrigger;
use super::storage::NodeStorage;
use super::storage::StoredBlockBodySource;
use crate::NodeConfig;
use crate::config::ConfigError;

use crate::p2p::download_window::FAST_OUTBOUND_PEER_TARGET;
use crate::p2p::download_window::fast_sync_budget;
use bitcoin_rs_chain::ChainstateParts;
use bitcoin_rs_chain::events::{
    ChainEventPublisher, ChainSnapshot, DataDirError, initialize_data_dir,
};
use bitcoin_rs_chain::recovery::{
    InitialChainstate, RecoveryError, ResumeSource, STALE_RESTORE_ERROR_THRESHOLD,
};
use bitcoin_rs_chain::verify::{
    CheckLevel, STARTUP_VERIFY_DEPTH, VerifyError, VerifyOutcome, VerifyRequest,
    verify_recent_blocks,
};
use bitcoin_rs_consensus::{ScriptExecutionCache, ValidationEngine};
use bitcoin_rs_index::block_log::BlockLog;
use bitcoin_rs_mempool::BodyInterest;
use bitcoin_rs_mempool::Mempool;
use bitcoin_rs_storage::block_body::BlockBodySource;
use parking_lot::Mutex;
use parking_lot::RwLock;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartupVerificationPaths {
    pub blocks: PathBuf,
    pub chainstate_dir: PathBuf,
    pub checkpoints: PathBuf,
    pub txindex: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum NodeOpenError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    DataDirLock(#[from] crate::state::DataDirLockError),
    #[error(transparent)]
    DataDir(#[from] DataDirError),
    #[error(transparent)]
    Recovery(Box<RecoveryError>),
    #[error(transparent)]
    Storage(#[from] bitcoin_rs_storage::StorageError),
    #[error(transparent)]
    CheckpointSetup(#[from] bitcoin_rs_chain::CheckpointSetupError),
    #[cfg(feature = "zmq")]
    #[error(transparent)]
    ZmqBind(#[from] bitcoin_rs_wire::zmq::ZmqBindError),
    #[error(transparent)]
    Apply(Box<bitcoin_rs_chain::ApplyError>),
    #[error("start automatic prune worker")]
    PruneWorker(#[source] std::io::Error),
    #[error("create data_dir {path}")]
    CreateDataDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("create chainstate_dir {path}")]
    CreateChainstateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("write checkpoint-fallback event marker")]
    CheckpointFallbackMarker {
        #[source]
        source: bitcoin_rs_storage::recovery_evidence::EvidenceError,
    },
    #[error("read applied-tip witness {path}")]
    WitnessRead {
        path: PathBuf,
        #[source]
        source: bitcoin_rs_storage::recovery_evidence::EvidenceError,
    },
    #[error("inbound headers receiver already taken")]
    InboundHeadersReceiverTaken,
    #[error("inbound blocks receiver already taken")]
    InboundBlocksReceiverTaken,
    #[error("staged-tip preparation hook already installed")]
    TipStagedHookInstalled,
    #[error(
        "The node cannot repair this in place. Remove or quarantine {chainstate}, {checkpoints}, and {txindex}, then resync."
    )]
    UnrecoverableDurableHeadGap {
        chainstate: PathBuf,
        checkpoints: PathBuf,
        txindex: PathBuf,
        #[source]
        source: Box<bitcoin_rs_chain::ApplyError>,
    },
    #[error("mempool snapshot restore timeout exceeds the platform clock range")]
    MempoolRestoreClockRange,
    #[error("{0}")]
    GatewayObserverLeg(&'static str),
    #[error(
        "startup verification of the last {depth} applied blocks failed. Verification repairs nothing, but recovery earlier in this startup may already have changed the data directory. Restore it from a backup, or remove or quarantine {}, {}, {}, and {}, then resync.",
        paths.blocks.display(),
        paths.chainstate_dir.display(),
        paths.checkpoints.display(),
        paths.txindex.display()
    )]
    StartupVerification {
        depth: core::num::NonZeroU32,
        paths: Box<StartupVerificationPaths>,
        #[source]
        source: VerifyError,
    },
}

impl From<RecoveryError> for NodeOpenError {
    fn from(error: RecoveryError) -> Self {
        Self::Recovery(Box::new(error))
    }
}

impl From<bitcoin_rs_chain::ApplyError> for NodeOpenError {
    fn from(error: bitcoin_rs_chain::ApplyError) -> Self {
        Self::Apply(Box::new(error))
    }
}

fn verify_startup_window(
    chainstate: &bitcoin_rs_chain::Chainstate,
    data_dir: &std::path::Path,
) -> Result<(), NodeOpenError> {
    let request = VerifyRequest {
        level: CheckLevel::CheckUndoAndCommitments,
        depth: Some(STARTUP_VERIFY_DEPTH),
        cancellation: None,
    };
    match verify_recent_blocks(chainstate, request) {
        Ok(VerifyOutcome::Passed { blocks }) => {
            tracing::debug!(blocks, "startup verification passed");
            Ok(())
        }
        Ok(VerifyOutcome::SkippedNoBlockData { height }) => {
            tracing::info!(
                height,
                "startup verification skipped blocks this node does not hold"
            );
            Ok(())
        }
        Err(source) => Err(NodeOpenError::StartupVerification {
            depth: STARTUP_VERIFY_DEPTH,
            paths: Box::new(StartupVerificationPaths {
                blocks: data_dir.join("blocks"),
                chainstate_dir: data_dir.join("chainstate"),
                checkpoints: data_dir.join(bitcoin_rs_storage::checkpoint::CHECKPOINT_ROOT),
                txindex: data_dir.join(crate::state::TXINDEX_NAMESPACE),
            }),
            source,
        }),
    }
}

type IndexOpenStoreFn = Arc<
    dyn Fn(
            &std::path::Path,
        ) -> Result<
            bitcoin_rs_index::runtime::OpenDerivedIndex,
            bitcoin_rs_index::runtime::DerivedIndexWorkerError,
        > + Send
        + Sync,
>;

impl NodeState {
    pub fn open(
        config: NodeConfig,
        mempool_observer: Option<&Arc<dyn bitcoin_rs_mempool::MempoolObserver>>,
    ) -> Result<Self, NodeOpenError> {
        Self::open_inner(config, mempool_observer, |store| store, None, None)
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn open_with_body_store<W>(
        config: NodeConfig,
        mempool_observer: Option<&Arc<dyn bitcoin_rs_mempool::MempoolObserver>>,
        wrap: W,
    ) -> Result<Self, NodeOpenError>
    where
        W: FnOnce(
            Arc<dyn bitcoin_rs_storage::block_body::BlockBodyStore>,
        ) -> Arc<dyn bitcoin_rs_storage::block_body::BlockBodyStore>,
    {
        Self::open_inner(config, mempool_observer, wrap, None, None)
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn open_with_index_open_interceptor(
        config: NodeConfig,
        mempool_observer: Option<&Arc<dyn bitcoin_rs_mempool::MempoolObserver>>,
        intercept_index_open: impl FnOnce(IndexOpenStoreFn) -> IndexOpenStoreFn + 'static,
    ) -> Result<Self, NodeOpenError> {
        Self::open_inner(
            config,
            mempool_observer,
            |store| store,
            Some(Box::new(intercept_index_open)),
            None,
        )
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn open_with_prune_target_bytes<W>(
        config: NodeConfig,
        mempool_observer: Option<&Arc<dyn bitcoin_rs_mempool::MempoolObserver>>,
        target_bytes: u64,
        wrap: W,
    ) -> Result<Self, NodeOpenError>
    where
        W: FnOnce(
            Arc<dyn bitcoin_rs_storage::block_body::BlockBodyStore>,
        ) -> Arc<dyn bitcoin_rs_storage::block_body::BlockBodyStore>,
    {
        Self::open_inner(config, mempool_observer, wrap, None, Some(target_bytes))
    }

    fn open_inner<W>(
        config: NodeConfig,
        mempool_observer: Option<&Arc<dyn bitcoin_rs_mempool::MempoolObserver>>,
        wrap: W,
        intercept_index_open: Option<Box<dyn FnOnce(IndexOpenStoreFn) -> IndexOpenStoreFn>>,
        automatic_prune_target_bytes_override: Option<u64>,
    ) -> Result<Self, NodeOpenError>
    where
        W: FnOnce(
            Arc<dyn bitcoin_rs_storage::block_body::BlockBodyStore>,
        ) -> Arc<dyn bitcoin_rs_storage::block_body::BlockBodyStore>,
    {
        let rule_profile = config.validate()?;
        std::fs::create_dir_all(&config.data_dir).map_err(|source| {
            NodeOpenError::CreateDataDir {
                path: config.data_dir.clone(),
                source,
            }
        })?;
        let data_dir_guard: bitcoin_rs_storage::StoreGuard = Arc::new(
            bitcoin_rs_storage::data_dir_lock::DataDirLock::acquire(&config.data_dir)?,
        );
        let epoch = initialize_data_dir(&config.data_dir, rule_profile)?;

        let cache_budget = bitcoin_rs_storage::clamp_dbcache_bytes(config.storage.dbcache_mb);
        let capabilities = derived_index_capabilities(&config);
        let index_enabled = !capabilities.is_empty() || config.rpc.silent_payments;
        let cache_shares = if !index_enabled {
            bitcoin_rs_storage::split_cache_budget_without_txindex(cache_budget)
        } else {
            bitcoin_rs_storage::split_cache_budget_with_txindex(cache_budget)
        };
        let chainstate_cache_bytes = cache_shares[0].bytes;
        let txindex_cache_bytes = cache_shares[1].bytes;
        let cache_allocation = bitcoin_rs_storage::ChainstateCacheBudget::for_backend(
            config.storage.backend,
            chainstate_cache_bytes,
        );
        let mut caps = crate::budget::BudgetCaps::from_chainstate_cache_budget(cache_allocation);
        caps.engine_cache = caps.engine_cache.saturating_add(txindex_cache_bytes);
        if index_enabled {
            caps.index_builder = caps
                .index_builder
                .max(bitcoin_rs_index::runtime::REPLAY_BUILD_CAPACITY_BYTES);
        }
        if config.p2p.fast_sync {
            caps.staged_images = crate::budget::FAST_SYNC_STAGED_IMAGE_BUDGET_BYTES;
        }
        let workers = u32::try_from(rayon::current_num_threads()).unwrap_or(u32::MAX);
        let budget = Arc::new(crate::budget::NodeBudget::new(caps, workers));
        let shared_rocksdb =
            if config.storage.backend == bitcoin_rs_storage::StorageBackend::RocksDb {
                Some(Arc::new(bitcoin_rs_storage::RocksDbResources::new(
                    caps.engine_cache,
                    bitcoin_rs_storage::budget::ChargeHandle::new(
                        budget.clone(),
                        bitcoin_rs_storage::budget::BudgetOwner::EngineCache,
                    ),
                )?))
            } else {
                None
            };
        let engine_cache = crate::storage_backend::EngineCache {
            bytes: Some(cache_allocation.engine_bytes),
            shared: shared_rocksdb,
            #[cfg(feature = "surrealkv")]
            surreal_charge: (config.storage.backend
                == bitcoin_rs_storage::StorageBackend::SurrealKv)
                .then(|| {
                    bitcoin_rs_storage::budget::ChargeHandle::new(
                        budget.clone(),
                        bitcoin_rs_storage::budget::BudgetOwner::EngineCache,
                    )
                }),
        };
        let (mut storage, block_files) = NodeStorage::open(
            &config,
            cache_allocation,
            &data_dir_guard,
            Arc::clone(&budget),
            engine_cache.clone(),
        )?;
        if config.rpc.silent_payments && storage.retention().pruned_below() > 0 {
            return Err(bitcoin_rs_storage::StorageError::IncompatibleData(
                "silent payments indexing requires an unpruned data directory".into(),
            )
            .into());
        }
        budget.set_mdbx(storage.kind() == bitcoin_rs_storage::StorageBackend::Mdbx.as_str());
        let undo_store = storage.undo_store();
        let durable_head = storage.durable_head();

        let block_body_store = wrap(storage.block_body_store());

        let zmq_endpoints = &config.notifications.zmq;
        #[cfg(feature = "zmq")]
        let zmq_publisher: Arc<dyn crate::ZmqPublisher> = if zmq_endpoints.is_empty() {
            Arc::new(crate::NoOpZmqPublisher)
        } else {
            Arc::new(crate::SocketZmqPublisher::bind(zmq_endpoints)?)
        };
        #[cfg(not(feature = "zmq"))]
        let zmq_publisher: Arc<dyn crate::ZmqPublisher> = {
            let _ = &zmq_endpoints;
            Arc::new(crate::NoOpZmqPublisher)
        };
        let head = durable_head.load()?;
        let restored = {
            bitcoin_rs_chain::recovery::require_full_script_attestation(
                &config.data_dir,
                config.validation.mode,
                head.as_ref(),
                durable_head.as_ref(),
                storage
                    .stored_prune_height()
                    .is_some_and(|height| height > 0),
            )?;
            match storage.admitted_checkpoint.take() {
                Some(checkpoint) => *checkpoint,
                None => bitcoin_rs_chain::recovery::prepare_initial_state_with_engine(
                    &config.data_dir,
                    config.network,
                )?,
            }
        };
        let bitcoin_rs_chain::recovery::RestoredState {
            engine, initial, ..
        } = restored;
        let InitialChainstate {
            utxo: mut utxo_set,
            coin_stats: initial_coin_stats,
            tree: mut block_tree_value,
            applied_tip: restored_applied_tip,
            resume_source,
        } = initial;
        if block_tree_value.is_empty() {
            let genesis = config.network.genesis_block();
            block_tree_value
                .insert_header(
                    genesis.header,
                    bitcoin_rs_chain::chain::NodeStatus::HeaderValid,
                )
                .map_err(|error| {
                    NodeOpenError::Apply(Box::new(bitcoin_rs_chain::ApplyError::Chain(error)))
                })?;
        }
        if resume_source == ResumeSource::Checkpoint {
            tracing::info!(
                height = restored_applied_tip.as_ref().map_or(0, |tip| tip.height),
                hash = %restored_applied_tip
                    .as_ref()
                    .map_or_else(|| config.network.genesis_block_hash(), |tip| tip.hash),
                "restored chainstate checkpoint"
            );
        }
        let genesis_hex = config.network.genesis_block_hash().to_string_be();
        let recovery_reporter = Arc::new(super::storage::RecoveryReporter(
            bitcoin_rs_storage::recovery_evidence::RecoveryEvidencePublisher::new(
                config.data_dir.clone(),
                genesis_hex.clone(),
                epoch,
            ),
        ));
        let restored_height = restored_applied_tip.as_ref().map_or(0, |tip| tip.height);
        let restored_hash = restored_applied_tip
            .as_ref()
            .map_or_else(|| config.network.genesis_block_hash(), |tip| tip.hash)
            .to_string_be();
        let witness =
            bitcoin_rs_storage::recovery_evidence::read_witness(&config.data_dir, &genesis_hex)
                .map_err(|source| NodeOpenError::WitnessRead {
                    path: bitcoin_rs_storage::recovery_evidence::witness_path(&config.data_dir),
                    source,
                })?;
        if let Some(witness) = witness {
            if bitcoin_rs_storage::recovery_evidence::checkpoint_fallback(
                &witness,
                epoch,
                restored_height,
            ) {
                let witness_height = witness.height;
                let source = match resume_source {
                    ResumeSource::Cold => "cold",
                    ResumeSource::Checkpoint => "checkpoint",
                };
                recovery_reporter
                    .0
                    .publish_checkpoint_fallback(
                        witness_height,
                        restored_height,
                        &restored_hash,
                        source,
                        &witness.block_hash,
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.as_secs()),
                    )
                    .map_err(|error_source| NodeOpenError::CheckpointFallbackMarker {
                        source: error_source,
                    })?;
                let gap = witness_height.saturating_sub(restored_height);
                if gap > STALE_RESTORE_ERROR_THRESHOLD {
                    tracing::error!(
                        witness_height,
                        restored_height,
                        gap,
                        threshold = STALE_RESTORE_ERROR_THRESHOLD,
                        "stale checkpoint restore: chainstate is {gap} blocks behind \
                         the last durable applied-tip witness — no committed block \
                         suffix covers the gap, so the node is proceeding with a valid \
                         but far-behind tip and the sync layer must re-fetch it"
                    );
                }
            }
        }
        let initial_snapshot = ChainSnapshot {
            epoch,
            sequence: 0,
            tip_hash: restored_applied_tip
                .as_ref()
                .map_or_else(|| config.network.genesis_block_hash(), |tip| tip.hash),
            tip_height: restored_applied_tip.as_ref().map_or(0, |tip| tip.height),
        };
        let coin_stats_listener =
            bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(initial_coin_stats);
        utxo_set.track_coin_stats(coin_stats_listener.clone());
        storage
            .coins()
            .track_coin_stats(coin_stats_listener.clone());
        let utxo = Arc::new(utxo_set);
        let coin_stats = Arc::new(coin_stats_listener);
        let mempool = Arc::new(RwLock::new(Mempool::new(config.mempool_limits)));
        let script_cache = (config.validation.engine == ValidationEngine::Native)
            .then(|| Arc::new(ScriptExecutionCache::new()));
        bitcoin_rs_mempool::fee_history::load(&config.data_dir, &mempool);
        let blocks = Arc::new(RwLock::new(BlockLog::new()));
        let chain_events_raw = ChainEventPublisher::new(initial_snapshot);
        let transition = bitcoin_rs_chain::chain::TransitionDomain::new();
        let chain_events = Arc::new(chain_events_raw);
        let mut chainstate = bitcoin_rs_chain::Chainstate::from_parts(ChainstateParts {
            network: config.network,
            block_tree: block_tree_value,
            restored_applied_tip,
            utxo: Arc::clone(&utxo),
            coin_stats: Arc::clone(&coin_stats),
            chain_events: Arc::clone(&chain_events),
            block_body_store: Some(Arc::clone(&block_body_store)),
            undo_store,
            durable_head,
            coins: storage.coins(),
            commit_authority: storage.commit_authority(),
            chain_transition: transition.authority(),
            assume_valid_height: config.validation.assume_valid_height,
            validation_mode: config.validation.mode,
            validation_engine: config.validation.engine,
            rule_profile,
            script_cache: script_cache.clone(),
            capture_rawtx: false,
            capture_block_bytes: false,
            retention: storage.mandatory_retention(),
            history: storage.bounded_history(),
            consensus_quarantine: bitcoin_rs_chain::quarantine::ConsensusQuarantine::open(
                &config.data_dir,
                config.network,
            ),
        });
        chainstate.set_prevout_charge(bitcoin_rs_storage::budget::ChargeHandle::new(
            budget.clone(),
            bitcoin_rs_storage::budget::BudgetOwner::StagedImages,
        ));
        chainstate.set_validation_cpu(budget.cpu());
        let (facts_queue, derived_index_parts) = if index_enabled {
            let mut spec = build_derived_index_open_spec(
                &config,
                capabilities,
                super::DerivedIndexStorage {
                    cache: crate::storage_backend::EngineCache {
                        bytes: Some(txindex_cache_bytes),
                        ..engine_cache
                    },
                    epoch,
                    guard: &data_dir_guard,
                    budget: &budget,
                },
            )?;
            if let Some(intercept) = intercept_index_open {
                spec.open_store = intercept(Arc::clone(&spec.open_store));
            }
            let charge = bitcoin_rs_storage::budget::ChargeHandle::new(
                budget.clone(),
                bitcoin_rs_storage::budget::BudgetOwner::FactsQueue,
            );
            let queue = Arc::new(crate::facts_queue::FactsQueue::new(
                crate::facts_queue::DEFAULT_FACTS_QUEUE_CAPACITY,
                charge,
            ));
            budget.add_reclaimer(
                bitcoin_rs_storage::budget::BudgetOwner::FactsQueue,
                queue.reclaimer(),
            );
            spec.facts_rx = Some(queue.receiver());
            spec.facts_charge = Some(queue.charge_handle());
            spec.facts_gap = Some(queue.gap_handle());
            spec.cpu = Some(budget.cpu());

            let (wake_tx, wake_rx) = crossbeam_channel::bounded(1);
            let runtime = bitcoin_rs_index::runtime::DerivedIndexRuntime::new(wake_tx);
            let body_source: Arc<dyn BlockBodySource> =
                Arc::new(StoredBlockBodySource::new(Arc::clone(&block_body_store)));
            let lifecycle = Arc::new(arc_swap::ArcSwap::from_pointee(
                bitcoin_rs_index::runtime::DerivedIndexLifecycle::Opening,
            ));
            let adapter = Arc::new(bitcoin_rs_index::runtime::DerivedIndexQueryAdapter::new(
                Arc::clone(&lifecycle),
            ));
            let generation = bitcoin_rs_index::runtime::Generation::new(spec.epoch);
            let spawn = TxIndexSpawn {
                spec,
                generation,
                body_source,
                wake_rx,
                recovery_reporter: Arc::clone(&recovery_reporter),
            };
            (Some(queue), Some((runtime, spawn, lifecycle, adapter)))
        } else {
            (None, None)
        };
        let derived_index_status =
            Arc::new(bitcoin_rs_index::runtime::DerivedIndexCapability::new(
                derived_index_parts
                    .as_ref()
                    .map(|(_, _, lifecycle, _)| Arc::clone(lifecycle)),
                derived_index_parts
                    .as_ref()
                    .map(|(runtime, _, _, _)| Arc::clone(runtime)),
                capabilities,
            ));
        let outbound_full_relay_slots = if config.p2p.fast_sync {
            FAST_OUTBOUND_PEER_TARGET
        } else {
            P2P_OUTBOUND_FULL_RELAY_SLOTS
        };
        let p2p_shutdown = Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new());
        let p2p_shutdown_guard = chainstate.shutdown_reader().on_cancel({
            let p2p_shutdown = Arc::clone(&p2p_shutdown);
            move || p2p_shutdown.trigger()
        });
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                overlay: bitcoin_rs_p2p::overlay::OverlayConfig {
                    identity_dir: config.data_dir.join(&config.p2p.overlay.identity_dir),
                    ..config.p2p.overlay.clone()
                },
                listen_addrs: config.p2p.listen.clone(),
                onion_listener: config.p2p.onion_listener,
                address_book_path: Some(config.data_dir.join("peers.dat")),
                asmap_path: config.p2p.asmap.clone(),
                allow_local_addresses: config.network
                    == bitcoin_rs_consensus::primitives::Network::Regtest,
                magic: bitcoin::p2p::Magic::from_bytes(config.p2p.magic),
                dns_seeds_enabled: config.p2p.dns_seeds_enabled,
                dns_seeds: config
                    .network
                    .dns_seeds()
                    .iter()
                    .map(|seed| (*seed).to_owned())
                    .collect(),
                dns_port: config.network.default_p2p_port(),
                fixed_peers: config.p2p.connect.clone(),
                noban_subnets: config.p2p.noban_subnets.clone(),
                outbound_full_relay_slots,
                outbound_block_relay_slots: P2P_OUTBOUND_BLOCK_RELAY_SLOTS,
                outbound_queue_limit: outbound_full_relay_slots,
                inbound_block_queue_limit: INBOUND_BLOCK_CHANNEL_LIMIT,
                user_agent: bitcoin_rs_consensus::primitives::sub_version(&config.p2p.ua_comments),
                local_services: {
                    let history = if config.storage.prune_target_mb > 0 {
                        bitcoin::p2p::ServiceFlags::WITNESS
                            | bitcoin::p2p::ServiceFlags::NETWORK_LIMITED
                    } else {
                        bitcoin::p2p::ServiceFlags::WITNESS | bitcoin::p2p::ServiceFlags::NETWORK
                    };
                    if config.p2p.v2_transport {
                        history | bitcoin::p2p::ServiceFlags::P2P_V2
                    } else {
                        history
                    }
                },
                v2_transport: config.p2p.v2_transport,
                v2_only: config.p2p.v2_only,
                blocksonly: config.p2p.blocksonly,
                relay_offers: config.p2p.relay_offers,
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            p2p_shutdown.reader(),
        ));
        p2p.set_outbound_ledger(Arc::new(crate::budget::BudgetedOutboundLedger::new(
            Arc::clone(&budget),
        )));
        let peer_table = p2p.table();
        let inbound_headers_rx = p2p
            .take_inbound_headers_receiver()
            .ok_or(NodeOpenError::InboundHeadersReceiverTaken)?;
        let inbound_blocks_rx = p2p
            .take_inbound_blocks_receiver()
            .ok_or(NodeOpenError::InboundBlocksReceiverTaken)?;
        let tx_policy = Arc::new(crate::p2p::NodeTxPolicy::new(
            peer_table.clone(),
            Arc::new(parking_lot::Mutex::new(crate::p2p::TxPolicy::default())),
        ));
        let (inbound_tx_tx, inbound_tx_rx_raw) =
            crossbeam_channel::bounded::<crate::p2p::InboundBody>(INBOUND_TX_CHANNEL_LIMIT);
        let inbound_tx_rx = Mutex::new(Some(inbound_tx_rx_raw));
        let package_capacity = crate::p2p::PackageCapacity::new(PACKAGE_INGRESS_MAX_BYTES);
        let mining_generation = Arc::new(crate::mining::MiningGenerationSignal::new());
        let staged_mining = Arc::clone(&mining_generation);
        let staged_ibd = chainstate.ibd_latch();
        let staged_network = config.network;
        chainstate
            .set_tip_staged(Arc::new(move |tip, block| {
                if !staged_ibd.is_active(
                    bitcoin_rs_consensus::primitives::unix_time_secs(),
                    staged_network,
                ) {
                    staged_mining.stage_tip(tip, block);
                }
            }))
            .map_err(|_| NodeOpenError::TipStagedHookInstalled)?;
        let mempool_gateway = {
            let cloned_mining = Arc::clone(&mining_generation);
            let mining_leg: Arc<dyn bitcoin_rs_mempool::MempoolObserver> = cloned_mining;
            Arc::new(bitcoin_rs_mempool::MempoolGateway::new(
                Arc::clone(&mempool),
                Some((mining_leg, BodyInterest::Metadata)),
                config.validation.engine,
                script_cache,
            ))
        };
        let (block_announce_queue, block_announce_rx) = crate::p2p::BlockAnnounceQueue::new();
        let followers = crate::chain_effects::ChainFollowers::new(
            Arc::clone(&blocks),
            Arc::clone(&zmq_publisher),
            derived_index_parts
                .as_ref()
                .map(|(runtime, _, _, _)| Arc::clone(runtime)),
            facts_queue,
            Arc::clone(&mining_generation),
            Some(Arc::clone(&mempool_gateway)),
        )
        .with_block_announcer(Some(block_announce_queue));
        chainstate.set_capture_flags(followers.needs_rawtx(), followers.needs_block_bytes());
        chainstate.set_committed_facts_consumer(followers.wants_committed_facts());
        let durable_tip_height = Arc::new(AtomicU32::new(
            chainstate
                .applied_tip_reader()
                .load_full()
                .as_ref()
                .map_or(0, |tip| tip.height),
        ));
        chainstate.configure_checkpointing(&config.data_dir, Arc::clone(&durable_tip_height))?;
        if engine.is_some() || resume_source == ResumeSource::Cold {
            bitcoin_rs_chain::recovery::install_engine_checkpoint(&chainstate, engine.as_ref())?;
        }
        match bitcoin_rs_chain::recover_disconnect_marker(&chainstate) {
            Ok(()) => {}
            Err(error @ bitcoin_rs_chain::ApplyError::DurableHeadGapUnrecoverable { .. }) => {
                return Err(NodeOpenError::UnrecoverableDurableHeadGap {
                    chainstate: config.data_dir.join("chainstate"),
                    checkpoints: config
                        .data_dir
                        .join(bitcoin_rs_storage::checkpoint::CHECKPOINT_ROOT),
                    txindex: config.data_dir.join(crate::state::TXINDEX_NAMESPACE),
                    source: Box::new(error),
                });
            }
            Err(error) => return Err(NodeOpenError::Apply(Box::new(error))),
        }
        bitcoin_rs_chain::reorg::restore_operator_invalidations(&chainstate)
            .map_err(|error| NodeOpenError::Apply(Box::new(error)))?;
        let chainstate = Arc::new(chainstate);
        if config.persist_mempool {
            let started = std::time::Instant::now();
            let deadline = started
                .checked_add(std::time::Duration::from_secs(
                    config.mempool_snapshot_restore_timeout_secs,
                ))
                .ok_or(NodeOpenError::MempoolRestoreClockRange)?;
            let chain = bitcoin_rs_wire::context::ChainAdmissionView::new(
                chainstate.utxo_reader(),
                chainstate.applied_tip_reader(),
                chainstate.block_tree_reader(),
                config.network,
                chainstate.rule_profile(),
            );
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_secs());
            match bitcoin_rs_mempool::snapshot::restore(
                &config.data_dir,
                &mempool_gateway,
                config.network,
                &chain,
                now,
                config.mempool_snapshot_max_bytes,
                deadline,
            ) {
                Ok(Some(report)) => {
                    if report.limited_missing_facts != 0 {
                        log::warn!(
                            "mempool snapshot candidates not restored because admission chain facts were unavailable; limited={} limited_missing_facts={} package_attempts={}",
                            report.limited,
                            report.limited_missing_facts,
                            report.package_attempts
                        );
                    }
                    if report.limited_cluster_size != 0 {
                        log::warn!(
                            "mempool snapshot candidates not restored because a saved family exceeds the cluster limit; limited={} limited_cluster_size={} package_attempts={}",
                            report.limited,
                            report.limited_cluster_size,
                            report.package_attempts
                        );
                    }
                    if report.limited_retry_exhausted != 0 {
                        log::warn!(
                            "mempool snapshot candidates not restored because admission retry exhaustion stopped a family; limited={} limited_retry_exhausted={} package_attempts={}",
                            report.limited,
                            report.limited_retry_exhausted,
                            report.package_attempts
                        );
                    }
                    if report.limited_subset_budget != 0 {
                        log::warn!(
                            "mempool snapshot candidates not restored because bounded subset search did not complete; limited={} limited_subset_budget={} package_attempts={}",
                            report.limited,
                            report.limited_subset_budget,
                            report.package_attempts
                        );
                    }
                    if report.timed_out {
                        tracing::warn!(
                            candidates = report.candidates,
                            restored = report.restored,
                            skipped = report.skipped,
                            timeout_secs = config.mempool_snapshot_restore_timeout_secs,
                            "mempool snapshot restore deadline expired; consider raising --mempool-snapshot-restore-timeout-secs"
                        );
                    }
                    log::info!(
                        "mempool snapshot revalidation finished; candidates={} restored={} skipped={} timed_out={} limited={} limited_missing_facts={} limited_cluster_size={} limited_retry_exhausted={} limited_subset_budget={} package_attempts={} elapsed_ms={} status={}",
                        report.candidates,
                        report.restored,
                        report.skipped,
                        report.timed_out,
                        report.limited,
                        report.limited_missing_facts,
                        report.limited_cluster_size,
                        report.limited_retry_exhausted,
                        report.limited_subset_budget,
                        report.package_attempts,
                        started.elapsed().as_millis(),
                        if report.skipped == 0 && !report.timed_out {
                            "restored"
                        } else {
                            "partially_restored"
                        }
                    );
                }
                Ok(None) => tracing::info!(
                    status = "missing",
                    "no mempool snapshot; starting with an empty pool"
                ),
                Err(error) => tracing::warn!(%error, status = "rejected",
                    "mempool snapshot rejected; leaving the file in place and starting with an empty pool"),
            }
        } else {
            tracing::info!(status = "disabled", "mempool snapshot persistence disabled");
        }
        if zmq_publisher.wants_notifications() {
            let interest = if zmq_publisher.wants_rawtx() {
                BodyInterest::Bodies
            } else {
                BodyInterest::Metadata
            };
            mempool_gateway
                .attach_observer_leg(
                    "sequence",
                    Arc::new(bitcoin_rs_wire::zmq::MempoolSequenceObserver::new(
                        Arc::clone(&zmq_publisher),
                    )),
                    interest,
                )
                .map_err(NodeOpenError::GatewayObserverLeg)?;
        } else if let Some(observer) = mempool_observer.cloned() {
            mempool_gateway
                .attach_observer_leg("test", observer, BodyInterest::Bodies)
                .map_err(NodeOpenError::GatewayObserverLeg)?;
        }
        let ibd = chainstate.ibd_latch();
        let sync = Arc::new(crate::p2p::BlockSync::new(
            Arc::new(crate::sync::SyncEndpoint::new(
                Arc::clone(&chainstate),
                followers.clone(),
                Arc::clone(&budget),
            )),
            Arc::clone(&peer_table),
            inbound_headers_rx,
            inbound_blocks_rx,
            Arc::clone(&ibd),
        ));
        let staged_cap = usize::try_from(budget.caps().image_ingress_cap()).unwrap_or(usize::MAX);
        let sync_budget = if config.p2p.fast_sync {
            fast_sync_budget(config.network).with_byte_ceiling(staged_cap)
        } else {
            crate::p2p::default_sync_budget(config.network).with_byte_ceiling(staged_cap)
        };
        sync.install_budget(sync_budget);
        let ingress_ledger = Arc::new(crate::budget::BudgetedIngressLedger::new(Arc::clone(
            &budget,
        )));
        let block_memory = Arc::new(bitcoin_rs_p2p::inbound::block_memory::BlockMemory::new(
            ingress_ledger,
        ));
        let mining_block_memory = Arc::new(
            bitcoin_rs_p2p::inbound::block_memory::BlockMemory::new(Arc::new(
                crate::budget::BudgetedIngressLedger::for_execution(Arc::clone(&budget)),
            )),
        );
        budget.add_reclaimer(
            bitcoin_rs_storage::budget::BudgetOwner::StagedImages,
            sync.staged_image_reclaimer(&budget),
        );
        let prune_mode = config.storage.prune_mode();
        let automatic_target_bytes = match prune_mode {
            crate::config::PruneMode::Disabled | crate::config::PruneMode::Manual => None,
            crate::config::PruneMode::Automatic { target_bytes } => {
                Some(automatic_prune_target_bytes_override.unwrap_or(target_bytes))
            }
        };
        let prune_service = if prune_mode.is_enabled() {
            Some(storage.deferred.prune_service(
                Arc::clone(&block_files),
                Arc::clone(&chainstate),
                Arc::clone(&durable_tip_height),
                storage.retention(),
                automatic_target_bytes,
            )?)
        } else {
            None
        };
        tracing::info!(
            backend = storage.kind(),
            chainstate_dir = %config.data_dir.join("chainstate").display(),
            chainstate_cache_bytes,
            txindex_cache_bytes,
            total_cache_bytes = cache_budget,
            "opened storage backend with effective cache capacities"
        );
        let snapshots = Arc::new(crate::snapshot::SnapshotControl::new(
            Arc::clone(&chainstate),
            transition.stable_read(),
            config.data_dir.clone(),
            config.network,
        ));
        verify_startup_window(&chainstate, &config.data_dir)?;
        let prune_trigger = if automatic_target_bytes.is_some()
            && let Some(prune_service) = &prune_service
        {
            let trigger = Arc::new(
                AutomaticPruneTrigger::spawn(Arc::downgrade(prune_service))
                    .map_err(NodeOpenError::PruneWorker)?,
            );
            trigger.request();
            let hook_trigger = Arc::clone(&trigger);
            chainstate.set_checkpoint_published_hook(move || hook_trigger.request());
            Some(trigger)
        } else {
            if prune_service.is_some()
                && let Err(error) = storage
                    .deferred
                    .reclaim_pruned_flat_block_files(&block_files)
            {
                log::warn!(
                    "failed to reclaim orphaned pruned block files at startup; files remain queued: {error}"
                );
            }
            None
        };
        let shutdown = Arc::new(chainstate.shutdown_reader().child());
        Ok(Self {
            config,
            #[cfg(test)]
            resume_source,
            storage,
            derived_index: super::index::DerivedIndexHost::from_parts(
                derived_index_parts,
                derived_index_status,
            ),
            prune_service,
            prune_trigger,
            mempool_gateway,
            p2p,
            inbound_tx_tx,
            inbound_tx_rx,
            package_capacity,
            tx_policy,
            transition,
            chainstate,
            followers,
            sync,
            recovery_reporter,
            snapshots,
            block_announce_rx: Mutex::new(Some(block_announce_rx)),
            shutdown,
            rpc_listeners_ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            _p2p_shutdown_guard: p2p_shutdown_guard,
            block_memory,
            mining_block_memory,
            budget,
            commit_producer_abandoned: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin_rs_storage::budget::{BudgetError, BudgetOwner};

    // POL-01
    #[test]
    fn startup_enforces_resolved_mempool_policy() -> crate::test_support::TestResult {
        let layer: crate::UserConfig = toml::from_str(
            r#"
                network = "regtest"
                minrelaytxfee = "0.00000125"
                incrementalrelayfee = "0.00000250"
                maxmempool = 37
                dustrelayfee = "0.00001500"
                datacarrier = false
                datacarriersize = 80
                permitbaremultisig = false
                limitclustercount = 7
                limitclustersize = 42
            "#,
        )?;
        let directory = tempfile::tempdir()?;
        let mut config = crate::resolve(&[&layer])?;
        config.data_dir = directory.path().join("node");
        config.p2p.listen.clear();

        let state = NodeState::open(config, None)?;
        let mempool = state.mempool();
        let pool = mempool.read();
        assert_eq!(pool.min_relay_fee_sat_per_kvb(), 125);
        assert_eq!(pool.limits.max_total_bytes, 37_000_000);
        let policy = pool.policy_snapshot();
        assert_eq!(policy.incremental_relay_fee_sat_per_kvb, 250);
        assert_eq!(policy.standardness.dust_relay_fee, 1_500);
        assert_eq!(policy.standardness.max_datacarrier_bytes, None);
        assert!(!policy.permit_bare_multisig);
        assert_eq!(policy.cluster_count, 7);
        assert_eq!(policy.cluster_size_vbytes, 42_000);
        Ok(())
    }

    // BUD-06
    #[test]
    fn rocksdb_startup_charges_the_combined_engine_allowance_once()
    -> crate::test_support::TestResult {
        let directory = tempfile::tempdir()?;
        let mut config = NodeConfig::default_for_network(crate::Network::Regtest);
        config.data_dir = directory.path().join("node");
        config.p2p.listen.clear();
        config.storage.dbcache_mb = 16;
        config.indexes.txindex = true;

        let state = NodeState::open(config, None)?;
        let budget = state.budget();
        assert_eq!(state.coins().cache().budget_bytes(), 6_710_887);
        assert_eq!(budget.caps().engine_cache, 10_066_329);
        assert_eq!(budget.charged_bytes(BudgetOwner::EngineCache), 10_066_329);
        assert_eq!(
            budget.reserve(BudgetOwner::EngineCache, 1),
            Err(BudgetError::BudgetExhausted)
        );
        Ok(())
    }

    // BUD-06
    #[cfg(feature = "mdbx")]
    #[test]
    fn mdbx_startup_gives_coins_the_entire_chainstate_share() -> crate::test_support::TestResult {
        for (txindex, coins, index) in [(false, 16_777_216, 0), (true, 13_421_773, 3_355_443)] {
            let directory = tempfile::tempdir()?;
            let mut config = NodeConfig::default_for_network(crate::Network::Regtest);
            config.data_dir = directory.path().join("node");
            config.p2p.listen.clear();
            config.storage.backend = bitcoin_rs_storage::StorageBackend::Mdbx;
            config.storage.dbcache_mb = 16;
            config.indexes.txindex = txindex;

            let state = NodeState::open(config, None)?;
            let budget = state.budget();
            assert_eq!(state.coins().cache().budget_bytes(), coins);
            assert_eq!(budget.caps().coin_cache, coins);
            assert_eq!(budget.caps().engine_cache, index);
            assert_eq!(budget.charged_bytes(BudgetOwner::EngineCache), 0);
            assert_eq!(
                budget.reserve(BudgetOwner::EngineCache, 1),
                Err(BudgetError::EngineCacheUnsupported)
            );
        }
        Ok(())
    }

    #[cfg(feature = "surrealkv")]
    #[test]
    fn surrealkv_startup_cache_receipt_outlives_node_while_the_engine_is_owned()
    -> crate::test_support::TestResult {
        let directory = tempfile::tempdir()?;
        let mut config = NodeConfig::default_for_network(crate::Network::Regtest);
        config.data_dir = directory.path().join("node");
        config.storage.backend = bitcoin_rs_storage::StorageBackend::SurrealKv;
        config.storage.dbcache_mb = 16;

        let state = NodeState::open(config, None)?;
        let budget = state.budget();
        let engine = Arc::clone(state.storage.commit_authority().store());
        let expected = bitcoin_rs_storage::split_chainstate_cache_budget(
            bitcoin_rs_storage::clamp_dbcache_bytes(16),
        )
        .engine_bytes;
        assert_eq!(budget.caps().engine_cache, expected);
        assert_eq!(engine.engine_cache_bytes(), expected);
        assert_eq!(budget.charged_bytes(BudgetOwner::EngineCache), expected);
        assert_eq!(
            budget.reserve(BudgetOwner::EngineCache, 1),
            Err(BudgetError::BudgetExhausted)
        );

        drop(state);
        assert_eq!(budget.charged_bytes(BudgetOwner::EngineCache), expected);
        drop(engine);
        assert_eq!(budget.charged_bytes(BudgetOwner::EngineCache), 0);
        Ok(())
    }
}
