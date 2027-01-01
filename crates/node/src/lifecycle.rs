use core::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use bitcoin_rs_chain::verify::{
    CheckLevel, VerifyError, VerifyOutcome, VerifyRequest, verify_recent_blocks,
};
use bitcoin_rs_consensus::latch::LatchReader;
use bitcoin_rs_storage::block_body::BlockBodySource;
use bitcoin_rs_wire::mining::MiningControl;
use bitcoin_rs_wire::{
    RpcServer, RpcSurface,
    context::{
        ChainControl, ChainControlError, ChainHandles, Context, ContextHandles, IndexHandles,
        LoggingControl, MempoolHandles, MiningHandles, NetworkHandles,
    },
};

use bitcoin_rs_p2p::service::{JoinOutcome, join_with_deadline};
use crossbeam_channel::bounded;

use crate::config::{ConfigError, NodeConfig, RuntimeInputs};
use crate::embed::Node;
use crate::event_loop::EventLoop;
use crate::run::RunError;
use crate::state::NodeState;

mod snapshots;

mod shutdown {
    #[cfg(test)]
    thread_local! {
        static SHUTDOWN_STAGES_REACHED: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
    }

    #[cfg(test)]
    pub(super) fn mark_shutdown_stage() {
        SHUTDOWN_STAGES_REACHED.with(|slot| slot.set(slot.get().saturating_add(1)));
    }

    #[cfg(test)]
    pub(super) fn take_shutdown_stages_reached() -> u32 {
        SHUTDOWN_STAGES_REACHED.with(core::cell::Cell::take)
    }

    #[cfg(not(test))]
    pub(super) fn mark_shutdown_stage() {}
}

pub(crate) const DRAIN_DEADLINE: Duration = Duration::from_secs(5);

pub(crate) const RPC_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct RpcChainControl {
    handles: Arc<bitcoin_rs_chain::Chainstate>,
    followers: crate::chain_effects::ChainFollowers,
    sync: Arc<crate::p2p::sync::BlockSync>,
    snapshots: Arc<crate::snapshot::SnapshotControl>,
}

fn rpc_network_handles(state: &NodeState) -> NetworkHandles {
    NetworkHandles {
        peer_table: state.peer_table(),
        p2p: state.p2p(),
        local_services: state.p2p().local_services().to_u64(),
        user_agent: state.p2p().user_agent().to_owned(),
        overlay: state.p2p().overlay_config().clone(),
    }
}

fn quarantine_control_error(
    error: bitcoin_rs_chain::quarantine::QuarantineError,
) -> ChainControlError {
    use bitcoin_rs_chain::quarantine::QuarantineError;
    use bitcoin_rs_storage::recovery_evidence::EvidenceError;
    match error {
        QuarantineError::InvalidClearReason
        | QuarantineError::Evidence(
            EvidenceError::InvalidQuarantineField(_) | EvidenceError::TooLarge { .. },
        ) => ChainControlError::InvalidRequest(error.to_string()),
        QuarantineError::Evidence(_) | QuarantineError::Unsaved(_) => {
            ChainControlError::Failed(error.to_string())
        }
    }
}

impl RpcChainControl {
    fn apply_reorg_cleanup(
        &self,
        result: &core::result::Result<
            bitcoin_rs_chain::chain::InvalidationOutcome,
            crate::reorg::ReorgError,
        >,
    ) {
        match result {
            Ok(outcome) => {
                self.sync.purge_invalidated(&outcome.invalid);
                if let Some(demoted) = outcome.demoted_tip {
                    self.sync.record_demoted_tip(demoted);
                }
            }
            Err(error) => {
                let (invalid, demoted) = error.invalidated_cleanup();
                self.sync.purge_invalidated(&invalid);
                if let Some(demoted) = demoted {
                    self.sync.record_demoted_tip(demoted);
                }
            }
        }
    }
}

impl ChainControl for RpcChainControl {
    fn dump_txoutset(
        &self,
        path: &std::path::Path,
        cancellation: &LatchReader,
    ) -> core::result::Result<
        bitcoin_rs_wire::context::SnapshotExport,
        bitcoin_rs_wire::context::SnapshotControlError,
    > {
        self.snapshots
            .export(path, cancellation)
            .map_err(Into::into)
    }

    fn chainstates(
        &self,
    ) -> core::result::Result<
        bitcoin_rs_wire::context::ChainstatesInfo,
        bitcoin_rs_wire::context::SnapshotControlError,
    > {
        Ok(self.snapshots.chainstates())
    }

    fn invalidate_block(
        &self,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> core::result::Result<(), ChainControlError> {
        let result = crate::reorg::invalidate_block(&self.handles, &self.followers, hash);
        self.apply_reorg_cleanup(&result);
        result.map(|_| ()).map_err(|error| match error {
            crate::reorg::ReorgError::UnknownBlock(_) => ChainControlError::UnknownBlock,
            crate::reorg::ReorgError::CannotInvalidateGenesis => ChainControlError::Genesis,
            other => ChainControlError::Failed(other.to_string()),
        })
    }

    fn reconsider_block(
        &self,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<(), ChainControlError> {
        let result = crate::reorg::reconsider_block(&self.handles, &self.followers, hash);
        self.apply_reorg_cleanup(&result);
        result.map(|_| ()).map_err(|error| match error {
            crate::reorg::ReorgError::UnknownBlock(_) => ChainControlError::UnknownBlock,
            other => ChainControlError::Failed(other.to_string()),
        })
    }

    fn set_consensus_quarantine(
        &self,
        evidence: bitcoin_rs_storage::recovery_evidence::ConsensusQuarantineEvidence,
    ) -> Result<bitcoin_rs_chain::quarantine::QuarantineTransition, ChainControlError> {
        self.handles
            .set_consensus_quarantine(evidence)
            .map_err(quarantine_control_error)
    }

    fn clear_consensus_quarantine(
        &self,
        reason: &str,
    ) -> Result<bitcoin_rs_chain::quarantine::QuarantineTransition, ChainControlError> {
        self.handles
            .clear_consensus_quarantine(reason)
            .map_err(quarantine_control_error)
    }

    fn verify_chain(
        &self,
        check_level: u8,
        nblocks: u32,
        cancellation: &LatchReader,
    ) -> Result<bool, ChainControlError> {
        let mut request = verify_request(check_level, nblocks);
        request.cancellation = Some(cancellation.clone());
        match verify_recent_blocks(&self.handles, request) {
            Ok(VerifyOutcome::Passed { .. }) => Ok(true),
            Ok(VerifyOutcome::SkippedNoBlockData { height }) => {
                tracing::info!(
                    height,
                    "verifychain window reaches blocks this node does not hold"
                );
                Ok(false)
            }
            Err(VerifyError::Interrupted) => Err(ChainControlError::Interrupted),
            Err(VerifyError::ClosedForRecovery) => Err(ChainControlError::Unavailable),
            Err(error) => {
                tracing::warn!(%error, "verifychain could not verify a block");
                Ok(false)
            }
        }
    }
}

fn verify_request(check_level: u8, nblocks: u32) -> VerifyRequest {
    let level = match check_level {
        0 => CheckLevel::ReadBodies,
        1 => CheckLevel::CheckBodies,
        _ => CheckLevel::CheckUndo,
    };
    VerifyRequest {
        level,
        depth: NonZeroU32::new(nblocks),
        cancellation: None,
    }
}

struct RpcBindings {
    context: Arc<Context>,
    listeners: Vec<(RpcServer, RpcSurface)>,
    mempool_snapshots: Option<Arc<snapshots::MempoolSnapshots>>,
}

fn rpc_context_handles(
    state: &NodeState,
    mining_control: &Arc<dyn MiningControl>,
    block_body_source: Arc<dyn BlockBodySource>,
    pool: bitcoin_rs_wire::context::PoolHandles,
) -> ContextHandles {
    let config = state.config();
    let chainstate = state.chainstate();
    let shutdown_request: Arc<dyn Fn() + Send + Sync> = {
        let chainstate = Arc::clone(&chainstate);
        Arc::new(move || chainstate.request_shutdown())
    };
    ContextHandles {
        allow_bip125_argument: config.rpc.allow_bip125_argument,
        compressed_transactions: config.rpc.compressed_transactions,
        shutdown_request: Some(shutdown_request),
        chain: ChainHandles {
            chain_tip: chainstate.header_tip_reader(),
            applied_tip: chainstate.applied_tip_reader(),
            active_tip_wait: Some(chainstate.clone()),
            progress: chainstate.chain_progress_reader(),
            blocks: state.block_log_reader(),
            utxo: chainstate.utxo_reader(),
            coin_stats: chainstate.coin_stats_handle(),
            block_tree: chainstate.block_tree_reader(),
            chain_network: state.config().network,
            chain_rule_profile: chainstate.rule_profile(),
            chain_transition: state.stable_read(),
            block_body_source: Some(block_body_source),
            block_undo_source: Some(chainstate.clone()),
            prune_service: state.prune_service(),
            closed_for_recovery: chainstate.closed_for_recovery_reader(),
            consensus_quarantine: chainstate.consensus_quarantine_reader(),
            chain_control: Some(Arc::new(RpcChainControl {
                handles: chainstate,
                followers: state.chain_followers(),
                sync: state.sync(),
                snapshots: Arc::clone(&state.snapshots),
            })),
            rollback_warnings: Some(state.recovery_reporter()),
        },
        mempool: MempoolHandles {
            gateway: state.mempool_gateway(),
        },
        indexes: IndexHandles {
            derived_index: state.derived_index_query(),
            esplora_tx_index: None,
            script_index: state.script_index_query(),
            compact_filters: state.compact_filter_query(),
            derived_index_status: Some(state.derived_index_status()),
        },
        network: rpc_network_handles(state),
        mining: MiningHandles {
            mining_control: Some(Arc::clone(mining_control)),
        },
        pool,
        zmq_publisher: state.zmq_publisher(),
        debug_log_path: Some(state.data_dir().join("debug.log")),
    }
}

fn public_policy_from_config(config: &NodeConfig) -> bitcoin_rs_wire::PublicPolicy {
    bitcoin_rs_wire::PublicPolicy {
        esplora_enabled: config.rpc.esplora_enabled,
        broadcast_enabled: config.rpc.esplora_broadcast_enabled,
        allowed_hosts: config.rpc.public_allowed_hosts.clone(),
        allowed_origins: config.rpc.public_allowed_origins.clone(),
    }
}

fn bind_rpc(
    state: &NodeState,
    handles: ContextHandles,
    block_fetcher: Arc<dyn bitcoin_rs_p2p::dispatch::BlockFetcher>,
    logging: Option<Arc<dyn LoggingControl>>,
) -> Result<RpcBindings, RunError> {
    let config = state.config();
    let rpc_auth = Arc::new(config.rpc.auth.to_rpc_auth(&config.data_dir)?);
    let readiness = state.readiness();
    let mut context = Context::from_handles(handles)
        .with_block_fetcher(block_fetcher)
        .with_readiness(move || readiness.is_ready())
        .with_esplora_derived_index(state.esplora_derived_index_query())
        .with_esplora_query_limit(
            std::num::NonZeroUsize::new(config.rpc.esplora_max_queries)
                .ok_or(ConfigError::EsploraMaxQueries)?,
        );
    if let Some(logging) = logging {
        context = context.with_logging_control(logging);
    }
    #[cfg(feature = "silent-payments")]
    if let Some(index) = state.tweak_index_query() {
        context = context.with_tweak_index(index);
    }
    let mempool_snapshots = config
        .persist_mempool
        .then(|| Arc::new(snapshots::MempoolSnapshots::new(state)));
    if let Some(control) = &mempool_snapshots {
        context = context.with_mempool_snapshot_control(control.clone());
    }
    let context = Arc::new(context);
    let handler = Arc::new(bitcoin_rs_wire::Handler::new(Arc::clone(&context)));
    let surface = if config.rpc.public_bind.is_some() {
        RpcSurface::Management
    } else {
        RpcSurface::Shared
    };
    let mut servers = Vec::with_capacity(
        1 + config.rpc.additional_binds.len() + usize::from(config.rpc.public_bind.is_some()),
    );
    for address in config.rpc.binds() {
        let mut server = RpcServer::bind(
            address,
            Arc::clone(&rpc_auth),
            Arc::clone(&handler),
            config.rpc.max_connections,
            RPC_IDLE_TIMEOUT,
            config.rpc.rest,
        )
        .map_err(|source| RunError::RpcBind { address, source })?;
        server.public_policy = public_policy_from_config(config);
        servers.push((server, surface));
    }
    if let Some(address) = config.rpc.public_bind {
        let mut public = RpcServer::bind(
            address,
            rpc_auth,
            handler,
            config.rpc.public_max_connections,
            RPC_IDLE_TIMEOUT,
            config.rpc.rest,
        )
        .map_err(|source| RunError::PublicRpcBind { address, source })?;
        public.public_policy = public_policy_from_config(config);
        servers.push((public, RpcSurface::Public));
    }
    Ok(RpcBindings {
        context,
        listeners: servers,
        mempool_snapshots,
    })
}

#[cfg(test)]
type BeforeBootstrapGenesis = Box<dyn FnOnce(&bitcoin_rs_consensus::latch::LatchReader)>;
#[cfg(test)]
type BeforeAdmissionCheck =
    Box<dyn FnOnce(&bitcoin_rs_consensus::latch::LatchReader, &std::sync::Mutex<()>)>;
#[cfg(test)]
type BeforeRpcStart = Box<dyn FnOnce(&[(RpcServer, RpcSurface)]) -> std::io::Result<()>>;

#[cfg(test)]
std::thread_local! {
    static DAEMON_RPC_STARTED: std::cell::Cell<Option<crossbeam_channel::Sender<std::net::SocketAddr>>> = const { std::cell::Cell::new(None) };
    static BEFORE_RPC_START: std::cell::Cell<Option<BeforeRpcStart>> = const { std::cell::Cell::new(None) };
    static BOOTSTRAP_DRAIN_REACHED: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    static BEFORE_BOOTSTRAP_GENESIS: std::cell::Cell<Option<BeforeBootstrapGenesis>> =
        const { std::cell::Cell::new(None) };
    static BEFORE_CLEAN_CHECKPOINT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static BEFORE_INDEX_SHUTDOWN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static BEFORE_ADMISSION_CHECK: std::cell::RefCell<Option<BeforeAdmissionCheck>> =
        const { std::cell::RefCell::new(None) };
    static BEFORE_RECOVERY_RECHECK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static TEARDOWN_DEADLINES: std::cell::RefCell<Vec<std::time::Instant>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn mark_bootstrap_drain_reached() {
    BOOTSTRAP_DRAIN_REACHED.with(|slot| slot.set(true));
}

#[cfg(not(test))]
const fn mark_bootstrap_drain_reached() {}

#[cfg(test)]
fn bootstrap_drain_was_reached() -> bool {
    BOOTSTRAP_DRAIN_REACHED.with(std::cell::Cell::take)
}

#[cfg(test)]
fn record_teardown_deadline(deadline: std::time::Instant) {
    TEARDOWN_DEADLINES.with(|slot| slot.borrow_mut().push(deadline));
}

#[cfg(not(test))]
const fn record_teardown_deadline(_deadline: std::time::Instant) {}

#[cfg(test)]
fn take_teardown_deadlines() -> Vec<std::time::Instant> {
    TEARDOWN_DEADLINES.with(|slot| std::mem::take(&mut *slot.borrow_mut()))
}

#[cfg(test)]
fn inject_before_clean_checkpoint(hook: impl FnOnce() + 'static) {
    BEFORE_CLEAN_CHECKPOINT.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}

#[cfg(test)]
fn run_before_clean_checkpoint_hook() {
    BEFORE_CLEAN_CHECKPOINT.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(test)]
fn inject_before_index_shutdown(hook: impl FnOnce() + 'static) {
    BEFORE_INDEX_SHUTDOWN.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}

#[cfg(test)]
fn run_before_index_shutdown_hook() {
    BEFORE_INDEX_SHUTDOWN.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(test)]
fn inject_before_admission_check(
    hook: impl FnOnce(&bitcoin_rs_consensus::latch::LatchReader, &std::sync::Mutex<()>) + 'static,
) {
    BEFORE_ADMISSION_CHECK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}
#[cfg(test)]
fn run_before_admission_check_hook(
    pending: Option<&LatchReader>,
    admission: &std::sync::Mutex<()>,
) {
    BEFORE_ADMISSION_CHECK.with(|slot| {
        if let (Some(hook), Some(pending)) = (slot.borrow_mut().take(), pending) {
            hook(pending, admission);
        }
    });
}

#[cfg(not(test))]
const fn run_before_clean_checkpoint_hook() {}

#[cfg(not(test))]
const fn run_before_index_shutdown_hook() {}

#[cfg(test)]
fn inject_before_recovery_recheck(hook: impl FnOnce() + 'static) {
    BEFORE_RECOVERY_RECHECK.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(hook));
    });
}

#[cfg(test)]
fn run_before_recovery_recheck_hook() {
    BEFORE_RECOVERY_RECHECK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(not(test))]
const fn run_before_recovery_recheck_hook() {}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LifecycleGateKind {
    StartupFinish,
    CleanCheckpoint,
}

#[cfg(test)]
struct LifecycleGate {
    kind: LifecycleGateKind,
    data_dir: std::path::PathBuf,
    entered: crossbeam_channel::Sender<()>,
    entries: Arc<std::sync::atomic::AtomicUsize>,
    released: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}

#[cfg(test)]
static LIFECYCLE_GATES: std::sync::Mutex<Vec<LifecycleGate>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn lifecycle_gate_key(data_dir: &std::path::Path) -> std::path::PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(data_dir) {
        return canonical;
    }
    if let (Some(parent), Some(name)) = (data_dir.parent(), data_dir.file_name()) {
        if let Ok(canonical_parent) = std::fs::canonicalize(parent) {
            return canonical_parent.join(name);
        }
    }
    data_dir.to_path_buf()
}

#[cfg(test)]
pub(crate) fn arm_lifecycle_gate(
    kind: LifecycleGateKind,
    data_dir: &std::path::Path,
) -> (
    crossbeam_channel::Receiver<()>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let (entered_tx, entered_rx) = bounded(1);
    let entries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let key = lifecycle_gate_key(data_dir);
    let mut gates = LIFECYCLE_GATES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    gates.retain(|gate| !(gate.kind == kind && gate.data_dir == key));
    gates.push(LifecycleGate {
        kind,
        data_dir: key,
        entered: entered_tx,
        entries: Arc::clone(&entries),
        released: Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new())),
    });
    (entered_rx, entries)
}

#[cfg(test)]
pub(crate) fn release_lifecycle_gate(kind: LifecycleGateKind, data_dir: &std::path::Path) {
    let key = lifecycle_gate_key(data_dir);
    let released = {
        let gates = LIFECYCLE_GATES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        gates
            .iter()
            .find(|gate| gate.kind == kind && gate.data_dir == key)
            .map(|gate| Arc::clone(&gate.released))
    };
    if let Some(released) = released {
        let (done, wake) = &*released;
        *done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        wake.notify_all();
    }
}

#[cfg(test)]
pub(crate) fn clear_lifecycle_gate(kind: LifecycleGateKind, data_dir: &std::path::Path) {
    let key = lifecycle_gate_key(data_dir);
    let mut gates = LIFECYCLE_GATES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    gates.retain(|gate| !(gate.kind == kind && gate.data_dir == key));
}

#[cfg(test)]
fn run_lifecycle_gate(kind: LifecycleGateKind, data_dir: &std::path::Path) {
    let key = lifecycle_gate_key(data_dir);
    let gate = {
        let gates = LIFECYCLE_GATES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        gates
            .iter()
            .find(|gate| gate.kind == kind && gate.data_dir == key)
            .map(|gate| {
                (
                    gate.entered.clone(),
                    Arc::clone(&gate.entries),
                    Arc::clone(&gate.released),
                )
            })
    };
    let Some((entered, entries, released)) = gate else {
        return;
    };
    entries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let _sent = entered.try_send(());
    let (done, wake) = &*released;
    let mut released_flag = done
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !*released_flag {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let (guard, timeout) = wake
            .wait_timeout(released_flag, remaining)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        released_flag = guard;
        if timeout.timed_out() {
            break;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TeardownMode {
    StartupAbort,
    CleanShutdown,
}

#[derive(Default)]
pub(crate) struct NodeServices {
    pub(crate) embedding: Option<crate::embed::EmbeddingWorker>,
    #[cfg(feature = "pool")]
    pool: Option<crate::pool::PoolService>,
    event_loop: Option<std::thread::JoinHandle<()>>,
    chain_writer: Option<std::thread::JoinHandle<()>>,
    shutdown_forwarder: Option<(
        std::thread::JoinHandle<()>,
        Arc<bitcoin_rs_consensus::latch::LatchWriter>,
    )>,
    external_shutdown_hook: Option<bitcoin_rs_consensus::latch::HookGuard>,
    metrics: Option<crate::metrics::MetricsServer>,
    rpc_threads: Vec<std::thread::JoinHandle<std::io::Result<()>>>,
    rpc_addresses: Vec<(RpcSurface, std::net::SocketAddr)>,
    mempool_snapshots: Option<Arc<snapshots::MempoolSnapshots>>,
    maintenance_worker: Option<std::thread::JoinHandle<()>>,
    tx_ingress: Option<std::thread::JoinHandle<()>>,
    readiness_sampler: Option<std::thread::JoinHandle<()>>,
    tx_relay: Option<std::thread::JoinHandle<()>>,
    block_announce: Option<std::thread::JoinHandle<()>>,
    signal_handler: Option<crate::signal::ShutdownHandler>,
    teardown_started: bool,
}
impl NodeServices {
    #[cfg(test)]
    pub(crate) fn rpc_address(&self, surface: RpcSurface) -> Option<std::net::SocketAddr> {
        self.rpc_addresses
            .iter()
            .find(|(bound, _)| *bound == surface)
            .map(|(_, address)| *address)
    }

    pub(crate) fn teardown(
        &mut self,
        state: Option<&mut NodeState>,
        mode: TeardownMode,
    ) -> Result<(), RunError> {
        if self.teardown_started {
            return Ok(());
        }
        self.teardown_started = true;
        let teardown_deadline = std::time::Instant::now() + DRAIN_DEADLINE;
        let mut first_error = TeardownErrors::default();
        if let Some(handler) = &mut self.signal_handler {
            handler.request_shutdown();
        }
        if let Some((_, stop)) = &self.shutdown_forwarder {
            stop.trigger();
        }
        if let Some(state) = state.as_ref() {
            state.request_shutdown();
            state.p2p().shutdown();
        }
        #[cfg(feature = "pool")]
        if let Some(pool) = self.pool.as_ref() {
            pool.request_shutdown();
        }
        let producers_quiescent = self.join_commit_producers(&mut first_error, teardown_deadline);
        #[cfg(feature = "pool")]
        if let Some(mut pool) = self.pool.take() {
            if producers_quiescent {
                if let Err(error) = pool.shutdown(teardown_deadline) {
                    first_error.record("pool", error);
                }
            } else {
                pool.terminate_on_producer_timeout();
            }
        }
        let prune_quiescent = if let Some(state) = state.as_deref() {
            match state.shutdown_prune_worker(teardown_deadline) {
                Ok(()) => true,
                Err(crate::state::PruneWorkerError::Panicked) => {
                    record_teardown_error(&mut first_error, RunError::PruneWorkerPanicked);
                    true
                }
                Err(crate::state::PruneWorkerError::JoinTimeout) => {
                    record_teardown_error(
                        &mut first_error,
                        RunError::ShutdownJoinTimeout {
                            worker: "automatic prune worker",
                        },
                    );
                    false
                }
            }
        } else {
            true
        };
        let chain_quiescent = producers_quiescent && prune_quiescent;
        let state = state.map(|state| {
            if !producers_quiescent {
                state.mark_commit_producer_abandoned();
            }
            if chain_quiescent {
                run_before_index_shutdown_hook();
                if let Err(error) = state.bounded_index_shutdown(
                    teardown_deadline.saturating_duration_since(std::time::Instant::now()),
                ) {
                    record_teardown_error(&mut first_error, error.into());
                }
            }
            &*state
        });
        shutdown::mark_shutdown_stage();
        self.join_core_services(state, &mut first_error, teardown_deadline);
        self.join_bootstrap_and_signal_workers(state, &mut first_error, teardown_deadline);
        if chain_quiescent && let Some(state) = state {
            state.chainstate().settle_consensus_quarantine_at_shutdown();
        }
        run_before_recovery_recheck_hook();
        let closed_for_recovery = chain_quiescent
            && state.is_some_and(|state| state.chainstate().is_closed_for_recovery());
        if chain_quiescent {
            publish_clean_checkpoint_if_eligible(
                state,
                mode,
                closed_for_recovery,
                &mut first_error,
            );
        }
        if producers_quiescent
            && matches!(mode, TeardownMode::CleanShutdown)
            && let Some(state) = state
        {
            let history = state.mempool_reader().read().estimator_history();
            bitcoin_rs_mempool::fee_history::save(state.data_dir(), &history);
            if state.config().persist_mempool && first_error.first.is_none() && !closed_for_recovery
            {
                save_mempool_snapshot(state);
            }
        }
        let recovery_behind_first = closed_for_recovery && first_error.first.is_some();
        if !first_error.secondary.is_empty()
            || first_error.dropped_secondary != 0
            || recovery_behind_first
        {
            log::error!(
                "teardown completed with additional failure context; the first error is returned; secondary_errors={:?}, dropped_secondary_errors={}, closed_for_recovery={}",
                first_error.secondary,
                first_error.dropped_secondary,
                closed_for_recovery
            );
        }
        if let Some(error) = first_error.first {
            return Err(error);
        }
        if closed_for_recovery {
            return Err(RunError::ClosedForRecovery);
        }
        tracing::info!("bitcoin-rs node exited cleanly");
        Ok(())
    }

    fn join_commit_producers(
        &mut self,
        first_error: &mut TeardownErrors,
        deadline: std::time::Instant,
    ) -> bool {
        record_teardown_deadline(deadline);
        let mut quiescent = true;
        if let Some(worker) = self.embedding.take() {
            match worker.stop(deadline) {
                Ok(Ok(())) => {}
                Ok(Err(_)) => record_teardown_error(
                    first_error,
                    RunError::Node(crate::embed::NodeError::Shutdown(
                        "embedded request worker panicked".into(),
                    )),
                ),
                Err(_) => {
                    quiescent = false;
                    record_teardown_error(
                        first_error,
                        RunError::ShutdownJoinTimeout {
                            worker: "embedded requests",
                        },
                    );
                }
            }
        }
        if let Some(handle) = self.event_loop.take() {
            match join_with_deadline(handle, deadline, "event loop") {
                JoinOutcome::Joined(Ok(())) => {}
                JoinOutcome::Joined(Err(_)) => {
                    record_teardown_error(first_error, RunError::EventLoopPanicked);
                }
                JoinOutcome::TimedOut => {
                    quiescent = false;
                    record_teardown_error(
                        first_error,
                        RunError::ShutdownJoinTimeout {
                            worker: "event loop",
                        },
                    );
                }
            }
        }
        if let Some(handle) = self.chain_writer.take() {
            match join_with_deadline(handle, deadline, "chain writer") {
                JoinOutcome::Joined(Ok(())) => {}
                JoinOutcome::Joined(Err(_)) => {
                    log::error!("chain writer panicked");
                    record_teardown_error(first_error, RunError::ClosedForRecovery);
                }
                JoinOutcome::TimedOut => {
                    quiescent = false;
                    record_teardown_error(
                        first_error,
                        RunError::ShutdownJoinTimeout {
                            worker: "chain writer",
                        },
                    );
                }
            }
        }
        if let Some(control) = self.mempool_snapshots.take()
            && !control.drain(deadline)
        {
            quiescent = false;
            record_teardown_error(
                first_error,
                RunError::ShutdownJoinTimeout {
                    worker: "mempool snapshot RPC",
                },
            );
        }
        quiescent
    }

    fn join_core_services(
        &mut self,
        state: Option<&NodeState>,
        first_error: &mut TeardownErrors,
        deadline: std::time::Instant,
    ) {
        record_teardown_deadline(deadline);
        for (index, handle) in self.rpc_threads.drain(..).enumerate() {
            match join_with_deadline(handle, deadline, "rpc listener") {
                JoinOutcome::Joined(Ok(Ok(()))) => tracing::info!("rpc listener exited cleanly"),
                JoinOutcome::Joined(Ok(Err(error)))
                    if matches!(self.rpc_addresses.get(index), Some((RpcSurface::Public, _))) =>
                {
                    log::debug!("joined degraded public rpc listener: {error}")
                }
                JoinOutcome::Joined(Ok(Err(error))) => {
                    tracing::warn!(%error, "rpc listener exited with i/o error");
                    first_error.record("rpc listener", error.into());
                }
                JoinOutcome::Joined(Err(_)) => {
                    tracing::error!("rpc listener panicked");
                    record_teardown_error(first_error, RunError::RpcListenerPanicked);
                }
                JoinOutcome::TimedOut => {
                    record_teardown_error(
                        first_error,
                        RunError::ShutdownJoinTimeout {
                            worker: "rpc listener",
                        },
                    );
                }
            }
        }
        if let Some(mut metrics) = self.metrics.take()
            && let Err(error) = metrics.stop_and_join(deadline)
        {
            record_teardown_error(first_error, error);
        }
        if let Some(handle) = self.readiness_sampler.take() {
            match join_with_deadline(handle, deadline, "readiness sampler") {
                JoinOutcome::Joined(Ok(())) => {}
                JoinOutcome::Joined(Err(_)) => {
                    tracing::error!("readiness sampler panicked");
                    record_teardown_error(first_error, RunError::ReadinessSamplerPanicked);
                }
                JoinOutcome::TimedOut => {
                    record_teardown_error(
                        first_error,
                        RunError::ShutdownJoinTimeout {
                            worker: "readiness sampler",
                        },
                    );
                }
            }
        }
        if let Some(state) = state {
            if let Err(error) = state.p2p().join_core_workers(deadline) {
                record_teardown_error(first_error, error.into());
            }
        }
        if let Some(handle) = self.tx_ingress.take() {
            match join_with_deadline(handle, deadline, "tx ingress consumer") {
                JoinOutcome::Joined(Ok(())) => {
                    tracing::info!("tx ingress consumer exited cleanly");
                }
                JoinOutcome::Joined(Err(_)) => {
                    tracing::error!("tx ingress consumer panicked");
                    record_teardown_error(first_error, RunError::TxIngressPanicked);
                }
                JoinOutcome::TimedOut => {
                    record_teardown_error(
                        first_error,
                        RunError::ShutdownJoinTimeout {
                            worker: "tx ingress consumer",
                        },
                    );
                }
            }
        }
        if let Some(state) = state {
            let package_teardown = state
                .tx_policy
                .clear_package_claims(&state.package_capacity());
            if package_teardown.bytes_reserved != 0 || package_teardown.held != 0 {
                tracing::warn!(?package_teardown, "package ingress held bytes at teardown");
            } else {
                tracing::debug!(?package_teardown, "package ingress cleared at teardown");
            }
        }
        if let Some(handle) = self.tx_relay.take() {
            match join_with_deadline(handle, deadline, "tx relay worker") {
                JoinOutcome::Joined(Ok(())) => {
                    tracing::info!("tx relay worker exited cleanly");
                }
                JoinOutcome::Joined(Err(_)) => {
                    tracing::error!("tx relay worker panicked");
                    record_teardown_error(first_error, RunError::TxRelayPanicked);
                }
                JoinOutcome::TimedOut => {
                    record_teardown_error(
                        first_error,
                        RunError::ShutdownJoinTimeout {
                            worker: "tx relay worker",
                        },
                    );
                }
            }
        }
        if let Some(handle) = self.block_announce.take() {
            match join_with_deadline(handle, deadline, "block announce worker") {
                JoinOutcome::Joined(Ok(())) => {
                    tracing::info!("block announce worker exited cleanly");
                }
                JoinOutcome::Joined(Err(_)) => {
                    tracing::error!("block announce worker panicked");
                    record_teardown_error(first_error, RunError::BlockAnnouncePanicked);
                }
                JoinOutcome::TimedOut => {
                    record_teardown_error(
                        first_error,
                        RunError::ShutdownJoinTimeout {
                            worker: "block announce worker",
                        },
                    );
                }
            }
        }
    }

    fn join_bootstrap_and_signal_workers(
        &mut self,
        state: Option<&NodeState>,
        first_error: &mut TeardownErrors,
        deadline: std::time::Instant,
    ) {
        record_teardown_deadline(deadline);
        if let Some(state) = state {
            if let Err(error) = state.p2p().join_bootstrap_worker(deadline) {
                record_teardown_error(first_error, error.into());
            }
            mark_bootstrap_drain_reached();
        }
        if let Some(handle) = self.maintenance_worker.take() {
            match join_with_deadline(handle, deadline, "chainstate maintenance worker") {
                JoinOutcome::Joined(Ok(())) => {
                    tracing::info!("chainstate maintenance worker exited cleanly");
                }
                JoinOutcome::Joined(Err(_)) => {
                    tracing::error!("chainstate maintenance worker panicked");
                    record_teardown_error(first_error, RunError::MaintenanceWorkerPanicked);
                }
                JoinOutcome::TimedOut => {
                    record_teardown_error(
                        first_error,
                        RunError::ShutdownJoinTimeout {
                            worker: "chainstate maintenance worker",
                        },
                    );
                }
            }
        }
        if let Some((handle, _)) = self.shutdown_forwarder.take() {
            match join_with_deadline(handle, deadline, "shutdown forwarder") {
                JoinOutcome::Joined(Ok(())) => {
                    tracing::info!("shutdown forwarder exited cleanly");
                }
                JoinOutcome::Joined(Err(_)) => {
                    tracing::error!("shutdown forwarder panicked");
                    record_teardown_error(first_error, RunError::ShutdownForwarderPanicked);
                }
                JoinOutcome::TimedOut => {
                    record_teardown_error(
                        first_error,
                        RunError::ShutdownJoinTimeout {
                            worker: "shutdown forwarder",
                        },
                    );
                }
            }
        }
        if let Some(mut handler) = self.signal_handler.take() {
            if let Err(error) = handler.join(deadline) {
                tracing::error!(%error, "signal forwarding thread did not shut down cleanly");
                record_teardown_error(first_error, error);
            }
        }
        drop(self.external_shutdown_hook.take());
    }
}

fn save_mempool_snapshot(state: &NodeState) {
    let deadline = std::time::Instant::now() + snapshots::SAVE_TIMEOUT;
    let gateway = state.mempool_gateway();
    let data_dir = state.data_dir().to_path_buf();
    let network = state.config().network;
    let max_bytes = state.config().mempool_snapshot_max_bytes;
    let (sender, receiver) = crossbeam_channel::bounded(1);
    match std::thread::Builder::new()
        .name("mempool-snapshot".into())
        .spawn(move || {
            let result = bitcoin_rs_mempool::snapshot::prepare(
                &data_dir, &gateway, network, max_bytes, deadline,
            );
            let _ = sender.send(result);
        }) {
        Ok(_) => publish_mempool_snapshot(receiver, deadline),
        Err(error) => tracing::warn!(%error, "could not start mempool snapshot save"),
    }
}

fn publish_mempool_snapshot(
    receiver: crossbeam_channel::Receiver<
        std::io::Result<bitcoin_rs_mempool::snapshot::PreparedSnapshot>,
    >,
    deadline: std::time::Instant,
) {
    match receiver.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
        Ok(Ok(snapshot)) => {
            if let Err(error) = snapshot.publish() {
                tracing::warn!(%error, "mempool snapshot publication failed");
            }
        }
        Ok(Err(error)) => {
            tracing::warn!(%error, "mempool snapshot save failed; preserving the previous file");
        }
        Err(error) => {
            tracing::warn!(%error, "mempool snapshot save did not finish within the shutdown budget");
        }
    }
    drop(receiver);
}

fn publish_clean_checkpoint_if_eligible(
    state: Option<&NodeState>,
    mode: TeardownMode,
    closed_for_recovery: bool,
    first_error: &mut TeardownErrors,
) {
    if let (Some(state), TeardownMode::CleanShutdown) = (state, mode)
        && first_error.first.is_none()
        && !closed_for_recovery
    {
        #[cfg(test)]
        run_lifecycle_gate(LifecycleGateKind::CleanCheckpoint, state.data_dir());
        run_before_clean_checkpoint_hook();
        match state.publish_checkpoint() {
            Ok(None) => {
                tracing::info!("no applied tip; clean checkpoint publication skipped");
            }
            Ok(Some(generation)) => {
                tracing::info!(generation, "published clean chainstate checkpoint");
            }
            Err(error) => {
                tracing::error!(%error, "clean checkpoint publication failed");
                record_teardown_error(first_error, error.into());
            }
        }
        return;
    }
    let reason = if first_error.first.is_some() {
        "an earlier shutdown error"
    } else if closed_for_recovery {
        "a chainstate closed for recovery"
    } else {
        "a startup abort or an unclean shutdown"
    };
    tracing::info!("clean checkpoint publication skipped: {reason}");
}

const MAX_SECONDARY_TEARDOWN_ERRORS: usize = 8;

#[derive(Default)]
struct TeardownErrors {
    first: Option<RunError>,
    secondary: Vec<&'static str>,
    dropped_secondary: usize,
}

fn teardown_stage(error: &RunError) -> &'static str {
    match error {
        RunError::ShutdownJoinTimeout { worker } => worker,
        RunError::EventLoopPanicked => "event loop",
        RunError::ClosedForRecovery => "closed for recovery",
        RunError::MetricsScrapeThreadPanicked => "metrics",
        RunError::RpcListenerPanicked => "rpc listener",
        RunError::ReadinessSamplerPanicked => "readiness sampler",
        RunError::TxIngressPanicked => "tx ingress consumer",
        RunError::TxRelayPanicked => "tx relay worker",
        RunError::BlockAnnouncePanicked => "block announce worker",
        RunError::MaintenanceWorkerPanicked => "chainstate maintenance worker",
        RunError::PruneWorkerPanicked => "automatic prune worker",
        RunError::ShutdownForwarderPanicked => "shutdown forwarder",
        RunError::SignalForwardingPanicked => "signal handler",
        RunError::Node(_) => "embedded requests",
        RunError::Checkpoint(_) => "checkpoint",
        RunError::IndexWorker(_) => "index worker",
        RunError::P2pJoin(bitcoin_rs_p2p::P2pJoinError::JoinTimeout { worker }) => worker,
        RunError::P2pJoin(bitcoin_rs_p2p::P2pJoinError::BootstrapPanic) => "p2p bootstrap worker",
        RunError::P2pJoin(bitcoin_rs_p2p::P2pJoinError::OutboundPanic) => "p2p outbound drain",
        RunError::P2pJoin(_) => "p2p listener",
        _ => "teardown",
    }
}

fn record_teardown_error(slot: &mut TeardownErrors, error: RunError) {
    slot.record(teardown_stage(&error), error);
}

impl TeardownErrors {
    fn record(&mut self, stage: &'static str, error: RunError) {
        if self.first.is_none() {
            self.first = Some(error);
        } else if self.secondary.len() < MAX_SECONDARY_TEARDOWN_ERRORS {
            self.secondary.push(stage);
        } else {
            self.dropped_secondary += 1;
        }
    }
}

impl Drop for NodeServices {
    fn drop(&mut self) {
        if let Err(error) = self.teardown(None, TeardownMode::StartupAbort) {
            tracing::warn!(%error, "dropped node services; teardown reported an error");
        }
    }
}

struct StartupGuard {
    state: Option<NodeState>,
    services: NodeServices,
}

impl StartupGuard {
    fn finish(mut self, context: Arc<bitcoin_rs_wire::context::Context>) -> crate::embed::Node {
        #[cfg(test)]
        if let Some(state) = self.state.as_ref() {
            run_lifecycle_gate(LifecycleGateKind::StartupFinish, state.data_dir());
        }
        let Some(state) = self.state.take() else {
            panic!("completed startup owns state");
        };
        let services = core::mem::take(&mut self.services);
        self.services.teardown_started = true;
        crate::embed::Node {
            state,
            services: Some(services),
            context,
        }
    }
}

impl Drop for StartupGuard {
    fn drop(&mut self) {
        if let Err(error) = self
            .services
            .teardown(self.state.as_mut(), TeardownMode::StartupAbort)
        {
            tracing::warn!(%error, "startup rollback reported a cleanup failure");
        }
        self.state.take();
    }
}

#[cfg(test)]
static ADMISSION_CONTENTION_REPORTER: std::sync::Mutex<
    Option<(usize, crossbeam_channel::Sender<()>)>,
> = std::sync::Mutex::new(None);

#[cfg(test)]
fn register_admission_contention_reporter(
    admission: &std::sync::Mutex<()>,
    reporter: crossbeam_channel::Sender<()>,
) {
    let key = std::ptr::from_ref(admission).addr();
    *ADMISSION_CONTENTION_REPORTER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((key, reporter));
}

#[cfg(test)]
fn clear_admission_contention_reporter() {
    *ADMISSION_CONTENTION_REPORTER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}

#[cfg(test)]
fn report_admission_contention(admission: &std::sync::Mutex<()>) {
    let key = std::ptr::from_ref(admission).addr();
    let slot = ADMISSION_CONTENTION_REPORTER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((registered, reporter)) = &*slot
        && *registered == key
    {
        let _sent = reporter.try_send(());
    }
}

fn trigger_admitted(
    admission: &std::sync::Mutex<()>,
    latch: &bitcoin_rs_consensus::latch::LatchWriter,
) {
    let _admitted = match admission.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::WouldBlock) => {
            #[cfg(test)]
            report_admission_contention(admission);
            admission
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
        Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
    };
    latch.trigger();
}

pub(crate) fn start_node(
    config: NodeConfig,
    runtime: RuntimeInputs,
    install_signals: bool,
) -> Result<Node, RunError> {
    start_node_with_logging(config, runtime, install_signals, None)
}

pub(crate) fn start_node_with_logging(
    config: NodeConfig,
    runtime: RuntimeInputs,
    install_signals: bool,
    logging: Option<Arc<dyn LoggingControl>>,
) -> Result<Node, RunError> {
    config.validate()?;
    bitcoin_rs_consensus::trace::register_probes();
    cap_global_thread_pool();
    let injected_shutdown = runtime.shutdown;
    let external_shutdown = if injected_shutdown.is_some() || install_signals {
        Some(Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new()))
    } else {
        None
    };
    let admission = Arc::new(std::sync::Mutex::new(()));
    let mut early_forwarder = None;
    let mut early_signal_handler = None;
    if let Some(requested) = &external_shutdown {
        if let Some(rx) = injected_shutdown {
            let forwarder_stop = Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new());
            let stop = forwarder_stop.reader();
            let trigger = Arc::clone(requested);
            let gate = Arc::clone(&admission);
            let worker = std::thread::Builder::new()
                .name("bitcoin-rs-shutdown-forwarder".into())
                .spawn(move || {
                    crossbeam_channel::select! {
                        recv(rx) -> _ => trigger_admitted(&gate, &trigger),
                        recv(stop.closed()) -> _ => {}
                    }
                })?;
            early_forwarder = Some((worker, forwarder_stop));
        } else if install_signals {
            let trigger = Arc::clone(requested);
            let gate = Arc::clone(&admission);
            early_signal_handler = Some(crate::signal::ShutdownHandler::install(move || {
                trigger_admitted(&gate, &trigger)
            })?);
        }
    }
    let state = match NodeState::open(config, runtime.mempool_observer.as_ref()) {
        Ok(state) => state,
        Err(error) => {
            if let Some((handle, stop)) = early_forwarder.take() {
                stop.trigger();
                if handle.join().is_err() {
                    log::error!("shutdown forwarder panicked during startup rollback");
                }
            }
            return Err(error.into());
        }
    };
    let mut guard = StartupGuard {
        state: Some(state),
        services: NodeServices::default(),
    };
    if let Some((worker, stop)) = early_forwarder {
        guard.services.shutdown_forwarder = Some((worker, stop));
    }
    if let Some(handler) = early_signal_handler {
        guard.services.signal_handler = Some(handler);
    }
    {
        let Some(state) = guard.state.as_mut() else {
            panic!("state recorded above");
        };
        state.start_index_workers()?;
    }
    let Some(state) = guard.state.as_ref() else {
        panic!("state recorded above");
    };
    tracing::info!(config = ?state.config(), "bitcoin-rs node booting");
    state.rpc_listeners_starting();
    init_metrics_services(state, &mut guard.services)?;

    let external_shutdown = external_shutdown.map(|writer| writer.reader());
    let block_body_source = state.block_body_source()?;
    let chainstate = state.chainstate();
    let recent_block = crate::p2p::RecentBlockSlot::new(state.block_memory());
    let p2p_chain_query: Arc<dyn bitcoin_rs_p2p::ChainQuery> = Arc::new(
        crate::p2p::ActiveChainQuery::new(
            chainstate.block_tree_reader(),
            chainstate.applied_tip_reader(),
            state.config().network,
        )
        .with_block_body_source(Arc::clone(&block_body_source))
        .with_compact_filters(state.compact_filter_query())
        .with_recent_block(recent_block.clone()),
    );

    let (sync_wake_tx, sync_wake_rx) = bounded(1);
    let sync = state.sync();
    let peer_ready_sync = Arc::clone(&sync);
    let (writer_wake, writer) = chainstate.spawn_network_writer({
        let sync = Arc::clone(&sync);
        move || {
            let started = quanta::Instant::now();
            sync.tick();
            metrics::histogram!("node.event_loop.tick_seconds")
                .record(started.elapsed().as_secs_f64());
        }
    })?;
    guard.services.chain_writer = Some(writer);
    let loop_handle = EventLoop::with_sync_wake(sync, sync_wake_rx, writer_wake);
    let coordinator = Arc::new(crate::MiningCoordinator::new(
        state.mempool_reader(),
        Arc::clone(&chainstate),
        state.mining_block_memory(),
        state.stable_read(),
        state.chain_followers(),
        final_payout_script(state.config()),
        state.config().mining.coinbase_reserve,
    ));
    let sequence_wake: Arc<dyn bitcoin_rs_wire::mining::MempoolSequenceWake> = coordinator.clone();
    let mining_control: Arc<dyn bitcoin_rs_wire::mining::MiningControl> = coordinator;
    let signal = state.mining_generation_signal();
    signal.attach(&mining_control);
    signal.attach_sequence_wake(&sequence_wake);
    let gateway = state.mempool_gateway();
    let node_tx_inv = Arc::new(crate::p2p::NodeTxInventory(gateway.clone()));
    let block_announcer = Arc::new(
        crate::p2p::BlockAnnouncer::new(
            state.peer_table(),
            Arc::clone(&p2p_chain_query),
            crate::p2p::BlockAnnounceConfig {
                blocksonly: state.config().p2p.blocksonly,
            },
        )
        .with_ibd(state.ibd(), state.config().network)
        .with_recent_block(recent_block)
        .with_stale_tips(peer_ready_sync.stale_tips(), chainstate.block_tree_reader()),
    );
    let announcer_for_hook = Arc::clone(&block_announcer);
    let pow_valid_hook: bitcoin_rs_chain::PowValidBlockHook =
        Arc::new(move |block, hash, height| {
            announcer_for_hook.announce_pow_valid(block, hash, height);
        });
    chainstate
        .set_pow_valid_block(pow_valid_hook)
        .map_err(|_| RunError::PowValidHookInstalled)?;
    if let Some(announce_rx) = state.take_block_announce_receiver() {
        guard.services.block_announce = Some(crate::p2p::spawn_block_announce_worker(
            Arc::clone(&block_announcer),
            announce_rx,
            state.shutdown_reader(),
        )?);
    }
    let node_ibd: Arc<dyn bitcoin_rs_p2p::listener::IbdState> =
        Arc::new(crate::p2p::NodeIbd(state.ibd()));
    let mut listener_extras = bitcoin_rs_p2p::ListenerExtras {
        compact_hints: Some(node_tx_inv.clone()),
        ibd: Some((node_ibd, state.config().network)),
        block_sync: Some(peer_ready_sync.clone()),
        block_announcer: Some(block_announcer.clone()),
        block_memory: Some(state.block_memory()),
        ..bitcoin_rs_p2p::ListenerExtras::default()
    };
    if !state.config().p2p.blocksonly {
        listener_extras.tx_ingress = Some(Arc::new(crate::p2p::NodeTxIngress::new(
            state.inbound_tx_sender(),
            state.package_capacity(),
            Arc::clone(&state.tx_policy),
            Arc::clone(&node_tx_inv),
            state.shutdown_reader(),
        )));
        listener_extras.tx_inventory = Some(node_tx_inv);
        listener_extras.tx_policy = Some(state.tx_policy.clone());
        let (relay_queue, relay_rx) =
            crate::p2p::TxRelayQueue::new(crate::p2p::DEFAULT_TX_RELAY_QUEUE_CAPACITY);
        guard.services.tx_relay = Some(crate::p2p::spawn_tx_relay_worker(
            crate::p2p::PeerRelaySink::new(Arc::clone(&state.tx_policy))
                .with_ibd(state.ibd(), state.config().network),
            relay_rx,
            Arc::downgrade(&gateway),
            state.shutdown_reader(),
        )?);
        let inbound_tx_rx = state
            .take_inbound_tx_receiver()
            .ok_or(RunError::InboundTxReceiverTaken)?;
        guard.services.tx_ingress = Some(crate::tx_ingress::spawn_tx_ingress_consumer(
            state,
            Arc::clone(&gateway),
            Arc::clone(&mining_control),
            state.shutdown_reader(),
            inbound_tx_rx,
            relay_queue.clone(),
        )?);
        gateway
            .attach_observer_leg(
                "tx-relay",
                Arc::new(crate::p2p::LocalTxRelayObserver::new(
                    relay_queue,
                    Arc::downgrade(&gateway),
                )),
                bitcoin_rs_mempool::BodyInterest::Metadata,
            )
            .map_err(RunError::GatewayObserverLeg)?;
    }

    #[cfg(test)]
    if let Some(pending) = &external_shutdown {
        BEFORE_BOOTSTRAP_GENESIS.with(|slot| {
            if let Some(hook) = slot.take() {
                hook(pending);
            }
        });
    }
    crate::chain_effects::bootstrap_genesis(&chainstate, &state.chain_followers()).map_err(
        |source| RunError::BootstrapGenesis {
            source: Box::new(source),
        },
    )?;
    #[cfg(feature = "pool")]
    {
        guard.services.pool = crate::pool::PoolService::prepare(state, &mining_control)?;
    }
    #[cfg(feature = "pool")]
    let pool_handles = guard.services.pool.as_ref().map_or_else(
        bitcoin_rs_wire::context::PoolHandles::default,
        crate::pool::PoolService::handles,
    );
    #[cfg(not(feature = "pool"))]
    let pool_handles = bitcoin_rs_wire::context::PoolHandles::default();
    let handles = rpc_context_handles(state, &mining_control, block_body_source, pool_handles);
    let RpcBindings {
        context,
        listeners,
        mempool_snapshots,
    } = bind_rpc(state, handles, peer_ready_sync.clone(), logging)?;
    guard.services.mempool_snapshots = mempool_snapshots;
    #[cfg(feature = "pool")]
    if let Some(pool) = guard.services.pool.as_mut() {
        pool.start()?;
    }
    if let Some(pending) = &external_shutdown {
        let state_shutdown = state.shutdown_writer();
        guard.services.external_shutdown_hook = Some(pending.on_cancel(move || {
            state_shutdown.trigger();
            chainstate.request_shutdown();
        }));
    }
    let _admission = admission
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    #[cfg(test)]
    run_before_admission_check_hook(external_shutdown.as_ref(), &admission);
    if external_shutdown
        .as_ref()
        .is_some_and(LatchReader::is_triggered)
    {
        return Ok(guard.finish(context));
    }
    start_rpc_listeners(state, listeners, &mut guard.services)?;
    let peer_ready: Arc<dyn Fn(bitcoin_rs_p2p::PeerSource) + Send + Sync> =
        Arc::new(move |source: bitcoin_rs_p2p::PeerSource| {
            peer_ready_sync.on_peer_ready(source);
        });
    state
        .p2p()
        .start(
            Some(&p2p_chain_query),
            Some(&sync_wake_tx),
            &peer_ready,
            listener_extras,
        )
        .map_err(RunError::P2pStart)?;
    guard.services.maintenance_worker = Some(state.start_chainstate_maintenance()?);
    let loop_shutdown = state.shutdown_reader();
    let loop_chainstate = state.chainstate();
    let state_shutdown = state.shutdown_writer();
    guard.services.event_loop = Some(
        std::thread::Builder::new()
            .name("bitcoin-rs-event-loop".into())
            .spawn(move || {
                loop_handle.spin(&loop_shutdown, move || {
                    state_shutdown.trigger();
                    loop_chainstate.request_shutdown();
                });
            })?,
    );
    #[cfg(test)]
    if let Some(started) = DAEMON_RPC_STARTED.with(std::cell::Cell::take) {
        let address = guard
            .services
            .rpc_address(RpcSurface::Shared)
            .ok_or_else(|| std::io::Error::other("expected a shared rpc listener"))?;
        started.try_send(address).map_err(std::io::Error::other)?;
    }
    Ok(guard.finish(context))
}
fn init_metrics_services(state: &NodeState, services: &mut NodeServices) -> Result<(), RunError> {
    services.metrics = if let Some(bind) = state.config().observability.metrics_bind {
        let identity = crate::metrics::EvidenceIdentity::of_process(state.config())?;
        crate::metrics::start_metrics(Some(bind), state.shutdown_reader(), &identity)?
    } else {
        None
    };
    if services.metrics.is_some() {
        state
            .chainstate()
            .consensus_quarantine_reader()
            .publish_gauge();
    }
    services.readiness_sampler = if services.metrics.is_some() {
        Some(crate::metrics::spawn_readiness_sampler(
            state.derived_index_status(),
            state.readiness(),
            state.shutdown_reader(),
        )?)
    } else {
        None
    };
    Ok(())
}

struct RequiredRpcListener {
    shutdown: Arc<bitcoin_rs_consensus::latch::LatchWriter>,
    chainstate: Arc<bitcoin_rs_chain::Chainstate>,
}

impl Drop for RequiredRpcListener {
    fn drop(&mut self) {
        if !self.shutdown.reader().is_triggered() {
            self.shutdown.trigger();
            self.chainstate.request_shutdown();
        }
    }
}

fn finished_required_listener_failure(
    rpc_threads: &mut Vec<std::thread::JoinHandle<std::io::Result<()>>>,
    rpc_addresses: &mut Vec<(RpcSurface, std::net::SocketAddr)>,
) -> Option<RunError> {
    let mut index = 0;
    while index < rpc_threads.len() {
        if !rpc_threads[index].is_finished() {
            index += 1;
            continue;
        }
        let surface = rpc_addresses.get(index).map(|(surface, _)| *surface);
        let handle = rpc_threads.remove(index);
        if index < rpc_addresses.len() {
            rpc_addresses.remove(index);
        }
        match handle.join() {
            Ok(Err(error)) if surface != Some(RpcSurface::Public) => {
                return Some(error.into());
            }
            Ok(Err(_)) | Ok(Ok(())) => {}
            Err(_) => return Some(RunError::RpcListenerPanicked),
        }
    }
    None
}

fn rpc_startup_failure(services: &mut NodeServices, address: std::net::SocketAddr) -> RunError {
    let disconnected = || {
        RunError::Io(std::io::Error::other(format!(
            "rpc listener at {address} exited before acknowledging startup"
        )))
    };
    let Some(handle) = services.rpc_threads.pop() else {
        return disconnected();
    };
    let deadline = std::time::Instant::now() + DRAIN_DEADLINE;
    match join_with_deadline(handle, deadline, "rpc listener") {
        JoinOutcome::Joined(Ok(Err(error))) => RunError::Io(error),
        JoinOutcome::Joined(Err(_)) => RunError::RpcListenerPanicked,
        JoinOutcome::Joined(Ok(Ok(()))) => disconnected(),
        JoinOutcome::TimedOut => RunError::ShutdownJoinTimeout {
            worker: "rpc listener",
        },
    }
}

fn start_rpc_listeners(
    state: &NodeState,
    listeners: Vec<(RpcServer, RpcSurface)>,
    services: &mut NodeServices,
) -> Result<(), RunError> {
    #[cfg(test)]
    if let Some(hook) = BEFORE_RPC_START.with(std::cell::Cell::take) {
        hook(&listeners)?;
    }
    services.rpc_threads.reserve_exact(listeners.len());
    services.rpc_addresses.reserve_exact(listeners.len());
    let shutdown = state.shutdown_reader();
    for (rpc_server, surface) in listeners {
        let address = rpc_server.local_addr()?;
        let rpc_shutdown = shutdown.clone();
        let required = (surface != RpcSurface::Public).then(|| RequiredRpcListener {
            shutdown: state.shutdown_writer(),
            chainstate: state.chainstate(),
        });
        let (started_tx, started_rx) = bounded(1);
        let worker = std::thread::Builder::new()
            .name("bitcoin-rs-wire".into())
            .spawn(move || {
                let result = rpc_server.serve_surface_with_startup_acknowledgement(
                    rpc_shutdown.clone(),
                    surface,
                    started_tx,
                );
                if rpc_shutdown.is_triggered() {
                    return result;
                }
                let error = result.err().unwrap_or_else(|| {
                    std::io::Error::other(format!("rpc listener at {address} exited unexpectedly"))
                });
                if surface == RpcSurface::Public {
                    log::warn!("public rpc listener at {address} failed; management remains available: {error}");
                } else {
                    drop(required);
                    log::error!("required rpc listener at {address} failed: {error}");
                }
                Err(error)
            })?;
        services.rpc_addresses.push((surface, address));
        services.rpc_threads.push(worker);
        let disconnected = crossbeam_channel::select_biased! {
            recv(started_rx) -> result => result.is_err(),
            recv(shutdown.closed()) -> _ => matches!(
                started_rx.try_recv(), Err(crossbeam_channel::TryRecvError::Disconnected)
            ),
            default(DRAIN_DEADLINE) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("rpc listener startup timed out at {address}"),
                ).into());
            }
        };
        if disconnected {
            return Err(rpc_startup_failure(services, address));
        }
        if shutdown.is_triggered() {
            if let Some(error) = finished_required_listener_failure(
                &mut services.rpc_threads,
                &mut services.rpc_addresses,
            ) {
                return Err(error);
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                format!("rpc listener startup cancelled at {address}"),
            )
            .into());
        }
        log::info!(addr:% = address, surface:? = surface; "rpc listener bound");
    }
    state.rpc_listeners_started();
    Ok(())
}

fn final_payout_script(config: &NodeConfig) -> Vec<u8> {
    #[cfg(feature = "pool")]
    if let Some(pool) = config.pool.as_ref() {
        return pool.reward_script.clone();
    }
    config.mining.payout_script.clone()
}

const GLOBAL_RAYON_THREADS: usize = 8;

fn worker_shares_for(available: usize) -> usize {
    available.min(GLOBAL_RAYON_THREADS)
}

pub(crate) fn cap_global_thread_pool() {
    let available = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    if let Err(error) = rayon::ThreadPoolBuilder::new()
        .num_threads(worker_shares_for(available))
        .build_global()
    {
        tracing::debug!(%error, "global rayon pool already configured, keeping it");
    }
}

#[cfg(test)]
mod tests {
    mod chain_tip_body_status;
    mod operator_regressions;

    use bitcoin_rs_consensus::ValidationEngine;
    use bitcoin_rs_consensus::primitives::{BlockBodyMetadata, BlockImage, Hash256};
    use bitcoin_rs_storage::block_body::{BlockBodyReader, BlockBodyStore};
    use bitcoin_rs_storage::{BlockFilePosition, BodyExtent, BoundedReadError, StorageError};
    use std::io::{self, Cursor, Read, Write};
    use std::net::{Shutdown, SocketAddr, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
    use std::sync::{Condvar, Mutex};
    use std::thread::{self, JoinHandle};

    use super::*;
    use crate::config::{NodeConfig, RuntimeInputs};
    use crate::lifecycle::start_node;
    use crate::run::{RunError, run};
    use crate::test_support::TestError;

    fn isolated_config(data_dir: &Path) -> NodeConfig {
        let mut config = NodeConfig::default_for_network(crate::Network::Regtest);
        config.data_dir = data_dir.to_owned();
        config.rpc.bind = SocketAddr::from(([127, 0, 0, 1], 0));
        config.rpc.auth = crate::Auth::basic("user", "password");
        config.indexes.script_index = crate::config::ScriptIndexMode::Disabled;
        config.p2p.listen.clear();
        config.observability.metrics_bind = None;
        config
    }

    const TEARDOWN_LOG_CHILD_ENV: &str = "BITCOIN_RS_TEARDOWN_LOG_CHILD";
    const TEARDOWN_LOG_CHILD_MARKER: &str = "teardown-log-child-ran";

    std::thread_local! {
        static CAPTURED_ERROR_LOGS: std::cell::RefCell<Vec<String>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    struct TeardownErrorCapture;

    impl log::Log for TeardownErrorCapture {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            metadata.level() == log::Level::Error
        }

        fn log(&self, record: &log::Record<'_>) {
            if record.level() == log::Level::Error {
                let message = format!("{}", record.args());
                if message.starts_with("teardown completed with additional failure context") {
                    CAPTURED_ERROR_LOGS.with(|slot| {
                        slot.borrow_mut().push(message);
                    });
                }
            }
        }

        fn flush(&self) {}
    }

    fn install_teardown_error_capture() -> Result<(), TestError> {
        log::set_logger(&TeardownErrorCapture).map_err(|error| {
            TestError::Message(format!(
                "teardown log child must own logger installation: {error}"
            ))
        })?;
        log::set_max_level(log::LevelFilter::Error);
        Ok(())
    }

    fn take_teardown_summary_records() -> Vec<String> {
        CAPTURED_ERROR_LOGS.with(|slot| std::mem::take(&mut *slot.borrow_mut()))
    }

    fn enter_teardown_log_child(test_name: &str) -> Result<bool, TestError> {
        if std::env::var_os(TEARDOWN_LOG_CHILD_ENV).is_some() {
            println!("{TEARDOWN_LOG_CHILD_MARKER}");
            install_teardown_error_capture()?;
            let _ = take_teardown_summary_records();
            return Ok(true);
        }
        let full = format!("{}::{test_name}", module_path!());
        let (_, exact) = full.split_once("::").ok_or_else(|| {
            TestError::Message(format!("test module path must contain ::: {full}"))
        })?;
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", exact])
            .arg("--nocapture")
            .env(TEARDOWN_LOG_CHILD_ENV, "1")
            .output()?;
        let status = output.status;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            status.success(),
            "teardown log child {test_name} failed with {status}: {stdout}{stderr}"
        );
        assert!(
            stdout.contains(TEARDOWN_LOG_CHILD_MARKER),
            "teardown log child {test_name} did not run: {stdout}{stderr}"
        );
        Ok(false)
    }

    // BUD-04
    #[test]
    fn worker_shares_are_the_lower_of_the_host_parallelism_and_8() {
        for (available, expected) in [(1, 1), (4, 4), (5, 5), (8, 8), (9, 8), (80, 8)] {
            assert_eq!(
                worker_shares_for(available),
                expected,
                "available parallelism {available}"
            );
        }
    }

    // EMB-01, EMB-07
    #[test]
    fn finished_required_listener_failure_preserves_the_first_required_error() {
        fn errored(message: &'static str) -> JoinHandle<io::Result<()>> {
            thread::spawn(move || Err(io::Error::other(message)))
        }

        let address = SocketAddr::from(([127, 0, 0, 1], 8333));
        let mut threads = vec![
            errored("public ignored"),
            errored("first required"),
            errored("second required"),
        ];
        let mut addresses = vec![
            (RpcSurface::Public, address),
            (RpcSurface::Management, address),
            (RpcSurface::Management, address),
        ];
        let deadline = std::time::Instant::now() + WITNESS_BOUND;
        while threads.iter().any(|thread| !thread.is_finished()) {
            assert!(
                std::time::Instant::now() < deadline,
                "listener error fixtures did not finish"
            );
            thread::sleep(std::time::Duration::from_millis(1));
        }
        let Some(RunError::Io(error)) =
            finished_required_listener_failure(&mut threads, &mut addresses)
        else {
            panic!("the first required listener error must survive");
        };
        assert_eq!(error.to_string(), "first required");
        assert_eq!(threads.len(), 1);
        assert_eq!(addresses.len(), 1);
    }

    // WF-02
    #[test]
    fn split_rpc_listeners_start_and_join_through_node_services() -> Result<(), TestError> {
        for split in [false, true] {
            let dir = tempfile::tempdir()?;
            let mut config = isolated_config(dir.path());
            config.rpc.additional_binds.push(config.rpc.bind);
            config.rpc.public_bind = split.then_some(config.rpc.bind);
            let node = start_node(config, RuntimeInputs::default(), false)?;
            let services = node
                .services
                .as_ref()
                .ok_or(TestError::Missing("node services"))?;
            let expected = if split {
                RpcSurface::Management
            } else {
                RpcSurface::Shared
            };
            let addresses = &services.rpc_addresses;
            assert_eq!(services.rpc_threads.len(), 2 + usize::from(split));
            assert_eq!(addresses.len(), services.rpc_threads.len());
            assert_ne!(addresses[0].1, addresses[1].1);
            for (index, &(surface, address)) in addresses.iter().enumerate() {
                assert_eq!(
                    surface,
                    if index < 2 {
                        expected
                    } else {
                        RpcSurface::Public
                    }
                );
                let public = surface == RpcSurface::Public;
                for (request, status) in [
                    (
                        "OPTIONS /api/tx HTTP/1.1\r\nConnection: close\r\n\r\n",
                        if split && !public { 404 } else { 204 },
                    ),
                    (
                        "POST / HTTP/1.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        if public { 404 } else { 401 },
                    ),
                ] {
                    let mut stream = TcpStream::connect_timeout(&address, SOCKET_TIMEOUT)?;
                    stream.set_read_timeout(Some(SOCKET_TIMEOUT))?;
                    stream.set_write_timeout(Some(SOCKET_TIMEOUT))?;
                    stream.write_all(request.as_bytes())?;
                    let mut response = String::new();
                    stream.read_to_string(&mut response)?;
                    assert!(
                        response.starts_with(&format!("HTTP/1.1 {status} ")),
                        "{response}"
                    );
                }
                if !public {
                    let stream = TcpStream::connect_timeout(&address, SOCKET_TIMEOUT)?;
                    stream.set_read_timeout(Some(SOCKET_TIMEOUT))?;
                    stream.set_write_timeout(Some(SOCKET_TIMEOUT))?;
                    let response = send_verifychain(stream)?;
                    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
                }
            }
            node.shutdown_blocking()?;
        }
        Ok(())
    }

    fn verify_rpc_request(address: SocketAddr) -> Result<(), TestError> {
        use sonic_rs::JsonValueTrait;

        let stream = TcpStream::connect_timeout(&address, SOCKET_TIMEOUT)?;
        stream.set_read_timeout(Some(SOCKET_TIMEOUT))?;
        stream.set_write_timeout(Some(SOCKET_TIMEOUT))?;
        let response = send_verifychain(stream)?;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let (_, body) = response
            .split_once("\r\n\r\n")
            .ok_or(TestError::Missing("verifychain response body"))?;
        let reply: sonic_rs::Value = sonic_rs::from_str(body)?;
        assert_eq!(reply.get("id").and_then(JsonValueTrait::as_i64), Some(1));
        assert_eq!(
            reply.get("result").and_then(JsonValueTrait::as_bool),
            Some(true),
            "{body}"
        );
        Ok(())
    }

    fn ready_rpc_config(dir: &Path) -> NodeConfig {
        let mut config = isolated_config(dir);
        config.indexes.txindex = false;
        config
    }

    fn bring_rpc_node_current(node: &Node) -> Result<(), TestError> {
        use bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at_time;
        use bitcoin_rs_consensus::primitives::{Network, unix_time_secs};

        let genesis = Network::Regtest.genesis_block();
        let child =
            mined_regtest_child_at_time(genesis.block_hash(), u32::try_from(unix_time_secs())?, 1)?;
        node.state.apply_block(&BlockImage::from_local(child))?;
        assert!(node.is_ready());
        Ok(())
    }

    // EMB-01, EMB-07
    #[test]
    fn rpc_startup_requires_poll_registration_of_every_listener() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut config = isolated_config(dir.path());
        config.rpc.additional_binds.push(config.rpc.bind);
        let state = NodeState::open(config.clone(), None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        drop(state);
        let (bound, addresses) = bounded(1);
        BEFORE_RPC_START.with(|slot| {
            slot.set(Some(Box::new(move |listeners| {
                let [(first, _), (second, _)] = listeners else {
                    return Err(io::Error::other("expected two bound listeners"));
                };
                let addresses = [first.local_addr()?, second.local_addr()?];
                bound.try_send(addresses).map_err(io::Error::other)?;
                RpcServer::inject_poll_registration_failure_at(addresses[1]);
                Ok(())
            })));
        });
        let checkpoint_reached = Arc::new(AtomicBool::new(false));
        inject_before_clean_checkpoint({
            let reached = Arc::clone(&checkpoint_reached);
            move || reached.store(true, Ordering::Release)
        });
        let failed = start_node(config.clone(), RuntimeInputs::default(), false);
        BEFORE_CLEAN_CHECKPOINT.with(|slot| drop(slot.borrow_mut().take()));
        assert!(matches!(
            &failed,
            Err(RunError::Io(error)) if error.to_string().contains("injected poll registration failure")
        ));
        assert!(!checkpoint_reached.load(Ordering::Acquire));
        assert_eq!(std::fs::read(&current)?, previous);
        let [first, second] = addresses.recv_timeout(WITNESS_BOUND)?;
        assert_ne!(first, second);
        let first_rebound = std::net::TcpListener::bind(first)?;
        let second_rebound = std::net::TcpListener::bind(second)?;
        config.rpc.bind = first;
        config.rpc.additional_binds[0] = second;
        let reopened = NodeState::open(config.clone(), None)?;
        assert_eq!(
            reopened.resume_source(),
            crate::state::ResumeSource::Checkpoint
        );
        drop(reopened);
        drop((first_rebound, second_rebound));
        let node = start_node(config, RuntimeInputs::default(), false)?;
        for address in [first, second] {
            verify_rpc_request(address)?;
        }
        node.shutdown_blocking()?;
        Ok(())
    }

    // EMB-01, EMB-07, SYNC-01
    #[test]
    fn terminal_required_listener_error_wakes_node_and_preserves_cause() -> Result<(), TestError> {
        for split in [false, true] {
            let dir = tempfile::tempdir()?;
            let mut config = ready_rpc_config(dir.path());
            config.rpc.additional_binds.push(config.rpc.bind);
            config.rpc.public_bind = split.then_some(config.rpc.bind);
            let node = start_node(config, RuntimeInputs::default(), false)?;
            bring_rpc_node_current(&node)?;
            let services = node
                .services
                .as_ref()
                .ok_or(TestError::Missing("node services"))?;
            let &(surface, address) = services
                .rpc_addresses
                .get(1)
                .ok_or(TestError::Missing("second required listener"))?;
            assert_eq!(
                surface,
                if split {
                    RpcSurface::Management
                } else {
                    RpcSurface::Shared
                }
            );
            verify_rpc_request(address)?;
            let checkpoint_reached = Arc::new(AtomicBool::new(false));
            inject_before_clean_checkpoint({
                let reached = Arc::clone(&checkpoint_reached);
                move || reached.store(true, Ordering::Release)
            });
            let shutdown = node.state.shutdown_reader();
            let injected =
                RpcServer::inject_accept_failure_at(address, io::ErrorKind::InvalidInput);
            let _probe = TcpStream::connect_timeout(&address, SOCKET_TIMEOUT);
            injected.recv_timeout(WITNESS_BOUND)?;
            assert_eq!(
                shutdown.closed().recv_timeout(WITNESS_BOUND),
                Err(crossbeam_channel::RecvTimeoutError::Disconnected),
                "a terminal listener error must wake the node without an external stop"
            );
            assert!(!node.is_ready());
            let outcome = node.shutdown_blocking();
            BEFORE_CLEAN_CHECKPOINT.with(|slot| drop(slot.borrow_mut().take()));
            assert!(
                matches!(
                    &outcome,
                    Err(crate::embed::NodeError::Shutdown(cause)) if cause.contains("injected accept failure")
                ),
                "{outcome:?}"
            );
            assert!(!checkpoint_reached.load(Ordering::Acquire));
        }
        Ok(())
    }

    // EMB-01, EMB-07
    #[test]
    fn daemon_returns_required_rpc_failure_without_an_external_stop() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let config = isolated_config(dir.path());
        let state = NodeState::open(config.clone(), None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        drop(state);
        let (bound, address) = bounded(1);
        let (external_stop, stop) = bounded(1);
        let daemon = thread::Builder::new().spawn(move || {
            DAEMON_RPC_STARTED.with(|slot| slot.set(Some(bound)));
            run(config, RuntimeInputs::default().with_shutdown(stop))
        })?;
        let address = address.recv_timeout(WITNESS_BOUND)?;
        verify_rpc_request(address)?;
        let injected = RpcServer::inject_accept_failure_at(address, io::ErrorKind::InvalidInput);
        let _probe = TcpStream::connect_timeout(&address, SOCKET_TIMEOUT);
        injected.recv_timeout(WITNESS_BOUND)?;
        let outcome =
            join_with_deadline(daemon, std::time::Instant::now() + WITNESS_BOUND, "daemon");
        drop(external_stop);
        assert!(matches!(
            outcome,
            JoinOutcome::Joined(Ok(Err(RunError::Node(crate::embed::NodeError::Shutdown(cause)))))
                if cause.contains("injected accept failure")
        ));
        assert_eq!(std::fs::read(current)?, previous);
        Ok(())
    }

    // EMB-01, WF-02
    #[test]
    fn public_listener_failure_leaves_management_ready_and_serving() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut config = ready_rpc_config(dir.path());
        config.rpc.public_bind = Some(config.rpc.bind);
        let node = start_node(config, RuntimeInputs::default(), false)?;
        bring_rpc_node_current(&node)?;
        let services = node
            .services
            .as_ref()
            .ok_or(TestError::Missing("node services"))?;
        let management = services
            .rpc_address(RpcSurface::Management)
            .ok_or(TestError::Missing("management listener"))?;
        let public = services
            .rpc_address(RpcSurface::Public)
            .ok_or(TestError::Missing("public listener"))?;
        verify_rpc_request(management)?;
        let injected = RpcServer::inject_accept_failure_at(public, io::ErrorKind::InvalidInput);
        let _probe = TcpStream::connect_timeout(&public, SOCKET_TIMEOUT);
        injected.recv_timeout(WITNESS_BOUND)?;
        let worker = services
            .rpc_threads
            .last()
            .ok_or(TestError::Missing("public worker"))?;
        let deadline = std::time::Instant::now() + WITNESS_BOUND;
        while !worker.is_finished() {
            if std::time::Instant::now() >= deadline {
                return Err(TestError::Timeout("failed public listener did not exit"));
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(node.is_ready());
        assert!(!node.state.shutdown_reader().is_triggered());
        verify_rpc_request(management)?;
        node.shutdown_blocking()?;
        Ok(())
    }

    // EMB-01
    #[test]
    fn interrupted_accept_recovers_and_serves_the_next_request() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let node = start_node(isolated_config(dir.path()), RuntimeInputs::default(), false)?;
        let address = node
            .services
            .as_ref()
            .ok_or(TestError::Missing("node services"))?
            .rpc_address(RpcSurface::Shared)
            .ok_or(TestError::Missing("shared rpc listener"))?;
        verify_rpc_request(address)?;
        let injected = RpcServer::inject_accept_failure_at(address, io::ErrorKind::Interrupted);
        verify_rpc_request(address)?;
        injected.recv_timeout(WITNESS_BOUND)?;
        verify_rpc_request(address)?;
        assert!(!node.state.shutdown_reader().is_triggered());
        node.shutdown_blocking()?;
        Ok(())
    }

    // WF-02
    #[test]
    fn authenticated_logging_changes_are_confined_to_management() -> Result<(), TestError> {
        use bitcoin_rs_wire::context::LoggingError;
        use std::collections::BTreeMap;

        struct NetworkLog(AtomicBool);

        impl LoggingControl for NetworkLog {
            fn logging(
                &self,
                include: &[&str],
                exclude: &[&str],
            ) -> Result<BTreeMap<&'static str, bool>, LoggingError> {
                if let Some(&name) = include.iter().chain(exclude).find(|&&name| name != "net") {
                    return Err(LoggingError::UnknownCategory(name.to_owned()));
                }
                if !exclude.is_empty() || !include.is_empty() {
                    self.0.store(exclude.is_empty(), Ordering::SeqCst);
                }
                Ok(BTreeMap::from([("net", self.0.load(Ordering::SeqCst))]))
            }
        }

        let dir = tempfile::tempdir()?;
        let mut config = isolated_config(dir.path());
        config.rpc.public_bind = Some(config.rpc.bind);
        let logging = Arc::new(NetworkLog(AtomicBool::new(false)));
        let node = start_node_with_logging(
            config,
            RuntimeInputs::default(),
            false,
            Some(logging.clone()),
        )?;
        let services = node
            .services
            .as_ref()
            .ok_or(TestError::Missing("node services"))?;
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"logging","params":[["net"]]}"#;
        for (surface, status, enabled) in [
            (RpcSurface::Public, 404, false),
            (RpcSurface::Management, 200, true),
        ] {
            let address = services
                .rpc_address(surface)
                .ok_or(TestError::Missing("RPC listener"))?;
            let socket = TcpStream::connect_timeout(&address, SOCKET_TIMEOUT)?;
            socket.set_read_timeout(Some(SOCKET_TIMEOUT))?;
            socket.set_write_timeout(Some(SOCKET_TIMEOUT))?;
            let response = if surface == RpcSurface::Public {
                send_authenticated_without_body(socket, body)?
            } else {
                send_authenticated(socket, body)?
            };
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{response}"
            );
            assert_eq!(logging.0.load(Ordering::SeqCst), enabled);
        }
        node.shutdown_blocking()?;
        Ok(())
    }

    enum Arrival {
        Node,
        Stranger,
        Pending,
    }

    struct PendingStartupPeer {
        socket: TcpStream,
        prefix: [u8; 4],
        received: usize,
    }

    impl PendingStartupPeer {
        fn read_magic(&mut self, expected: [u8; 4]) -> Arrival {
            while self.received < self.prefix.len() {
                match self.socket.read(&mut self.prefix[self.received..]) {
                    Ok(0) => return Arrival::Stranger,
                    Ok(count) => {
                        self.received += count;
                        if self.prefix[..self.received] != expected[..self.received] {
                            return Arrival::Stranger;
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        return Arrival::Pending;
                    }
                    Err(_) => return Arrival::Stranger,
                }
            }
            Arrival::Node
        }
    }

    struct StartupPeerStream {
        socket: TcpStream,
        prefix: Cursor<[u8; 4]>,
    }

    impl Read for StartupPeerStream {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = self.prefix.read(buffer)?;
            if count == 0 && !buffer.is_empty() {
                self.socket.read(buffer)
            } else {
                Ok(count)
            }
        }
    }

    impl Write for StartupPeerStream {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.socket.write(buffer)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.socket.flush()
        }
    }

    fn accept_node_peer(
        listener: &std::net::TcpListener,
        magic: bitcoin::p2p::Magic,
        lease: &bitcoin_rs_p2p::PeerLease,
        deadline: std::time::Instant,
    ) -> Result<bitcoin_rs_p2p::Peer<StartupPeerStream>, TestError> {
        let mut pending = Vec::new();
        let expected = magic.to_bytes();
        'accepting: while std::time::Instant::now() < deadline {
            let accepted = match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(true)?;
                    pending.push(PendingStartupPeer {
                        socket,
                        prefix: [0; 4],
                        received: 0,
                    });
                    true
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => false,
                Err(error) => return Err(error.into()),
            };
            let mut index = 0;
            while let Some(candidate) = pending.get_mut(index) {
                if std::time::Instant::now() >= deadline {
                    break 'accepting;
                }
                match candidate.read_magic(expected) {
                    Arrival::Stranger => drop(pending.remove(index)),
                    Arrival::Pending => index += 1,
                    Arrival::Node => {
                        if std::time::Instant::now() >= deadline {
                            break 'accepting;
                        }
                        let PendingStartupPeer { socket, prefix, .. } = pending.remove(index);
                        socket.set_nonblocking(false)?;
                        socket.set_read_timeout(Some(WITNESS_BOUND))?;
                        socket.set_write_timeout(Some(WITNESS_BOUND))?;
                        let stream = StartupPeerStream {
                            socket,
                            prefix: Cursor::new(prefix),
                        };
                        let mut peer = bitcoin_rs_p2p::Peer::new(stream, magic);
                        bitcoin_rs_p2p::handshake::run_inbound_handshake(
                            &mut peer,
                            1,
                            0,
                            bitcoin::p2p::ServiceFlags::NETWORK
                                | bitcoin::p2p::ServiceFlags::WITNESS,
                            bitcoin_rs_consensus::primitives::USER_AGENT,
                            lease,
                            std::time::Instant::now() + WITNESS_BOUND,
                        )?;
                        return Ok(peer);
                    }
                }
            }
            if !accepted {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
        }
        Err(TestError::Timeout("startup outbound peer"))
    }

    const STRANGER_REQUEST: &[u8] =
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";

    fn dial(address: SocketAddr, bytes: &[u8]) -> Result<TcpStream, TestError> {
        let mut stream = TcpStream::connect(address)?;
        stream.write_all(bytes)?;
        Ok(stream)
    }

    fn handshake_frames(
        magic: bitcoin::p2p::Magic,
        user_agent: &str,
        protocol_version: Option<u32>,
    ) -> Result<Vec<u8>, TestError> {
        use bitcoin_rs_p2p::wire::write_message;
        use bitcoin_rs_p2p::{Message, PeerRole};

        let mut version = bitcoin_rs_p2p::handshake::version_message(
            7,
            0,
            PeerRole::FullRelay,
            bitcoin::p2p::ServiceFlags::NETWORK | bitcoin::p2p::ServiceFlags::WITNESS,
            user_agent,
        );
        if let Some(protocol_version) = protocol_version {
            version.version = protocol_version;
        }
        let mut frames = Vec::new();
        write_message(&mut frames, magic, &Message::Version(version))?;
        write_message(&mut frames, magic, &Message::Verack)?;
        Ok(frames)
    }

    fn loopback_listener() -> Result<std::net::TcpListener, TestError> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        Ok(listener)
    }

    fn accept_regtest_peer(
        listener: &std::net::TcpListener,
        window: Duration,
    ) -> Result<bitcoin_rs_p2p::Peer<StartupPeerStream>, TestError> {
        let (outbound, _outbound_rx) = bitcoin_rs_p2p::test_support::message_channel();
        let lease = bitcoin_rs_p2p::PeerLease::new_inbound(outbound);
        accept_node_peer(
            listener,
            bitcoin::p2p::Magic::REGTEST,
            &lease,
            std::time::Instant::now() + window,
        )
    }

    // P2P-01
    #[test]
    fn blocksonly_controls_the_local_relay_bit_on_the_wire_and_in_rpc() -> Result<(), TestError> {
        for blocksonly in [false, true] {
            let dir = tempfile::tempdir()?;
            let listener = loopback_listener()?;
            let mut config = isolated_config(dir.path());
            config.p2p.connect = vec![listener.local_addr()?.to_string()];
            config.p2p.dns_seeds_enabled = false;
            config.p2p.v2_transport = false;
            config.p2p.blocksonly = blocksonly;
            let node = start_node(config, RuntimeInputs::default(), false)?;
            let peer = accept_regtest_peer(&listener, WITNESS_BOUND)?;
            assert_eq!(
                peer.remote_version.as_ref().map(|version| version.relay),
                Some(!blocksonly)
            );
            let info = bitcoin_rs_wire::Handler::new(Arc::clone(&node.context))
                .dispatch("getnetworkinfo", &sonic_rs::json!([]))?;
            assert_eq!(info["localrelay"], sonic_rs::json!(!blocksonly));
            drop(peer);
            node.shutdown_blocking()?;
        }
        Ok(())
    }

    #[test]
    fn startup_peer_accept_returns_the_peer_that_speaks_the_network_magic() -> Result<(), TestError>
    {
        let listener = loopback_listener()?;
        let address = listener.local_addr()?;
        let _strangers = [
            dial(address, b"GET / HTTP/1.0\r\n\r\n")?,
            dial(address, b"")?,
            dial(address, STRANGER_REQUEST)?,
        ];
        drop(dial(address, b"")?);
        let frames = handshake_frames(bitcoin::p2p::Magic::REGTEST, "/network-peer:1/", None)?;
        let _node = dial(address, &frames)?;

        let peer = accept_regtest_peer(&listener, WITNESS_BOUND)?;

        assert_eq!(
            peer.remote_version
                .as_ref()
                .map(|version| version.user_agent.as_str()),
            Some("/network-peer:1/")
        );
        Ok(())
    }

    #[test]
    fn startup_peer_accept_returns_the_handshake_failure_of_the_network_peer()
    -> Result<(), TestError> {
        let magic = bitcoin::p2p::Magic::REGTEST;
        let listener = loopback_listener()?;
        let address = listener.local_addr()?;
        let mut obsolete = dial(
            address,
            &handshake_frames(magic, "/obsolete-peer:1/", Some(31_799))?,
        )?;
        obsolete.set_read_timeout(Some(WITNESS_BOUND))?;
        let redial_frames = handshake_frames(magic, "/network-peer:1/", None)?;
        let redial = BoundedThread::spawn("redial after the failed handshake", move || {
            let _ = obsolete.read_to_end(&mut Vec::new());
            dial(address, &redial_frames)
        })?;

        let error = accept_regtest_peer(&listener, WITNESS_BOUND).err().ok_or(
            TestError::UnexpectedSuccess(
                "a peer below the minimum protocol version completed the handshake",
            ),
        )?;

        assert!(
            matches!(
                error,
                TestError::Peer(bitcoin_rs_p2p::PeerError::ObsoleteVersion(31_799))
            ),
            "{error}"
        );
        drop(redial.finish()??);
        Ok(())
    }

    #[test]
    fn startup_peer_accept_times_out_when_only_strangers_connect() -> Result<(), TestError> {
        let listener = loopback_listener()?;
        let _stranger = dial(listener.local_addr()?, STRANGER_REQUEST)?;

        let error = accept_regtest_peer(&listener, Duration::from_millis(200))
            .err()
            .ok_or(TestError::UnexpectedSuccess(
                "a stranger completed the handshake",
            ))?;

        assert!(matches!(error, TestError::Timeout(_)), "{error}");
        Ok(())
    }

    #[test]
    fn startup_peer_accept_does_not_select_a_peer_after_the_deadline() -> Result<(), TestError> {
        let listener = loopback_listener()?;
        let magic = bitcoin::p2p::Magic::REGTEST;
        let (outbound, _outbound_rx) = bitcoin_rs_p2p::test_support::message_channel();
        let lease = bitcoin_rs_p2p::PeerLease::new_inbound(outbound);
        let deadline = std::time::Instant::now();
        let frames = handshake_frames(magic, "/late-peer:1/", None)?;
        let _late = dial(listener.local_addr()?, &frames)?;

        assert!(matches!(
            accept_node_peer(&listener, magic, &lease, deadline),
            Err(TestError::Timeout(_))
        ));
        Ok(())
    }

    #[test]
    fn startup_peer_accept_drops_a_closed_partial_magic_before_selecting_a_peer()
    -> Result<(), TestError> {
        let listener = loopback_listener()?;
        let address = listener.local_addr()?;
        let magic = bitcoin::p2p::Magic::REGTEST;
        let mut partial = dial(address, &magic.to_bytes()[..1])?;
        partial.shutdown(Shutdown::Write)?;
        partial.set_read_timeout(Some(WITNESS_BOUND))?;
        let node = BoundedThread::spawn("dial after the partial connection closes", move || {
            assert_eq!(partial.read(&mut [0])?, 0);
            let frames = handshake_frames(magic, "/network-peer:1/", None)?;
            dial(address, &frames)
        })?;

        let peer = accept_regtest_peer(&listener, WITNESS_BOUND);
        drop(node.finish()??);
        peer?;
        Ok(())
    }

    // BUD-02, P2P-01
    #[test]
    fn startup_shares_recent_block_serving_and_ingress_memory() -> Result<(), TestError> {
        use bitcoin::hashes::Hash;
        use bitcoin::p2p::message_blockdata::Inventory;
        use bitcoin_rs_chain::chain::regtest_fixture;
        use bitcoin_rs_consensus::primitives::{Amount, Network, Script, TxOut, unix_time_secs};
        use bitcoin_rs_p2p::test_support::message_channel;
        use bitcoin_rs_p2p::wire::{read_message, write_message};
        use bitcoin_rs_p2p::{Message, Peer, PeerLease};
        use bitcoin_rs_storage::budget::BudgetOwner;

        fn read_reply(
            peer: &mut Peer<StartupPeerStream>,
            accept: impl Fn(&Message) -> bool,
        ) -> Result<Message, TestError> {
            let deadline = std::time::Instant::now() + WITNESS_BOUND;
            loop {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(TestError::Timeout("startup peer reply"));
                }
                peer.stream.socket.set_read_timeout(Some(remaining))?;
                let (message, _) = read_message(&mut peer.stream, peer.magic)?;
                if accept(&message) {
                    return Ok(message);
                }
                match message {
                    Message::Ping(nonce) => {
                        peer.send(&Message::Pong(nonce))?;
                    }
                    Message::GetHeaders(_) => {
                        peer.send(&Message::Headers(Vec::new()))?;
                    }
                    Message::GetData(items) => {
                        peer.send(&Message::NotFound(items))?;
                    }
                    _ => {}
                }
            }
        }

        let dir = tempfile::tempdir()?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let mut config = isolated_config(dir.path());
        config.p2p.connect = vec![listener.local_addr()?.to_string()];
        config.p2p.dns_seeds_enabled = false;
        config.p2p.v2_transport = false;
        let magic = bitcoin::p2p::Magic::from_bytes(config.p2p.magic);
        let node = start_node(config, RuntimeInputs::default(), false)?;
        let deadline = std::time::Instant::now() + WITNESS_BOUND;
        let (outbound, _outbound_rx) = message_channel();
        let lease = PeerLease::new_inbound(outbound);
        let mut peer = accept_node_peer(&listener, magic, &lease, deadline)?;

        let now = u32::try_from(unix_time_secs())?;
        let first = BlockImage::from_local(regtest_fixture::mined_regtest_child_at_time(
            Network::Regtest.genesis_block().block_hash(),
            now,
            1,
        )?);
        node.state.apply_block(&first)?;
        assert!(
            !node
                .state
                .chainstate()
                .ibd_latch()
                .is_active(u64::from(now), Network::Regtest,)
        );
        let budget = node.state.budget();
        assert_eq!(budget.charged_bytes(BudgetOwner::StagedImages), 0);
        let second = BlockImage::from_local(regtest_fixture::mined_regtest_child_at_time(
            first.block_hash(),
            now + 1,
            2,
        )?);
        node.state.apply_block(&second)?;
        let second_charge = budget.charged_bytes(BudgetOwner::StagedImages);
        assert!(second_charge >= u64::try_from(second.retained_heap_bytes())?);
        let second_tx = second.tx(0).materialize();
        let second_item =
            Inventory::Transaction(bitcoin::Txid::from_byte_array(*second_tx.txid().as_bytes()));
        assert!(node.state.mempool_gateway().read().is_empty());
        peer.send(&Message::GetData(vec![second_item]))?;
        assert_eq!(
            read_reply(&mut peer, |message| matches!(
                message,
                Message::Tx(_) | Message::NotFound(_)
            ))?,
            Message::Tx(second_tx)
        );

        let mut third =
            regtest_fixture::mined_regtest_child_at_time(second.block_hash(), now + 2, 3)?;
        third.txs[0].outputs.extend((0..16).map(|_| TxOut {
            value: Amount::from_sat(0),
            script_pubkey: Script::new(),
        }));
        third.header.merkle_root = regtest_fixture::merkle_root(&third.txs)
            .ok_or(TestError::Missing("startup block merkle root"))?;
        third.header.nonce = 0;
        regtest_fixture::mine_block_to_declared_target(&mut third)?;
        let third = BlockImage::from_local(third);
        let heap_growth = third
            .retained_heap_bytes()
            .checked_sub(second.retained_heap_bytes())
            .ok_or(TestError::ExpectationFailed("larger retained block layout"))?;
        assert!(heap_growth > 0);
        node.state.apply_block(&third)?;
        let third_charge = budget.charged_bytes(BudgetOwner::StagedImages);
        assert_eq!(third_charge, second_charge + u64::try_from(heap_growth)?);
        let third_tx = third.tx(0).materialize();
        let third_item =
            Inventory::Transaction(bitcoin::Txid::from_byte_array(*third_tx.txid().as_bytes()));
        peer.send(&Message::GetData(vec![third_item]))?;
        assert_eq!(
            read_reply(&mut peer, |message| matches!(
                message,
                Message::Tx(_) | Message::NotFound(_)
            ))?,
            Message::Tx(third_tx)
        );
        peer.send(&Message::GetData(vec![second_item]))?;
        assert_eq!(
            read_reply(&mut peer, |message| matches!(
                message,
                Message::Tx(_) | Message::NotFound(_)
            ))?,
            Message::NotFound(vec![second_item])
        );
        assert!(node.state.mempool_gateway().read().is_empty());

        let mut frame = Vec::new();
        write_message(
            &mut frame,
            magic,
            &Message::BlockBytes(third.bytes().clone()),
        )?;
        let split = frame.len() - 1;
        peer.stream.write_all(&frame[..split])?;
        let partial_body = u64::try_from(third.bytes().len() - 1)?;
        let deadline = std::time::Instant::now() + WITNESS_BOUND;
        while budget.charged_bytes(BudgetOwner::PeerReceive) < partial_body {
            if std::time::Instant::now() >= deadline {
                return Err(TestError::Timeout("partial frame charged to node ingress"));
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            budget.charged_bytes(BudgetOwner::StagedImages),
            third_charge
        );
        peer.stream.write_all(&frame[split..])?;
        peer.send(&Message::Ping(0x0053_5441_5254_5550))?;
        assert_eq!(
            read_reply(&mut peer, |message| matches!(
                message,
                Message::Pong(0x0053_5441_5254_5550)
            ))?,
            Message::Pong(0x0053_5441_5254_5550)
        );
        let deadline = std::time::Instant::now() + WITNESS_BOUND;
        while budget.charged_bytes(BudgetOwner::PeerReceive) != 0
            || budget.charged_bytes(BudgetOwner::StagedImages) != third_charge
        {
            if std::time::Instant::now() >= deadline {
                return Err(TestError::Timeout("completed duplicate frame released"));
            }
            thread::sleep(Duration::from_millis(10));
        }
        peer.stream.socket.shutdown(Shutdown::Both)?;
        drop(peer);
        drop(lease);
        node.shutdown_blocking()?;
        assert_eq!(budget.charged_bytes(BudgetOwner::PeerReceive), 0);
        assert_eq!(budget.charged_bytes(BudgetOwner::StagedImages), 0);
        Ok(())
    }

    #[test]
    fn later_rpc_bind_failure_releases_earlier_sockets_and_node_state() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut config = isolated_config(dir.path());
        let occupied = loopback_listener()?;
        let first = loopback_listener()?;
        config.rpc.bind = first.local_addr()?;
        config.rpc.additional_binds.push(occupied.local_addr()?);
        drop(first);
        let result = start_node(config.clone(), RuntimeInputs::default(), false);
        let Err(RunError::RpcBind { address, source }) = result else {
            return Err(TestError::ExpectationFailed(
                "expected a management bind failure",
            ));
        };
        assert_eq!(address, occupied.local_addr()?);
        assert_eq!(source.kind(), io::ErrorKind::AddrInUse);
        let _rebound = std::net::TcpListener::bind(config.rpc.bind)?;
        let _reopened = NodeState::open(config, None)?;
        Ok(())
    }

    #[test]
    fn public_bind_failure_rolls_back_management_binding_and_node_state() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut config = isolated_config(dir.path());
        let public = std::net::TcpListener::bind("127.0.0.1:0")?;
        let public_address = public.local_addr()?;
        config.rpc.bind = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        config.rpc.public_bind = Some(public_address);
        let error = match start_node(config.clone(), RuntimeInputs::default(), false) {
            Ok(_) => {
                return Err(TestError::UnexpectedSuccess(
                    "occupied public bind succeeded",
                ));
            }
            Err(error) => error,
        };
        assert_eq!(
            error.to_string(),
            format!("failed to bind public HTTP listener at {public_address}")
        );
        let RunError::PublicRpcBind { source, .. } = &error else {
            panic!("expected RunError::PublicRpcBind, got: {error:?}");
        };
        assert_eq!(source.kind(), std::io::ErrorKind::AddrInUse);
        let _reopened = NodeState::open(config, None)?;
        Ok(())
    }

    #[test]
    fn embedded_startup_respects_disabled_snapshot_and_logging_controls() -> Result<(), TestError> {
        use bitcoin_rs_wire::{Handler, RpcError};

        let dir = tempfile::tempdir()?;
        let path = dir.path().join(bitcoin_rs_mempool::snapshot::FILE_NAME);
        let mut config = isolated_config(dir.path());
        config.persist_mempool = false;
        let node = start_node(config, RuntimeInputs::default(), false)?;
        std::fs::write(&path, b"preserve me")?;
        let rpc = Handler::new(Arc::clone(&node.context));
        for method in ["savemempool", "importmempool", "logging"] {
            assert!(matches!(
                rpc.dispatch(method, &sonic_rs::json!([])),
                Err(RpcError::MethodDisabled(_))
            ));
        }
        drop(rpc);
        node.shutdown_blocking()?;
        assert_eq!(std::fs::read_to_string(path)?, "preserve me");
        Ok(())
    }

    #[test]
    fn live_import_keeps_current_priorities_and_the_saved_snapshot() -> Result<(), TestError> {
        use bitcoin_rs_consensus::primitives::Txid;
        use bitcoin_rs_wire::{Handler, RpcError};
        use sonic_rs::json;

        let dir = tempfile::tempdir()?;
        let config = isolated_config(dir.path());
        let txid = Txid(Hash256::from_le_bytes(&[7; 32]));
        {
            let node = start_node(config.clone(), RuntimeInputs::default(), false)?;
            let rpc = Handler::new(Arc::clone(&node.context));
            let gateway = node.state.mempool_gateway();
            assert!(matches!(
                rpc.dispatch("importmempool", &json!([])),
                Err(RpcError::NotFound(_))
            ));
            gateway.prioritise(txid, 25)?;
            rpc.dispatch("savemempool", &json!([]))?;
            gateway.prioritise(txid, 10)?;
            let report = rpc.dispatch("importmempool", &json!([]))?;
            assert_eq!(report["imported"], json!(0));
            assert_eq!(gateway.prioritised_transactions()[0].fee_delta, 35);
            node.state.request_shutdown();
            for method in ["savemempool", "importmempool"] {
                assert!(matches!(
                    rpc.dispatch(method, &json!([])),
                    Err(RpcError::Misc(_))
                ));
            }
        }
        let reopened = NodeState::open(config, None)?;
        let priorities = reopened.mempool_gateway().prioritised_transactions();
        assert_eq!(priorities[0].txid, txid);
        assert_eq!(priorities[0].fee_delta, 25);
        Ok(())
    }

    #[test]
    fn timed_out_snapshot_worker_cannot_overwrite_the_next_runs_snapshot() -> Result<(), TestError>
    {
        use bitcoin_rs_consensus::primitives::{Hash256, Network, Txid};
        use bitcoin_rs_mempool::{Mempool, MempoolGateway, MempoolLimits, snapshot};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir()?;
        let gateway = Arc::new(MempoolGateway::new(
            Arc::new(parking_lot::RwLock::new(Mempool::new(
                MempoolLimits::default(),
            ))),
            None,
            ValidationEngine::Native,
            None,
        ));
        let (ready_tx, ready_rx) = crossbeam_channel::bounded(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded(1);
        let (result_tx, result_rx) = crossbeam_channel::bounded(1);
        let worker_gateway = Arc::clone(&gateway);
        let path = dir.path().to_path_buf();
        let worker = std::thread::spawn(move || {
            let staged = snapshot::prepare(
                &path,
                &worker_gateway,
                Network::Regtest,
                snapshot::DEFAULT_MAX_BYTES,
                Instant::now() + Duration::from_secs(10),
            );
            let _ = ready_tx.send(staged.is_ok());
            let _ = release_rx.recv();
            let _ = result_tx.send(staged);
        });
        let prepared = ready_rx.recv_timeout(Duration::from_secs(10))?;
        publish_mempool_snapshot(result_rx, Instant::now() + Duration::from_millis(2));
        gateway.prioritise(Txid(Hash256::from_le_bytes(&[7; 32])), 50)?;
        snapshot::save(
            dir.path(),
            &gateway,
            Network::Regtest,
            snapshot::DEFAULT_MAX_BYTES,
            Instant::now() + Duration::from_secs(10),
        )?;
        let file = dir.path().join("mempool-snapshot.dat");
        let newer = std::fs::read(&file)?;
        let _ = release_tx.send(());
        worker.join().map_err(|_| TestError::ThreadPanicked)?;
        assert!(
            prepared,
            "the delayed worker must hold a valid old snapshot"
        );
        assert_eq!(std::fs::read(&file)?, newer);
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn rpc_network_handles_borrow_p2p_service_state() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let state = NodeState::open(isolated_config(dir.path()), None)?;
        let p2p = state.p2p();
        let handles = rpc_network_handles(&state);

        assert!(Arc::ptr_eq(&handles.peer_table, &p2p.table()));
        assert!(Arc::ptr_eq(&handles.p2p, &p2p));
        assert_eq!(handles.local_services, p2p.local_services().to_u64());
        Ok(())
    }

    #[test]
    fn reconsiderblock_restores_header_eligibility_after_restart() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let config = isolated_config(dir.path());
        let state = NodeState::open(config.clone(), None)?;
        let genesis = BlockImage::from_local(crate::Network::Regtest.genesis_block());
        let child = BlockImage::from_local(
            bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at(
                genesis.block_hash(),
                1,
            )?,
        );
        state.apply_block(&genesis)?;
        state.apply_block(&child)?;
        state.publish_checkpoint()?;
        let control = RpcChainControl {
            handles: state.chainstate(),
            followers: state.chain_followers(),
            sync: state.sync(),
            snapshots: Arc::clone(&state.snapshots),
        };
        control
            .invalidate_block(child.block_hash().0)
            .map_err(|error| TestError::message(error.to_string()))?;
        drop(control);
        drop(state);
        let state = NodeState::open(config, None)?;
        let control = RpcChainControl {
            handles: state.chainstate(),
            followers: state.chain_followers(),
            sync: state.sync(),
            snapshots: Arc::clone(&state.snapshots),
        };
        let mut context = bitcoin_rs_wire::context::Context::default();
        context.chain.chain_control = Some(Arc::new(control));
        let handler = bitcoin_rs_wire::handlers::Handler::new(Arc::new(context));
        let params = sonic_rs::json!([child.block_hash().to_string()]);
        assert_eq!(
            handler
                .dispatch("reconsiderblock", &params)
                .map_err(|error| TestError::message(error.to_string()))?,
            sonic_rs::Value::new_null()
        );
        state
            .chainstate()
            .admit_headers(&[child.header()])
            .map_err(|error| TestError::message(error.to_string()))?;
        if state
            .chainstate()
            .applied_tip_snapshot()
            .is_none_or(|tip| tip.hash != child.block_hash().0)
        {
            state.apply_block(&child)?;
        }
        assert_eq!(
            state
                .chainstate()
                .applied_tip_snapshot()
                .map(|tip| tip.hash),
            Some(child.block_hash().0)
        );
        Ok(())
    }

    #[test]
    fn verifychain_arguments_select_the_check_core_asks_for() {
        for (check_level, level) in [
            (0, CheckLevel::ReadBodies),
            (1, CheckLevel::CheckBodies),
            (2, CheckLevel::CheckUndo),
            (3, CheckLevel::CheckUndo),
            (4, CheckLevel::CheckUndo),
        ] {
            let request = verify_request(check_level, 6);
            assert_eq!(request.level, level, "level {check_level}");
            assert_eq!(request.depth, NonZeroU32::new(6), "level {check_level}");
            assert!(
                request.cancellation.is_none(),
                "the latch travels with the call, not the mapping"
            );
        }
        assert_eq!(
            verify_request(3, 0).depth,
            None,
            "zero blocks is the whole chain"
        );
    }

    #[test]
    fn verify_chain_accepts_an_intact_applied_chain_at_every_level_and_depth()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let state = NodeState::open(isolated_config(dir.path()), None)?;
        let genesis = BlockImage::from_local(
            bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
        );
        state.apply_block(&genesis)?;
        let mut previous = genesis.block_hash();
        for height in 1..=3 {
            let block = BlockImage::from_local(
                bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at(previous, height)?,
            );
            state.apply_block(&block)?;
            previous = block.block_hash();
        }
        let control = RpcChainControl {
            handles: state.chainstate(),
            followers: state.chain_followers(),
            sync: state.sync(),
            snapshots: Arc::clone(&state.snapshots),
        };
        let cancellation = bitcoin_rs_consensus::latch::LatchReader::fixture_never();
        for check_level in 0..=4 {
            for nblocks in [0, 2, 100] {
                assert!(
                    matches!(
                        control.verify_chain(check_level, nblocks, &cancellation),
                        Ok(true)
                    ),
                    "level {check_level}, {nblocks} blocks"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn verify_chain_over_applied_genesis_is_answered_by_the_real_verifier() -> Result<(), TestError>
    {
        use bitcoin_rs_wire::context::ChainControlError;

        let dir = tempfile::tempdir()?;
        let state = NodeState::open(isolated_config(dir.path()), None)?;
        state.apply_block(&BlockImage::from_local(
            bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
        ))?;
        assert_eq!(
            state
                .chainstate()
                .applied_tip_snapshot()
                .map(|tip| tip.height),
            Some(0),
            "the fixture must apply genesis and nothing above it"
        );
        let control = RpcChainControl {
            handles: state.chainstate(),
            followers: state.chain_followers(),
            sync: state.sync(),
            snapshots: Arc::clone(&state.snapshots),
        };
        let live = bitcoin_rs_consensus::latch::LatchReader::fixture_never();
        for check_level in 0..=4 {
            for nblocks in [0, 1, 6] {
                assert!(
                    matches!(control.verify_chain(check_level, nblocks, &live), Ok(true)),
                    "level {check_level}, {nblocks} blocks"
                );
            }
        }
        state.chainstate().fail_closed_for_recovery();
        assert!(matches!(
            control.verify_chain(3, 6, &live),
            Err(ChainControlError::Unavailable)
        ));
        Ok(())
    }

    #[test]
    fn verify_chain_reports_cancellation_and_recovery_closure() -> Result<(), TestError> {
        use bitcoin_rs_wire::context::ChainControlError;

        let dir = tempfile::tempdir()?;
        let state = NodeState::open(isolated_config(dir.path()), None)?;
        let control = RpcChainControl {
            handles: state.chainstate(),
            followers: state.chain_followers(),
            sync: state.sync(),
            snapshots: Arc::clone(&state.snapshots),
        };
        let live = bitcoin_rs_consensus::latch::LatchReader::fixture_never();
        assert!(
            matches!(control.verify_chain(3, 6, &live), Ok(true)),
            "an open chain must verify"
        );
        let fired = {
            let trigger = bitcoin_rs_consensus::latch::LatchWriter::new();
            trigger.trigger();
            trigger.reader()
        };
        assert!(
            matches!(
                control.verify_chain(3, 6, &fired),
                Err(ChainControlError::Interrupted)
            ),
            "a cancelled request must interrupt, not fail as damage"
        );
        state.chainstate().fail_closed_for_recovery();
        assert!(
            matches!(
                control.verify_chain(3, 6, &live),
                Err(ChainControlError::Unavailable)
            ),
            "a closed chain must be unavailable, not verified"
        );
        Ok(())
    }

    fn seed_checkpoint(state: &NodeState) -> Result<(PathBuf, Vec<u8>), TestError> {
        state.apply_block(&BlockImage::from_local(
            bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
        ))?;
        let _ = state.publish_checkpoint()?;
        let current = state
            .data_dir()
            .join("chainstate-checkpoints")
            .join("CURRENT");
        let previous = std::fs::read(&current)?;
        Ok((current, previous))
    }

    struct RestoreCheckpointRoot {
        root: PathBuf,
        displaced: PathBuf,
    }

    impl Drop for RestoreCheckpointRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.root);
            let _ = std::fs::rename(&self.displaced, &self.root);
        }
    }

    #[test]
    fn disabled_zmq_still_seals_the_observer_slot() {
        let pool = Arc::new(parking_lot::RwLock::new(bitcoin_rs_mempool::Mempool::new(
            bitcoin_rs_mempool::MempoolLimits::default(),
        )));
        let observer: Arc<dyn bitcoin_rs_mempool::MempoolObserver> =
            Arc::new(bitcoin_rs_mempool::CompositeObserver::new());
        let gateway = Arc::new(bitcoin_rs_mempool::MempoolGateway::new(
            pool,
            Some((observer, bitcoin_rs_mempool::BodyInterest::Metadata)),
            ValidationEngine::Native,
            None,
        ));
        assert!(
            gateway.has_observer(),
            "startup must seal the observer slot even without a ZMQ endpoint"
        );
    }

    #[test]
    fn clean_shutdown_publishes_checkpoint_and_returns_success() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-success"));
        let state = NodeState::open(config.clone(), None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        drop(state);

        let (shutdown_tx, shutdown_rx) = crossbeam_channel::bounded(1);
        let _ = shutdown_tx.send(());
        run(
            config.clone(),
            RuntimeInputs::default().with_shutdown(shutdown_rx),
        )?;
        assert_ne!(std::fs::read(current)?, previous);
        let resumed = NodeState::open(config, None)?;
        assert_eq!(
            resumed.resume_source(),
            crate::state::ResumeSource::Checkpoint
        );
        Ok(())
    }

    #[test]
    fn shutdown_checkpoint_io_failure_is_returned_and_preserves_current() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let mut config = isolated_config(&temp.path().join("node-checkpoint-failure"));
        config.p2p.connect = vec!["127.0.0.1:1".to_owned()];
        let state = NodeState::open(config.clone(), None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        drop(state);

        let checkpoint_root = current
            .parent()
            .ok_or(TestError::Missing("checkpoint parent directory"))?
            .to_path_buf();
        let displaced = checkpoint_root.with_extension("checkpoint-failure-backup");
        let restore = RestoreCheckpointRoot {
            root: checkpoint_root.clone(),
            displaced: displaced.clone(),
        };
        let injected = Arc::new(AtomicBool::new(false));
        inject_before_clean_checkpoint({
            let displaced = displaced.clone();
            let injected = Arc::clone(&injected);
            move || {
                injected.store(true, Ordering::Release);
                std::fs::rename(&checkpoint_root, &displaced)
                    .unwrap_or_else(|error| panic!("move checkpoint root aside: {error}"));
                std::fs::write(&checkpoint_root, b"not a directory")
                    .unwrap_or_else(|error| panic!("replace checkpoint root with file: {error}"));
            }
        });

        let (shutdown_tx, shutdown_rx) = crossbeam_channel::bounded(1);
        shutdown_tx
            .send(())
            .map_err(|_| TestError::ExpectationFailed("shutdown receiver is live"))?;
        let result = run(config, RuntimeInputs::default().with_shutdown(shutdown_rx));

        assert!(result.is_err());
        assert!(
            injected.load(Ordering::Acquire),
            "clean-checkpoint failure hook was not reached; run failed earlier: {result:?}"
        );
        assert_eq!(std::fs::read(displaced.join("CURRENT"))?, previous);
        assert!(
            bootstrap_drain_was_reached(),
            "checkpoint errors must not bypass the bootstrap-worker join"
        );
        drop(restore);
        Ok(())
    }

    // EMB-01
    #[test]
    fn teardown_join_failure_completes_cleanup_and_suppresses_checkpoint() -> Result<(), TestError>
    {
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-join-failure"));
        let mut state = NodeState::open(config.clone(), None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let panicker = std::thread::Builder::new()
            .name("bitcoin-rs-outbound-drain".to_owned())
            .spawn(|| panic!("injected worker panic"))?;
        let mut services = NodeServices::default();
        state.p2p().test_install_outbound_worker(panicker);

        assert!(
            services
                .teardown(Some(&mut state), TeardownMode::CleanShutdown)
                .is_err()
        );
        assert_eq!(shutdown::take_shutdown_stages_reached(), 1);
        assert_eq!(std::fs::read(current)?, previous);
        drop(services);
        drop(state);

        let resumed = NodeState::open(config, None)?;
        assert_eq!(
            resumed.resume_source(),
            crate::state::ResumeSource::Checkpoint
        );
        Ok(())
    }

    fn open_at_genesis(config: &NodeConfig) -> Result<NodeState, TestError> {
        let state = NodeState::open(config.clone(), None)?;
        state.apply_block(&BlockImage::from_local(
            bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
        ))?;
        Ok(state)
    }

    fn reopen(mut state: NodeState, config: &NodeConfig) -> Result<NodeState, TestError> {
        NodeServices::default().teardown(Some(&mut state), TeardownMode::CleanShutdown)?;
        drop(state);
        Ok(NodeState::open(config.clone(), None)?)
    }

    fn state_of(state: &NodeState) -> bitcoin_rs_chain::quarantine::QuarantineState {
        (*state.chainstate().consensus_quarantine_reader().state()).clone()
    }

    fn production_rpc(state: &NodeState) -> Result<bitcoin_rs_wire::Handler, TestError> {
        let mining_control: Arc<dyn bitcoin_rs_wire::mining::MiningControl> =
            Arc::new(crate::MiningCoordinator::new(
                state.mempool_reader(),
                state.chainstate(),
                state.mining_block_memory(),
                state.stable_read(),
                state.chain_followers(),
                vec![0x51],
                bitcoin_rs_wire::mining::CoinbaseReserve::default(),
            ));
        let handles = super::rpc_context_handles(
            state,
            &mining_control,
            state.block_body_source()?,
            bitcoin_rs_wire::context::PoolHandles::default(),
        );
        Ok(bitcoin_rs_wire::Handler::new(Arc::new(
            bitcoin_rs_wire::context::Context::from_handles(handles),
        )))
    }

    fn call(
        rpc: &bitcoin_rs_wire::Handler,
        method: &str,
        params: &sonic_rs::Value,
    ) -> Result<sonic_rs::Value, bitcoin_rs_wire::RpcError> {
        rpc.dispatch(method, params)
    }

    // API-02
    #[test]
    fn getblock_answers_core_pruned_data_error_for_a_pruned_body() -> Result<(), TestError> {
        use bitcoin_rs_wire::RpcError;
        use sonic_rs::json;

        let dir = tempfile::tempdir()?;
        let mut config = isolated_config(dir.path());
        config.storage.prune_target_mb = 550;
        let state = NodeState::open(config, None)?;
        let genesis = BlockImage::from_local(
            bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
        );
        state.apply_block(&genesis)?;
        let mut previous = genesis.block_hash();
        let margin = bitcoin_rs_consensus::primitives::chain_constants::CORE_REORG_SAFETY_MARGIN;
        let mut pruned = None;
        for height in 1..=margin + 2 {
            let block = BlockImage::from_local(
                bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at(previous, height)?,
            );
            state.apply_block(&block)?;
            previous = block.block_hash();
            if height == 1 {
                pruned = Some(previous);
            }
        }
        let pruned = pruned.ok_or(TestError::Missing("height 1 block hash"))?;
        state.publish_checkpoint()?;
        let rpc = production_rpc(&state)?;
        call(&rpc, "pruneblockchain", &json!([2]))?;
        for verbosity in [0, 1, 2] {
            let error = call(&rpc, "getblock", &json!([pruned.to_string(), verbosity]))
                .err()
                .ok_or(TestError::ExpectationFailed(
                    "getblock served a pruned body",
                ))?;
            assert!(
                matches!(
                    error,
                    RpcError::Misc(ref reason) if reason == "Block not available (pruned data)"
                ),
                "verbosity {verbosity} answered {error:?}"
            );
        }
        assert!(
            call(&rpc, "getblock", &json!([previous.to_string(), 0])).is_ok(),
            "the retained tip must still be served"
        );
        Ok(())
    }

    // RCV-16, API-39
    #[test]
    fn a_quarantine_set_whose_record_cannot_be_written_stays_set_and_the_next_set_writes_it()
    -> Result<(), TestError> {
        use bitcoin_rs_chain::quarantine::QuarantineState;
        use bitcoin_rs_wire::RpcError;
        use sonic_rs::{JsonValueTrait as _, json};

        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-quarantine-unsaved"));
        let state = open_at_genesis(&config)?;
        let rpc = production_rpc(&state)?;
        call(&rpc, "getblocktemplate", &json!([{"rules": ["segwit"]}]))?;
        let staging = config.data_dir.join("consensus-quarantine.json.tmp");
        std::fs::create_dir(&staging)?;

        let rejected = call(
            &rpc,
            "setconsensusquarantine",
            &json!(["monitor", "reason", "not-a-hash"]),
        )
        .err()
        .ok_or(TestError::ExpectationFailed(
            "a malformed block hash is refused",
        ))?;
        assert!(matches!(rejected, RpcError::InvalidParameter(_)));
        assert!(
            !state
                .chainstate()
                .consensus_quarantine_reader()
                .is_quarantined()
        );

        let unsaved = call(
            &rpc,
            "setconsensusquarantine",
            &json!(["monitor", "reference rejects a local block"]),
        )
        .err()
        .ok_or(TestError::ExpectationFailed(
            "a set that cannot be written reports it",
        ))?;
        assert_eq!(
            unsaved.code(),
            RpcError::INTERNAL_ERROR,
            "set but not durable is not the invalid-parameter answer of a refused set"
        );
        let status = call(&rpc, "getconsensusquarantine", &json!([]))?;
        assert_eq!(status["quarantined"], json!(true));
        assert_eq!(status["record"]["source"], json!("monitor"));
        assert!(status["unsaved_record"].is_str());
        let refusal = call(&rpc, "getblocktemplate", &json!([{"rules": ["segwit"]}]))
            .err()
            .ok_or(TestError::ExpectationFailed(
                "the gates close before the record is written",
            ))?;
        assert_eq!(refusal.code(), RpcError::INTERNAL_ERROR);

        std::fs::remove_dir(&staging)?;
        let written = call(
            &rpc,
            "setconsensusquarantine",
            &json!(["operator", "second report"]),
        )?;
        assert_eq!(written["changed"], json!(false));
        assert!(written["unsaved_record"].is_null());
        assert_eq!(written["record"]["source"], json!("monitor"));
        drop(rpc);

        let reopened = reopen(state, &config)?;
        assert!(
            matches!(state_of(&reopened), QuarantineState::Set(_)),
            "the retried write survives a restart"
        );
        Ok(())
    }

    // RCV-16, API-39
    #[test]
    fn teardown_writes_a_quarantine_record_that_could_not_be_written_when_the_set_answered()
    -> Result<(), TestError> {
        use bitcoin_rs_chain::quarantine::QuarantineState;
        use sonic_rs::json;

        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-quarantine-teardown"));
        let state = open_at_genesis(&config)?;
        let rpc = production_rpc(&state)?;
        let staging = config.data_dir.join("consensus-quarantine.json.tmp");
        std::fs::create_dir(&staging)?;
        let hash = "cd".repeat(32);
        call(
            &rpc,
            "setconsensusquarantine",
            &json!({
                "source": "monitor",
                "reason": "reference rejects a local block",
                "blockhash": hash,
                "height": 7,
                "detail": "pair run 2",
            }),
        )
        .err()
        .ok_or(TestError::ExpectationFailed(
            "a set that cannot be written reports it",
        ))?;
        std::fs::remove_dir(&staging)?;
        drop(rpc);

        let reopened = reopen(state, &config)?;
        let QuarantineState::Set(record) = state_of(&reopened) else {
            return Err(TestError::ExpectationFailed(
                "teardown writes the held record",
            ));
        };
        assert_eq!(record.source, "monitor");
        assert_eq!(record.reason, "reference rejects a local block");
        assert_eq!(record.block_hash, Some(hash));
        assert_eq!(record.block_height, Some(7));
        assert_eq!(record.detail, "pair run 2");
        Ok(())
    }

    // RCV-16, API-39
    #[test]
    fn consensus_quarantine_survives_teardown_and_reopen_and_its_clear_is_durable()
    -> Result<(), TestError> {
        use bitcoin_rs_chain::quarantine::QuarantineState;
        use bitcoin_rs_wire::RpcError;
        use sonic_rs::{JsonValueTrait as _, json};

        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-quarantine"));
        let state = open_at_genesis(&config)?;
        let set = call(
            &production_rpc(&state)?,
            "setconsensusquarantine",
            &json!({
                "source": "monitor",
                "reason": "reference rejects a local block",
                "blockhash": "cd".repeat(32),
                "height": 7,
                "detail": "pair run 1",
            }),
        )
        .map_err(|_| TestError::ExpectationFailed("setconsensusquarantine"))?;
        assert_eq!(set["changed"], json!(true));
        let recorded = state_of(&state);
        assert!(matches!(recorded, QuarantineState::Set(_)));

        let reopened = reopen(state, &config)?;
        assert_eq!(
            state_of(&reopened),
            recorded,
            "restart keeps the same record"
        );
        let rpc = production_rpc(&reopened)?;
        let refusal = call(&rpc, "getblocktemplate", &json!([{"rules": ["segwit"]}]))
            .err()
            .ok_or(TestError::ExpectationFailed(
                "the first template after reopen is refused",
            ))?;
        assert_eq!(refusal.code(), RpcError::INTERNAL_ERROR);
        let status = call(&rpc, "getconsensusquarantine", &json!([]))
            .map_err(|_| TestError::ExpectationFailed("getconsensusquarantine"))?;
        assert_eq!(status["record"]["detail"], json!("pair run 1"));
        assert_eq!(
            call(
                &rpc,
                "clearconsensusquarantine",
                &json!(["reproduced and fixed"])
            )
            .map_err(|_| TestError::ExpectationFailed("clearconsensusquarantine"))?["changed"],
            json!(true)
        );
        call(&rpc, "getblocktemplate", &json!([{"rules": ["segwit"]}])).map_err(|_| {
            TestError::ExpectationFailed(
                "the same request is answered once the quarantine is clear",
            )
        })?;
        drop(rpc);

        let cleared = reopen(reopened, &config)?;
        assert_eq!(
            state_of(&cleared),
            QuarantineState::Clear,
            "a clear is durable"
        );

        std::fs::write(
            config.data_dir.join("consensus-quarantine.json"),
            b"{\"format\":",
        )?;
        let corrupt = reopen(cleared, &config)?;
        assert!(
            matches!(state_of(&corrupt), QuarantineState::UnreadableRecord(_)),
            "an unreadable record opens the node quarantined"
        );
        assert!(
            call(&production_rpc(&corrupt)?, "getconsensusquarantine", &json!([]))
                .map_err(|_| TestError::ExpectationFailed("status after a corrupt record"))?
                ["unreadable_record"]
                .is_str()
        );
        Ok(())
    }

    #[test]
    fn teardown_joins_bootstrap_worker_beyond_former_deadline() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-slow-bootstrap"));
        let mut state = NodeState::open(config, None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let (_gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
        let (exited_tx, exited_rx) = std::sync::mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("bitcoin-rs-p2p-bootstrap".to_owned())
            .spawn(move || {
                let _ = gate_rx.recv_timeout(std::time::Duration::from_secs(2));
                let _ = exited_tx.send(());
            })?;
        let mut services = NodeServices::default();
        state.p2p().test_install_bootstrap_worker(worker);
        let started = std::time::Instant::now();
        services.teardown(Some(&mut state), TeardownMode::CleanShutdown)?;
        let elapsed = started.elapsed();
        assert!(elapsed >= std::time::Duration::from_secs(2));
        assert!(
            exited_rx
                .recv_timeout(std::time::Duration::from_secs(1))
                .is_ok()
        );
        assert!(bootstrap_drain_was_reached());
        assert_ne!(std::fs::read(current)?, previous);
        drop(services);
        drop(state);
        Ok(())
    }

    // EMB-09
    #[test]
    fn stuck_worker_times_out_teardown_and_withholds_checkpoint() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-stuck-worker"));
        let mut state = NodeState::open(config, None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let stuck = std::thread::Builder::new()
            .name("bitcoin-rs-tx-ingress".to_owned())
            .spawn(move || {
                let _ = release_rx.recv();
            })?;
        let mut services = NodeServices::default();
        services.tx_ingress = Some(stuck);
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let teardown = std::thread::Builder::new()
            .name("teardown-witness".to_owned())
            .spawn(move || {
                let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
                let _ = result_tx.send(result);
            })?;
        match result_rx.recv_timeout(DRAIN_DEADLINE + WITNESS_BOUND) {
            Ok(Err(RunError::ShutdownJoinTimeout { worker })) => {
                assert_eq!(worker, "tx ingress consumer");
            }
            Ok(Ok(())) => {
                return Err(TestError::UnexpectedSuccess(
                    "teardown with a stuck worker succeeded",
                ));
            }
            Ok(Err(error)) => {
                panic!("teardown with a stuck worker reported the wrong error: {error:?}");
            }
            Err(_) => {
                return Err(TestError::Timeout("teardown with a stuck worker"));
            }
        }
        assert_eq!(std::fs::read(&current)?, previous);
        let _ = release_tx.send(());
        teardown.join().map_err(|_| TestError::ThreadPanicked)?;
        Ok(())
    }

    // EMB-09
    #[test]
    fn overdue_rpc_connection_allows_clean_shutdown_with_live_forwarder() -> Result<(), TestError> {
        struct HeldLogging {
            entered: crossbeam_channel::Sender<()>,
            release: crossbeam_channel::Receiver<()>,
        }

        impl LoggingControl for HeldLogging {
            fn logging(
                &self,
                _include: &[&str],
                _exclude: &[&str],
            ) -> Result<
                std::collections::BTreeMap<&'static str, bool>,
                bitcoin_rs_wire::context::LoggingError,
            > {
                use bitcoin_rs_wire::context::LoggingError;

                self.entered
                    .try_send(())
                    .map_err(|_| LoggingError::Unavailable)?;
                self.release
                    .recv_timeout(WITNESS_BOUND)
                    .map_err(|_| LoggingError::Unavailable)?;
                Ok(std::collections::BTreeMap::new())
            }
        }

        let dir = tempfile::tempdir()?;
        let mut config = isolated_config(dir.path());
        config.persist_mempool = true;
        let (shutdown_tx, shutdown_rx) = bounded(1);
        let (entered_tx, entered_rx) = bounded(1);
        let (release_tx, release_rx) = bounded(0);
        let node = start_node_with_logging(
            config,
            RuntimeInputs::default().with_shutdown(shutdown_rx),
            false,
            Some(Arc::new(HeldLogging {
                entered: entered_tx,
                release: release_rx,
            })),
        )?;
        let services = node
            .services
            .as_ref()
            .ok_or(TestError::Missing("node services"))?;
        let stop = services
            .shutdown_forwarder
            .as_ref()
            .ok_or(TestError::Missing("shutdown forwarder"))?
            .1
            .reader();
        let address = services
            .rpc_address(RpcSurface::Shared)
            .ok_or(TestError::Missing("RPC listener"))?;
        let mut socket = TcpStream::connect_timeout(&address, SOCKET_TIMEOUT)?;
        socket.set_write_timeout(Some(SOCKET_TIMEOUT))?;
        socket.set_read_timeout(Some(SOCKET_TIMEOUT))?;
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"logging","params":[]}"#;
        write_authenticated_head(&mut socket, body.len())?;
        socket.write_all(body.as_bytes())?;
        entered_rx
            .recv_timeout(WITNESS_BOUND)
            .map_err(|_| TestError::Timeout("RPC did not enter the logging control"))?;

        inject_before_index_shutdown(move || {
            assert!(
                stop.is_triggered(),
                "forwarder still active after producer joins"
            );
        });
        let result = node.shutdown_blocking();
        release_tx
            .send_timeout((), SOCKET_TIMEOUT)
            .map_err(|_| TestError::ExpectationFailed("RPC connection did not outlive shutdown"))?;
        result?;
        assert!(matches!(
            shutdown_tx.try_send(()),
            Err(crossbeam_channel::TrySendError::Disconnected(()))
        ));
        assert!(
            dir.path()
                .join("chainstate-checkpoints")
                .join("CURRENT")
                .is_file()
        );
        assert!(
            dir.path()
                .join(bitcoin_rs_mempool::snapshot::FILE_NAME)
                .is_file()
        );
        let _ = read_response(&mut socket)?;
        Ok(())
    }

    // EMB-09
    #[test]
    fn producer_and_core_joins_share_one_absolute_teardown_deadline() -> Result<(), TestError> {
        if !enter_teardown_log_child(
            "producer_and_core_joins_share_one_absolute_teardown_deadline",
        )? {
            return Ok(());
        }
        let _ = take_teardown_deadlines();
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-shared-deadline"));
        let mut state = NodeState::open(config, None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let (event_release_tx, event_release_rx) = mpsc::channel::<()>();
        let (event_exited_tx, event_exited_rx) = mpsc::channel::<()>();
        let event_loop = std::thread::Builder::new()
            .name("bitcoin-rs-event-loop".to_owned())
            .spawn(move || {
                let _ = event_release_rx.recv();
                let _ = event_exited_tx.send(());
            })?;
        let (core_release_tx, core_release_rx) = mpsc::channel::<()>();
        let (core_exited_tx, core_exited_rx) = mpsc::channel::<()>();
        let core_worker = std::thread::Builder::new()
            .name("bitcoin-rs-tx-ingress".to_owned())
            .spawn(move || {
                let _ = core_release_rx.recv();
                let _ = core_exited_tx.send(());
            })?;
        let mut services = NodeServices::default();
        services.event_loop = Some(event_loop);
        services.tx_ingress = Some(core_worker);
        let started = std::time::Instant::now();
        let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
        let elapsed = started.elapsed();
        let deadlines = take_teardown_deadlines();
        let _ = event_release_tx.send(());
        let _ = core_release_tx.send(());
        assert!(
            matches!(
                result,
                Err(RunError::ShutdownJoinTimeout {
                    worker: "event loop"
                })
            ),
            "the first (producer) timeout must survive: {result:?}"
        );
        assert_eq!(
            deadlines.len(),
            3,
            "producer, core and bootstrap joins: {deadlines:?}"
        );
        assert!(
            deadlines.windows(2).all(|pair| pair[0] == pair[1]),
            "producer, core and bootstrap joins must share one absolute deadline: {deadlines:?}"
        );
        assert!(
            elapsed < DRAIN_DEADLINE + Duration::from_secs(2),
            "two stalled groups took {elapsed:?}; a fresh deadline was taken inside a join group"
        );
        let records = take_teardown_summary_records();
        assert_eq!(records.len(), 1, "records: {records:?}");
        assert!(
            records[0].contains("\"tx ingress consumer\""),
            "core join timeout missing from record: {records:?}"
        );
        assert!(
            records[0].contains("dropped_secondary_errors=0, closed_for_recovery=false"),
            "record: {records:?}"
        );
        assert_eq!(std::fs::read(&current)?, previous);
        event_exited_rx
            .recv_timeout(WITNESS_BOUND)
            .map_err(|_| TestError::Timeout("producer worker never exited"))?;
        core_exited_rx
            .recv_timeout(WITNESS_BOUND)
            .map_err(|_| TestError::Timeout("core worker never exited"))?;
        Ok(())
    }

    // EMB-01
    #[test]
    fn quiescent_producer_and_core_joins_publish_checkpoint() -> Result<(), TestError> {
        if !enter_teardown_log_child("quiescent_producer_and_core_joins_publish_checkpoint")? {
            return Ok(());
        }
        let _ = take_teardown_deadlines();
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-quiescent-deadline"));
        let mut state = NodeState::open(config, None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
        let child = BlockImage::from_local(
            bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at(
                genesis.block_hash(),
                1,
            )?,
        );
        state.apply_block(&child)?;
        let (event_release_tx, event_release_rx) = mpsc::channel::<()>();
        let (event_exited_tx, event_exited_rx) = mpsc::channel::<()>();
        let event_loop = std::thread::Builder::new()
            .name("bitcoin-rs-event-loop".to_owned())
            .spawn(move || {
                let _ = event_release_rx.recv();
                let _ = event_exited_tx.send(());
            })?;
        let (core_release_tx, core_release_rx) = mpsc::channel::<()>();
        let (core_exited_tx, core_exited_rx) = mpsc::channel::<()>();
        let core_worker = std::thread::Builder::new()
            .name("bitcoin-rs-tx-ingress".to_owned())
            .spawn(move || {
                let _ = core_release_rx.recv();
                let _ = core_exited_tx.send(());
            })?;
        let mut services = NodeServices::default();
        services.event_loop = Some(event_loop);
        services.tx_ingress = Some(core_worker);
        let _ = event_release_tx.send(());
        let _ = core_release_tx.send(());
        services.teardown(Some(&mut state), TeardownMode::CleanShutdown)?;
        let records = take_teardown_summary_records();
        assert!(records.is_empty(), "records: {records:?}");
        let deadlines = take_teardown_deadlines();
        assert_eq!(
            deadlines.len(),
            3,
            "producer, core and bootstrap joins: {deadlines:?}"
        );
        assert!(
            deadlines.windows(2).all(|pair| pair[0] == pair[1]),
            "producer, core and bootstrap joins must share one absolute deadline: {deadlines:?}"
        );
        assert_ne!(std::fs::read(&current)?, previous);
        event_exited_rx
            .recv_timeout(WITNESS_BOUND)
            .map_err(|_| TestError::Timeout("producer worker never exited"))?;
        core_exited_rx
            .recv_timeout(WITNESS_BOUND)
            .map_err(|_| TestError::Timeout("core worker never exited"))?;
        Ok(())
    }

    // EMB-01
    #[test]
    fn teardown_chain_writer_panic_requires_recovery_and_preserves_checkpoint()
    -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let mut state = NodeState::open(isolated_config(temp.path()), None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let chain = state.chainstate();
        let (wake, worker) =
            chain.spawn_network_writer(|| panic!("injected chain writer panic"))?;
        let mut services = NodeServices::default();
        services.chain_writer = Some(worker);
        wake.send(())
            .map_err(|_| TestError::Missing("chain writer wake receiver"))?;
        drop(wake);
        assert_eq!(
            chain.shutdown_reader().closed().recv_timeout(WITNESS_BOUND),
            Err(crossbeam_channel::RecvTimeoutError::Disconnected)
        );
        assert!(chain.is_closed_for_recovery());

        let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
        assert!(
            matches!(result, Err(RunError::ClosedForRecovery)),
            "{result:?}"
        );
        assert_eq!(std::fs::read(current)?, previous);
        Ok(())
    }

    // EMB-01
    #[test]
    fn teardown_stuck_chain_writer_times_out_and_preserves_checkpoint() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let mut state = NodeState::open(isolated_config(temp.path()), None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let mut chain = state.chainstate();
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (wake, worker) = chain.spawn_network_writer({
            let release = Arc::clone(&release);
            move || {
                release.store(true, Ordering::Release);
                let _ = release_rx.recv();
            }
        })?;
        wake.send(())
            .map_err(|_| TestError::Missing("chain writer wake receiver"))?;
        let deadline = std::time::Instant::now() + WITNESS_BOUND;
        while !release.load(Ordering::Acquire) {
            if std::time::Instant::now() > deadline {
                return Err(TestError::Timeout("chain writer never started"));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut services = NodeServices::default();
        services.chain_writer = Some(worker);
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let teardown = std::thread::Builder::new()
            .name("teardown-witness".to_owned())
            .spawn(move || {
                let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
                let _ = result_tx.send(result);
            })?;
        match result_rx.recv_timeout(DRAIN_DEADLINE + WITNESS_BOUND) {
            Ok(Err(RunError::ShutdownJoinTimeout { worker })) => {
                assert_eq!(worker, "chain writer");
            }
            Ok(Ok(())) => {
                return Err(TestError::UnexpectedSuccess(
                    "teardown with a stuck chain writer succeeded",
                ));
            }
            Ok(Err(error)) => {
                panic!("teardown with a stuck chain writer reported the wrong error: {error:?}");
            }
            Err(_) => {
                return Err(TestError::Timeout("teardown with a stuck chain writer"));
            }
        }
        assert_eq!(std::fs::read(&current)?, previous);
        let _ = release_tx.send(());
        teardown.join().map_err(|_| TestError::ThreadPanicked)?;
        let deadline = std::time::Instant::now() + WITNESS_BOUND;
        loop {
            match Arc::try_unwrap(chain) {
                Ok(chain) => {
                    drop(chain);
                    break;
                }
                Err(remaining) => {
                    chain = remaining;
                    if std::time::Instant::now() > deadline {
                        return Err(TestError::Timeout("chain writer still holds the chain"));
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        Ok(())
    }

    // EMB-01
    #[test]
    fn abandoned_chain_writer_does_not_hold_state_drop() -> Result<(), TestError> {
        struct StalledCommit {
            stalled: mpsc::Sender<()>,
            release: Receiver<()>,
        }
        impl bitcoin_rs_chain::mutation::ConnectObserver for StalledCommit {
            type Change = ();
            type Error = std::convert::Infallible;
            fn begin(&self) -> Result<Self::Change, bitcoin_rs_chain::ApplyError> {
                let _ = self.stalled.send(());
                let _ = self.release.recv();
                Ok(())
            }
            fn connected(
                &self,
                _: &BlockImage,
                _: &bitcoin_rs_chain::ConnectOutcome,
            ) -> Result<(), Self::Error> {
                Ok(())
            }
            fn finish(&self, _: Self::Change) -> Result<(), bitcoin_rs_chain::ApplyError> {
                Ok(())
            }
        }

        let temp = tempfile::tempdir()?;
        let mut state = NodeState::open(
            isolated_config(&temp.path().join("node-abandoned-writer")),
            None,
        )?;
        let (current, previous) = seed_checkpoint(&state)?;
        let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
        let child = BlockImage::from_local(
            bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at(
                genesis.block_hash(),
                1,
            )?,
        );
        let chain = state.chainstate();
        let sync = state.sync();
        let (stalled_tx, stalled_rx) = mpsc::channel();
        let (finished_tx, finished_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let writer = thread::Builder::new()
            .name("bitcoin-rs-teardown-writer-probe".into())
            .spawn(move || {
                sync.hold_open_epoch_while(|| {
                    let _ = chain.connect_window(
                        &[&child],
                        &StalledCommit {
                            stalled: stalled_tx,
                            release: release_rx,
                        },
                    );
                });
                drop(sync);
                drop(chain);
                let _ = finished_tx.send(());
            })?;
        stalled_rx
            .recv_timeout(WITNESS_BOUND)
            .map_err(|_| TestError::Timeout("the synthetic writer never stalled in its commit"))?;
        let mut services = NodeServices::default();
        services.chain_writer = Some(writer);
        let (result_tx, result_rx) = mpsc::channel();
        let (dropped_tx, dropped_rx) = mpsc::channel();
        let teardown = thread::Builder::new()
            .name("teardown-witness".into())
            .spawn(move || {
                let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
                drop(services);
                let _ = result_tx.send(result);
                drop(state);
                let _ = dropped_tx.send(());
            })?;
        match result_rx.recv_timeout(DRAIN_DEADLINE + WITNESS_BOUND) {
            Ok(Err(RunError::ShutdownJoinTimeout { worker })) => {
                assert_eq!(worker, "chain writer");
            }
            Ok(Ok(())) => {
                let _ = release_tx.send(());
                teardown.join().map_err(|_| TestError::ThreadPanicked)?;
                return Err(TestError::UnexpectedSuccess(
                    "teardown with a stalled chain writer succeeded",
                ));
            }
            Ok(Err(error)) => {
                let _ = release_tx.send(());
                teardown.join().map_err(|_| TestError::ThreadPanicked)?;
                panic!("teardown with a stalled chain writer reported the wrong error: {error:?}");
            }
            Err(_) => {
                let _ = release_tx.send(());
                teardown.join().map_err(|_| TestError::ThreadPanicked)?;
                return Err(TestError::Timeout("teardown with a stalled chain writer"));
            }
        }
        assert_eq!(std::fs::read(&current)?, previous);
        let dropped = dropped_rx.recv_timeout(WITNESS_BOUND);
        let _ = release_tx.send(());
        teardown.join().map_err(|_| TestError::ThreadPanicked)?;
        finished_rx
            .recv_timeout(WITNESS_BOUND)
            .map_err(|_| TestError::Timeout("the released writer never finished"))?;
        dropped
            .map_err(|_| TestError::Timeout("state drop waited for the abandoned chain writer"))?;
        Ok(())
    }

    // EMB-01
    #[test]
    fn teardown_metrics_panic_reports_failure_and_preserves_checkpoint() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let mut state = NodeState::open(isolated_config(temp.path()), None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let worker = std::thread::Builder::new()
            .name("bitcoin-rs-metrics".to_owned())
            .spawn(|| panic!("injected scrape worker panic"))?;
        let mut services = NodeServices::default();
        services.metrics = Some(crate::metrics::MetricsServer::with_worker_for_test(worker));

        let Err(error) = services.teardown(Some(&mut state), TeardownMode::CleanShutdown) else {
            return Err(TestError::UnexpectedSuccess(
                "teardown with panicked metrics succeeded",
            ));
        };
        assert!(
            matches!(error, RunError::MetricsScrapeThreadPanicked),
            "{error:?}"
        );
        assert_eq!(shutdown::take_shutdown_stages_reached(), 1);
        assert!(bootstrap_drain_was_reached());
        assert_eq!(std::fs::read(&current)?, previous);
        assert!(services.metrics.is_none());
        services.teardown(Some(&mut state), TeardownMode::CleanShutdown)?;
        assert_eq!(shutdown::take_shutdown_stages_reached(), 0);
        assert_eq!(std::fs::read(current)?, previous);
        Ok(())
    }

    // EMB-01
    #[test]
    fn teardown_summary_retains_metrics_and_recovery_behind_event_loop_error()
    -> Result<(), TestError> {
        if !enter_teardown_log_child(
            "teardown_summary_retains_metrics_and_recovery_behind_event_loop_error",
        )? {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let mut state = NodeState::open(isolated_config(temp.path()), None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let chain = state.chainstate();
        let (wake, worker) =
            chain.spawn_network_writer(|| panic!("injected chain writer panic"))?;
        let mut services = NodeServices::default();
        services.chain_writer = Some(worker);
        wake.send(())
            .map_err(|_| TestError::Missing("chain writer wake receiver"))?;
        drop(wake);
        assert_eq!(
            chain.shutdown_reader().closed().recv_timeout(WITNESS_BOUND),
            Err(crossbeam_channel::RecvTimeoutError::Disconnected)
        );
        assert!(chain.is_closed_for_recovery());
        services.event_loop = Some(
            std::thread::Builder::new()
                .name("bitcoin-rs-event-loop".to_owned())
                .spawn(|| panic!("injected event loop panic"))?,
        );
        let metrics_worker = std::thread::Builder::new()
            .name("bitcoin-rs-metrics".to_owned())
            .spawn(|| panic!("injected metrics panic"))?;
        services.metrics = Some(crate::metrics::MetricsServer::with_worker_for_test(
            metrics_worker,
        ));
        let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
        assert!(
            matches!(result, Err(RunError::EventLoopPanicked)),
            "{result:?}"
        );
        let records = take_teardown_summary_records();
        assert_eq!(records.len(), 1, "records: {records:?}");
        assert!(
            records[0].contains("secondary_errors=[\"closed for recovery\", \"metrics\"]"),
            "record: {records:?}"
        );
        assert!(
            records[0].contains("dropped_secondary_errors=0, closed_for_recovery=true"),
            "record: {records:?}"
        );
        assert_eq!(std::fs::read(&current)?, previous);
        Ok(())
    }

    // EMB-01
    #[test]
    fn teardown_summary_bounds_secondary_failures() -> Result<(), TestError> {
        if !enter_teardown_log_child("teardown_summary_bounds_secondary_failures")? {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let mut state = NodeState::open(isolated_config(temp.path()), None)?;
        let mut services = NodeServices::default();
        services.event_loop = Some(
            std::thread::Builder::new()
                .name("bitcoin-rs-event-loop".to_owned())
                .spawn(|| panic!("injected event loop panic"))?,
        );
        services.rpc_threads = (0..12)
            .map(|_| {
                std::thread::spawn(|| -> std::io::Result<()> {
                    panic!("injected rpc listener panic")
                })
            })
            .collect();
        let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
        assert!(
            matches!(result, Err(RunError::EventLoopPanicked)),
            "{result:?}"
        );
        let records = take_teardown_summary_records();
        assert_eq!(records.len(), 1, "records: {records:?}");
        assert_eq!(
            records[0].matches("\"rpc listener\"").count(),
            MAX_SECONDARY_TEARDOWN_ERRORS,
            "record: {}",
            records[0]
        );
        assert!(
            records[0].contains("dropped_secondary_errors=4"),
            "record: {}",
            records[0]
        );
        Ok(())
    }

    // EMB-01
    #[test]
    fn teardown_summary_names_rpc_io_and_pool_failures() -> Result<(), TestError> {
        if !enter_teardown_log_child("teardown_summary_names_rpc_io_and_pool_failures")? {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let data_dir = temp.path().join("node");
        #[cfg(feature = "pool")]
        let config = pool_startup_shutdown::pooled_config(
            &data_dir,
            &std::net::TcpListener::bind("127.0.0.1:0")?,
        )?;
        #[cfg(not(feature = "pool"))]
        let config = isolated_config(&data_dir);
        let mut state = NodeState::open(config, None)?;
        let mut services = NodeServices::default();
        services.event_loop = Some(thread::spawn(|| panic!("injected event loop panic")));
        #[cfg(feature = "pool")]
        {
            let control: Arc<dyn MiningControl> =
                Arc::new(bitcoin_rs_wire::mining::FakeMiningControl::default());
            let mut pool = crate::pool::PoolService::prepare(&state, &control)?
                .ok_or(TestError::Missing("pool service"))?;
            pool.test_install_worker(thread::spawn(|| panic!("injected reconciliation panic")));
            services.pool = Some(pool);
        }
        services.rpc_threads.push(thread::spawn(|| {
            Err(io::Error::other("injected listener I/O failure"))
        }));

        let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
        assert!(
            matches!(result, Err(RunError::EventLoopPanicked)),
            "{result:?}"
        );
        let records = take_teardown_summary_records();
        assert_eq!(records.len(), 1, "records: {records:?}");
        #[cfg(feature = "pool")]
        let expected = r#"secondary_errors=["pool", "rpc listener"]"#;
        #[cfg(not(feature = "pool"))]
        let expected = r#"secondary_errors=["rpc listener"]"#;
        assert!(records[0].contains(expected), "record: {}", records[0]);
        Ok(())
    }

    // EMB-01
    #[test]
    fn successful_teardown_emits_no_failure_summary() -> Result<(), TestError> {
        if !enter_teardown_log_child("successful_teardown_emits_no_failure_summary")? {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        let mut state = NodeState::open(isolated_config(temp.path()), None)?;
        let mut services = NodeServices::default();
        services.teardown(Some(&mut state), TeardownMode::CleanShutdown)?;
        let records = take_teardown_summary_records();
        assert!(records.is_empty(), "records: {records:?}");
        Ok(())
    }

    // EMB-01
    #[test]
    fn daemon_and_embedded_paths_share_one_teardown() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let daemon_config = isolated_config(&temp.path().join("daemon"));
        let (shutdown_tx, shutdown_rx) = crossbeam_channel::bounded(1);
        let _ = shutdown_tx.send(());
        let stages_before = shutdown::take_shutdown_stages_reached();
        run(
            daemon_config,
            RuntimeInputs::default().with_shutdown(shutdown_rx),
        )?;
        assert_eq!(shutdown::take_shutdown_stages_reached(), stages_before + 1);

        let embedded_config = isolated_config(&temp.path().join("embedded"));
        let installed_before = crate::signal::testing::installed_total();
        let closed_before = crate::signal::testing::closed_total();
        let node = start_node(embedded_config, RuntimeInputs::default(), true)?;
        node.shutdown_blocking()?;
        assert_eq!(shutdown::take_shutdown_stages_reached(), 1);
        assert_eq!(
            crate::signal::testing::installed_total(),
            installed_before + 1
        );
        assert_eq!(crate::signal::testing::closed_total(), closed_before + 1);
        Ok(())
    }

    #[test]
    fn queued_and_startup_shutdown_wait_for_genesis_commit() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        for timing in ["prequeued", "during-startup"] {
            let config = isolated_config(&temp.path().join(timing));
            let genesis = config.network.genesis_block_hash();
            let (shutdown_tx, shutdown_rx) = crossbeam_channel::bounded(1);
            if timing == "prequeued" {
                shutdown_tx.send(())?;
            }
            BEFORE_BOOTSTRAP_GENESIS.with(|slot| {
                slot.set(Some(Box::new(move |pending| {
                    if timing == "during-startup" {
                        assert_eq!(shutdown_tx.try_send(()), Ok(()));
                    }
                    assert_eq!(
                        pending.closed().recv_timeout(WITNESS_BOUND),
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected),
                        "{timing}: the real forwarder must record shutdown before genesis"
                    );
                })));
            });

            let node = start_node(
                config,
                RuntimeInputs::default().with_shutdown(shutdown_rx),
                false,
            )?;
            assert_eq!(
                node.state
                    .durable_head()
                    .load()?
                    .map(|head| (head.tip, head.height)),
                Some((genesis, 0)),
                "{timing}"
            );
            assert!(node.state.shutdown_reader().is_triggered(), "{timing}");
            assert!(
                node.state.chainstate().shutdown_reader().is_triggered(),
                "{timing}"
            );
            node.shutdown_blocking()?;
        }
        Ok(())
    }

    // ARCH-05
    #[test]
    fn shutdown_request_waits_out_startup_admission() -> Result<(), TestError> {
        struct ClearAdmissionWitness;
        impl Drop for ClearAdmissionWitness {
            fn drop(&mut self) {
                BEFORE_ADMISSION_CHECK.with(|slot| drop(slot.take()));
                clear_admission_contention_reporter();
            }
        }
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-admission"));
        let (shutdown_tx, shutdown_rx) = crossbeam_channel::bounded(1);
        let (contended_tx, contended_rx) = crossbeam_channel::bounded(1);
        let _clear_witness = ClearAdmissionWitness;
        inject_before_admission_check(move |pending, admission| {
            register_admission_contention_reporter(admission, contended_tx.clone());
            assert_eq!(shutdown_tx.try_send(()), Ok(()));
            assert_eq!(
                contended_rx.recv_timeout(WITNESS_BOUND),
                Ok(()),
                "the forwarder must attempt the admission mutex while startup holds it"
            );
            assert!(
                !pending.is_triggered(),
                "the latch must stay clear while admission is held"
            );
        });
        let node = start_node(
            config,
            RuntimeInputs::default().with_shutdown(shutdown_rx),
            false,
        )?;
        assert_eq!(
            node.state
                .shutdown_reader()
                .closed()
                .recv_timeout(WITNESS_BOUND),
            Err(crossbeam_channel::RecvTimeoutError::Disconnected),
            "the latch must fire after startup releases admission"
        );
        assert!(node.state.shutdown_reader().is_triggered());
        node.shutdown_blocking()?;
        Ok(())
    }

    // ARCH-05
    #[test]
    fn startup_abort_leaves_fee_history_unchanged_and_clean_shutdown_persists_it()
    -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let data_dir = temp.path().join("node-fee-history-abort");
        let history_path = data_dir.join("fee-estimator-history.dat");
        let held = std::net::TcpListener::bind("127.0.0.1:0")?;
        let held_addr = held.local_addr()?;
        let mut failed_config = isolated_config(&data_dir);
        failed_config.rpc.bind = held_addr;
        failed_config.persist_mempool = false;
        let mut clean_config = isolated_config(&data_dir);
        clean_config.persist_mempool = false;

        let failed = start_node(failed_config.clone(), RuntimeInputs::default(), false);
        assert!(failed.is_err(), "the held rpc bind must fail startup");
        assert!(
            !history_path.exists(),
            "startup abort must not create fee history when none existed"
        );

        let node = start_node(clean_config.clone(), RuntimeInputs::default(), false)?;
        node.shutdown_blocking()?;
        let prior = std::fs::read(&history_path)?;
        #[cfg(unix)]
        let prior_inode = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&history_path)?.ino()
        };
        assert!(
            !prior.is_empty(),
            "clean shutdown must persist fee history with persist_mempool=false"
        );

        let failed = start_node(failed_config, RuntimeInputs::default(), false);
        assert!(failed.is_err(), "the held rpc bind must fail startup");
        assert_eq!(
            std::fs::read(&history_path)?,
            prior,
            "startup abort must leave a prior fee history byte for byte unchanged"
        );
        #[cfg(unix)]
        assert_eq!(
            {
                use std::os::unix::fs::MetadataExt;
                std::fs::metadata(&history_path)?.ino()
            },
            prior_inode,
            "startup abort must not replace the prior fee history file"
        );

        drop(held);
        std::fs::remove_file(&history_path)?;
        let node = start_node(clean_config, RuntimeInputs::default(), false)?;
        node.shutdown_blocking()?;
        let fresh = std::fs::read(&history_path)?;
        assert!(
            !fresh.is_empty(),
            "a clean run after abort must persist fresh fee history"
        );
        Ok(())
    }

    // EMB-01
    #[test]
    fn failed_state_open_releases_the_shutdown_forwarder() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let blocked = dir.path().join("not-a-directory");
        std::fs::write(&blocked, b"file")?;
        let config = isolated_config(&blocked.join("node"));
        let (shutdown_tx, shutdown_rx) = crossbeam_channel::bounded::<()>(1);
        let result = start_node(
            config,
            RuntimeInputs::default().with_shutdown(shutdown_rx),
            false,
        );
        assert!(
            result.is_err(),
            "a data dir under a regular file must fail to open"
        );
        assert!(
            matches!(
                shutdown_tx.try_send(()),
                Err(crossbeam_channel::TrySendError::Disconnected(()))
            ),
            "the forwarder must have exited and dropped its receiver before startup returned"
        );
        Ok(())
    }

    #[test]
    fn startup_shutdown_request_skips_service_starts_after_genesis() -> Result<(), TestError> {
        struct ClearStartupWitness;
        impl Drop for ClearStartupWitness {
            fn drop(&mut self) {
                BEFORE_BOOTSTRAP_GENESIS.with(|slot| drop(slot.take()));
            }
        }
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-startup-skip"));
        let genesis = config.network.genesis_block_hash();
        let (shutdown_tx, shutdown_rx) = crossbeam_channel::bounded(1);
        let _clear_witness = ClearStartupWitness;
        BEFORE_BOOTSTRAP_GENESIS.with(|slot| {
            slot.set(Some(Box::new(move |pending| {
                assert_eq!(shutdown_tx.try_send(()), Ok(()));
                assert_eq!(
                    pending.closed().recv_timeout(WITNESS_BOUND),
                    Err(crossbeam_channel::RecvTimeoutError::Disconnected),
                    "the real forwarder must record shutdown before genesis"
                );
            })));
        });
        let node = start_node(
            config,
            RuntimeInputs::default().with_shutdown(shutdown_rx),
            false,
        )?;
        assert_eq!(
            node.state
                .durable_head()
                .load()?
                .map(|head| (head.tip, head.height)),
            Some((genesis, 0))
        );
        assert!(node.state.shutdown_reader().is_triggered());
        assert!(node.state.chainstate().shutdown_reader().is_triggered());
        let services = node
            .services
            .as_ref()
            .ok_or(TestError::Missing("node services"))?;
        assert!(
            services.rpc_threads.is_empty(),
            "a shutdown requested during startup must not start rpc listeners"
        );
        assert!(
            services.event_loop.is_none(),
            "a shutdown requested during startup must not start the event loop"
        );
        assert!(
            services.maintenance_worker.is_none(),
            "a shutdown requested during startup must not start maintenance"
        );
        assert!(
            !node.state.p2p().test_workers_started(),
            "a shutdown requested during startup must not start p2p workers"
        );
        node.shutdown_blocking()?;
        Ok(())
    }

    #[cfg(feature = "pool")]
    mod pool_startup_shutdown {
        use super::*;
        use bitcoin_rs_wire::mining::pool::ShareTarget;

        enum ShutdownTiming {
            Queued,
            DuringStartup,
        }

        struct ClearBootstrapWitness;

        impl Drop for ClearBootstrapWitness {
            fn drop(&mut self) {
                BEFORE_BOOTSTRAP_GENESIS.with(|slot| drop(slot.take()));
            }
        }

        pub(super) fn pooled_config(
            data_dir: &Path,
            pool_listener: &std::net::TcpListener,
        ) -> Result<NodeConfig, TestError> {
            let mut config = isolated_config(data_dir);
            config.mining.payout_script = vec![0x51];
            config.pool = Some(crate::config::PoolConfig {
                datadir: data_dir.with_file_name("pool"),
                v1_bind: Some(pool_listener.local_addr()?),
                sv2_bind: None,
                sv2_authority_key: None,
                allow_non_loopback: false,
                solo: false,
                max_connections: 128,
                max_connections_per_ip: 8,
                share_difficulty: "1".to_owned(),
                share_target: ShareTarget::from_pool_difficulty_decimal("1")?,
                window_work: 1_000,
                fee_bps: 0,
                reward_script: vec![0x51],
                maturity: 100,
                payout_confirmations: 6,
                reorg_watch_depth: 1_000,
                min_payout_sat: 1_000,
                max_payout_outputs: 10,
            });
            Ok(config)
        }

        // POOL-09
        #[test]
        fn pool_drain_ends_at_the_shared_teardown_deadline() -> Result<(), TestError> {
            let temp = tempfile::tempdir()?;
            let pool_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let config = pooled_config(&temp.path().join("node"), &pool_listener)?;
            let mut state = NodeState::open(config, None)?;
            let control: Arc<dyn MiningControl> =
                Arc::new(bitcoin_rs_wire::mining::FakeMiningControl::default());
            let Some(mut pool) = crate::pool::PoolService::prepare(&state, &control)? else {
                return Err(TestError::Missing("enabled pool must prepare a service"));
            };
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel::<()>();
            pool.test_install_worker(
                thread::Builder::new()
                    .name("pool-reconcile-blocked".into())
                    .spawn(move || {
                        let _ = entered_tx.send(());
                        let _ = release_rx.recv();
                    })?,
            );
            entered_rx
                .recv_timeout(WITNESS_BOUND)
                .map_err(|_| TestError::Timeout("the synthetic pool worker never blocked"))?;
            let mut services = NodeServices::default();
            services.event_loop = Some(
                thread::Builder::new()
                    .name("bitcoin-rs-event-loop".into())
                    .spawn(|| std::thread::sleep(Duration::from_secs(3)))?,
            );
            services.pool = Some(pool);
            let started = std::time::Instant::now();
            let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
            let elapsed = started.elapsed();
            let _ = release_tx.send(());
            let error = result.err().ok_or(TestError::UnexpectedSuccess(
                "teardown with a pool worker blocked past the deadline succeeded",
            ))?;
            assert!(
                matches!(error, RunError::PoolShutdownDeadlineExceeded),
                "the pool must report its own deadline miss, not {error:?}"
            );
            assert!(
                elapsed < DRAIN_DEADLINE + Duration::from_secs(2),
                "teardown spent {elapsed:?} before the core joins after a producer join that took three seconds"
            );
            Ok(())
        }

        // POOL-09
        #[test]
        fn producer_timeout_abandons_a_blocked_pool_worker() -> Result<(), TestError> {
            let temp = tempfile::tempdir()?;
            let pool_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let config = pooled_config(&temp.path().join("node"), &pool_listener)?;
            let mut state = NodeState::open(config, None)?;
            let control: Arc<dyn MiningControl> =
                Arc::new(bitcoin_rs_wire::mining::FakeMiningControl::default());
            let Some(mut pool) = crate::pool::PoolService::prepare(&state, &control)? else {
                return Err(TestError::Missing("enabled pool must prepare a service"));
            };
            let (entered_tx, entered_rx) = mpsc::channel();
            let (pool_release_tx, pool_release_rx) = mpsc::channel::<()>();
            pool.test_install_worker(
                thread::Builder::new()
                    .name("pool-reconcile-blocked".into())
                    .spawn(move || {
                        let _ = entered_tx.send(());
                        let _ = pool_release_rx.recv();
                    })?,
            );
            entered_rx
                .recv_timeout(WITNESS_BOUND)
                .map_err(|_| TestError::Timeout("the synthetic pool worker never blocked"))?;
            let (event_loop_release_tx, event_loop_release_rx) = mpsc::channel::<()>();
            let mut services = NodeServices::default();
            services.event_loop = Some(
                thread::Builder::new()
                    .name("bitcoin-rs-event-loop".into())
                    .spawn(move || {
                        let _ = event_loop_release_rx.recv();
                    })?,
            );
            services.pool = Some(pool);
            let started = std::time::Instant::now();
            let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
            let pool_detached = services.pool.is_none();
            drop(services);
            let elapsed = started.elapsed();
            let _ = pool_release_tx.send(());
            let _ = event_loop_release_tx.send(());
            assert!(
                matches!(
                    result,
                    Err(RunError::ShutdownJoinTimeout {
                        worker: "event loop"
                    })
                ),
                "teardown with a blocked event loop must report the event loop timeout, not {result:?}"
            );
            assert!(
                elapsed < DRAIN_DEADLINE + Duration::from_secs(2),
                "teardown and drop spent {elapsed:?} with the pool worker and event loop still blocked"
            );
            assert!(
                pool_detached,
                "teardown must detach the pool from services when it abandons the pool after a producer timeout"
            );
            Ok(())
        }

        // POOL-09
        #[test]
        fn pool_cancels_before_producer_joins_and_drains_within_shared_deadline()
        -> Result<(), TestError> {
            let temp = tempfile::tempdir()?;
            let pool_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let config = pooled_config(&temp.path().join("node"), &pool_listener)?;
            let mut state = NodeState::open(config, None)?;
            let (current, previous) = seed_checkpoint(&state)?;
            let control: Arc<dyn MiningControl> = Arc::new(crate::MiningCoordinator::new(
                state.mempool_reader(),
                state.chainstate(),
                state.mining_block_memory(),
                state.stable_read(),
                state.chain_followers(),
                vec![0x51],
                bitcoin_rs_wire::mining::CoinbaseReserve::external(0),
            ));
            let Some(mut pool) = crate::pool::PoolService::prepare(&state, &control)? else {
                return Err(TestError::Missing("enabled pool must prepare a service"));
            };
            pool.test_install_v1_listener(pool_listener);
            pool.start()?;
            let pool_cancel = pool.cancel_reader();
            let (release_tx, release_rx) = mpsc::channel::<()>();
            let mut services = NodeServices::default();
            services.event_loop = Some(
                thread::Builder::new()
                    .name("bitcoin-rs-event-loop".into())
                    .spawn(move || {
                        let _ = release_rx.recv();
                    })?,
            );
            services.pool = Some(pool);
            let (result_tx, result_rx) = mpsc::channel();
            let teardown = thread::Builder::new()
                .name("teardown-witness".into())
                .spawn(move || {
                    let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
                    let _ = result_tx.send(result);
                })?;
            let cancelled_before_producer = pool_cancel
                .closed()
                .recv_timeout(DRAIN_DEADLINE.saturating_sub(Duration::from_secs(1)));
            let _ = release_tx.send(());
            let result = result_rx
                .recv_timeout(DRAIN_DEADLINE + WITNESS_BOUND)
                .map_err(|_| TestError::Timeout("teardown with healthy pool did not finish"))?;
            teardown.join().map_err(|_| TestError::ThreadPanicked)?;
            assert_eq!(
                cancelled_before_producer,
                Err(crossbeam_channel::RecvTimeoutError::Disconnected),
                "pool cancellation must fire before waiting for commit producers to join"
            );
            result?;
            assert_ne!(
                std::fs::read(&current)?,
                previous,
                "a healthy pool that drained during producer join must allow the clean checkpoint"
            );
            Ok(())
        }

        fn require_initial_template_before_shutdown(
            timing: ShutdownTiming,
        ) -> Result<(), TestError> {
            let temp = tempfile::tempdir()?;
            let pool_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
            let config = pooled_config(&temp.path().join("node"), &pool_listener)?;
            let genesis = config.network.genesis_block_hash();
            let (shutdown_tx, shutdown_rx) = crossbeam_channel::bounded(1);
            let send_at_witness = match timing {
                ShutdownTiming::Queued => {
                    shutdown_tx.send(())?;
                    None
                }
                ShutdownTiming::DuringStartup => Some(shutdown_tx),
            };
            let _clear_witness = ClearBootstrapWitness;
            BEFORE_BOOTSTRAP_GENESIS.with(|slot| {
                slot.set(Some(Box::new(move |pending| {
                    if let Some(sender) = send_at_witness {
                        assert_eq!(sender.try_send(()), Ok(()));
                    }
                    assert_eq!(
                        pending.closed().recv_timeout(WITNESS_BOUND),
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected),
                        "the real forwarder must record shutdown before genesis"
                    );
                    drop(pool_listener);
                })));
            });

            let node = start_node(
                config,
                RuntimeInputs::default().with_shutdown(shutdown_rx),
                false,
            )?;
            let mining_info = node.mining_control()?.mining_info()?;
            assert_eq!(
                mining_info
                    .last_candidate
                    .map(|candidate| candidate.transactions),
                Some(1),
                "the pool must assemble a coinbase-only template for the fresh chain"
            );
            assert_eq!(
                node.state
                    .durable_head()
                    .load()?
                    .map(|head| (head.tip, head.height)),
                Some((genesis, 0))
            );
            assert!(node.state.shutdown_reader().is_triggered());
            assert!(node.state.chainstate().shutdown_reader().is_triggered());
            node.shutdown_blocking()?;
            Ok(())
        }

        #[test]
        fn queued_shutdown_is_applied_after_pool_initial_template() -> Result<(), TestError> {
            require_initial_template_before_shutdown(ShutdownTiming::Queued)
        }

        #[test]
        fn startup_shutdown_is_applied_after_pool_initial_template() -> Result<(), TestError> {
            require_initial_template_before_shutdown(ShutdownTiming::DuringStartup)
        }
    }

    #[test]
    fn repeated_teardown_and_drop_join_workers_once() -> Result<(), TestError> {
        shutdown::take_shutdown_stages_reached();
        let joins = Arc::new(AtomicUsize::new(0));
        let worker_joins = Arc::clone(&joins);
        let mut services = NodeServices::default();
        services.tx_ingress = Some(std::thread::spawn(move || {
            worker_joins.fetch_add(1, Ordering::Release);
        }));
        services.teardown(None, TeardownMode::StartupAbort)?;
        services.teardown(None, TeardownMode::StartupAbort)?;
        drop(services);
        assert_eq!(joins.load(Ordering::Acquire), 1);
        assert_eq!(shutdown::take_shutdown_stages_reached(), 1);
        Ok(())
    }

    #[test]
    fn startup_rollback_joins_workers_and_preserves_checkpoint() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("startup-rollback"));
        let state = NodeState::open(config.clone(), None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let shutdown = state.chainstate().shutdown_reader();
        let exited = Arc::new(AtomicBool::new(false));
        let worker_exited = Arc::clone(&exited);
        let worker = std::thread::spawn(move || {
            while !shutdown.is_triggered() {
                std::thread::yield_now();
            }
            worker_exited.store(true, Ordering::Release);
        });
        let mut guard = StartupGuard {
            state: Some(state),
            services: NodeServices::default(),
        };
        guard.services.tx_ingress = Some(worker);
        drop(guard);
        assert!(exited.load(Ordering::Acquire));
        assert_eq!(std::fs::read(current)?, previous);
        let resumed = NodeState::open(config, None)?;
        assert_eq!(
            resumed.resume_source(),
            crate::state::ResumeSource::Checkpoint
        );
        Ok(())
    }

    #[test]
    fn explicit_shutdown_joins_index_worker_before_clean_checkpoint() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let mut config = isolated_config(&temp.path().join("node-index-join"));
        config.indexes.txindex = true;
        let node = start_node(config, RuntimeInputs::default(), true)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while matches!(
            node.state.derived_index_status().capability().state,
            bitcoin_rs_index::CapabilityState::Opening
        ) {
            assert!(
                std::time::Instant::now() < deadline,
                "txindex lifecycle remained Opening"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let joined = node.state.index_worker_joined();
        let worker_joined_before_checkpoint = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&worker_joined_before_checkpoint);
        inject_before_clean_checkpoint(move || {
            flag.store(joined.load(Ordering::Acquire), Ordering::Release);
        });

        node.shutdown_blocking()?;

        assert!(
            worker_joined_before_checkpoint.load(Ordering::Acquire),
            "the derived-index worker must be stopped and joined before the \
         clean checkpoint publishes"
        );
        Ok(())
    }

    #[test]
    fn teardown_stops_writer_commits_once_index_shutdown_begins() -> Result<(), TestError> {
        struct GatedCommit;
        impl bitcoin_rs_chain::mutation::ConnectObserver for GatedCommit {
            type Change = ();
            type Error = std::convert::Infallible;
            fn begin(&self) -> Result<Self::Change, bitcoin_rs_chain::ApplyError> {
                Ok(())
            }
            fn connected(
                &self,
                _: &BlockImage,
                _: &bitcoin_rs_chain::ConnectOutcome,
            ) -> Result<(), Self::Error> {
                Ok(())
            }
            fn finish(&self, _: Self::Change) -> Result<(), bitcoin_rs_chain::ApplyError> {
                Ok(())
            }
        }
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-writer-stop"));
        let mut state = NodeState::open(config, None)?;
        let (_current, _previous) = seed_checkpoint(&state)?;
        let genesis_tip = state
            .durable_head()
            .load()?
            .map(|head| (head.tip, head.height));
        let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
        let child = BlockImage::from_local(
            bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at(
                genesis.block_hash(),
                1,
            )?,
        );
        let chain = state.chainstate();
        let (release_tx, release_rx) = mpsc::sync_channel(0);
        let (done_tx, done_rx) = mpsc::sync_channel(0);
        let writer = thread::Builder::new()
            .name("bitcoin-rs-teardown-writer-probe".into())
            .spawn(move || {
                assert!(
                    release_rx.recv().is_ok(),
                    "teardown must signal index shutdown start"
                );
                let committed = chain.connect_window(&[&child], &GatedCommit).is_ok();
                assert!(
                    done_tx.send(committed).is_ok(),
                    "teardown waits for the gated commit"
                );
            })?;
        inject_before_index_shutdown(move || {
            assert!(
                release_tx.send(()).is_ok(),
                "the gated writer must be waiting for index shutdown"
            );
            assert!(
                done_rx.recv().is_ok(),
                "the gated writer must answer before teardown continues"
            );
        });
        let mut services = NodeServices::default();
        let teardown_result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);
        writer.join().map_err(|_| TestError::ThreadPanicked)?;
        teardown_result?;
        assert_eq!(
            state
                .durable_head()
                .load()?
                .map(|head| (head.tip, head.height)),
            genesis_tip,
            "no commit may land after index shutdown begins"
        );
        Ok(())
    }

    // EMB-09
    #[test]
    fn a_queued_shutdown_wake_does_not_block_teardown() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-forwarder"));
        let (shutdown_tx, shutdown_rx) = crossbeam_channel::bounded(1);
        let node = start_node(
            config.clone(),
            RuntimeInputs::default().with_shutdown(shutdown_rx),
            false,
        )?;

        let _ = shutdown_tx.send(());
        node.shutdown_blocking()?;

        let reopened = NodeState::open(config, None)?;
        drop(reopened);
        drop(shutdown_tx);
        Ok(())
    }

    // EMB-01
    #[test]
    fn recovery_closure_stops_the_node_run_loop() -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-recovery-exit"));
        let node = start_node(config, RuntimeInputs::default(), false)?;

        node.state.chainstate().fail_closed_for_recovery();

        let deadline = std::time::Instant::now() + WITNESS_BOUND;
        loop {
            let exited = node
                .services
                .as_ref()
                .and_then(|services| services.event_loop.as_ref())
                .is_some_and(|handle| handle.is_finished());
            if exited {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the event loop kept running after a chainstate recovery closure"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            node.state.shutdown_reader().is_triggered(),
            "a recovery closure must raise the node shutdown latch"
        );

        match node.shutdown_blocking() {
            Err(crate::embed::NodeError::ClosedForRecovery) => {}
            other => panic!("a recovery closure must not tear down as a clean shutdown: {other:?}"),
        }
        Ok(())
    }

    // SYNC-04
    #[test]
    fn fatal_settlement_teardown_skips_the_checkpoint_and_answers_an_error() -> Result<(), TestError>
    {
        type CloseChain = Box<dyn Fn(&bitcoin_rs_chain::Chainstate)>;
        let variants: Vec<(&str, CloseChain)> = vec![
            (
                "fatal-settlement",
                Box::new(|chain: &bitcoin_rs_chain::Chainstate| chain.fail_closed_for_recovery()),
            ),
            (
                "graceful-close",
                Box::new(|chain: &bitcoin_rs_chain::Chainstate| {
                    drop(chain.close());
                }),
            ),
        ];
        for (variant, close) in variants {
            let temp = tempfile::tempdir()?;
            let config = isolated_config(&temp.path().join(variant));
            let state = NodeState::open(config.clone(), None)?;
            let (current, previous) = seed_checkpoint(&state)?;
            drop(state);

            let node = start_node(config.clone(), RuntimeInputs::default(), false)?;
            let chain = node.state.chainstate();
            close(&chain);
            drop(chain);
            let deadline = std::time::Instant::now() + WITNESS_BOUND;
            loop {
                let exited = node
                    .services
                    .as_ref()
                    .and_then(|services| services.event_loop.as_ref())
                    .is_some_and(|handle| handle.is_finished());
                if exited {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the event loop kept running after the chainstate closure"
                );
                thread::sleep(Duration::from_millis(10));
            }

            match node.shutdown_blocking() {
                Err(crate::embed::NodeError::ClosedForRecovery) => {}
                other => {
                    panic!("a closed chainstate must not tear down as a clean shutdown: {other:?}")
                }
            }
            assert_eq!(
                std::fs::read(&current)?,
                previous,
                "the closed chainstate must not publish a fresh checkpoint"
            );
            let reopened = NodeState::open(config, None)?;
            assert_eq!(
                reopened.resume_source(),
                crate::state::ResumeSource::Checkpoint,
                "restart must replay from the checkpoint published before the closure"
            );
        }
        Ok(())
    }

    // SYNC-04
    #[test]
    fn recovery_closure_during_teardown_skips_the_checkpoint_and_answers_an_error()
    -> Result<(), TestError> {
        let temp = tempfile::tempdir()?;
        let config = isolated_config(&temp.path().join("node-recovery-recheck"));
        let state = NodeState::open(config.clone(), None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let snapshot = state.data_dir().join("mempool-snapshot.dat");
        assert!(
            !snapshot.exists(),
            "the fixture must not start from a stored mempool snapshot"
        );
        drop(state);

        let node = start_node(config, RuntimeInputs::default(), false)?;
        let chain = node.state.chainstate();
        inject_before_recovery_recheck(move || chain.fail_closed_for_recovery());

        match node.shutdown_blocking() {
            Err(crate::embed::NodeError::ClosedForRecovery) => {}
            other => panic!(
                "a chainstate closed while teardown joins its workers must not exit cleanly: {other:?}"
            ),
        }
        assert_eq!(
            std::fs::read(&current)?,
            previous,
            "a chainstate closed during teardown must not publish a fresh checkpoint"
        );
        assert!(
            !snapshot.exists(),
            "a chainstate closed during teardown must not save the mempool snapshot"
        );
        Ok(())
    }
    const WITNESS_BOUND: Duration = Duration::from_secs(10);
    const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);

    struct BodyGateState {
        armed: bool,
        entered: bool,
        released: bool,
    }

    struct BodyGate {
        state: Mutex<BodyGateState>,
        cvar: Condvar,
    }

    impl BodyGate {
        fn new() -> Self {
            Self {
                state: Mutex::new(BodyGateState {
                    armed: false,
                    entered: false,
                    released: false,
                }),
                cvar: Condvar::new(),
            }
        }

        fn lock(&self) -> std::sync::MutexGuard<'_, BodyGateState> {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        fn arm(&self) {
            let mut state = self.lock();
            state.armed = true;
            state.entered = false;
            state.released = false;
        }

        fn hold(&self) {
            let mut state = self.lock();
            if !state.armed {
                return;
            }
            state.entered = true;
            self.cvar.notify_all();
            while !state.released {
                state = self
                    .cvar
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }

        fn wait_entered(&self, timeout: Duration) -> bool {
            let deadline = std::time::Instant::now() + timeout;
            let mut state = self.lock();
            while !state.entered {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let (next, _) = self
                    .cvar
                    .wait_timeout(state, remaining)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state = next;
            }
            state.entered
        }

        fn release(&self) {
            let mut state = self.lock();
            state.armed = false;
            state.released = true;
            self.cvar.notify_all();
        }
    }

    struct HoldingBodies {
        inner: Arc<dyn BlockBodyStore>,
        gate: Arc<BodyGate>,
    }

    impl BlockBodyStore for HoldingBodies {
        fn load_staged_body(
            &self,
            height: u32,
            hash: Hash256,
            position: Option<BlockFilePosition>,
        ) -> std::result::Result<Option<Vec<u8>>, StorageError> {
            self.inner.load_staged_body(height, hash, position)
        }

        fn stage_block_body(
            &self,
            height: u32,
            hash: Hash256,
            body: &[u8],
        ) -> std::result::Result<Option<BlockFilePosition>, StorageError> {
            self.inner.stage_block_body(height, hash, body)
        }

        fn persist_block_body(
            &self,
            height: u32,
            hash: Hash256,
            body: &[u8],
        ) -> std::result::Result<(), StorageError> {
            self.inner.persist_block_body(height, hash, body)
        }

        fn persist_block_body_value(
            &self,
            height: u32,
            hash: Hash256,
            body: bytes::Bytes,
        ) -> std::result::Result<(), StorageError> {
            self.inner.persist_block_body_value(height, hash, body)
        }

        fn load_block_body(
            &self,
            height: u32,
            hash: Hash256,
        ) -> std::result::Result<Option<Vec<u8>>, StorageError> {
            self.inner.load_block_body(height, hash)
        }

        fn load_block_body_for_verification(
            &self,
            height: u32,
            hash: Hash256,
        ) -> std::result::Result<Option<Vec<u8>>, StorageError> {
            self.inner.load_block_body_for_verification(height, hash)
        }

        fn load_block_body_for_verification_bounded(
            &self,
            height: u32,
            hash: Hash256,
            max_bytes: usize,
        ) -> std::result::Result<Option<Vec<u8>>, BoundedReadError> {
            self.gate.hold();
            self.inner
                .load_block_body_for_verification_bounded(height, hash, max_bytes)
        }

        fn load_block_body_bounded(
            &self,
            height: u32,
            hash: Hash256,
            max_bytes: usize,
        ) -> std::result::Result<Option<Vec<u8>>, BoundedReadError> {
            self.inner.load_block_body_bounded(height, hash, max_bytes)
        }

        fn reader(&self) -> std::result::Result<Box<dyn BlockBodyReader + '_>, StorageError> {
            self.inner.reader()
        }

        fn undo_record(
            &self,
            height: u32,
            hash: Hash256,
        ) -> std::result::Result<Option<Vec<u8>>, StorageError> {
            self.inner.undo_record(height, hash)
        }

        fn load_block_body_range(
            &self,
            height: u32,
            hash: Hash256,
            offset: u32,
            len: u32,
        ) -> std::result::Result<Option<Vec<u8>>, StorageError> {
            self.inner.load_block_body_range(height, hash, offset, len)
        }

        fn block_body_metadata(
            &self,
            height: u32,
            hash: Hash256,
        ) -> std::result::Result<Option<BlockBodyMetadata>, StorageError> {
            self.inner.block_body_metadata(height, hash)
        }

        fn append_cursor(&self) -> Option<BodyExtent> {
            self.inner.append_cursor()
        }

        fn block_position(
            &self,
            height: u32,
            hash: Hash256,
        ) -> std::result::Result<Option<BlockFilePosition>, StorageError> {
            self.inner.block_position(height, hash)
        }

        fn disk_usage(&self) -> Option<u64> {
            self.inner.disk_usage()
        }

        fn sync(&self) -> std::result::Result<(), StorageError> {
            self.inner.sync()
        }

        fn flush_index(&self) -> std::result::Result<(), StorageError> {
            self.inner.flush_index()
        }
    }

    struct BoundedThread<T> {
        name: &'static str,
        handle: JoinHandle<T>,
        done: Receiver<()>,
    }

    impl<T: Send + 'static> BoundedThread<T> {
        fn spawn(
            name: &'static str,
            body: impl FnOnce() -> T + Send + 'static,
        ) -> Result<Self, TestError> {
            let (done_tx, done) = mpsc::channel();
            let handle = thread::Builder::new()
                .name(name.to_owned())
                .spawn(move || {
                    let output = body();
                    let _ = done_tx.send(());
                    output
                })?;
            Ok(Self { name, handle, done })
        }

        fn finish(self) -> Result<T, TestError> {
            let name = self.name;
            match self.done.recv_timeout(WITNESS_BOUND) {
                Err(RecvTimeoutError::Timeout) => Err(TestError::Timeout(name)),
                Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                    self.handle.join().map_err(|_| TestError::ThreadPanicked)
                }
            }
        }
    }

    struct ServedWitness {
        stop: Box<dyn Fn() + Send>,
        gate: Option<Arc<BodyGate>>,
        server: Option<BoundedThread<std::io::Result<()>>>,
        client: Option<BoundedThread<Result<String, TestError>>>,
        client_socket: Option<TcpStream>,
    }

    impl ServedWitness {
        fn new(stop: impl Fn() + Send + 'static, gate: Option<Arc<BodyGate>>) -> Self {
            Self {
                stop: Box::new(stop),
                gate,
                server: None,
                client: None,
                client_socket: None,
            }
        }

        fn serve(
            &mut self,
            server: RpcServer,
            shutdown: bitcoin_rs_consensus::latch::LatchReader,
        ) -> Result<(), TestError> {
            self.server = Some(BoundedThread::spawn("verifychain-rpc-server", move || {
                server.serve_with_shutdown(shutdown)
            })?);
            Ok(())
        }

        fn send(&mut self, addr: SocketAddr) -> Result<(), TestError> {
            let socket = TcpStream::connect(addr)?;
            socket.set_read_timeout(Some(SOCKET_TIMEOUT))?;
            socket.set_write_timeout(Some(SOCKET_TIMEOUT))?;
            self.client_socket = Some(socket.try_clone()?);
            self.client = Some(BoundedThread::spawn("verifychain-client", move || {
                send_verifychain(socket)
            })?);
            Ok(())
        }

        fn finish_server(&mut self) -> Result<(), TestError> {
            let Some(server) = self.server.take() else {
                return Err(TestError::Missing("RPC server"));
            };
            server.finish()??;
            Ok(())
        }

        fn finish_client(&mut self) -> Result<String, TestError> {
            let Some(client) = self.client.take() else {
                return Err(TestError::Missing("verifychain request"));
            };
            client.finish()?
        }
    }

    impl Drop for ServedWitness {
        fn drop(&mut self) {
            (self.stop)();
            if let Some(server) = self.server.take() {
                let _ = server.finish();
            }
            if let Some(gate) = &self.gate {
                gate.release();
            }
            if let Some(socket) = &self.client_socket {
                let _ = socket.shutdown(Shutdown::Both);
            }
            if let Some(client) = self.client.take() {
                let _ = client.finish();
            }
        }
    }

    fn send_verifychain(socket: TcpStream) -> Result<String, TestError> {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"verifychain","params":[0,1]}"#;
        send_authenticated(socket, body)
    }

    fn write_authenticated_head(socket: &mut TcpStream, body_len: usize) -> io::Result<()> {
        write!(
            socket,
            "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dXNlcjpwYXNzd29yZA==\r\nContent-Length: {body_len}\r\nConnection: close\r\n\r\n"
        )
    }

    fn read_response(socket: &mut TcpStream) -> Result<String, TestError> {
        let mut response = String::new();
        socket.read_to_string(&mut response)?;
        Ok(response)
    }

    fn send_authenticated(mut socket: TcpStream, body: &str) -> Result<String, TestError> {
        write_authenticated_head(&mut socket, body.len())?;
        write!(socket, "{body}")?;
        socket.shutdown(Shutdown::Write)?;
        read_response(&mut socket)
    }

    fn send_authenticated_without_body(
        mut socket: TcpStream,
        body: &str,
    ) -> Result<String, TestError> {
        write_authenticated_head(&mut socket, body.len())?;
        socket.shutdown(Shutdown::Write)?;
        read_response(&mut socket)
    }

    fn assert_socket_error(response: &str, message: &str) -> Result<(), TestError> {
        use sonic_rs::JsonValueTrait;

        if !response.starts_with("HTTP/1.1 200 OK\r\n") {
            return Err(TestError::ExpectationFailed(
                "a JSON-RPC 2.0 error answers HTTP 200",
            ));
        }
        let (_, payload) = response
            .split_once("\r\n\r\n")
            .ok_or(TestError::Missing("HTTP response body"))?;
        let value: sonic_rs::Value = sonic_rs::from_str(payload)?;
        if value.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
            return Err(TestError::ExpectationFailed(
                "the reply is not a JSON-RPC 2.0 envelope",
            ));
        }
        if value.get("id").and_then(JsonValueTrait::as_i64) != Some(1) {
            return Err(TestError::ExpectationFailed("the reply does not echo id 1"));
        }
        if value.get("result").is_some() {
            return Err(TestError::ExpectationFailed("the reply carries a result"));
        }
        let error = value
            .get("error")
            .ok_or(TestError::Missing("JSON-RPC error payload"))?;
        if error.get("code").and_then(JsonValueTrait::as_i64) != Some(-1) {
            return Err(TestError::ExpectationFailed(
                "the error is not Core's misc code -1",
            ));
        }
        if error.get("message").and_then(|v| v.as_str()) != Some(message) {
            return Err(TestError::ExpectationFailed(
                "the error message is not as expected",
            ));
        }
        Ok(())
    }

    fn apply_regtest_chain(state: &NodeState) -> Result<(), TestError> {
        let genesis = BlockImage::from_local(
            bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block(),
        );
        state.apply_block(&genesis)?;
        let mut previous = genesis.block_hash();
        for height in 1..=3 {
            let block = BlockImage::from_local(
                bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at(previous, height)?,
            );
            state.apply_block(&block)?;
            previous = block.block_hash();
        }
        Ok(())
    }

    fn bind_test_rpc(state: &NodeState) -> Result<RpcServer, TestError> {
        let coordinator = Arc::new(crate::MiningCoordinator::new(
            state.mempool_reader(),
            state.chainstate(),
            state.mining_block_memory(),
            state.stable_read(),
            state.chain_followers(),
            super::final_payout_script(state.config()),
            state.config().mining.coinbase_reserve,
        ));
        let mining_control: Arc<dyn bitcoin_rs_wire::mining::MiningControl> = coordinator;
        let handles = rpc_context_handles(
            state,
            &mining_control,
            state.block_body_source()?,
            bitcoin_rs_wire::context::PoolHandles::default(),
        );
        let mut bindings = bind_rpc(state, handles, state.sync(), None)?;
        assert_eq!(bindings.listeners.len(), 1);
        Ok(bindings.listeners.remove(0).0)
    }
    #[cfg(feature = "pool")]
    #[test]
    fn final_payout_script_prefers_pool_when_values_differ() {
        use crate::config::PoolConfig;

        let mut config = NodeConfig::default_for_network(crate::Network::Regtest);
        config.mining.payout_script = vec![0x51];
        let pool = PoolConfig {
            datadir: std::path::PathBuf::from("/tmp/btcrs-pool-regression"),
            v1_bind: None,
            sv2_bind: None,
            sv2_authority_key: None,
            allow_non_loopback: false,
            solo: false,
            max_connections: 1,
            max_connections_per_ip: 1,
            share_difficulty: String::from("1"),
            share_target: bitcoin_rs_wire::mining::pool::ShareTarget::from_pool_difficulty_decimal(
                "1",
            )
            .unwrap_or_else(|error| panic!("fixed test difficulty parses: {error}")),
            window_work: 1,
            fee_bps: 0,
            reward_script: vec![0x52],
            maturity: 100,
            payout_confirmations: 1,
            reorg_watch_depth: 100,
            min_payout_sat: 546,
            max_payout_outputs: 1,
        };
        config.pool = Some(pool);
        assert_eq!(super::final_payout_script(&config), vec![0x52]);
        config.pool = None;
        assert_eq!(super::final_payout_script(&config), vec![0x51]);
    }

    #[cfg(feature = "pool")]
    #[test]
    fn teardown_shuts_down_pool_when_prune_worker_times_out() -> Result<(), TestError> {
        use bitcoin_rs_wire::context::{PruneResult, PruneService, PruneServiceError, PruneStatus};
        use bitcoin_rs_wire::mining::pool::ShareTarget;

        struct StalledPruneService {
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
                let _ = self.entered_tx.send(());
                let _ = self.release_rx.recv();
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

        let temp = tempfile::tempdir()?;
        let pool_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let pool_addr = pool_listener.local_addr()?;
        let pool_datadir = temp.path().join("pool");
        let mut config = isolated_config(&temp.path().join("node-prune-timeout-pool"));
        config.mining.payout_script = vec![0x51];
        config.pool = Some(crate::config::PoolConfig {
            datadir: pool_datadir.clone(),
            v1_bind: Some(pool_addr),
            sv2_bind: None,
            sv2_authority_key: None,
            allow_non_loopback: false,
            solo: false,
            max_connections: 128,
            max_connections_per_ip: 8,
            share_difficulty: "1".to_owned(),
            share_target: ShareTarget::from_pool_difficulty_decimal("1")?,
            window_work: 1_000,
            fee_bps: 0,
            reward_script: vec![0x51],
            maturity: 100,
            payout_confirmations: 6,
            reorg_watch_depth: 1_000,
            min_payout_sat: 1_000,
            max_payout_outputs: 10,
        });
        let mut state = NodeState::open(config, None)?;
        let (current, previous) = seed_checkpoint(&state)?;
        let coordinator = Arc::new(crate::MiningCoordinator::new(
            state.mempool_reader(),
            state.chainstate(),
            state.mining_block_memory(),
            state.stable_read(),
            state.chain_followers(),
            final_payout_script(state.config()),
            state.config().mining.coinbase_reserve,
        ));
        let control: Arc<dyn bitcoin_rs_wire::mining::MiningControl> = coordinator;
        let Some(mut pool) = crate::pool::PoolService::prepare(&state, &control)? else {
            return Err(TestError::Missing("enabled pool service"));
        };
        drop(pool_listener);
        pool.start()?;
        let (entered_tx, entered_rx) = crossbeam_channel::bounded::<()>(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(1);
        let stalled: Arc<dyn PruneService> = Arc::new(StalledPruneService {
            entered_tx,
            release_rx,
        });
        state.install_prune_trigger_for_test(&stalled)?;
        entered_rx
            .recv_timeout(WITNESS_BOUND)
            .map_err(|_| TestError::Timeout("stalled prune worker did not start"))?;

        let mut services = NodeServices::default();
        services.pool = Some(pool);
        let result = services.teardown(Some(&mut state), TeardownMode::CleanShutdown);

        let pool_left_live = services.pool.is_some();
        let pool_lock = crate::state::lock_pool_directory(&pool_datadir);
        let listener_closed = std::net::TcpStream::connect(pool_addr).is_err();
        let checkpoint_bytes = std::fs::read(&current)?;

        let _ = release_tx.send(());
        drop(stalled);
        drop(services);
        drop(state);

        assert!(
            matches!(
                result,
                Err(RunError::ShutdownJoinTimeout {
                    worker: "automatic prune worker"
                })
            ),
            "unexpected teardown result: {result:?}"
        );
        assert!(
            !pool_left_live,
            "teardown must shut down the pool even when the automatic prune worker times out"
        );
        assert!(
            pool_lock.is_ok(),
            "pool datadir lock must be released during teardown, not deferred to Drop: {pool_lock:?}"
        );
        assert!(listener_closed, "pool listener must close during teardown");
        assert_eq!(checkpoint_bytes, previous);
        Ok(())
    }

    #[test]
    fn health_probes_track_the_live_chain_after_rpc_bind() -> Result<(), TestError> {
        use bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at_time;
        use bitcoin_rs_consensus::primitives::{Network, unix_time_secs};

        let dir = tempfile::tempdir()?;
        let mut config = isolated_config(dir.path());
        config.indexes.txindex = false;
        let state = NodeState::open(config, None)?;
        let server = bind_test_rpc(&state)?;
        let addr = server.local_addr()?;
        let chain = state.chainstate();
        let mut witness = ServedWitness::new(move || chain.request_shutdown(), None);
        witness.serve(server, state.shutdown_reader())?;
        let probe = |path: &str| -> io::Result<String> {
            let mut socket = TcpStream::connect(addr)?;
            socket.set_read_timeout(Some(SOCKET_TIMEOUT))?;
            socket.set_write_timeout(Some(SOCKET_TIMEOUT))?;
            write!(
                socket,
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dXNlcjpwYXNzd29yZA==\r\nConnection: close\r\n\r\n"
            )?;
            let mut response = String::new();
            socket.read_to_string(&mut response)?;
            Ok(response)
        };
        assert!(probe("/readyz")?.starts_with("HTTP/1.1 503 "));
        let genesis = Network::Regtest.genesis_block();
        let now = u32::try_from(unix_time_secs())?;
        let child = mined_regtest_child_at_time(genesis.block_hash(), now, 1)?;
        state.apply_block(&BlockImage::from_local(genesis))?;
        state.apply_block(&BlockImage::from_local(child))?;
        assert!(probe("/readyz")?.starts_with("HTTP/1.1 200 "));
        assert!(probe("/healthz")?.starts_with("HTTP/1.1 200 "));
        state.request_shutdown();
        witness.finish_server()
    }

    #[test]
    fn verifychain_socket_cancels_in_flight_walk_on_node_shutdown() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let gate = Arc::new(BodyGate::new());
        let state = NodeState::open_with_body_store(isolated_config(dir.path()), None, {
            let gate = Arc::clone(&gate);
            move |store| {
                let wrapped: Arc<dyn BlockBodyStore> =
                    Arc::new(HoldingBodies { inner: store, gate });
                wrapped
            }
        })?;
        apply_regtest_chain(&state)?;
        let server = bind_test_rpc(&state)?;
        let addr = server.local_addr()?;

        gate.arm();
        let chainstate = state.chainstate();
        let mut witness = ServedWitness::new(
            move || chainstate.request_shutdown(),
            Some(Arc::clone(&gate)),
        );
        witness.serve(server, state.shutdown_reader())?;
        witness.send(addr)?;

        if !gate.wait_entered(WITNESS_BOUND) {
            return Err(TestError::Timeout(
                "the verifier never reached the held body read",
            ));
        }
        state.request_shutdown();
        gate.release();
        witness.finish_server()?;
        let response = witness.finish_client()?;
        assert_socket_error(&response, "Block verification interrupted")
    }

    #[test]
    fn verifychain_socket_reports_recovery_closure() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let state = NodeState::open(isolated_config(dir.path()), None)?;
        apply_regtest_chain(&state)?;
        let server = bind_test_rpc(&state)?;
        let addr = server.local_addr()?;

        let stop = Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new());
        let mut witness = ServedWitness::new(
            {
                let stop = Arc::clone(&stop);
                move || stop.trigger()
            },
            None,
        );
        witness.serve(server, stop.reader())?;
        state.chainstate().fail_closed_for_recovery();
        witness.send(addr)?;
        let response = witness.finish_client()?;
        stop.trigger();
        witness.finish_server()?;
        assert_socket_error(&response, "Chainstate is unavailable for verification")
    }
}
