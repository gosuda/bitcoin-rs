use alloc::sync::Arc;
#[cfg(any(test, feature = "test-seam"))]
use arc_swap::ArcSwapOption;
use bitcoin_rs_chain::chain::{BlockTreeReader, TipReader, TipSnapshot, softfork_state};
use bitcoin_rs_consensus::latch::LatchReader;
#[cfg(any(test, feature = "test-seam"))]
use bitcoin_rs_consensus::latch::LatchWriter;
use bitcoin_rs_consensus::verify_block::RuleProfile;
#[cfg(any(test, feature = "test-seam"))]
use bitcoin_rs_mempool::BodyInterest;
use bitcoin_rs_mempool::{AdmissionChain, ChainAdmissionSnapshot, MempoolGateway, PrevoutMeta};
use bitcoin_rs_storage::block_body::{BlockBodyReadError, BlockBodySource};

use crate::mining::MiningControl;
#[cfg(feature = "pool")]
use crate::mining::pool::ledger as pool_ledger;
use bitcoin_rs_consensus::primitives::{
    BlockHash, CompactTarget, Hash256, Network, OutPoint, Tx, TxIn, TxOut, Txid, consensus_bytes,
    layout::ParsedBlock, unix_time_secs,
};
#[cfg(any(test, feature = "test-seam"))]
use bitcoin_rs_mempool::{Mempool, MempoolLimits, MempoolObserver};

use crate::error::RpcError;

use crate::compressed_tx::{
    LookupError, MAX_CUMULATIVE_BODY_BYTES, MAX_CUMULATIVE_BODY_LOADS, MAX_RESOLVER_STATE_BYTES,
    MAX_RETAINED_BODIES, MAX_RETAINED_BODY_BYTES, MAX_RETAINED_BYTES_TOTAL,
    MAX_RETAINED_INDEX_BYTES, PrevoutResolver, ResolvedPrevout,
};

use bitcoin::hex::DisplayHex as _;
#[cfg(any(test, feature = "test-seam"))]
use bitcoin_rs_consensus::ValidationEngine;
#[cfg(test)]
use bitcoin_rs_consensus::primitives::{Amount, Script};
use core::fmt;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use hashbrown::HashMap;
use parking_lot::Mutex;
#[cfg(any(test, feature = "test-seam"))]
use parking_lot::RwLock;
use std::path::PathBuf;
use std::time::Instant;

/// Core `sendrawtransaction` default `maxfeerate`: 0.1 BTC/kvB in sat/kvB.
pub const DEFAULT_MAX_RAW_TX_FEE_RATE_SAT_PER_KVB: u64 = 10_000_000;

const MAX_CONCURRENT_BLOCK_RENDERS: usize = 2;

#[derive(Debug)]
struct BlockRenderBudget {
    in_flight: AtomicUsize,
}

impl BlockRenderBudget {
    const fn new() -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
        }
    }

    fn try_acquire(self: &Arc<Self>) -> Option<BlockRenderPermit> {
        let mut in_flight = self.in_flight.load(Ordering::Acquire);
        loop {
            if in_flight >= MAX_CONCURRENT_BLOCK_RENDERS {
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                in_flight,
                in_flight + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(BlockRenderPermit {
                        budget: Arc::clone(self),
                    });
                }
                Err(actual) => in_flight = actual,
            }
        }
    }
}

pub(crate) struct BlockRenderPermit {
    budget: Arc<BlockRenderBudget>,
}

impl Drop for BlockRenderPermit {
    fn drop(&mut self) {
        let previous = self.budget.in_flight.fetch_sub(1, Ordering::Release);
        debug_assert!(previous > 0, "block render permit count underflowed");
    }
}

use bitcoin_rs_index::block_log::{
    BlockLogReader, BlockRecord, record_at_height, record_at_height_hash,
};
use bitcoin_rs_index::query_api::RollbackWarningSource;

#[derive(Debug)]
pub struct SyncProgress {
    pub network: Network,
    pub blocks: u32,
    pub headers: u32,
    pub best_block_hash: Hash256,
    pub difficulty: f64,
    pub time: u64,
    pub median_time: u64,
    pub verification_progress: f64,
    pub initial_block_download: bool,
    pub chain_work: String,
    pub size_on_disk: u64,
    pub pruned: bool,
    pub prune_height: Option<u32>,
    pub automatic_pruning: Option<bool>,
    pub prune_target_size: Option<u64>,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct PruneStatus {
    pub pruned: bool,
    pub pruneheight: Option<u32>,
    pub automatic_pruning: Option<bool>,
    pub prune_target_size: Option<u64>,
}

#[derive(Debug, Default)]
pub struct PruneResult {
    pub pruneheight: u32,
}

#[derive(Debug, thiserror::Error)]
pub enum PruneServiceError {
    #[error("{0}")]
    Failed(String),
}

impl PruneServiceError {
    #[must_use]
    pub fn failed(message: impl Into<String>) -> Self {
        Self::Failed(message.into())
    }
}

pub trait PruneService: Send + Sync {
    fn prune_to_height(&self, requested_height: u32) -> Result<PruneResult, PruneServiceError>;

    fn prune_to_target(&self) -> Result<Option<PruneResult>, PruneServiceError> {
        Ok(None)
    }

    fn status(&self) -> PruneStatus;
}

#[derive(Debug, thiserror::Error)]
pub enum LoggingError {
    #[error("unknown logging category {0}")]
    UnknownCategory(String),
    #[error("logging is unavailable")]
    Unavailable,
}

pub trait LoggingControl: Send + Sync {
    /// Validate both lists before changing any flags. Apply exclusions last and
    /// return all current flags. Two empty lists are a read-only query.
    fn logging(
        &self,
        include: &[&str],
        exclude: &[&str],
    ) -> Result<std::collections::BTreeMap<&'static str, bool>, LoggingError>;
}

/// The node serializes both operations on its fixed snapshot file, bounds
/// their size and duration, and imports through live mempool admission.
pub trait MempoolSnapshotControl: Send + Sync {
    fn save(&self, cancellation: &LatchReader) -> std::io::Result<()>;

    /// A missing file returns `None`. A timeout during admission returns the
    /// partial report, including transactions already committed.
    fn import(
        &self,
        cancellation: &LatchReader,
    ) -> std::io::Result<Option<bitcoin_rs_mempool::snapshot::ImportReport>>;
}

pub trait ChainControl: Send + Sync {
    /// A relative `path` resolves below the node data directory.
    ///
    /// The file is created only if nothing exists at `path`; an existing entry is
    /// refused and never replaced. A request cancelled through `cancellation`, or a
    /// node that begins shutting down, answers [`SnapshotControlError::Interrupted`]
    /// and leaves no file behind.
    fn dump_txoutset(
        &self,
        path: &std::path::Path,
        cancellation: &LatchReader,
    ) -> Result<SnapshotExport, SnapshotControlError>;

    fn chainstates(&self) -> Result<ChainstatesInfo, SnapshotControlError> {
        Err(SnapshotControlError::Unavailable(
            "chainstate lifecycle is not attached to this chain control".to_owned(),
        ))
    }

    fn invalidate_block(
        &self,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<(), ChainControlError>;

    fn reconsider_block(
        &self,
        _hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<(), ChainControlError> {
        Err(ChainControlError::Unavailable)
    }

    fn set_consensus_quarantine(
        &self,
        _evidence: bitcoin_rs_storage::recovery_evidence::ConsensusQuarantineEvidence,
    ) -> Result<bitcoin_rs_chain::quarantine::QuarantineTransition, ChainControlError> {
        Err(ChainControlError::Unavailable)
    }

    fn clear_consensus_quarantine(
        &self,
        _reason: &str,
    ) -> Result<bitcoin_rs_chain::quarantine::QuarantineTransition, ChainControlError> {
        Err(ChainControlError::Unavailable)
    }

    /// `check_level` is Core's `0..=4` level and `nblocks` counts back from the applied
    /// tip, zero meaning the whole chain.
    ///
    /// The answer is true only when every block in the window was checked and passed; a
    /// window that reaches history this node does not hold, and any damaged block or
    /// undo record, answer false. A request cancelled through `cancellation` answers
    /// [`ChainControlError::Interrupted`]; a chainstate closed for recovery answers
    /// [`ChainControlError::Unavailable`].
    fn verify_chain(
        &self,
        check_level: u8,
        nblocks: u32,
        cancellation: &LatchReader,
    ) -> Result<bool, ChainControlError>;
}

#[derive(Debug, serde::Serialize)]
pub struct SnapshotExport {
    pub coins_written: u64,
    pub base_hash: String,
    pub base_height: u32,
    pub path: String,
    pub txoutset_hash: String,
    pub nchaintx: u64,
}

#[derive(Debug, serde::Serialize)]
pub struct ChainstatesInfo {
    pub headers: u32,
    pub chainstates: Vec<ChainstateInfo>,
}

#[derive(Debug, serde::Serialize)]
pub struct ChainstateInfo {
    pub blocks: u32,
    pub bestblockhash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verificationprogress: Option<f64>,
    pub validated: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum SnapshotControlError {
    #[error("{0}")]
    File(String),
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Failed(String),
    #[error("Snapshot export interrupted")]
    Interrupted,
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum ChainControlError {
    #[error("unknown block")]
    UnknownBlock,
    #[error("cannot invalidate the genesis block")]
    Genesis,
    #[error("{0}")]
    Failed(String),
    #[error("block verification interrupted")]
    Interrupted,
    #[error("chainstate is unavailable for verification")]
    Unavailable,
    #[error("{0}")]
    InvalidRequest(String),
}

pub use bitcoin_rs_index::{
    DerivedIndexInfo, DerivedIndexQuery, ScriptHistoryRecord, ScriptIndexQuery, ScriptIndexRecord,
    ScriptIndexSnapshot, SpendingRecord, TransactionBlock, TxQueryError, TxUnavailableCause,
};

pub struct ContextHandles {
    pub allow_bip125_argument: bool,
    pub compressed_transactions: bool,
    pub shutdown_request: Option<Arc<dyn Fn() + Send + Sync>>,
    pub chain: ChainHandles,
    pub mempool: MempoolHandles,
    pub indexes: IndexHandles,
    pub network: NetworkHandles,
    pub mining: MiningHandles,
    pub pool: PoolHandles,
    pub zmq_publisher: Arc<dyn crate::zmq::ZmqPublisher>,
    pub debug_log_path: Option<PathBuf>,
}

pub struct ChainHandles {
    pub chain_tip: TipReader,
    pub applied_tip: TipReader,
    pub active_tip_wait: Option<Arc<dyn bitcoin_rs_chain::chain::ActiveTipWait>>,
    pub progress: bitcoin_rs_chain::chain::ChainProgressReader,
    pub closed_for_recovery: LatchReader,
    pub consensus_quarantine: bitcoin_rs_chain::quarantine::ConsensusQuarantineReader,
    pub blocks: BlockLogReader,
    pub utxo: bitcoin_rs_storage::utxo::UtxoReader,
    pub coin_stats: Arc<bitcoin_rs_storage::utxo::stats::CoinStatsListener>,
    pub block_tree: BlockTreeReader,
    pub chain_network: Network,
    pub chain_rule_profile: RuleProfile,
    pub chain_transition: bitcoin_rs_chain::chain::StableRead,
    pub block_body_source: Option<Arc<dyn BlockBodySource>>,
    pub block_undo_source: Option<Arc<dyn bitcoin_rs_storage::utxo::contract::BlockUndoSource>>,
    pub prune_service: Option<Arc<dyn PruneService>>,
    pub chain_control: Option<Arc<dyn ChainControl>>,
    pub rollback_warnings: Option<Arc<dyn RollbackWarningSource>>,
}

pub struct ChainAdmissionView {
    utxo: bitcoin_rs_storage::utxo::UtxoReader,
    applied_tip: TipReader,
    block_tree: BlockTreeReader,
    network: Network,
    rule_profile: RuleProfile,
}

impl ChainAdmissionView {
    #[must_use]
    pub const fn new(
        utxo: bitcoin_rs_storage::utxo::UtxoReader,
        applied_tip: TipReader,
        block_tree: BlockTreeReader,
        network: Network,
        rule_profile: RuleProfile,
    ) -> Self {
        Self {
            utxo,
            applied_tip,
            block_tree,
            network,
            rule_profile,
        }
    }
}

impl AdmissionChain for ChainAdmissionView {
    fn snapshot(&self, tx: &Tx) -> Option<ChainAdmissionSnapshot> {
        let tip = self.applied_tip.load_full();
        let height = tip.as_ref().map_or(0, |tip| tip.height);
        let tree = self.block_tree.read();
        let tip_node = tip.as_ref().and_then(|tip| tree.lookup(tip.hash));
        let locktime_cutoff = tip_node
            .and_then(|node| tree.median_time_past_at(node))
            .unwrap_or(0);
        let next_softfork =
            tip_node.map(|node| softfork_state(&tree, self.network, Some(node), height + 1));
        let csv_active = next_softfork.as_ref().is_some_and(|state| state.csv_active);
        let next_block_script_flags = {
            let state = next_softfork.unwrap_or(bitcoin_rs_consensus::SoftforkState {
                csv_active: false,
                segwit_active: false,
            });
            bitcoin_rs_consensus::verify_block::verify_flags(
                self.network,
                self.rule_profile,
                height + 1,
                Hash256::default(),
                state,
            )
        };
        let mut mtp_cache: HashMap<u32, u32> = HashMap::new();
        let mut prevout_meta: HashMap<OutPoint, PrevoutMeta> = HashMap::new();
        let mut prevouts = Vec::new();
        for input in &tx.inputs {
            let coin = match self.utxo.get_entry(&input.previous_output) {
                Ok(Some(coin)) => coin,
                Ok(None) => continue,
                Err(error) => {
                    tracing::error!(%error, "admission snapshot unavailable: coin read failed");
                    return None;
                }
            };
            let mtp = *mtp_cache.entry(coin.height).or_insert_with(|| {
                tip_node
                    .and_then(|tip| {
                        coin.height
                            .checked_sub(1)
                            .and_then(|prior| tree.node_at_height_from(tip, prior))
                    })
                    .and_then(|prior| tree.median_time_past_at(prior))
                    .unwrap_or(0)
            });
            prevout_meta.insert(
                input.previous_output,
                PrevoutMeta {
                    height: coin.height,
                    mtp,
                    coinbase: coin.coinbase,
                },
            );
            prevouts.push((input.previous_output, coin.txout));
        }
        Some(ChainAdmissionSnapshot {
            prevouts,
            prevout_meta,
            height,
            locktime_cutoff,
            csv_active,
            next_block_script_flags,
        })
    }

    fn is_confirmed(&self, txid: Txid) -> Option<bool> {
        match self.utxo.has_live_outputs_for_txid(&Hash256::from(txid)) {
            Ok(confirmed) => Some(confirmed),
            Err(error) => {
                log::error!("admission confirmation unavailable: coin read failed: {error}");
                None
            }
        }
    }
}

pub struct MempoolHandles {
    pub gateway: Arc<MempoolGateway>,
}

#[derive(Default)]
pub struct IndexHandles {
    pub derived_index: Option<Arc<dyn DerivedIndexQuery>>,
    pub script_index: Option<Arc<dyn ScriptIndexQuery>>,
    pub compact_filters: Option<Arc<dyn bitcoin_rs_index::CompactFilterQuery>>,
    pub esplora_tx_index: Option<Arc<dyn DerivedIndexQuery>>,
    pub derived_index_status: Option<Arc<dyn bitcoin_rs_index::DerivedIndexCapabilitySource>>,
}

pub struct NetworkHandles {
    pub peer_table: Arc<bitcoin_rs_p2p::PeerTable>,
    pub p2p: Arc<bitcoin_rs_p2p::P2pService>,
    pub local_services: u64,
    /// The subversion this node advertises (`getnetworkinfo.subversion`).
    pub user_agent: String,
    pub overlay: bitcoin_rs_p2p::overlay::OverlayConfig,
}

#[cfg(feature = "pool")]
pub trait PoolOperator: Send + Sync {
    fn ledger(&self) -> &dyn pool_ledger::PoolLedgerStore;
    fn payout_policy(&self) -> pool_ledger::PayoutPolicy;
}

#[derive(Default)]
pub struct PoolHandles {
    #[cfg(feature = "pool")]
    pub operator: Option<Arc<dyn PoolOperator>>,
}

#[derive(Default)]
pub struct MiningHandles {
    pub mining_control: Option<Arc<dyn MiningControl>>,
}

pub struct Context {
    #[cfg(feature = "silent-payments")]
    pub(crate) tweak_index: Option<Arc<dyn DerivedIndexQuery>>,
    pub(crate) allow_bip125_argument: bool,
    pub(crate) compressed_transactions: bool,
    pub(crate) shutdown_request: Option<Arc<dyn Fn() + Send + Sync>>,
    pub(crate) logging_control: Option<Arc<dyn LoggingControl>>,
    pub(crate) mempool_snapshot_control: Option<Arc<dyn MempoolSnapshotControl>>,
    pub(crate) block_fetcher: Option<Arc<dyn bitcoin_rs_p2p::dispatch::BlockFetcher>>,
    readiness: Option<Box<dyn Fn() -> bool + Send + Sync>>,
    pub chain: ChainHandles,
    pub mempool: MempoolHandles,
    pub indexes: IndexHandles,
    pub network: NetworkHandles,
    pub mining: MiningHandles,
    pub pool: PoolHandles,
    pub zmq_publisher: Arc<dyn crate::zmq::ZmqPublisher>,
    pub debug_log_path: Option<PathBuf>,
    server_bound_at: Mutex<Option<Instant>>,
    block_render_budget: Arc<BlockRenderBudget>,
    pub(crate) esplora_admission: crate::esplora::admission::Admission,
    pub(crate) tx_decode_admission: crate::tx_decode::Admission,
    pub(crate) active_calls: ActiveCalls,
}

pub(crate) struct ActiveCalls {
    entries: Mutex<Vec<ActiveCallEntry>>,
    next_id: AtomicU64,
}

struct ActiveCallEntry {
    id: u64,
    method: String,
    started: Instant,
}

pub(crate) struct ActiveCallGuard<'a> {
    calls: &'a ActiveCalls,
    id: u64,
}

impl Drop for ActiveCallGuard<'_> {
    fn drop(&mut self) {
        self.calls
            .entries
            .lock()
            .retain(|entry| entry.id != self.id);
    }
}

impl ActiveCalls {
    fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
        }
    }

    pub(crate) fn begin(&self, method: &str) -> ActiveCallGuard<'_> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.entries.lock().push(ActiveCallEntry {
            id,
            method: method.to_owned(),
            started: Instant::now(),
        });
        ActiveCallGuard { calls: self, id }
    }

    pub(crate) fn snapshot(&self) -> Vec<(String, u64)> {
        self.entries
            .lock()
            .iter()
            .map(|entry| {
                let micros = u64::try_from(entry.started.elapsed().as_micros()).unwrap_or(u64::MAX);
                (entry.method.clone(), micros)
            })
            .collect()
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Context").finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-seam"))]
impl Default for ChainHandles {
    fn default() -> Self {
        Self::with_transition(bitcoin_rs_chain::chain::TransitionDomain::new().stable_read())
    }
}

#[cfg(any(test, feature = "test-seam"))]
impl ChainHandles {
    #[must_use]
    fn with_transition(chain_transition: bitcoin_rs_chain::chain::StableRead) -> Self {
        let coin_stats_listener = bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(
            bitcoin_rs_storage::utxo::stats::CoinStats::default(),
        );
        let utxo = bitcoin_rs_storage::utxo::UtxoReader::fixture_new();
        utxo.fixture_coin_store()
            .track_coin_stats(coin_stats_listener.clone());
        let chain_tip = TipReader::new(Arc::new(ArcSwapOption::empty()));
        let applied_tip = TipReader::new(Arc::new(ArcSwapOption::empty()));
        let block_tree = BlockTreeReader::new(Arc::new(parking_lot::RwLock::new(
            bitcoin_rs_chain::chain::BlockTree::new(),
        )));
        let progress = bitcoin_rs_chain::chain::ChainProgressReader::new(
            chain_tip.clone(),
            applied_tip.clone(),
            block_tree.clone(),
            Arc::new(bitcoin_rs_chain::chain::InitialBlockDownload::new(
                applied_tip.clone(),
                block_tree.clone(),
            )),
        );
        Self {
            chain_tip,
            applied_tip,
            active_tip_wait: None,
            progress,
            closed_for_recovery: LatchWriter::new().reader(),
            consensus_quarantine: bitcoin_rs_chain::quarantine::ConsensusQuarantine::detached(
                Network::Mainnet,
            )
            .reader(),
            blocks: BlockLogReader::fixture_empty(),
            utxo,
            coin_stats: Arc::new(coin_stats_listener),
            block_tree,
            chain_network: Network::Mainnet,
            chain_rule_profile: RuleProfile::BITCOIN,
            chain_transition,
            block_body_source: None,
            block_undo_source: None,
            prune_service: None,
            chain_control: None,
            rollback_warnings: None,
        }
    }
}

#[cfg(any(test, feature = "test-seam"))]
impl Default for MempoolHandles {
    fn default() -> Self {
        Self {
            gateway: Arc::new(MempoolGateway::new(
                Arc::new(RwLock::new(Mempool::new(MempoolLimits::default()))),
                None,
                ValidationEngine::Native,
                None,
            )),
        }
    }
}

#[cfg(any(test, feature = "test-seam"))]
impl Default for NetworkHandles {
    fn default() -> Self {
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig::default(),
            LatchReader::fixture_never(),
        ));
        Self {
            peer_table: p2p.table(),
            p2p,
            local_services: 0x09,
            user_agent: bitcoin_rs_consensus::primitives::USER_AGENT.to_owned(),
            overlay: bitcoin_rs_p2p::overlay::OverlayConfig::default(),
        }
    }
}

#[cfg(any(test, feature = "test-seam"))]
impl Default for ContextHandles {
    fn default() -> Self {
        Self {
            allow_bip125_argument: false,
            compressed_transactions: false,
            shutdown_request: None,
            chain: ChainHandles::default(),
            mempool: MempoolHandles::default(),
            indexes: IndexHandles::default(),
            network: NetworkHandles::default(),
            mining: MiningHandles::default(),
            pool: PoolHandles::default(),
            zmq_publisher: Arc::new(crate::zmq::NoOpZmqPublisher),
            debug_log_path: None,
        }
    }
}

#[cfg(any(test, feature = "test-seam"))]
impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Context {
    #[must_use]
    #[cfg(any(test, feature = "test-seam"))]
    pub fn new() -> Self {
        Self::from_handles(ContextHandles::default())
    }

    #[must_use]
    #[cfg(any(test, feature = "test-seam"))]
    pub fn new_with_mempool_observer(observer: Arc<dyn MempoolObserver>) -> Self {
        Self::from_handles(ContextHandles {
            mempool: MempoolHandles {
                gateway: Arc::new(MempoolGateway::new(
                    Arc::new(RwLock::new(Mempool::new(MempoolLimits::default()))),
                    Some((observer, BodyInterest::Metadata)),
                    ValidationEngine::Native,
                    None,
                )),
            },
            ..ContextHandles::default()
        })
    }
    #[cfg(any(test, feature = "test-seam"))]
    pub fn populate_fixture_coins<
        T: std::borrow::Borrow<bitcoin_rs_consensus::primitives::TxOut>,
    >(
        &self,
        changes: &bitcoin_rs_storage::utxo::contract::BlockChanges<T>,
    ) -> Result<(), bitcoin_rs_storage::utxo::UtxoError> {
        self.chain.utxo.populate_fixture_coins(changes)
    }

    #[must_use]
    pub fn from_handles(handles: ContextHandles) -> Self {
        let ContextHandles {
            allow_bip125_argument,
            compressed_transactions,
            shutdown_request,
            chain,
            mempool,
            indexes,
            network,
            mining,
            pool,
            zmq_publisher,
            debug_log_path,
        } = handles;
        Self {
            #[cfg(feature = "silent-payments")]
            tweak_index: None,
            allow_bip125_argument,
            compressed_transactions,
            shutdown_request,
            logging_control: None,
            mempool_snapshot_control: None,
            block_fetcher: None,
            readiness: None,
            chain,
            mempool,
            indexes,
            network,
            mining,
            pool,
            zmq_publisher,
            debug_log_path,
            server_bound_at: Mutex::new(None),
            block_render_budget: Arc::new(BlockRenderBudget::new()),
            esplora_admission: crate::esplora::admission::Admission::new(
                crate::esplora::DEFAULT_MAX_QUERIES,
            ),
            active_calls: ActiveCalls::new(),
            tx_decode_admission: crate::tx_decode::Admission::default(),
        }
    }

    pub(crate) fn mark_server_bound(&self) {
        *self.server_bound_at.lock() = Some(Instant::now());
    }

    pub(crate) fn server_start(&self) -> Instant {
        *self.server_bound_at.lock().get_or_insert_with(Instant::now)
    }

    #[cfg(feature = "silent-payments")]
    #[must_use]
    pub fn with_tweak_index(mut self, index: Arc<dyn DerivedIndexQuery>) -> Self {
        self.tweak_index = Some(index);
        self
    }

    #[must_use]
    pub fn with_esplora_derived_index(
        mut self,
        derived_index: Option<Arc<dyn DerivedIndexQuery>>,
    ) -> Self {
        self.indexes.esplora_tx_index = derived_index;
        self
    }

    /// Sets the aggregate script-query allowance shared by all HTTP listeners.
    #[must_use]
    pub fn with_esplora_query_limit(mut self, limit: std::num::NonZeroUsize) -> Self {
        self.esplora_admission = crate::esplora::admission::Admission::new(limit);
        self
    }

    #[must_use]
    pub fn with_block_body_source(mut self, source: Arc<dyn BlockBodySource>) -> Self {
        self.chain.block_body_source = Some(source);
        self
    }

    #[must_use]
    pub fn with_mining_control(mut self, mining_control: Arc<dyn MiningControl>) -> Self {
        self.mining.mining_control = Some(mining_control);
        self
    }

    #[must_use]
    pub fn with_chain_control(mut self, chain_control: Arc<dyn ChainControl>) -> Self {
        self.chain.chain_control = Some(chain_control);
        self
    }

    #[must_use]
    pub fn with_logging_control(mut self, control: Arc<dyn LoggingControl>) -> Self {
        self.logging_control = Some(control);
        self
    }

    #[must_use]
    pub fn with_mempool_snapshot_control(
        mut self,
        control: Arc<dyn MempoolSnapshotControl>,
    ) -> Self {
        self.mempool_snapshot_control = Some(control);
        self
    }

    #[must_use]
    pub fn with_block_fetcher(
        mut self,
        fetcher: Arc<dyn bitcoin_rs_p2p::dispatch::BlockFetcher>,
    ) -> Self {
        self.block_fetcher = Some(fetcher);
        self
    }

    /// Supplies the live node readiness check for authenticated HTTP probes.
    #[must_use]
    pub fn with_readiness(mut self, readiness: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        self.readiness = Some(Box::new(readiness));
        self
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.readiness.as_ref().is_some_and(|ready| ready())
    }

    /// Attaches the node's graceful-shutdown trigger so the `stop` RPC can
    /// route into the same latch the signal handler uses.
    #[must_use]
    pub fn with_shutdown_request(mut self, request: impl Fn() + Send + Sync + 'static) -> Self {
        self.shutdown_request = Some(Arc::new(request));
        self
    }

    #[must_use]
    pub fn with_chain_transition(
        mut self,
        chain_transition: bitcoin_rs_chain::chain::StableRead,
    ) -> Self {
        self.chain.chain_transition = chain_transition;
        self
    }

    pub(crate) fn try_acquire_block_render(&self) -> Option<BlockRenderPermit> {
        self.block_render_budget.try_acquire()
    }

    #[cfg(feature = "zmq")]
    #[must_use]
    pub(crate) fn zmq_notifications(&self) -> Vec<crate::zmq::ZmqNotifier> {
        self.zmq_publisher.active_notifiers()
    }
}

struct FlatRow {
    txid: Txid,
    first_flat: u32,
    output_count: u32,
}

struct RetainedBody {
    height: u32,
    rows: Vec<FlatRow>,
    txs: Vec<Tx>,
    index_bytes: usize,
    tx_bytes: usize,
}

fn retained_tx_bytes(txs: &[Tx]) -> usize {
    txs.iter()
        .map(|tx| {
            core::mem::size_of::<Tx>()
                + tx.inputs.len() * core::mem::size_of::<TxIn>()
                + tx.outputs.len() * core::mem::size_of::<TxOut>()
                + tx.inputs
                    .iter()
                    .map(|input| input.script_sig.len() + input.witness.retained_heap_bytes())
                    .sum::<usize>()
                + tx.outputs
                    .iter()
                    .map(|output| output.script_pubkey.len())
                    .sum::<usize>()
        })
        .sum()
}

pub(crate) struct RpcPrevoutResolver<'ctx> {
    ctx: &'ctx Context,
    view: AppliedView,
    _permit: BlockRenderPermit,
    cancellation: LatchReader,
    bodies: Vec<RetainedBody>,
    retained_tx_bytes: usize,
    retained_index_bytes: usize,
    loads: usize,
    loaded_bytes: usize,
    memo: HashMap<OutPoint, Option<ResolvedPrevout>>,
    state_bytes: usize,
}

impl<'ctx> RpcPrevoutResolver<'ctx> {
    pub(crate) fn new(ctx: &'ctx Context, cancellation: LatchReader) -> Result<Self, RpcError> {
        let permit = ctx
            .try_acquire_block_render()
            .ok_or_else(|| RpcError::Misc("block rendering is busy; retry".to_owned()))?;
        Ok(Self {
            ctx,
            view: ctx.chain.applied_view(),
            _permit: permit,
            cancellation,
            bodies: Vec::new(),
            retained_tx_bytes: 0,
            retained_index_bytes: 0,
            loads: 0,
            loaded_bytes: 0,
            memo: HashMap::new(),
            state_bytes: 0,
        })
    }

    #[must_use]
    pub(crate) fn view_matches_current(&self) -> bool {
        let current = self.ctx.chain.applied_view();
        match (self.view.tip(), current.tip()) {
            (None, None) => true,
            (Some(before), Some(now)) => before.height == now.height && before.hash == now.hash,
            _ => false,
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancellation.is_triggered() || !self.view_matches_current()
    }

    fn ensure_body(&mut self, height: u32) -> Result<(), LookupError> {
        if self.bodies.iter().any(|body| body.height == height) {
            return Ok(());
        }
        if self.is_cancelled() {
            return Err(LookupError::Cancelled);
        }
        let record = self
            .ctx
            .chain
            .block_by_height_in_view(&self.view, height)
            .ok_or(LookupError::Missing)?;
        let source = self
            .ctx
            .chain
            .block_body_source
            .as_ref()
            .ok_or(LookupError::BodyMissing(height))?;
        if self.loads >= MAX_CUMULATIVE_BODY_LOADS {
            return Err(LookupError::LimitExceeded(
                crate::compressed_tx::Limit::Loads,
            ));
        }
        let bytes = source
            .block_body(height, record.hash)
            .map_err(|error| match error {
                BlockBodyReadError::Corrupt(_) => LookupError::CorruptBody(height),
                BlockBodyReadError::Read(_) => LookupError::BodyReadFailed(height),
            })?
            .ok_or(LookupError::BodyMissing(height))?;
        if bytes.len() > MAX_RETAINED_BODY_BYTES {
            return Err(LookupError::LimitExceeded(
                crate::compressed_tx::Limit::BodyBytes,
            ));
        }
        if self.loaded_bytes.saturating_add(bytes.len()) > MAX_CUMULATIVE_BODY_BYTES {
            return Err(LookupError::LimitExceeded(
                crate::compressed_tx::Limit::LoadBytes,
            ));
        }
        self.loads += 1;
        self.loaded_bytes = self.loaded_bytes.saturating_add(bytes.len());
        let index_bytes = bytes.len() / 60 * 40;
        if index_bytes > MAX_RETAINED_INDEX_BYTES {
            return Err(LookupError::LimitExceeded(
                crate::compressed_tx::Limit::IndexBytes,
            ));
        }
        let (rows, txs) = {
            let parsed =
                ParsedBlock::parse_exact(&bytes).map_err(|_| LookupError::CorruptBody(height))?;
            let mut rows = Vec::with_capacity(parsed.transactions().len());
            let mut txs = Vec::with_capacity(parsed.transactions().len());
            let mut flat = 0_u32;
            for parsed_tx in parsed.transactions() {
                let tx = parsed_tx.materialize();
                let output_count = u32::try_from(tx.outputs.len())
                    .map_err(|_| LookupError::CorruptBody(height))?;
                rows.push(FlatRow {
                    txid: tx.txid(),
                    first_flat: flat,
                    output_count,
                });
                flat = flat
                    .checked_add(output_count)
                    .ok_or(LookupError::CorruptBody(height))?;
                txs.push(tx);
            }
            (rows, txs)
        };
        let tx_bytes = retained_tx_bytes(&txs);
        while self.bodies.len() >= MAX_RETAINED_BODIES
            || self.retained_tx_bytes + tx_bytes > MAX_RETAINED_BODY_BYTES
            || self.retained_index_bytes + index_bytes > MAX_RETAINED_INDEX_BYTES
            || self.retained_tx_bytes + self.retained_index_bytes + tx_bytes + index_bytes
                > MAX_RETAINED_BYTES_TOTAL
        {
            let Some(evicted) = (!self.bodies.is_empty()).then(|| self.bodies.remove(0)) else {
                return Err(LookupError::LimitExceeded(
                    crate::compressed_tx::Limit::Bodies,
                ));
            };
            self.retained_tx_bytes -= evicted.tx_bytes;
            self.retained_index_bytes -= evicted.index_bytes;
        }
        self.retained_tx_bytes += tx_bytes;
        self.retained_index_bytes += index_bytes;
        self.bodies.push(RetainedBody {
            height,
            rows,
            txs,
            index_bytes,
            tx_bytes,
        });
        Ok(())
    }

    fn body_tx_ref(&mut self, height: u32, txid: &Txid) -> Result<Option<&Tx>, LookupError> {
        self.ensure_body(height)?;
        let Some(body) = self.bodies.iter().find(|body| body.height == height) else {
            return Err(LookupError::BodyMissing(height));
        };
        Ok(body
            .rows
            .iter()
            .zip(body.txs.iter())
            .find_map(|(row, tx)| (row.txid == *txid).then_some(tx)))
    }

    fn body_txout(
        &mut self,
        height: u32,
        txid: &Txid,
        vout: u32,
    ) -> Result<Option<TxOut>, LookupError> {
        let vout = usize::try_from(vout).map_err(|_| LookupError::Missing)?;
        let Some(tx) = self.body_tx_ref(height, txid)? else {
            return Ok(None);
        };
        Ok(tx.outputs.get(vout).cloned())
    }

    fn resolve_prevout(
        &mut self,
        outpoint: &OutPoint,
    ) -> Result<Option<ResolvedPrevout>, LookupError> {
        let coin = self.ctx.chain.utxo.get_entry(outpoint).map_err(|error| {
            tracing::error!(%error, "prevout coin read failed");
            LookupError::CoinReadFailed
        })?;
        if let Some(coin) = coin {
            return Ok(Some(ResolvedPrevout {
                txout: coin.txout,
                confirmed_height: Some(coin.height),
            }));
        }
        let height = match self.ctx.indexes.derived_index.as_ref() {
            Some(index) => index
                .transaction_block(&outpoint.txid)
                .map_err(|_| LookupError::Missing)?
                .map(|(_, identity)| identity.height),
            None => None,
        };
        let Some(height) = height else {
            return Ok(None);
        };
        let Some(txout) = self.body_txout(height, &outpoint.txid, outpoint.vout)? else {
            return Ok(None);
        };
        Ok(Some(ResolvedPrevout {
            txout,
            confirmed_height: Some(height),
        }))
    }
}

impl PrevoutResolver for RpcPrevoutResolver<'_> {
    fn prevout(&mut self, outpoint: &OutPoint) -> Result<Option<ResolvedPrevout>, LookupError> {
        if let Some(cached) = self.memo.get(outpoint) {
            return Ok(cached.clone());
        }
        let resolved = self.resolve_prevout(outpoint)?;
        let charge = 96_usize
            + resolved
                .as_ref()
                .map_or(0, |prevout| prevout.txout.script_pubkey.len());
        let total = self
            .state_bytes
            .checked_add(charge)
            .ok_or(LookupError::LimitExceeded(
                crate::compressed_tx::Limit::State,
            ))?;
        if total > MAX_RESOLVER_STATE_BYTES {
            return Err(LookupError::LimitExceeded(
                crate::compressed_tx::Limit::State,
            ));
        }
        self.state_bytes = total;
        self.memo.insert(*outpoint, resolved.clone());
        Ok(resolved)
    }

    fn flat_output_index(
        &mut self,
        height: u32,
        txid: &Txid,
        vout: u32,
    ) -> Result<Option<u32>, LookupError> {
        match self.ensure_body(height) {
            Err(LookupError::Missing) => return Ok(None),
            Err(error) => return Err(error),
            Ok(()) => {}
        }
        let Some(body) = self.bodies.iter().find(|body| body.height == height) else {
            return Err(LookupError::BodyMissing(height));
        };
        Ok(body
            .rows
            .iter()
            .find(|row| row.txid == *txid && vout < row.output_count)
            .map(|row| row.first_flat + vout))
    }

    fn outpoint_at(
        &mut self,
        height: u32,
        flat_index: u32,
    ) -> Result<Option<(OutPoint, ResolvedPrevout)>, LookupError> {
        match self.ensure_body(height) {
            Err(LookupError::Missing) => return Ok(None),
            Err(error) => return Err(error),
            Ok(()) => {}
        }
        let located = self.bodies.iter().find_map(|body| {
            if body.height != height {
                return None;
            }
            body.rows.iter().find_map(|row| {
                (flat_index >= row.first_flat && flat_index < row.first_flat + row.output_count)
                    .then_some((row.txid, flat_index - row.first_flat))
            })
        });
        let Some((txid, vout)) = located else {
            return Ok(None);
        };
        let Some(txout) = self.body_txout(height, &txid, vout)? else {
            return Ok(None);
        };
        Ok(Some((
            OutPoint::new(txid, vout),
            ResolvedPrevout {
                txout,
                confirmed_height: Some(height),
            },
        )))
    }

    fn cancelled(&self) -> bool {
        self.is_cancelled()
    }
}

impl ChainHandles {
    /// Runs a read with authoritative UTXO and applied-tip transitions excluded.
    ///
    /// INVARIANT: this is mutable-chainstate exclusion, not status synchronization:
    /// published status reads answer from a retained `AppliedView` capture and never
    /// call it.
    pub(crate) fn with_stable_chainstate<R>(&self, read: impl FnOnce() -> R) -> R {
        let _transition = self.chain_transition.lock();
        read()
    }

    #[must_use]
    pub(crate) fn prune_status(&self) -> PruneStatus {
        self.prune_service
            .as_ref()
            .map_or_else(PruneStatus::default, |service| service.status())
    }

    #[must_use]
    pub(crate) fn block_unavailable_reason(&self) -> &'static str {
        if self.prune_status().pruned {
            "Block not available (pruned data)"
        } else {
            "Block not available (not fully downloaded)"
        }
    }

    #[must_use]
    pub fn sync_progress(&self) -> SyncProgress {
        let applied = self.applied_view();
        self.sync_progress_at(&applied)
    }

    #[must_use]
    pub(crate) fn sync_progress_at(&self, applied: &AppliedView) -> SyncProgress {
        let chain = self
            .progress
            .progress_at(applied.tip(), self.chain_network, unix_time_secs());
        let prune_status = self.prune_status();
        SyncProgress {
            network: self.chain_network,
            blocks: chain.blocks,
            headers: chain.headers,
            best_block_hash: chain.best_block_hash,
            difficulty: chain
                .bits
                .map_or(0.0, |bits| self.difficulty_for_bits(bits)),
            time: chain.time,
            median_time: chain.median_time,
            verification_progress: chain.verification_progress,
            initial_block_download: chain.initial_block_download,
            chain_work: chain.chain_work.map_or_else(
                || "00".to_owned(),
                |work| {
                    let bytes: [u8; 32] = work.to_be_bytes();
                    bytes.to_lower_hex_string()
                },
            ),
            size_on_disk: self
                .block_storage_disk_usage()
                .unwrap_or_else(|| self.blocks.read().size_on_disk()),
            pruned: prune_status.pruned,
            prune_height: prune_status.pruneheight,
            automatic_pruning: prune_status.automatic_pruning,
            prune_target_size: prune_status.prune_target_size,
        }
    }

    #[must_use]
    pub fn difficulty_for_bits(&self, bits: CompactTarget) -> f64 {
        crate::mining::difficulty_for_bits(bits)
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn add_block(&self, record: BlockRecord) {
        self.blocks.write().push(record);
    }

    #[must_use]
    pub(crate) fn admission_chain(&self) -> ChainAdmissionView {
        ChainAdmissionView::new(
            self.utxo.clone(),
            self.applied_tip.clone(),
            self.block_tree.clone(),
            self.chain_network,
            self.chain_rule_profile,
        )
    }

    #[must_use]
    pub(crate) fn applied_height(&self) -> u32 {
        self.applied_view().height()
    }

    #[must_use]
    pub(crate) fn applied_hash(&self) -> Hash256 {
        self.applied_view().hash(self.chain_network)
    }

    fn hash_at_height_from_tip(&self, tip: &TipSnapshot, height: u32) -> Option<Hash256> {
        if height > tip.height {
            return None;
        }
        if height == tip.height {
            return Some(tip.hash);
        }
        let tree = self.block_tree.read();
        let node_id = tree.node_at_height_from(tip.tip_id, height)?;
        Some(tree.node(node_id).ok()?.hash)
    }

    pub(crate) fn header_record(&self, hash: Hash256) -> Option<BlockRecord> {
        let tree = self.block_tree.read();
        let node = tree.node_by_hash(hash)?;
        Some(BlockRecord {
            hash: BlockHash::from(hash),
            height: node.height,
            body_size: 0,
            header: consensus_bytes(&node.header).try_into().ok().map(Box::new),
            tx_count: 0,
            time: node.header.time,
        })
    }

    #[must_use]
    pub(crate) fn block_hash_at_height(&self, height: u32) -> Option<Hash256> {
        self.block_hash_at_height_in_view(&self.applied_view(), height)
    }

    #[must_use]
    pub(crate) fn block_hash_at_height_in_view(
        &self,
        view: &AppliedView,
        height: u32,
    ) -> Option<Hash256> {
        if let Some(tip) = view.tip() {
            return self.hash_at_height_from_tip(tip, height);
        }
        if height == 0 {
            return Some(self.chain_network.genesis_block_hash());
        }
        record_at_height(&self.blocks.read(), height).map(|candidate| Hash256::from(candidate.hash))
    }

    #[must_use]
    pub fn block_by_hash(&self, hash: Hash256) -> Option<BlockRecord> {
        if let Some(mut record) = self.header_record(hash) {
            if let Some(cached) = record_at_height_hash(&self.blocks.read(), record.height, hash) {
                let mut cached = cached.clone();
                cached.header = record.header.take();
                return Some(cached);
            }
            if let Some(metadata) = self
                .block_body_source
                .as_ref()
                .and_then(|source| source.block_body_metadata(record.height, BlockHash::from(hash)))
            {
                record.body_size = metadata.body_size;
                record.tx_count = metadata.tx_count;
            }
            return Some(record);
        }
        None
    }

    #[must_use]
    pub(crate) fn block_by_height(&self, height: u32) -> Option<BlockRecord> {
        self.block_by_height_in_view(&self.applied_view(), height)
    }

    #[must_use]
    pub(crate) fn block_by_height_in_view(
        &self,
        view: &AppliedView,
        height: u32,
    ) -> Option<BlockRecord> {
        if let Some(tip) = view.tip() {
            let hash = self.hash_at_height_from_tip(tip, height)?;
            return self.block_by_hash(hash);
        }
        record_at_height(&self.blocks.read(), height).cloned()
    }

    pub fn block_body_bytes(
        &self,
        record: &BlockRecord,
    ) -> Result<Option<Vec<u8>>, BlockBodyReadError> {
        match self.block_body_source.as_ref() {
            Some(source) => source.block_body(record.height, record.hash),
            None => Ok(None),
        }
    }

    #[must_use]
    fn block_storage_disk_usage(&self) -> Option<u64> {
        self.block_body_source.as_ref()?.disk_usage()
    }

    pub(crate) fn block_body_hex(
        &self,
        record: &BlockRecord,
    ) -> Result<Option<String>, BlockBodyReadError> {
        Ok(self
            .block_body_bytes(record)?
            .map(|bytes| bytes.to_lower_hex_string()))
    }

    #[must_use]
    pub(crate) fn median_time_past_for_hash(
        &self,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Option<u32> {
        let tree = self.block_tree.read();
        let node_id = tree.lookup(hash)?;
        tree.median_time_past_at(node_id)
    }

    #[must_use]
    pub(crate) fn height_for_hash(
        &self,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Option<u32> {
        self.block_tree.read().height_of_hash(hash)
    }

    #[must_use]
    pub(crate) fn chain_work_hex_for_hash(
        &self,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Option<String> {
        let tree = self.block_tree.read();
        let node = tree.node_by_hash(hash)?;
        let bytes: [u8; 32] = node.chainwork.to_be_bytes();
        Some(bytes.to_lower_hex_string())
    }
}

pub(crate) struct AppliedView {
    tip: Option<Arc<TipSnapshot>>,
}

impl ChainHandles {
    #[must_use]
    pub(crate) fn applied_view(&self) -> AppliedView {
        AppliedView {
            tip: self.applied_tip.load_full(),
        }
    }

    #[must_use]
    pub(crate) fn active_hash_in_view(&self, view: &AppliedView, height: u32) -> Option<Hash256> {
        let tip = view.tip()?;
        self.hash_at_height_from_tip(tip, height)
    }
}

impl AppliedView {
    #[must_use]
    pub(crate) fn tip(&self) -> Option<&TipSnapshot> {
        self.tip.as_deref()
    }

    #[must_use]
    pub(crate) fn is_same_publication(&self, other: &Self) -> bool {
        match (&self.tip, &other.tip) {
            (Some(left), Some(right)) => Arc::ptr_eq(left, right),
            (None, None) => true,
            _ => false,
        }
    }

    #[must_use]
    pub(crate) fn height(&self) -> u32 {
        self.tip.as_ref().map_or(0, |tip| tip.height)
    }

    #[must_use]
    pub(crate) fn hash(&self, network: Network) -> Hash256 {
        self.tip
            .as_ref()
            .map_or_else(|| network.genesis_block_hash(), |tip| tip.hash)
    }

    #[must_use]
    pub(crate) fn chain_tx_count(&self) -> Option<u64> {
        self.tip.as_ref().and_then(|tip| tip.chain_tx_count.get())
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use super::*;
    use bitcoin_rs_consensus::latch::{LatchReader, LatchWriter};

    struct ReadySource;

    impl bitcoin_rs_index::DerivedIndexCapabilitySource for ReadySource {
        fn capability(&self) -> bitcoin_rs_index::CapabilityStatus {
            bitcoin_rs_index::derived_index_status(true, bitcoin_rs_index::CapabilityState::Ready)
        }
    }

    #[test]
    fn eight_threads_share_one_context_for_getblockcount() {
        use alloc::vec::Vec;
        use sonic_rs::json;

        use crate::handlers::Handler;

        let handler = Arc::new(Handler::new(Arc::new(Context::new())));
        let workers: Vec<std::thread::JoinHandle<_>> = (0..8)
            .map(|_| {
                let handler = Arc::clone(&handler);
                std::thread::spawn(move || handler.dispatch("getblockcount", &json!([])))
            })
            .collect();
        for worker in workers {
            let outcome = worker.join().expect("a worker answers");
            assert_eq!(outcome.expect("a worker answers"), json!(0));
        }
    }

    #[test]
    fn applied_view_uses_one_publication() {
        use bitcoin_rs_chain::chain::{ChainTxCount, NodeId};
        use bitcoin_rs_consensus::header_rules::ChainWork;

        let ctx = Context::new();
        let tip = |height: u32, byte: u8, work: u64, count| {
            Arc::new(TipSnapshot {
                tip_id: NodeId::new(height),
                height,
                chainwork: ChainWork::from(work),
                hash: Hash256::from_le_bytes(&[byte; 32]),
                chain_tx_count: count,
            })
        };

        let empty = ctx.chain.applied_view();
        assert_eq!(empty.tip(), None);
        assert_eq!(empty.height(), 0);
        assert_eq!(
            empty.hash(Network::Mainnet),
            Network::Mainnet.genesis_block_hash()
        );
        assert_eq!(empty.chain_tx_count(), None);

        let a = tip(10, 0xaa, 7, ChainTxCount::established(100));
        let b = tip(20, 0xbb, 9, ChainTxCount::established(200));
        ctx.chain.applied_tip.store(Some(Arc::clone(&a)));
        let view = ctx.chain.applied_view();
        ctx.chain.applied_tip.store(Some(b));

        assert_eq!(view.height(), 10, "height must stay at the capture");
        assert_eq!(
            view.hash(Network::Mainnet),
            Hash256::from_le_bytes(&[0xaa_u8; 32]),
            "hash must stay at the capture"
        );
        assert_eq!(
            view.tip().map(|tip| tip.chainwork),
            Some(ChainWork::from(7_u64)),
            "work must stay at the capture"
        );
        assert_eq!(view.chain_tx_count(), Some(100), "count must stay");

        assert_eq!(ctx.chain.applied_view().height(), 20);

        ctx.chain
            .applied_tip
            .store(Some(tip(30, 0xcc, 11, ChainTxCount::UNKNOWN)));
        let unknown = ctx.chain.applied_view();
        assert_eq!(unknown.height(), 30);
        assert_eq!(unknown.chain_tx_count(), None);
    }

    #[test]
    fn applied_view_does_not_wait_for_transition() -> Result<(), crate::test_error::TestError> {
        use std::sync::mpsc;

        let domain = bitcoin_rs_chain::chain::TransitionDomain::new();
        let authority = domain.authority();
        let ctx = Arc::new(Context::new().with_chain_transition(domain.stable_read()));
        ctx.chain.applied_tip.store(Some(Arc::new(TipSnapshot {
            tip_id: bitcoin_rs_chain::chain::NodeId::new(0),
            height: 5,
            chainwork: bitcoin_rs_consensus::header_rules::ChainWork::ZERO,
            hash: bitcoin_rs_consensus::primitives::Hash256::default(),
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::established(1),
        })));

        let transition = authority.lock();
        let worker = Arc::clone(&ctx);
        let (tx, rx) = mpsc::channel();
        let join = std::thread::spawn(move || {
            let _sent = tx.send(worker.chain.applied_view().height());
        });
        loop {
            match rx.try_recv() {
                Ok(height) => {
                    assert_eq!(height, 5, "the capture must see the published tip");
                    break;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    panic!("capture worker exited without publishing a height")
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
            assert!(
                !authority.contended(),
                "capture blocked behind the transition barrier"
            );
            std::thread::yield_now();
        }
        join.join().map_err(|_| "capture worker panicked")?;
        drop(transition);
        Ok(())
    }

    fn shaped_records() -> Vec<BlockRecord> {
        const HEIGHTS: [u32; 8] = [1, 2, 3, 3, 3, 4, 8, 9];
        HEIGHTS
            .into_iter()
            .enumerate()
            .map(|(index, height)| {
                let mut hash = [0_u8; 32];
                hash[0] = u8::try_from(index).unwrap_or(0);
                let mut record =
                    BlockRecord::synthetic(height, BlockHash::from(Hash256::from_le_bytes(&hash)));
                record.time = 1_000 + u32::try_from(index).unwrap_or(0);
                record
            })
            .collect()
    }

    #[test]
    fn every_record_at_a_duplicated_height_is_reachable() {
        let records = shaped_records();
        let duplicates = records
            .iter()
            .filter(|record| record.height == 3)
            .map(|record| (record.hash, record.time))
            .collect::<Vec<_>>();
        assert_eq!(duplicates.len(), 3, "the fixture must duplicate height 3");

        for (hash, time) in duplicates {
            assert_eq!(
                record_at_height_hash(&records, 3, Hash256::from(hash)).map(|r| r.time),
                Some(time),
                "a record at a duplicated height was not reachable by its hash"
            );
        }
    }

    #[test]
    fn block_by_height_without_an_applied_tip_reads_the_log() {
        let ctx = Context::new();
        for record in shaped_records() {
            ctx.chain.add_block(record);
        }

        for height in 0_u32..12 {
            let expected = shaped_records()
                .into_iter()
                .find(|candidate| candidate.height == height)
                .map(|record| record.hash);
            assert_eq!(
                ctx.chain.block_by_height(height).map(|record| record.hash),
                expected,
                "block_by_height disagrees with the log at height {height}"
            );
        }
    }

    #[test]
    fn record_at_height_hash_picks_the_matching_hash_within_a_duplicate_height() {
        let first = Hash256::from_le_bytes(&[0x11_u8; 32]);
        let second = Hash256::from_le_bytes(&[0x22_u8; 32]);
        let records = vec![
            BlockRecord::synthetic(0, BlockHash::from(Hash256::from_le_bytes(&[0x00_u8; 32]))),
            BlockRecord::synthetic(1, BlockHash::from(first)),
            BlockRecord::synthetic(1, BlockHash::from(second)),
            BlockRecord::synthetic(2, BlockHash::from(Hash256::from_le_bytes(&[0x33_u8; 32]))),
        ];

        assert_eq!(
            record_at_height_hash(&records, 1, second).map(|record| Hash256::from(record.hash)),
            Some(second),
            "the second record at the height must be reachable, not just the first"
        );
        assert_eq!(
            record_at_height_hash(&records, 1, first).map(|record| Hash256::from(record.hash)),
            Some(first)
        );
        assert!(
            record_at_height_hash(&records, 1, Hash256::from_le_bytes(&[0x99_u8; 32])).is_none(),
            "a hash absent from the height run must not resolve to a sibling"
        );
    }

    #[test]
    fn record_at_height_returns_the_first_record_of_a_duplicate_height() {
        let first = Hash256::from_le_bytes(&[0x11_u8; 32]);
        let records = vec![
            BlockRecord::synthetic(1, BlockHash::from(first)),
            BlockRecord::synthetic(1, BlockHash::from(Hash256::from_le_bytes(&[0x22_u8; 32]))),
            BlockRecord::synthetic(2, BlockHash::from(Hash256::from_le_bytes(&[0x33_u8; 32]))),
        ];

        assert_eq!(
            record_at_height(&records, 1).map(|record| Hash256::from(record.hash)),
            Some(first),
            "the dense index lands on the second duplicate; the first must win"
        );
        assert!(record_at_height(&records, 7).is_none());
    }

    #[test]
    fn record_at_height_does_not_trust_the_index_on_a_sparse_log() {
        let wanted = Hash256::from_le_bytes(&[0x44_u8; 32]);
        let records = vec![
            BlockRecord::synthetic(10, BlockHash::from(Hash256::from_le_bytes(&[0x0a_u8; 32]))),
            BlockRecord::synthetic(11, BlockHash::from(wanted)),
            BlockRecord::synthetic(12, BlockHash::from(Hash256::from_le_bytes(&[0x0c_u8; 32]))),
        ];

        assert_eq!(
            record_at_height(&records, 11).map(|record| Hash256::from(record.hash)),
            Some(wanted),
            "a log that does not start at zero must still resolve by search"
        );
        assert!(record_at_height(&records, 1).is_none());
    }

    #[test]
    fn from_handles_shares_chain_handles_with_caller() {
        use alloc::sync::Arc;

        let chain_tip = Arc::new(ArcSwapOption::empty());
        let applied_tip = Arc::new(ArcSwapOption::empty());
        let utxo = Arc::new(bitcoin_rs_storage::utxo::UtxoSet::new());
        let coin_stats = Arc::new(bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(
            bitcoin_rs_storage::utxo::stats::CoinStats::default(),
        ));
        let block_tree = Arc::new(RwLock::new(bitcoin_rs_chain::chain::BlockTree::new()));
        let progress = bitcoin_rs_chain::chain::ChainProgressReader::new(
            TipReader::new(Arc::clone(&chain_tip)),
            TipReader::new(Arc::clone(&applied_tip)),
            BlockTreeReader::new(Arc::clone(&block_tree)),
            Arc::new(bitcoin_rs_chain::chain::InitialBlockDownload::new(
                TipReader::new(Arc::clone(&applied_tip)),
                BlockTreeReader::new(Arc::clone(&block_tree)),
            )),
        );
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig::default(),
            LatchReader::fixture_never(),
        ));
        let domain = bitcoin_rs_chain::chain::TransitionDomain::new();
        let fixture_reader =
            bitcoin_rs_storage::utxo::UtxoReader::fixture_with_set(Arc::clone(&utxo))
                .expect("seed fixture coin store");
        fixture_reader
            .fixture_coin_store()
            .track_coin_stats(coin_stats.as_ref().clone());
        let ctx = Context::from_handles(ContextHandles {
            chain: ChainHandles {
                chain_tip: TipReader::new(Arc::clone(&chain_tip)),
                applied_tip: TipReader::new(Arc::clone(&applied_tip)),
                active_tip_wait: None,
                progress,
                blocks: BlockLogReader::fixture_empty(),
                utxo: fixture_reader,
                coin_stats: Arc::clone(&coin_stats),
                block_tree: BlockTreeReader::new(Arc::clone(&block_tree)),
                chain_network: Network::Mainnet,
                chain_transition: domain.stable_read(),
                ..ChainHandles::default()
            },
            mempool: MempoolHandles {
                gateway: Arc::new(MempoolGateway::new(
                    Arc::new(RwLock::new(Mempool::new(MempoolLimits::default()))),
                    None,
                    ValidationEngine::Native,
                    None,
                )),
            },
            network: NetworkHandles {
                peer_table: p2p.table(),
                p2p: Arc::clone(&p2p),
                local_services: 0x09,
                user_agent: bitcoin_rs_consensus::primitives::USER_AGENT.to_owned(),
                overlay: bitcoin_rs_p2p::overlay::OverlayConfig::default(),
            },
            ..ContextHandles::default()
        });
        let authority = domain.authority();
        let held = authority.lock();
        assert!(
            ctx.chain.chain_transition.try_lock().is_none(),
            "the caller's transition must exclude stable reads through the context"
        );
        drop(held);
        assert!(ctx.chain.chain_transition.try_lock().is_some());
        let snapshot = |count| {
            Arc::new(TipSnapshot {
                tip_id: bitcoin_rs_chain::chain::NodeId::new(0),
                height: 7,
                chainwork: bitcoin_rs_consensus::header_rules::ChainWork::ZERO,
                hash: Hash256::from_le_bytes(&[7; 32]),
                chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::established(count),
            })
        };
        chain_tip.store(Some(snapshot(1)));
        assert_eq!(
            ctx.chain.chain_tip.load_full().map(|tip| tip.height),
            Some(7),
            "chain_tip must be shared with caller"
        );
        applied_tip.store(Some(snapshot(1)));
        assert_eq!(
            ctx.chain.applied_tip.load_full().map(|tip| tip.height),
            Some(7),
            "applied_tip must be shared with caller"
        );
        assert_eq!(ctx.chain.applied_view().chain_tx_count(), Some(1));
        applied_tip.store(Some(snapshot(42)));
        assert_eq!(ctx.chain.applied_view().chain_tx_count(), Some(42));
        let progress = ctx.chain.progress.progress(Network::Mainnet, 0);
        assert_eq!(
            (progress.blocks, progress.headers),
            (7, 7),
            "progress must read the caller's tips"
        );
        assert!(
            Arc::ptr_eq(&ctx.chain.utxo.fixture_set(), &utxo),
            "utxo must be shared with caller"
        );
        assert!(
            Arc::ptr_eq(&ctx.chain.coin_stats, &coin_stats),
            "coin_stats must be shared with caller"
        );
        assert_fixture_commit_statistics(&ctx);
        {
            let genesis = Network::Regtest.genesis_block();
            let genesis_id = block_tree
                .write()
                .insert_node(
                    None,
                    genesis.header,
                    bitcoin_rs_chain::chain::node::NodeStatus::Active,
                )
                .expect("genesis insert");
            assert!(
                ctx.chain.block_tree.read().node(genesis_id).is_ok(),
                "block_tree must be shared with caller"
            );
        }
        assert!(
            Arc::ptr_eq(&ctx.network.p2p, &p2p),
            "p2p service must be shared with caller"
        );
    }

    // SYNC-05
    #[test]
    fn status_keeps_the_captured_applied_pair() {
        let ctx = Context::new();
        let tip = |height: u32, byte: u8, work: u64, count| {
            Arc::new(TipSnapshot {
                tip_id: bitcoin_rs_chain::chain::NodeId::new(height),
                height,
                chainwork: bitcoin_rs_consensus::header_rules::ChainWork::from(work),
                hash: Hash256::from_le_bytes(&[byte; 32]),
                chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::established(count),
            })
        };
        ctx.chain.applied_tip.store(Some(tip(3, 0xaa, 7, 42)));
        let captured = ctx.chain.applied_view();

        ctx.chain.applied_tip.store(Some(tip(9, 0xbb, 9, 84)));

        let progress = ctx.chain.sync_progress_at(&captured);
        assert_eq!(progress.blocks, 3, "blocks must stay at the capture");
        assert_eq!(
            progress.best_block_hash,
            Hash256::from_le_bytes(&[0xaa_u8; 32]),
            "the applied hash must stay at the capture"
        );
        assert_eq!(
            progress.chain_work,
            format!(
                "{:064x}",
                bitcoin_rs_consensus::header_rules::ChainWork::from(7_u64)
            ),
            "chainwork must stay at the capture"
        );
        assert_eq!(
            captured.chain_tx_count(),
            Some(42),
            "the captured count must stay paired with the captured tip"
        );

        assert_eq!(ctx.chain.sync_progress().blocks, 9);
    }

    #[test]
    fn block_render_budget_releases_dropped_permits() {
        let ctx = Context::new();
        let first = ctx.try_acquire_block_render().expect("first permit");
        let second = ctx.try_acquire_block_render().expect("second permit");
        assert!(ctx.try_acquire_block_render().is_none());
        drop(first);
        assert!(ctx.try_acquire_block_render().is_some());
        drop(second);
    }

    #[test]
    fn connected_log_blocks_resolve_metadata_without_header_bytes() {
        let genesis = Network::Regtest.genesis_block();
        let mut child = genesis.clone();
        child.header.prev_blockhash = genesis.block_hash();
        child.header.nonce = child.header.nonce.wrapping_add(1);
        child.header.time = child.header.time.wrapping_add(600);

        let ctx = Context::new();
        ctx.chain.add_block(BlockRecord::from_block(0, &genesis));
        ctx.chain.add_block(BlockRecord::from_block(1, &child));

        for (height, source) in [(0_u32, &genesis), (1_u32, &child)] {
            let resolved = ctx
                .chain
                .block_by_height(height)
                .unwrap_or_else(|| panic!("the log resolves height {height}"));
            assert_eq!(resolved.height, height);
            assert_eq!(resolved.hash, source.block_hash());
            assert_eq!(resolved.time, source.header.time);
            assert_eq!(resolved.body_size, consensus_bytes(source).len());
            assert_eq!(resolved.tx_count, source.txs.len());
            assert!(
                resolved.header_bytes().is_none(),
                "the log stores no header at height {height}"
            );
        }
    }

    #[test]
    fn header_hex_is_unchanged_by_sourcing_the_header_from_the_tree() {
        let block = Network::Regtest.genesis_block();
        let ctx = Arc::new(Context::new());
        {
            let mut tree = ctx.chain.block_tree.write();
            let _ = tree.insert_node(
                None,
                block.header,
                bitcoin_rs_chain::chain::NodeStatus::Active,
            );
        }
        let hash = Hash256::from(block.block_hash());
        let Some(record) = ctx.chain.block_by_hash(hash) else {
            panic!("the tree knows this hash");
        };

        assert_eq!(
            record.header_hex(),
            consensus_bytes(&block.header).to_lower_hex_string()
        );
        assert_eq!(
            record.header_hex().len(),
            bitcoin_rs_consensus::primitives::Header::LEN * 2
        );
    }

    #[test]
    fn block_by_hash_answers_with_the_tree_header_for_a_cached_record() {
        let block = Network::Regtest.genesis_block();
        let ctx = Arc::new(Context::new());
        {
            let mut tree = ctx.chain.block_tree.write();
            let _ = tree.insert_node(
                None,
                block.header,
                bitcoin_rs_chain::chain::NodeStatus::Active,
            );
        }
        let cached = BlockRecord::from_block(0, &block);
        let hash = Hash256::from(cached.hash);
        let expected_body_size = cached.body_size;
        let expected_tx_count = cached.tx_count;
        assert!(cached.header_bytes().is_none(), "the log stores no header");
        ctx.chain.add_block(cached);

        let Some(record) = ctx.chain.block_by_hash(hash) else {
            panic!("the tree knows this hash");
        };
        assert_eq!(
            record.header_bytes().map(<[u8; 80]>::as_slice),
            Some(consensus_bytes(&block.header).as_slice()),
            "the resolved record must carry the tree's header"
        );
        assert_eq!(
            record.body_size, expected_body_size,
            "the cached body size must survive the header splice"
        );
        assert_eq!(
            record.tx_count, expected_tx_count,
            "the cached transaction count must survive the header splice"
        );
    }
    #[test]
    fn block_by_hash_ignores_log_records_the_tree_does_not_know() {
        let ctx = Context::new();
        let hash = Hash256::from_le_bytes(&[3_u8; 32]);
        ctx.chain
            .add_block(BlockRecord::synthetic(3, BlockHash::from(hash)));

        assert!(ctx.chain.block_by_hash(hash).is_none());
    }

    #[test]
    fn synthetic_record_has_no_header_and_renders_empty_hex() {
        let record =
            BlockRecord::synthetic(7, BlockHash::from(Hash256::from_le_bytes(&[3_u8; 32])));

        assert!(record.header_bytes().is_none());
        assert_eq!(record.header_hex(), "");
    }

    #[test]
    fn tree_derived_record_carries_the_header() {
        use bitcoin_rs_chain::chain::NodeStatus;
        use bitcoin_rs_consensus::primitives::Header;

        let ctx = Context::new();
        let header = Header {
            version: 1,
            prev_blockhash: BlockHash::default(),
            merkle_root: Hash256::default(),
            time: 1_000_000,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 7,
        };
        let hash = {
            let mut tree = ctx.chain.block_tree.write();
            let id = tree
                .insert_node(None, header, NodeStatus::Active)
                .expect("genesis inserts");
            tree.node(id).expect("inserted node").hash
        };

        let record = ctx
            .chain
            .block_by_hash(hash)
            .expect("tree resolves the hash");

        assert_eq!(
            record.header_bytes().map(|bytes| &bytes[..]),
            Some(consensus_bytes(&header).as_slice()),
            "the tree-derived record must carry the header the tree holds"
        );
        assert_eq!(
            record.header_hex(),
            consensus_bytes(&header).to_lower_hex_string()
        );
    }

    #[test]
    fn height_for_hash_returns_none_when_tree_empty() {
        let ctx = Context::new();
        let unknown = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[0xff_u8; 32]);

        assert!(ctx.chain.height_for_hash(unknown).is_none());
    }
    #[test]
    fn block_by_height_prefers_tree_identity_over_stale_cache()
    -> Result<(), crate::test_error::TestError> {
        use bitcoin_rs_chain::chain::NodeStatus;
        use bitcoin_rs_consensus::primitives::Header;

        let ctx = Context::new();
        let (child_hash, stale_hash) = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis = Header {
                version: 1,
                prev_blockhash: BlockHash::default(),
                merkle_root: Hash256::default(),
                time: 1_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            };
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;
            let mut child = Header {
                version: 1,
                prev_blockhash: genesis.compute_hash(),
                merkle_root: Hash256::default(),
                time: 1_000_900,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            };
            child.nonce = 1;
            let child_id = tree.insert_node(Some(genesis_id), child, NodeStatus::Active)?;
            let child_hash = tree.node(child_id)?.hash;
            let applied_tip = tree.tip().ok_or("missing child tip")?;
            ctx.chain
                .applied_tip
                .store(Some(Arc::new((*applied_tip).clone())));
            let stale_hash = Hash256::from_le_bytes(&[0xa5_u8; 32]);
            ctx.chain
                .add_block(BlockRecord::synthetic(1, BlockHash::from(stale_hash)));
            (child_hash, stale_hash)
        };

        assert_ne!(child_hash, stale_hash, "test fixture hashes must differ");
        let found = ctx
            .chain
            .block_by_height(1)
            .ok_or("tree child missing at height 1")?;
        assert_eq!(
            found.hash,
            BlockHash::from(child_hash),
            "active-tree identity must win over a stale cached hash"
        );
        assert_eq!(found.height, 1);
        Ok(())
    }

    #[test]
    fn height_lookups_follow_applied_tip_when_header_fork_leads()
    -> Result<(), crate::test_error::TestError> {
        use bitcoin_rs_chain::chain::NodeStatus;
        use bitcoin_rs_consensus::primitives::Header;

        let ctx = Context::new();
        let (applied_tip, header_tip) = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis = Header {
                version: 1,
                prev_blockhash: BlockHash::default(),
                merkle_root: Hash256::default(),
                time: 1_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            };
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;
            let applied = Header {
                version: 1,
                prev_blockhash: genesis.compute_hash(),
                merkle_root: Hash256::default(),
                time: 1_000_900,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 1,
            };
            let applied_id = tree.insert_node(Some(genesis_id), applied, NodeStatus::Active)?;
            let applied_tip = tree.tip().ok_or("missing applied tip")?;
            assert_eq!(applied_tip.tip_id, applied_id);

            let fork = Header {
                version: 1,
                prev_blockhash: genesis.compute_hash(),
                merkle_root: Hash256::default(),
                time: 1_000_901,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 2,
            };
            let fork_id = tree.insert_node(Some(genesis_id), fork, NodeStatus::HeaderValid)?;
            let fork_tip = Header {
                version: 1,
                prev_blockhash: fork.compute_hash(),
                merkle_root: Hash256::default(),
                time: 1_001_800,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 3,
            };
            let header_tip_id =
                tree.insert_node(Some(fork_id), fork_tip, NodeStatus::HeaderValid)?;
            let header_tip = tree
                .tip()
                .ok_or_else(|| std::io::Error::other("missing header tip"))?;
            assert_eq!(header_tip.tip_id, header_tip_id);
            (applied_tip, header_tip)
        };

        ctx.chain
            .applied_tip
            .store(Some(Arc::new((*applied_tip).clone())));
        ctx.chain
            .chain_tip
            .store(Some(Arc::new((*header_tip).clone())));
        ctx.chain
            .add_block(BlockRecord::synthetic(2, BlockHash::from(header_tip.hash)));

        assert_eq!(
            ctx.chain.active_hash_in_view(&ctx.chain.applied_view(), 1),
            Some(applied_tip.hash),
            "height lookup must stay on the applied branch"
        );
        assert_eq!(ctx.chain.block_hash_at_height(1), Some(applied_tip.hash));
        assert_eq!(
            ctx.chain
                .block_by_height(1)
                .map(|record| Hash256::from(record.hash)),
            Some(applied_tip.hash)
        );
        assert!(ctx.chain.block_hash_at_height(2).is_none());
        assert!(ctx.chain.block_by_height(2).is_none());
        Ok(())
    }

    #[test]
    fn ibd_latch_judges_the_contexts_own_tree() {
        use alloc::sync::Arc;

        fn insert_recent_tip(ctx: &Context, now: u64) -> TipSnapshot {
            let genesis = Network::Regtest.genesis_block();
            let mut tree = ctx.chain.block_tree.write();
            let genesis_id = tree
                .insert_node(
                    None,
                    genesis.header,
                    bitcoin_rs_chain::chain::node::NodeStatus::Active,
                )
                .expect("genesis insert");
            let mut child = genesis.header;
            child.prev_blockhash = genesis.block_hash();
            child.time = u32::try_from(now - 60).unwrap_or(u32::MAX);
            child.nonce = 1;
            let child_id = tree
                .insert_node(
                    Some(genesis_id),
                    child,
                    bitcoin_rs_chain::chain::node::NodeStatus::Active,
                )
                .expect("child insert");
            let node = tree.node(child_id).expect("inserted node");
            TipSnapshot {
                tip_id: child_id,
                height: node.height,
                chainwork: node.chainwork,
                hash: node.hash,
                chain_tx_count: node.chain_tx_count,
            }
        }

        let chain_tip = TipReader::new(Arc::new(ArcSwapOption::empty()));
        let applied_tip = Arc::new(ArcSwapOption::empty());

        let block_tree = Arc::new(RwLock::new(bitcoin_rs_chain::chain::BlockTree::new()));
        let status: Arc<dyn bitcoin_rs_index::DerivedIndexCapabilitySource> = Arc::new(ReadySource);
        let ctx = Context::from_handles(ContextHandles {
            chain: ChainHandles {
                chain_tip: chain_tip.clone(),
                applied_tip: TipReader::new(Arc::clone(&applied_tip)),
                active_tip_wait: None,
                chain_transition: bitcoin_rs_chain::chain::TransitionDomain::new().stable_read(),
                progress: bitcoin_rs_chain::chain::ChainProgressReader::new(
                    chain_tip,
                    TipReader::new(Arc::clone(&applied_tip)),
                    BlockTreeReader::new(Arc::clone(&block_tree)),
                    Arc::new(bitcoin_rs_chain::chain::InitialBlockDownload::new(
                        TipReader::new(Arc::clone(&applied_tip)),
                        BlockTreeReader::new(Arc::clone(&block_tree)),
                    )),
                ),
                blocks: BlockLogReader::fixture_empty(),
                utxo: bitcoin_rs_storage::utxo::UtxoReader::fixture_with_set(Arc::new(
                    bitcoin_rs_storage::utxo::UtxoSet::new(),
                ))
                .expect("seed fixture coin store"),
                coin_stats: Arc::new(bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(
                    bitcoin_rs_storage::utxo::stats::CoinStats::default(),
                )),
                prune_service: None,
                chain_control: None,
                block_tree: BlockTreeReader::new(Arc::clone(&block_tree)),
                chain_network: Network::Mainnet,
                chain_rule_profile: RuleProfile::BITCOIN,
                block_body_source: None,
                block_undo_source: None,
                closed_for_recovery: LatchWriter::new().reader(),
                consensus_quarantine: bitcoin_rs_chain::quarantine::ConsensusQuarantine::detached(
                    Network::Mainnet,
                )
                .reader(),
                rollback_warnings: None,
            },
            mempool: MempoolHandles {
                gateway: Arc::new(MempoolGateway::new(
                    Arc::new(RwLock::new(Mempool::new(MempoolLimits::default()))),
                    None,
                    ValidationEngine::Native,
                    None,
                )),
            },
            indexes: IndexHandles {
                derived_index: None,
                esplora_tx_index: None,
                script_index: None,
                compact_filters: None,
                derived_index_status: Some(Arc::clone(&status)),
            },
            network: NetworkHandles::default(),
            mining: MiningHandles {
                mining_control: None,
            },
            ..ContextHandles::default()
        });

        let now = 1_800_000_000_u64;
        let tip = insert_recent_tip(&ctx, now);
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));
        assert!(
            !ctx.chain
                .progress
                .initial_block_download(now, Network::Regtest),
            "the latch must judge the tip it reaches through the context's tree"
        );
    }

    fn assert_fixture_commit_statistics(ctx: &Context) {
        use bitcoin_rs_consensus::primitives::{Amount, Script, TxOut, Txid};
        use bitcoin_rs_storage::utxo::contract::{BlockChanges, UtxoAdd};

        let outpoint = OutPoint::new(Txid(Hash256::from_le_bytes(&[0x73; 32])), 7);
        let value_sat = 12_345;
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(
            outpoint,
            TxOut {
                value: Amount::from_sat(value_sat),
                script_pubkey: Script::from_bytes(vec![0x51]),
            },
            false,
            0,
        ));
        ctx.populate_fixture_coins(&changes)
            .expect("insert fixture coin");
        let inserted = ctx.chain.coin_stats.snapshot();
        assert_eq!(inserted.utxo_count, 1);
        assert_eq!(inserted.total_amount, value_sat);

        let mut changes = BlockChanges::<TxOut>::default();
        changes.remove(outpoint);
        ctx.populate_fixture_coins(&changes)
            .expect("remove fixture coin");
        let removed = ctx.chain.coin_stats.snapshot();
        assert_eq!(removed.utxo_count, 0);
        assert_eq!(removed.total_amount, 0);
    }

    #[test]
    fn new_context_fixture_commits_update_coin_statistics() {
        assert_fixture_commit_statistics(&Context::new());
    }

    #[test]
    fn admission_snapshot_withholds_unreadable_input() -> Result<(), crate::test_error::TestError> {
        let mut tx = Network::Regtest.genesis_block().txs[0].clone();
        let unreadable = Hash256::from_le_bytes(&[0xd4; 32]);
        tx.inputs[0].previous_output = OutPoint::new(Txid::from(unreadable), 7);
        let ctx = Context::new();
        let reader = crate::test_coins::utxo_reader_with_undecodable_coin(&unreadable)?;
        assert!(!reader.has_live_outputs_for_txid(&Hash256::from(tx.txid()))?);
        let view = ChainAdmissionView::new(
            reader,
            ctx.chain.applied_tip.clone(),
            ctx.chain.block_tree.clone(),
            Network::Regtest,
            RuleProfile::BITCOIN,
        );
        assert!(view.snapshot(&tx).is_none());
        Ok(())
    }

    #[test]
    fn next_block_script_flags_carry_p2mr_and_its_signatures_only_under_the_bip360_p2mr_profile() {
        let tx = Network::Regtest.genesis_block().txs[0].clone();
        let ctx = Context::new();
        let Ok(experiment) = RuleProfile::bip360_p2mr(Network::Regtest) else {
            panic!("regtest accepts the P2MR experiment");
        };
        let flags = |profile| {
            ChainAdmissionView::new(
                ctx.chain.utxo.clone(),
                ctx.chain.applied_tip.clone(),
                ctx.chain.block_tree.clone(),
                Network::Regtest,
                profile,
            )
            .snapshot(&tx)
            .map(|snapshot| snapshot.next_block_script_flags)
        };
        let bitcoin = flags(RuleProfile::BITCOIN);
        let p2mr = bitcoin_rs_consensus::script::VerifyFlags::P2MR;
        let pqsig = bitcoin_rs_consensus::script::VerifyFlags::P2MR_PQSIG;
        assert!(bitcoin.is_some_and(|flags| !flags.contains(p2mr) && !flags.contains(pqsig)));
        assert_eq!(
            flags(experiment),
            bitcoin.map(|flags| flags.union(p2mr).union(pqsig))
        );
    }

    // MPL-04
    #[test]
    fn unreadable_confirmation_row_is_reported_without_withholding_the_snapshot()
    -> Result<(), crate::test_error::TestError> {
        let mut tx = Network::Regtest.genesis_block().txs[0].clone();
        tx.inputs[0].previous_output = OutPoint::new(Txid(Hash256::from_le_bytes(&[0xd5; 32])), 7);
        let ctx = Context::new();
        let reader =
            crate::test_coins::utxo_reader_with_undecodable_coin(&Hash256::from(tx.txid()))?;
        assert!(reader.get_entry(&tx.inputs[0].previous_output)?.is_none());
        let view = ChainAdmissionView::new(
            reader,
            ctx.chain.applied_tip.clone(),
            ctx.chain.block_tree.clone(),
            Network::Regtest,
            RuleProfile::BITCOIN,
        );
        assert!(view.snapshot(&tx).is_some());
        assert_eq!(view.is_confirmed(tx.txid()), None);
        Ok(())
    }

    #[test]
    fn rpc_prevout_reports_unreadable_coin_instead_of_absence()
    -> Result<(), crate::test_error::TestError> {
        let unreadable = Hash256::from_le_bytes(&[0xd6; 32]);
        let outpoint = OutPoint::new(Txid::from(unreadable), 7);
        let mut ctx = Context::new();
        ctx.chain.utxo = crate::test_coins::utxo_reader_with_undecodable_coin(&unreadable)?;
        let mut resolver = RpcPrevoutResolver::new(&ctx, LatchReader::fixture_never())?;
        assert!(matches!(
            PrevoutResolver::prevout(&mut resolver, &outpoint),
            Err(LookupError::CoinReadFailed)
        ));
        Ok(())
    }
}

#[cfg(test)]
mod admission_chain_tests {
    use bitcoin_rs_chain::chain::NodeStatus;
    use bitcoin_rs_consensus::primitives::{Header, LockTime, Sequence, TxIn, TxOut, Witness};
    use bitcoin_rs_storage::utxo::contract::{BlockChanges, UtxoAdd};
    use sha2::{Digest as _, Sha256};

    use super::*;

    type TestResult<T = ()> = std::result::Result<T, crate::test_error::TestError>;

    fn spendable_script() -> Vec<u8> {
        let mut script = vec![0x00, 0x20];
        script.extend_from_slice(&Sha256::digest([0x51]));
        script
    }

    fn spending(outpoint: OutPoint) -> Tx {
        Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: outpoint,
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_stack(vec![vec![0x51]]),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: Script::from_bytes(spendable_script()),
            }],
            lock_time: LockTime::ZERO,
        }
    }

    fn publish_tip(ctx: &Context, time: u32) -> TestResult {
        let mut tree = ctx.chain.block_tree.write();
        let parent = ctx.chain.applied_tip.load_full().map(|tip| tip.tip_id);
        let previous_hash = match parent {
            Some(id) => BlockHash::from(tree.node(id)?.hash),
            None => BlockHash::default(),
        };
        let id = tree.insert_node(
            parent,
            Header {
                version: 1,
                prev_blockhash: previous_hash,
                merkle_root: Hash256::default(),
                time,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: time,
            },
            NodeStatus::Active,
        )?;
        let node = tree.node(id)?;
        ctx.chain.applied_tip.store(Some(Arc::new(TipSnapshot {
            tip_id: id,
            height: node.height,
            chainwork: node.chainwork,
            hash: node.hash,
            chain_tx_count: node.chain_tx_count,
        })));
        Ok(())
    }

    #[test]
    fn stable_chainstate_reader_does_not_block_transaction_admission() -> TestResult {
        use sonic_rs::{JsonValueTrait as _, json};

        let ctx = Arc::new(Context::new());
        let outpoint = OutPoint::new(Txid::from(Hash256::from_le_bytes(&[8; 32])), 0);
        let tx = spending(outpoint);
        let txid = tx.txid();
        let raw = consensus_bytes(&tx).to_lower_hex_string();
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(
            outpoint,
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: Script::from_bytes(spendable_script()),
            },
            false,
            0,
        ));
        ctx.populate_fixture_coins(&changes)?;

        let accepted = ctx.chain.with_stable_chainstate(|| {
            crate::handlers::tx::sendrawtransaction(&ctx, &json!([raw]))
        })?;
        assert_eq!(accepted.as_str(), Some(txid.to_string()).as_deref());
        assert!(ctx.mempool.gateway.read().contains_txid(&txid));
        Ok(())
    }

    #[test]
    fn unconfirmed_transaction_is_admitted_from_a_peer() -> TestResult {
        use bitcoin_rs_mempool::{AdmissionOrigin, PeerToken, SubmitOutcome};
        let ctx = Context::new();
        let outpoint = OutPoint::new(Txid::from(Hash256::from_le_bytes(&[9; 32])), 0);
        let tx = spending(outpoint);
        let txid = tx.txid();
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(
            outpoint,
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: Script::from_bytes(spendable_script()),
            },
            false,
            0,
        ));
        ctx.populate_fixture_coins(&changes)?;
        assert_eq!(ctx.chain.admission_chain().is_confirmed(txid), Some(false));
        let result = ctx.mempool.gateway.submit_transaction(
            Arc::new(tx),
            AdmissionOrigin::Peer(PeerToken {
                endpoint: Some(bitcoin_rs_consensus::primitives::PeerEndpoint::Ip(
                    std::net::SocketAddr::from(([127, 0, 0, 1], 18444)),
                )),
                addr: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 18444)).into()),
                connection_id: 1,
            }),
            None,
            unix_time_secs(),
            &ctx.chain.admission_chain(),
        )?;
        assert!(matches!(result, SubmitOutcome::Committed(_)));
        assert!(ctx.mempool.gateway.read().contains_txid(&txid));
        Ok(())
    }

    #[test]
    fn confirmed_hint_requires_live_chain_outputs() -> TestResult {
        let ctx = Context::new();
        let tx = spending(OutPoint::new(
            Txid::from(Hash256::from_le_bytes(&[10; 32])),
            0,
        ));
        let output = OutPoint::new(tx.txid(), 0);
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(output, tx.outputs[0].clone(), false, 0));
        ctx.populate_fixture_coins(&changes)?;
        assert_eq!(
            ctx.chain.admission_chain().is_confirmed(tx.txid()),
            Some(true)
        );
        Ok(())
    }

    #[test]
    fn admission_chain_uses_current_handles_and_one_applied_tip() -> TestResult {
        let mut ctx = Context::new();
        let outpoint = OutPoint::new(Txid::from(Hash256::from_le_bytes(&[7; 32])), 0);
        let tx = spending(outpoint);
        assert_eq!(
            ctx.chain
                .admission_chain()
                .snapshot(&tx)
                .ok_or("empty snapshot")?
                .prevouts,
            []
        );

        ctx.chain.utxo = bitcoin_rs_storage::utxo::UtxoReader::fixture_new();
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(
            outpoint,
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: Script::from_bytes(vec![0x51]),
            },
            false,
            0,
        ));
        ctx.populate_fixture_coins(&changes)?;
        publish_tip(&ctx, 100)?;
        publish_tip(&ctx, 200)?;
        let snapshot = ctx
            .chain
            .admission_chain()
            .snapshot(&tx)
            .ok_or("snapshot")?;
        assert_eq!(snapshot.height, 1);
        assert_eq!(snapshot.locktime_cutoff, 200);
        assert_eq!(snapshot.prevouts.len(), 1);
        assert_eq!(snapshot.prevouts[0].0, outpoint);
        assert_eq!(snapshot.prevouts[0].1.value, 10_000);
        assert_eq!(
            ctx.chain.admission_chain().is_confirmed(tx.txid()),
            Some(false),
            "an input UTXO is not evidence that the spending transaction is confirmed"
        );
        Ok(())
    }

    // MPL-04
    #[test]
    fn unreadable_coin_withholds_the_admission_snapshot() -> TestResult {
        let unreadable = Hash256::from_le_bytes(&[0xD4; 32]);
        let tx = spending(OutPoint::new(Txid::from(unreadable), 0));
        let mut ctx = Context::new();

        ctx.chain.utxo = crate::test_coins::utxo_reader_with_undecodable_coin(&unreadable)?;
        assert!(ctx.chain.admission_chain().snapshot(&tx).is_none());
        Ok(())
    }

    #[test]
    #[expect(clippy::expect_used)]
    fn admission_envelopes_share_gateway_outcomes() -> TestResult {
        use sonic_rs::{JsonValueTrait as _, Value, json};

        use crate::error::RpcError;
        use crate::handlers::tx;

        let outpoint = OutPoint::new(Txid::from(Hash256::from_le_bytes(&[21; 32])), 0);
        let spend = spending(outpoint);
        let raw = consensus_bytes(&spend).to_lower_hex_string();
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(
            outpoint,
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: Script::from_bytes(spendable_script()),
            },
            false,
            0,
        ));

        let rpc_ctx = Arc::new(Context::new());
        rpc_ctx.populate_fixture_coins(&changes)?;
        let accepted = tx::sendrawtransaction(&rpc_ctx, &json!([raw]))?;
        assert_eq!(accepted.as_str(), Some(spend.txid().to_string()).as_deref());
        assert!(rpc_ctx.mempool.gateway.read().contains_txid(&spend.txid()));

        let orphan = spending(OutPoint::new(
            Txid::from(Hash256::from_le_bytes(&[22; 32])),
            0,
        ));
        let orphan_raw = consensus_bytes(&orphan).to_lower_hex_string();
        let refused = tx::sendrawtransaction(&rpc_ctx, &json!([orphan_raw]))
            .expect_err("an unknown prevout must be refused");
        assert_eq!(refused.code(), RpcError::CORE_VERIFY_ERROR);
        assert!(!rpc_ctx.mempool.gateway.read().contains_txid(&orphan.txid()));

        let preview_ctx = Arc::new(Context::new());
        preview_ctx.populate_fixture_coins(&changes)?;
        let rows = tx::testmempoolaccept(&preview_ctx, &json!([[raw]]))?;
        assert_eq!(
            rows.get(0)
                .and_then(|row| row.get("allowed"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert!(
            !preview_ctx
                .mempool
                .gateway
                .read()
                .contains_txid(&spend.txid()),
            "the accepted preview must not insert"
        );
        Ok(())
    }

    fn burn_raw() -> String {
        let burn = Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid::from(Hash256::from_le_bytes(&[7; 32])), 0),
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: Script::from_bytes(vec![0x6a, 0x01, 0x51]),
            }],
            lock_time: LockTime::ZERO,
        };
        consensus_bytes(&burn).to_lower_hex_string()
    }

    #[test]
    #[expect(clippy::expect_used)]
    fn sendrawtransaction_honors_maxburnamount_before_admission() {
        use sonic_rs::json;

        use crate::error::RpcError;
        use crate::handlers::tx;

        let rpc_ctx = Arc::new(Context::new());
        let raw = &burn_raw();
        let refused = tx::sendrawtransaction(&rpc_ctx, &json!([raw]))
            .expect_err("burn above the default cap must be refused");
        assert!(
            refused.to_string().contains("maxburnamount"),
            "unexpected refusal: {refused}"
        );
        let refused = tx::sendrawtransaction(&rpc_ctx, &json!([raw, null, "0.00001"]))
            .expect_err("below the standard size minimum must still be refused");
        assert_eq!(refused.code(), RpcError::CORE_VERIFY_REJECTED);
        let refused = tx::sendrawtransaction(&rpc_ctx, &json!([raw, null, "0.00000999"]))
            .expect_err("burn above the explicit cap must be refused");
        assert!(
            refused.to_string().contains("maxburnamount"),
            "unexpected refusal: {refused}"
        );
        let refused = crate::Handler::new(Arc::clone(&rpc_ctx))
            .dispatch(
                "sendrawtransaction",
                &json!({"hexstring": raw, "maxburnamount": "0.00001"}),
            )
            .expect_err("below the standard size minimum must still be refused");
        assert_eq!(refused.code(), RpcError::CORE_VERIFY_REJECTED);
    }

    #[derive(Debug, Default)]
    struct RecordingPublisher {
        hashtx: std::sync::Mutex<Vec<Txid>>,
    }

    impl crate::zmq::ZmqPublisher for RecordingPublisher {
        fn publish_hashblock(&self, _hash: Hash256) {}

        fn publish_hashtx(&self, txid: Txid) {
            if let Ok(mut seen) = self.hashtx.lock() {
                seen.push(txid);
            }
        }

        fn publish_rawblock(&self, _bytes: &[u8]) {}

        fn publish_rawtx(&self, _bytes: &[u8]) {}
    }

    #[test]
    #[expect(clippy::expect_used)]
    fn sendrawtransaction_publishes_hashtx_once_per_admission() -> TestResult {
        use sonic_rs::json;

        use crate::handlers::tx;

        let outpoint = OutPoint::new(Txid::from(Hash256::from_le_bytes(&[31; 32])), 0);
        let spend = spending(outpoint);
        let raw = &consensus_bytes(&spend).to_lower_hex_string();
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(
            outpoint,
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: Script::from_bytes(spendable_script()),
            },
            false,
            0,
        ));

        let recording = Arc::new(RecordingPublisher::default());
        let publisher: Arc<dyn crate::zmq::ZmqPublisher> = recording.clone();
        let mut fresh_ctx = Context::new_with_mempool_observer(Arc::new(
            crate::zmq::MempoolSequenceObserver::new(publisher.clone()),
        ));
        fresh_ctx.zmq_publisher = publisher;
        let rpc_ctx = Arc::new(fresh_ctx);
        let published = || {
            recording
                .hashtx
                .lock()
                .map(|seen| seen.clone())
                .unwrap_or_default()
        };
        rpc_ctx.populate_fixture_coins(&changes)?;

        tx::sendrawtransaction(&rpc_ctx, &json!([raw]))?;
        assert_eq!(
            published(),
            vec![spend.txid()],
            "admission must publish exactly one hashtx"
        );

        tx::sendrawtransaction(&rpc_ctx, &json!([raw]))?;
        assert_eq!(
            published().len(),
            1,
            "a duplicate admission must not republish"
        );

        let orphan = spending(OutPoint::new(
            Txid::from(Hash256::from_le_bytes(&[32; 32])),
            0,
        ));
        let orphan_raw = consensus_bytes(&orphan).to_lower_hex_string();
        tx::sendrawtransaction(&rpc_ctx, &json!([orphan_raw]))
            .expect_err("an unknown prevout must be refused");
        assert_eq!(
            published().len(),
            1,
            "a rejected submission must not publish"
        );
        Ok(())
    }

    #[test]
    fn submitpackage_publishes_hashtx_only_for_newly_admitted() -> TestResult {
        use sonic_rs::json;

        use crate::handlers::tx::submit_package::submitpackage;

        let coin = OutPoint::new(Txid::from(Hash256::from_le_bytes(&[41; 32])), 0);
        let parent = spending(coin);
        let child = Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(parent.txid(), 0),
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_stack(vec![vec![0x51]]),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(7_000),
                script_pubkey: Script::from_bytes(spendable_script()),
            }],
            lock_time: LockTime::ZERO,
        };
        let raws = [
            consensus_bytes(&parent).to_lower_hex_string(),
            consensus_bytes(&child).to_lower_hex_string(),
        ];
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(
            coin,
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: Script::from_bytes(spendable_script()),
            },
            false,
            0,
        ));

        let recording = Arc::new(RecordingPublisher::default());
        let publisher: Arc<dyn crate::zmq::ZmqPublisher> = recording.clone();
        let mut fresh_ctx = Context::new_with_mempool_observer(Arc::new(
            crate::zmq::MempoolSequenceObserver::new(publisher.clone()),
        ));
        fresh_ctx.zmq_publisher = publisher;
        let rpc_ctx = Arc::new(fresh_ctx);
        let published = || {
            recording
                .hashtx
                .lock()
                .map(|seen| seen.clone())
                .unwrap_or_default()
        };
        rpc_ctx.populate_fixture_coins(&changes)?;

        submitpackage(&rpc_ctx, &json!([[raws[0].clone(), raws[1].clone()]]))?;
        assert_eq!(
            published(),
            vec![parent.txid(), child.txid()],
            "each newly admitted member must publish hashtx"
        );

        submitpackage(&rpc_ctx, &json!([[raws[0].clone(), raws[1].clone()]]))?;
        assert_eq!(published().len(), 2, "resident members must not republish");
        Ok(())
    }

    #[test]
    #[expect(clippy::expect_used)]
    fn sendrawtransaction_rejects_unknown_extra_params() {
        use sonic_rs::json;

        use crate::handlers::tx;

        let rpc_ctx = Arc::new(Context::new());
        let raw = &burn_raw();
        let refused = tx::sendrawtransaction(&rpc_ctx, &json!([raw, null, null, "extra"]))
            .expect_err("a fourth parameter must be refused");
        assert!(
            refused.to_string().contains("too many parameters"),
            "unexpected refusal: {refused}"
        );
        let refused = crate::Handler::new(Arc::clone(&rpc_ctx))
            .dispatch("sendrawtransaction", &json!({"hexstring": raw, "bogus": 1}))
            .expect_err("an unknown named parameter must be refused");
        assert!(
            refused.to_string().contains("Unknown named parameter"),
            "unexpected refusal: {refused}"
        );
    }
}

#[cfg(test)]
pub(crate) struct BlockBodies {
    pub(crate) bodies: Vec<(u32, BlockHash, Vec<u8>)>,
}

#[cfg(test)]
impl BlockBodySource for BlockBodies {
    fn block_body(
        &self,
        height: u32,
        hash: BlockHash,
    ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::block_body::BlockBodyReadError> {
        Ok(self
            .bodies
            .iter()
            .find(|(candidate_height, candidate_hash, _)| {
                *candidate_height == height && *candidate_hash == hash
            })
            .map(|(_, _, body)| body.clone()))
    }
}
