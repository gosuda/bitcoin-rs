use super::{
    Arc, Block, BlockBodySource, BlockTree, DerivedIndexInfo, DerivedIndexQuery,
    DerivedIndexRuntime, Generation, Hash256, IndexCapabilities, IndexCapability, IndexReader,
    IndexWatermark, MAX_SERIALIZED_BLOCK_BYTES, Ordering, OutPoint, PrefixScanLimit,
    QUERY_BODY_READ_LIMIT, QUERY_SCAN_BYTE_LIMIT, QUERY_SCAN_COUNT_LIMIT, QUERY_SCAN_ROW_LIMIT,
    ScriptHash, ScriptHistoryRecord, ScriptIndexQuery, ScriptIndexRecord, ScriptIndexSnapshot,
    ScriptLiveScan, SpendingRecord, Tx, TxIndexScan, TxIndexScanRow, TxIndexSnapshot, TxPosition,
    TxPositionValue, TxQueryError, TxUnavailableCause, Txid,
};
use crate::index::BuildCredit;
use crate::query_api::{
    Answer, AppliedEpoch, CapabilityCoverage, CoveredPrefix, QueryMiss, RetryReason,
    ScriptHistoryPage, TransactionBlock, VerificationState,
};
use bitcoin_rs_chain::chain::{NodeId, TipReader};

use std::time::{Duration, Instant};

mod filters;
#[cfg(any(test, verification, kani))]
pub(crate) mod proofs;
mod scripts;
mod transactions;

pub(super) type ChargedTx = (Tx, BuildCredit);

pub const DEFAULT_SCRIPTHASH_LIMIT: usize = 25_000;

pub(crate) struct QueryBudget {
    remaining_rows: usize,
    remaining_bytes: usize,
    remaining_scans: usize,
    remaining_body_reads: usize,
    charge: Option<bitcoin_rs_storage::budget::ChargeHandle>,
    scan_credit: Option<BuildCredit>,
    retained_scan_credit: Vec<BuildCredit>,
    block_memo: Option<(u32, Hash256, Arc<MemoBlock>)>,
}

impl QueryBudget {
    pub(super) fn new() -> Self {
        Self {
            remaining_rows: QUERY_SCAN_ROW_LIMIT,
            remaining_bytes: QUERY_SCAN_BYTE_LIMIT,
            remaining_scans: QUERY_SCAN_COUNT_LIMIT,
            remaining_body_reads: QUERY_BODY_READ_LIMIT,
            block_memo: None,
            charge: None,
            scan_credit: None,
            retained_scan_credit: Vec::new(),
        }
    }

    pub(super) fn next_scan_limit(&mut self) -> Result<PrefixScanLimit, TxQueryError> {
        self.next_page_scan_limit(usize::MAX, usize::MAX)
    }

    pub(super) fn next_page_scan_limit(
        &mut self,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<PrefixScanLimit, TxQueryError> {
        self.admit_scan(max_rows, max_bytes, 2, 0)
    }

    pub(super) fn next_history_scan_limit(
        &mut self,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<PrefixScanLimit, TxQueryError> {
        self.admit_scan(
            max_rows,
            max_bytes,
            4,
            crate::segment::HISTORY_POSTING_SCRATCH_BYTES,
        )
    }

    fn admit_scan(
        &mut self,
        max_rows: usize,
        max_bytes: usize,
        heap_per_byte: usize,
        scratch: usize,
    ) -> Result<PrefixScanLimit, TxQueryError> {
        if self.remaining_scans == 0 || self.remaining_rows == 0 || self.remaining_bytes == 0 {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::RowBudgetExhausted,
            ));
        }
        let mut limit = PrefixScanLimit {
            max_rows: self.remaining_rows.min(max_rows),
            max_bytes: self.remaining_bytes.min(max_bytes),
        };
        if let Some(charge) = &self.charge {
            let available = usize::try_from(charge.available())
                .unwrap_or(usize::MAX)
                .saturating_sub(scratch);
            limit.max_bytes = limit.max_bytes.min(available / (4 * heap_per_byte));
            limit.max_rows = limit.max_rows.min((available / 2) / SCAN_ROW_HEAP_BYTES);
            if limit.max_rows == 0 || limit.max_bytes == 0 {
                return Err(TxQueryError::Unavailable(
                    TxUnavailableCause::NodeBudgetExhausted,
                ));
            }
            let peak = limit
                .max_rows
                .saturating_mul(SCAN_ROW_HEAP_BYTES)
                .saturating_add(limit.max_bytes.saturating_mul(heap_per_byte))
                .saturating_add(scratch);
            self.scan_credit = Some(self.reserve_heap(peak)?);
        }
        self.remaining_scans -= 1;
        Ok(limit)
    }

    pub(super) fn accept_page_scan(
        &mut self,
        scan: TxIndexScan,
    ) -> Result<(Vec<TxIndexScanRow>, bool), TxQueryError> {
        self.charge_scan(scan.rows.len(), scan.encoded_bytes)?;
        Ok((scan.rows, scan.complete))
    }

    pub(super) fn accept_scan(
        &mut self,
        scan: TxIndexScan,
    ) -> Result<Vec<TxIndexScanRow>, TxQueryError> {
        self.accept_completed_scan(
            scan.complete,
            TxUnavailableCause::PrefixScanTruncated,
            scan.rows.len(),
            scan.encoded_bytes,
        )?;
        Ok(scan.rows)
    }

    pub(super) fn accept_live_scan(&mut self, scan: &ScriptLiveScan) -> Result<(), TxQueryError> {
        self.accept_completed_scan(
            scan.complete,
            TxUnavailableCause::LivePrefixScanTruncated,
            scan.rows.len(),
            scan.encoded_bytes,
        )
    }

    fn accept_completed_scan(
        &mut self,
        complete: bool,
        truncated: TxUnavailableCause,
        rows: usize,
        encoded_bytes: usize,
    ) -> Result<(), TxQueryError> {
        if !complete {
            return Err(TxQueryError::Unavailable(truncated));
        }
        self.charge_scan(rows, encoded_bytes)
    }

    fn charge_scan(&mut self, rows: usize, encoded_bytes: usize) -> Result<(), TxQueryError> {
        if rows > self.remaining_rows || encoded_bytes > self.remaining_bytes {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::RowBudgetExceeded,
            ));
        }
        if let Some(mut credit) = self.scan_credit.take() {
            let actual = u64::try_from(scan_heap_bytes(rows, encoded_bytes)).unwrap_or(u64::MAX);
            if actual > credit.bytes || !credit.resize(actual) {
                return Err(TxQueryError::Unavailable(
                    TxUnavailableCause::NodeBudgetExhausted,
                ));
            }
            self.retained_scan_credit.push(credit);
        }
        self.remaining_rows -= rows;
        self.remaining_bytes -= encoded_bytes;
        Ok(())
    }

    pub(super) fn reserve_body_read(&mut self, max_bytes: usize) -> Result<(), TxQueryError> {
        if self.remaining_body_reads == 0 || max_bytes > self.remaining_bytes {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::BodyReadBudgetExhausted,
            ));
        }
        self.remaining_body_reads -= 1;
        Ok(())
    }

    pub(super) fn charge_body_bytes(&mut self, bytes: usize) -> Result<(), TxQueryError> {
        if bytes > self.remaining_bytes {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::BodyBudgetExceeded,
            ));
        }
        self.remaining_bytes -= bytes;
        Ok(())
    }

    pub(super) fn reserve_heap(&self, bytes: usize) -> Result<BuildCredit, TxQueryError> {
        BuildCredit::acquire(
            self.charge.as_ref(),
            u64::try_from(bytes).unwrap_or(u64::MAX),
        )
        .ok_or(TxQueryError::Unavailable(
            TxUnavailableCause::NodeBudgetExhausted,
        ))
    }

    pub(super) fn memoized_block(&mut self, height: u32, hash: Hash256) -> Option<Arc<MemoBlock>> {
        if let Some((memo_height, memo_hash, block)) = &self.block_memo {
            if *memo_height == height && *memo_hash == hash {
                return Some(Arc::clone(block));
            }
        }
        self.block_memo = None;
        None
    }

    pub(super) fn memoize_block(
        &mut self,
        height: u32,
        hash: Hash256,
        block: Arc<MemoBlock>,
    ) -> Arc<MemoBlock> {
        self.block_memo = Some((height, hash, Arc::clone(&block)));
        block
    }
}

const SCAN_ROW_HEAP_BYTES: usize = 4
    * (std::mem::size_of::<TxIndexScanRow>()
        + std::mem::size_of::<(Vec<u8>, Vec<u8>)>()
        + std::mem::size_of::<(crate::ScriptLiveRow, crate::ScriptLiveCoin)>());

fn scan_heap_bytes(rows: usize, encoded_bytes: usize) -> usize {
    rows.saturating_mul(SCAN_ROW_HEAP_BYTES)
        .saturating_add(encoded_bytes.saturating_mul(2))
}

pub(super) struct MemoBlock {
    block: Block,
    _charge: BuildCredit,
}

impl std::ops::Deref for MemoBlock {
    type Target = Block;

    fn deref(&self) -> &Block {
        &self.block
    }
}

/// View lifetime bound (`QRY-07`): a captured view stops serving after this
/// deadline so a long reader cannot pin a stale generation indefinitely.
pub(crate) const VIEW_DEADLINE: Duration = Duration::from_secs(60);

pub(crate) struct QueryEngineLive {
    pub(crate) enabled: IndexCapabilities,
    pub(crate) generation: Arc<Generation>,
    #[cfg(any(test, feature = "test-seam"))]
    pub(crate) chain_transition: Option<bitcoin_rs_chain::chain::StableRead>,
}

/// Pagination position (`QRY-06`): the height and funding-row position that
/// a cursor resolved to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct OccurrenceCursor {
    pub(crate) height: u32,
    pub(crate) tx_pos: u32,
}

impl DerivedIndexQueryEngine {
    fn require_cursor_tx_lookup_coverage_on_view(
        view: &ServingView,
        cursor: Option<Txid>,
    ) -> Result<(), TxQueryError> {
        let Some(_) = cursor else {
            return Ok(());
        };
        let Some(tx_lookup) = view.coverage_for(IndexCapability::TxLookup) else {
            return Ok(());
        };
        let Some(script_history) = view.coverage_for(IndexCapability::ScriptHistory) else {
            return Ok(());
        };
        if tx_lookup.floor > script_history.floor {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::PrunedPrefixUnproven {
                    family: "transaction index",
                    floor: tx_lookup.floor,
                },
            ));
        }
        Ok(())
    }
    // QRY-03
    fn require_tip_coverage_on_view(
        view: &ServingView,
        required: IndexCapabilities,
    ) -> Result<(), TxQueryError> {
        for capability in required.iter() {
            let covers_tip = view.coverage_for(capability).is_some_and(|coverage| {
                coverage.last_height == view.epoch.height && coverage.last_hash == view.epoch.hash
            });
            if !covers_tip {
                return Err(TxQueryError::Retry(RetryReason::PendingCapabilityCoverage(
                    capability,
                )));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ReadPrefix {
    pub(super) anchor_id: NodeId,
    pub(super) height: u32,
    pub(super) hash: Hash256,
    pub(super) floor: u32,
    pub(super) is_historical: bool,
}

impl ReadPrefix {
    /// A row serves the view only inside the declared coverage window:
    /// rows written after the view was captured are not part of it.
    pub(super) fn covers(&self, height: u32) -> bool {
        height >= self.floor && height <= self.height
    }
}

#[derive(Clone)]
pub struct DerivedIndexQueryEngine {
    scripthash_limit: usize,
    runtime: Arc<DerivedIndexRuntime>,
    reader: Arc<dyn IndexReader>,
    block_tree: bitcoin_rs_chain::chain::BlockTreeReader,
    applied_tip: TipReader,
    body_source: Option<Arc<dyn BlockBodySource>>,
    enabled: IndexCapabilities,
    #[cfg(feature = "silent-payments")]
    silent_payments: Option<bitcoin_rs_consensus::primitives::Network>,
    generation: Arc<Generation>,
    query_charge: Option<bitcoin_rs_storage::budget::ChargeHandle>,
    #[cfg(any(test, feature = "test-seam"))]
    #[expect(dead_code, reason = "test seam field")]
    pub(crate) chain_transition: Option<bitcoin_rs_chain::chain::StableRead>,
}

/// One immutable serving view (`QRY-01`, `QRY-07`): the captured epoch,
/// generation pin, coverage window, and verification provenance of a read.
/// One owner, one bounded lifetime; methods return `ExpiredView` after the
/// deadline or once the generation is retired.
pub(crate) struct ServingView {
    pub epoch: AppliedEpoch,
    pub generation_id: u64,
    pub coverage: [Option<CapabilityCoverage>; 4],
    pub(super) tip_id: NodeId,
    deadline: Instant,
    #[cfg(test)]
    expired_for_test: std::sync::atomic::AtomicBool,
    _view_charge: Option<ViewCharge>,
}

impl ServingView {
    fn expired(&self) -> bool {
        #[cfg(test)]
        if self.expired_for_test.load(Ordering::SeqCst) {
            return true;
        }
        Instant::now() >= self.deadline
    }

    #[cfg(test)]
    pub(crate) fn expire_for_test(&self) {
        self.expired_for_test.store(true, Ordering::SeqCst);
    }

    fn coverage_for(&self, capability: IndexCapability) -> Option<CapabilityCoverage> {
        self.coverage[capability.index()]
    }

    fn prefix_for(
        &self,
        capability: IndexCapability,
        is_historical: bool,
    ) -> Result<ReadPrefix, TxQueryError> {
        let coverage = self.coverage_for(capability).ok_or_else(|| {
            TxQueryError::Retry(RetryReason::PendingCapabilityCoverage(capability))
        })?;
        if coverage.floor > self.epoch.height {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::OutsideCoverage {
                    declared_floor_or_tip: coverage.floor,
                },
            ));
        }
        let height = coverage.last_height.min(self.epoch.height);
        Ok(ReadPrefix {
            anchor_id: self.tip_id,
            height,
            hash: coverage.last_hash,
            floor: coverage.floor,
            is_historical,
        })
    }
}

struct ViewCharge {
    handle: bitcoin_rs_storage::budget::ChargeHandle,
    bytes: u64,
}

impl Drop for ViewCharge {
    fn drop(&mut self) {
        self.handle.release(self.bytes);
    }
}
impl core::fmt::Debug for DerivedIndexQueryEngine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DerivedIndexQueryEngine")
            .finish_non_exhaustive()
    }
}

impl DerivedIndexQueryEngine {
    #[must_use]
    pub(crate) fn new(
        runtime: Arc<DerivedIndexRuntime>,
        reader: Arc<dyn IndexReader>,
        block_tree: bitcoin_rs_chain::chain::BlockTreeReader,
        applied_tip: TipReader,
        body_source: Option<Arc<dyn BlockBodySource>>,
        live: QueryEngineLive,
    ) -> Self {
        Self {
            scripthash_limit: DEFAULT_SCRIPTHASH_LIMIT,
            runtime,
            reader,
            block_tree,
            applied_tip,
            body_source,
            enabled: live.enabled,
            #[cfg(feature = "silent-payments")]
            silent_payments: None,
            generation: live.generation,
            query_charge: None,
            #[cfg(any(test, feature = "test-seam"))]
            chain_transition: live.chain_transition,
        }
    }

    pub(crate) fn with_scripthash_limit(mut self, limit: usize) -> Self {
        self.scripthash_limit = limit;
        self
    }

    #[cfg(feature = "silent-payments")]
    pub(super) fn with_silent_payments(
        mut self,
        network: Option<bitcoin_rs_consensus::primitives::Network>,
    ) -> Self {
        self.silent_payments = network;
        self
    }

    pub(crate) fn with_query_charge(
        mut self,
        charge: Option<bitcoin_rs_storage::budget::ChargeHandle>,
    ) -> Self {
        self.query_charge = charge;
        self
    }

    #[cfg(test)]
    pub(crate) fn set_generation_for_test(&mut self, generation: Arc<Generation>) {
        self.generation = generation;
    }

    fn script_budget(&self, budget: &mut QueryBudget) {
        budget.remaining_body_reads = self.scripthash_limit.saturating_mul(4).saturating_add(1);
        budget.remaining_scans = self.scripthash_limit.saturating_mul(2).saturating_add(2);
    }

    fn script_page_requirements(&self, cursor: Option<Txid>) -> IndexCapabilities {
        if cursor.is_some() && self.enabled.contains(IndexCapability::TxLookup) {
            IndexCapabilities::SCRIPT_HISTORY.insert(IndexCapability::TxLookup)
        } else {
            IndexCapabilities::SCRIPT_HISTORY
        }
    }

    fn query_health(&self) -> Result<(), TxQueryError> {
        if self.runtime.failed.load(Ordering::Acquire) {
            return Err(TxQueryError::Unavailable(TxUnavailableCause::WorkerFailed(
                self.runtime
                    .failure_message()
                    .unwrap_or_else(|| "txindex worker failed".into()),
            )));
        }
        if self.runtime.shutdown.load(Ordering::Acquire) {
            return Err(TxQueryError::Unavailable(TxUnavailableCause::WorkerStopped));
        }
        Ok(())
    }

    fn require_enabled(&self, required: IndexCapabilities) -> Result<(), TxQueryError> {
        for capability in required.iter() {
            if !self.enabled.contains(capability) {
                return Err(TxQueryError::Unavailable(
                    TxUnavailableCause::CapabilityDisabled(capability),
                ));
            }
        }
        Ok(())
    }

    /// Reads the applied epoch, generation, and coverage once and pins the
    /// generation and the capture-time snapshot for the view's bounded
    /// lifetime (`QRY-01`, `QRY-07`).
    pub(crate) fn capture_view(
        &self,
        required: IndexCapabilities,
    ) -> Result<(ServingView, Box<dyn TxIndexSnapshot + '_>), TxQueryError> {
        self.query_health()?;
        self.require_enabled(required)?;
        self.check_capability_failures(required)?;
        if self.generation.is_revoked() {
            return Err(TxQueryError::ExpiredView);
        }
        let revision = self.runtime.revision();
        let tip = self
            .applied_tip
            .load_full()
            .ok_or_else(|| TxQueryError::Retry(RetryReason::MissingAppliedTip))?;

        let reader: &dyn IndexReader = self.reader.as_ref();
        let snapshot = reader
            .snapshot()
            .map_err(|e| TxQueryError::Storage(e.to_string().into()))?;

        for capability in required.iter() {
            let published = snapshot
                .capability_published(capability)
                .map_err(|e| TxQueryError::Storage(e.to_string().into()))?;
            if !published {
                return Err(TxQueryError::Unavailable(
                    TxUnavailableCause::CapabilityUnpublished(capability),
                ));
            }
        }

        let mut coverage = [None; 4];
        for capability in required.iter() {
            let watermark = snapshot
                .capability_watermark(capability)
                .map_err(|e| TxQueryError::Storage(e.to_string().into()))?;
            let Some(watermark) = watermark else {
                return Err(TxQueryError::Retry(RetryReason::PendingCapabilityCoverage(
                    capability,
                )));
            };
            let floor = snapshot
                .capability_floor(capability)
                .map_err(|e| TxQueryError::Storage(e.to_string().into()))?;
            coverage[capability.index()] = Some(CapabilityCoverage {
                floor,
                last_height: watermark.height,
                last_hash: Hash256::from_le_bytes(&watermark.hash),
            });
        }
        {
            let tree = self.block_tree.read();
            for capability in required.iter() {
                let Some(entry) = coverage[capability.index()] else {
                    continue;
                };
                if Self::hash_at_height(&tree, tip.tip_id, entry.last_height)
                    != Some(entry.last_hash)
                {
                    return Err(TxQueryError::Retry(RetryReason::PendingCapabilityCoverage(
                        capability,
                    )));
                }
            }
        }

        let view_charge = self.charge_view()?;
        Ok((
            ServingView {
                epoch: AppliedEpoch {
                    hash: tip.hash,
                    height: tip.height,
                    runtime_revision: revision,
                },
                generation_id: self.generation.id(),
                coverage,
                tip_id: tip.tip_id,
                deadline: Instant::now() + VIEW_DEADLINE,
                #[cfg(test)]
                expired_for_test: std::sync::atomic::AtomicBool::new(false),
                _view_charge: view_charge,
            },
            snapshot,
        ))
    }

    fn charge_view(&self) -> Result<Option<ViewCharge>, TxQueryError> {
        let Some(handle) = self.query_charge.as_ref() else {
            return Ok(None);
        };
        let bytes = u64::try_from(std::mem::size_of::<ServingView>()).unwrap_or(u64::MAX);
        handle
            .charge(bytes)
            .map_err(|_| TxQueryError::Unavailable(TxUnavailableCause::NodeBudgetExhausted))?;
        Ok(Some(ViewCharge {
            handle: handle.clone(),
            bytes,
        }))
    }

    fn check_view(&self, view: &ServingView) -> Result<(), TxQueryError> {
        if view.generation_id != self.generation.id() || self.generation.is_revoked() {
            return Err(TxQueryError::ExpiredView);
        }
        if view.expired() {
            return Err(TxQueryError::ExpiredView);
        }
        Ok(())
    }

    pub(crate) fn with_view<F, T>(
        &self,
        required: IndexCapabilities,
        view: &ServingView,
        snapshot: &dyn TxIndexSnapshot,
        f: F,
    ) -> Result<T, TxQueryError>
    where
        F: for<'s> FnOnce(
            &'s dyn TxIndexSnapshot,
            &ServingView,
            &mut QueryBudget,
        ) -> Result<T, TxQueryError>,
    {
        self.query_health()?;
        self.require_enabled(required)?;
        self.check_capability_failures(required)?;
        self.check_view(view)?;

        let mut budget = QueryBudget::new();
        budget.charge = self.query_charge.clone();
        let result = f(snapshot, view, &mut budget);

        self.query_health()?;
        self.check_capability_failures(required)?;
        self.check_view(view)?;
        result
    }

    fn answer<T>(&self, view: &ServingView, capability: IndexCapability, value: T) -> Answer<T> {
        let coverage = view.coverage_for(capability);
        let (floor, height, hash) = coverage.map_or((0, view.epoch.height, view.epoch.hash), |c| {
            (c.floor, c.last_height, c.last_hash)
        });
        Answer {
            value,
            block_hash: view.epoch.hash,
            height: view.epoch.height,
            coverage: CoveredPrefix {
                floor,
                height,
                hash,
            },
            verification_state: VerificationState::ChainVerified,
        }
    }

    /// Absence inside complete declared coverage is scoped absence (`QRY-05`);
    /// absence above the coverage tip means the answer would mislead.
    fn scoped_or_outside<T>(
        &self,
        view: &ServingView,
        capability: IndexCapability,
        value: Option<T>,
    ) -> Result<Option<T>, TxQueryError> {
        if value.is_some() {
            return Ok(value);
        }
        let in_coverage = view
            .coverage_for(capability)
            .is_some_and(|coverage| coverage.last_height >= view.epoch.height);
        if in_coverage {
            QueryMiss::Absent.into_scoped()
        } else {
            let declared_floor_or_tip = view
                .coverage_for(capability)
                .map_or(0, |coverage| coverage.last_height);
            QueryMiss::Unavailable {
                capability,
                declared_floor_or_tip,
            }
            .into_scoped()
        }
    }

    /// Historical queries stay answerable under ordinary chain extension
    /// (`QRY-03`): the view pins its epoch, so extension cannot invalidate it.
    pub(super) fn transaction_at_answer(
        &self,
        txid: &Txid,
    ) -> Result<Answer<Option<(u32, ChargedTx)>>, TxQueryError> {
        let (view, snapshot) = self.capture_view(IndexCapabilities::TX_LOOKUP)?;
        let value = self.with_view(
            IndexCapabilities::TX_LOOKUP,
            &view,
            snapshot.as_ref(),
            |snapshot, view, budget| {
                let prefix = Self::require_prefix(view, IndexCapability::TxLookup)?;
                let located = self.locate_transaction_for(snapshot, &prefix, budget, txid)?;
                self.scoped_or_outside(view, IndexCapability::TxLookup, located)
            },
        )?;
        Ok(self.answer(&view, IndexCapability::TxLookup, value))
    }

    pub(crate) fn script_history_at_answer(
        &self,
        script: ScriptHash,
    ) -> Result<Answer<ScriptIndexSnapshot>, TxQueryError> {
        let (view, snapshot) = self.capture_view(IndexCapabilities::SCRIPT_HISTORY)?;
        let value = self.with_view(
            IndexCapabilities::SCRIPT_HISTORY,
            &view,
            snapshot.as_ref(),
            |snapshot, view, budget| {
                self.script_budget(budget);
                let prefix = Self::require_prefix(view, IndexCapability::ScriptHistory)?;
                self.history_snapshot_for(snapshot, &prefix, budget, script)
            },
        )?;
        Ok(self.answer(&view, IndexCapability::ScriptHistory, value))
    }

    pub(crate) fn spender_at_answer(
        &self,
        outpoint: OutPoint,
    ) -> Result<Answer<Option<SpendingRecord>>, TxQueryError> {
        let (view, snapshot) = self.capture_view(IndexCapabilities::SCRIPT_HISTORY)?;
        let value = self.with_view(
            IndexCapabilities::SCRIPT_HISTORY,
            &view,
            snapshot.as_ref(),
            |snapshot, view, budget| {
                let prefix = Self::require_prefix(view, IndexCapability::ScriptHistory)?;
                let spent = self.spender_for(snapshot, &prefix, budget, &outpoint)?;
                self.scoped_or_outside(view, IndexCapability::ScriptHistory, spent)
            },
        )?;
        Ok(self.answer(&view, IndexCapability::ScriptHistory, value))
    }
    fn require_prefix(
        view: &ServingView,
        capability: IndexCapability,
    ) -> Result<ReadPrefix, TxQueryError> {
        view.prefix_for(capability, true)
    }

    fn require_tip_prefix(
        view: &ServingView,
        capability: IndexCapability,
    ) -> Result<ReadPrefix, TxQueryError> {
        view.prefix_for(capability, false)
    }

    fn at_expected_tip(&self, expected: IndexWatermark) -> bool {
        self.applied_tip.load_full().is_some_and(|tip| {
            tip.height == expected.height && tip.hash.to_le_bytes() == expected.hash
        })
    }

    pub(super) fn required_ready_at(
        &self,
        required: IndexCapabilities,
        expected: IndexWatermark,
    ) -> bool {
        let healthy = || {
            !self.generation.is_revoked()
                && self.query_health().is_ok()
                && self.check_capability_failures(required).is_ok()
        };
        let revision = self.runtime.revision();
        if required.is_empty()
            || self.require_enabled(required).is_err()
            || !healthy()
            || !self.at_expected_tip(expected)
        {
            return false;
        }

        let Ok(snapshot) = self.reader.snapshot() else {
            return false;
        };
        required.iter().all(|capability| {
            matches!(snapshot.capability_published(capability), Ok(true))
                && matches!(
                    snapshot.capability_watermark(capability),
                    Ok(Some(watermark)) if watermark == expected
                )
                && matches!(
                    snapshot.capability_floor(capability),
                    Ok(floor) if floor <= expected.height
                        && (capability == IndexCapability::ScriptLive || floor == 0)
                )
        }) && healthy()
            && self.at_expected_tip(expected)
            && self.runtime.revision() == revision
    }

    pub(crate) fn index_progress_for(
        &self,
        required: IndexCapabilities,
    ) -> Result<IndexProgress, TxQueryError> {
        self.progress_and_coverage(required)
            .map(|(progress, _)| progress)
    }

    pub(super) fn index_coverage_for(
        &self,
        capability: IndexCapability,
    ) -> Result<Option<u32>, TxQueryError> {
        let required = IndexCapabilities::NONE.insert(capability);
        self.check_capability_failures(required)?;
        let (_, marks) = self.progress_and_coverage(required)?;
        self.check_capability_failures(required)?;
        Ok(marks[capability.index()].map(|mark| mark.height))
    }

    fn progress_and_coverage(
        &self,
        required: IndexCapabilities,
    ) -> Result<(IndexProgress, [Option<IndexWatermark>; 4]), TxQueryError> {
        self.query_health()?;

        let revision_before = self.runtime.revision();
        let tip_before = self
            .applied_tip
            .load_full()
            .ok_or_else(|| TxQueryError::Retry(RetryReason::MissingAppliedTip))?;

        let reader: &dyn IndexReader = self.reader.as_ref();
        let snapshot = reader
            .snapshot()
            .map_err(|e| TxQueryError::Storage(e.to_string().into()))?;
        let mut marks = [None; 4];
        for capability in IndexCapability::ALL {
            if !required.contains(capability) {
                continue;
            }
            marks[capability.index()] = snapshot
                .capability_watermark(capability)
                .map_err(|e| TxQueryError::Storage(e.to_string().into()))?;
        }
        let at_tip = |watermark: Option<IndexWatermark>| {
            watermark.is_some_and(|watermark| {
                watermark.height == tip_before.height
                    && watermark.hash == *tip_before.hash.as_byte_array()
            })
        };
        let synced = required
            .iter()
            .all(|capability| at_tip(marks[capability.index()]))
            && {
                let outages = self.runtime.capability_outages();
                required.iter().all(|capability| {
                    outages.forward_gap_for(capability).is_none()
                        && !outages.has_own_outage(capability)
                })
            };
        let best_block_height = required
            .iter()
            .map(|capability| marks[capability.index()].map_or(0, |watermark| watermark.height))
            .min()
            .unwrap_or(0);

        self.query_health()?;
        let tip_after = self.applied_tip.load_full();
        let revision_after = self.runtime.revision();

        if revision_before != revision_after
            || tip_after
                .as_ref()
                .is_none_or(|tip| tip.height != tip_before.height || tip.hash != tip_before.hash)
        {
            return Err(TxQueryError::Retry(RetryReason::TipMoved {
                expected_revision: revision_before,
                current_revision: revision_after,
            }));
        }

        Ok((
            IndexProgress {
                synced,
                processed_height: best_block_height,
                target_height: tip_before.height,
            },
            marks,
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IndexProgress {
    pub synced: bool,
    pub processed_height: u32,
    pub target_height: u32,
}

impl DerivedIndexQueryEngine {
    fn charged_transaction_block(
        &self,
        txid: &Txid,
    ) -> Result<Option<(ChargedTx, TransactionBlock)>, TxQueryError> {
        let (view, snapshot) = self.capture_view(IndexCapabilities::TX_LOOKUP)?;
        self.with_view(
            IndexCapabilities::TX_LOOKUP,
            &view,
            snapshot.as_ref(),
            |snapshot, view, budget| {
                Self::require_tip_coverage_on_view(view, IndexCapabilities::TX_LOOKUP)?;
                let prefix = Self::require_tip_prefix(view, IndexCapability::TxLookup)?;
                let found = self
                    .locate_transaction_for(snapshot, &prefix, budget, txid)?
                    .map(|(height, transaction)| {
                        let hash = self.resolve_hash_at_height(height, &prefix)?;
                        Ok::<_, TxQueryError>((transaction, TransactionBlock { height, hash }))
                    })
                    .transpose()?;
                self.scoped_or_outside(view, IndexCapability::TxLookup, found)
            },
        )
    }
}

impl DerivedIndexQuery for DerivedIndexQueryEngine {
    fn transaction(&self, txid: &Txid) -> Result<Option<Tx>, TxQueryError> {
        Ok(self
            .charged_transaction_block(txid)?
            .map(|((transaction, _charge), _)| transaction))
    }

    fn outpoint_value(&self, outpoint: &OutPoint) -> Result<Option<u64>, TxQueryError> {
        let (view, snapshot) = self.capture_view(IndexCapabilities::TX_LOOKUP)?;
        self.with_view(
            IndexCapabilities::TX_LOOKUP,
            &view,
            snapshot.as_ref(),
            |snapshot, view, budget| {
                Self::require_tip_coverage_on_view(view, IndexCapabilities::TX_LOOKUP)?;
                let prefix = Self::require_tip_prefix(view, IndexCapability::TxLookup)?;
                let value = self.outpoint_value_for(snapshot, &prefix, budget, outpoint)?;
                self.scoped_or_outside(view, IndexCapability::TxLookup, value)
            },
        )
    }

    fn transaction_block(
        &self,
        txid: &Txid,
    ) -> Result<Option<(Tx, TransactionBlock)>, TxQueryError> {
        Ok(self
            .charged_transaction_block(txid)?
            .map(|((transaction, _charge), block)| (transaction, block)))
    }

    #[cfg(feature = "silent-payments")]
    fn block_tweaks(
        &self,
        expected: IndexWatermark,
        tip: IndexWatermark,
        taproot_active: bool,
    ) -> Result<crate::silent_payments::BlockTweaks, crate::TweakIndexError> {
        let not_ready = || crate::TweakIndexError::NotReady {
            expected: tip,
            actual: None,
        };
        let ready = || {
            !self.generation.is_revoked()
                && !self.runtime.should_stop()
                && self.at_expected_tip(tip)
        };
        let revision = self.runtime.revision();
        if self
            .silent_payments
            .is_none_or(|network| network.is_taproot_active(expected.height) != taproot_active)
            || !ready()
        {
            return Err(not_ready());
        }

        let _credit = BuildCredit::acquire(
            self.query_charge.as_ref(),
            u64::try_from(crate::types::TWEAK_DECODE_BYTES).unwrap_or(u64::MAX),
        )
        .ok_or_else(not_ready)?;
        // The reader checks the tweak watermark and block row in one snapshot.
        let result = self.reader.block_tweaks(expected, tip, taproot_active)?;
        if !ready() || self.runtime.revision() != revision {
            return Err(not_ready());
        }
        Ok(result)
    }

    fn index_info(&self) -> Result<DerivedIndexInfo, TxQueryError> {
        let progress = self.index_progress_for(IndexCapabilities::TX_LOOKUP)?;
        let applied_height = self
            .applied_tip
            .load_full()
            .as_ref()
            .map_or(0, |tip| tip.height);
        let coverage_height = progress.processed_height;
        let verified_height = progress.processed_height.min(applied_height);
        Ok(DerivedIndexInfo {
            synced: progress.synced,
            best_block_height: progress.processed_height,
            applied_height,
            verified_height,
            historical_height: progress.processed_height,
            coverage_height,
        })
    }
}

impl ScriptIndexQuery for DerivedIndexQueryEngine {
    fn history_page(
        &self,
        script: ScriptHash,
        last: Option<Txid>,
        limit: usize,
    ) -> Result<Vec<ScriptHistoryRecord>, TxQueryError> {
        let required = self.script_page_requirements(last);
        let (view, snapshot) = self.capture_view(required)?;
        self.with_view(
            required,
            &view,
            snapshot.as_ref(),
            |snapshot, view, budget| {
                Self::require_tip_coverage_on_view(view, required)?;
                self.script_budget(budget);
                Self::require_cursor_tx_lookup_coverage_on_view(view, last)?;
                let prefix = Self::require_prefix(view, IndexCapability::ScriptHistory)?;
                Self::history_page_for(snapshot, &prefix, budget, script, last, limit)
            },
        )
    }
    fn history_snapshot(
        &self,
        scripthash: ScriptHash,
    ) -> Result<ScriptIndexSnapshot, TxQueryError> {
        let (view, snapshot) = self.capture_view(IndexCapabilities::SCRIPT_HISTORY)?;
        self.with_view(
            IndexCapabilities::SCRIPT_HISTORY,
            &view,
            snapshot.as_ref(),
            |snapshot, view, budget| {
                Self::require_tip_coverage_on_view(view, IndexCapabilities::SCRIPT_HISTORY)?;
                self.script_budget(budget);
                let prefix = Self::require_prefix(view, IndexCapability::ScriptHistory)?;
                self.history_snapshot_for(snapshot, &prefix, budget, scripthash)
            },
        )
    }

    fn confirmed_history(
        &self,
        scripthash: ScriptHash,
    ) -> Result<Vec<ScriptHistoryRecord>, TxQueryError> {
        let (view, snapshot) = self.capture_view(IndexCapabilities::SCRIPT_HISTORY)?;
        self.with_view(
            IndexCapabilities::SCRIPT_HISTORY,
            &view,
            snapshot.as_ref(),
            |snapshot, view, budget| {
                Self::require_tip_coverage_on_view(view, IndexCapabilities::SCRIPT_HISTORY)?;
                self.script_budget(budget);
                let prefix = Self::require_prefix(view, IndexCapability::ScriptHistory)?;
                self.confirmed_history_for(snapshot, &prefix, budget, scripthash)
            },
        )
    }

    fn confirmed_history_page(
        &self,
        scripthash: ScriptHash,
        cursor: Option<Txid>,
        limit: usize,
    ) -> Result<ScriptHistoryPage, TxQueryError> {
        let required = self.script_page_requirements(cursor);
        let (view, snapshot) = self.capture_view(required)?;
        self.with_view(
            required,
            &view,
            snapshot.as_ref(),
            |snapshot, view, budget| {
                Self::require_tip_coverage_on_view(view, required)?;
                Self::require_cursor_tx_lookup_coverage_on_view(view, cursor)?;
                let prefix = Self::require_prefix(view, IndexCapability::ScriptHistory)?;
                Self::confirmed_history_page_for(
                    snapshot, &prefix, budget, scripthash, cursor, limit,
                )
            },
        )
    }

    fn unspent_outputs(
        &self,
        scripthash: ScriptHash,
    ) -> Result<Vec<ScriptIndexRecord>, TxQueryError> {
        let (view, snapshot) = self.capture_view(IndexCapabilities::SCRIPT_LIVE)?;
        self.with_view(
            IndexCapabilities::SCRIPT_LIVE,
            &view,
            snapshot.as_ref(),
            |snapshot, view, budget| {
                Self::require_tip_coverage_on_view(view, IndexCapabilities::SCRIPT_LIVE)?;
                let prefix = Self::require_prefix(view, IndexCapability::ScriptLive)?;
                self.unspent_outputs_for(snapshot, &prefix, budget, scripthash)
            },
        )
    }

    fn spender(&self, outpoint: OutPoint) -> Result<Option<SpendingRecord>, TxQueryError> {
        let (view, snapshot) = self.capture_view(IndexCapabilities::SCRIPT_HISTORY)?;
        self.with_view(
            IndexCapabilities::SCRIPT_HISTORY,
            &view,
            snapshot.as_ref(),
            |snapshot, view, budget| {
                Self::require_tip_coverage_on_view(view, IndexCapabilities::SCRIPT_HISTORY)?;
                let prefix = Self::require_tip_prefix(view, IndexCapability::ScriptHistory)?;
                let spent = self.spender_for(snapshot, &prefix, budget, &outpoint)?;
                self.scoped_or_outside(view, IndexCapability::ScriptHistory, spent)
            },
        )
    }
}

impl DerivedIndexQueryEngine {
    fn check_capability_failures(&self, required: IndexCapabilities) -> Result<(), TxQueryError> {
        let outages = self.runtime.capability_outages();
        for capability in [
            IndexCapability::TxLookup,
            IndexCapability::CompactFilters,
            IndexCapability::ScriptLive,
            IndexCapability::ScriptHistory,
        ] {
            if required.contains(capability)
                && let Some(reason) = outages.serving_block_reason(capability)
            {
                let cause = match capability {
                    IndexCapability::TxLookup => TxUnavailableCause::Other(reason),
                    IndexCapability::CompactFilters => {
                        TxUnavailableCause::CompactFilterFailed(reason)
                    }
                    IndexCapability::ScriptLive => {
                        TxUnavailableCause::ScriptLiveUnavailable(reason)
                    }
                    IndexCapability::ScriptHistory => {
                        TxUnavailableCause::ScriptHistoryUnavailable(reason)
                    }
                };
                return Err(TxQueryError::Unavailable(cause));
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn historical_and_live_scans_share_the_byte_budget() -> Result<(), TxQueryError> {
        let mut budget = QueryBudget::new();
        budget.remaining_bytes = 5;
        budget.accept_scan(TxIndexScan {
            rows: Vec::new(),
            encoded_bytes: 2,
            complete: true,
        })?;
        budget.accept_live_scan(&ScriptLiveScan {
            rows: Vec::new(),
            coins: Vec::new(),
            encoded_bytes: 3,
            complete: true,
        })?;
        assert_eq!(budget.remaining_bytes, 0);
        assert!(matches!(
            budget.next_scan_limit(),
            Err(TxQueryError::Unavailable(_))
        ));
        Ok(())
    }

    #[test]
    fn truncated_scan_families_fail_without_charging_rows_or_bytes() {
        let mut budget = QueryBudget::new();
        let before = (budget.remaining_rows, budget.remaining_bytes);
        let historical = budget.accept_scan(TxIndexScan {
            rows: Vec::new(),
            encoded_bytes: 2,
            complete: false,
        });
        assert!(matches!(
            historical,
            Err(TxQueryError::Unavailable(
                TxUnavailableCause::PrefixScanTruncated
            ))
        ));
        let live = budget.accept_live_scan(&ScriptLiveScan {
            rows: Vec::new(),
            coins: Vec::new(),
            encoded_bytes: 3,
            complete: false,
        });
        assert!(matches!(
            live,
            Err(TxQueryError::Unavailable(
                TxUnavailableCause::LivePrefixScanTruncated
            ))
        ));
        assert_eq!((budget.remaining_rows, budget.remaining_bytes), before);
    }

    #[test]
    fn rejected_scan_charge_does_not_partially_consume_budget() -> Result<(), TxQueryError> {
        let mut budget = QueryBudget::new();
        budget.remaining_rows = 2;
        budget.remaining_bytes = 5;
        for (rows, bytes) in [(3, 1), (1, 6), (usize::MAX, usize::MAX)] {
            assert!(matches!(
                budget.charge_scan(rows, bytes),
                Err(TxQueryError::Unavailable(_))
            ));
            assert_eq!((budget.remaining_rows, budget.remaining_bytes), (2, 5));
        }
        budget.charge_scan(2, 5)?;
        assert_eq!((budget.remaining_rows, budget.remaining_bytes), (0, 0));
        Ok(())
    }

    #[test]
    fn scan_count_rows_and_bytes_each_stop_admission() {
        for (rows, bytes, scans) in [(0, 1, 1), (1, 0, 1), (1, 1, 0)] {
            let mut budget = QueryBudget {
                remaining_rows: rows,
                remaining_bytes: bytes,
                remaining_scans: scans,
                remaining_body_reads: 1,
                ..QueryBudget::new()
            };
            assert!(matches!(
                budget.next_scan_limit(),
                Err(TxQueryError::Unavailable(_))
            ));
            assert_eq!(budget.remaining_scans, scans);
        }
    }

    #[test]
    fn scan_limit_is_remaining_work_and_reserves_one_scan() -> Result<(), TxQueryError> {
        let mut budget = QueryBudget::new();
        budget.remaining_rows = 7;
        budget.remaining_bytes = 11;
        budget.remaining_scans = 1;
        let limit = budget.next_scan_limit()?;
        assert_eq!((limit.max_rows, limit.max_bytes), (7, 11));
        assert!(matches!(
            budget.next_scan_limit(),
            Err(TxQueryError::Unavailable(_))
        ));
        Ok(())
    }

    #[test]
    fn bodies_and_scans_share_bytes_but_reserve_body_reads_separately() -> Result<(), TxQueryError>
    {
        let mut budget = QueryBudget::new();
        budget.remaining_bytes = 5;
        budget.remaining_body_reads = 1;
        assert!(matches!(
            budget.reserve_body_read(6),
            Err(TxQueryError::Unavailable(_))
        ));
        assert_eq!(budget.remaining_body_reads, 1);
        budget.reserve_body_read(5)?;
        assert_eq!(budget.remaining_bytes, 5);
        assert!(matches!(
            budget.reserve_body_read(1),
            Err(TxQueryError::Unavailable(_))
        ));
        budget.charge_body_bytes(3)?;
        assert!(matches!(
            budget.charge_body_bytes(3),
            Err(TxQueryError::Unavailable(_))
        ));
        assert_eq!(budget.remaining_bytes, 2);
        budget.accept_live_scan(&ScriptLiveScan {
            rows: Vec::new(),
            coins: Vec::new(),
            encoded_bytes: 2,
            complete: true,
        })?;
        assert_eq!(budget.remaining_bytes, 0);
        Ok(())
    }

    use bitcoin_rs_storage::budget::{BudgetCharge, BudgetError, BudgetOwner, ChargeHandle};
    use std::sync::Weak;
    use std::sync::atomic::AtomicU64;

    struct Ledger {
        capacity: u64,
        held: AtomicU64,
    }

    impl BudgetCharge for Ledger {
        fn reserve_bytes(&self, _: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
            self.held
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                    held.checked_add(bytes)
                        .filter(|total| *total <= self.capacity)
                })
                .map(|_| ())
                .map_err(|_| BudgetError::BudgetExhausted)
        }

        fn allocate_bytes(&self, _: BudgetOwner, _: u64) -> Result<(), BudgetError> {
            Ok(())
        }

        fn release_bytes(&self, _: BudgetOwner, bytes: u64) {
            self.held.fetch_sub(bytes, Ordering::Relaxed);
        }

        fn available_bytes(&self, _: BudgetOwner) -> u64 {
            self.capacity - self.held.load(Ordering::Relaxed)
        }
    }

    // IDX-03, BUD-06
    #[test]
    fn idle_query_admits_default_candidates_without_reserving_the_whole_owner()
    -> Result<(), TxQueryError> {
        const CAPACITY: u64 = 64 << 20;
        let ledger = Arc::new(Ledger {
            capacity: CAPACITY,
            held: AtomicU64::new(0),
        });
        let charge = ChargeHandle::new(ledger.clone(), BudgetOwner::QueryViews);
        let candidates = DEFAULT_SCRIPTHASH_LIMIT + 1;
        let mut first = QueryBudget::new();
        first.charge = Some(charge.clone());
        let view = first.reserve_heap(std::mem::size_of::<ServingView>())?;
        let first_limit = first.next_page_scan_limit(candidates, usize::MAX)?;
        assert_eq!(first_limit.max_rows, candidates);

        let mut second = QueryBudget::new();
        second.charge = Some(charge);
        let second_limit = second.next_page_scan_limit(candidates, usize::MAX)?;
        assert!(second_limit.max_rows > 0);
        assert!(ledger.held.load(Ordering::Relaxed) <= CAPACITY);
        let bytes = first_limit.max_bytes.min(64 << 10);
        first.charge_scan(candidates, bytes)?;
        drop(second);
        let retained =
            view.bytes + u64::try_from(scan_heap_bytes(candidates, bytes)).unwrap_or(u64::MAX);
        assert_eq!(ledger.held.load(Ordering::Relaxed), retained);
        drop(first);
        drop(view);
        assert_eq!(ledger.held.load(Ordering::Relaxed), 0);
        Ok(())
    }

    // BUD-06
    #[test]
    fn block_memo_retains_only_the_latest_identity() -> Result<(), TxQueryError> {
        let mut budget = QueryBudget::new();
        let ledger = Arc::new(Ledger {
            capacity: 1,
            held: AtomicU64::new(0),
        });
        let charge = ChargeHandle::new(ledger.clone(), BudgetOwner::QueryViews);
        budget.charge = Some(charge.clone());
        let hash_a = Hash256::from_le_bytes(&[0x11; 32]);
        let hash_b = Hash256::from_le_bytes(&[0x22; 32]);

        let block_a = Arc::new(MemoBlock {
            block: Block::default(),
            _charge: budget.reserve_heap(1)?,
        });
        let weak_a: Weak<MemoBlock> = Arc::downgrade(&block_a);
        let pinned_a = budget.memoize_block(1, hash_a, block_a);
        assert!(weak_a.upgrade().is_some());
        assert!(budget.memoized_block(2, hash_b).is_none());
        assert_eq!(charge.charge(1), Err(BudgetError::BudgetExhausted));
        let pinned_a = budget.memoize_block(1, hash_a, pinned_a);
        drop(pinned_a);

        assert!(budget.memoized_block(2, hash_b).is_none());
        assert!(
            weak_a.upgrade().is_none(),
            "a miss must release the previously retained block before fetching its replacement"
        );
        assert_eq!(ledger.held.load(Ordering::Relaxed), 0);

        let block_b = Arc::new(MemoBlock {
            block: Block::default(),
            _charge: budget.reserve_heap(1)?,
        });
        let weak_b: Weak<MemoBlock> = Arc::downgrade(&block_b);
        let pinned_b = budget.memoize_block(2, hash_b, block_b);
        let Some(hit) = budget.memoized_block(2, hash_b) else {
            return Err(TxQueryError::Unavailable(TxUnavailableCause::Other(
                "memoized block missing".into(),
            )));
        };
        assert!(Arc::ptr_eq(&pinned_b, &hit));
        drop(hit);
        assert!(weak_b.upgrade().is_some());
        drop(budget);
        assert_eq!(ledger.held.load(Ordering::Relaxed), 1);
        assert!(weak_b.upgrade().is_some());
        drop(pinned_b);
        assert_eq!(ledger.held.load(Ordering::Relaxed), 0);
        assert!(weak_b.upgrade().is_none());
        assert_eq!(charge.charge(1), Ok(()));
        charge.release(1);
        Ok(())
    }

    #[test]
    fn query_refuses_before_unadmitted_body_copy_or_decode_allocations()
    -> Result<(), crate::portable::TestError> {
        use crate::allocation_witness::count_at_least;
        use crate::runtime::query_tests::{
            DECODER_ALLOCATION_FLOOR, DECODER_OUTPUT_COUNT, DECODER_WITNESS_BYTES,
            decoder_allocation_fixture,
        };
        use bitcoin_rs_consensus::{
            MAX_BLOCK_SERIALIZED_SIZE,
            primitives::{
                TxOut,
                layout::{ParsedBlock, ParsedTransaction},
            },
        };

        let floor = DECODER_ALLOCATION_FLOOR;
        let (engine, body) = decoder_allocation_fixture()?;
        let (height, hash) = (body.height, body.hash);

        let (raw_block, block_copy_allocations) =
            count_at_least(floor, || body.block_body(height, hash));
        let raw_block = raw_block
            .map_err(std::io::Error::other)?
            .ok_or("decoder fixture body")?;
        let (parsed_block, block_parse_allocations) =
            count_at_least(floor, || ParsedBlock::parse_exact(&raw_block));
        let parsed_block = parsed_block?;
        let span = parsed_block
            .transaction_spans()
            .last()
            .ok_or("decoder fixture transaction span")?;
        let position = TxPosition::new(span.start(), span.len());
        let (raw_tx, tx_copy_allocations) = count_at_least(floor, || {
            body.block_body_range(height, hash, position.offset(), position.byte_len())
        });
        let raw_tx = raw_tx.ok_or("decoder fixture transaction bytes")?;
        let (parsed_tx, tx_parse_allocations) =
            count_at_least(floor, || ParsedTransaction::parse_exact(&raw_tx));
        let parsed_tx = parsed_tx?;

        let cases = [
            (
                None,
                [
                    usize::try_from(MAX_BLOCK_SERIALIZED_SIZE)?,
                    raw_block.capacity() + ParsedBlock::parse_heap_bound(&raw_block)?,
                    raw_block.capacity()
                        + parsed_block.scratch_heap_bytes()
                        + parsed_block.materialized_heap_bound(),
                ],
                [block_copy_allocations, block_parse_allocations],
            ),
            (
                Some(position),
                [
                    raw_tx.len(),
                    raw_tx.capacity() + ParsedTransaction::parse_heap_bound(raw_tx.len()),
                    raw_tx.capacity()
                        + parsed_tx.scratch_heap_bytes()
                        + parsed_tx.materialized_heap_bound(),
                ],
                [tx_copy_allocations, tx_parse_allocations],
            ),
        ];
        drop(parsed_block);
        drop(raw_block);
        drop(parsed_tx);
        drop(raw_tx);

        let retained_floor = u64::try_from(
            DECODER_WITNESS_BYTES + DECODER_OUTPUT_COUNT * std::mem::size_of::<TxOut>(),
        )?;
        for (position, [read, parse, materialize], [copy_allocations, parse_allocations]) in cases {
            assert!(
                read < parse && parse < materialize,
                "fixture separates admission stages"
            );
            assert!(
                copy_allocations > 0 && parse_allocations > 0,
                "fixture allocations must be observable"
            );

            let (read, parse, peak) = (
                u64::try_from(read)?,
                u64::try_from(parse)?,
                u64::try_from(materialize)?,
            );
            let capacity = 2 * peak;
            let charge = ChargeHandle::new(
                Arc::new(Ledger {
                    capacity,
                    held: AtomicU64::new(0),
                }),
                BudgetOwner::QueryViews,
            );
            let resolve = || {
                let mut budget = QueryBudget {
                    charge: Some(charge.clone()),
                    ..QueryBudget::new()
                };
                match position {
                    Some(position) => engine
                        .resolve_positioned_transaction(&mut budget, height, hash.0, position)
                        .map(|tx| (None, tx)),
                    None => engine
                        .resolve_block(&mut budget, height, hash.0)
                        .map(|block| (Some(block), None)),
                }
            };

            for (headroom, allowed_allocations) in [
                (read - 1, 0),
                (parse - 1, copy_allocations),
                (peak - 1, copy_allocations + parse_allocations),
            ] {
                let occupied = capacity - headroom;
                assert_eq!(charge.charge(occupied), Ok(()));
                let (refused, observed) = count_at_least(floor, resolve);
                assert!(matches!(
                    refused,
                    Err(TxQueryError::Unavailable(
                        TxUnavailableCause::NodeBudgetExhausted
                    ))
                ));
                assert_eq!(
                    observed, allowed_allocations,
                    "query allocated before admission at {headroom} bytes of headroom ({position:?})"
                );
                assert_eq!(charge.available(), headroom);
                charge.release(occupied);
            }

            let (first, complete_allocations) = count_at_least(floor, resolve);
            let first = first?;
            assert!(complete_allocations > copy_allocations + parse_allocations);
            let decoded = first
                .0
                .as_ref()
                .and_then(|block| block.txs.last())
                .or_else(|| first.1.as_ref().map(|(tx, _)| tx))
                .ok_or("decoded fixture transaction")?;
            assert_eq!(decoded.outputs.len(), DECODER_OUTPUT_COUNT);

            let retained = capacity - charge.available();
            assert!(retained >= retained_floor && retained < peak);
            let occupied = capacity - retained - peak;
            assert_eq!(charge.charge(occupied), Ok(()));
            let second = resolve()?;
            assert_eq!(charge.available(), peak - retained);
            drop(first);
            assert_eq!(charge.available(), peak);
            drop(second);
            assert_eq!(charge.available(), peak + retained);
            charge.release(occupied);
            assert_eq!(charge.available(), capacity);
        }
        Ok(())
    }

    #[test]
    fn decoded_transaction_budget_tracks_index_owned_lifetime()
    -> Result<(), crate::portable::TestError> {
        use bitcoin_rs_chain::chain::{BlockTreeReader, NodeStatus, TipSnapshot};
        use bitcoin_rs_consensus::primitives::{BlockHash, Network, consensus_bytes};
        use bitcoin_rs_storage::{MemoryKvStore, block_body::BlockBodyReadError};

        enum GenesisBody {
            Positioned(Vec<u8>),
            FullBlock(Vec<u8>),
        }

        impl BlockBodySource for GenesisBody {
            fn block_body(
                &self,
                _: u32,
                _: BlockHash,
            ) -> Result<Option<Vec<u8>>, BlockBodyReadError> {
                match self {
                    Self::FullBlock(bytes) => Ok(Some(bytes.clone())),
                    Self::Positioned(_) => Ok(None),
                }
            }

            fn block_body_range(
                &self,
                _: u32,
                _: BlockHash,
                offset: u32,
                len: u32,
            ) -> Option<Vec<u8>> {
                let Self::Positioned(bytes) = self else {
                    return None;
                };
                let start = usize::try_from(offset).ok()?;
                let end = start.checked_add(usize::try_from(len).ok()?)?;
                bytes.get(start..end).map(<[u8]>::to_vec)
            }
        }

        const CAPACITY: u64 = 64 << 20;
        let competitor = ChargeHandle::new(
            Arc::new(Ledger {
                capacity: CAPACITY,
                held: AtomicU64::new(0),
            }),
            BudgetOwner::QueryViews,
        );
        let genesis = Network::Regtest.genesis_block();
        let bytes = consensus_bytes(&genesis);
        let txid = genesis
            .txs
            .first()
            .ok_or("genesis coinbase is missing")?
            .txid();
        let mut tree = BlockTree::new();
        let tip_id = tree.insert_header(genesis.header, NodeStatus::HeaderValid)?;
        let node = tree.node(tip_id)?;
        let tip = TipReader::new(Arc::new(arc_swap::ArcSwapOption::from_pointee(
            TipSnapshot {
                tip_id,
                height: node.height,
                chainwork: node.chainwork,
                hash: node.hash,
                chain_tx_count: node.chain_tx_count,
            },
        )));
        let tree = BlockTreeReader::new(Arc::new(parking_lot::RwLock::new(tree)));
        let store = Arc::new(MemoryKvStore::new());
        crate::IndexWriter::open(Arc::clone(&store), 1)?.commit_block(0, &bytes)?;
        let reader: Arc<dyn IndexReader> = Arc::new(crate::Indexer::new(store));
        let (wake, _receiver) = crossbeam_channel::bounded(1);
        let runtime = DerivedIndexRuntime::new(wake);

        for source in [
            GenesisBody::Positioned(bytes.clone()),
            GenesisBody::FullBlock(bytes),
        ] {
            let engine = DerivedIndexQueryEngine::new(
                Arc::clone(&runtime),
                Arc::clone(&reader),
                tree.clone(),
                tip.clone(),
                Some(Arc::new(source)),
                QueryEngineLive {
                    enabled: IndexCapabilities::TX_LOOKUP,
                    generation: Arc::new(Generation::new(1)),
                    chain_transition: None,
                },
            )
            .with_query_charge(Some(competitor.clone()));
            let (owned, _) = engine
                .charged_transaction_block(&txid)?
                .ok_or("genesis coinbase was not found")?;
            assert_eq!(
                competitor.charge(CAPACITY),
                Err(BudgetError::BudgetExhausted),
                "a live decoded transaction must block a reservation for the full capacity",
            );
            assert_eq!(
                owned.0.outputs.first().map(|output| output.value.to_sat()),
                Some(50 * 100_000_000),
            );
            drop(owned);
            assert_eq!(competitor.charge(CAPACITY), Ok(()));
            competitor.release(CAPACITY);
            let caller_tx = engine
                .transaction(&txid)?
                .ok_or("genesis coinbase was not found")?;
            assert_eq!(competitor.charge(CAPACITY), Ok(()));
            competitor.release(CAPACITY);
            let (caller_block_tx, location) = engine
                .transaction_block(&txid)?
                .ok_or("genesis coinbase location was not found")?;
            assert_eq!(competitor.charge(CAPACITY), Ok(()));
            competitor.release(CAPACITY);
            assert_eq!(caller_tx.txid(), txid);
            assert_eq!(caller_block_tx, caller_tx);
            assert_eq!(
                location,
                TransactionBlock {
                    height: 0,
                    hash: genesis.block_hash().0,
                }
            );
        }
        Ok(())
    }

    // IDX-03
    #[test]
    fn same_height_fork_watermark_fails_tip_coverage() {
        let tip_hash = Hash256::from_le_bytes(&[0xaa; 32]);
        let watermark_hash = Hash256::from_le_bytes(&[0xbb; 32]);
        let forked = ServingView {
            epoch: AppliedEpoch {
                hash: tip_hash,
                height: 9,
                runtime_revision: 1,
            },
            generation_id: 0,
            coverage: [
                Some(CapabilityCoverage {
                    floor: 0,
                    last_height: 9,
                    last_hash: watermark_hash,
                }),
                None,
                None,
                None,
            ],
            tip_id: NodeId::new(0),
            deadline: Instant::now() + VIEW_DEADLINE,
            expired_for_test: std::sync::atomic::AtomicBool::new(false),
            _view_charge: None,
        };
        let refused = DerivedIndexQueryEngine::require_tip_coverage_on_view(
            &forked,
            IndexCapabilities::TX_LOOKUP,
        );
        assert!(
            matches!(
                refused,
                Err(TxQueryError::Retry(RetryReason::PendingCapabilityCoverage(
                    IndexCapability::TxLookup
                )))
            ),
            "a watermark on another chain at the same height must refuse tip reads"
        );
        let aligned = ServingView {
            coverage: [
                Some(CapabilityCoverage {
                    floor: 0,
                    last_height: 9,
                    last_hash: tip_hash,
                }),
                None,
                None,
                None,
            ],
            ..forked
        };
        assert!(
            DerivedIndexQueryEngine::require_tip_coverage_on_view(
                &aligned,
                IndexCapabilities::TX_LOOKUP
            )
            .is_ok()
        );
    }
}
