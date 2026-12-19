//! Node-wide byte and CPU accounting for every retained allocation.
//!
//! One accountant owns the totals; all subsystem charges linearize through
//! its single ledger lock, so every reader observes a whole reservation or
//! none of it. Per-owner caps bound the sum of charges and reservations and
//! subdivide the total budget. Background owners stay inside the budget minus
//! the foreground reserve (`BUD-05`), and a refusal is never a consensus
//! invalidation (`BUD-03`). The owner vocabulary and charge interface live in
//! `bitcoin_rs_storage::budget` so projection,
//! storage, and offline tools charge the same ledger.

use bitcoin_rs_chain::WindowLimits;
use bitcoin_rs_storage::ChainstateCacheBudget;
use bitcoin_rs_storage::budget::{
    BudgetCharge, BudgetError, BudgetOwner, BudgetReclaimer, CpuShares,
};
use parking_lot::{Condvar, Mutex, RwLock};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub const STAGED_IMAGE_BUDGET_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const FAST_SYNC_STAGED_IMAGE_BUDGET_BYTES: u64 = 5 * STAGED_IMAGE_BUDGET_BYTES;
pub const FACTS_QUEUE_BUDGET_BYTES: u64 = 64 * 1024 * 1024;
pub const INDEX_BUILDER_BUDGET_BYTES: u64 = 256 * 1024 * 1024;
pub const QUERY_VIEW_BUDGET_BYTES: u64 = 64 * 1024 * 1024;
pub const PEER_OUTBOUND_BUDGET_BYTES: u64 = 64 * 1024 * 1024;
pub const FOREGROUND_RESERVE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetCaps {
    pub staged_images: u64,
    pub engine_cache: u64,
    pub coin_cache: u64,
    pub facts_queue: u64,
    pub index_builder: u64,
    pub query_views: u64,
    pub peer_outbound: u64,
    pub foreground_reserve: u64,
}

impl BudgetCaps {
    /// The chainstate cache allowance, already split between the engine and
    /// the coin cache (`BUD-06`). Each cache owner is capped at its own share,
    /// so the ledger never grants either one more than the cache it backs.
    #[must_use]
    pub fn from_chainstate_cache_budget(cache_allocation: ChainstateCacheBudget) -> Self {
        Self {
            staged_images: STAGED_IMAGE_BUDGET_BYTES,
            engine_cache: cache_allocation.engine_bytes,
            coin_cache: cache_allocation.coin_bytes,
            facts_queue: FACTS_QUEUE_BUDGET_BYTES,
            index_builder: INDEX_BUILDER_BUDGET_BYTES,
            query_views: QUERY_VIEW_BUDGET_BYTES,
            peer_outbound: PEER_OUTBOUND_BUDGET_BYTES,
            foreground_reserve: FOREGROUND_RESERVE_BYTES,
        }
    }

    #[must_use]
    pub const fn receive_cap(self) -> u64 {
        let ceiling = FAST_SYNC_STAGED_IMAGE_BUDGET_BYTES / 8;
        let proportional = self.staged_images / 8;
        if proportional < ceiling {
            proportional
        } else {
            ceiling
        }
    }

    #[must_use]
    pub const fn image_cap(self) -> u64 {
        self.staged_images - self.receive_cap()
    }

    #[must_use]
    pub const fn image_foreground_reserve(self) -> u64 {
        let ceiling = self.image_cap() - self.receive_cap();
        if self.foreground_reserve < ceiling {
            self.foreground_reserve
        } else {
            ceiling
        }
    }

    #[must_use]
    pub const fn image_ingress_cap(self) -> u64 {
        self.image_cap() - self.image_foreground_reserve()
    }

    #[must_use]
    pub const fn owner_cap(self, owner: BudgetOwner) -> u64 {
        match owner {
            BudgetOwner::CoinCache => self.coin_cache,
            BudgetOwner::EngineCache => self.engine_cache,
            BudgetOwner::FactsQueue => self.facts_queue,
            BudgetOwner::IndexBuilder => self.index_builder,
            BudgetOwner::StagedImages => self.image_cap(),
            BudgetOwner::QueryViews => self.query_views,
            BudgetOwner::PeerOutbound => self.peer_outbound,
            BudgetOwner::PeerReceive => self.receive_cap(),
        }
    }

    #[must_use]
    pub const fn total(self) -> u64 {
        self.staged_images
            .saturating_add(self.engine_cache)
            .saturating_add(self.coin_cache)
            .saturating_add(self.facts_queue)
            .saturating_add(self.index_builder)
            .saturating_add(self.query_views)
            .saturating_add(self.peer_outbound)
    }
}

#[derive(Default)]
struct Ledger {
    charges: [u64; 8],
    reserved: [u64; 8],
    ingress_refused: bool,
    engine_cache_sample: u64,
    is_mdbx: bool,
}

impl Ledger {
    fn charged(&self, owner: BudgetOwner) -> u64 {
        let sample = if owner == BudgetOwner::EngineCache {
            self.engine_cache_sample
        } else {
            0
        };
        self.charges[owner.index()] + sample
    }

    fn committed(&self, owner: BudgetOwner) -> u64 {
        self.charged(owner) + self.reserved[owner.index()]
    }

    fn allocate(&mut self, owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
        let idx = owner.index();
        if self.reserved[idx] < bytes {
            return Err(BudgetError::UnreservedAllocation);
        }
        self.reserved[idx] -= bytes;
        self.charges[idx] += bytes;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum BudgetPressure {
    RequestTooLarge,
    Owner(BudgetOwner, u64),
    Background(u64),
    Total(u64),
}

type EngineCacheSource = Box<dyn Fn() -> u64 + Send + Sync>;

/// The one node-wide resource budget (`BUD-01` to `BUD-07`).
///
/// Every mutation runs under one ledger lock, so byte accounting is
/// linearizable: concurrent reservers either all observe a consistent total
/// or serialize behind the lock.
pub struct NodeBudget {
    caps: BudgetCaps,
    ledger: Mutex<Ledger>,
    released: Condvar,
    engine_cache_source: Mutex<Option<EngineCacheSource>>,
    reclaimers: RwLock<Vec<(BudgetOwner, Arc<dyn BudgetReclaimer>)>>,
    cpu: Arc<CpuShares>,
    release_failures: AtomicU64,
}

impl NodeBudget {
    #[must_use]
    pub fn new(caps: BudgetCaps, total_workers: u32) -> Self {
        let total_workers = total_workers.max(1);
        let foreground_workers = (total_workers / 4).max(1).min(total_workers);
        Self {
            caps,
            ledger: Mutex::new(Ledger::default()),
            released: Condvar::new(),
            engine_cache_source: Mutex::new(None),
            reclaimers: RwLock::new(Vec::new()),
            cpu: Arc::new(CpuShares::new(total_workers, foreground_workers)),
            release_failures: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn from_chainstate_cache_budget(
        cache_allocation: ChainstateCacheBudget,
        total_workers: u32,
    ) -> Self {
        Self::new(
            BudgetCaps::from_chainstate_cache_budget(cache_allocation),
            total_workers,
        )
    }

    #[must_use]
    pub fn caps(&self) -> BudgetCaps {
        self.caps
    }

    #[must_use]
    pub fn cpu(&self) -> Arc<CpuShares> {
        Arc::clone(&self.cpu)
    }

    pub fn set_mdbx(&self, is_mdbx: bool) {
        let mut ledger = self.ledger.lock();
        ledger.is_mdbx = is_mdbx;
        if is_mdbx && ledger.engine_cache_sample != 0 {
            ledger.engine_cache_sample = 0;
            drop(ledger);
            self.released.notify_all();
        }
    }

    /// Samples only otherwise uncharged engine cache bytes, within the allowance
    /// left by live receipts. Native cache admission itself belongs to the engine.
    pub fn sample_engine_cache(&self) {
        let source = self.engine_cache_source.lock();
        let Some(sample) = source.as_ref() else {
            return;
        };
        if self.ledger.lock().is_mdbx {
            return;
        }
        let bytes = sample();
        let mut ledger = self.ledger.lock();
        if ledger.is_mdbx {
            return;
        }
        let prior = ledger.engine_cache_sample;
        let other_engine = ledger.committed(BudgetOwner::EngineCache) - prior;
        let other_total = total_committed_of(&ledger) - prior;
        ledger.engine_cache_sample = bytes
            .min(self.caps.engine_cache - other_engine)
            .min(self.caps.total() - other_total);
        let released = ledger.engine_cache_sample < prior;
        drop(ledger);
        if released {
            self.released.notify_all();
        }
    }

    pub fn set_engine_cache_source(&self, source: Option<EngineCacheSource>) {
        *self.engine_cache_source.lock() = source;
    }

    /// The callback must release only charges owned by `owner`.
    pub fn add_reclaimer(&self, owner: BudgetOwner, reclaimer: Arc<dyn BudgetReclaimer>) {
        self.reclaimers.write().push((owner, reclaimer));
    }

    #[must_use]
    pub fn ingress_refused(&self) -> bool {
        self.ledger.lock().ingress_refused
    }

    #[must_use]
    pub fn charged_bytes(&self, owner: BudgetOwner) -> u64 {
        self.ledger.lock().charged(owner)
    }

    #[must_use]
    pub fn committed_bytes(&self, owner: BudgetOwner) -> u64 {
        self.ledger.lock().committed(owner)
    }

    #[cfg(test)]
    #[must_use]
    pub fn available_of_reservations(&self, owner: BudgetOwner) -> u64 {
        self.ledger.lock().reserved[owner.index()]
    }

    #[cfg(test)]
    pub fn note_ingress_refusal_when_exhausted(&self, bytes: u64) {
        let mut ledger = self.ledger.lock();
        if bytes > self.caps.total() - total_committed_of(&ledger) {
            ledger.ingress_refused = true;
        }
    }

    #[cfg(test)]
    pub fn grow_engine_cache(&self, amount: u64) {
        let mut ledger = self.ledger.lock();
        let owner = BudgetOwner::EngineCache;
        if !ledger.is_mdbx
            && self
                .reservation_pressure(&ledger, owner, amount, self.caps.engine_cache)
                .is_none()
        {
            ledger.charges[owner.index()] += amount;
        }
    }

    #[cfg(test)]
    pub fn shrink_engine_cache(&self, amount: u64) {
        let mut ledger = self.ledger.lock();
        let idx = BudgetOwner::EngineCache.index();
        if !ledger.is_mdbx && ledger.charges[idx] >= amount {
            ledger.charges[idx] -= amount;
        }
    }

    #[must_use]
    pub fn total_committed(&self) -> u64 {
        total_committed_of(&self.ledger.lock())
    }

    #[must_use]
    pub fn background_committed(&self) -> u64 {
        let ledger = self.ledger.lock();
        background_committed_of(&ledger)
    }

    #[must_use]
    pub fn available(&self, owner: BudgetOwner) -> u64 {
        let ledger = self.ledger.lock();
        self.caps.owner_cap(owner) - ledger.committed(owner)
    }

    /// `BUD-01`: reserve before materializing.
    pub fn reserve(&self, owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
        let mut ledger = self.ledger.lock();
        self.reserve_locked(&mut ledger, owner, bytes, self.caps.owner_cap(owner))
    }

    #[cfg(test)]
    fn reserve_ingress(&self, bytes: u64) -> Result<(), BudgetError> {
        self.reserve_locked(
            &mut self.ledger.lock(),
            BudgetOwner::StagedImages,
            bytes,
            self.caps.image_ingress_cap(),
        )
    }

    fn charge(&self, owner: BudgetOwner, bytes: u64, owner_cap: u64) -> Result<(), BudgetError> {
        let mut ledger = self.ledger.lock();
        self.reserve_locked(&mut ledger, owner, bytes, owner_cap)?;
        ledger.allocate(owner, bytes)
    }

    /// `BUD-07`: reclaim from optional owners, then reserve, then refuse.
    pub fn ensure_available(&self, owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
        self.sample_engine_cache();
        match self.reserve(owner, bytes) {
            Ok(()) => return Ok(()),
            Err(BudgetError::BudgetExhausted) => {}
            Err(error) => return Err(error),
        }
        self.reclaim_for_reservation(owner, bytes, self.caps.owner_cap(owner));
        self.reserve(owner, bytes)
    }

    fn reclaim_for_reservation(&self, owner: BudgetOwner, bytes: u64, owner_cap: u64) {
        let pressure = {
            let ledger = self.ledger.lock();
            self.reservation_pressure(&ledger, owner, bytes, owner_cap)
        };
        if let Some(pressure) = pressure {
            self.reclaim(pressure);
        }
    }

    fn reclaim(&self, pressure: BudgetPressure) {
        let mut remaining = match pressure {
            BudgetPressure::RequestTooLarge => return,
            BudgetPressure::Owner(_, shortfall)
            | BudgetPressure::Background(shortfall)
            | BudgetPressure::Total(shortfall) => shortfall,
        };
        let count = self.reclaimers.read().len();
        for index in 0..count {
            let reclaimer = {
                let reclaimers = self.reclaimers.read();
                let (owner, reclaimer) = &reclaimers[index];
                let applicable = match pressure {
                    BudgetPressure::RequestTooLarge => false,
                    BudgetPressure::Owner(required, _) => *owner == required,
                    BudgetPressure::Background(_) => owner.is_background(),
                    BudgetPressure::Total(_) => true,
                };
                applicable.then(|| Arc::clone(reclaimer))
            };
            if let Some(reclaimer) = reclaimer {
                remaining = remaining.saturating_sub(reclaimer.reclaim(remaining));
                if remaining == 0 {
                    break;
                }
            }
        }
    }
    /// Move a receive charge into the staged-image lane without inflating
    /// the total (`BUD-07`): attempt under one lock, then reclaim with the
    /// ledger unlocked and retry once. A final refusal leaves the receive
    /// charge untouched.
    fn transfer_receive_to_image(&self, bytes: u64, ceiling: u64) -> bool {
        match self.try_transfer_receive_to_image(bytes, ceiling) {
            Ok(()) => true,
            Err(BudgetPressure::RequestTooLarge) => false,
            Err(pressure) => {
                self.reclaim(pressure);
                self.try_transfer_receive_to_image(bytes, ceiling).is_ok()
            }
        }
    }

    fn try_transfer_receive_to_image(
        &self,
        bytes: u64,
        ceiling: u64,
    ) -> Result<(), BudgetPressure> {
        let mut ledger = self.ledger.lock();
        let image = BudgetOwner::StagedImages.index();
        let receive = BudgetOwner::PeerReceive.index();
        if bytes == 0 {
            return Ok(());
        }
        if ledger.charges[receive] < bytes {
            return Err(BudgetPressure::RequestTooLarge);
        }
        let Some(allowed_existing) = ceiling.checked_sub(bytes) else {
            ledger.ingress_refused = true;
            return Err(BudgetPressure::RequestTooLarge);
        };
        let owner = BudgetOwner::StagedImages;
        let committed = ledger.committed(owner);
        if committed > allowed_existing {
            ledger.ingress_refused = true;
            return Err(BudgetPressure::Owner(owner, committed - allowed_existing));
        }
        ledger.charges[image] += bytes;
        ledger.charges[receive] -= bytes;
        drop(ledger);
        self.released.notify_all();
        Ok(())
    }

    pub fn allocate(&self, owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
        self.ledger.lock().allocate(owner, bytes)
    }

    pub fn release(&self, owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
        let mut ledger = self.ledger.lock();
        let idx = owner.index();
        if bytes == 0 {
            return Ok(());
        }
        if ledger.charges[idx] < bytes {
            return Err(BudgetError::InsufficientCharge);
        }
        ledger.charges[idx] -= bytes;
        drop(ledger);
        self.released.notify_all();
        Ok(())
    }

    #[must_use]
    pub fn release_failure_count(&self) -> u64 {
        self.release_failures.load(Ordering::Relaxed)
    }

    pub(crate) fn release_and_report(&self, owner: BudgetOwner, bytes: u64) {
        if let Err(error) = self.release(owner, bytes) {
            let charged = self.charged_bytes(owner);
            log::warn!(
                "failed to release {bytes} bytes for budget owner {owner:?}: {error:?} (charged: {charged})"
            );
            let _ = self.release_failures.fetch_add(1, Ordering::Relaxed);
            metrics::counter!("node.budget.release_failures").increment(1);
        }
    }

    pub fn wait_released(&self, timeout: Duration) {
        let mut ledger = self.ledger.lock();
        self.released.wait_for(&mut ledger, timeout);
    }

    #[must_use]
    pub fn is_safe(&self) -> bool {
        let ledger = self.ledger.lock();
        let total = self.caps.total();
        total_committed_of(&ledger) <= total
            && background_committed_of(&ledger)
                <= total.saturating_sub(self.caps.foreground_reserve)
            && ledger.committed(BudgetOwner::EngineCache) <= self.caps.engine_cache
            && ledger.committed(BudgetOwner::StagedImages) <= self.caps.image_cap()
            && ledger.committed(BudgetOwner::PeerReceive) <= self.caps.receive_cap()
            && (!ledger.is_mdbx || ledger.engine_cache_sample == 0)
    }

    #[must_use]
    pub fn script_batch_limits(&self) -> WindowLimits {
        self.sample_engine_cache();
        let defaults = WindowLimits::script_batch_defaults();
        WindowLimits {
            max_blocks: defaults.max_blocks,
            max_bytes: limits_bytes(
                self.available(BudgetOwner::StagedImages),
                defaults.max_bytes,
            ),
        }
    }

    fn reserve_locked(
        &self,
        ledger: &mut Ledger,
        owner: BudgetOwner,
        bytes: u64,
        owner_cap: u64,
    ) -> Result<(), BudgetError> {
        if bytes == 0 {
            return Ok(());
        }
        if ledger.is_mdbx && owner == BudgetOwner::EngineCache {
            return Err(BudgetError::EngineCacheUnsupported);
        }
        if self
            .reservation_pressure(ledger, owner, bytes, owner_cap)
            .is_some()
        {
            if owner == BudgetOwner::StagedImages {
                ledger.ingress_refused = true;
            }
            return Err(BudgetError::BudgetExhausted);
        }
        let idx = owner.index();
        ledger.reserved[idx] += bytes;
        Ok(())
    }

    fn reservation_pressure(
        &self,
        ledger: &Ledger,
        owner: BudgetOwner,
        bytes: u64,
        owner_cap: u64,
    ) -> Option<BudgetPressure> {
        let total = self.caps.total();
        let background_cap = total.saturating_sub(self.caps.foreground_reserve);
        if bytes > owner_cap || (owner.is_background() && bytes > background_cap) {
            return Some(BudgetPressure::RequestTooLarge);
        }
        let owner_shortfall = ledger.committed(owner).saturating_sub(owner_cap - bytes);
        let background_shortfall = if owner.is_background() {
            background_committed_of(ledger).saturating_sub(background_cap - bytes)
        } else {
            0
        };
        let total_shortfall = total_committed_of(ledger).saturating_sub(total - bytes);
        if owner_shortfall != 0 {
            return Some(BudgetPressure::Owner(
                owner,
                owner_shortfall
                    .max(background_shortfall)
                    .max(total_shortfall),
            ));
        }
        if background_shortfall != 0 {
            return Some(BudgetPressure::Background(
                background_shortfall.max(total_shortfall),
            ));
        }
        (total_shortfall != 0).then_some(BudgetPressure::Total(total_shortfall))
    }
}

impl BudgetCharge for NodeBudget {
    fn reserve_bytes(&self, owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
        self.reserve(owner, bytes)
    }

    fn allocate_bytes(&self, owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
        self.allocate(owner, bytes)
    }

    fn release_bytes(&self, owner: BudgetOwner, bytes: u64) {
        self.release_and_report(owner, bytes);
    }

    fn available_bytes(&self, owner: BudgetOwner) -> u64 {
        self.available(owner)
    }

    fn ensure_available_bytes(&self, owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
        self.ensure_available(owner, bytes)
    }
}

pub struct BudgetedIngressLedger {
    budget: Arc<NodeBudget>,
    image_cap: u64,
}

impl BudgetedIngressLedger {
    #[must_use]
    pub fn new(budget: Arc<NodeBudget>) -> Self {
        let image_cap = budget.caps.image_ingress_cap();
        Self { budget, image_cap }
    }

    #[must_use]
    pub(crate) fn for_execution(budget: Arc<NodeBudget>) -> Self {
        let image_cap = budget.caps.image_cap();
        Self { budget, image_cap }
    }
}

impl bitcoin_rs_p2p::inbound::block_memory::IngressLedger for BudgetedIngressLedger {
    fn capacity(&self) -> usize {
        usize::try_from(self.image_cap).unwrap_or(usize::MAX)
    }

    fn try_take(&self, bytes: usize) -> bool {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let owner = BudgetOwner::StagedImages;
        if self.budget.charge(owner, bytes, self.image_cap).is_ok() {
            return true;
        }
        self.budget
            .reclaim_for_reservation(owner, bytes, self.image_cap);
        self.budget.charge(owner, bytes, self.image_cap).is_ok()
    }

    fn give_back(&self, bytes: usize) {
        let bytes_u64 = u64::try_from(bytes).unwrap_or(0);
        self.budget
            .release_and_report(BudgetOwner::StagedImages, bytes_u64);
    }

    fn wait_released(&self, timeout: Duration) {
        self.budget.wait_released(timeout);
    }

    fn receive_capacity(&self) -> usize {
        usize::try_from(self.budget.caps.receive_cap()).unwrap_or(usize::MAX)
    }

    fn try_take_receive(&self, bytes: usize) -> bool {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.budget
            .charge(
                BudgetOwner::PeerReceive,
                bytes,
                self.budget.caps.receive_cap(),
            )
            .is_ok()
    }

    fn transfer_receive_to_image(&self, bytes: usize) -> bool {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.budget.transfer_receive_to_image(bytes, self.image_cap)
    }

    fn give_back_receive(&self, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(0);
        self.budget
            .release_and_report(BudgetOwner::PeerReceive, bytes);
    }
}

/// `BUD-02`: backs the wire shared outbound budget from the node ledger.
pub struct BudgetedOutboundLedger {
    budget: Arc<NodeBudget>,
}

impl BudgetedOutboundLedger {
    #[must_use]
    pub fn new(budget: Arc<NodeBudget>) -> Self {
        Self { budget }
    }
}

impl bitcoin_rs_p2p::connection::OutboundLedger for BudgetedOutboundLedger {
    fn try_take(&self, bytes: usize) -> bool {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.budget
            .charge(
                BudgetOwner::PeerOutbound,
                bytes,
                self.budget.caps.peer_outbound,
            )
            .is_ok()
    }

    fn give_back(&self, bytes: usize) {
        let bytes_u64 = u64::try_from(bytes).unwrap_or(0);
        self.budget
            .release_and_report(BudgetOwner::PeerOutbound, bytes_u64);
    }
}

#[must_use]
fn total_committed_of(ledger: &Ledger) -> u64 {
    ledger.charges.iter().chain(&ledger.reserved).sum::<u64>() + ledger.engine_cache_sample
}

#[must_use]
fn background_committed_of(ledger: &Ledger) -> u64 {
    [
        BudgetOwner::FactsQueue,
        BudgetOwner::IndexBuilder,
        BudgetOwner::QueryViews,
    ]
    .into_iter()
    .map(|owner| ledger.committed(owner))
    .sum()
}

#[must_use]
fn limits_bytes(headroom: u64, ceiling: usize) -> usize {
    let ceiling_bytes = u64::try_from(ceiling).unwrap_or(u64::MAX);
    usize::try_from(headroom.min(ceiling_bytes)).unwrap_or(ceiling)
}

#[cfg(test)]
mod tests {
    use super::{BudgetCaps, NodeBudget, STAGED_IMAGE_BUDGET_BYTES};
    use crate::budget_model::{self, Action, AllocationOwner};
    use bitcoin_rs_storage::budget::{BudgetError, BudgetOwner, BudgetRefusal, ChargeHandle};
    use bitcoin_rs_storage::{
        CoinKey, CoinStore, MemoryKvStore, WindowDelta, split_chainstate_cache_budget,
    };
    use bytes::Bytes;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    const AMOUNT_CAP: u32 = 20_000;
    const OWNER_CAP: u64 = 20_000;
    const MODEL_TOTAL: u32 = 7 * 20_000;
    const MODEL_FOREGROUND: u32 = 64_000;
    const DIFFERENTIAL_STEPS: usize = 4_000;

    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn amount(&mut self) -> u32 {
            u32::try_from(self.next() % u64::from(AMOUNT_CAP)).unwrap_or(1) + 1
        }
    }

    fn differential_caps() -> BudgetCaps {
        BudgetCaps {
            staged_images: OWNER_CAP,
            engine_cache: OWNER_CAP,
            coin_cache: OWNER_CAP,
            facts_queue: OWNER_CAP,
            index_builder: OWNER_CAP,
            query_views: OWNER_CAP,
            peer_outbound: OWNER_CAP,
            foreground_reserve: 64_000,
        }
    }

    fn owner_of_model(owner: crate::budget_model::AllocationOwner) -> BudgetOwner {
        match owner {
            crate::budget_model::AllocationOwner::CoinCache => BudgetOwner::CoinCache,
            crate::budget_model::AllocationOwner::EngineCache => BudgetOwner::EngineCache,
            crate::budget_model::AllocationOwner::FactsQueue => BudgetOwner::FactsQueue,
            crate::budget_model::AllocationOwner::IndexBuilder => BudgetOwner::IndexBuilder,
            crate::budget_model::AllocationOwner::StagedImages => BudgetOwner::StagedImages,
            crate::budget_model::AllocationOwner::QueryViews => BudgetOwner::QueryViews,
            crate::budget_model::AllocationOwner::PeerOutbound => BudgetOwner::PeerOutbound,
            crate::budget_model::AllocationOwner::PeerReceive => BudgetOwner::PeerReceive,
        }
    }

    const ALL_OWNERS: [BudgetOwner; 8] = [
        BudgetOwner::CoinCache,
        BudgetOwner::EngineCache,
        BudgetOwner::FactsQueue,
        BudgetOwner::IndexBuilder,
        BudgetOwner::StagedImages,
        BudgetOwner::QueryViews,
        BudgetOwner::PeerOutbound,
        BudgetOwner::PeerReceive,
    ];

    fn ledger_of(budget: &NodeBudget) -> ([u64; 8], [u64; 8], bool) {
        let charges = ALL_OWNERS.map(|owner| budget.charged_bytes(owner));
        let reserved = ALL_OWNERS.map(|owner| budget.available_of_reservations(owner));
        (charges, reserved, budget.ingress_refused())
    }

    fn assert_ledger_matches(budget: &NodeBudget, state: &budget_model::BudgetState, site: &str) {
        let (charges, reserved, refused) = ledger_of(budget);
        for index in 0..ALL_OWNERS.len() {
            assert_eq!(
                charges[index],
                state.charged_at(index),
                "charges diverge at owner {index} after {site}"
            );
            assert_eq!(
                reserved[index],
                u64::from(state.reserved[index]),
                "reserved diverges at owner {index} after {site}"
            );
        }
        assert_eq!(
            refused, state.block_refused,
            "refusal flag diverges after {site}"
        );
        assert!(
            !state.consensus_invalid,
            "a budget step marked a block consensus-invalid at {site}"
        );
        assert!(budget.is_safe(), "budget invariant broke after {site}");
        assert!(
            budget_model::safety(state),
            "model invariant broke after {site}"
        );
    }

    fn random_action(rng: &mut XorShift, background: bool) -> Action {
        let pick = rng.next() % 24;
        let amount = rng.amount();
        match pick {
            0 => Action::ReserveIngress(amount),
            1 => Action::RefuseIngress(amount),
            2 => Action::AllocateIngress(amount),
            3 => Action::ApplyBlock(amount),
            4 => {
                let owner = match rng.next() % 3 {
                    0 => AllocationOwner::FactsQueue,
                    1 => AllocationOwner::IndexBuilder,
                    _ => AllocationOwner::QueryViews,
                };
                match rng.next() % 3 {
                    0 => Action::ReserveBackground(owner, amount),
                    1 => Action::AllocateBackground(owner, amount),
                    _ => Action::ReleaseBackground(owner, amount),
                }
            }
            5 => Action::ReserveCoinCache(amount),
            6 => Action::AllocateCoinCache(amount),
            7 => Action::ReleaseCoinCache(amount),
            8 => Action::GrowEngineCache(amount),
            9 => Action::ShrinkEngineCache(amount),
            10 => Action::ReservePeerOutbound(amount),
            11 => Action::AllocatePeerOutbound(amount),
            12 => Action::ReleasePeerOutbound(amount),
            13 => Action::ReserveEngineCache(amount),
            14 => Action::AllocateEngineCache(amount),
            15 => Action::ReleaseEngineCache(amount),
            16 => Action::ReservePeerReceive(amount),
            17 => Action::AllocatePeerReceive(amount),
            18 => Action::ReleasePeerReceive(amount),
            19 => Action::ReserveExecution(amount),
            20 => Action::SampleEngineCache(amount),
            21 => Action::SetMdbx(rng.next().is_multiple_of(2)),
            22 => Action::TransferReceiveToImage(amount),
            _ if background => Action::Stutter,
            _ => match rng.next() % 2 {
                0 => Action::Stutter,
                _ => Action::ReserveIngress(amount),
            },
        }
    }

    fn apply_action(budget: &NodeBudget, action: &Action) {
        match *action {
            Action::ReserveIngress(amount) => {
                let _ = budget.reserve_ingress(u64::from(amount));
            }
            Action::ReserveExecution(amount) => {
                reserve(budget, BudgetOwner::StagedImages, amount);
            }
            Action::RefuseIngress(amount) => {
                budget.note_ingress_refusal_when_exhausted(u64::from(amount));
            }
            Action::AllocateIngress(amount) => {
                allocate(budget, BudgetOwner::StagedImages, amount);
            }
            Action::ApplyBlock(amount) => {
                release(budget, BudgetOwner::StagedImages, amount);
            }
            Action::ReserveBackground(owner, amount) => {
                reserve(budget, owner_of_model(owner), amount);
            }
            Action::AllocateBackground(owner, amount) => {
                allocate(budget, owner_of_model(owner), amount);
            }
            Action::ReleaseBackground(owner, amount) => {
                release(budget, owner_of_model(owner), amount);
            }
            Action::ReserveCoinCache(amount) => {
                reserve(budget, BudgetOwner::CoinCache, amount);
            }
            Action::AllocateCoinCache(amount) => {
                allocate(budget, BudgetOwner::CoinCache, amount);
            }
            Action::ReleaseCoinCache(amount) => {
                release(budget, BudgetOwner::CoinCache, amount);
            }
            Action::GrowEngineCache(amount) => budget.grow_engine_cache(u64::from(amount)),
            Action::ShrinkEngineCache(amount) => budget.shrink_engine_cache(u64::from(amount)),
            Action::SampleEngineCache(amount) => {
                budget.set_engine_cache_source(Some(Box::new(move || u64::from(amount))));
                budget.sample_engine_cache();
            }
            Action::SetMdbx(is_mdbx) => budget.set_mdbx(is_mdbx),
            Action::ReserveEngineCache(amount) => {
                reserve(budget, BudgetOwner::EngineCache, amount);
            }
            Action::AllocateEngineCache(amount) => {
                allocate(budget, BudgetOwner::EngineCache, amount);
            }
            Action::ReleaseEngineCache(amount) => {
                release(budget, BudgetOwner::EngineCache, amount);
            }
            Action::ReservePeerOutbound(amount) => {
                reserve(budget, BudgetOwner::PeerOutbound, amount);
            }
            Action::AllocatePeerOutbound(amount) => {
                allocate(budget, BudgetOwner::PeerOutbound, amount);
            }
            Action::ReleasePeerOutbound(amount) => {
                release(budget, BudgetOwner::PeerOutbound, amount);
            }
            Action::ReservePeerReceive(amount) => {
                reserve(budget, BudgetOwner::PeerReceive, amount);
            }
            Action::AllocatePeerReceive(amount) => {
                allocate(budget, BudgetOwner::PeerReceive, amount);
            }
            Action::ReleasePeerReceive(amount) => {
                release(budget, BudgetOwner::PeerReceive, amount);
            }
            Action::TransferReceiveToImage(amount) => {
                let _ = budget.transfer_receive_to_image(
                    u64::from(amount),
                    budget.caps().image_ingress_cap(),
                );
            }
            Action::Stutter => {}
        }
    }

    fn reserve(budget: &NodeBudget, owner: BudgetOwner, amount: u32) {
        let _ = budget.reserve(owner, u64::from(amount));
    }

    fn allocate(budget: &NodeBudget, owner: BudgetOwner, amount: u32) {
        let _ = budget.allocate(owner, u64::from(amount));
    }

    fn release(budget: &NodeBudget, owner: BudgetOwner, amount: u32) {
        let _ = budget.release(owner, u64::from(amount));
    }

    fn run_byte_differential(seed: u64) {
        run_model_differential(&NodeBudget::new(differential_caps(), 4), seed, false);
    }

    fn run_mdbx_differential(seed: u64) {
        run_model_differential(&NodeBudget::new(differential_caps(), 4), seed, true);
    }

    fn run_model_differential(budget: &NodeBudget, seed: u64, is_mdbx: bool) {
        budget.set_mdbx(is_mdbx);
        let mut state = if is_mdbx {
            budget_model::BudgetState::init_mdbx(MODEL_TOTAL, MODEL_FOREGROUND)
        } else {
            budget_model::BudgetState::init(MODEL_TOTAL, MODEL_FOREGROUND)
        };
        state.owner_caps = ALL_OWNERS
            .map(|owner| u32::try_from(budget.caps().owner_cap(owner)).unwrap_or(u32::MAX));
        state.ingress_cap = u32::try_from(budget.caps().image_ingress_cap()).unwrap_or(u32::MAX);
        let mut rng = XorShift(seed);
        let mut trace: Vec<String> = Vec::new();
        for step in 0..DIFFERENTIAL_STEPS {
            let action = random_action(&mut rng, is_mdbx);
            trace.push(format!("{action:?}"));
            state = budget_model::step(&state, action);
            apply_action(budget, &action);
            assert_ledger_matches(
                budget,
                &state,
                &format!("seed {seed} step {step} trace {}", trace.join(" | ")),
            );
        }
    }

    // BUD-01, BUD-02, BUD-05, BUD-06
    #[test]
    fn implementation_tracks_the_reference_model_step_for_step() {
        for seed in [0x2A_1C, 0xDEAD_BEEF, 0x5EED_5EED] {
            run_byte_differential(seed);
            run_mdbx_differential(seed);
        }
        every_action_variant_tracks_the_model();
    }

    fn every_action_variant_tracks_the_model() {
        let budget = NodeBudget::new(differential_caps(), 4);
        let mut state = budget_model::BudgetState::init(MODEL_TOTAL, MODEL_FOREGROUND);
        state.owner_caps = ALL_OWNERS
            .map(|owner| u32::try_from(budget.caps().owner_cap(owner)).unwrap_or(u32::MAX));
        state.ingress_cap = u32::try_from(budget.caps().image_ingress_cap()).unwrap_or(u32::MAX);
        let mut variants = vec![
            Action::ReserveIngress(7),
            Action::ReserveExecution(7),
            Action::RefuseIngress(7),
            Action::AllocateIngress(7),
            Action::ApplyBlock(7),
            Action::ReserveCoinCache(7),
            Action::AllocateCoinCache(7),
            Action::ReleaseCoinCache(7),
            Action::GrowEngineCache(7),
            Action::ShrinkEngineCache(7),
            Action::SampleEngineCache(7),
            Action::ReserveEngineCache(7),
            Action::SetMdbx(true),
            Action::AllocateEngineCache(7),
            Action::ReleaseEngineCache(7),
            Action::SetMdbx(false),
            Action::ReservePeerOutbound(7),
            Action::AllocatePeerOutbound(7),
            Action::ReleasePeerOutbound(7),
            Action::ReservePeerReceive(7),
            Action::AllocatePeerReceive(7),
            Action::TransferReceiveToImage(7),
            Action::ReleasePeerReceive(7),
            Action::Stutter,
        ];
        for owner in [
            AllocationOwner::FactsQueue,
            AllocationOwner::IndexBuilder,
            AllocationOwner::QueryViews,
        ] {
            variants.push(Action::ReserveBackground(owner, 7));
            variants.push(Action::AllocateBackground(owner, 7));
            variants.push(Action::ReleaseBackground(owner, 7));
        }
        for action in variants {
            state = budget_model::step(&state, action);
            apply_action(&budget, &action);
            assert_ledger_matches(&budget, &state, "every action variant tracks the model");
        }
    }

    // BUD-03
    #[test]
    fn exhausted_ingress_refuses_without_consent_invalidation() {
        let budget = NodeBudget::from_chainstate_cache_budget(split_chainstate_cache_budget(64), 4);
        let oversized = STAGED_IMAGE_BUDGET_BYTES + 1;
        assert_eq!(
            budget.reserve(BudgetOwner::StagedImages, oversized),
            Err(BudgetError::BudgetExhausted)
        );
        assert!(budget.ingress_refused());
        let Err(error) = budget.reserve(BudgetOwner::StagedImages, oversized) else {
            panic!("an oversized reservation must be refused");
        };
        assert_eq!(error.refusal(), Some(BudgetRefusal::RetryLater));
        assert!(budget.is_safe());
        assert_eq!(
            budget.total_committed(),
            0,
            "a refused reservation must not consume budget"
        );
    }

    // BUD-05
    #[test]
    fn background_reservations_stop_at_the_foreground_reserve() {
        let mut caps = differential_caps();
        caps.facts_queue = 60_000;
        caps.foreground_reserve = 130_000;
        let budget = NodeBudget::new(caps, 4);
        let ceiling = caps.total().saturating_sub(caps.foreground_reserve);
        let beyond = ceiling.saturating_add(1);
        assert_eq!(
            budget.reserve(BudgetOwner::FactsQueue, beyond),
            Err(BudgetError::BudgetExhausted)
        );
        assert!(
            budget.reserve(BudgetOwner::FactsQueue, ceiling).is_ok(),
            "background share up to the reserve ceiling must be granted"
        );
        assert_eq!(
            budget.reserve(BudgetOwner::FactsQueue, 1),
            Err(BudgetError::BudgetExhausted)
        );
        assert!(budget.is_safe());
    }

    // BUD-05, BUD-07
    #[test]
    fn owner_reclaim_satisfies_all_binding_ceilings() {
        use bitcoin_rs_storage::budget::BudgetReclaimer;

        struct ReclaimCharge {
            budget: std::sync::Weak<NodeBudget>,
            owner: BudgetOwner,
        }

        impl BudgetReclaimer for ReclaimCharge {
            fn reclaim(&self, bytes: u64) -> u64 {
                let Some(budget) = self.budget.upgrade() else {
                    return 0;
                };
                let released = bytes.min(budget.charged_bytes(self.owner));
                if budget.release(self.owner, released).is_ok() {
                    released
                } else {
                    0
                }
            }
        }

        for (coin_cap, resident_coins, foreground, facts_remaining) in
            [(0, 0, 2, 4), (u64::MAX, u64::MAX - 9, u64::MAX - 10, 3)]
        {
            let budget = Arc::new(NodeBudget::new(
                BudgetCaps {
                    staged_images: 0,
                    engine_cache: 0,
                    coin_cache: coin_cap,
                    facts_queue: 10,
                    index_builder: 2,
                    query_views: 0,
                    peer_outbound: 0,
                    foreground_reserve: foreground,
                },
                4,
            ));
            let facts = BudgetOwner::FactsQueue;
            let index = BudgetOwner::IndexBuilder;
            let coins = BudgetOwner::CoinCache;
            for (owner, bytes) in [(coins, resident_coins), (index, 2), (facts, 7)] {
                let handle = ChargeHandle::new(budget.clone(), owner);
                assert_eq!(handle.charge(bytes), Ok(()));
            }
            for owner in [index, facts] {
                budget.add_reclaimer(
                    owner,
                    Arc::new(ReclaimCharge {
                        budget: Arc::downgrade(&budget),
                        owner,
                    }),
                );
            }
            assert_eq!(budget.ensure_available(facts, 4), Ok(()));
            assert_eq!(budget.allocate(facts, 4), Ok(()));
            assert_eq!(budget.charged_bytes(facts), facts_remaining + 4);
            assert_eq!(budget.charged_bytes(index), 2);
            assert_eq!(budget.charged_bytes(coins), resident_coins);
        }
    }

    // BUD-06
    #[test]
    fn engine_cache_charge_follows_the_model_gate_and_cap() {
        let caps = differential_caps();
        let budget = NodeBudget::new(caps, 4);
        budget.grow_engine_cache(1_500);
        assert_eq!(budget.charged_bytes(BudgetOwner::EngineCache), 1_500);
        budget.grow_engine_cache(caps.total());
        assert_eq!(
            budget.charged_bytes(BudgetOwner::EngineCache),
            1_500,
            "engine growth past the total budget must be rejected"
        );
        budget.set_engine_cache_source(Some(Box::new(|| OWNER_CAP + 1)));
        budget.sample_engine_cache();
        assert_eq!(
            budget.charged_bytes(BudgetOwner::EngineCache),
            OWNER_CAP,
            "engine sampling clamps at the owner cap"
        );
        budget.shrink_engine_cache(500);
        assert_eq!(
            budget.charged_bytes(BudgetOwner::EngineCache),
            OWNER_CAP - 500
        );
        assert!(budget.is_safe());
    }

    // BUD-06
    #[test]
    fn mdbx_reports_a_zero_engine_cache_charge() {
        let budget = NodeBudget::new(differential_caps(), 4);
        budget.set_mdbx(true);
        budget.grow_engine_cache(4_096);
        assert_eq!(budget.charged_bytes(BudgetOwner::EngineCache), 0);
        assert_eq!(
            budget.reserve(BudgetOwner::EngineCache, 1),
            Err(BudgetError::EngineCacheUnsupported)
        );
        assert!(budget.is_safe());
    }

    #[test]
    fn background_cpu_permits_stop_at_the_foreground_share() {
        let budget = NodeBudget::from_chainstate_cache_budget(split_chainstate_cache_budget(16), 4);
        let cpu = budget.cpu();
        let Some(first) = cpu.try_acquire_background() else {
            panic!("one background permit inside the share must be granted");
        };
        let second = cpu.try_acquire_background();
        let third = cpu.try_acquire_background();
        let fourth = cpu.try_acquire_background();
        assert!(second.is_some() && third.is_some());
        assert!(
            fourth.is_none(),
            "a four worker pool with one reserved share grants at most three background permits"
        );
        drop(third);
        assert!(
            cpu.try_acquire_background().is_some(),
            "released background share must be reusable"
        );
        drop(first);
        drop(second);
        let guard = cpu.acquire_foreground();
        assert_eq!(cpu.foreground_active(), 1);
        drop(guard);
        assert_eq!(cpu.foreground_active(), 0);
    }

    // BUD-06
    #[test]
    #[expect(clippy::expect_used)]
    fn coin_cache_fill_charges_the_coin_cache_owner_and_wipe_returns_it() {
        let allocation = split_chainstate_cache_budget(64 * 1024 * 1024);
        let budget = Arc::new(NodeBudget::from_chainstate_cache_budget(allocation, 4));
        let charge = ChargeHandle::new(budget.clone(), BudgetOwner::CoinCache);
        let coins = CoinStore::open_with_charge(
            Arc::new(MemoryKvStore::new()),
            allocation.coin_bytes,
            Some(charge),
        );
        let key = CoinKey([7; 32]);
        let value = Bytes::from(vec![0xab_u8; 1024]);
        let mut delta = WindowDelta::default();
        delta.push_final(key, Some(value));
        coins.ingest_chunk(&delta).expect("ingest succeeds");
        assert_eq!(
            budget.charged_bytes(BudgetOwner::CoinCache),
            0,
            "a durable write alone does not fill the cache"
        );
        coins.get(&key).expect("read succeeds");
        assert_eq!(
            budget.charged_bytes(BudgetOwner::CoinCache),
            1024,
            "the read fill charges the coin cache"
        );
        coins.wipe().expect("wipe succeeds");
        assert_eq!(
            budget.charged_bytes(BudgetOwner::CoinCache),
            0,
            "wipe returns the coin cache charge"
        );
    }

    #[test]
    fn repeated_owner_requests_include_charges_and_reservations() {
        for owner in ALL_OWNERS {
            let budget = NodeBudget::new(differential_caps(), 4);
            let cap = budget.caps().owner_cap(owner);
            let first = cap / 2;
            assert!(budget.reserve(owner, first).is_ok());
            assert!(budget.allocate(owner, first).is_ok());
            assert!(budget.reserve(owner, cap - first).is_ok());
            assert_eq!(budget.available(owner), 0);
            for _ in 0..4 {
                assert_eq!(budget.reserve(owner, 1), Err(BudgetError::BudgetExhausted));
                assert_eq!(budget.total_committed(), cap);
            }
            assert!(budget.is_safe());
        }
    }

    // BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
    #[test]
    fn saturated_ingress_preserves_execution_headroom_and_recovers_after_release() {
        use bitcoin_rs_p2p::inbound::block_memory::IngressLedger;

        let caps = BudgetCaps {
            staged_images: 4_096,
            foreground_reserve: 1_024,
            engine_cache: 512,
            coin_cache: 512,
            facts_queue: 256,
            index_builder: 256,
            query_views: 256,
            peer_outbound: 256,
        };
        let ingress_ceiling = caps.image_ingress_cap();
        let budget = Arc::new(NodeBudget::new(caps, 4));
        let ingress = super::BudgetedIngressLedger::new(Arc::clone(&budget));
        let execution = ChargeHandle::new(budget.clone(), BudgetOwner::StagedImages);
        let held = ingress.capacity();
        assert!(ingress.try_take(held));
        assert!(!ingress.try_take(1));

        assert_eq!(
            execution.charge(caps.image_foreground_reserve()),
            Ok(()),
            "download saturation must leave the declared foreground reserve for execution"
        );
        assert_eq!(u64::try_from(held), Ok(ingress_ceiling));
        assert_eq!(budget.available(BudgetOwner::StagedImages), 0);
        assert_eq!(
            execution.reserve(1),
            Err(BudgetError::BudgetExhausted),
            "execution still obeys the shared staged-image owner cap"
        );
        for owner in ALL_OWNERS {
            assert!(
                budget.charged_bytes(owner) + budget.available_of_reservations(owner)
                    <= caps.owner_cap(owner)
            );
        }
        assert_eq!(budget.total_committed(), caps.image_cap());
        assert!(budget.total_committed() <= caps.total());
        assert!(budget.is_safe());

        execution.release(caps.image_foreground_reserve());
        assert!(!ingress.try_take(1));
        ingress.give_back(held);
        assert_eq!(budget.total_committed(), 0);
        assert!(
            ingress.try_take(held),
            "released ingress credits must be reusable"
        );
        ingress.give_back(held);
        assert_eq!(budget.total_committed(), 0);
        assert!(budget.is_safe());
    }

    #[test]
    fn repeated_ingress_then_engine_sample_stays_within_total() {
        use bitcoin_rs_p2p::inbound::block_memory::IngressLedger;

        let caps = BudgetCaps::from_chainstate_cache_budget(split_chainstate_cache_budget(
            450 * 1024 * 1024,
        ));
        let budget = Arc::new(NodeBudget::new(caps, 4));
        let ingress = super::BudgetedIngressLedger::new(Arc::clone(&budget));
        let ingress_ceiling = caps.image_ingress_cap();
        assert_eq!(u64::try_from(ingress.capacity()), Ok(ingress_ceiling));
        let request = ingress.capacity() / 2;
        assert!(ingress.try_take(request));
        assert!(ingress.try_take(ingress.capacity() - request));
        for _ in 0..2 {
            assert!(!ingress.try_take(1));
        }
        budget.set_engine_cache_source(Some(Box::new(move || caps.engine_cache + 1)));
        budget.sample_engine_cache();
        assert_eq!(
            budget.charged_bytes(BudgetOwner::EngineCache),
            caps.engine_cache
        );
        assert_eq!(
            budget.total_committed(),
            ingress_ceiling + caps.engine_cache
        );
        assert!(budget.is_safe());
        assert!(budget.total_committed() <= caps.total());
    }

    #[test]
    fn over_release_reports_twice_and_leaves_charges_unchanged() {
        use bitcoin_rs_p2p::inbound::block_memory::IngressLedger;

        let budget = Arc::new(NodeBudget::new(differential_caps(), 4));
        assert!(budget.reserve(BudgetOwner::StagedImages, 64).is_ok());
        assert!(budget.allocate(BudgetOwner::StagedImages, 64).is_ok());
        let ingress = super::BudgetedIngressLedger::new(Arc::clone(&budget));
        ingress.give_back(65);
        ingress.give_back(65);
        assert_eq!(budget.release_failure_count(), 2);
        assert_eq!(budget.charged_bytes(BudgetOwner::StagedImages), 64);
    }

    #[test]
    fn engine_sampling_leaves_room_for_outstanding_reservations() {
        let budget = NodeBudget::new(differential_caps(), 4);
        assert!(
            budget
                .reserve(BudgetOwner::EngineCache, OWNER_CAP / 2)
                .is_ok()
        );
        budget.set_engine_cache_source(Some(Box::new(|| OWNER_CAP + 1)));
        budget.sample_engine_cache();
        assert_eq!(
            budget.charged_bytes(BudgetOwner::EngineCache),
            OWNER_CAP / 2
        );
        assert_eq!(budget.total_committed(), OWNER_CAP);
        assert_eq!(budget.available(BudgetOwner::EngineCache), 0);
        assert!(!budget.ingress_refused());
        assert!(budget.reserve(BudgetOwner::StagedImages, 1).is_ok());
        assert!(budget.is_safe());
    }

    // BUD-02, BUD-06
    #[test]
    fn saturated_total_rejects_requests_that_fit_their_owner() {
        let mut caps = differential_caps();
        caps.coin_cache = u64::MAX;
        let budget = NodeBudget::new(caps, 4);
        let resident = u64::MAX - 5;
        assert_eq!(budget.reserve(BudgetOwner::CoinCache, resident), Ok(()));
        assert_eq!(budget.allocate(BudgetOwner::CoinCache, resident), Ok(()));
        for (owner, bytes) in [
            (BudgetOwner::EngineCache, 6),
            (BudgetOwner::IndexBuilder, 6),
            (BudgetOwner::StagedImages, 6),
        ] {
            assert_eq!(
                budget.reserve(owner, bytes),
                Err(BudgetError::BudgetExhausted)
            );
            assert_eq!(budget.total_committed(), resident);
        }
        budget.set_engine_cache_source(Some(Box::new(|| 6)));
        budget.sample_engine_cache();
        assert_eq!(budget.charged_bytes(BudgetOwner::EngineCache), 5);
        assert_eq!(budget.total_committed(), u64::MAX);
        assert_eq!(budget.release(BudgetOwner::CoinCache, resident), Ok(()));
        assert_eq!(budget.total_committed(), 5);
    }

    // BUD-06
    #[test]
    fn engine_cache_observation_cannot_release_a_live_receipt() {
        let budget = NodeBudget::new(differential_caps(), 4);
        let engine = BudgetOwner::EngineCache;
        assert_eq!(budget.reserve(engine, 4_000), Ok(()));
        assert_eq!(budget.allocate(engine, 4_000), Ok(()));
        assert_eq!(budget.reserve(engine, 3_000), Ok(()));
        budget.set_engine_cache_source(Some(Box::new(|| 2_000)));
        budget.sample_engine_cache();
        assert_eq!(budget.charged_bytes(engine), 6_000);
        assert_eq!(budget.total_committed(), 9_000);
        assert_eq!(
            budget.release(engine, 4_001),
            Err(BudgetError::InsufficientCharge)
        );
        budget.set_mdbx(true);
        assert_eq!(
            budget.reserve(engine, 1),
            Err(BudgetError::EngineCacheUnsupported)
        );
        assert_eq!(budget.allocate(engine, 3_000), Ok(()));
        assert_eq!(budget.release(engine, 7_000), Ok(()));
        assert_eq!(budget.total_committed(), 0);
    }

    // BUD-01, BUD-05, BUD-06
    #[test]
    #[expect(clippy::expect_used)]
    fn execution_bytes_stay_held_after_network_saturates_and_the_receipt_splits() {
        use super::BudgetedIngressLedger;
        use bitcoin_rs_p2p::inbound::block_memory::BlockMemory;

        let mut caps = differential_caps();
        caps.staged_images = 80;
        caps.foreground_reserve = 20;
        let budget = Arc::new(NodeBudget::new(caps, 4));
        let peer_ledger = Arc::new(BudgetedIngressLedger::new(budget.clone()));
        let execution_ledger = Arc::new(BudgetedIngressLedger::for_execution(budget.clone()));
        let network = Arc::new(BlockMemory::new(peer_ledger));
        let execution = Arc::new(BlockMemory::new(execution_ledger));
        let ingress = network.try_reserve(50).expect("50 image ingress bytes fit");
        assert!(network.try_reserve(1).is_err());
        let mut local = execution
            .try_reserve(20)
            .expect("20 execution bytes remain");
        let last = local.split_off(8).expect("suballocate the local backing");
        drop(local);
        drop(ingress);
        assert_eq!(budget.total_committed(), 8);
        assert!(execution.try_reserve(63).is_err());
        drop(last);
        assert_eq!(budget.total_committed(), 0);
        assert!(execution.try_reserve(70).is_ok());
    }

    // BUD-05
    #[test]
    fn receive_partition_preserves_total_for_default_small_and_zero_quotas() {
        for (staged, foreground, expected) in [
            (
                536_870_912,
                67_108_864,
                (67_108_864, 469_762_048, 402_653_184),
            ),
            (
                2_684_354_560,
                67_108_864,
                (335_544_320, 2_348_810_240, 2_281_701_376),
            ),
            (4_096, 1_024, (512, 3_584, 2_560)),
            (20_000, 64_000, (2_500, 17_500, 2_500)),
            (8, 64, (1, 7, 1)),
            (1, 64, (0, 1, 0)),
            (0, 64, (0, 0, 0)),
        ] {
            let mut caps = differential_caps();
            caps.staged_images = staged;
            caps.foreground_reserve = foreground;
            let original_total = caps.total();
            let actual = (
                caps.receive_cap(),
                caps.image_cap(),
                caps.image_ingress_cap(),
            );
            assert_eq!(actual, expected);
            let model = budget_model::ingress_partition(
                u32::try_from(staged).unwrap_or(u32::MAX),
                u32::try_from(foreground).unwrap_or(u32::MAX),
                320 * 1024 * 1024,
            );
            assert_eq!(
                actual,
                (u64::from(model.0), u64::from(model.1), u64::from(model.2))
            );
            assert_eq!(
                ALL_OWNERS
                    .map(|owner| caps.owner_cap(owner))
                    .iter()
                    .sum::<u64>(),
                original_total
            );
            let budget = NodeBudget::new(caps, 4);
            assert!(
                budget
                    .reserve(BudgetOwner::PeerReceive, caps.receive_cap() + 1)
                    .is_err()
            );
            assert_eq!(budget.total_committed(), 0);
            assert!(budget.is_safe());
        }
    }

    // BUD-05
    #[test]
    fn saturated_image_and_other_owners_leave_the_bounded_receive_lane_available() {
        use bitcoin_rs_p2p::inbound::block_memory::IngressLedger;

        let caps = differential_caps();
        let budget = Arc::new(NodeBudget::new(caps, 4));
        let ingress = super::BudgetedIngressLedger::new(Arc::clone(&budget));
        assert!(ingress.try_take(ingress.capacity()));
        assert!(!ingress.try_take(1));
        assert_eq!(
            budget.available(BudgetOwner::StagedImages),
            caps.image_foreground_reserve()
        );
        for owner in ALL_OWNERS {
            if owner != BudgetOwner::PeerReceive {
                let bytes = budget.available(owner);
                assert!(budget.reserve(owner, bytes).is_ok());
                assert!(budget.allocate(owner, bytes).is_ok());
            }
        }
        assert_eq!(budget.total_committed(), caps.total() - caps.receive_cap());
        let receive = ingress.receive_capacity();
        assert!(ingress.try_take_receive(receive));
        assert!(!ingress.try_take_receive(1));
        assert_eq!(
            budget.charged_bytes(BudgetOwner::PeerReceive),
            caps.receive_cap()
        );
        assert_eq!(budget.total_committed(), caps.total());
        assert!(budget.is_safe());
        ingress.give_back_receive(receive);
        assert_eq!(budget.charged_bytes(BudgetOwner::PeerReceive), 0);
        assert!(ingress.try_take_receive(receive));
        ingress.give_back_receive(receive);
        for owner in ALL_OWNERS {
            let charged = budget.charged_bytes(owner);
            assert!(budget.release(owner, charged).is_ok());
        }
        assert_eq!(budget.total_committed(), 0);
    }

    // BUD-01, BUD-05
    #[test]
    fn default_image_lane_keeps_the_maximum_decoder_admission_floor() {
        use bitcoin_rs_p2p::inbound::block_memory::IngressLedger;

        let caps = BudgetCaps::from_chainstate_cache_budget(split_chainstate_cache_budget(
            64 * 1024 * 1024,
        ));
        let budget = Arc::new(NodeBudget::new(caps, 4));
        let ingress = super::BudgetedIngressLedger::new(Arc::clone(&budget));
        let decoder = bitcoin_rs_consensus::primitives::layout::decode_reservation(
            bitcoin_rs_p2p::wire::MAX_MESSAGE_PAYLOAD,
        );
        assert!(decoder <= ingress.capacity());
        assert!(ingress.try_take(decoder));
        assert!(ingress.try_take_receive(ingress.receive_capacity()));
        assert!(budget.total_committed() <= caps.total());
        assert!(budget.is_safe());
        ingress.give_back_receive(ingress.receive_capacity());
        ingress.give_back(decoder);
        assert_eq!(budget.total_committed(), 0);
    }

    #[test]
    fn two_concurrent_compact_reconstructions_fit_the_default_image_lane()
    -> crate::test_support::TestResult {
        use bitcoin::bip152::HeaderAndShortIds;
        use bitcoin::p2p::Magic;
        use bitcoin::p2p::message_compact_blocks::CmpctBlock;
        use bitcoin_rs_consensus::primitives::{PeerEndpoint, Tx, Txid, Wtxid};
        use bitcoin_rs_p2p::compact_blocks::{CompactBlockHints, Reconstruction};
        use bitcoin_rs_p2p::inbound::block_memory::BlockMemory;
        use bitcoin_rs_p2p::listener::{
            ConnectionShared, ListenerExtras, ProductionSink, process_compact_wire_message,
        };
        use bitcoin_rs_p2p::{Message, PeerLease};

        struct ParkedHints {
            entered: crossbeam_channel::Sender<()>,
            release: crossbeam_channel::Receiver<()>,
        }

        impl CompactBlockHints for ParkedHints {
            fn for_each_identity(&self, _: &mut dyn FnMut(Txid, Wtxid)) {
                let _ = self.entered.send(());
                let _ = self.release.recv_timeout(Duration::from_secs(30));
            }

            fn get_tx_by_txid(&self, _: Txid) -> Option<Tx> {
                None
            }

            fn get_tx_by_wtxid(&self, _: Wtxid) -> Option<Tx> {
                None
            }
        }

        struct AdmitCompact;

        impl bitcoin_rs_p2p::listener::BlockSyncObserver for AdmitCompact {
            fn announce_block(
                &self,
                _: bitcoin_rs_p2p::PeerSource,
                _: bitcoin_rs_consensus::primitives::Hash256,
            ) {
            }

            fn block_not_found(
                &self,
                _: bitcoin_rs_p2p::PeerSource,
                _: &[bitcoin::p2p::message_blockdata::Inventory],
            ) -> bool {
                false
            }

            fn block_dropped_locally(
                &self,
                _: bitcoin_rs_p2p::PeerSource,
                _: &bitcoin::p2p::message_blockdata::Inventory,
            ) -> bool {
                false
            }

            fn note_header_response_received(&self, _: bitcoin_rs_p2p::PeerSource) {}

            fn owns_body_fetch(
                &self,
                _: bitcoin_rs_p2p::PeerSource,
                _: bitcoin_rs_consensus::primitives::Hash256,
            ) -> bool {
                false
            }

            fn compact_reconstruction_admissible(
                &self,
                _: bitcoin_rs_p2p::PeerSource,
                _: &bitcoin_rs_consensus::primitives::Header,
            ) -> bool {
                true
            }

            fn enqueue_owned_body_fetch(
                &self,
                _: bitcoin_rs_p2p::PeerSource,
                _: bitcoin_rs_consensus::primitives::Hash256,
                _: &mut dyn FnMut() -> bool,
            ) -> bool {
                false
            }

            fn note_stale_tip_heard(
                &self,
                _: bitcoin_rs_p2p::PeerSource,
                _: bitcoin_rs_consensus::primitives::Hash256,
            ) {
            }

            fn allow_extra_full_relay_dial(&self) -> bool {
                false
            }

            fn is_downloading_bodies(&self, _: bitcoin_rs_p2p::PeerSource) -> bool {
                false
            }
        }

        struct NoHints;

        impl CompactBlockHints for NoHints {
            fn for_each_identity(&self, _: &mut dyn FnMut(Txid, Wtxid)) {}

            fn get_tx_by_txid(&self, _: Txid) -> Option<Tx> {
                None
            }

            fn get_tx_by_wtxid(&self, _: Wtxid) -> Option<Tx> {
                None
            }
        }

        let caps = BudgetCaps::from_chainstate_cache_budget(split_chainstate_cache_budget(
            64 * 1024 * 1024,
        ));
        let budget = Arc::new(NodeBudget::new(caps, 4));
        let extras = ListenerExtras {
            block_memory: Some(Arc::new(BlockMemory::new(Arc::new(
                super::BudgetedIngressLedger::new(Arc::clone(&budget)),
            )))),
            block_sync: Some(Arc::new(AdmitCompact)),
            ..Default::default()
        };
        let (headers_tx, _headers_rx) = crossbeam_channel::unbounded();
        let (blocks_tx, blocks_rx) = crossbeam_channel::unbounded();
        let shared = ConnectionShared::new(
            Arc::new(bitcoin_rs_p2p::PeerTable::new()),
            bitcoin_rs_p2p::BannedReader::fixture_empty(),
            Arc::new(bitcoin_rs_p2p::NetworkActivity::from_shared(Arc::new(
                AtomicBool::new(true),
            ))),
            bitcoin_rs_consensus::latch::LatchWriter::new().reader(),
            None,
            Magic::REGTEST,
            headers_tx,
            blocks_tx,
            None,
            None,
            extras,
        );
        let parked = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
        let mut immediate = parked.clone();
        immediate.header.nonce += 1;
        let compact = |block: &bitcoin::Block| -> Result<Message, crate::test_support::TestError> {
            Ok(Message::CmpctBlock(CmpctBlock {
                compact_block: HeaderAndShortIds::from_block(block, 7, 2, &[0])
                    .map_err(|_| crate::test_support::TestError::Missing("compact block"))?,
            }))
        };
        let parked_message = compact(&parked)?;
        let immediate_message = compact(&immediate)?;
        let (parked_queue, _parked_frames) = bitcoin_rs_p2p::test_support::message_channel();
        let parked_lease = PeerLease::new(parked_queue);
        let (immediate_queue, _immediate_frames) = bitcoin_rs_p2p::test_support::message_channel();
        let immediate_lease = PeerLease::new(immediate_queue);
        let endpoint = PeerEndpoint::from(([127, 0, 0, 1], 8333));
        let (entered_tx, entered_rx) = crossbeam_channel::bounded(0);
        let (release_tx, release_rx) = crossbeam_channel::bounded(0);
        let parked_hints = ParkedHints {
            entered: entered_tx,
            release: release_rx,
        };
        std::thread::scope(|scope| -> crate::test_support::TestResult {
            scope.spawn(|| {
                let mut reconstruction = Reconstruction::new();
                process_compact_wire_message(
                    &parked_message,
                    &mut reconstruction,
                    Some(2),
                    Some(&parked_hints),
                    &ProductionSink::new(&parked_lease, None),
                    endpoint,
                    &shared,
                );
            });
            entered_rx.recv_timeout(Duration::from_secs(30))?;
            let mut reconstruction = Reconstruction::new();
            process_compact_wire_message(
                &immediate_message,
                &mut reconstruction,
                Some(2),
                Some(&NoHints),
                &ProductionSink::new(&immediate_lease, None),
                endpoint,
                &shared,
            );
            assert_eq!(
                blocks_rx.len(),
                1,
                "the second reconstruction must complete while the first holds its reservation"
            );
            release_tx
                .send(())
                .map_err(|_| crate::test_support::TestError::ChannelSend("release parked"))?;
            Ok(())
        })?;
        drop(shared);
        drop(immediate_lease);
        drop(parked_lease);
        assert_eq!(blocks_rx.len(), 2);
        drop(blocks_rx);
        assert_eq!(budget.total_committed(), 0);
        Ok(())
    }

    // BUD-07
    #[test]
    fn transfer_reclaims_staged_image_and_retries_once() {
        use bitcoin_rs_p2p::inbound::block_memory::IngressLedger;
        use bitcoin_rs_storage::budget::BudgetReclaimer;

        struct ReleaseStaged {
            budget: std::sync::Weak<NodeBudget>,
            bytes: u64,
        }

        impl BudgetReclaimer for ReleaseStaged {
            fn reclaim(&self, bytes: u64) -> u64 {
                let free = self.bytes.min(bytes);
                if self
                    .budget
                    .upgrade()
                    .is_some_and(|budget| budget.release(BudgetOwner::StagedImages, free).is_ok())
                {
                    free
                } else {
                    0
                }
            }
        }

        let caps = BudgetCaps::from_chainstate_cache_budget(split_chainstate_cache_budget(
            64 * 1024 * 1024,
        ));

        let image_ceiling = caps.image_ingress_cap();
        let occupied = image_ceiling - 2 * 1024 * 1024;
        let transfer = 4 * 1024 * 1024usize;
        let budget = Arc::new(NodeBudget::new(caps, 4));
        let ingress = super::BudgetedIngressLedger::new(Arc::clone(&budget));
        assert!(ingress.try_take(usize::try_from(occupied).unwrap_or(usize::MAX)));
        assert!(ingress.try_take_receive(transfer));
        assert!(!ingress.transfer_receive_to_image(transfer));
        assert_eq!(
            budget.charged_bytes(BudgetOwner::PeerReceive),
            u64::try_from(transfer).unwrap_or(u64::MAX)
        );
        assert_eq!(budget.charged_bytes(BudgetOwner::StagedImages), occupied);

        budget.add_reclaimer(
            BudgetOwner::StagedImages,
            Arc::new(ReleaseStaged {
                budget: Arc::downgrade(&budget),
                bytes: 8 * 1024 * 1024,
            }),
        );
        assert!(!ingress.try_take(usize::try_from(image_ceiling + 1).unwrap_or(usize::MAX)));
        assert_eq!(
            budget.charged_bytes(BudgetOwner::StagedImages),
            occupied,
            "an oversized ingress request must retain staged images"
        );
        assert_eq!(
            budget.ensure_available(BudgetOwner::StagedImages, caps.image_cap() + 1),
            Err(BudgetError::BudgetExhausted)
        );
        assert_eq!(
            budget.charged_bytes(BudgetOwner::StagedImages),
            occupied,
            "an oversized execution request must retain staged images"
        );
        assert!(ingress.transfer_receive_to_image(transfer));
        assert_eq!(budget.charged_bytes(BudgetOwner::PeerReceive), 0);
        assert_eq!(
            budget.charged_bytes(BudgetOwner::StagedImages),
            image_ceiling
        );
        assert!(budget.ingress_refused());
        assert!(budget.is_safe());
    }

    // BUD-01, BUD-02, BUD-05, BUD-07
    #[test]
    fn receive_transfer_conserves_charges_at_the_full_node_total() {
        use bitcoin_rs_p2p::inbound::block_memory::IngressLedger;

        let mut caps = differential_caps();
        caps.staged_images = 80;
        caps.foreground_reserve = 20;
        caps.coin_cache = u64::MAX;
        let budget = Arc::new(NodeBudget::new(caps, 4));
        let ingress = super::BudgetedIngressLedger::new(budget.clone());
        let coins = ChargeHandle::new(budget.clone(), BudgetOwner::CoinCache);
        let receive = BudgetOwner::PeerReceive;
        let image = BudgetOwner::StagedImages;

        assert_eq!(coins.charge(u64::MAX - 50), Ok(()));
        assert!(ingress.try_take(42));
        assert!(ingress.try_take_receive(8));
        assert_eq!(budget.total_committed(), u64::MAX);
        assert!(ingress.transfer_receive_to_image(8));
        assert_eq!(budget.total_committed(), u64::MAX);
        assert_eq!(budget.charged_bytes(image), 50);
        assert_eq!(budget.charged_bytes(receive), 0);

        coins.release(1);
        assert!(ingress.try_take_receive(1));
        assert!(!ingress.transfer_receive_to_image(1));
        assert_eq!(budget.total_committed(), u64::MAX);
        assert_eq!(budget.charged_bytes(image), 50);
        assert_eq!(budget.charged_bytes(receive), 1);
        ingress.give_back_receive(1);
        ingress.give_back(50);
        coins.release(u64::MAX - 51);
        assert_eq!(budget.total_committed(), 0);
    }
}
