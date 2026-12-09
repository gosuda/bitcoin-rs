//! Executable reference model for node-wide budget accounting and resource reservation.

#[cfg(kani)]
mod proofs;

pub(crate) fn ingress_partition(
    staged: u32,
    foreground: u32,
    receive_ceiling: u32,
) -> (u32, u32, u32) {
    let receive = (staged / 8).min(receive_ceiling);
    let image = staged - receive;
    let image_foreground = foreground.min(image - receive);
    (receive, image, image - image_foreground)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AllocationOwner {
    CoinCache = 0,
    EngineCache = 1,
    FactsQueue = 2,
    IndexBuilder = 3,
    StagedImages = 4,
    QueryViews = 5,
    PeerOutbound = 6,
    PeerReceive = 7,
}

impl AllocationOwner {
    #[inline]
    #[must_use]
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::CoinCache => 0,
            Self::EngineCache => 1,
            Self::FactsQueue => 2,
            Self::IndexBuilder => 3,
            Self::StagedImages => 4,
            Self::QueryViews => 5,
            Self::PeerOutbound => 6,
            Self::PeerReceive => 7,
        }
    }

    #[inline]
    #[must_use]
    pub(crate) const fn is_background(self) -> bool {
        matches!(
            self,
            Self::FactsQueue | Self::IndexBuilder | Self::QueryViews
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum BudgetError {
    #[error("allocation attempted without prior reservation")]
    UnreservedAllocation,
    #[error("budget exhausted; request refused")]
    BudgetExhausted,
    #[error("insufficient charge to release")]
    InsufficientCharge,
    #[error("engine cache accounting is unsupported for this backend")]
    EngineCacheUnsupported,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BudgetState {
    pub(crate) charges: [u32; 8],
    pub(crate) reserved: [u32; 8],
    pub(crate) engine_cache_sample: u32,
    pub(crate) block_refused: bool,
    pub(crate) consensus_invalid: bool,
    pub(crate) is_mdbx: bool,
    pub(crate) total_budget: u32,
    pub(crate) foreground_reserve: u32,
    pub(crate) owner_caps: [u32; 8],
    pub(crate) ingress_cap: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    ReserveIngress(u32),
    ReserveExecution(u32),
    RefuseIngress(u32),
    AllocateIngress(u32),
    ApplyBlock(u32),
    ReserveBackground(AllocationOwner, u32),
    AllocateBackground(AllocationOwner, u32),
    ReleaseBackground(AllocationOwner, u32),
    ReserveCoinCache(u32),
    AllocateCoinCache(u32),
    ReleaseCoinCache(u32),
    GrowEngineCache(u32),
    ShrinkEngineCache(u32),
    SampleEngineCache(u32),
    SetMdbx(bool),
    ReserveEngineCache(u32),
    AllocateEngineCache(u32),
    ReleaseEngineCache(u32),
    ReservePeerOutbound(u32),
    AllocatePeerOutbound(u32),
    ReleasePeerOutbound(u32),
    ReservePeerReceive(u32),
    AllocatePeerReceive(u32),
    ReleasePeerReceive(u32),
    TransferReceiveToImage(u32),
    Stutter,
}

impl BudgetState {
    #[must_use]
    pub(crate) const fn init(total_budget: u32, foreground_reserve: u32) -> Self {
        Self {
            charges: [0; 8],
            reserved: [0; 8],
            engine_cache_sample: 0,
            block_refused: false,
            consensus_invalid: false,
            is_mdbx: false,
            total_budget,
            foreground_reserve,
            owner_caps: [total_budget; 8],
            ingress_cap: total_budget,
        }
    }

    #[must_use]
    pub(crate) const fn init_mdbx(total_budget: u32, foreground_reserve: u32) -> Self {
        Self {
            charges: [0; 8],
            reserved: [0; 8],
            engine_cache_sample: 0,
            block_refused: false,
            consensus_invalid: false,
            is_mdbx: true,
            total_budget,
            foreground_reserve,
            owner_caps: [total_budget; 8],
            ingress_cap: total_budget,
        }
    }

    #[must_use]
    pub(crate) fn charged_at(&self, idx: usize) -> u64 {
        u64::from(self.charges[idx])
            + if idx == AllocationOwner::EngineCache.index() {
                u64::from(self.engine_cache_sample)
            } else {
                0
            }
    }

    #[must_use]
    pub(crate) fn total_charges(&self) -> u64 {
        self.charges.iter().copied().map(u64::from).sum::<u64>()
            + u64::from(self.engine_cache_sample)
    }

    #[must_use]
    pub(crate) fn total_reserved(&self) -> u64 {
        self.reserved.iter().copied().map(u64::from).sum()
    }

    #[must_use]
    pub(crate) fn total_committed(&self) -> u64 {
        self.total_charges() + self.total_reserved()
    }

    #[must_use]
    pub(crate) fn background_committed(&self) -> u64 {
        u64::from(self.charges[AllocationOwner::FactsQueue.index()])
            + u64::from(self.charges[AllocationOwner::IndexBuilder.index()])
            + u64::from(self.charges[AllocationOwner::QueryViews.index()])
            + u64::from(self.reserved[AllocationOwner::FactsQueue.index()])
            + u64::from(self.reserved[AllocationOwner::IndexBuilder.index()])
            + u64::from(self.reserved[AllocationOwner::QueryViews.index()])
    }

    pub(crate) fn reserve(&mut self, owner: AllocationOwner, amt: u32) -> Result<(), BudgetError> {
        if amt == 0 {
            return Ok(());
        }
        if self.is_mdbx && owner == AllocationOwner::EngineCache {
            return Err(BudgetError::EngineCacheUnsupported);
        }
        let total = self.total_committed();
        let amt_u64 = u64::from(amt);
        let idx = owner.index();
        if total + amt_u64 > u64::from(self.total_budget)
            || self.charged_at(idx) + u64::from(self.reserved[idx]) + amt_u64
                > u64::from(self.owner_caps[idx])
        {
            if owner == AllocationOwner::StagedImages {
                self.block_refused = true;
            }
            return Err(BudgetError::BudgetExhausted);
        }
        if owner.is_background() {
            let bg_max = u64::from(self.total_budget.saturating_sub(self.foreground_reserve));
            if self.background_committed() + amt_u64 > bg_max {
                return Err(BudgetError::BudgetExhausted);
            }
        }
        self.reserved[idx] = self.reserved[idx].saturating_add(amt);
        Ok(())
    }

    pub(crate) fn allocate(&mut self, owner: AllocationOwner, amt: u32) -> Result<(), BudgetError> {
        if amt == 0 {
            return Ok(());
        }
        let idx = owner.index();
        let res = &mut self.reserved[idx];
        if *res < amt {
            return Err(BudgetError::UnreservedAllocation);
        }
        *res -= amt;
        self.charges[idx] = self.charges[idx].saturating_add(amt);
        Ok(())
    }

    pub(crate) fn release(&mut self, owner: AllocationOwner, amt: u32) -> Result<(), BudgetError> {
        if amt == 0 {
            return Ok(());
        }
        let idx = owner.index();
        let chg = &mut self.charges[idx];
        if *chg < amt {
            return Err(BudgetError::InsufficientCharge);
        }
        *chg -= amt;
        Ok(())
    }

    pub(crate) fn reserve_ingress(&mut self, amt: u32) -> Result<(), BudgetError> {
        if amt == 0 {
            return Ok(());
        }
        let idx = AllocationOwner::StagedImages.index();
        if u64::from(self.charges[idx]) + u64::from(self.reserved[idx]) + u64::from(amt)
            > u64::from(self.ingress_cap)
        {
            self.block_refused = true;
            return Err(BudgetError::BudgetExhausted);
        }
        self.reserve(AllocationOwner::StagedImages, amt)
    }

    pub(crate) fn allocate_ingress(&mut self, amt: u32) -> Result<(), BudgetError> {
        self.allocate(AllocationOwner::StagedImages, amt)
    }

    pub(crate) fn apply_block(&mut self, amt: u32) -> Result<(), BudgetError> {
        self.release(AllocationOwner::StagedImages, amt)
    }
}

// BUD-01, BUD-02, BUD-03, BUD-05, BUD-06, BUD-07
#[must_use]
pub(crate) fn step(s: &BudgetState, a: Action) -> BudgetState {
    let mut next = s.clone();
    match a {
        Action::ReserveIngress(amt) => {
            let _ = next.reserve_ingress(amt);
        }
        Action::ReserveExecution(amt) => {
            let _ = next.reserve(AllocationOwner::StagedImages, amt);
        }
        Action::RefuseIngress(amt) => {
            if next.total_committed() + u64::from(amt) > u64::from(next.total_budget) {
                next.block_refused = true;
            }
        }
        Action::AllocateIngress(amt) => {
            let _ = next.allocate_ingress(amt);
        }
        Action::ApplyBlock(amt) => {
            let _ = next.apply_block(amt);
        }
        Action::ReserveBackground(owner, amt) => {
            if owner.is_background() {
                let _ = next.reserve(owner, amt);
            }
        }
        Action::AllocateBackground(owner, amt) => {
            if owner.is_background() {
                let _ = next.allocate(owner, amt);
            }
        }
        Action::ReleaseBackground(owner, amt) => {
            if owner.is_background() {
                let _ = next.release(owner, amt);
            }
        }
        Action::ReserveCoinCache(amt) => {
            let _ = next.reserve(AllocationOwner::CoinCache, amt);
        }
        Action::AllocateCoinCache(amt) => {
            let _ = next.allocate(AllocationOwner::CoinCache, amt);
        }
        Action::ReleaseCoinCache(amt) => {
            let _ = next.release(AllocationOwner::CoinCache, amt);
        }
        Action::GrowEngineCache(amt) => {
            if !next.is_mdbx {
                let idx = AllocationOwner::EngineCache.index();
                if next.total_committed() + u64::from(amt) <= u64::from(next.total_budget)
                    && next.charged_at(idx) + u64::from(next.reserved[idx]) + u64::from(amt)
                        <= u64::from(next.owner_caps[idx])
                {
                    next.charges[idx] = next.charges[idx].saturating_add(amt);
                }
            }
        }
        Action::ShrinkEngineCache(amt) => {
            if !next.is_mdbx {
                let idx = AllocationOwner::EngineCache.index();
                let chg = &mut next.charges[idx];
                if *chg >= amt {
                    *chg -= amt;
                }
            }
        }
        Action::SampleEngineCache(amt) => {
            if !next.is_mdbx {
                let idx = AllocationOwner::EngineCache.index();
                next.engine_cache_sample = 0;
                let engine = next.owner_caps[idx] - next.charges[idx] - next.reserved[idx];
                let total = u64::from(next.total_budget) - next.total_committed();
                next.engine_cache_sample = engine.min(amt).min(u32::try_from(total).unwrap_or(0));
            }
        }
        Action::SetMdbx(enabled) => {
            next.is_mdbx = enabled;
            if enabled {
                next.engine_cache_sample = 0;
            }
        }
        Action::ReserveEngineCache(amt) => {
            let _ = next.reserve(AllocationOwner::EngineCache, amt);
        }
        Action::AllocateEngineCache(amt) => {
            let _ = next.allocate(AllocationOwner::EngineCache, amt);
        }
        Action::ReleaseEngineCache(amt) => {
            let _ = next.release(AllocationOwner::EngineCache, amt);
        }
        Action::ReservePeerOutbound(amt) => {
            let _ = next.reserve(AllocationOwner::PeerOutbound, amt);
        }
        Action::AllocatePeerOutbound(amt) => {
            let _ = next.allocate(AllocationOwner::PeerOutbound, amt);
        }
        Action::ReleasePeerOutbound(amt) => {
            let _ = next.release(AllocationOwner::PeerOutbound, amt);
        }
        Action::ReservePeerReceive(amt) => {
            let _ = next.reserve(AllocationOwner::PeerReceive, amt);
        }
        Action::AllocatePeerReceive(amt) => {
            let _ = next.allocate(AllocationOwner::PeerReceive, amt);
        }
        Action::ReleasePeerReceive(amt) => {
            let _ = next.release(AllocationOwner::PeerReceive, amt);
        }
        Action::TransferReceiveToImage(amt) => {
            let image = AllocationOwner::StagedImages.index();
            let receive = AllocationOwner::PeerReceive.index();
            if amt != 0 && amt <= next.charges[receive] {
                let occupied = next.charged_at(image) + u64::from(next.reserved[image]);
                if occupied + u64::from(amt) > u64::from(next.ingress_cap) {
                    next.block_refused = true;
                } else {
                    next.charges[receive] -= amt;
                    next.charges[image] += amt;
                }
            }
        }
        Action::Stutter => {}
    }
    next
}

// BUD-03
#[must_use]
pub(crate) fn step_mutant_ingress_invalidation(s: &BudgetState, a: Action) -> BudgetState {
    let mut next = s.clone();
    match a {
        Action::ReserveIngress(amt) => {
            if next.total_committed() + u64::from(amt) > u64::from(next.total_budget) {
                next.block_refused = true;
                next.consensus_invalid = true;
            } else {
                let _ = next.reserve_ingress(amt);
            }
        }
        Action::RefuseIngress(amt) => {
            if next.total_committed() + u64::from(amt) > u64::from(next.total_budget) {
                next.block_refused = true;
                next.consensus_invalid = true;
            }
        }
        _ => return step(s, a),
    }
    next
}

// BUD-06
#[must_use]
pub(crate) fn step_mutant_mdbx_engine_cache(s: &BudgetState, a: Action) -> BudgetState {
    let Action::SampleEngineCache(amt) = a else {
        return step(s, a);
    };
    let mut next = s.clone();
    next.engine_cache_sample = amt;
    next
}

/// Safety invariant for NodeBudget.
// BUD-01, BUD-02, BUD-03, BUD-05, BUD-06, BUD-07
#[must_use]
pub(crate) fn safety(s: &BudgetState) -> bool {
    let total_committed = s.total_committed();
    let bg_committed = s.background_committed();
    let image = AllocationOwner::StagedImages.index();

    total_committed <= u64::from(s.total_budget)
        && bg_committed <= u64::from(s.total_budget.saturating_sub(s.foreground_reserve))
        && (0..8).all(|idx| {
            s.charged_at(idx) + u64::from(s.reserved[idx]) <= u64::from(s.owner_caps[idx])
        })
        && (!s.block_refused || !s.consensus_invalid)
        && s.ingress_cap <= s.owner_caps[image]
        && (!s.is_mdbx || s.engine_cache_sample == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashSet, VecDeque};

    // BUD-01, BUD-02, BUD-03, BUD-05, BUD-06, BUD-07
    #[test]
    fn init_state_satisfies_safety() {
        let s = BudgetState::init(4, 1);
        assert!(safety(&s));
        assert_eq!(s.total_committed(), 0);
        assert_eq!(s.background_committed(), 0);
        assert!(!s.block_refused);
        assert!(!s.consensus_invalid);

        let s_mdbx = BudgetState::init_mdbx(4, 1);
        assert!(safety(&s_mdbx));
    }

    // BUD-01
    #[test]
    fn reservation_before_allocation_enforced() {
        let mut s = BudgetState::init(4, 1);
        assert_eq!(
            s.allocate(AllocationOwner::CoinCache, 1),
            Err(BudgetError::UnreservedAllocation)
        );
        assert_eq!(s.charges[AllocationOwner::CoinCache.index()], 0);

        assert!(s.reserve(AllocationOwner::CoinCache, 2).is_ok());
        assert_eq!(s.reserved[AllocationOwner::CoinCache.index()], 2);
        assert_eq!(s.charges[AllocationOwner::CoinCache.index()], 0);

        assert!(s.allocate(AllocationOwner::CoinCache, 1).is_ok());
        assert_eq!(s.reserved[AllocationOwner::CoinCache.index()], 1);
        assert_eq!(s.charges[AllocationOwner::CoinCache.index()], 1);
        assert!(safety(&s));
    }

    // BUD-03
    #[test]
    fn ingress_refusal_preserves_consensus_validity() {
        let mut s = BudgetState::init(4, 1);
        assert!(s.reserve_ingress(4).is_ok());
        assert_eq!(s.total_committed(), 4);

        assert_eq!(s.reserve_ingress(1), Err(BudgetError::BudgetExhausted));
        assert!(s.block_refused);
        assert!(!s.consensus_invalid);
        assert!(safety(&s));

        let s_refused = step(&s, Action::RefuseIngress(1));
        assert!(s_refused.block_refused);
        assert!(!s_refused.consensus_invalid);
        assert!(safety(&s_refused));
    }

    // BUD-05
    #[test]
    fn foreground_capacity_preserved_under_background_load() {
        let mut s = BudgetState::init(4, 1);
        assert!(s.reserve(AllocationOwner::FactsQueue, 2).is_ok());
        assert!(s.reserve(AllocationOwner::IndexBuilder, 1).is_ok());
        assert_eq!(s.background_committed(), 3);

        assert_eq!(
            s.reserve(AllocationOwner::QueryViews, 1),
            Err(BudgetError::BudgetExhausted)
        );
        assert_eq!(s.background_committed(), 3);
        assert!(s.total_committed() <= u64::from(s.total_budget) - u64::from(s.foreground_reserve));

        assert!(s.reserve_ingress(1).is_ok());
        assert_eq!(s.total_committed(), 4);
        assert!(safety(&s));
    }

    // BUD-06, BUD-07
    #[test]
    fn total_budget_strictly_bounds_committed() {
        let mut s = BudgetState::init(4, 1);
        assert!(s.reserve(AllocationOwner::CoinCache, 2).is_ok());
        assert!(s.allocate(AllocationOwner::CoinCache, 2).is_ok());
        assert!(s.reserve(AllocationOwner::FactsQueue, 2).is_ok());
        assert_eq!(s.total_committed(), 4);

        assert_eq!(
            s.reserve(AllocationOwner::StagedImages, 1),
            Err(BudgetError::BudgetExhausted)
        );
        assert_eq!(s.total_committed(), 4);
        assert!(safety(&s));
    }

    // BUD-06
    #[test]
    fn mdbx_zero_engine_cache_reporting() {
        let mut s = BudgetState::init_mdbx(4, 1);
        assert_eq!(
            s.reserve(AllocationOwner::EngineCache, 1),
            Err(BudgetError::EngineCacheUnsupported)
        );
        let s_grown = step(&s, Action::GrowEngineCache(1));
        assert_eq!(s_grown.charges[AllocationOwner::EngineCache.index()], 0);
        assert_eq!(s_grown.reserved[AllocationOwner::EngineCache.index()], 0);
        assert!(safety(&s_grown));
    }

    // BUD-06
    #[test]
    fn negative_control_mutant_mdbx_engine_cache_fails_safety() {
        let s = BudgetState::init_mdbx(4, 1);
        let mutant = step_mutant_mdbx_engine_cache(&s, Action::SampleEngineCache(1));
        assert_eq!(mutant.engine_cache_sample, 1);
        assert!(!safety(&mutant));
    }

    // BUD-01, BUD-02, BUD-03, BUD-05, BUD-06, BUD-07
    #[test]
    fn exhaustive_bfs_safety_verification() {
        for is_mdbx in [false, true] {
            for ingress_cap in [4, 3] {
                let mut initial = if is_mdbx {
                    BudgetState::init_mdbx(4, 1)
                } else {
                    BudgetState::init(4, 1)
                };
                initial.ingress_cap = ingress_cap;
                assert!(safety(&initial));

                let mut visited = HashSet::new();
                let mut queue = VecDeque::new();

                visited.insert((
                    initial.charges,
                    initial.reserved,
                    initial.engine_cache_sample,
                    initial.is_mdbx,
                    initial.block_refused,
                    initial.consensus_invalid,
                ));
                queue.push_back(initial);

                while let Some(curr) = queue.pop_front() {
                    let amounts = [1, 2];
                    let mut actions = Vec::new();

                    for &amt in &amounts {
                        actions.push(Action::ReserveIngress(amt));
                        actions.push(Action::ReserveExecution(amt));
                        actions.push(Action::RefuseIngress(amt));
                        actions.push(Action::AllocateIngress(amt));
                        actions.push(Action::ApplyBlock(amt));
                        actions.push(Action::ReserveCoinCache(amt));
                        actions.push(Action::AllocateCoinCache(amt));
                        actions.push(Action::ReleaseCoinCache(amt));
                        actions.push(Action::GrowEngineCache(amt));
                        actions.push(Action::ShrinkEngineCache(amt));
                        actions.push(Action::SampleEngineCache(amt));
                        actions.push(Action::ReserveEngineCache(amt));
                        actions.push(Action::AllocateEngineCache(amt));
                        actions.push(Action::ReleaseEngineCache(amt));
                        actions.push(Action::ReservePeerOutbound(amt));
                        actions.push(Action::AllocatePeerOutbound(amt));
                        actions.push(Action::ReleasePeerOutbound(amt));
                        actions.push(Action::ReservePeerReceive(amt));
                        actions.push(Action::AllocatePeerReceive(amt));
                        actions.push(Action::ReleasePeerReceive(amt));
                        actions.push(Action::TransferReceiveToImage(amt));
                        for owner in [
                            AllocationOwner::FactsQueue,
                            AllocationOwner::IndexBuilder,
                            AllocationOwner::QueryViews,
                        ] {
                            actions.push(Action::ReserveBackground(owner, amt));
                            actions.push(Action::AllocateBackground(owner, amt));
                            actions.push(Action::ReleaseBackground(owner, amt));
                        }
                    }
                    actions.push(Action::SetMdbx(true));
                    actions.push(Action::SetMdbx(false));
                    actions.push(Action::Stutter);

                    for a in actions {
                        let next = step(&curr, a);
                        assert!(safety(&next), "safety violated at state: {next:?}");
                        let image = AllocationOwner::StagedImages.index();
                        if matches!(a, Action::ReserveIngress(_))
                            && next.reserved[image] > curr.reserved[image]
                        {
                            assert!(next.charges[image] + next.reserved[image] <= next.ingress_cap);
                        }
                        let key = (
                            next.charges,
                            next.reserved,
                            next.engine_cache_sample,
                            next.is_mdbx,
                            next.block_refused,
                            next.consensus_invalid,
                        );
                        if visited.insert(key) {
                            queue.push_back(next);
                        }
                    }
                }
                assert!(visited.len() > 100);
            }
        }
    }

    // BUD-03
    #[test]
    fn negative_control_mutant_fails_safety_exhaustive() {
        let mut s = BudgetState::init(4, 1);
        assert!(s.reserve_ingress(4).is_ok());

        let mutant = step_mutant_ingress_invalidation(&s, Action::ReserveIngress(1));
        assert!(mutant.block_refused);
        assert!(mutant.consensus_invalid);
        assert!(
            !safety(&mutant),
            "mutant invalidating consensus on refusal must violate safety"
        );
    }
}
