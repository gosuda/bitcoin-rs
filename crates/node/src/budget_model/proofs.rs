use super::{
    Action, AllocationOwner, BudgetError, BudgetState, safety, step,
    step_mutant_ingress_invalidation, step_mutant_mdbx_engine_cache,
};

fn any_budget_state() -> BudgetState {
    let total_budget: u32 = 4;
    let mut charges = [0u32; 8];
    let mut reserved = [0u32; 8];
    let mut owner_caps = [0u32; 8];
    let mut i = 0;
    while i < 8 {
        let c: u32 = kani::any();
        let r: u32 = kani::any();
        let cap: u32 = kani::any();
        kani::assume(c <= 4);
        kani::assume(r <= 4);
        kani::assume(cap <= total_budget);
        charges[i] = c;
        reserved[i] = r;
        owner_caps[i] = cap;
        i += 1;
    }
    let engine_cache_sample: u32 = kani::any();
    kani::assume(engine_cache_sample <= 4);
    let block_refused: bool = kani::any();
    let is_mdbx: bool = kani::any();
    let foreground_reserve: u32 = 1;
    let consensus_invalid: bool = kani::any();
    kani::assume(!consensus_invalid);
    let ingress_cap: u32 = kani::any();
    kani::assume(ingress_cap <= total_budget);

    BudgetState {
        charges,
        reserved,
        engine_cache_sample,
        block_refused,
        consensus_invalid,
        is_mdbx,
        total_budget,
        foreground_reserve,
        owner_caps,
        ingress_cap,
    }
}

fn any_owner() -> AllocationOwner {
    let tag: u8 = kani::any();
    kani::assume(tag < 8);
    match tag {
        0 => AllocationOwner::CoinCache,
        1 => AllocationOwner::EngineCache,
        2 => AllocationOwner::FactsQueue,
        3 => AllocationOwner::IndexBuilder,
        4 => AllocationOwner::StagedImages,
        5 => AllocationOwner::QueryViews,
        6 => AllocationOwner::PeerOutbound,
        _ => AllocationOwner::PeerReceive,
    }
}

fn any_bg_owner() -> AllocationOwner {
    let tag: u8 = kani::any();
    kani::assume(tag < 3);
    match tag {
        0 => AllocationOwner::FactsQueue,
        1 => AllocationOwner::IndexBuilder,
        _ => AllocationOwner::QueryViews,
    }
}

fn any_amount() -> u32 {
    let amount: u32 = kani::any();
    kani::assume(amount <= 2);
    amount
}

fn prove_budget_step(a: Action) {
    let s = any_budget_state();
    kani::assume(safety(&s));
    let s_next = step(&s, a);
    assert!(safety(&s_next));
    assert!(s_next.total_committed() <= u64::from(s_next.total_budget));
    let image = AllocationOwner::StagedImages.index();
    if matches!(a, Action::ReserveIngress(_)) && s_next.reserved[image] > s.reserved[image] {
        assert!(
            s_next.charged_at(image) + u64::from(s_next.reserved[image])
                <= u64::from(s.ingress_cap)
        );
    }
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_reserve_ingress() {
    prove_budget_step(Action::ReserveIngress(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_refuse_ingress() {
    prove_budget_step(Action::RefuseIngress(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_allocate_ingress() {
    prove_budget_step(Action::AllocateIngress(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_apply_block() {
    prove_budget_step(Action::ApplyBlock(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_reserve_background() {
    prove_budget_step(Action::ReserveBackground(any_bg_owner(), any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_allocate_background() {
    prove_budget_step(Action::AllocateBackground(any_bg_owner(), any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_release_background() {
    prove_budget_step(Action::ReleaseBackground(any_bg_owner(), any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_reserve_coin_cache() {
    prove_budget_step(Action::ReserveCoinCache(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_allocate_coin_cache() {
    prove_budget_step(Action::AllocateCoinCache(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_release_coin_cache() {
    prove_budget_step(Action::ReleaseCoinCache(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_grow_engine_cache() {
    prove_budget_step(Action::GrowEngineCache(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_shrink_engine_cache() {
    prove_budget_step(Action::ShrinkEngineCache(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_reserve_engine_cache() {
    prove_budget_step(Action::ReserveEngineCache(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_allocate_engine_cache() {
    prove_budget_step(Action::AllocateEngineCache(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_release_engine_cache() {
    prove_budget_step(Action::ReleaseEngineCache(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_reserve_peer_outbound() {
    prove_budget_step(Action::ReservePeerOutbound(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_allocate_peer_outbound() {
    prove_budget_step(Action::AllocatePeerOutbound(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_release_peer_outbound() {
    prove_budget_step(Action::ReleasePeerOutbound(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_reserve_peer_receive() {
    prove_budget_step(Action::ReservePeerReceive(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_allocate_peer_receive() {
    prove_budget_step(Action::AllocatePeerReceive(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_release_peer_receive() {
    prove_budget_step(Action::ReleasePeerReceive(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_reserve_execution() {
    prove_budget_step(Action::ReserveExecution(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_sample_engine_cache() {
    prove_budget_step(Action::SampleEngineCache(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_set_mdbx() {
    prove_budget_step(Action::SetMdbx(kani::any()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_transfer_receive_to_image() {
    prove_budget_step(Action::TransferReceiveToImage(any_amount()));
}

// BUD-01, BUD-02, BUD-05, BUD-06, BUD-07
#[kani::proof]
fn harness_budget_step_inductive_safety_stutter() {
    prove_budget_step(Action::Stutter);
}

// BUD-01
#[kani::proof]
fn harness_reservation_before_allocation() {
    let mut s = any_budget_state();
    kani::assume(safety(&s));
    let owner = any_owner();
    s.reserved[owner.index()] = 0;
    let amt: u32 = kani::any();
    kani::assume(amt > 0 && amt <= 2);
    let original_charge = s.charges[owner.index()];
    let res = s.allocate(owner, amt);
    assert_eq!(res, Err(BudgetError::UnreservedAllocation));
    assert_eq!(s.charges[owner.index()], original_charge);
}

// BUD-06
#[kani::proof]
fn harness_engine_sampling_preserves_owned_charges() {
    let s = any_budget_state();
    kani::assume(safety(&s));
    let amount: u32 = kani::any();
    let next = step(&s, Action::SampleEngineCache(amount));
    assert_eq!(next.charges, s.charges);
    assert_eq!(next.reserved, s.reserved);
}

// BUD-03
#[kani::proof]
fn harness_ingress_refusal_never_invalidates_consensus() {
    let s = any_budget_state();
    kani::assume(safety(&s));
    let req: u32 = kani::any();
    kani::assume(req > 0 && req <= 4);
    kani::assume(s.total_committed() + u64::from(req) > u64::from(s.total_budget));
    let mut s_mut = s.clone();
    let res = s_mut.reserve_ingress(req);
    assert_eq!(res, Err(BudgetError::BudgetExhausted));
    let s_next = step(&s, Action::ReserveIngress(req));
    assert!(s_next.block_refused);
    assert!(!s_next.consensus_invalid);
}

// BUD-05
#[kani::proof]
fn harness_foreground_capacity_preserved() {
    let mut s = any_budget_state();
    kani::assume(safety(&s));
    let owner = any_bg_owner();
    let amt: u32 = kani::any();
    kani::assume(amt <= 2);
    let _ = s.reserve(owner, amt);
    assert!(
        s.background_committed() <= u64::from(s.total_budget.saturating_sub(s.foreground_reserve))
    );
}

// BUD-06
#[kani::proof]
fn harness_mdbx_activation_preserves_owned_engine_receipts() {
    let s = any_budget_state();
    kani::assume(safety(&s));
    let mut next = step(&s, Action::SetMdbx(true));
    assert!(next.is_mdbx);
    assert_eq!(next.engine_cache_sample, 0);
    assert_eq!(next.charges, s.charges);
    assert_eq!(next.reserved, s.reserved);
    assert_eq!(
        next.reserve(AllocationOwner::EngineCache, 1),
        Err(BudgetError::EngineCacheUnsupported),
    );
}

// BUD-06
#[kani::proof]
#[kani::should_panic]
fn harness_negative_control_mdbx_engine_cache_reporting() {
    let s = any_budget_state();
    kani::assume(s.is_mdbx);
    kani::assume(safety(&s));
    let amt: u32 = kani::any();
    kani::assume(amt > 0 && amt <= 2);
    let s_next = step_mutant_mdbx_engine_cache(&s, Action::SampleEngineCache(amt));
    assert_eq!(s_next.engine_cache_sample, 0);
}

// BUD-01, BUD-02, BUD-05, BUD-07
#[kani::proof]
fn harness_receive_transfer_conserves_total_and_preserves_refused_source() {
    let s = any_budget_state();
    kani::assume(safety(&s));
    let bytes: u32 = kani::any();
    kani::assume(bytes > 0 && bytes <= 4);
    let image = AllocationOwner::StagedImages.index();
    let receive = AllocationOwner::PeerReceive.index();
    let fits = bytes <= s.charges[receive]
        && s.charged_at(image) + u64::from(s.reserved[image]) + u64::from(bytes)
            <= u64::from(s.ingress_cap);
    let next = step(&s, Action::TransferReceiveToImage(bytes));
    assert_eq!(next.total_committed(), s.total_committed());
    assert_eq!(next.reserved, s.reserved);
    if fits {
        assert_eq!(next.charges[receive], s.charges[receive] - bytes);
        assert_eq!(next.charges[image], s.charges[image] + bytes);
    } else {
        assert_eq!(next.charges, s.charges);
    }
}

// BUD-03
#[kani::proof]
#[kani::should_panic]
fn harness_negative_control_ingress_refusal_invalidation() {
    let s = any_budget_state();
    kani::assume(safety(&s));
    let req: u32 = kani::any();
    kani::assume(req > 0 && req <= 4);
    kani::assume(s.total_committed() + u64::from(req) > u64::from(s.total_budget));
    let s_next = step_mutant_ingress_invalidation(&s, Action::ReserveIngress(req));
    assert!(!s_next.consensus_invalid);
}

// BUD-05
#[kani::proof]
fn harness_receive_partition_preserves_total_and_ingress_headroom() {
    let staged: u32 = kani::any();
    let foreground: u32 = kani::any();
    let ceiling: u32 = kani::any();
    let (receive, image, ingress) = super::ingress_partition(staged, foreground, ceiling);
    assert_eq!(u64::from(receive) + u64::from(image), u64::from(staged));
    assert!(receive <= staged / 8);
    assert!(receive <= ceiling);
    assert!(ingress >= receive);
    assert!(ingress <= image);
    assert!(image - ingress <= foreground);
}
