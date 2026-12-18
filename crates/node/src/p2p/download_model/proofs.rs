use super::{Direction, Download, Entry, Params, PeerId, Service, Slot, admits};

const TINY: Params = Params {
    credit: 6,
    max_wire: 3,
    estimate: 1,
    horizon: 2,
    compact_window: 0,
    depth: 2,
    single_peer_depth: 2,
    penalised_depth: 1,
    max_hedges: 2,
    stall_ms: 2,
    stall_max_ms: 8,
    idle_ms: 3,
    memo_ms: 10,
    strike_ms: 10,
    apply_bound_ms: 4,
    block_spacing_ms: 20,
    backstop_cap_ms: 40,
    receive_floor: 1,
    receive_shared: 2,
    receive_share_cap: 1,
    receive_hold_ms: 2,
};

const TIP: u32 = 2;
const PEER: PeerId = PeerId(0);

fn any_height() -> u32 {
    let height: u32 = kani::any();
    kani::assume(height < TIP);
    height
}

fn any_len() -> u64 {
    let len: u64 = kani::any();
    kani::assume((1..=TINY.max_wire).contains(&len));
    len
}

fn any_slot(height: u32, front: u32) -> Slot {
    if height < front {
        return Slot::HandedOff;
    }
    match kani::any::<u8>() % 3 {
        0 => Slot::Wanted,
        1 => {
            let reserved: u64 = kani::any();
            kani::assume(reserved <= TINY.max_wire);
            Slot::InFlight { reserved }
        }
        _ => Slot::Received {
            len: any_len(),
            from: PEER,
        },
    }
}

fn any_download(requested: u32) -> Download {
    let mut dl = Download::new(TINY, TIP);
    dl.connect(Direction::Outbound, Service::Network, TIP);
    let front: u32 = kani::any();
    kani::assume(front <= TIP);
    dl.front = front;
    for height in 0..TIP {
        let slot = any_slot(height, front);
        if let Some(state) = dl.state_mut(height) {
            state.slot = slot;
            state.handed = u8::from(height < front);
            state.skips = u8::from(kani::any::<bool>());
        }
    }
    let live = matches!(dl.slot_of(requested), Slot::InFlight { .. });
    dl.peers[PEER.0].queue = vec![Entry {
        height: requested,
        sent_ms: 0,
        live,
    }];
    dl
}

fn lent_admission(len: u64, reserved: u64, free: u64) -> bool {
    len.saturating_sub(reserved) <= free.saturating_add(1)
}

fn check_admission(rule: fn(u64, u64, u64) -> bool) {
    let limit: u64 = kani::any();
    let used: u64 = kani::any();
    let reserved: u64 = kani::any();
    let len: u64 = kani::any();
    kani::assume(used <= limit && reserved <= used);
    if rule(len, reserved, limit - used) {
        assert!(u128::from(used - reserved) + u128::from(len) <= u128::from(limit));
    }
}

#[kani::proof]
fn admission_helper_never_lends_the_head_pool() {
    check_admission(|len, reserved, free| admits(false, len, reserved, free));
}

#[kani::proof]
#[kani::should_panic]
fn admission_check_rejects_a_rule_that_lends_one_byte() {
    check_admission(lent_admission);
}

fn take_then_check(skip_front: bool) {
    let mut dl = any_download(any_height());
    let count: u32 = kani::any();
    kani::assume(count <= TIP);
    let front = dl.front;
    let offer = dl.offer();
    assert_eq!(offer.start, front);
    let offered = offer.end - offer.start;
    let taken = dl.take(count).is_ok();
    assert_eq!(taken, count <= offered);
    let advanced = if taken { count } else { 0 };
    assert_eq!(dl.front, front + advanced);
    kani::cover!(taken && count == 0);
    kani::cover!(taken && count == 1);
    kani::cover!(taken && count == TIP);
    kani::cover!(!taken);
    if skip_front && taken && count >= 1 {
        dl.front -= 1;
    }
    assert!(dl.check_handoff().is_ok(), "handoff must track the front");
}

#[kani::proof]
#[kani::unwind(3)]
fn take_hands_off_each_height_once_in_order() {
    take_then_check(false);
}

#[kani::proof]
#[kani::unwind(3)]
#[kani::should_panic]
fn handoff_check_rejects_a_front_that_lags_the_handoff() {
    take_then_check(true);
}
