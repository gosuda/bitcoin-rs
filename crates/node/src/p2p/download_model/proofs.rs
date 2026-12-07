use super::{
    Direction, Download, Entry, Flavor, Params, PeerId, Service, Slot, admits, reservation,
};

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
    dl.peers[PEER.0].queue.push(Entry {
        height: requested,
        sent_ms: 0,
        live,
    });
    dl
}

#[kani::proof]
#[kani::unwind(3)]
fn take_hands_off_each_height_once_in_order() {
    let mut dl = any_download(any_height());
    let count: u32 = kani::any();
    kani::assume(count <= TIP);
    let _ = dl.take(count);
    assert!(dl.check_handoff().is_ok());
}

#[kani::proof]
fn admission_never_lends_the_head_pool() {
    let limit: u64 = kani::any();
    let used: u64 = kani::any();
    let reserved: u64 = kani::any();
    let len: u64 = kani::any();
    kani::assume(used <= limit && reserved <= used);
    if admits(false, len, reserved, limit - used) {
        assert!(used - reserved + len <= limit);
    }
}

#[kani::proof]
fn learned_size_is_reserved_and_never_skipped_again() {
    let len: u64 = kani::any();
    let estimate: u64 = kani::any();
    let free: u64 = kani::any();
    let flavor = if kani::any() {
        Flavor::Witness
    } else {
        Flavor::Compact
    };
    let reserved = reservation(flavor, Some(len), estimate);
    assert_eq!(reserved, len);
    assert!(admits(false, len, reserved, free));
}
