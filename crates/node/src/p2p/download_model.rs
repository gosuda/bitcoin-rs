#[cfg(kani)]
mod proofs;

use core::cmp::Ordering;
use core::ops::Range;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PeerId(pub(crate) usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    Outbound,
    Inbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Service {
    Network,
    Limited,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flavor {
    Witness,
    Compact,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Params {
    pub(crate) credit: u64,
    pub(crate) max_wire: u64,
    pub(crate) estimate: u64,
    pub(crate) horizon: u32,
    pub(crate) compact_window: u32,
    pub(crate) depth: usize,
    pub(crate) single_peer_depth: usize,
    pub(crate) penalised_depth: usize,
    pub(crate) max_hedges: u8,
    pub(crate) stall_ms: u64,
    pub(crate) stall_max_ms: u64,
    pub(crate) idle_ms: u64,
    pub(crate) memo_ms: u64,
    pub(crate) strike_ms: u64,
    pub(crate) apply_bound_ms: u64,
    pub(crate) block_spacing_ms: u64,
    pub(crate) backstop_cap_ms: u64,
    pub(crate) receive_floor: u64,
    pub(crate) receive_shared: u64,
    pub(crate) receive_share_cap: u64,
    pub(crate) receive_hold_ms: u64,
}

impl Params {
    pub(crate) const fn design(credit: u64) -> Self {
        Self {
            credit,
            max_wire: 4_000_000,
            estimate: 1_000_000,
            horizon: 1024,
            compact_window: 5,
            depth: 16,
            single_peer_depth: 256,
            penalised_depth: 2,
            max_hedges: 2,
            stall_ms: 2_000,
            stall_max_ms: 64_000,
            idle_ms: 5_000,
            memo_ms: 60_000,
            strike_ms: 600_000,
            apply_bound_ms: 120_000,
            block_spacing_ms: 600_000,
            backstop_cap_ms: 1_200_000,
            receive_floor: 256 * 1024,
            receive_shared: 64 * 1024 * 1024,
            receive_share_cap: 8 * 1024 * 1024,
            receive_hold_ms: 5_000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    Wanted,
    InFlight { reserved: u64 },
    Received { len: u64, from: PeerId },
    HandedOff,
}

#[derive(Clone, Copy, Debug)]
struct HeightState {
    slot: Slot,
    size_memo: Option<u64>,
    skips: u8,
    handed: u8,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    height: u32,
    sent_ms: u64,
    live: bool,
}

#[derive(Clone, Debug)]
struct Peer {
    connected: bool,
    direction: Direction,
    service: Service,
    best: u32,
    /// Response-sequence order. Send age lives in `Entry.sent_ms`.
    queue: Vec<Entry>,
    no_body_ms: u64,
    silent_ms: u64,
    paused: bool,
    strike_until_ms: Option<u64>,
    done_bytes: u64,
    done_ms: u64,
    last_done_ms: u64,
    held: u64,
    held_stuck_ms: u64,
}

impl Peer {
    fn live(&self) -> impl Iterator<Item = &Entry> {
        self.queue.iter().filter(|entry| entry.live)
    }

    fn has_live(&self) -> bool {
        self.live().next().is_some()
    }

    fn holds(&self, height: u32) -> bool {
        self.live().any(|entry| entry.height == height)
    }

    fn released(&self, height: u32) -> bool {
        self.queue
            .iter()
            .any(|entry| !entry.live && entry.height == height)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    Staller,
    IdleHead,
    Backstop,
    ReceiveHold,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Request {
        peer: PeerId,
        height: u32,
        flavor: Flavor,
    },
    Disconnect {
        peer: PeerId,
        reason: Reason,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    Idle,
    Credit,
    Horizon,
    NoPeer,
    Halted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrameOutcome {
    Admitted,
    Skipped,
    Duplicate,
    Unmatched,
    Rejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ApplyOutcome {
    Permanent,
    BodyMutated,
    Operational,
    Fatal,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Counters {
    pub(crate) requests: u64,
    pub(crate) admitted: u64,
    pub(crate) skips: u64,
    pub(crate) duplicates: u64,
    pub(crate) unmatched: u64,
    pub(crate) hedges: u64,
    pub(crate) convictions: u64,
    pub(crate) idle_releases: u64,
    pub(crate) sequence_releases: u64,
    pub(crate) backstops: u64,
    pub(crate) receive_disconnects: u64,
    pub(crate) rejected: u64,
    pub(crate) not_found: u64,
    pub(crate) apply_side_stall_escalations: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ModelError {
    #[error("apply took {asked} bodies but {offered} were offered")]
    TakeBeyondOffer { asked: u32, offered: u32 },
    #[error("time moved backwards")]
    ClockBackwards,
    #[error("apply reported an outcome for height {0}, which is not the head")]
    OutcomeNotHead(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Violation {
    #[error("planner reservations {used} exceed the planner credit {limit}")]
    HeadPoolLent { used: u64, limit: u64 },
    #[error("charged bytes {used} exceed the credit {credit}")]
    MemoryExceeded { used: u64, credit: u64 },
    #[error("height {0} was handed off more than once")]
    HandedTwice(u32),
    #[error("height {0} breaks the handed-off prefix")]
    HandoffGap(u32),
    #[error("height {0} was skipped more than once")]
    RepeatSkip(u32),
    #[error("height {0} is in flight without a live request")]
    OrphanInFlight(u32),
}

#[derive(Clone, Copy, Debug)]
struct Memo {
    peer: PeerId,
    height: u32,
    expires_ms: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct Download {
    params: Params,
    now_ms: u64,
    front: u32,
    tip: u32,
    heights: Vec<HeightState>,
    peers: Vec<Peer>,
    memo: Vec<Memo>,
    stall_ms: u64,
    hedges: u8,
    head_sent_ms: Option<u64>,
    head_received_ms: Option<u64>,
    halted: bool,
    last_stop: Stop,
    counters: Counters,
}

fn admits(head: bool, len: u64, reserved: u64, free: u64) -> bool {
    head || len.saturating_sub(reserved) <= free
}

fn rate_cmp(a: (u64, u64), b: (u64, u64)) -> Ordering {
    let left = u128::from(a.0) * u128::from(b.1);
    let right = u128::from(b.0) * u128::from(a.1);
    left.cmp(&right)
}

impl Download {
    pub(crate) fn new(params: Params, tip: u32) -> Self {
        let empty = HeightState {
            slot: Slot::Wanted,
            size_memo: None,
            skips: 0,
            handed: 0,
        };
        Self {
            params,
            now_ms: 0,
            front: 0,
            tip,
            heights: (0..tip).map(|_| empty).collect(),
            peers: Vec::new(),
            memo: Vec::new(),
            stall_ms: params.stall_ms,
            hedges: 0,
            head_sent_ms: None,
            head_received_ms: None,
            halted: false,
            last_stop: Stop::Idle,
            counters: Counters::default(),
        }
    }

    pub(crate) const fn front(&self) -> u32 {
        self.front
    }

    pub(crate) const fn tip(&self) -> u32 {
        self.tip
    }

    pub(crate) const fn counters(&self) -> Counters {
        self.counters
    }

    pub(crate) const fn last_stop(&self) -> Stop {
        self.last_stop
    }

    pub(crate) const fn stall_ms(&self) -> u64 {
        self.stall_ms
    }

    pub(crate) const fn hedges(&self) -> u8 {
        self.hedges
    }

    pub(crate) fn slot(&self, height: u32) -> Option<Slot> {
        self.state(height).map(|state| state.slot)
    }

    pub(crate) fn skips(&self, height: u32) -> u8 {
        self.state(height).map_or(0, |state| state.skips)
    }

    pub(crate) fn connected(&self, peer: PeerId) -> bool {
        self.peers.get(peer.0).is_some_and(|state| state.connected)
    }

    pub(crate) fn memoed(&self, peer: PeerId, height: u32) -> bool {
        self.memo
            .iter()
            .any(|memo| memo.peer == peer && memo.height == height)
    }

    pub(crate) fn live_requests(&self, peer: PeerId) -> usize {
        self.peers
            .get(peer.0)
            .map_or(0, |state| state.live().count())
    }

    fn state(&self, height: u32) -> Option<&HeightState> {
        self.heights.get(usize::try_from(height).ok()?)
    }

    fn state_mut(&mut self, height: u32) -> Option<&mut HeightState> {
        self.heights.get_mut(usize::try_from(height).ok()?)
    }

    fn slot_of(&self, height: u32) -> Slot {
        self.slot(height).unwrap_or(Slot::HandedOff)
    }

    fn set_slot(&mut self, height: u32, slot: Slot) {
        if let Some(state) = self.state_mut(height) {
            state.slot = slot;
        }
    }

    fn window(&self) -> Range<u32> {
        self.front..self.tip.min(self.front.saturating_add(self.params.horizon))
    }

    pub(crate) fn planner_used(&self) -> u64 {
        self.window()
            .filter(|height| *height != self.front)
            .map(|height| match self.slot_of(height) {
                Slot::InFlight { reserved } => reserved,
                Slot::Received { len, .. } => len,
                Slot::Wanted | Slot::HandedOff => 0,
            })
            .sum()
    }

    fn planner_limit(&self) -> u64 {
        self.params.credit.saturating_sub(self.params.max_wire)
    }

    fn planner_free(&self) -> u64 {
        self.planner_limit().saturating_sub(self.planner_used())
    }

    pub(crate) fn head_used(&self) -> u64 {
        match self.slot_of(self.front) {
            Slot::InFlight { .. } => self.params.max_wire,
            Slot::Received { len, .. } => len,
            Slot::Wanted | Slot::HandedOff => 0,
        }
    }

    pub(crate) fn connect(&mut self, direction: Direction, service: Service, best: u32) -> PeerId {
        self.peers.push(Peer {
            connected: true,
            direction,
            service,
            best,
            queue: Vec::new(),
            no_body_ms: 0,
            silent_ms: 0,
            paused: false,
            strike_until_ms: None,
            done_bytes: 0,
            done_ms: 0,
            last_done_ms: self.now_ms,
            held: 0,
            held_stuck_ms: 0,
        });
        PeerId(self.peers.len() - 1)
    }

    pub(crate) fn peer_gone(&mut self, peer: PeerId) {
        self.drop_peer(peer);
    }

    pub(crate) fn pause(&mut self, peer: PeerId, paused: bool) {
        if let Some(state) = self.peers.get_mut(peer.0) {
            state.paused = paused;
        }
    }

    pub(crate) fn bytes(&mut self, peer: PeerId) {
        if let Some(state) = self.peers.get_mut(peer.0) {
            state.silent_ms = 0;
        }
    }

    fn drop_peer(&mut self, peer: PeerId) {
        let Some(state) = self.peers.get_mut(peer.0) else {
            return;
        };
        state.connected = false;
        state.held = 0;
        let heights: Vec<u32> = state.queue.drain(..).map(|entry| entry.height).collect();
        for height in heights {
            self.settle(height);
        }
    }

    fn disconnect(&mut self, peer: PeerId, reason: Reason, actions: &mut Vec<Action>) {
        self.drop_peer(peer);
        actions.push(Action::Disconnect { peer, reason });
    }

    fn settle(&mut self, height: u32) {
        if !matches!(self.slot_of(height), Slot::InFlight { .. }) {
            return;
        }
        let live = self
            .peers
            .iter()
            .any(|state| state.connected && state.holds(height));
        if !live {
            self.set_slot(height, Slot::Wanted);
            if height == self.front {
                self.head_sent_ms = None;
            }
        }
    }

    fn remember(&mut self, peer: PeerId, height: u32) {
        self.memo.push(Memo {
            peer,
            height,
            expires_ms: self.now_ms.saturating_add(self.params.memo_ms),
        });
    }

    fn strike(&mut self, peer: PeerId) {
        let until = self.now_ms.saturating_add(self.params.strike_ms);
        if let Some(state) = self.peers.get_mut(peer.0) {
            state.strike_until_ms = Some(until);
        }
    }

    fn ghost(&mut self, peer: PeerId, height: u32) {
        if let Some(state) = self.peers.get_mut(peer.0) {
            for entry in &mut state.queue {
                if entry.height == height {
                    entry.live = false;
                }
            }
        }
        self.settle(height);
    }

    fn take_entry(&mut self, peer: PeerId, height: u32) -> Option<(Entry, Vec<Entry>)> {
        let state = self.peers.get_mut(peer.0)?;
        if !state.connected {
            return None;
        }
        let index = state
            .queue
            .iter()
            .position(|entry| entry.height == height)?;
        let sent = state.queue[index].sent_ms;
        let drained: Vec<Entry> = state.queue.drain(..index).collect();
        let entry = state.queue.remove(0);
        let mut skipped = Vec::with_capacity(drained.len());
        let mut newer = Vec::new();
        for candidate in drained {
            if candidate.sent_ms > sent {
                newer.push(candidate);
            } else {
                skipped.push(candidate);
            }
        }
        state.queue.splice(..0, newer);
        Some((entry, skipped))
    }

    fn release_skipped(&mut self, peer: PeerId, skipped: Vec<Entry>) {
        for entry in skipped {
            if entry.live {
                self.counters.sequence_releases += 1;
                self.remember(peer, entry.height);
                self.settle(entry.height);
            }
        }
    }

    fn note_completion(&mut self, peer: PeerId, entry: Entry, len: u64) {
        let now = self.now_ms;
        if let Some(state) = self.peers.get_mut(peer.0) {
            let since = entry.sent_ms.max(state.last_done_ms);
            state.done_ms = state
                .done_ms
                .saturating_add(now.saturating_sub(since).max(1));
            state.done_bytes = state.done_bytes.saturating_add(len);
            state.last_done_ms = now;
            state.no_body_ms = 0;
            state.silent_ms = 0;
        }
    }

    pub(crate) fn frame(&mut self, peer: PeerId, height: Option<u32>, len: u64) -> FrameOutcome {
        self.bytes(peer);
        let matched = height.and_then(|height| self.take_entry(peer, height));
        let Some((entry, skipped)) = matched else {
            self.counters.unmatched += 1;
            return FrameOutcome::Unmatched;
        };
        self.release_skipped(peer, skipped);
        self.note_completion(peer, entry, len);
        let height = entry.height;
        let slot = self.slot_of(height);
        let Slot::InFlight { reserved } = slot else {
            return if matches!(slot, Slot::Received { .. } | Slot::HandedOff) {
                self.counters.duplicates += 1;
                FrameOutcome::Duplicate
            } else {
                self.counters.unmatched += 1;
                FrameOutcome::Unmatched
            };
        };
        if !entry.live {
            self.counters.unmatched += 1;
            return FrameOutcome::Unmatched;
        }
        if len > self.params.max_wire {
            self.reject(peer, height);
            return FrameOutcome::Rejected;
        }
        let head = height == self.front;
        if admits(head, len, reserved, self.planner_free()) {
            self.set_slot(height, Slot::Received { len, from: peer });
            for other in 0..self.peers.len() {
                self.ghost(PeerId(other), height);
            }
            if head && !self.halted {
                self.head_received_ms = Some(self.now_ms);
            }
            self.counters.admitted += 1;
            return FrameOutcome::Admitted;
        }
        if let Some(state) = self.state_mut(height) {
            state.size_memo = Some(len);
            state.skips = state.skips.saturating_add(1);
        }
        self.counters.skips += 1;
        self.settle(height);
        FrameOutcome::Skipped
    }

    pub(crate) fn not_found(&mut self, peer: PeerId, height: u32) {
        if let Some((_, skipped)) = self.take_entry(peer, height) {
            self.release_skipped(peer, skipped);
            self.counters.not_found += 1;
            self.remember(peer, height);
            self.settle(height);
        }
    }

    pub(crate) fn mutated(&mut self, peer: PeerId, height: u32) {
        if let Some((_, skipped)) = self.take_entry(peer, height) {
            self.release_skipped(peer, skipped);
            self.reject(peer, height);
        }
    }

    fn reject(&mut self, peer: PeerId, height: u32) {
        self.counters.rejected += 1;
        self.remember(peer, height);
        self.strike(peer);
        self.settle(height);
    }

    pub(crate) fn offer(&self) -> Range<u32> {
        let mut end = self.front;
        while end < self.tip && matches!(self.slot_of(end), Slot::Received { .. }) {
            end += 1;
        }
        self.front..end
    }

    pub(crate) fn take(&mut self, count: u32) -> Result<Range<u32>, ModelError> {
        let offered = self.offer();
        let available = offered.end - offered.start;
        if count > available {
            return Err(ModelError::TakeBeyondOffer {
                asked: count,
                offered: available,
            });
        }
        for _ in 0..count {
            let height = self.front;
            if let Some(state) = self.state_mut(height) {
                state.slot = Slot::HandedOff;
                state.handed = state.handed.saturating_add(1);
            }
            self.front += 1;
            self.advance_head();
        }
        Ok(self.offer())
    }

    fn advance_head(&mut self) {
        self.stall_ms = (self.stall_ms.saturating_mul(85) / 100).max(self.params.stall_ms);
        self.hedges = 0;
        let front = self.front;
        self.memo.retain(|memo| memo.height >= front);
        self.head_sent_ms = self
            .peers
            .iter()
            .filter(|state| state.connected)
            .flat_map(|state| state.live())
            .filter(|entry| entry.height == front)
            .map(|entry| entry.sent_ms)
            .max();
        self.head_received_ms =
            matches!(self.slot_of(front), Slot::Received { .. }).then_some(self.now_ms);
    }

    pub(crate) fn outcome(
        &mut self,
        height: u32,
        outcome: ApplyOutcome,
    ) -> Result<Vec<Action>, ModelError> {
        if height != self.front {
            return Err(ModelError::OutcomeNotHead(height));
        }
        let mut actions = Vec::new();
        let source = match self.slot_of(height) {
            Slot::Received { from, .. } => Some(from),
            Slot::Wanted | Slot::InFlight { .. } | Slot::HandedOff => None,
        };
        match outcome {
            ApplyOutcome::Permanent => {
                let rejected_tip = self.tip;
                self.tip = height;
                for purged in height + 1..rejected_tip {
                    for state in &mut self.peers {
                        state.queue.retain(|entry| entry.height != purged);
                    }
                    if self.slot_of(purged) != Slot::HandedOff {
                        self.set_slot(purged, Slot::Wanted);
                    }
                }
                self.set_slot(height, Slot::Wanted);
                self.head_received_ms = None;
                if let Some(peer) = source {
                    self.disconnect(peer, Reason::Invalid, &mut actions);
                }
            }
            ApplyOutcome::BodyMutated => {
                self.set_slot(height, Slot::Wanted);
                self.head_received_ms = None;
                if let Some(peer) = source {
                    self.remember(peer, height);
                    self.strike(peer);
                }
            }
            ApplyOutcome::Operational => {
                if source.is_some() {
                    self.head_received_ms = Some(self.now_ms);
                }
            }
            ApplyOutcome::Fatal => {
                self.halted = true;
                self.head_received_ms = None;
            }
        }
        Ok(actions)
    }

    pub(crate) fn control(&self, peer: PeerId, len: u64) -> bool {
        self.peers
            .get(peer.0)
            .is_some_and(|state| state.connected && len <= self.params.receive_floor)
    }

    pub(crate) fn receive_partial(&mut self, peer: PeerId, held: u64) -> bool {
        let floor = self.params.receive_floor;
        let others: u64 = self
            .peers
            .iter()
            .enumerate()
            .filter(|(index, state)| *index != peer.0 && state.connected)
            .map(|(_, state)| state.held.saturating_sub(floor))
            .sum();
        let shared_free = self.params.receive_shared.saturating_sub(others);
        let allowed = floor.saturating_add(self.params.receive_share_cap.min(shared_free));
        let Some(state) = self.peers.get_mut(peer.0) else {
            return false;
        };
        if !state.connected || held > allowed {
            return false;
        }
        if held != state.held {
            state.held_stuck_ms = 0;
        }
        state.held = held;
        true
    }

    pub(crate) fn receive_done(&mut self, peer: PeerId) {
        if let Some(state) = self.peers.get_mut(peer.0) {
            state.held = 0;
            state.held_stuck_ms = 0;
        }
    }

    pub(crate) fn tick(&mut self, now_ms: u64) -> Result<Vec<Action>, ModelError> {
        let elapsed = now_ms
            .checked_sub(self.now_ms)
            .ok_or(ModelError::ClockBackwards)?;
        self.now_ms = now_ms;
        let floor = self.params.receive_floor;
        for state in self.peers.iter_mut().filter(|state| state.connected) {
            if state.held > floor {
                state.held_stuck_ms = state.held_stuck_ms.saturating_add(elapsed);
            }
            if !state.paused && state.has_live() {
                state.no_body_ms = state.no_body_ms.saturating_add(elapsed);
                state.silent_ms = state.silent_ms.saturating_add(elapsed);
            }
        }
        let front = self.front;
        self.memo
            .retain(|memo| memo.expires_ms > now_ms && memo.height >= front);
        let mut actions = Vec::new();
        self.receive_rescue(&mut actions);
        self.backstop(&mut actions);
        self.apply_bound();
        self.idle_release(&mut actions);
        let stop = self.plan(&mut actions);
        self.last_stop = if self.rescue(stop, &mut actions) {
            self.plan(&mut actions)
        } else {
            stop
        };
        Ok(actions)
    }

    fn receive_rescue(&mut self, actions: &mut Vec<Action>) {
        let floor = self.params.receive_floor;
        let hold = self.params.receive_hold_ms;
        let holders: Vec<PeerId> = self
            .peers
            .iter()
            .enumerate()
            .filter(|(_, state)| {
                state.connected && state.held > floor && state.held_stuck_ms >= hold
            })
            .map(|(index, _)| PeerId(index))
            .collect();
        for peer in holders {
            self.counters.receive_disconnects += 1;
            self.disconnect(peer, Reason::ReceiveHold, actions);
        }
    }

    fn backstop_ms(&self, others: u64) -> u64 {
        let scaled = self
            .params
            .block_spacing_ms
            .saturating_mul(others.saturating_add(2))
            / 2;
        scaled.min(self.params.backstop_cap_ms)
    }

    pub(crate) fn backstop_for(&self, peer: PeerId) -> Option<u64> {
        let state = self.peers.get(peer.0)?;
        if !state.connected || !state.has_live() {
            return None;
        }
        let others = self
            .peers
            .iter()
            .enumerate()
            .filter(|(index, other)| *index != peer.0 && other.connected && other.has_live())
            .count();
        Some(self.backstop_ms(u64::try_from(others).unwrap_or(u64::MAX)))
    }

    fn backstop(&mut self, actions: &mut Vec<Action>) {
        let now = self.now_ms;
        let expired: Vec<PeerId> = (0..self.peers.len())
            .map(PeerId)
            .filter(|peer| {
                let oldest = self.peers[peer.0].live().map(|entry| entry.sent_ms).min();
                match (oldest, self.backstop_for(*peer)) {
                    (Some(sent), Some(limit)) => now.saturating_sub(sent) >= limit,
                    _ => false,
                }
            })
            .collect();
        for peer in expired {
            self.counters.backstops += 1;
            self.disconnect(peer, Reason::Backstop, actions);
        }
    }

    fn apply_bound(&mut self) {
        if self.halted {
            return;
        }
        let Some(received) = self.head_received_ms else {
            return;
        };
        let Slot::Received { len, .. } = self.slot_of(self.front) else {
            return;
        };
        if self.now_ms.saturating_sub(received) < self.params.apply_bound_ms {
            return;
        }
        let front = self.front;
        if let Some(state) = self.state_mut(front) {
            state.slot = Slot::Wanted;
            state.size_memo = Some(len);
        }
        self.head_received_ms = None;
        self.head_sent_ms = None;
        self.counters.apply_side_stall_escalations += 1;
    }

    fn idle_release(&mut self, actions: &mut Vec<Action>) {
        for index in 0..self.peers.len() {
            let peer = PeerId(index);
            let state = &self.peers[index];
            if !state.connected || state.paused || state.silent_ms < self.params.idle_ms {
                continue;
            }
            let Some(height) = state
                .live()
                .min_by_key(|entry| entry.sent_ms)
                .map(|entry| entry.height)
            else {
                continue;
            };
            self.remember(peer, height);
            if height == self.front && matches!(self.slot_of(height), Slot::InFlight { .. }) {
                self.convict(peer, Reason::IdleHead, actions);
                continue;
            }
            self.counters.idle_releases += 1;
            self.strike(peer);
            self.peers[index].silent_ms = 0;
            self.ghost(peer, height);
        }
    }

    fn convict(&mut self, peer: PeerId, reason: Reason, actions: &mut Vec<Action>) {
        self.counters.convictions += 1;
        self.stall_ms = self
            .stall_ms
            .saturating_mul(2)
            .min(self.params.stall_max_ms);
        self.disconnect(peer, reason, actions);
    }

    fn serves(&self, peer: PeerId, height: u32) -> bool {
        let state = &self.peers[peer.0];
        state.connected && state.service == Service::Network && height < state.best
    }

    fn depth(&self, peer: PeerId, height: u32) -> usize {
        let state = &self.peers[peer.0];
        if state
            .strike_until_ms
            .is_some_and(|until| until > self.now_ms)
        {
            return self.params.penalised_depth;
        }
        let serving = (0..self.peers.len())
            .filter(|index| {
                let other = &self.peers[*index];
                other.connected && other.service == Service::Network && height < other.best
            })
            .count();
        if serving == 1 {
            self.params.single_peer_depth
        } else {
            self.params.depth
        }
    }

    fn spare(&self, peer: PeerId, height: u32) -> bool {
        self.occupied(peer) < self.depth(peer, height)
    }

    fn occupied(&self, peer: PeerId) -> usize {
        let state = &self.peers[peer.0];
        state.live().count()
            + state
                .queue
                .iter()
                .filter(|entry| !entry.live && self.memoed(peer, entry.height))
                .count()
    }

    fn pinned(&self, peer: PeerId, height: u32) -> bool {
        let state = &self.peers[peer.0];
        state.holds(height) || (state.released(height) && self.memoed(peer, height))
    }

    fn eligible(&self, peer: PeerId, height: u32) -> bool {
        if !self.serves(peer, height) || !self.spare(peer, height) || self.pinned(peer, height) {
            return false;
        }
        if !self.memoed(peer, height) {
            return true;
        }
        (0..self.peers.len())
            .map(PeerId)
            .filter(|other| {
                self.serves(*other, height)
                    && self.spare(*other, height)
                    && !self.pinned(*other, height)
            })
            .all(|other| self.memoed(other, height))
    }

    fn rate(&self, peer: PeerId) -> Option<(u64, u64)> {
        let state = &self.peers[peer.0];
        (state.done_bytes > 0).then_some((state.done_bytes, state.done_ms.max(1)))
    }

    fn median_rate(&self) -> Option<(u64, u64)> {
        let mut rates: Vec<(u64, u64)> = (0..self.peers.len())
            .map(PeerId)
            .filter(|peer| self.peers[peer.0].connected)
            .filter_map(|peer| self.rate(peer))
            .collect();
        if rates.len() < 2 {
            return None;
        }
        rates.sort_by(|a, b| rate_cmp(*a, *b));
        rates.get(rates.len() / 2).copied()
    }

    fn rank_cmp(&self, a: PeerId, b: PeerId, median: Option<(u64, u64)>) -> Ordering {
        let by_rate = match median {
            Some(median) => {
                let ra = self.rate(a).unwrap_or(median);
                let rb = self.rate(b).unwrap_or(median);
                rate_cmp(rb, ra)
            }
            None => Ordering::Equal,
        };
        by_rate
            .then_with(|| {
                self.peers[a.0]
                    .queue
                    .len()
                    .cmp(&self.peers[b.0].queue.len())
            })
            .then_with(|| a.cmp(&b))
    }

    fn pick(&self, height: u32) -> Option<PeerId> {
        let mut candidates: Vec<PeerId> = (0..self.peers.len())
            .map(PeerId)
            .filter(|peer| self.eligible(*peer, height))
            .collect();
        let outbound = candidates
            .iter()
            .any(|peer| self.peers[peer.0].direction == Direction::Outbound);
        let busy = self
            .peers
            .iter()
            .any(|state| state.connected && state.has_live());
        if outbound && busy {
            candidates.retain(|peer| self.peers[peer.0].direction == Direction::Outbound);
        }
        let median = self.median_rate();
        candidates
            .into_iter()
            .min_by(|a, b| self.rank_cmp(*a, *b, median))
    }

    fn flavor(&self, height: u32) -> Flavor {
        if self.tip.saturating_sub(height) <= self.params.compact_window {
            Flavor::Compact
        } else {
            Flavor::Witness
        }
    }

    fn need(&self, height: u32, flavor: Flavor) -> u64 {
        let memo = self.state(height).and_then(|state| state.size_memo);
        match flavor {
            Flavor::Witness => memo.unwrap_or(self.params.estimate),
            Flavor::Compact => memo.unwrap_or(0),
        }
    }

    fn send(
        &mut self,
        peer: PeerId,
        height: u32,
        flavor: Flavor,
        reserved: u64,
        actions: &mut Vec<Action>,
    ) {
        let now = self.now_ms;
        let state = &mut self.peers[peer.0];
        if !state.has_live() {
            state.no_body_ms = 0;
            state.silent_ms = 0;
        }
        match state
            .queue
            .iter()
            .position(|entry| !entry.live && entry.height == height)
        {
            Some(index) => {
                state.queue[index] = Entry {
                    height,
                    sent_ms: now,
                    live: true,
                };
            }
            None => {
                state.queue.push(Entry {
                    height,
                    sent_ms: now,
                    live: true,
                });
            }
        }
        if self.slot_of(height) == Slot::Wanted {
            self.set_slot(height, Slot::InFlight { reserved });
        }
        if height == self.front {
            self.head_sent_ms = Some(now);
        }
        self.counters.requests += 1;
        actions.push(Action::Request {
            peer,
            height,
            flavor,
        });
    }

    fn plan(&mut self, actions: &mut Vec<Action>) -> Stop {
        if self.halted {
            return Stop::Halted;
        }
        let window = self.window();
        for height in window.clone() {
            if self.slot_of(height) != Slot::Wanted {
                continue;
            }
            let flavor = self.flavor(height);
            let reserved = if height == self.front {
                0
            } else {
                self.need(height, flavor)
            };
            if reserved > self.planner_free() {
                return Stop::Credit;
            }
            let Some(peer) = self.pick(height) else {
                return Stop::NoPeer;
            };
            self.send(peer, height, flavor, reserved, actions);
        }
        if window.end < self.tip {
            Stop::Horizon
        } else {
            Stop::Idle
        }
    }

    fn head_open(&self) -> bool {
        matches!(
            self.slot_of(self.front),
            Slot::Wanted | Slot::InFlight { .. }
        ) && self.front < self.tip
    }

    pub(crate) fn blocked(&self, stop: Stop) -> bool {
        self.head_open()
            && matches!(stop, Stop::Credit | Stop::Horizon)
            && (0..self.peers.len())
                .map(PeerId)
                .any(|peer| self.serves(peer, self.front) && self.spare(peer, self.front))
    }

    pub(crate) fn tail(&self) -> bool {
        self.front < self.tip
            && self.window().end == self.tip
            && self
                .window()
                .all(|height| self.slot_of(height) != Slot::Wanted)
    }

    fn head_owner(&self) -> Option<PeerId> {
        let front = self.front;
        (0..self.peers.len())
            .map(PeerId)
            .filter(|peer| self.peers[peer.0].connected)
            .filter_map(|peer| {
                self.peers[peer.0]
                    .live()
                    .find(|entry| entry.height == front)
                    .map(|entry| (entry.sent_ms, peer))
            })
            .min()
            .map(|(_, peer)| peer)
    }

    pub(crate) fn hedge_deadline_ms(&self) -> u64 {
        let size = self
            .state(self.front)
            .and_then(|state| state.size_memo)
            .unwrap_or(self.params.estimate);
        let by_rate = self.median_rate().map_or(0, |(bytes, ms)| {
            let scaled = u128::from(size) * 3 * u128::from(ms) / u128::from(bytes.max(1));
            u64::try_from(scaled).unwrap_or(u64::MAX)
        });
        self.stall_ms.max(by_rate)
    }

    fn rescue(&mut self, stop: Stop, actions: &mut Vec<Action>) -> bool {
        if self.halted {
            return false;
        }
        let blocked = self.blocked(stop);
        let tail = self.tail();
        let mut changed = false;
        if blocked && matches!(self.slot_of(self.front), Slot::InFlight { .. }) {
            if let Some(owner) = self.head_owner() {
                if self.peers[owner.0].no_body_ms >= self.stall_ms {
                    self.convict(owner, Reason::Staller, actions);
                    changed = true;
                }
            }
        }
        let in_flight = matches!(self.slot_of(self.front), Slot::InFlight { .. });
        let due = self
            .head_sent_ms
            .is_some_and(|sent| self.now_ms.saturating_sub(sent) >= self.hedge_deadline_ms());
        if (blocked || tail) && in_flight && due && self.hedges < self.params.max_hedges {
            let front = self.front;
            let alternate = (0..self.peers.len())
                .map(PeerId)
                .filter(|peer| self.eligible(*peer, front))
                .min_by(|a, b| {
                    self.peers[a.0]
                        .queue
                        .len()
                        .cmp(&self.peers[b.0].queue.len())
                        .then_with(|| a.cmp(b))
                });
            if let Some(peer) = alternate {
                let flavor = self.flavor(front);
                self.send(peer, front, flavor, 0, actions);
                self.hedges += 1;
                self.counters.hedges += 1;
                changed = true;
            }
        }
        changed
    }

    pub(crate) fn invariants(&self) -> Result<(), Violation> {
        self.check_credit()?;
        self.check_handoff()?;
        self.check_skips()?;
        self.check_in_flight()
    }

    pub(crate) fn check_credit(&self) -> Result<(), Violation> {
        let used = self.planner_used();
        let limit = self.planner_limit();
        if used > limit {
            return Err(Violation::HeadPoolLent { used, limit });
        }
        let charged = used.saturating_add(self.head_used());
        if charged > self.params.credit {
            return Err(Violation::MemoryExceeded {
                used: charged,
                credit: self.params.credit,
            });
        }
        Ok(())
    }

    fn indexed(&self) -> impl Iterator<Item = (u32, &HeightState)> {
        self.heights
            .iter()
            .enumerate()
            .map(|(index, state)| (u32::try_from(index).unwrap_or(u32::MAX), state))
    }

    pub(crate) fn check_handoff(&self) -> Result<(), Violation> {
        for (height, state) in self.indexed() {
            if state.handed > 1 {
                return Err(Violation::HandedTwice(height));
            }
            let below = height < self.front;
            if below != (state.handed == 1) || below != matches!(state.slot, Slot::HandedOff) {
                return Err(Violation::HandoffGap(height));
            }
        }
        Ok(())
    }

    pub(crate) fn check_skips(&self) -> Result<(), Violation> {
        match self.indexed().find(|(_, state)| state.skips > 1) {
            Some((height, _)) => Err(Violation::RepeatSkip(height)),
            None => Ok(()),
        }
    }

    pub(crate) fn check_in_flight(&self) -> Result<(), Violation> {
        for (height, state) in self.indexed() {
            if matches!(state.slot, Slot::InFlight { .. })
                && !self
                    .peers
                    .iter()
                    .any(|peer| peer.connected && peer.holds(height))
            {
                return Err(Violation::OrphanInFlight(height));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Action, ApplyOutcome, Direction, Download, Flavor, FrameOutcome, ModelError, Params,
        PeerId, Reason, Service, Slot, Stop, Violation,
    };

    #[derive(Debug, thiserror::Error)]
    enum SimError {
        #[error(transparent)]
        Model(#[from] ModelError),
        #[error("invariant broken at {at_ms} ms")]
        Invariant {
            at_ms: u64,
            #[source]
            source: Violation,
        },
        #[error("good peer {peer:?} could not send a control frame at {at_ms} ms")]
        ControlRefused { peer: PeerId, at_ms: u64 },
        #[error("an unmatched frame changed planner credit at {0} ms")]
        UnmatchedCharged(u64),
        #[error("the head did not reach the tip by {0} ms")]
        Timeout(u64),
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Behavior {
        Fast,
        Slow,
        Dead,
        Trickle,
        OutOfOrder,
        Mutator,
        FalseNotFound,
        Overclaimer { real: u32 },
        Duplicator,
        MidFrameDrop,
        CoreSilentSkip { skip: u32 },
        CompactDeep,
        SlowlorisR,
        UnsolicitedFlood,
    }

    impl Behavior {
        const fn good(self) -> bool {
            matches!(self, Self::Fast | Self::Slow | Self::CompactDeep)
        }

        const fn inbound(self) -> bool {
            matches!(self, Self::SlowlorisR | Self::UnsolicitedFlood)
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ApplyMode {
        Prompt,
        NeverTakes,
    }

    struct SimPeer {
        behavior: Behavior,
        pending: Vec<u32>,
        next_ms: u64,
        gone: bool,
        held: u64,
    }

    const STEP_MS: u64 = 100;
    const FAST_MS: u64 = 100;
    const SLOW_MS: u64 = 6_000;
    const MIB: u64 = 1024 * 1024;
    const UNSOLICITED: u64 = 4_000_000;

    struct Sim {
        dl: Download,
        peers: Vec<SimPeer>,
        sizes: Vec<u64>,
        now: u64,
        apply: ApplyMode,
        served: u64,
        log: Vec<(u64, Action)>,
        saw_credit_stop: bool,
    }

    impl Sim {
        fn new(params: Params, sizes: Vec<u64>) -> Self {
            let tip = u32::try_from(sizes.len()).unwrap_or(u32::MAX);
            Self {
                dl: Download::new(params, tip),
                peers: Vec::new(),
                sizes,
                now: 0,
                apply: ApplyMode::Prompt,
                served: 0,
                log: Vec::new(),
                saw_credit_stop: false,
            }
        }

        fn add(&mut self, behavior: Behavior) -> PeerId {
            let direction = if behavior.inbound() {
                Direction::Inbound
            } else {
                Direction::Outbound
            };
            let peer = self.dl.connect(direction, Service::Network, self.dl.tip());
            self.peers.push(SimPeer {
                behavior,
                pending: Vec::new(),
                next_ms: 0,
                gone: false,
                held: 0,
            });
            peer
        }

        fn size(&self, height: u32) -> u64 {
            usize::try_from(height)
                .ok()
                .and_then(|index| self.sizes.get(index).copied())
                .unwrap_or(1)
        }

        fn serve(&mut self, index: usize, height: u32) -> FrameOutcome {
            self.served += 1;
            let len = self.size(height);
            self.dl.frame(PeerId(index), Some(height), len)
        }

        fn paced(&mut self, index: usize, period: u64) -> Option<u32> {
            let peer = &mut self.peers[index];
            if peer.pending.is_empty() || self.now < peer.next_ms {
                return None;
            }
            peer.next_ms = self.now + period;
            Some(peer.pending.remove(0))
        }

        fn act(&mut self, index: usize) -> Result<(), SimError> {
            if self.peers[index].gone {
                return Ok(());
            }
            let id = PeerId(index);
            match self.peers[index].behavior {
                Behavior::Fast
                | Behavior::CompactDeep
                | Behavior::UnsolicitedFlood
                | Behavior::SlowlorisR
                    if !self.peers[index].pending.is_empty() =>
                {
                    if let Some(height) = self.paced(index, FAST_MS) {
                        self.serve(index, height);
                    }
                }
                Behavior::Fast | Behavior::CompactDeep => {
                    if let Some(height) = self.paced(index, FAST_MS) {
                        self.serve(index, height);
                    }
                }
                Behavior::Slow => {
                    if let Some(height) = self.paced(index, SLOW_MS) {
                        self.serve(index, height);
                    }
                }
                Behavior::Dead => {}
                Behavior::Trickle => {
                    if !self.peers[index].pending.is_empty() {
                        self.dl.bytes(id);
                    }
                }
                Behavior::OutOfOrder => {
                    let peer = &mut self.peers[index];
                    if self.now >= peer.next_ms {
                        if let Some(height) = peer.pending.pop() {
                            peer.next_ms = self.now + FAST_MS;
                            self.serve(index, height);
                        }
                    }
                }
                Behavior::Mutator => {
                    if let Some(height) = self.paced(index, FAST_MS) {
                        self.dl.mutated(id, height);
                    }
                }
                Behavior::FalseNotFound => {
                    let pending = core::mem::take(&mut self.peers[index].pending);
                    for height in pending {
                        self.dl.not_found(id, height);
                    }
                }
                Behavior::Overclaimer { real } => {
                    if let Some(height) = self.paced(index, FAST_MS) {
                        if height < real {
                            self.serve(index, height);
                        }
                    }
                }
                Behavior::Duplicator => {
                    if let Some(height) = self.paced(index, FAST_MS) {
                        self.serve(index, height);
                        self.serve(index, height);
                    }
                }
                Behavior::MidFrameDrop => {
                    if !self.peers[index].pending.is_empty() {
                        self.dl.bytes(id);
                        self.dl.peer_gone(id);
                        self.peers[index].gone = true;
                    }
                }
                Behavior::CoreSilentSkip { skip } => {
                    if let Some(height) = self.paced(index, FAST_MS) {
                        if height != skip {
                            self.serve(index, height);
                        }
                    }
                }
                Behavior::SlowlorisR => {
                    let next = self.peers[index].held + MIB;
                    if self.dl.receive_partial(id, next) {
                        self.peers[index].held = next;
                    }
                }
                Behavior::UnsolicitedFlood => {
                    if self.now >= self.peers[index].next_ms {
                        self.peers[index].next_ms = self.now + 1_000;
                        let before = self.dl.planner_used();
                        let front = self.dl.front();
                        let unasked =
                            (!self.peers[index].pending.contains(&front)).then_some(front);
                        if self.dl.receive_partial(id, UNSOLICITED) {
                            let outcome = self.dl.frame(id, unasked, UNSOLICITED);
                            self.dl.receive_done(id);
                            if outcome != FrameOutcome::Unmatched
                                || self.dl.planner_used() != before
                            {
                                return Err(SimError::UnmatchedCharged(self.now));
                            }
                        }
                    }
                }
            }
            Ok(())
        }

        fn route(&mut self, actions: Vec<Action>) {
            for action in actions {
                self.log.push((self.now, action));
                match action {
                    Action::Request { peer, height, .. } => {
                        if let Some(state) = self.peers.get_mut(peer.0) {
                            state.pending.push(height);
                        }
                    }
                    Action::Disconnect { peer, .. } => {
                        if let Some(state) = self.peers.get_mut(peer.0) {
                            state.gone = true;
                            state.pending.clear();
                        }
                    }
                }
            }
        }

        fn step(&mut self) -> Result<(), SimError> {
            self.now += STEP_MS;
            for index in 0..self.peers.len() {
                self.act(index)?;
            }
            if self.apply == ApplyMode::Prompt {
                let offered = self.dl.offer();
                self.dl.take(offered.end - offered.start)?;
            }
            for (index, peer) in self.peers.iter().enumerate() {
                if peer.behavior.good() && !peer.gone && !self.dl.control(PeerId(index), 1024) {
                    return Err(SimError::ControlRefused {
                        peer: PeerId(index),
                        at_ms: self.now,
                    });
                }
            }
            let actions = self.dl.tick(self.now)?;
            self.saw_credit_stop |= self.dl.last_stop() == Stop::Credit;
            self.route(actions);
            self.dl.invariants().map_err(|source| SimError::Invariant {
                at_ms: self.now,
                source,
            })
        }

        fn start(&mut self) -> Result<(), SimError> {
            let actions = self.dl.tick(self.now)?;
            self.route(actions);
            Ok(())
        }

        fn run_to_tip(&mut self, limit_ms: u64) -> Result<u64, SimError> {
            self.start()?;
            while self.dl.front() < self.dl.tip() {
                if self.now >= limit_ms {
                    return Err(SimError::Timeout(self.now));
                }
                self.step()?;
            }
            Ok(self.now)
        }

        fn run_for(&mut self, ms: u64) -> Result<(), SimError> {
            let end = self.now + ms;
            while self.now < end {
                self.step()?;
            }
            Ok(())
        }

        fn disconnected(&self, peer: PeerId) -> Option<(u64, Reason)> {
            self.log.iter().find_map(|(at, action)| match action {
                Action::Disconnect { peer: gone, reason } if *gone == peer => Some((*at, *reason)),
                _ => None,
            })
        }
    }

    fn blocks(count: u32, len: u64) -> Vec<u64> {
        (0..count).map(|_| len).collect()
    }

    fn model(params: Params, tip: u32, peers: usize) -> (Download, Vec<PeerId>) {
        let mut dl = Download::new(params, tip);
        let ids = (0..peers)
            .map(|_| dl.connect(Direction::Outbound, Service::Network, tip))
            .collect();
        (dl, ids)
    }

    fn asked_of(actions: &[Action], peer: PeerId) -> Vec<u32> {
        actions
            .iter()
            .filter_map(|action| match action {
                Action::Request {
                    peer: to, height, ..
                } if *to == peer => Some(*height),
                _ => None,
            })
            .collect()
    }

    fn requested(actions: &[Action], peer: PeerId, height: u32) -> bool {
        actions.iter().any(|action| {
            matches!(action, Action::Request { peer: to, height: asked, .. } if *to == peer && *asked == height)
        })
    }

    fn disconnected(actions: &[Action], peer: PeerId, reason: Reason) -> bool {
        actions.contains(&Action::Disconnect { peer, reason })
    }

    #[test]
    fn in_order_peer_serves_each_block_exactly_once() -> Result<(), SimError> {
        let mut sim = Sim::new(Params::design(512 * MIB), blocks(370, 1_000_000));
        sim.add(Behavior::Fast);
        sim.run_to_tip(600_000)?;
        assert_eq!(sim.served, 370);
        assert_eq!(sim.dl.counters().requests, 370);
        assert_eq!(sim.dl.counters().duplicates, 0);
        Ok(())
    }

    #[test]
    fn owner_duplicate_after_an_alternate_staged_keeps_the_owner_sequence() -> Result<(), SimError>
    {
        let (mut dl, peers) = model(Params::design(512 * MIB), 2, 2);
        let (owner, alternate) = (peers[0], peers[1]);
        let first = dl.tick(0)?;
        assert!(requested(&first, owner, 0) && requested(&first, alternate, 1));
        dl.frame(alternate, Some(1), 1_000);
        let hedge = dl.tick(2_000)?;
        assert!(requested(&hedge, alternate, 0));
        assert_eq!(dl.frame(alternate, Some(0), 1_000), FrameOutcome::Admitted);
        assert_eq!(dl.frame(owner, Some(0), 1_000), FrameOutcome::Duplicate);
        assert_eq!(dl.counters().sequence_releases, 0);
        assert_eq!(dl.counters().unmatched, 0);
        assert!(dl.connected(owner));
        Ok(())
    }

    #[test]
    fn silent_peer_request_is_released_by_idle_proof_and_memoed_for_a_minute()
    -> Result<(), SimError> {
        let params = Params::design(512 * MIB);
        let (mut dl, peers) = model(params, 4, 3);
        let (silent, first, second) = (peers[0], peers[1], peers[2]);
        let start = dl.tick(0)?;
        assert!(requested(&start, silent, 0) && requested(&start, silent, 3));
        dl.frame(silent, Some(0), 1_000);
        dl.frame(first, Some(1), 1_000);
        dl.frame(second, Some(2), 1_000);
        let mut released_at = None;
        let mut now = 0;
        while now < params.idle_ms + 1_000 {
            now += 100;
            let actions = dl.tick(now)?;
            if dl.counters().idle_releases == 1 && released_at.is_none() {
                released_at = Some(now);
                assert!(requested(&actions, first, 3) || requested(&actions, second, 3));
            }
        }
        let released_at = released_at.ok_or(SimError::Timeout(now))?;
        assert!(released_at < dl.backstop_for(first).unwrap_or(params.block_spacing_ms));
        assert!(dl.connected(silent) && dl.memoed(silent, 3));
        dl.tick(released_at + 59_900)?;
        assert!(dl.memoed(silent, 3));
        dl.tick(released_at + 60_000)?;
        assert!(!dl.memoed(silent, 3));
        Ok(())
    }

    #[test]
    fn late_frame_for_a_released_request_does_not_credit_the_new_request() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 4, 2);
        let (slow, other) = (peers[0], peers[1]);
        dl.tick(0)?;
        dl.frame(slow, Some(0), 1_000);
        dl.frame(other, Some(1), 1_000);
        dl.frame(other, Some(3), 1_000);
        let mut now = 0;
        while dl.counters().idle_releases == 0 && now < 60_000 {
            now += 100;
            dl.tick(now)?;
        }
        assert_eq!(dl.counters().idle_releases, 1);
        assert_eq!(dl.live_requests(other), 1);
        assert_eq!(dl.frame(slow, Some(2), 1_000), FrameOutcome::Unmatched);
        assert!(matches!(dl.slot(2), Some(Slot::InFlight { .. })));
        assert_eq!(dl.frame(other, Some(2), 1_000), FrameOutcome::Admitted);
        Ok(())
    }

    #[test]
    fn hedge_race_ends_on_the_first_delivery_and_keeps_the_owner() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 1, 3);
        let (owner, liar, good) = (peers[0], peers[1], peers[2]);
        assert!(requested(&dl.tick(0)?, owner, 0));
        assert!(requested(&dl.tick(2_000)?, liar, 0));
        dl.not_found(liar, 0);
        assert!(requested(&dl.tick(4_000)?, good, 0));
        assert_eq!(dl.hedges(), 2);
        assert_eq!(dl.frame(good, Some(0), 1_000), FrameOutcome::Admitted);
        let later = dl.tick(10_000)?;
        assert!(
            !later
                .iter()
                .any(|action| matches!(action, Action::Disconnect { .. }))
        );
        assert!(dl.connected(owner));
        assert_eq!(dl.counters().hedges, 2);
        Ok(())
    }

    #[test]
    fn hedge_budget_is_two_and_resets_with_each_head() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 2, 4);
        dl.tick(0)?;
        dl.pause(peers[0], true);
        dl.frame(peers[1], Some(1), 1_000);
        dl.tick(2_000)?;
        dl.tick(4_000)?;
        assert_eq!(dl.hedges(), 2);
        dl.tick(6_000)?;
        assert_eq!(dl.counters().hedges, 2);
        assert!(peers.iter().any(|peer| dl.live_requests(*peer) == 0));
        dl.frame(peers[2], Some(0), 1_000);
        dl.take(2)?;
        assert_eq!(dl.hedges(), 0);
        assert_eq!(dl.counters().hedges, 2);
        Ok(())
    }

    fn horizon_blocked() -> (Download, PeerId, PeerId) {
        let mut params = Params::design(512 * MIB);
        params.horizon = 2;
        let (dl, peers) = model(params, 4, 2);
        (dl, peers[0], peers[1])
    }

    #[test]
    fn dead_head_owner_is_convicted_at_the_stall_timeout_while_blocked() -> Result<(), SimError> {
        let (mut dl, dead, good) = horizon_blocked();
        assert!(requested(&dl.tick(0)?, dead, 0));
        dl.frame(good, Some(1), 1_000);
        assert_eq!(dl.last_stop(), Stop::Horizon);
        assert!(dl.blocked(dl.last_stop()));
        assert!(!disconnected(&dl.tick(1_900)?, dead, Reason::Staller));
        let at_timeout = dl.tick(2_000)?;
        assert!(disconnected(&at_timeout, dead, Reason::Staller));
        assert!(requested(&at_timeout, good, 0));
        assert_eq!(dl.stall_ms(), 4_000);
        dl.frame(good, Some(0), 1_000);
        dl.take(1)?;
        assert_eq!(dl.stall_ms(), 3_400);
        dl.take(1)?;
        assert_eq!(dl.stall_ms(), 2_890);
        Ok(())
    }

    #[test]
    fn trickling_head_owner_is_convicted_at_the_stall_timeout() -> Result<(), SimError> {
        let (mut dl, trickle, good) = horizon_blocked();
        dl.tick(0)?;
        dl.frame(good, Some(1), 1_000);
        let mut now = 0;
        while now < 1_900 {
            now += 100;
            dl.bytes(trickle);
            assert!(!disconnected(&dl.tick(now)?, trickle, Reason::Staller));
        }
        dl.bytes(trickle);
        assert!(disconnected(&dl.tick(2_000)?, trickle, Reason::Staller));
        Ok(())
    }

    #[test]
    fn our_read_pause_does_not_count_toward_conviction() -> Result<(), SimError> {
        let (mut dl, paused, good) = horizon_blocked();
        dl.tick(0)?;
        dl.frame(good, Some(1), 1_000);
        dl.pause(paused, true);
        assert!(!disconnected(&dl.tick(3_000)?, paused, Reason::Staller));
        dl.pause(paused, false);
        assert!(!disconnected(&dl.tick(4_900)?, paused, Reason::Staller));
        assert!(disconnected(&dl.tick(5_000)?, paused, Reason::Staller));
        Ok(())
    }

    #[test]
    fn cold_start_requests_the_head_on_the_first_pass() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 2_000, 4);
        let first = dl.tick(0)?;
        assert!(peers.iter().any(|peer| requested(&first, *peer, 0)));
        Ok(())
    }

    #[test]
    fn tail_hedge_fires_for_a_dead_head_owner() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 1, 2);
        assert!(requested(&dl.tick(0)?, peers[0], 0));
        assert!(dl.tail());
        assert!(!requested(&dl.tick(1_900)?, peers[1], 0));
        assert!(requested(&dl.tick(2_000)?, peers[1], 0));
        Ok(())
    }

    #[test]
    fn local_skip_releases_only_the_exact_source_request() -> Result<(), SimError> {
        let params = Params::design(4_000_000 + 1_500_000);
        let (mut dl, peers) = model(params, 10, 2);
        let (head, big) = (peers[0], peers[1]);
        let first = dl.tick(0)?;
        assert!(requested(&first, head, 0) && requested(&first, big, 1));
        assert_eq!(dl.last_stop(), Stop::Credit);
        assert_eq!(dl.frame(big, Some(1), 2_000_000), FrameOutcome::Skipped);
        assert_eq!(dl.slot(1), Some(Slot::Wanted));
        assert_eq!(dl.live_requests(head), 1);
        assert_eq!(dl.live_requests(big), 0);
        assert!(!requested(&dl.tick(100)?, big, 1));
        assert_eq!(dl.frame(head, Some(0), 1_000_000), FrameOutcome::Admitted);
        dl.take(1)?;
        let as_head = dl.tick(200)?;
        let owner = if requested(&as_head, head, 1) {
            head
        } else {
            big
        };
        assert_eq!(dl.frame(owner, Some(1), 2_000_000), FrameOutcome::Admitted);
        assert_eq!(dl.skips(1), 1);
        Ok(())
    }

    #[test]
    fn oversized_estimates_skip_each_block_at_most_once() -> Result<(), SimError> {
        let sizes: Vec<u64> = (0..240u64)
            .map(|i| 500_000 + (i * 700_001) % 3_400_000)
            .collect();
        let mut params = Params::design(16 * MIB);
        params.horizon = 64;
        let mut sim = Sim::new(params, sizes);
        for _ in 0..4 {
            sim.add(Behavior::Fast);
        }
        sim.run_to_tip(900_000)?;
        assert!(sim.dl.counters().skips > 0);
        assert!(sim.saw_credit_stop);
        Ok(())
    }

    #[test]
    fn large_blocks_reach_the_blocked_state_and_rescue_runs() -> Result<(), SimError> {
        let mut params = Params::design(64 * MIB);
        params.horizon = 1024;
        let mut sim = Sim::new(params, blocks(200, 3_500_000));
        let dead = sim.add(Behavior::Dead);
        for _ in 0..4 {
            sim.add(Behavior::Fast);
        }
        sim.run_to_tip(900_000)?;
        assert!(sim.saw_credit_stop);
        assert!(sim.disconnected(dead).is_some());
        Ok(())
    }

    #[test]
    fn backstop_with_32_peers_is_capped_at_twenty_minutes() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 2_000, 32);
        dl.tick(0)?;
        assert!(peers.iter().all(|peer| dl.live_requests(*peer) > 0));
        assert_eq!(dl.backstop_for(peers[0]), Some(1_200_000));
        Ok(())
    }

    #[test]
    fn head_that_apply_never_takes_is_dropped_and_refetched_after_two_minutes()
    -> Result<(), SimError> {
        let params = Params::design(512 * MIB);
        let mut sim = Sim::new(params, blocks(3, 1_000_000));
        sim.apply = ApplyMode::NeverTakes;
        sim.add(Behavior::Fast);
        sim.start()?;
        sim.run_for(120_000 - STEP_MS)?;
        assert_eq!(sim.dl.counters().apply_side_stall_escalations, 0);
        sim.run_for(2 * STEP_MS)?;
        assert_eq!(sim.dl.counters().apply_side_stall_escalations, 1);
        assert_eq!(sim.dl.counters().requests, 4);
        assert!(matches!(sim.dl.slot(0), Some(Slot::Received { .. })));
        Ok(())
    }

    #[test]
    fn silent_skip_before_the_head_still_admits_the_head() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 4, 2);
        let (lost, skipper) = (peers[0], peers[1]);
        let start = dl.tick(0)?;
        assert!(requested(&start, lost, 0) && requested(&start, skipper, 1));
        dl.peer_gone(lost);
        assert!(requested(&dl.tick(100)?, skipper, 0));
        assert_eq!(dl.frame(skipper, Some(0), 1_000), FrameOutcome::Admitted);
        assert_eq!(dl.counters().sequence_releases, 2);
        assert!(dl.memoed(skipper, 1));
        assert_eq!(dl.slot(1), Some(Slot::Wanted));
        Ok(())
    }

    #[test]
    fn slowloris_holder_is_disconnected_and_good_keepalives_pass() -> Result<(), SimError> {
        let params = Params::design(512 * MIB);
        let mut sim = Sim::new(params, blocks(150, 1_000_000));
        let good = [sim.add(Behavior::Fast), sim.add(Behavior::Fast)];
        sim.start()?;
        let holders: Vec<PeerId> = (0..10).map(|_| sim.add(Behavior::SlowlorisR)).collect();
        sim.run_to_tip(600_000)?;
        sim.run_for(20_000)?;
        let mut convicted = 0;
        for holder in holders {
            let held_shared = sim.peers[holder.0].held > params.receive_floor;
            match sim.disconnected(holder) {
                Some((_, reason)) => {
                    assert!(held_shared);
                    assert_eq!(reason, Reason::ReceiveHold);
                    convicted += 1;
                }
                None => assert!(!held_shared),
            }
        }
        assert!(convicted > 0);
        assert!(good.iter().all(|peer| sim.disconnected(*peer).is_none()));
        Ok(())
    }

    #[test]
    fn unsolicited_flood_charges_no_credit_and_triggers_no_hedge() -> Result<(), SimError> {
        let mut sim = Sim::new(Params::design(512 * MIB), blocks(150, 1_000_000));
        sim.add(Behavior::Fast);
        sim.add(Behavior::Fast);
        for _ in 0..10 {
            sim.add(Behavior::UnsolicitedFlood);
        }
        sim.run_to_tip(600_000)?;
        assert!(sim.dl.counters().unmatched > 0);
        assert_eq!(sim.dl.counters().hedges, 0);
        Ok(())
    }

    #[test]
    fn operational_outcome_keeps_the_body_without_redownload() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 2, 1);
        dl.tick(0)?;
        dl.frame(peers[0], Some(0), 1_000);
        let requests = dl.counters().requests;
        dl.outcome(0, ApplyOutcome::Operational)?;
        dl.tick(60_000)?;
        assert!(matches!(dl.slot(0), Some(Slot::Received { .. })));
        assert_eq!(dl.counters().requests, requests);
        Ok(())
    }

    #[test]
    fn draining_receive_buffer_resets_the_stuck_timer() -> Result<(), SimError> {
        let params = Params::design(512 * MIB);
        let (mut dl, peers) = model(params, 2, 1);
        let floor = params.receive_floor;
        dl.tick(0)?;
        assert!(dl.receive_partial(peers[0], floor + 100));
        dl.bytes(peers[0]);
        assert!(!disconnected(
            &dl.tick(4_000)?,
            peers[0],
            Reason::ReceiveHold
        ));
        assert!(dl.receive_partial(peers[0], floor + 50));
        dl.bytes(peers[0]);
        assert!(!disconnected(
            &dl.tick(8_000)?,
            peers[0],
            Reason::ReceiveHold
        ));
        assert!(dl.connected(peers[0]));
        dl.bytes(peers[0]);
        assert!(disconnected(
            &dl.tick(13_000)?,
            peers[0],
            Reason::ReceiveHold
        ));
        Ok(())
    }

    #[test]
    fn large_partial_body_keeps_the_control_floor() -> Result<(), SimError> {
        let params = Params::design(512 * MIB);
        let (mut dl, peers) = model(params, 2, 1);
        dl.tick(0)?;
        assert!(dl.receive_partial(peers[0], 1_000_000));
        assert!(dl.control(peers[0], 1024));
        Ok(())
    }

    #[test]
    fn short_take_returns_the_suffix_by_value() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 3, 1);
        dl.tick(0)?;
        for height in 0..3 {
            dl.frame(peers[0], Some(height), 1_000);
        }
        assert_eq!(dl.take(1)?, 1..3);
        assert_eq!(
            dl.take(3),
            Err(ModelError::TakeBeyondOffer {
                asked: 3,
                offered: 2
            })
        );
        assert_eq!(dl.take(2)?, 3..3);
        Ok(())
    }

    #[test]
    fn hedge_body_is_not_counted_as_unsolicited() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 1, 2);
        dl.tick(0)?;
        assert!(requested(&dl.tick(2_000)?, peers[1], 0));
        assert_eq!(dl.frame(peers[1], Some(0), 1_000), FrameOutcome::Admitted);
        assert_eq!(dl.counters().unmatched, 0);
        Ok(())
    }

    #[test]
    fn slow_owner_costs_at_most_one_rescue_delay_per_head() -> Result<(), SimError> {
        let mut params = Params::design(512 * MIB);
        params.horizon = 128;
        let run = |slow: bool| -> Result<(u64, u64), SimError> {
            let mut sim = Sim::new(params, blocks(400, 1_000_000));
            if slow {
                sim.add(Behavior::Slow);
            }
            for _ in 0..8 {
                sim.add(Behavior::Fast);
            }
            let end = sim.run_to_tip(900_000)?;
            let counters = sim.dl.counters();
            Ok((end, counters.hedges + counters.convictions))
        };
        let (free, _) = run(false)?;
        let (with_slow, rescues) = run(true)?;
        assert!(rescues >= 1);
        let bound = free + rescues * (2 * params.stall_ms + FAST_MS + STEP_MS);
        assert!(
            with_slow <= bound,
            "{with_slow} ms with the slow peer, {free} ms without, {rescues} rescues"
        );
        Ok(())
    }

    #[test]
    fn swarm_of_every_behaviour_keeps_the_invariants_and_reaches_the_tip() -> Result<(), SimError> {
        let sizes: Vec<u64> = (0..300u64)
            .map(|i| 400_000 + (i * 1_300_003) % 3_500_000)
            .collect();
        let mut params = Params::design(96 * MIB);
        params.horizon = 64;
        let mut sim = Sim::new(params, sizes);
        let behaviours = [
            Behavior::Fast,
            Behavior::Fast,
            Behavior::Fast,
            Behavior::Slow,
            Behavior::Dead,
            Behavior::Trickle,
            Behavior::OutOfOrder,
            Behavior::Mutator,
            Behavior::FalseNotFound,
            Behavior::Overclaimer { real: 150 },
            Behavior::Duplicator,
            Behavior::MidFrameDrop,
            Behavior::CoreSilentSkip { skip: 7 },
            Behavior::CompactDeep,
            Behavior::SlowlorisR,
            Behavior::UnsolicitedFlood,
        ];
        let ids: Vec<PeerId> = behaviours
            .iter()
            .map(|behavior| sim.add(*behavior))
            .collect();
        sim.run_to_tip(1_800_000)?;
        for (id, behavior) in ids.iter().zip(behaviours) {
            if matches!(behavior, Behavior::Fast | Behavior::CompactDeep) {
                assert!(sim.disconnected(*id).is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn limited_peer_is_never_asked_for_bodies() -> Result<(), SimError> {
        let mut dl = Download::new(Params::design(512 * MIB), 50);
        let limited = dl.connect(Direction::Outbound, Service::Limited, 50);
        let full = dl.connect(Direction::Outbound, Service::Network, 50);
        let actions = dl.tick(0)?;
        assert!(requested(&actions, full, 0));
        assert_eq!(dl.live_requests(limited), 0);
        Ok(())
    }

    #[test]
    fn permanent_outcome_purges_the_branch_and_disconnects_the_source() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 3, 1);
        dl.tick(0)?;
        dl.frame(peers[0], Some(0), 1_000);
        let actions = dl.outcome(0, ApplyOutcome::Permanent)?;
        assert!(disconnected(&actions, peers[0], Reason::Invalid));
        assert_eq!(dl.tip(), 0);
        assert!(dl.tick(100)?.is_empty());
        Ok(())
    }

    #[test]
    fn permanent_outcome_purges_suffix_slots_and_peer_requests() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 4, 2);
        let start = dl.tick(0)?;
        assert!(requested(&start, peers[0], 0));
        assert!(requested(&start, peers[1], 1));
        assert!(requested(&start, peers[0], 2));
        assert!(requested(&start, peers[1], 3));
        dl.frame(peers[0], Some(0), 1_000);
        dl.frame(peers[1], Some(1), 1_000);
        let actions = dl.outcome(0, ApplyOutcome::Permanent)?;
        assert!(disconnected(&actions, peers[0], Reason::Invalid));
        assert_eq!(dl.tip(), 0);
        assert_eq!(dl.slot(1), Some(Slot::Wanted));
        assert_eq!(dl.slot(3), Some(Slot::Wanted));
        assert_eq!(dl.live_requests(peers[1]), 0);
        dl.invariants()
            .map_err(|source| SimError::Invariant { at_ms: 0, source })?;
        assert!(dl.tick(100)?.is_empty());
        Ok(())
    }

    #[test]
    fn mutated_body_is_fetched_again_from_another_peer() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 3, 2);
        dl.tick(0)?;
        dl.frame(peers[0], Some(0), 1_000);
        dl.outcome(0, ApplyOutcome::BodyMutated)?;
        assert_eq!(dl.slot(0), Some(Slot::Wanted));
        let again = dl.tick(100)?;
        assert!(requested(&again, peers[1], 0) && !requested(&again, peers[0], 0));
        Ok(())
    }

    #[test]
    fn fatal_outcome_stops_scheduling() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 3, 1);
        dl.tick(0)?;
        dl.frame(peers[0], Some(0), 1_000);
        dl.outcome(0, ApplyOutcome::Fatal)?;
        dl.peer_gone(peers[0]);
        assert!(dl.tick(100)?.is_empty());
        assert_eq!(dl.last_stop(), Stop::Halted);
        dl.tick(200_000)?;
        assert_eq!(dl.counters().apply_side_stall_escalations, 0);
        assert!(matches!(dl.slot(0), Some(Slot::Received { .. })));
        Ok(())
    }

    #[test]
    fn halted_tail_hedge_sends_no_rescue_request() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 1, 2);
        assert!(requested(&dl.tick(0)?, peers[0], 0));
        dl.outcome(0, ApplyOutcome::Fatal)?;
        let actions = dl.tick(2_000)?;
        assert_eq!(dl.last_stop(), Stop::Halted);
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, Action::Request { .. } | Action::Disconnect { .. }))
        );
        assert_eq!(dl.counters().hedges, 0);
        Ok(())
    }
    #[test]
    fn late_frame_after_fatal_leaves_no_apply_timer() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 1, 1);
        dl.tick(0)?;
        dl.outcome(0, ApplyOutcome::Fatal)?;
        dl.frame(peers[0], Some(0), 1_000);
        dl.tick(120_000)?;
        assert_eq!(dl.last_stop(), Stop::Halted);
        assert_eq!(dl.counters().apply_side_stall_escalations, 0);
        assert!(matches!(dl.slot(0), Some(Slot::Received { .. })));
        Ok(())
    }

    #[test]
    fn unusable_peer_does_not_shrink_the_single_peer_depth() -> Result<(), SimError> {
        let mut dl = Download::new(Params::design(512 * MIB), 1000);
        let useful = dl.connect(Direction::Outbound, Service::Network, 1000);
        let stale = dl.connect(Direction::Outbound, Service::Network, 0);
        let actions = dl.tick(0)?;
        assert_eq!(asked_of(&actions, useful).len(), 256);
        assert!(asked_of(&actions, stale).is_empty());
        assert_eq!(dl.last_stop(), Stop::NoPeer);
        Ok(())
    }

    #[test]
    fn retried_height_keeps_its_sequence_position() -> Result<(), SimError> {
        let mut dl = Download::new(Params::design(512 * MIB), 4);
        let peer = dl.connect(Direction::Outbound, Service::Network, 4);
        let start = dl.tick(0)?;
        assert!(requested(&start, peer, 2) && requested(&start, peer, 3));
        dl.frame(peer, Some(0), 1_000);
        dl.frame(peer, Some(1), 1_000);
        dl.tick(5_000)?;
        assert!(matches!(dl.slot(2), Some(Slot::Wanted)));
        let mut now = 5_000;
        for _ in 0..59 {
            dl.bytes(peer);
            now += 1_000;
            dl.tick(now)?;
        }
        dl.bytes(peer);
        let retry = dl.tick(65_000)?;
        assert!(requested(&retry, peer, 2));
        dl.frame(peer, Some(2), 1_000);
        assert!(matches!(dl.slot(2), Some(Slot::Received { .. })));
        assert!(matches!(dl.slot(3), Some(Slot::InFlight { .. })));
        assert_eq!(dl.counters().sequence_releases, 0);
        Ok(())
    }
    #[test]
    fn retry_survives_response_for_earlier_sent_request() -> Result<(), SimError> {
        let mut dl = Download::new(Params::design(512 * MIB), 4);
        let peer = dl.connect(Direction::Outbound, Service::Network, 4);
        let start = dl.tick(0)?;
        assert!(requested(&start, peer, 2) && requested(&start, peer, 3));
        dl.frame(peer, Some(0), 1_000);
        dl.frame(peer, Some(1), 1_000);
        dl.tick(5_000)?;
        assert!(matches!(dl.slot(2), Some(Slot::Wanted)));
        let mut now = 5_000;
        for _ in 0..59 {
            dl.bytes(peer);
            now += 1_000;
            dl.tick(now)?;
        }
        dl.bytes(peer);
        let retry = dl.tick(65_000)?;
        assert!(requested(&retry, peer, 2));
        assert_eq!(dl.frame(peer, Some(3), 1_000), FrameOutcome::Admitted);
        assert!(matches!(dl.slot(2), Some(Slot::InFlight { .. })));
        assert_eq!(dl.counters().sequence_releases, 0);
        assert_eq!(dl.frame(peer, Some(2), 1_000), FrameOutcome::Admitted);
        Ok(())
    }

    #[test]
    fn idle_release_selects_the_oldest_live_request_by_send_time() -> Result<(), SimError> {
        let mut dl = Download::new(Params::design(512 * MIB), 4);
        let peer = dl.connect(Direction::Outbound, Service::Network, 4);
        let start = dl.tick(0)?;
        assert!(requested(&start, peer, 2) && requested(&start, peer, 3));
        dl.frame(peer, Some(0), 1_000);
        dl.frame(peer, Some(1), 1_000);
        dl.tick(5_000)?;
        assert!(matches!(dl.slot(2), Some(Slot::Wanted)));
        let mut now = 5_000;
        for _ in 0..59 {
            dl.bytes(peer);
            now += 1_000;
            dl.tick(now)?;
        }
        dl.bytes(peer);
        let retry = dl.tick(65_000)?;
        assert!(requested(&retry, peer, 2));
        dl.tick(70_000)?;
        assert!(matches!(dl.slot(2), Some(Slot::InFlight { .. })));
        assert!(matches!(dl.slot(3), Some(Slot::Wanted)));
        assert_eq!(dl.counters().idle_releases, 2);
        Ok(())
    }

    #[test]
    fn faster_measured_peer_takes_the_next_heights() -> Result<(), SimError> {
        let mut params = Params::design(512 * MIB);
        params.horizon = 3;
        let (mut dl, peers) = model(params, 20, 3);
        let (fast, slow, mid) = (peers[0], peers[1], peers[2]);
        let start = dl.tick(0)?;
        assert!(
            requested(&start, fast, 0) && requested(&start, slow, 1) && requested(&start, mid, 2)
        );
        dl.tick(100)?;
        dl.frame(fast, Some(0), 1_000_000);
        dl.tick(500)?;
        dl.frame(mid, Some(2), 1_000_000);
        dl.tick(1_000)?;
        dl.frame(slow, Some(1), 1_000_000);
        dl.take(3)?;
        let next = dl.tick(1_100)?;
        assert!((3..6).all(|height| requested(&next, fast, height)));
        Ok(())
    }

    #[test]
    fn unmeasured_peer_ranks_as_the_pool_median() -> Result<(), SimError> {
        let mut params = Params::design(512 * MIB);
        params.horizon = 3;
        let (mut dl, peers) = model(params, 20, 3);
        let (fast, slow, mid) = (peers[0], peers[1], peers[2]);
        dl.tick(0)?;
        dl.tick(100)?;
        dl.frame(fast, Some(0), 1_000_000);
        dl.tick(500)?;
        dl.frame(mid, Some(2), 1_000_000);
        dl.tick(1_000)?;
        dl.frame(slow, Some(1), 1_000_000);
        dl.take(3)?;
        let fresh = dl.connect(Direction::Outbound, Service::Network, 20);
        dl.peer_gone(fast);
        let next = dl.tick(1_100)?;
        assert!(requested(&next, mid, 3) && requested(&next, fresh, 4) && requested(&next, mid, 5));
        assert_eq!(dl.live_requests(slow), 0);
        Ok(())
    }

    #[test]
    fn struck_peer_is_held_to_the_penalised_depth_for_ten_minutes() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 40, 2);
        let (struck, other) = (peers[0], peers[1]);
        let start = dl.tick(0)?;
        let mine = asked_of(&start, struck);
        assert_eq!(mine.len(), 16);
        assert_eq!(
            dl.frame(struck, Some(mine[1]), 4_000_001),
            FrameOutcome::Rejected
        );
        assert!(dl.memoed(struck, mine[1]));
        for height in &mine[2..] {
            dl.frame(struck, Some(*height), 1_000);
        }
        dl.peer_gone(other);
        let mut now = 100;
        let first = asked_of(&dl.tick(now)?, struck);
        assert_eq!(first.len(), 2);
        for height in first {
            dl.frame(struck, Some(height), 1_000);
        }
        now += 100;
        let second = asked_of(&dl.tick(now)?, struck);
        assert_eq!(second.len(), 2);
        for height in second {
            dl.frame(struck, Some(height), 1_000);
        }
        dl.pause(struck, true);
        let late = asked_of(&dl.tick(599_900)?, struck);
        assert_eq!(late.len(), 2);
        for height in late {
            dl.frame(struck, Some(height), 1_000);
        }
        assert!(asked_of(&dl.tick(600_100)?, struck).len() > 2);
        Ok(())
    }

    #[test]
    fn inbound_peer_serves_only_when_no_outbound_peer_is_busy() -> Result<(), SimError> {
        let mut dl = Download::new(Params::design(512 * MIB), 4);
        let outbound = dl.connect(Direction::Outbound, Service::Network, 4);
        let inbound = dl.connect(Direction::Inbound, Service::Network, 4);
        let start = dl.tick(0)?;
        assert!((0..4).all(|height| requested(&start, outbound, height)));
        assert_eq!(dl.live_requests(inbound), 0);
        dl.peer_gone(outbound);
        let after = dl.tick(100)?;
        assert!((0..4).all(|height| requested(&after, inbound, height)));
        Ok(())
    }

    #[test]
    fn hedge_deadline_scales_with_the_pool_median_rate() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 10, 2);
        dl.tick(0)?;
        assert_eq!(dl.hedge_deadline_ms(), 2_000);
        dl.pause(peers[0], true);
        dl.pause(peers[1], true);
        dl.tick(10_000)?;
        dl.frame(peers[0], Some(0), 1_000_000);
        dl.frame(peers[1], Some(1), 1_000_000);
        dl.take(2)?;
        assert_eq!(dl.hedge_deadline_ms(), 30_000);
        Ok(())
    }

    #[test]
    fn silent_head_owner_is_convicted_by_idle_proof_in_the_tail() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 1, 2);
        let owner = peers[0];
        assert!(requested(&dl.tick(0)?, owner, 0));
        assert!(!disconnected(&dl.tick(4_900)?, owner, Reason::IdleHead));
        assert!(disconnected(&dl.tick(5_000)?, owner, Reason::IdleHead));
        Ok(())
    }

    #[test]
    fn any_frame_bytes_reset_the_idle_clock() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 1, 1);
        let owner = peers[0];
        dl.tick(0)?;
        dl.tick(4_900)?;
        assert_eq!(dl.frame(owner, None, 10), FrameOutcome::Unmatched);
        assert!(!disconnected(&dl.tick(5_000)?, owner, Reason::IdleHead));
        assert!(disconnected(&dl.tick(9_900)?, owner, Reason::IdleHead));
        Ok(())
    }

    #[test]
    fn no_conviction_while_every_peer_is_at_depth() -> Result<(), SimError> {
        let mut params = Params::design(512 * MIB);
        params.horizon = 2;
        params.depth = 1;
        params.single_peer_depth = 1;
        let (mut dl, peers) = model(params, 4, 2);
        let (dead, good) = (peers[0], peers[1]);
        dl.tick(0)?;
        assert_eq!(dl.last_stop(), Stop::Horizon);
        assert!(!dl.blocked(dl.last_stop()));
        assert!(!disconnected(&dl.tick(2_000)?, dead, Reason::Staller));
        dl.frame(good, Some(1), 1_000);
        assert!(disconnected(&dl.tick(2_100)?, dead, Reason::Staller));
        Ok(())
    }

    #[test]
    fn backstop_follows_core_below_the_cap() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 10, 2);
        dl.tick(0)?;
        assert_eq!(dl.backstop_for(peers[0]), Some(900_000));
        assert!(!disconnected(
            &dl.tick(899_000)?,
            peers[0],
            Reason::Backstop
        ));
        Ok(())
    }

    #[test]
    fn refusal_memo_never_excludes_the_only_peer() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 2, 1);
        dl.tick(0)?;
        dl.not_found(peers[0], 1);
        assert!(dl.memoed(peers[0], 1));
        assert!(requested(&dl.tick(100)?, peers[0], 1));
        Ok(())
    }

    #[test]
    fn memo_fallback_ignores_peers_without_spare_depth() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 33, 2);
        let start = dl.tick(0)?;
        let owner = peers[0];
        assert_eq!(asked_of(&start, owner).len(), 16);
        assert_eq!(asked_of(&start, peers[1]).len(), 16);
        dl.not_found(owner, 0);
        assert!(dl.memoed(owner, 0));
        let actions = dl.tick(100)?;
        assert!(requested(&actions, owner, 0));
        Ok(())
    }

    #[test]
    fn compact_request_reserves_nothing_and_a_full_answer_is_charged_its_length()
    -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 20, 1);
        let start = dl.tick(0)?;
        let flavor_of = |height: u32| {
            start.iter().find_map(|action| match action {
                Action::Request {
                    height: asked,
                    flavor,
                    ..
                } if *asked == height => Some(*flavor),
                _ => None,
            })
        };
        assert_eq!(flavor_of(14), Some(Flavor::Witness));
        assert_eq!(flavor_of(15), Some(Flavor::Compact));
        assert_eq!(dl.slot(15), Some(Slot::InFlight { reserved: 0 }));
        assert_eq!(
            dl.slot(14),
            Some(Slot::InFlight {
                reserved: 1_000_000
            })
        );
        for height in 0..15 {
            assert_eq!(
                dl.frame(peers[0], Some(height), 1_000_000),
                FrameOutcome::Admitted
            );
        }
        let before = dl.planner_used();
        assert_eq!(
            dl.frame(peers[0], Some(15), 2_500_000),
            FrameOutcome::Admitted
        );
        assert_eq!(dl.planner_used(), before + 2_500_000);
        Ok(())
    }

    #[test]
    fn idle_release_strikes_the_silent_peer() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 40, 2);
        let (silent, good) = (peers[0], peers[1]);
        let start = dl.tick(0)?;
        let mine = asked_of(&start, silent);
        let last = mine[mine.len() - 1];
        for height in mine.iter().filter(|height| **height != last) {
            dl.frame(silent, Some(*height), 1_000);
        }
        for height in asked_of(&start, good) {
            dl.frame(good, Some(height), 1_000);
        }
        dl.tick(5_000)?;
        assert_eq!(dl.counters().idle_releases, 1);
        assert!(dl.live_requests(silent) <= 1);
        assert!(dl.live_requests(good) >= 8);
        Ok(())
    }

    #[test]
    fn mutually_ghosted_heights_retry_after_the_memo_lapses() -> Result<(), SimError> {
        let (mut dl, peers) = model(Params::design(512 * MIB), 3, 2);
        let start = dl.tick(0)?;
        assert!(requested(&start, peers[0], 0));
        assert!(requested(&start, peers[1], 1));
        assert!(requested(&start, peers[0], 2));
        assert_eq!(dl.frame(peers[0], Some(0), 1_000), FrameOutcome::Admitted);
        let mut now = 0;
        while dl.counters().idle_releases < 2 && now < 60_000 {
            now += 100;
            dl.tick(now)?;
        }
        assert_eq!(dl.counters().idle_releases, 2);
        assert_eq!(dl.live_requests(peers[0]), 1);
        assert_eq!(dl.live_requests(peers[1]), 1);
        assert!(requested(&dl.tick(66_000)?, peers[1], 1));
        Ok(())
    }
}
