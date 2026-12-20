use parking_lot::{Condvar, Mutex};
use std::collections::VecDeque;
use std::ops::Deref;
use std::sync::Arc;
#[cfg(any(test, feature = "test-seam"))]
use std::sync::atomic::AtomicUsize;
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

pub struct TransitionDomain {
    gate: Arc<TransitionGate>,
}

impl TransitionDomain {
    #[must_use]
    pub fn new() -> Self {
        Self {
            gate: Arc::default(),
        }
    }

    #[must_use]
    pub fn authority(&self) -> TransitionAuthority {
        TransitionAuthority {
            stable: self.stable_read(),
        }
    }

    #[must_use]
    pub fn stable_read(&self) -> StableRead {
        StableRead {
            gate: Arc::clone(&self.gate),
        }
    }
}

impl Default for TransitionDomain {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct TransitionAuthority {
    stable: StableRead,
}

impl TransitionAuthority {
    pub fn try_lock_for(&self, timeout: Duration) -> Option<TransitionAuthorityGuard<'_>> {
        TransitionGate::acquire(
            self.stable.gate.as_ref(),
            Lane::Background,
            Instant::now().checked_add(timeout),
        )
        .map(|grant| TransitionAuthorityGuard { _grant: grant })
    }

    pub fn lock(&self) -> TransitionAuthorityGuard<'_> {
        TransitionAuthorityGuard {
            _grant: self.stable.gate.lock(Lane::Background),
        }
    }

    pub(crate) fn lock_foreground(&self) -> TransitionAuthorityGuard<'_> {
        TransitionAuthorityGuard {
            _grant: self.stable.gate.lock(Lane::Foreground),
        }
    }

    pub(crate) fn lock_owned(&self) -> OwnedTransitionAuthorityGuard {
        OwnedTransitionAuthorityGuard {
            _grant: TransitionGate::acquire(Arc::clone(&self.stable.gate), Lane::Background, None)
                .unwrap_or_else(|| unreachable!("no acquisition deadline")),
        }
    }

    #[cfg(not(any(test, feature = "test-seam")))]
    pub(crate) fn contended(&self) -> bool {
        self.waiting_lanes()
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub fn contended(&self) -> bool {
        self.waiting_lanes()
    }

    fn waiting_lanes(&self) -> bool {
        self.stable
            .gate
            .state
            .lock()
            .waiting
            .iter()
            .any(|lane| !lane.is_empty())
    }

    pub(crate) const fn stable_read(&self) -> &StableRead {
        &self.stable
    }
}

#[derive(Clone)]
pub struct StableRead {
    gate: Arc<TransitionGate>,
}

impl StableRead {
    pub fn try_lock_for(&self, timeout: Duration) -> Option<StableReadGuard<'_>> {
        let grant = TransitionGate::acquire(
            self.gate.as_ref(),
            Lane::Read,
            Instant::now().checked_add(timeout),
        )?;
        Some(self.record_acquisition(grant))
    }

    pub fn lock(&self) -> StableReadGuard<'_> {
        self.record_acquisition(self.gate.lock(Lane::Read))
    }

    fn record_acquisition<'a>(
        &self,
        grant: TransitionGrant<&'a TransitionGate>,
    ) -> StableReadGuard<'a> {
        #[cfg(any(test, feature = "test-seam"))]
        self.gate
            .acquisitions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        StableReadGuard { _grant: grant }
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub fn lock_acquisitions(&self) -> usize {
        self.gate
            .acquisitions
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub fn try_lock(&self) -> Option<StableReadGuard<'_>> {
        self.try_lock_for(Duration::ZERO)
    }
}

pub struct TransitionAuthorityGuard<'a> {
    _grant: TransitionGrant<&'a TransitionGate>,
}

pub(crate) struct OwnedTransitionAuthorityGuard {
    _grant: TransitionGrant<Arc<TransitionGate>>,
}

pub struct StableReadGuard<'a> {
    _grant: TransitionGrant<&'a TransitionGate>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    Foreground,
    Background,
    Read,
}

impl Lane {
    const fn index(self) -> usize {
        match self {
            Self::Foreground => 0,
            Self::Background => 1,
            Self::Read => 2,
        }
    }
}

#[derive(Default)]
struct TransitionGate {
    state: Mutex<GrantState>,
    changed: Condvar,
    #[cfg(any(test, feature = "test-seam"))]
    acquisitions: AtomicUsize,
}

#[derive(Default)]
struct GrantState {
    waiting: [VecDeque<ThreadId>; 3],
    active_readers: usize,
    writer_active: bool,
    background_due: bool,
    read_due: bool,
}

impl GrantState {
    fn has_waiter(&self, lane: Lane) -> bool {
        !self.waiting[lane.index()].is_empty()
    }

    fn next_lane(&self, request: Lane) -> Lane {
        let foreground = request == Lane::Foreground || self.has_waiter(Lane::Foreground);
        let background = request == Lane::Background || self.has_waiter(Lane::Background);
        if self.read_due || !foreground && !background {
            Lane::Read
        } else if background && (self.background_due || !foreground) {
            Lane::Background
        } else {
            Lane::Foreground
        }
    }

    fn grant(&mut self, lane: Lane, waiter: Option<ThreadId>) -> bool {
        if self.writer_active
            || (self.active_readers != 0 && lane != Lane::Read)
            || self.waiting[lane.index()].front().copied() != waiter
            || self.next_lane(lane) != lane
        {
            return false;
        }
        if waiter.is_some() {
            self.waiting[lane.index()].pop_front();
        }
        if lane == Lane::Read {
            self.active_readers += 1;
            self.read_due = false;
        } else {
            self.writer_active = true;
            self.background_due = lane == Lane::Foreground;
        }
        true
    }

    fn release(&mut self) -> bool {
        if self.writer_active {
            self.writer_active = false;
            self.read_due = self.has_waiter(Lane::Read);
        } else {
            self.active_readers -= 1;
        }
        self.active_readers == 0
    }
}

impl TransitionGate {
    fn lock(&self, lane: Lane) -> TransitionGrant<&Self> {
        Self::acquire(self, lane, None).unwrap_or_else(|| unreachable!("no acquisition deadline"))
    }

    fn acquire<G: Deref<Target = Self>>(
        gate: G,
        lane: Lane,
        deadline: Option<Instant>,
    ) -> Option<TransitionGrant<G>> {
        let mut state = match deadline {
            Some(deadline) => gate.state.try_lock_until(deadline)?,
            None => gate.state.lock(),
        };
        let mut queued = None;
        while !state.grant(lane, queued) {
            if queued.is_none() && deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return None;
            }
            let waiter = *queued.get_or_insert_with(|| {
                let waiter = thread::current().id();
                state.waiting[lane.index()].push_back(waiter);
                #[cfg(test)]
                gate.changed.notify_all();
                waiter
            });
            let Some(deadline) = deadline else {
                gate.changed.wait(&mut state);
                continue;
            };
            gate.changed.wait_until(&mut state, deadline);
            if Instant::now() >= deadline {
                state.waiting[lane.index()].retain(|id| *id != waiter);
                if lane == Lane::Read && !state.has_waiter(Lane::Read) {
                    state.read_due = false;
                }
                gate.changed.notify_all();
                return None;
            }
        }
        let wake_next_reader = lane == Lane::Read
            && state.has_waiter(Lane::Read)
            && state.next_lane(Lane::Read) == Lane::Read;
        drop(state);
        if wake_next_reader {
            gate.changed.notify_all();
        }
        Some(TransitionGrant { gate })
    }
}

struct TransitionGrant<G: Deref<Target = TransitionGate>> {
    gate: G,
}

impl<G: Deref<Target = TransitionGate>> Drop for TransitionGrant<G> {
    fn drop(&mut self) {
        if self.gate.state.lock().release() {
            self.gate.changed.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{GrantState, Lane, TransitionDomain, TransitionGate};
    use std::thread;
    use std::time::{Duration, Instant};

    const WATCHDOG: Duration = Duration::from_secs(3);

    fn wait_for_lane(gate: &TransitionGate, lane: Lane, count: usize) {
        let mut state = gate.state.lock();
        gate.changed.wait_while_for(
            &mut state,
            |state| state.waiting[lane.index()].len() != count,
            WATCHDOG,
        );
        assert_eq!(state.waiting[lane.index()].len(), count, "{lane:?}");
    }

    // SYNC-03
    #[test]
    fn a_blocked_transition_or_stable_read_marks_the_domain_contended() {
        let domain = TransitionDomain::new();
        let authority = domain.authority();
        let reader = domain.stable_read();
        let held = authority.lock_owned();
        assert!(reader.try_lock_for(Duration::ZERO).is_none());
        assert!(
            !authority.contended(),
            "a zero-timeout try does not wait, so it does not contend"
        );
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| drop(reader.lock()));
            while !authority.contended() {
                std::thread::yield_now();
            }
            drop(held);
            assert!(waiter.join().is_ok());
        });
        assert!(!authority.contended());
    }

    #[test]
    fn stable_read_counts_only_successful_acquisitions_across_all_entry_paths() {
        let domain = TransitionDomain::new();
        let reader = domain.stable_read();
        let authority = domain.authority();
        let held = authority.lock();
        assert!(reader.try_lock().is_none());
        assert!(reader.try_lock_for(Duration::ZERO).is_none());
        assert_eq!(reader.lock_acquisitions(), 0);
        drop(held);
        drop(reader.lock());
        assert_eq!(reader.lock_acquisitions(), 1);
        let immediate = reader.try_lock();
        assert!(immediate.is_some());
        assert_eq!(reader.lock_acquisitions(), 2);
        drop(immediate);
        let timed = reader.try_lock_for(Duration::ZERO);
        assert!(timed.is_some());
        assert_eq!(reader.lock_acquisitions(), 3);
        drop(timed);
    }

    // ARCH-07, QRY-02, SYNC-05
    #[test]
    fn queued_stable_reads_share_the_gate_and_exclude_writers_until_the_last_drop() {
        let domain = TransitionDomain::new();
        let reader = domain.stable_read();
        let authority = domain.authority();
        thread::scope(|scope| {
            let writer = authority.lock_owned();
            let first = scope.spawn(|| reader.try_lock_for(WATCHDOG));
            wait_for_lane(&domain.gate, Lane::Read, 1);
            let second = scope.spawn(|| reader.try_lock_for(WATCHDOG));
            wait_for_lane(&domain.gate, Lane::Read, 2);
            drop(writer);

            let Ok(Some(first)) = first.join() else {
                panic!("the first reader did not acquire the gate");
            };
            let Ok(Some(second)) = second.join() else {
                panic!("the second reader waited for the first to leave");
            };
            assert!(reader.try_lock().is_some());
            assert!(authority.try_lock_for(Duration::ZERO).is_none());
            drop(first);
            assert!(authority.try_lock_for(Duration::ZERO).is_none());
            drop(second);
            assert!(authority.try_lock_for(Duration::ZERO).is_some());
        });
    }

    // ARCH-07, SYNC-03
    #[test]
    fn a_timed_out_writer_reopens_the_active_read_group() {
        let domain = TransitionDomain::new();
        let reader = domain.stable_read();
        let authority = domain.authority();
        let _first = reader.lock();
        assert!(authority.try_lock_for(Duration::from_millis(1)).is_none());
        assert!(!authority.contended());
        assert!(reader.try_lock().is_some());
    }

    // ARCH-07, SYNC-06
    #[test]
    fn an_open_lane_grants_its_oldest_waiter_before_new_arrivals() {
        let oldest = thread::current().id();
        let second = thread::scope(|scope| scope.spawn(|| {}).thread().id());
        for lane in [Lane::Foreground, Lane::Background, Lane::Read] {
            let mut state = GrantState::default();
            state.waiting[lane.index()].extend([oldest, second]);

            assert!(!state.grant(lane, None));
            assert!(!state.grant(lane, Some(second)));
            assert!(state.grant(lane, Some(oldest)));
            state.release();
            assert!(state.grant(lane, Some(second)));
        }
    }

    // ARCH-07, SYNC-06
    #[test]
    fn expired_waiters_do_not_block_their_successors() {
        for lane in [Lane::Foreground, Lane::Background, Lane::Read] {
            let gate = TransitionGate::default();
            let held = gate.lock(Lane::Background);
            let deadline = Instant::now() + Duration::from_millis(1);
            assert!(TransitionGate::acquire(&gate, lane, Some(deadline)).is_none());
            drop(held);

            let successor = TransitionGate::acquire(&gate, lane, Some(Instant::now()));
            assert!(
                successor.is_some(),
                "{lane:?} loses no turn to a timed-out caller"
            );
        }
    }

    // ARCH-07, SYNC-06
    #[test]
    fn grants_alternate_contending_mutators_without_reader_barging() {
        use super::Lane::{Background, Foreground, Read};

        let domain = TransitionDomain::new();
        let reader = domain.stable_read();
        let authority = domain.authority();
        let lanes = [Foreground, Background, Read, Foreground, Background, Read];
        let grants = parking_lot::Mutex::new(Vec::with_capacity(lanes.len()));
        thread::scope(|scope| {
            let held = reader.lock();
            let mut queued = [0; 3];
            for lane in lanes {
                let grants = &grants;
                let authority = &authority;
                let reader = &reader;
                scope.spawn(move || match lane {
                    Lane::Read => {
                        let _guard = reader.lock();
                        grants.lock().push(lane);
                    }
                    Lane::Foreground | Lane::Background => {
                        let _guard = match lane {
                            Lane::Foreground => authority.lock_foreground(),
                            _ => authority.lock(),
                        };
                        grants.lock().push(lane);
                    }
                });
                queued[lane.index()] += 1;
                wait_for_lane(&domain.gate, lane, queued[lane.index()]);
                assert!(reader.try_lock().is_none(), "a reader bypassed a writer");
            }
            drop(held);
        });
        assert_eq!(
            grants.into_inner(),
            [Foreground, Read, Background, Read, Foreground, Background]
        );
    }
}
