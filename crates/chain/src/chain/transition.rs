use parking_lot::{ArcMutexGuard, Mutex, MutexGuard, RawMutex};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Default)]
struct Waiters(Arc<AtomicUsize>);

impl Waiters {
    fn wait<T>(&self, block: impl FnOnce() -> T) -> T {
        self.0.fetch_add(1, Ordering::AcqRel);
        let acquired = block();
        self.0.fetch_sub(1, Ordering::AcqRel);
        acquired
    }

    fn lock<'a>(&self, mutex: &'a Mutex<()>) -> MutexGuard<'a, ()> {
        mutex
            .try_lock()
            .unwrap_or_else(|| self.wait(|| mutex.lock()))
    }

    fn try_lock_for<'a>(
        &self,
        mutex: &'a Mutex<()>,
        timeout: std::time::Duration,
    ) -> Option<MutexGuard<'a, ()>> {
        mutex.try_lock().or_else(|| {
            (!timeout.is_zero())
                .then(|| self.wait(|| mutex.try_lock_for(timeout)))
                .flatten()
        })
    }

    fn any(&self) -> bool {
        self.0.load(Ordering::Acquire) > 0
    }
}

pub struct TransitionDomain {
    inner: Arc<Mutex<()>>,
    waiters: Waiters,
    #[cfg(any(test, feature = "test-seam"))]
    acquisitions: Arc<AtomicUsize>,
}

impl TransitionDomain {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::default(),
            waiters: Waiters::default(),
            #[cfg(any(test, feature = "test-seam"))]
            acquisitions: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[must_use]
    pub fn authority(&self) -> TransitionAuthority {
        TransitionAuthority {
            inner: Arc::clone(&self.inner),
            waiters: self.waiters.clone(),
        }
    }

    #[must_use]
    pub fn stable_read(&self) -> StableRead {
        StableRead {
            inner: Arc::clone(&self.inner),
            waiters: self.waiters.clone(),
            #[cfg(any(test, feature = "test-seam"))]
            acquisitions: Arc::clone(&self.acquisitions),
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
    inner: Arc<Mutex<()>>,
    waiters: Waiters,
}

impl TransitionAuthority {
    pub fn try_lock_for(
        &self,
        timeout: std::time::Duration,
    ) -> Option<TransitionAuthorityGuard<'_>> {
        self.waiters
            .try_lock_for(&self.inner, timeout)
            .map(|guard| TransitionAuthorityGuard { _guard: guard })
    }

    pub fn lock(&self) -> TransitionAuthorityGuard<'_> {
        TransitionAuthorityGuard {
            _guard: self.waiters.lock(&self.inner),
        }
    }

    pub(crate) fn lock_owned(&self) -> ArcMutexGuard<RawMutex, ()> {
        self.inner
            .try_lock_arc()
            .unwrap_or_else(|| self.waiters.wait(|| self.inner.lock_arc()))
    }

    #[must_use]
    pub fn contended(&self) -> bool {
        self.waiters.any()
    }
}

#[derive(Clone)]
pub struct StableRead {
    inner: Arc<Mutex<()>>,
    waiters: Waiters,
    #[cfg(any(test, feature = "test-seam"))]
    acquisitions: Arc<AtomicUsize>,
}

impl StableRead {
    pub fn try_lock_for(&self, timeout: std::time::Duration) -> Option<StableReadGuard<'_>> {
        let guard = self.waiters.try_lock_for(&self.inner, timeout)?;
        #[cfg(any(test, feature = "test-seam"))]
        self.acquisitions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(StableReadGuard { _guard: guard })
    }

    pub fn lock(&self) -> StableReadGuard<'_> {
        let guard = self.waiters.lock(&self.inner);
        #[cfg(any(test, feature = "test-seam"))]
        self.acquisitions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        StableReadGuard { _guard: guard }
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub fn lock_acquisitions(&self) -> usize {
        self.acquisitions.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn try_lock(&self) -> Option<StableReadGuard<'_>> {
        let guard = self.inner.try_lock()?;
        self.acquisitions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Some(StableReadGuard { _guard: guard })
    }
}

pub struct TransitionAuthorityGuard<'a> {
    _guard: MutexGuard<'a, ()>,
}

pub struct StableReadGuard<'a> {
    _guard: MutexGuard<'a, ()>,
}

#[cfg(test)]
mod tests {
    use super::TransitionDomain;
    use std::time::Duration;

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
}
