use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
#[cfg(any(test, feature = "test-seam"))]
use parking_lot::RwLockWriteGuard;
use parking_lot::{RwLock, RwLockReadGuard};

use crate::{BlockTree, TipSnapshot};

/// Cloneable, read-only access to one published chain tip.
///
/// The publication cell stays private, so consumers can observe snapshots but
/// cannot publish a different tip.
#[derive(Clone)]
pub struct TipReader {
    inner: Arc<ArcSwapOption<TipSnapshot>>,
}

impl TipReader {
    /// Wraps a publication cell without exposing it again.
    #[must_use]
    pub const fn new(inner: Arc<ArcSwapOption<TipSnapshot>>) -> Self {
        Self { inner }
    }

    /// Loads the current tip snapshot.
    #[must_use]
    pub fn load_full(&self) -> Option<Arc<TipSnapshot>> {
        self.inner.load_full()
    }

    /// Publishes a fixture tip. Not present in production builds.
    #[cfg(any(test, feature = "test-seam"))]
    pub fn store(&self, tip: Option<Arc<TipSnapshot>>) {
        self.inner.store(tip);
    }
}

/// Cloneable, read-only access to the authoritative block tree.
///
/// Only a read guard is obtainable from this capability, and every `&self`
/// tree accessor is a pure read — the tip publication cell is only shared
/// through `&mut` access. Header admission and all other tree mutation stay
/// with the chainstate owner.
#[derive(Clone)]
pub struct BlockTreeReader {
    inner: Arc<RwLock<BlockTree>>,
}

impl BlockTreeReader {
    /// Wraps a block tree without exposing its write lock.
    #[must_use]
    pub const fn new(inner: Arc<RwLock<BlockTree>>) -> Self {
        Self { inner }
    }

    /// Acquires a shared tree guard.
    pub fn read(&self) -> RwLockReadGuard<'_, BlockTree> {
        self.inner.read()
    }

    /// Acquires a fixture-only write guard. Not present in production builds.
    #[cfg(any(test, feature = "test-seam"))]
    pub fn write(&self) -> RwLockWriteGuard<'_, BlockTree> {
        self.inner.write()
    }
}

/// Read-only view of chain-mutation admission closure.
///
/// PRE: the flag's owner controls all writes.
/// POST: this handle can observe the flag but cannot mutate it.
/// INVARIANT: no method on this type exposes the atomic.
#[derive(Clone)]
#[must_use]
pub struct RecoveryClosedFlag(Arc<AtomicBool>);

impl RecoveryClosedFlag {
    /// Builds a read-only view over an admission-closed flag.
    ///
    /// PRE: the caller retains write ownership of `flag`.
    /// POST: the returned handle can observe the flag but cannot mutate it.
    /// INVARIANT: no method on this type exposes the atomic.
    #[must_use]
    pub fn new(flag: Arc<AtomicBool>) -> Self {
        Self(flag)
    }

    /// Builds a standalone, open flag for a context without a chainstate.
    ///
    /// PRE: none.
    /// POST: the returned handle initially reports open.
    /// INVARIANT: the flag has no writer outside the handle's construction.
    #[must_use]
    pub fn open() -> Self {
        Self::new(Arc::new(AtomicBool::new(false)))
    }

    /// Reports whether chain mutation admission is closed.
    ///
    /// PRE: none.
    /// POST: reads the flag with acquire ordering.
    /// INVARIANT: this view never changes admission state.
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}
