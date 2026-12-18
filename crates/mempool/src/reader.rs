use std::sync::Arc;

use parking_lot::RwLock;
#[cfg(any(test, feature = "test-seam"))]
use parking_lot::RwLockWriteGuard;

use crate::{FeeRate, Mempool};

#[derive(Clone, Debug)]
pub struct MempoolReader {
    inner: Arc<RwLock<Mempool>>,
}

impl MempoolReader {
    #[must_use]
    pub const fn new(inner: Arc<RwLock<Mempool>>) -> Self {
        Self { inner }
    }

    pub fn read(&self) -> parking_lot::RwLockReadGuard<'_, Mempool> {
        self.inner.read()
    }

    pub fn read_until_cancelled(
        &self,
        stop: &bitcoin_rs_consensus::latch::LatchReader,
    ) -> Option<parking_lot::RwLockReadGuard<'_, Mempool>> {
        while !stop.is_triggered() {
            if let Some(pool) = self
                .inner
                .try_read_for(std::time::Duration::from_millis(10))
            {
                return (!stop.is_triggered()).then_some(pool);
            }
        }
        None
    }

    #[must_use]
    pub fn estimate_smart_fee(&self, blocks: u32, conservative: bool) -> Option<FeeRate> {
        self.read().estimate_smart_fee(blocks, conservative)
    }

    #[must_use]
    pub fn estimate_raw_fee(&self, blocks: u32, threshold: f64) -> [Option<FeeRate>; 3] {
        self.read().estimate_raw_fee(blocks, threshold)
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn write(&self) -> RwLockWriteGuard<'_, Mempool> {
        self.inner.write()
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub fn raw_handle(&self) -> &Arc<RwLock<Mempool>> {
        &self.inner
    }
}

impl From<Arc<RwLock<Mempool>>> for MempoolReader {
    fn from(inner: Arc<RwLock<Mempool>>) -> Self {
        Self::new(inner)
    }
}
