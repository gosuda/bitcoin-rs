use std::sync::{Arc, Weak};

use bitcoin_rs_chain::chain::TipSnapshot;
use bitcoin_rs_consensus::primitives::BlockImage;
use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_mempool::MempoolObserver;
use bitcoin_rs_mempool::MutationEnvelope;
use bitcoin_rs_mempool::MutationResult;
use parking_lot::RwLock;

use crate::mining::MempoolSequenceWake;
use crate::mining::MiningControl;

#[cfg(feature = "pool")]
#[derive(Default)]
struct PoolWorker {
    thread: Weak<std::thread::Thread>,
    last_membership_wake: Option<std::time::Instant>,
}

#[derive(Default)]
pub struct MiningGenerationSignal {
    coordinator: RwLock<Option<Weak<dyn MiningControl>>>,
    sequence_wake: RwLock<Option<Weak<dyn MempoolSequenceWake>>>,
    #[cfg(feature = "pool")]
    pool_worker: parking_lot::Mutex<PoolWorker>,
}

impl MiningGenerationSignal {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn attach(&self, coordinator: &Arc<dyn MiningControl>) {
        *self.coordinator.write() = Some(Arc::downgrade(coordinator));
    }

    pub fn attach_sequence_wake(&self, wake: &Arc<dyn MempoolSequenceWake>) {
        *self.sequence_wake.write() = Some(Arc::downgrade(wake));
    }

    #[cfg(feature = "pool")]
    pub const POOL_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);

    #[cfg(feature = "pool")]
    pub fn attach_pool_worker(&self, worker: &Arc<std::thread::Thread>) {
        *self.pool_worker.lock() = PoolWorker {
            thread: Arc::downgrade(worker),
            last_membership_wake: None,
        };
    }

    #[cfg(all(feature = "pool", any(test, feature = "test-seam")))]
    pub fn set_membership_wake_age_for_test(&self, age: std::time::Duration) {
        self.pool_worker.lock().last_membership_wake = Some(
            std::time::Instant::now()
                .checked_sub(age)
                .unwrap_or_else(std::time::Instant::now),
        );
    }

    #[cfg(feature = "pool")]
    fn wake_pool(&self) {
        let worker = self.pool_worker.lock().thread.upgrade();
        if let Some(worker) = worker {
            worker.unpark();
        }
    }

    #[cfg(feature = "pool")]
    fn wake_pool_for_membership(&self) {
        let mut worker = self.pool_worker.lock();
        if worker
            .last_membership_wake
            .is_some_and(|last| last.elapsed() < Self::POOL_REFRESH_INTERVAL)
        {
            return;
        }
        if let Some(thread) = worker.thread.upgrade() {
            worker.last_membership_wake = Some(std::time::Instant::now());
            thread.unpark();
        }
    }

    fn publish_to_coordinator(&self) {
        if let Some(coordinator) = self.coordinator.read().as_ref().and_then(Weak::upgrade) {
            coordinator.publish_generation();
        }
    }

    pub fn publish_generation(&self) {
        self.publish_to_coordinator();
        #[cfg(feature = "pool")]
        self.wake_pool();
    }

    pub fn publish_generation_from(&self, sequence: u64) {
        if let Some(wake) = self.sequence_wake.read().as_ref().and_then(Weak::upgrade) {
            wake.publish_generation_from(sequence);
        } else {
            self.publish_to_coordinator();
        }
        #[cfg(feature = "pool")]
        self.wake_pool_for_membership();
    }

    pub fn stage_tip(&self, tip: &TipSnapshot, block: &BlockImage) {
        if let Some(wake) = self.sequence_wake.read().as_ref().and_then(Weak::upgrade) {
            wake.stage_tip(tip, block);
        }
    }

    pub fn publish_block_generation(&self, tip_hash: Hash256, removals: &MutationResult) {
        if let Some(wake) = self.sequence_wake.read().as_ref().and_then(Weak::upgrade) {
            wake.publish_block_generation(tip_hash, removals);
            #[cfg(feature = "pool")]
            self.wake_pool();
        } else {
            self.publish_generation();
        }
    }
}

impl MempoolObserver for MiningGenerationSignal {
    fn on_mutation(&self, envelope: &MutationEnvelope) {
        let result = &envelope.result;
        let wake_sequence = result
            .sequence_of(result.changes.len().saturating_sub(1))
            .unwrap_or(result.sequence_base);
        self.publish_generation_from(wake_sequence);
    }
}
