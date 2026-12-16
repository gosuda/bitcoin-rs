use super::catch_up::{PrefixStop, prepare_replay};
use super::{BlockIdentity, DerivedIndexRuntime, DerivedIndexWorkerError, ReconcileAction, Worker};
use crate::{IndexCapabilities, IndexWatermark, IndexWriteFence};
use bitcoin_rs_chain::DisconnectOutcome;
use bitcoin_rs_chain::chain::TipSnapshot;
use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_storage::pruning::HistoryUnavailable;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) struct Disconnects {
    limit: usize,
    completed: AtomicU64,
    blocks: Mutex<BTreeMap<(u32, Hash256), Hash256>>,
}

impl Disconnects {
    pub(super) fn new(cutover: u32) -> Self {
        Self {
            limit: usize::try_from(cutover).unwrap_or(usize::MAX),
            completed: AtomicU64::new(0),
            blocks: Mutex::default(),
        }
    }

    pub(super) fn revision(&self) -> u64 {
        self.completed.load(Ordering::Acquire)
    }

    fn finish(&self, height: u32, hash: Hash256) {
        let mut blocks = self.blocks.lock();
        blocks.remove(&(height, hash));
        self.completed.fetch_add(1, Ordering::Release);
    }
}

impl DerivedIndexRuntime {
    pub fn note_filter_disconnect(&self, outcome: &DisconnectOutcome, parent: &TipSnapshot) {
        let Some(queue) = self.disconnected_filters.get() else {
            return;
        };
        let Some(height) = parent.height.checked_add(1) else {
            return;
        };
        let key = (height, outcome.hash);
        let mut blocks = queue.blocks.lock();
        if blocks.len() >= queue.limit && !blocks.contains_key(&key) {
            drop(blocks);
            metrics::counter!("index.filters.disconnects_dropped").increment(1);
            return;
        }
        blocks.insert(key, parent.hash);
    }

    pub(super) fn filter_pending(&self, height: u32, hash: Hash256, observed: u64) -> bool {
        self.disconnected_filters.get().is_some_and(|queue| {
            let blocks = queue.blocks.lock();
            blocks.contains_key(&(height, hash)) || queue.revision() != observed
        })
    }

    pub(super) fn forget_filter_disconnects(&self) {
        if let Some(queue) = self.disconnected_filters.get() {
            let mut blocks = queue.blocks.lock();
            let abandoned = std::mem::take(&mut *blocks);
            queue.completed.fetch_add(1, Ordering::Release);
            drop(blocks);
            drop(abandoned);
            self.notify_filter_readers();
        }
    }
}

impl Worker {
    pub(super) fn retain_next_disconnect(
        &self,
        fence: IndexWriteFence,
    ) -> Result<Option<ReconcileAction>, DerivedIndexWorkerError> {
        let Some(queue) = self.runtime.disconnected_filters.get() else {
            return Ok(None);
        };
        if self.runtime.compact_filter_failure.read().is_some() {
            return Ok(None);
        }
        let Some((height, hash, parent)) = queue
            .blocks
            .lock()
            .first_key_value()
            .map(|(&(height, hash), &parent)| (height, hash, parent))
        else {
            return Ok(None);
        };
        let Some(tip) = self.applied_tip.load_full() else {
            return Ok(Some(ReconcileAction::Stalled));
        };
        if !fence.covers_filter_tip(&tip) {
            return Ok(Some(ReconcileAction::Progressed));
        }
        if self.runtime.should_stop() || self.shutdown.is_triggered() {
            return Ok(Some(ReconcileAction::Stalled));
        }
        let block = BlockIdentity {
            height,
            hash: hash.to_le_bytes(),
            parent_hash: parent.to_le_bytes(),
        };
        match self.replay_disconnected_filter(fence, block) {
            Ok(ControlFlow::Break(())) => return Ok(Some(ReconcileAction::Stalled)),
            Ok(ControlFlow::Continue(())) => {}
            Err(DerivedIndexWorkerError::HistoryUnavailable(
                HistoryUnavailable::Missing
                | HistoryUnavailable::Reserved { .. }
                | HistoryUnavailable::Shutdown,
            )) => return Ok(Some(ReconcileAction::Stalled)),
            Err(
                error @ (DerivedIndexWorkerError::MissingBody { .. }
                | DerivedIndexWorkerError::UndoUnavailable { .. }
                | DerivedIndexWorkerError::HistoryUnavailable(HistoryUnavailable::Pruned {
                    ..
                })
                | DerivedIndexWorkerError::Index(crate::IndexError::MissingSpentCoin {
                    ..
                })),
            ) => {
                log::warn!(
                    target: "projection",
                    "disconnected filter history unavailable at height {height}: {error}"
                );
            }
            Err(error) => return Err(error),
        }
        queue.finish(height, hash);
        self.runtime.notify_filter_readers();
        Ok(Some(ReconcileAction::Progressed))
    }

    fn prepare_disconnected_filter(
        &self,
        block: BlockIdentity,
    ) -> Result<Option<crate::PreparedBlock>, DerivedIndexWorkerError> {
        let store = self
            .body_store
            .as_ref()
            .ok_or(DerivedIndexWorkerError::NoBodyStore)?;
        let mut reader = store.reader()?;
        let work = match self.load_replay_work(reader.as_mut(), block, true, 0)? {
            ControlFlow::Continue(work) => work,
            ControlFlow::Break(PrefixStop::MissingBody) => {
                return Err(DerivedIndexWorkerError::MissingBody {
                    height: block.height,
                    hash: Hash256::from_le_bytes(&block.hash),
                });
            }
            ControlFlow::Break(_) => return Ok(None),
        };
        let Some(_permit) = self.cpu_slot() else {
            return Ok(None);
        };
        Ok(Some(prepare_replay(
            work,
            IndexCapabilities::COMPACT_FILTERS,
        )??))
    }

    fn replay_disconnected_filter(
        &self,
        fence: IndexWriteFence,
        block: BlockIdentity,
    ) -> Result<ControlFlow<()>, DerivedIndexWorkerError> {
        let mark = IndexWatermark {
            height: block.height,
            hash: block.hash,
        };
        if self.writer.filter_header_for(mark)?.is_some() {
            return Ok(ControlFlow::Continue(()));
        }
        let parent = IndexWatermark {
            height: block.height.saturating_sub(1),
            hash: block.parent_hash,
        };
        let Some(previous) = self.writer.filter_header_for(parent)? else {
            if self
                .runtime
                .disconnected_filters
                .get()
                .is_some_and(|queue| {
                    queue
                        .blocks
                        .lock()
                        .contains_key(&(parent.height, Hash256::from_le_bytes(&parent.hash)))
                })
            {
                return Ok(ControlFlow::Break(()));
            }
            log::warn!(
                target: "projection",
                "disconnected filter at height {} has no retained parent",
                block.height
            );
            return Ok(ControlFlow::Continue(()));
        };
        let history = self.history.request_history(block.height)?;
        let Some(prepared) = self.prepare_disconnected_filter(block)? else {
            return Ok(ControlFlow::Break(()));
        };
        if prepared.parent_hash != block.parent_hash {
            return Err(crate::IndexError::BlockIdentityMismatch {
                height: parent.height,
                expected: parent.hash,
                actual: prepared.parent_hash,
            }
            .into());
        }
        if self.runtime.should_stop() || self.shutdown.is_triggered() || history.floor().is_none() {
            return Ok(ControlFlow::Break(()));
        }
        self.writer
            .retain_replayed_filter(fence, prepared, previous)?;
        Ok(ControlFlow::Continue(()))
    }
}
