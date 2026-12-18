use super::CursorCommit;
use super::DerivedIndexWorkerError;
use super::PendingForward;
use super::Worker;
use crate::ConsumerCursorUpdate;
use crate::IndexCapabilities;
use crate::IndexError;
use crate::IndexWatermark;
use crate::IndexWatermarks;

impl Worker {
    pub(super) fn persist_chain_cursor(&self) -> Result<CursorCommit, DerivedIndexWorkerError> {
        if self.runtime.compact_filter_failure.read().is_some() {
            return Ok(CursorCommit::Settled);
        }
        let (fence, watermarks) = match self.writer.fenced_watermarks() {
            Ok(snapshot) => snapshot,
            Err(IndexError::ResetInProgress) => return Ok(CursorCommit::ResetRejected),
            Err(error) => return Err(DerivedIndexWorkerError::Index(error)),
        };
        let loaded_tip = self.applied_tip.load_full();
        let Some(target) = loaded_tip.as_deref() else {
            return Ok(CursorCommit::Settled);
        };
        let snapshot = self.chain_events.cursor();
        if snapshot.hash != target.hash || snapshot.height != target.height {
            return Ok(CursorCommit::Settled);
        }
        let expected = IndexWatermark {
            height: snapshot.height,
            hash: snapshot.hash.to_le_bytes(),
        };
        if !watermarks.is_aligned(self.enabled, Some(expected)) {
            return Ok(CursorCommit::NotAligned);
        }
        let bytes = snapshot.to_bytes();
        if self
            .writer
            .consumer_cursor()
            .map_err(DerivedIndexWorkerError::Index)?
            .is_some_and(|stored| stored == bytes)
        {
            return Ok(CursorCommit::Settled);
        }
        match self.writer.commit_consumer_cursor(fence, &bytes) {
            Ok(()) => Ok(CursorCommit::Settled),
            Err(IndexError::ResetInProgress) => Ok(CursorCommit::ResetRejected),
            Err(IndexError::StaleIndexState) => Ok(CursorCommit::NotAligned),
            Err(error) => Err(DerivedIndexWorkerError::Index(error)),
        }
    }

    pub(super) fn sync_and_commit(
        &self,
        state: PendingForward,
    ) -> Result<Option<IndexWatermark>, DerivedIndexWorkerError> {
        let PendingForward {
            fence,
            watermarks,
            batch,
            ..
        } = state;
        if batch.is_empty() {
            return Ok(None);
        }
        let endpoint = batch
            .watermark()
            .ok_or(DerivedIndexWorkerError::PendingDurableChanged)?;
        if !self.current_chain_covers(endpoint) {
            return Ok(None);
        }
        if let Some(store) = self.body_store.as_ref() {
            store.sync().map_err(DerivedIndexWorkerError::Storage)?;
            store
                .flush_index()
                .map_err(DerivedIndexWorkerError::Storage)?;
        }
        if !self.current_chain_covers(endpoint) {
            return Ok(None);
        }
        let capabilities = batch
            .capabilities()
            .ok_or(DerivedIndexWorkerError::PendingDurableChanged)?;
        let cursor = self.cursor_for_result(capabilities, Some(endpoint), watermarks);
        #[cfg(any(test, feature = "test-seam"))]
        self.runtime
            .fixture_index_work(super::FixtureIndexWork::FinalCursorResolved);
        if self.runtime.should_stop() || self.shutdown.is_triggered() {
            return Ok(None);
        }
        let watermark = match self.writer.commit_forward_with_cursor(
            fence,
            batch,
            cursor.as_ref().map_or(ConsumerCursorUpdate::Keep, |bytes| {
                ConsumerCursorUpdate::Set(bytes.as_slice())
            }),
        ) {
            Ok(watermark) => watermark,
            Err(IndexError::ResetInProgress) => {
                tracing::debug!("index reset rejected a stale forward batch");
                return Ok(None);
            }
            Err(IndexError::StaleIndexState) => {
                tracing::debug!("index CAS lost with unchanged reset; re-deriving");
                return Ok(None);
            }
            Err(error) => return Err(DerivedIndexWorkerError::Index(error)),
        };
        if capabilities.contains(crate::IndexCapability::CompactFilters) {
            self.runtime.notify_filter_readers();
        }
        Ok(Some(watermark))
    }

    fn current_chain_covers(&self, endpoint: IndexWatermark) -> bool {
        self.applied_tip
            .load_full()
            .as_deref()
            .is_some_and(|tip| self.watermark_is_on_target_chain(endpoint, tip))
    }

    pub(super) fn cursor_for_result(
        &self,
        capabilities: IndexCapabilities,
        result: Option<IndexWatermark>,
        mut watermarks: IndexWatermarks,
    ) -> Option<[u8; crate::reconcile::CURSOR_BYTE_LEN]> {
        if self.runtime.compact_filter_failure.read().is_some() {
            return None;
        }
        let snapshot = self.chain_events.cursor();
        let result = result?;
        if result.height != snapshot.height || result.hash != snapshot.hash.to_le_bytes() {
            return None;
        }
        for capability in capabilities.iter() {
            watermarks.set(capability, Some(result));
        }
        let aligned = watermarks.is_aligned(self.enabled, Some(result));
        aligned.then(|| snapshot.to_bytes())
    }

    #[expect(
        clippy::expect_used,
        reason = "caller guarantees pending batch is present"
    )]
    pub(super) fn commit_pending(
        &self,
        pending: &mut Option<PendingForward>,
    ) -> Result<bool, DerivedIndexWorkerError> {
        let state = pending.take().expect("commit_pending has a pending batch");
        Ok(self.sync_and_commit(state)?.is_some())
    }
}
