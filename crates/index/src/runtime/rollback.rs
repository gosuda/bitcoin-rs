use super::DerivedIndexWorkerError;
use super::UndoScripts;
use super::Worker;
use crate::ConsumerCursorUpdate;
use crate::IndexCapabilities;
use crate::IndexCapability;
use crate::IndexWatermark;
use crate::IndexWatermarks;
use crate::IndexWriteFence;
use crate::NoSpentScripts;
use crate::reconcile::ReconcileLeg;
use bitcoin_rs_chain::chain::TipSnapshot;
use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_consensus::{MAX_BLOCK_SERIALIZED_SIZE, MAX_BLOCK_WEIGHT};
use bitcoin_rs_storage::StorageError;
use bitcoin_rs_storage::pruning::HistoryUnavailable;

pub(super) fn index_ahead_capability_label(capabilities: IndexCapabilities) -> Option<String> {
    let names: Vec<&str> = capabilities.iter().map(IndexCapability::name).collect();
    (!names.is_empty()).then(|| names.join(","))
}

impl Worker {
    pub(super) fn reset_failed_live_index(
        &self,
        fence: &mut IndexWriteFence,
        watermarks: &mut IndexWatermarks,
    ) -> Result<(), DerivedIndexWorkerError> {
        if !self.enabled.contains(IndexCapability::ScriptLive) {
            return Ok(());
        }
        if self.runtime.script_live_failure.read().is_some()
            && self.runtime.undo_gaps.read()[IndexCapability::ScriptLive.index()].is_none()
            && watermarks.script_live.is_some()
        {
            self.writer
                .reset_capabilities(IndexCapabilities::SCRIPT_LIVE)
                .map_err(DerivedIndexWorkerError::Index)?;
            let (next_fence, next_watermarks) = self
                .writer
                .fenced_watermarks()
                .map_err(DerivedIndexWorkerError::Index)?;
            *fence = next_fence;
            *watermarks = next_watermarks;
        }
        Ok(())
    }

    pub(super) fn reset_for_rebuild(
        &self,
        capabilities: IndexCapabilities,
    ) -> Result<(IndexWriteFence, IndexWatermarks), DerivedIndexWorkerError> {
        self.writer
            .reset_capabilities(capabilities)
            .map_err(DerivedIndexWorkerError::Index)?;
        self.runtime
            .publish_leg(capabilities, ReconcileLeg::Rebuilding);
        self.writer
            .fenced_watermarks()
            .map_err(DerivedIndexWorkerError::Index)
    }

    pub(super) fn report_index_ahead(
        &self,
        capabilities: IndexCapabilities,
        watermark: IndexWatermark,
        target: &TipSnapshot,
    ) -> Result<(), DerivedIndexWorkerError> {
        let Some(capability) = index_ahead_capability_label(capabilities) else {
            return Ok(());
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.reporter
            .report_index_ahead(
                &capability,
                watermark.height,
                target.height,
                &target.hash.to_string_be(),
                &Hash256::from_le_bytes(&watermark.hash).to_string_be(),
                watermark.height.saturating_sub(target.height),
                now,
            )
            .map_err(DerivedIndexWorkerError::RollbackEvidence)
    }

    pub(super) fn rollback_one(
        &self,
        fence: IndexWriteFence,
        watermarks: IndexWatermarks,
        capabilities: IndexCapabilities,
        watermark: IndexWatermark,
    ) -> Result<Option<IndexWatermark>, DerivedIndexWorkerError> {
        let capabilities = crate::index::tail_rollback_group(watermarks, capabilities);
        let watermark_hash = Hash256::from_le_bytes(&watermark.hash);
        let lease = match self.history.request_history(watermark.height) {
            Ok(lease) => lease,
            Err(error @ HistoryUnavailable::Pruned { .. }) => {
                if capabilities.contains(IndexCapability::CompactFilters) {
                    return Err(DerivedIndexWorkerError::HistoryUnavailable(error));
                }
                return Err(DerivedIndexWorkerError::MissingBody {
                    height: watermark.height,
                    hash: watermark_hash,
                });
            }
            Err(error) => return Err(DerivedIndexWorkerError::HistoryUnavailable(error)),
        };
        let body = self.load_body(watermark.height, watermark_hash)?;
        let anchor = capabilities
            .contains(IndexCapability::ScriptLive)
            .then(|| self.live_anchor(watermark.height, watermark.hash))
            .transpose()?;
        lease.release();

        let spent: &dyn crate::SpentCoins =
            anchor.as_ref().map_or(&NoSpentScripts, |anchor| anchor);

        let prev = watermark.height.checked_sub(1).and_then(|height| {
            let hash = body.get(4..36)?.try_into().ok()?;
            Some(IndexWatermark { height, hash })
        });

        if self.runtime.should_stop() {
            return Err(DerivedIndexWorkerError::Stopped);
        }
        let cursor = self.cursor_for_result(capabilities, prev, watermarks);
        let cursor = cursor
            .as_ref()
            .map_or(ConsumerCursorUpdate::Clear, |bytes| {
                ConsumerCursorUpdate::Set(bytes.as_slice())
            });
        self.writer
            .commit_rollback_one_for_with_cursor_with_spent_scripts(
                fence,
                capabilities,
                prev,
                &body,
                cursor,
                spent,
            )
            .map_err(DerivedIndexWorkerError::Index)?;
        Ok(prev)
    }

    fn load_body(&self, height: u32, hash: Hash256) -> Result<Vec<u8>, DerivedIndexWorkerError> {
        let Some(store) = self.body_store.as_ref() else {
            return Err(DerivedIndexWorkerError::NoBodyStore);
        };
        let body = store
            .load_block_body_bounded(
                height,
                hash,
                usize::try_from(MAX_BLOCK_SERIALIZED_SIZE).unwrap_or(usize::MAX),
            )
            .map_err(|error| {
                DerivedIndexWorkerError::Storage(StorageError::backend(error.to_string()))
            })?;
        body.ok_or(DerivedIndexWorkerError::HistoryUnavailable(
            HistoryUnavailable::Missing,
        ))
    }

    fn live_anchor(
        &self,
        height: u32,
        hash_bytes: [u8; 32],
    ) -> Result<UndoScripts, DerivedIndexWorkerError> {
        if height == 0 {
            return Ok(UndoScripts {
                coins: hashbrown::HashMap::new(),
            });
        }
        let hash = Hash256::from_le_bytes(&hash_bytes);
        let limit = super::catch_up::MAX_UNDO_BYTES.saturating_add(MAX_BLOCK_SERIALIZED_SIZE);
        let bytes = self
            .load_replay_undo(height, hash, limit)?
            .ok_or(DerivedIndexWorkerError::UndoUnavailable { height, hash })?;
        let max_restores =
            usize::try_from(MAX_BLOCK_WEIGHT / (4 * 41) + MAX_BLOCK_WEIGHT / (4 * 9))
                .unwrap_or(usize::MAX);
        UndoScripts::from_undo_bytes_bounded(&bytes, hash, max_restores)
            .map_err(|_| DerivedIndexWorkerError::UndoUnavailable { height, hash })
    }
}
