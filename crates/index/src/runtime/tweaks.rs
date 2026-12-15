use super::catch_up::prefetch_replay;
use super::{
    BlockIdentity, DerivedIndexWorkerError, PREPARE_CHUNK_BLOCKS, PREPARE_CHUNK_BYTES,
    ReconcileAction, UndoScripts, Worker,
};
use crate::index::{BuildCredit, committed_tweak_block};
use crate::types::{TWEAK_ROW_BYTES, TweakIndexError};
use crate::{IndexError, IndexWatermark};
use bitcoin_rs_chain::chain::{TipSnapshot, softfork_state};
use bitcoin_rs_consensus::BlockRuleContext;
use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Network};
use bitcoin_rs_storage::block_body::BlockBodyReader;
use bitcoin_rs_storage::pruning::HistoryLease;
use bitcoin_rs_storage::{BoundedReadError, CommittedBlock, StorageError};
use std::ops::ControlFlow;

struct TweakReplay<'a> {
    network: Network,
    history: HistoryLease,
    reader: Box<dyn BlockBodyReader + 'a>,
}

impl Worker {
    pub(super) fn reconcile_tweaks(
        &self,
        network: Network,
    ) -> Result<ReconcileAction, DerivedIndexWorkerError> {
        match self.tweak_pass(network) {
            Err(
                DerivedIndexWorkerError::HistoryUnavailable(_)
                | DerivedIndexWorkerError::UndoUnavailable { .. }
                | DerivedIndexWorkerError::Index(IndexError::MissingSpentCoin { .. })
                | DerivedIndexWorkerError::Tweaks(
                    TweakIndexError::NotReady { .. }
                    | TweakIndexError::Read(BoundedReadError::Storage(_))
                    | TweakIndexError::Index(
                        IndexError::ResetInProgress
                        | IndexError::StaleIndexState
                        | IndexError::Storage(StorageError::Io(_) | StorageError::Backend(_)),
                    ),
                ),
            ) => Ok(ReconcileAction::Stalled),
            result => result,
        }
    }

    fn tweak_pass(&self, network: Network) -> Result<ReconcileAction, DerivedIndexWorkerError> {
        if self.runtime.should_stop() || self.shutdown.is_triggered() {
            return Ok(ReconcileAction::Stalled);
        }
        let current = self.writer.block_tweaks_watermark()?;
        let target = self.applied_tip.load_full();
        if let Some(mark) = current
            && target
                .as_deref()
                .is_none_or(|tip| !self.watermark_is_on_target_chain(mark, tip))
        {
            return self.rewind_tweaks(mark);
        }
        let Some(target) = target else {
            return Ok(ReconcileAction::CaughtUp);
        };
        if current.is_some_and(|mark| mark.height == target.height) {
            return Ok(ReconcileAction::CaughtUp);
        }
        let start = current.map_or(0, |mark| mark.height + 1);
        self.advance_tweaks(network, &target, start)
    }

    fn rewind_tweaks(
        &self,
        mark: IndexWatermark,
    ) -> Result<ReconcileAction, DerivedIndexWorkerError> {
        let Some(_permit) = self.cpu_slot() else {
            return Ok(ReconcileAction::Stalled);
        };
        let Some(_credit) = BuildCredit::acquire(
            self.build_charge.as_ref(),
            u64::try_from(TWEAK_ROW_BYTES).unwrap_or(u64::MAX),
        ) else {
            return Ok(ReconcileAction::Stalled);
        };
        self.writer.rollback_block_tweaks(mark)?;
        Ok(ReconcileAction::Progressed)
    }

    fn advance_tweaks(
        &self,
        network: Network,
        target: &TipSnapshot,
        start: u32,
    ) -> Result<ReconcileAction, DerivedIndexWorkerError> {
        let history = self.history.request_history(start)?;
        let end = start
            .saturating_add(u32::try_from(PREPARE_CHUNK_BLOCKS - 1).unwrap_or(u32::MAX))
            .min(target.height);
        let identities = self.collect_target_chain(target, start, end)?;
        if !self.has_facts_gap() && self.facts_rx.as_ref().is_some_and(|rx| !rx.is_empty()) {
            let Some(_permit) = self.cpu_slot() else {
                return Ok(ReconcileAction::Stalled);
            };
            self.drain_facts_into_buffer();
        }
        let store = self
            .body_store
            .as_ref()
            .ok_or(DerivedIndexWorkerError::NoBodyStore)?;
        let mut reader = store.reader()?;
        prefetch_replay(reader.as_mut(), &identities)?;
        let mut replay = TweakReplay {
            network,
            history,
            reader,
        };
        let mut bytes = 0_u64;
        let mut remaining = identities.as_slice();
        while let Some((&identity, rest)) = remaining.split_first() {
            let Some(admitted) = self.ingest_tweak(&mut replay, identity, remaining)? else {
                return Ok(ReconcileAction::Stalled);
            };
            remaining = rest;
            bytes = bytes.saturating_add(admitted);
            if bytes >= u64::try_from(PREPARE_CHUNK_BYTES).unwrap_or(u64::MAX) {
                break;
            }
        }
        Ok(ReconcileAction::Progressed)
    }

    fn tweak_rules_on_target_chain(
        &self,
        network: Network,
        identity: BlockIdentity,
    ) -> Option<BlockRuleContext> {
        let tip = self.applied_tip.load_full()?;
        let tree = self.block_tree.read();
        let id = tree.node_at_height_from(tip.tip_id, identity.height)?;
        let node = tree.node(id).ok()?;
        if node.hash.as_byte_array() != &identity.hash {
            return None;
        }
        let state = softfork_state(&tree, network, node.parent, identity.height);
        Some(BlockRuleContext {
            segwit_active: state.segwit_active,
        })
    }

    fn ingest_tweak(
        &self,
        replay: &mut TweakReplay<'_>,
        identity: BlockIdentity,
        identities: &[BlockIdentity],
    ) -> Result<Option<u64>, DerivedIndexWorkerError> {
        let interrupted = || {
            self.runtime.should_stop()
                || self.shutdown.is_triggered()
                || replay.history.floor().is_none()
        };
        if interrupted() {
            return Ok(None);
        }
        let queued = if self.has_facts_gap() {
            None
        } else {
            self.buffered_facts.lock().tweaks.matching(identities)
        };
        let ControlFlow::Continue(work) =
            self.load_replay_work(replay.reader.as_mut(), identity, queued.is_none(), 0)?
        else {
            return Ok(None);
        };
        let Some(_permit) = self.cpu_slot() else {
            return Ok(None);
        };
        let image = work.body?;
        let historical;
        let block = if let Some(block) = queued.as_deref() {
            block
        } else {
            let anchor = work.undo?.map_or_else(UndoScripts::empty, |record| {
                UndoScripts::from_undo_record(
                    record,
                    Hash256::from_le_bytes(&identity.hash),
                    work.undo_bounds.max_restores,
                )
            });
            historical = historical_tweak_block(identity, &image, &anchor)?;
            &historical
        };
        if interrupted() {
            return Ok(None);
        }
        let Some(rules) = self.tweak_rules_on_target_chain(replay.network, identity) else {
            return Ok(None);
        };
        self.writer.commit_block_tweaks(
            block,
            &image,
            rules,
            replay.network.is_taproot_active(identity.height),
        )?;
        if queued.is_some() {
            self.buffered_facts.lock().tweaks.advance();
        }
        replay.history.advance(identity.height.saturating_add(1));
        Ok(Some(work.credit.bytes))
    }
}

fn historical_tweak_block(
    identity: BlockIdentity,
    image: &BlockImage,
    anchor: &UndoScripts,
) -> Result<CommittedBlock, DerivedIndexWorkerError> {
    let block = committed_tweak_block(identity.height, identity.hash, image, anchor);
    Worker::require_readable_anchor(anchor, identity.height, identity.hash)?;
    Ok(block?)
}
