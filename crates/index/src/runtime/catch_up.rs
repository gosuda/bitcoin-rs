use super::BlockIdentity;
use super::ChunkAction;
use super::DerivedIndexWorkerError;
use super::ForwardLeg;
use super::IDENTITY_CHUNK_BLOCKS;
use super::PREPARE_CHUNK_BLOCKS;
use super::PREPARE_CHUNK_BYTES;
use super::PendingForward;
use super::ReconcileAction;
use super::UndoBounds;
use super::UndoScripts;
use super::Worker;
use crate::IndexCapabilities;
use crate::IndexCapability;
use crate::IndexError;
use crate::IndexWatermark;
use crate::IndexWatermarks;
use crate::IndexWriteFence;
use crate::NoSpentScripts;
use crate::PreparedBatch;
use crate::PreparedBlock;
use crate::index::{BuildCredit, PreparedFacts, QueuedFacts};
use crate::segment::format;
use bitcoin_rs_chain::chain::TipSnapshot;
use bitcoin_rs_consensus::verify_block::check_image_transaction_commitment;
use bitcoin_rs_consensus::{
    MAX_BLOCK_SERIALIZED_SIZE, MAX_BLOCK_WEIGHT, MAX_SCRIPT_SIZE,
    bip30::is_bip30_exception,
    primitives::{BlockImage, Hash256, encode, layout::decode_reservation, varint},
};
use bitcoin_rs_storage::block_body::BlockBodyReader;
use bitcoin_rs_storage::budget::BackgroundCpuPermit;
use bitcoin_rs_storage::pruning::{HistoryLease, HistoryUnavailable};
use bitcoin_rs_storage::utxo::contract::{block_image_input_outpoints, decode_undo_record_bounded};
use bitcoin_rs_storage::{BoundedReadError, Bytes, CommittedBlock, StorageError};
use parking_lot::Mutex;
use rayon::prelude::*;
use std::collections::VecDeque;
use std::mem::size_of;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Instant;

const FACTS_BUFFER_BYTES: u64 = 64 << 20;
const MANAGED_LAYOUT_BYTES_PER_ELEMENT: usize = 4
    * (size_of::<bitcoin_rs_storage::committed_facts::TxFacts>()
        + size_of::<bitcoin_rs_storage::SpentPrevout>()
        + size_of::<bitcoin_rs_storage::CreatedOutput>()
        + size_of::<bitcoin_rs_storage::utxo::contract::UtxoAdd>()
        + size_of::<(bitcoin_rs_consensus::primitives::OutPoint, super::UndoCoin)>()
        + size_of::<bitcoin_rs_consensus::primitives::OutPoint>()
        + size_of::<(Vec<Option<[u8; 32]>>, Vec<Option<[u8; 32]>>)>()
        + size_of::<Option<[u8; 32]>>()
        + size_of::<[u8; format::SPEND_DIR_KEY_LEN]>()
        + size_of::<u8>()
        + size_of::<([u8; 32], u32)>()
        + size_of::<(u32, format::ScriptStats)>()
        + size_of::<(u32, u32)>()
        + size_of::<(Vec<u8>, u64)>()
        + size_of::<(usize, usize)>());

const fn row_write_bytes(key: usize, value: usize) -> usize {
    4 * (size_of::<bitcoin_rs_storage::BatchOp>() + key + value + size_of::<(u32, u32, u32)>())
}

const LIVE_MUTATION_BYTES: usize = row_write_bytes(
    crate::types::SCRIPT_LIVE_ROW_SIZE,
    size_of::<crate::types::ScriptLiveCoin>(),
);
const _: () = assert!(usize::BITS <= u64::BITS);
#[expect(
    clippy::as_conversions,
    reason = "usize::MAX widens exactly to u64 because usize has at most 64 bits"
)]
const _: () = assert!(MAX_BLOCK_SERIALIZED_SIZE <= usize::MAX as u64);
#[expect(
    clippy::as_conversions,
    reason = "usize byte counts widen exactly to u64"
)]
const ROW_BUILD_BYTES_PER_ELEMENT: u64 = (crate::index::PROJECTION_LAYOUT_BYTES_PER_ELEMENT
    + MANAGED_LAYOUT_BYTES_PER_ELEMENT
    + row_write_bytes(format::TX_DIR_KEY_LEN, format::TX_DIR_VALUE_LEN)
    + row_write_bytes(format::TX_ORDINAL_KEY_LEN, format::TX_ORDINAL_VALUE_LEN)
    + row_write_bytes(format::SPEND_DIR_KEY_LEN, 0)
    + row_write_bytes(format::SCRIPT_DICT_KEY_LEN, format::SCRIPT_DICT_VALUE_LEN)
    + row_write_bytes(format::SCRIPT_POST_KEY_LEN, 1 + size_of::<u32>() + 2)
    + row_write_bytes(format::SCRIPT_STATS_KEY_LEN, format::SCRIPT_STATS_VALUE_LEN)
    + 2 * LIVE_MUTATION_BYTES) as u64;
const MIN_UNDO_RECORD_BYTES: u64 = 1 + 32 + 1 + 1;
const UNDO_PREFIX_BYTES: u64 = 1 + 32 + 2 * 10;
const UNDO_COIN_FIXED_BYTES: u64 = 36 + 10 + 3 + 6;
#[expect(
    clippy::as_conversions,
    reason = "MAX_SCRIPT_SIZE is a usize byte count and widens exactly to u64"
)]
const UNDO_COIN_BYTES: u64 = UNDO_COIN_FIXED_BYTES + MAX_SCRIPT_SIZE as u64;
const MAX_UNDO_INPUTS: u64 = MAX_BLOCK_WEIGHT / (4 * 41);
pub(super) const MAX_UNDO_BYTES: u64 = UNDO_PREFIX_BYTES + MAX_UNDO_INPUTS * UNDO_COIN_BYTES;

const INPUT_BUILD_BYTES_PER_WEIGHT: u64 =
    (ROW_BUILD_BYTES_PER_ELEMENT + 3 * UNDO_COIN_BYTES).div_ceil(4 * 41);
const TX_BUILD_BYTES_PER_WEIGHT: u64 = ROW_BUILD_BYTES_PER_ELEMENT.div_ceil(4 * 10);
const OUTPUT_BUILD_BYTES_PER_WEIGHT: u64 =
    (ROW_BUILD_BYTES_PER_ELEMENT + 3 * UNDO_COIN_FIXED_BYTES).div_ceil(4 * 9);
const ROW_BYTES_PER_WEIGHT: u64 = if INPUT_BUILD_BYTES_PER_WEIGHT > OUTPUT_BUILD_BYTES_PER_WEIGHT {
    INPUT_BUILD_BYTES_PER_WEIGHT
} else {
    OUTPUT_BUILD_BYTES_PER_WEIGHT
};
const BUILD_BYTES_PER_WEIGHT: u64 = if ROW_BYTES_PER_WEIGHT > TX_BUILD_BYTES_PER_WEIGHT {
    ROW_BYTES_PER_WEIGHT
} else {
    TX_BUILD_BYTES_PER_WEIGHT
};

/// IndexBuilder capacity needed to prepare and commit one admitted block without a preceding batch.
#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "MAX_BLOCK_SERIALIZED_SIZE fits usize and the reservation widens exactly to u64"
)]
pub const REPLAY_BUILD_CAPACITY_BYTES: u64 = decode_reservation(MAX_BLOCK_SERIALIZED_SIZE as usize)
    as u64
    + 6 * MAX_BLOCK_SERIALIZED_SIZE
    + MAX_BLOCK_WEIGHT * BUILD_BYTES_PER_WEIGHT
    + 3 * UNDO_PREFIX_BYTES
    + ROW_BUILD_BYTES_PER_ELEMENT;

pub(super) fn facts_build_bytes(block: &CommittedBlock) -> u64 {
    let mut elements = u64::try_from(block.txs.len()).unwrap_or(u64::MAX);
    let mut scripts = 0_u64;
    for tx in &block.txs {
        elements = elements.saturating_add(
            u64::try_from(tx.inputs.len().saturating_add(tx.outputs.len())).unwrap_or(u64::MAX),
        );
        for script in tx
            .inputs
            .iter()
            .map(|input| &input.script)
            .chain(tx.outputs.iter().map(|output| &output.script))
        {
            scripts = scripts.saturating_add(u64::try_from(script.len()).unwrap_or(u64::MAX));
        }
    }
    row_build_bytes(elements).saturating_add(scripts)
}

fn row_build_bytes(elements: u64) -> u64 {
    ROW_BUILD_BYTES_PER_ELEMENT.saturating_mul(elements.saturating_add(1))
}

struct ReplayBody {
    image: Result<BlockImage, IndexError>,
    credit: BuildCredit,
    raw_bytes: u64,
    layout: u64,
    elements: u64,
    undo_bounds: UndoBounds,
}

pub(super) struct ReplayWork {
    identity: BlockIdentity,
    pub(super) body: Result<BlockImage, IndexError>,
    pub(super) undo: Result<Option<Vec<u8>>, DerivedIndexWorkerError>,
    pub(super) credit: BuildCredit,
    prepared_bytes: u64,
    pub(super) undo_bounds: UndoBounds,
}

enum ReplaySlot {
    Work(ReplayWork),
    Outcome(AnchoredPreparation, UndoBounds),
    Empty,
}

pub(super) fn prefetch_replay(
    reader: &mut dyn BlockBodyReader,
    identities: &[BlockIdentity],
) -> Result<(), StorageError> {
    let requests: Vec<_> = identities
        .iter()
        .map(|identity| (identity.height, Hash256::from_le_bytes(&identity.hash)))
        .collect();
    reader.prefetch_positions_bounded(&requests)
}

fn replay_shape(
    body: &Result<BlockImage, IndexError>,
    height: u32,
    hash: Hash256,
) -> Result<(u64, u64, u64, usize), DerivedIndexWorkerError> {
    let Ok(image) = body else {
        return Ok((
            0,
            0,
            MAX_UNDO_BYTES,
            usize::try_from(MAX_UNDO_INPUTS).unwrap_or(usize::MAX),
        ));
    };
    let txs = u64::try_from(image.tx_count()).unwrap_or(u64::MAX);
    let mut elements = txs;
    let mut max_restores = 0_usize;
    let mut undo_bytes = UNDO_PREFIX_BYTES;
    let mut base = 80 + varint::encoded_len(txs);
    let replaces_coinbase = is_bip30_exception(height, hash);
    for tx in (0..image.tx_count()).map(|i| image.tx(i)) {
        base = base.saturating_add(tx.base_size());
        let count = tx.input_count().saturating_add(tx.output_count());
        elements = elements.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        if tx.is_coinbase() {
            if replaces_coinbase {
                max_restores = max_restores.saturating_add(tx.output_count());
                for index in 0..tx.output_count() {
                    let script = u64::try_from(tx.output_script(index).len()).unwrap_or(u64::MAX);
                    undo_bytes =
                        undo_bytes.saturating_add(UNDO_COIN_FIXED_BYTES.saturating_add(script));
                }
            }
        } else {
            max_restores = max_restores.saturating_add(tx.input_count());
            undo_bytes = undo_bytes.saturating_add(
                u64::try_from(tx.input_count())
                    .unwrap_or(u64::MAX)
                    .saturating_mul(UNDO_COIN_BYTES),
            );
        }
    }
    let weight = u64::try_from(base.saturating_mul(3).saturating_add(image.bytes().len()))
        .unwrap_or(u64::MAX);
    if weight > MAX_BLOCK_WEIGHT {
        return Err(DerivedIndexWorkerError::Storage(
            StorageError::CorruptBlockFrame("replay body exceeds consensus weight limit"),
        ));
    }
    let layout = u64::try_from(image.retained_heap_bytes()).unwrap_or(u64::MAX);
    Ok((layout, elements, undo_bytes, max_restores))
}

pub(super) fn prepare_replay(
    mut work: ReplayWork,
    capabilities: IndexCapabilities,
) -> AnchoredPreparation {
    let identity = work.identity;
    let image = match work.body {
        Ok(image) => image,
        Err(error) => return Ok(Err(error)),
    };
    let actual = image.block_hash().0.to_le_bytes();
    if actual != identity.hash {
        return Ok(Err(IndexError::BlockIdentityMismatch {
            height: identity.height,
            expected: identity.hash,
            actual,
        }));
    }
    let anchor = work.undo?.map(|bytes| {
        UndoScripts::from_undo_record(
            bytes,
            Hash256::from_le_bytes(&identity.hash),
            work.undo_bounds.max_restores,
        )
    });
    let spent: &dyn crate::SpentCoins = match &anchor {
        Some(anchor) => anchor,
        None => &NoSpentScripts,
    };
    let prepared =
        PreparedBlock::from_image(capabilities, identity.height, identity.hash, &image, spent);
    if let Some(anchor) = &anchor {
        Worker::require_readable_anchor(anchor, identity.height, identity.hash)?;
    }
    drop(anchor);
    Ok(prepared.map(|mut result| {
        work.credit.resize(work.prepared_bytes);
        result.build_credit = Some(work.credit);
        result
    }))
}

#[derive(Default)]
pub(super) struct FactsBuffer {
    ordinary: FactsQueue,
    #[cfg(feature = "silent-payments")]
    pub(super) tweaks: FactsQueue,
}

#[cfg(feature = "silent-payments")]
impl FactsBuffer {
    fn push_with_tweaks(&mut self, group: QueuedFacts, enabled: IndexCapabilities) {
        let ordinary = !enabled.is_empty() && self.ordinary.accepts(&group);
        if self.tweaks.accepts(&group) {
            let group = Arc::new(group);
            if ordinary {
                self.ordinary.push(Arc::clone(&group));
            }
            self.tweaks.push(group);
        } else if ordinary {
            self.ordinary.push(Arc::new(group));
        }
    }
}

#[derive(Default)]
pub(super) struct FactsQueue {
    groups: VecDeque<Arc<QueuedFacts>>,
    next: usize,
    bytes: u64,
}

impl FactsQueue {
    fn accepts(&self, group: &QueuedFacts) -> bool {
        self.bytes.saturating_add(group.bytes()) <= FACTS_BUFFER_BYTES
            && self.groups.len() < PREPARE_CHUNK_BLOCKS
            && !group.facts.blocks.is_empty()
    }

    fn push(&mut self, group: Arc<QueuedFacts>) {
        self.bytes += group.bytes();
        self.groups.push_back(group);
    }

    pub(super) fn advance(&mut self) {
        if let Some(group) = self.groups.front() {
            self.next += 1;
            if self.next == group.facts.blocks.len() {
                self.bytes -= group.bytes();
                self.groups.pop_front();
                self.next = 0;
            }
        }
    }

    pub(super) fn matching(&mut self, identities: &[BlockIdentity]) -> Option<PreparedFacts> {
        let identity = identities.first()?;
        while let Some(group) = self.groups.front() {
            let block = &group.facts.blocks[self.next];
            if block.height > identity.height {
                let offset = usize::try_from(block.height - identity.height).unwrap_or(usize::MAX);
                if let Some(expected) = identities.get(offset)
                    && (expected.hash != block.hash || expected.parent_hash != block.parent_hash)
                {
                    self.advance();
                    continue;
                }
                return None;
            }
            if block.height == identity.height
                && block.hash == identity.hash
                && block.parent_hash == identity.parent_hash
                && block.header[4..36] == identity.parent_hash
                && encode::double_sha256(&block.header).to_le_bytes() == identity.hash
            {
                return Some(PreparedFacts::Queued {
                    owner: Arc::clone(group),
                    index: self.next,
                });
            }
            self.advance();
        }
        None
    }

    fn next_offset(&self, height: u32) -> Option<usize> {
        let block = self.groups.front()?.facts.blocks.get(self.next)?;
        usize::try_from(block.height.checked_sub(height)?).ok()
    }
}

type AnchoredPreparation = Result<Result<PreparedBlock, IndexError>, DerivedIndexWorkerError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PrefixStop {
    Complete,
    Resource,
    MissingBody,
}

impl Worker {
    pub(super) fn collect_target_chain(
        &self,
        target: &TipSnapshot,
        start_height: u32,
        end_height: u32,
    ) -> Result<Vec<BlockIdentity>, DerivedIndexWorkerError> {
        let tree = self.block_tree.read();
        let capacity = usize::try_from(end_height.saturating_sub(start_height).saturating_add(1))
            .unwrap_or(usize::MAX);
        let mut identities = Vec::with_capacity(capacity);
        for height in start_height..=end_height {
            let node_id = tree
                .node_at_height_from(target.tip_id, height)
                .ok_or(DerivedIndexWorkerError::MissingTargetChain { height })?;
            let node = tree
                .node(node_id)
                .map_err(|_| DerivedIndexWorkerError::MissingTargetChain { height })?;
            let parent_hash = if height == 0 {
                [0_u8; 32]
            } else {
                let parent_id = tree
                    .parent_id(node_id)
                    .map_err(|_| DerivedIndexWorkerError::MissingTargetChain { height })?
                    .ok_or(DerivedIndexWorkerError::MissingTargetChain { height })?;
                let parent = tree
                    .node(parent_id)
                    .map_err(|_| DerivedIndexWorkerError::MissingTargetChain { height })?;
                *parent.hash.as_byte_array()
            };
            identities.push(BlockIdentity {
                height,
                hash: *node.hash.as_byte_array(),
                parent_hash,
            });
        }
        Ok(identities)
    }

    pub(super) fn catch_up_to(
        &self,
        target: &TipSnapshot,
        fence: IndexWriteFence,
        watermarks: IndexWatermarks,
        watermark: Option<IndexWatermark>,
        capabilities: IndexCapabilities,
        pending: &mut Option<PendingForward>,
    ) -> Result<ForwardLeg, DerivedIndexWorkerError> {
        if self.runtime.should_stop() {
            return Ok(ForwardLeg::Settled(ReconcileAction::Stalled));
        }

        let (mut state, start_height) =
            self.init_catch_up_state(pending, fence, watermarks, watermark, capabilities)?;
        let pass_history = match self.grant_leg_history(
            start_height,
            capabilities,
            target,
            &mut state,
            pending,
        )? {
            ControlFlow::Continue(lease) => lease,
            ControlFlow::Break(leg) => return Ok(leg),
        };
        if start_height > target.height {
            return self.commit_past_target(state, pass_history);
        }

        let chunk_end = start_height
            .saturating_add(IDENTITY_CHUNK_BLOCKS - 1)
            .min(target.height);
        let identities = self.collect_target_chain(target, start_height, chunk_end)?;
        let root = state
            .batch
            .watermark()
            .or(state.durable)
            .map_or([0; 32], |mark| mark.hash);
        if identities
            .first()
            .is_none_or(|identity| identity.parent_hash != root)
        {
            return Ok(ForwardLeg::Settled(ReconcileAction::Stalled));
        }
        if self.runtime.should_stop() {
            return Ok(ForwardLeg::Settled(ReconcileAction::Stalled));
        }
        let mut body_reader = None;
        if let Some(action) = self.process_prefetch_chunks(
            &identities,
            &mut body_reader,
            &mut state,
            pending,
            &pass_history,
        )? {
            return Ok(action);
        }

        let action = self.finish_catch_up(state, chunk_end, target, &pass_history, pending)?;
        Ok(ForwardLeg::Settled(action))
    }

    fn grant_leg_history(
        &self,
        start_height: u32,
        capabilities: IndexCapabilities,
        target: &TipSnapshot,
        state: &mut PendingForward,
        pending: &mut Option<PendingForward>,
    ) -> Result<ControlFlow<ForwardLeg, HistoryLease>, DerivedIndexWorkerError> {
        let action = match self.history.request_history(start_height) {
            Ok(lease) => return Ok(ControlFlow::Continue(lease)),
            Err(HistoryUnavailable::Pruned { below }) => {
                tracing::warn!(
                    below,
                    start_height,
                    "derived index needs history the pruning authority deleted"
                );
                *pending = None;
                if capabilities.contains(IndexCapability::CompactFilters) {
                    self.runtime.fail_compact_filters(
                        &DerivedIndexWorkerError::HistoryUnavailable(HistoryUnavailable::Pruned {
                            below,
                        }),
                    );
                    ReconcileAction::Progressed
                } else if capabilities.contains(IndexCapability::ScriptLive) {
                    self.runtime
                        .fail_script_live(&DerivedIndexWorkerError::ScriptLiveHistoryPruned);
                    ReconcileAction::Stalled
                } else {
                    self.rebuild_from_pruned(capabilities, below, target)?
                }
            }
            Err(error) => {
                if !state.batch.is_empty() {
                    *pending = Some(state.take(self.batch_limits));
                }
                tracing::debug!(%error, "derived index history grant deferred");
                ReconcileAction::Stalled
            }
        };
        Ok(ControlFlow::Break(ForwardLeg::Settled(action)))
    }

    fn prepare_and_admit_chunk<'a>(
        &'a self,
        identities: &mut &[BlockIdentity],
        body_reader: &mut Option<Box<dyn BlockBodyReader + 'a>>,
        state: &mut PendingForward,
        history: &HistoryLease,
        pending: &mut Option<PendingForward>,
    ) -> Result<ChunkAction, DerivedIndexWorkerError> {
        if self.runtime.should_stop() || self.shutdown.is_triggered() {
            return Ok(ChunkAction::Stalled);
        }
        if history.floor().is_none() {
            if !state.batch.is_empty() {
                *pending = Some(state.take(self.batch_limits));
            }
            return Ok(ChunkAction::Stalled);
        }

        let capabilities = state.capabilities;
        if !self.has_facts_gap() {
            if self.facts_rx.as_ref().is_some_and(|rx| !rx.is_empty()) {
                let Some(permit) = self.cpu_slot() else {
                    return self.stop_for_build_credit(state, history);
                };
                self.drain_facts_into_buffer();
                drop(permit);
            }
            let action = self.admit_facts_prefix(identities, state, history)?;
            if let Some(action) = action {
                return Ok(action);
            }
            if identities.is_empty() {
                return Ok(ChunkAction::Continue);
            }
        }
        let mut request_count = PREPARE_CHUNK_BLOCKS.min(identities.len());
        if !self.has_facts_gap()
            && let Some(first) = identities.first()
            && let Some(offset) = self
                .buffered_facts
                .lock()
                .ordinary
                .next_offset(first.height)
        {
            request_count = request_count.min(offset.max(1));
        }

        if body_reader.is_none() {
            let store = self
                .body_store
                .as_ref()
                .ok_or(DerivedIndexWorkerError::NoBodyStore)?;
            *body_reader = Some(store.reader().map_err(DerivedIndexWorkerError::Storage)?);
        }
        let Some(reader) = body_reader.as_mut() else {
            return Err(DerivedIndexWorkerError::NoBodyStore);
        };
        let replay = &identities[..request_count];
        prefetch_replay(reader.as_mut(), replay)?;
        let (bodies, stop) = self.load_body_prefix(reader.as_mut(), replay, state)?;
        if self.runtime.should_stop() || self.shutdown.is_triggered() {
            return Ok(ChunkAction::Stalled);
        }
        if bodies.is_empty() {
            return match stop {
                PrefixStop::Resource => self.stop_for_build_credit(state, history),
                PrefixStop::MissingBody => Ok(ChunkAction::MissingBody),
                PrefixStop::Complete => Ok(ChunkAction::Stalled),
            };
        }
        let loaded = bodies.len();
        let prepared = match self.prepare_subchunk(bodies, capabilities, state, pending)? {
            ControlFlow::Break(action) => return Ok(action),
            ControlFlow::Continue(prepared) => prepared,
        };
        if self.runtime.should_stop() || self.shutdown.is_triggered() {
            return Ok(ChunkAction::Stalled);
        }
        let count = prepared.len();
        let (admitted, action) =
            self.admit_prepared(prepared, &identities[..count], state, history)?;
        *identities = &identities[admitted..];
        if let Some(action) = action {
            return Ok(action);
        }
        if count < loaded {
            return self.stop_for_build_credit(state, history);
        }
        match stop {
            PrefixStop::Complete => Ok(ChunkAction::Continue),
            PrefixStop::MissingBody => Ok(ChunkAction::MissingBody),
            PrefixStop::Resource => self.stop_for_build_credit(state, history),
        }
    }

    pub(super) fn finish_catch_up(
        &self,
        state: PendingForward,
        chunk_end: u32,
        target: &TipSnapshot,
        history: &HistoryLease,
        pending: &mut Option<PendingForward>,
    ) -> Result<ReconcileAction, DerivedIndexWorkerError> {
        if chunk_end < target.height {
            *pending = Some(state);
            return Ok(ReconcileAction::Progressed);
        }

        let endpoint = state.endpoint();
        let latest = self.applied_tip.load_full();
        if latest.as_deref().is_some_and(|tip| {
            endpoint.height < tip.height && self.watermark_is_on_target_chain(endpoint, tip)
        }) {
            *pending = Some(state);
            return Ok(ReconcileAction::Progressed);
        }

        if latest.as_deref().is_some_and(|tip| {
            endpoint.height == tip.height && endpoint.hash == tip.hash.to_le_bytes()
        }) {
            *pending = Some(state);
            return Ok(ReconcileAction::Buffered);
        }

        if self.commit_forward(state, history)?.is_some() {
            Ok(ReconcileAction::Progressed)
        } else {
            Ok(ReconcileAction::Stalled)
        }
    }

    fn commit_forward(
        &self,
        state: PendingForward,
        history: &HistoryLease,
    ) -> Result<Option<IndexWatermark>, DerivedIndexWorkerError> {
        let capabilities = state.capabilities;
        let durable = self.sync_and_commit(state)?;
        if let Some(endpoint) = durable.as_ref() {
            history.advance(endpoint.height.saturating_add(1));
            if capabilities.contains(IndexCapability::ScriptLive) {
                self.runtime.clear_script_live();
            }
        }
        Ok(durable)
    }

    fn rebuild_from_pruned(
        &self,
        capabilities: IndexCapabilities,
        below: u32,
        target: &TipSnapshot,
    ) -> Result<ReconcileAction, DerivedIndexWorkerError> {
        let anchor_height = below - 1;
        if anchor_height > target.height {
            return Ok(ReconcileAction::Stalled);
        }
        let anchored = capabilities.without(IndexCapability::ScriptLive);
        let identity = if anchored.is_empty() {
            None
        } else {
            Some(
                self.collect_target_chain(target, anchor_height, anchor_height)?
                    .into_iter()
                    .next()
                    .ok_or(DerivedIndexWorkerError::MissingTargetChain {
                        height: anchor_height,
                    })?,
            )
        };
        self.reset_for_rebuild(capabilities)?;
        let Some(identity) = identity else {
            return Ok(ReconcileAction::Progressed);
        };
        self.writer
            .anchor_watermark(
                anchored,
                IndexWatermark {
                    height: anchor_height,
                    hash: identity.hash,
                },
                below,
            )
            .map_err(DerivedIndexWorkerError::Index)?;
        Ok(ReconcileAction::Progressed)
    }

    pub(super) fn has_facts_gap(&self) -> bool {
        self.facts_gap
            .as_ref()
            .is_some_and(|gap| gap.load(std::sync::atomic::Ordering::SeqCst))
    }

    pub(super) fn clear_buffered_facts(&self) {
        if let Some(rx) = &self.facts_rx {
            for facts in rx.try_iter().take(rx.len()) {
                drop(QueuedFacts::new(facts, self.facts_charge.clone()));
            }
        }
        *self.buffered_facts.lock() = FactsBuffer::default();
    }

    pub(super) fn drain_facts_into_buffer(&self) {
        if let Some(rx) = &self.facts_rx {
            let mut buffer = self.buffered_facts.lock();
            #[cfg(feature = "silent-payments")]
            let queue_tweaks = self.silent_payments.is_some() && !self.runtime.tweaks_failed();
            for facts in rx.try_iter().take(rx.len()) {
                let group = QueuedFacts::new(facts, self.facts_charge.clone());
                #[cfg(feature = "silent-payments")]
                if queue_tweaks {
                    buffer.push_with_tweaks(group, self.enabled);
                    continue;
                }
                if buffer.ordinary.accepts(&group) {
                    buffer.ordinary.push(Arc::new(group));
                }
            }
        }
    }

    fn admit_facts_prefix(
        &self,
        identities: &mut &[BlockIdentity],
        state: &mut PendingForward,
        history: &HistoryLease,
    ) -> Result<Option<ChunkAction>, DerivedIndexWorkerError> {
        while let Some(identity) = identities.first() {
            if self.runtime.should_stop() {
                return Ok(Some(ChunkAction::Stalled));
            }
            if self.has_facts_gap()
                || (state.capabilities.contains(IndexCapability::ScriptLive)
                    && is_bip30_exception(identity.height, Hash256::from_le_bytes(&identity.hash)))
            {
                break;
            }
            let mut buffer = self.buffered_facts.lock();
            let Some(facts) = buffer.ordinary.matching(identities) else {
                break;
            };
            let Some(permit) = self.cpu_slot() else {
                drop(buffer);
                return self.stop_for_build_credit(state, history).map(Some);
            };
            let owner_bytes = state.batch.uncharged_owner_bytes(&facts);
            let bytes = facts_build_bytes(&facts).saturating_add(owner_bytes);
            let Some(credit) = self.admit_build_credit(state, bytes) else {
                drop(permit);
                drop(buffer);
                return self.stop_for_build_credit(state, history).map(Some);
            };
            #[cfg(any(test, feature = "test-seam"))]
            self.runtime
                .fixture_index_work(super::FixtureIndexWork::FactsProjecting(identity.height));
            let mut prepared = PreparedBlock::from_facts(state.capabilities, facts)
                .map_err(DerivedIndexWorkerError::Index)?;
            drop(permit);
            prepared.build_credit = Some(credit);
            if state.batch.try_push(prepared).is_err() {
                drop(buffer);
                return self.admit_filled_batch(state, history).map(Some);
            }
            buffer.ordinary.advance();
            drop(buffer);
            *identities = &identities[1..];
            if state.batch.is_full() {
                return self.admit_filled_batch(state, history).map(Some);
            }
        }
        Ok(None)
    }

    pub(super) fn cpu_slot(&self) -> Option<Option<BackgroundCpuPermit>> {
        match &self.cpu {
            Some(cpu) => cpu.try_acquire_background().map(Some),
            None => Some(None),
        }
    }

    fn admit_build_credit(&self, state: &PendingForward, bytes: u64) -> Option<BuildCredit> {
        if state.batch.build_bytes().saturating_add(bytes) > REPLAY_BUILD_CAPACITY_BYTES {
            return None;
        }
        BuildCredit::acquire(self.build_charge.as_ref(), bytes)
    }

    fn stop_for_build_credit(
        &self,
        state: &mut PendingForward,
        history: &HistoryLease,
    ) -> Result<ChunkAction, DerivedIndexWorkerError> {
        if state.batch.is_empty() {
            Ok(ChunkAction::Stalled)
        } else {
            self.admit_filled_batch(state, history)
        }
    }

    fn load_body_prefix(
        &self,
        reader: &mut dyn BlockBodyReader,
        identities: &[BlockIdentity],
        state: &PendingForward,
    ) -> Result<(Vec<ReplaySlot>, PrefixStop), DerivedIndexWorkerError> {
        let mut slots = Vec::new();
        let mut retained = state.batch.build_bytes();
        let needs_undo = state.capabilities.contains(IndexCapability::ScriptHistory)
            || state.capabilities.contains(IndexCapability::ScriptLive)
            || state.capabilities.contains(IndexCapability::CompactFilters);
        for identity in identities.iter().take(PREPARE_CHUNK_BLOCKS) {
            if self.runtime.should_stop() {
                break;
            }
            let work = match self.load_replay_work(reader, *identity, needs_undo, retained)? {
                ControlFlow::Break(stop) => return Ok((slots, stop)),
                ControlFlow::Continue(work) => work,
            };
            retained = retained.saturating_add(work.credit.bytes);
            slots.push(ReplaySlot::Work(work));
            if retained.saturating_sub(state.batch.build_bytes())
                >= u64::try_from(PREPARE_CHUNK_BYTES).unwrap_or(u64::MAX)
            {
                break;
            }
        }
        Ok((slots, PrefixStop::Complete))
    }

    fn load_replay_body(
        &self,
        reader: &mut dyn BlockBodyReader,
        height: u32,
        hash: Hash256,
        ceiling: u64,
    ) -> Result<ControlFlow<PrefixStop, ReplayBody>, DerivedIndexWorkerError> {
        let Some(mut credit) =
            BuildCredit::acquire(self.build_charge.as_ref(), MAX_BLOCK_SERIALIZED_SIZE)
                .filter(|credit| credit.bytes <= ceiling)
        else {
            return Ok(ControlFlow::Break(PrefixStop::Resource));
        };
        let Some(raw) = reader
            .load_block_body_bounded(
                height,
                hash,
                usize::try_from(MAX_BLOCK_SERIALIZED_SIZE).unwrap_or(usize::MAX),
            )
            .map_err(|error| {
                DerivedIndexWorkerError::Storage(StorageError::backend(error.to_string()))
            })?
        else {
            return Ok(ControlFlow::Break(PrefixStop::MissingBody));
        };
        let raw_bytes = u64::try_from(raw.capacity()).unwrap_or(u64::MAX);
        if raw_bytes > MAX_BLOCK_SERIALIZED_SIZE {
            return Err(DerivedIndexWorkerError::Storage(
                StorageError::CorruptBlockFrame("replay body exceeds consensus serialized limit"),
            ));
        }
        let decode = u64::try_from(decode_reservation(raw.capacity())).unwrap_or(u64::MAX);
        if decode > ceiling || !credit.resize(decode) {
            return Ok(ControlFlow::Break(PrefixStop::Resource));
        }
        let Some(permit) = self.cpu_slot() else {
            return Ok(ControlFlow::Break(PrefixStop::Resource));
        };
        let body = BlockImage::from_raw(Bytes::from(raw)).map_err(IndexError::BlockParse);
        let (layout, elements, undo_limit, max_restores) = replay_shape(&body, height, hash)?;
        drop(permit);
        Ok(ControlFlow::Continue(ReplayBody {
            image: body,
            credit,
            raw_bytes,
            layout,
            elements,
            undo_bounds: UndoBounds {
                max_bytes: undo_limit,
                max_restores,
            },
        }))
    }

    pub(super) fn load_replay_work(
        &self,
        reader: &mut dyn BlockBodyReader,
        identity: BlockIdentity,
        needs_undo: bool,
        retained: u64,
    ) -> Result<ControlFlow<PrefixStop, ReplayWork>, DerivedIndexWorkerError> {
        let ceiling = REPLAY_BUILD_CAPACITY_BYTES.saturating_sub(retained);
        let hash = Hash256::from_le_bytes(&identity.hash);
        let ReplayBody {
            image: body,
            mut credit,
            raw_bytes,
            layout,
            elements,
            mut undo_bounds,
        } = match self.load_replay_body(reader, identity.height, hash, ceiling)? {
            ControlFlow::Continue(body) => body,
            ControlFlow::Break(stop) => return Ok(ControlFlow::Break(stop)),
        };
        let base = raw_bytes
            .saturating_add(layout)
            .saturating_add(row_build_bytes(elements))
            .saturating_add(raw_bytes.saturating_mul(3));
        if !needs_undo {
            undo_bounds.max_bytes = 0;
        }
        let undo_limit = undo_bounds.max_bytes;
        let allowance = base.saturating_add(undo_limit);
        if allowance > ceiling || !credit.resize(allowance) {
            return Ok(ControlFlow::Break(PrefixStop::Resource));
        }
        let undo = if needs_undo {
            self.load_replay_undo(identity.height, hash, undo_limit)
        } else {
            Ok(None)
        };
        let undo_bytes = undo
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map_or(0, |bytes| {
                u64::try_from(bytes.capacity()).unwrap_or(u64::MAX)
            });
        let peak = base.saturating_add(undo_bytes.saturating_mul(3));
        if peak > ceiling || !credit.resize(peak) {
            return Ok(ControlFlow::Break(PrefixStop::Resource));
        }
        let prepared_bytes = row_build_bytes(elements)
            .saturating_add(raw_bytes.saturating_mul(2))
            .saturating_add(undo_bytes);
        Ok(ControlFlow::Continue(ReplayWork {
            identity,
            body,
            undo,
            credit,
            prepared_bytes,
            undo_bounds,
        }))
    }

    pub(super) fn load_replay_undo(
        &self,
        height: u32,
        hash: Hash256,
        limit: u64,
    ) -> Result<Option<Vec<u8>>, DerivedIndexWorkerError> {
        if height == 0 {
            return Ok(None);
        }
        let store = self
            .body_store
            .as_ref()
            .ok_or(DerivedIndexWorkerError::NoBodyStore)?;
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let loaded = store.undo_record_bounded(height, hash, limit);
        match loaded {
            Ok(Some(bytes)) if bytes.len() <= limit => Ok(Some(bytes)),
            Ok(_) | Err(BoundedReadError::Limit { .. }) => {
                Err(DerivedIndexWorkerError::UndoUnavailable { height, hash })
            }
            Err(error) => Err(DerivedIndexWorkerError::Storage(StorageError::backend(
                error.to_string(),
            ))),
        }
    }

    pub(super) fn retry_undo_gap(
        &self,
        target: Option<&TipSnapshot>,
        pending: Option<&PendingForward>,
    ) -> Result<ControlFlow<()>, DerivedIndexWorkerError> {
        let gaps = *self.runtime.undo_gaps.read();
        let mut outcome = ControlFlow::Continue(());
        for (slot, gap) in gaps.iter().enumerate() {
            let Some(gap) = gap else {
                continue;
            };
            if gaps[..slot]
                .iter()
                .any(|earlier| earlier.as_ref() == Some(gap))
            {
                continue;
            }
            match self.retry_recorded_undo_gap(gap, target, pending) {
                Ok(ControlFlow::Continue(())) => continue,
                Ok(ControlFlow::Break(())) => {}
                Err(DerivedIndexWorkerError::Storage(error @ StorageError::Backend(_))) => {
                    log::warn!(
                        target: "projection",
                        "cannot check recorded undo gap at height {}: {error}",
                        gap.height
                    );
                }
                Err(error) => return Err(error),
            }
            outcome = ControlFlow::Break(());
        }
        Ok(outcome)
    }

    fn retry_recorded_undo_gap(
        &self,
        gap: &super::UndoGap,
        target: Option<&TipSnapshot>,
        pending: Option<&PendingForward>,
    ) -> Result<ControlFlow<()>, DerivedIndexWorkerError> {
        let on_target = match target {
            Some(target) if gap.height <= target.height => {
                let tree = self.block_tree.read();
                let missing = || DerivedIndexWorkerError::MissingTargetChain { height: gap.height };
                let id = tree
                    .node_at_height_from(target.tip_id, gap.height)
                    .ok_or_else(missing)?;
                tree.node(id).map_err(|_| missing())?.hash == gap.hash
            }
            _ => false,
        };
        if !on_target {
            self.runtime.clear_undo_gap(gap);
            return Ok(ControlFlow::Continue(()));
        }
        let store = self
            .body_store
            .as_ref()
            .ok_or(DerivedIndexWorkerError::NoBodyStore)?;
        let size = match store.undo_record_bounded(gap.height, gap.hash, 0) {
            Err(BoundedReadError::Limit { size, .. }) => size,
            Ok(_) => return Ok(ControlFlow::Continue(())),
            Err(error) => return Err(StorageError::backend(error).into()),
        };
        let max_bytes = gap.bounds.max_bytes;
        if !u64::try_from(size)
            .is_ok_and(|size| (MIN_UNDO_RECORD_BYTES..=max_bytes).contains(&size))
        {
            return Ok(ControlFlow::Continue(()));
        }

        let _history = match self.history.request_history(gap.height) {
            Ok(lease) => lease,
            Err(HistoryUnavailable::Reserved { .. } | HistoryUnavailable::Shutdown) => {
                return Ok(ControlFlow::Break(()));
            }
            Err(HistoryUnavailable::Pruned { .. } | HistoryUnavailable::Missing) => {
                return Ok(ControlFlow::Continue(()));
            }
        };
        let mut reader = store.reader()?;
        self.check_recorded_undo(
            gap,
            reader.as_mut(),
            pending.map_or(0, |state| state.batch.build_bytes()),
        )
    }

    fn check_recorded_undo(
        &self,
        gap: &super::UndoGap,
        reader: &mut dyn BlockBodyReader,
        retained: u64,
    ) -> Result<ControlFlow<()>, DerivedIndexWorkerError> {
        let ceiling = REPLAY_BUILD_CAPACITY_BYTES.saturating_sub(retained);
        let ReplayBody {
            image, mut credit, ..
        } = match self.load_replay_body(reader, gap.height, gap.hash, ceiling)? {
            ControlFlow::Continue(body) => body,
            ControlFlow::Break(PrefixStop::Resource) => return Ok(ControlFlow::Break(())),
            ControlFlow::Break(_) => return Ok(ControlFlow::Continue(())),
        };
        let Ok(image) = image else {
            return Ok(ControlFlow::Continue(()));
        };
        if image.block_hash().0 != gap.hash {
            return Ok(ControlFlow::Continue(()));
        }
        let max_bytes = gap.bounds.max_bytes;
        let restores = u64::try_from(gap.bounds.max_restores).unwrap_or(u64::MAX);
        let reservation = credit
            .bytes
            .saturating_add(max_bytes.saturating_mul(2))
            .saturating_add(row_build_bytes(restores));
        if reservation > ceiling || !credit.resize(reservation) {
            return Ok(ControlFlow::Break(()));
        }
        let bytes = match self.load_replay_undo(gap.height, gap.hash, max_bytes) {
            Ok(Some(bytes)) => bytes,
            Ok(None) | Err(DerivedIndexWorkerError::UndoUnavailable { .. }) => {
                return Ok(ControlFlow::Continue(()));
            }
            Err(error) => return Err(error),
        };
        let Some(permit) = self.cpu_slot() else {
            return Ok(ControlFlow::Break(()));
        };
        let valid = check_image_transaction_commitment(&image).is_ok() && {
            let inputs = block_image_input_outpoints(&image);
            decode_undo_record_bounded(&bytes, gap.hash, &inputs, gap.bounds.max_restores).is_ok()
        };
        drop(permit);
        if valid {
            self.runtime.clear_undo_gap(gap);
        }
        Ok(ControlFlow::Continue(()))
    }

    pub(super) fn wait_quiet_period(&self) -> bool {
        let deadline = Instant::now() + self.quiet_period;
        loop {
            if self.shutdown.is_triggered() || self.runtime.should_stop() {
                return false;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return true;
            }
            crossbeam_channel::select! {
                recv(self.shutdown.closed()) -> _ => return false,
                recv(self.wake_rx) -> msg => if msg.is_err() {
                    return false;
                },
                recv(crossbeam_channel::after(remaining)) -> _ => {}
            }
        }
    }

    pub(super) fn wait_for_batch_deadline(&self, deadline: Instant) -> BatchWait {
        if self.shutdown.is_triggered() || self.runtime.should_stop() {
            return BatchWait::Stopped;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return BatchWait::Deadline;
        };
        if remaining.is_zero() {
            return BatchWait::Deadline;
        }
        crossbeam_channel::select! {
            recv(self.shutdown.closed()) -> _ => BatchWait::Stopped,
            recv(self.wake_rx) -> msg => match msg {
                Ok(()) => {
                    if self.shutdown.is_triggered() || self.runtime.should_stop() {
                        BatchWait::Stopped
                    } else {
                        BatchWait::Woken
                    }
                }
                Err(_) => BatchWait::Stopped,
            },
            recv(crossbeam_channel::after(remaining)) -> _ => {
                if self.shutdown.is_triggered() || self.runtime.should_stop() {
                    BatchWait::Stopped
                } else {
                    BatchWait::Deadline
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum BatchWait {
    Woken,
    Deadline,
    Stopped,
}

impl Worker {
    fn process_prefetch_chunks<'a>(
        &'a self,
        mut identities: &[BlockIdentity],
        body_reader: &mut Option<Box<dyn BlockBodyReader + 'a>>,
        state: &mut PendingForward,
        pending: &mut Option<PendingForward>,
        history: &HistoryLease,
    ) -> Result<Option<ForwardLeg>, DerivedIndexWorkerError> {
        while !identities.is_empty() {
            let action = match self.prepare_and_admit_chunk(
                &mut identities,
                body_reader,
                state,
                history,
                pending,
            )? {
                ChunkAction::Continue => continue,
                ChunkAction::Stalled => ReconcileAction::Stalled,
                ChunkAction::Progressed => ReconcileAction::Progressed,
                ChunkAction::MissingBody if state.batch.is_empty() => {
                    return Ok(Some(ForwardLeg::BodyAbsent));
                }
                ChunkAction::MissingBody => {
                    *pending = Some(state.take(self.batch_limits));
                    ReconcileAction::Buffered
                }
            };
            return Ok(Some(ForwardLeg::Settled(action)));
        }
        Ok(None)
    }

    fn prepare_subchunk(
        &self,
        mut slots: Vec<ReplaySlot>,
        capabilities: IndexCapabilities,
        state: &mut PendingForward,
        pending: &mut Option<PendingForward>,
    ) -> Result<
        ControlFlow<ChunkAction, Vec<Result<PreparedBlock, IndexError>>>,
        DerivedIndexWorkerError,
    > {
        let prepare = |slot: &mut ReplaySlot| {
            let ReplaySlot::Work(work) = std::mem::replace(slot, ReplaySlot::Empty) else {
                unreachable!("replay work is prepared exactly once");
            };
            let undo_bounds = work.undo_bounds;
            *slot = ReplaySlot::Outcome(prepare_replay(work, capabilities), undo_bounds);
        };
        if let Some(cpu) = &self.cpu {
            let jobs = slots.len().min(rayon::current_num_threads());
            let cursor = Mutex::new(slots.iter_mut());
            rayon::in_place_scope(|scope| {
                let cursor = &cursor;
                for _ in 0..jobs {
                    scope.spawn(move |_| {
                        loop {
                            let (slot, permit) = {
                                let mut cursor = cursor.lock();
                                if cursor.as_slice().is_empty()
                                    || self.runtime.should_stop()
                                    || self.shutdown.is_triggered()
                                {
                                    break;
                                }
                                let Some(permit) = cpu.try_acquire_background() else {
                                    break;
                                };
                                let Some(slot) = cursor.next() else {
                                    unreachable!("the locked cursor is nonempty");
                                };
                                (slot, permit)
                            };
                            #[cfg(any(test, feature = "test-seam"))]
                            self.runtime
                                .fixture_index_work(super::FixtureIndexWork::ReplayProjecting);
                            prepare(slot);
                            drop(permit);
                            #[cfg(any(test, feature = "test-seam"))]
                            self.runtime
                                .fixture_index_work(super::FixtureIndexWork::ReplayPrepared);
                        }
                    });
                }
                #[cfg(any(test, feature = "test-seam"))]
                self.runtime
                    .fixture_index_work(super::FixtureIndexWork::ReplayDispatched);
            });
        } else {
            slots.par_iter_mut().for_each(prepare);
        }

        let outcomes = slots.into_iter().map_while(|slot| match slot {
            ReplaySlot::Outcome(outcome, undo_bounds) => {
                Some(outcome.map_err(|error| (error, undo_bounds)))
            }
            ReplaySlot::Work(_) => None,
            ReplaySlot::Empty => unreachable!("claimed replay slots have outcomes"),
        });

        match outcomes.collect::<Result<Vec<_>, _>>() {
            Ok(prepared) => Ok(ControlFlow::Continue(prepared)),
            Err((error @ DerivedIndexWorkerError::UndoUnavailable { height, hash }, bounds)) => {
                *pending = None;
                state.batch = PreparedBatch::new(self.batch_limits);
                self.runtime.stop_undo_group(
                    capabilities,
                    &error,
                    super::UndoGap {
                        height,
                        hash,
                        bounds,
                    },
                );
                Ok(ControlFlow::Break(ChunkAction::Progressed))
            }
            Err((error, _)) => Err(error),
        }
    }

    fn admit_prepared(
        &self,
        prepared: Vec<Result<PreparedBlock, IndexError>>,
        sub_chunk: &[BlockIdentity],
        state: &mut PendingForward,
        history: &HistoryLease,
    ) -> Result<(usize, Option<ChunkAction>), DerivedIndexWorkerError> {
        let mut admitted = 0;
        let mut blocks = sub_chunk.iter().zip(prepared);
        while let Some((identity, result)) = blocks.next() {
            let prepared = result.map_err(DerivedIndexWorkerError::Index)?;
            if identity.height > 0 && prepared.parent_hash != identity.parent_hash {
                return Err(DerivedIndexWorkerError::MissingTargetChain {
                    height: identity.height,
                });
            }
            if state.batch.try_push(prepared).is_err() {
                drop(blocks);
                return Ok((admitted, Some(self.admit_filled_batch(state, history)?)));
            }
            admitted += 1;
            if state.batch.is_full() {
                drop(blocks);
                return Ok((admitted, Some(self.admit_filled_batch(state, history)?)));
            }
        }
        Ok((admitted, None))
    }

    fn admit_filled_batch(
        &self,
        state: &mut PendingForward,
        history: &HistoryLease,
    ) -> Result<ChunkAction, DerivedIndexWorkerError> {
        if self
            .commit_forward(state.take(self.batch_limits), history)?
            .is_some()
        {
            Ok(ChunkAction::Progressed)
        } else {
            Ok(ChunkAction::Stalled)
        }
    }
}
impl Worker {
    fn init_catch_up_state(
        &self,
        pending: &mut Option<PendingForward>,
        fence: IndexWriteFence,
        watermarks: IndexWatermarks,
        watermark: Option<IndexWatermark>,
        capabilities: IndexCapabilities,
    ) -> Result<(PendingForward, u32), DerivedIndexWorkerError> {
        let state = pending.take().unwrap_or_else(|| PendingForward {
            fence,
            watermarks,
            capabilities,
            durable: watermark,
            batch: PreparedBatch::new(self.batch_limits),
            deadline: Instant::now() + self.batch_delay,
        });
        if state.durable != watermark || state.capabilities != capabilities {
            return Err(DerivedIndexWorkerError::PendingDurableChanged);
        }
        let start_height = state.batch.watermark().map_or_else(
            || watermark.map_or(0, |w| w.height.saturating_add(1)),
            |endpoint| endpoint.height.saturating_add(1),
        );
        Ok((state, start_height))
    }

    fn commit_past_target(
        &self,
        state: PendingForward,
        pass_history: HistoryLease,
    ) -> Result<ForwardLeg, DerivedIndexWorkerError> {
        let action = if self.commit_forward(state, &pass_history)?.is_some() {
            ReconcileAction::CaughtUp
        } else {
            ReconcileAction::Stalled
        };
        Ok(ForwardLeg::Settled(action))
    }
}
