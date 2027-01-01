//! Mutable tail: generation-0 rows for heights above the newest sealed
//! generation (PRJ-05). Each forward block appends its rows and one undo log
//! to the caller's batch, so tail rows and the watermark publish together. A
//! shallow reorg replays the log backwards in the batch that rewinds the
//! watermark. A seal cuts the stable prefix off the tail using the same logs.

use super::format::{self, PostingItem, ScriptStats, TAIL_RETAIN_MAX_BYTES};
use super::{Coverage, SealedGen, sealed_generations};
use crate::{IndexCapabilities, IndexCapability, IndexError};
use bitcoin_rs_storage::committed_facts::{CommittedBlock, CreatedOutput, SpentPrevout};
use bitcoin_rs_storage::{BufferedWriteBatch, ColumnFamily, KvSnapshot, StorageError};
use sha2::Digest as _;
use std::collections::VecDeque;

pub(crate) const LOG_PREFIX: &[u8] = b"tail/log/";
pub(crate) const LOG_END: &[u8] = b"tail/log0";
pub(crate) const LOG_HEADER_LEN: usize = 44;
const LOG_CODE_STATS: u8 = 6;
const LOG_CODE_HASH: u8 = 7;
pub(crate) const HASH_OP_LEN: usize = 1 + size_of::<[u8; 32]>();
pub(crate) const STATS_OP_LEN: u64 = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BlockBounds {
    max_blocks: u32,
    reorg_window: u32,
}

#[cfg(test)]
thread_local! {
    static SCALED_BLOCK_BOUNDS: core::cell::Cell<Option<BlockBounds>> =
        const { core::cell::Cell::new(None) };
    pub(crate) static DICT_SCANS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    pub(crate) static FILTER_HEAD_PROBES: core::cell::Cell<usize> =
        const { core::cell::Cell::new(0) };
}

fn block_bounds() -> BlockBounds {
    #[cfg(test)]
    if let Some(scaled) = SCALED_BLOCK_BOUNDS.with(core::cell::Cell::get) {
        return scaled;
    }
    BlockBounds {
        max_blocks: format::TAIL_MAX_BLOCKS,
        reorg_window: format::REORG_WINDOW_BLOCKS,
    }
}

#[cfg(test)]
pub(crate) struct ScaledBlockBounds(());

#[cfg(test)]
impl ScaledBlockBounds {
    pub(crate) fn install(max_blocks: u32, reorg_window: u32) -> Self {
        assert!(
            0 < reorg_window && reorg_window < max_blocks,
            "a scaled tail keeps a nonempty reorg window below its block bound"
        );
        SCALED_BLOCK_BOUNDS.with(|cell| {
            cell.set(Some(BlockBounds {
                max_blocks,
                reorg_window,
            }));
        });
        Self(())
    }
}

#[cfg(test)]
impl Drop for ScaledBlockBounds {
    fn drop(&mut self) {
        SCALED_BLOCK_BOUNDS.with(|cell| cell.set(None));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    TxDir,
    ScriptDict,
    ScriptPost,
    SpendDir,
    Filters,
}

impl Family {
    const fn column_family(self) -> ColumnFamily {
        match self {
            Self::TxDir => ColumnFamily::TxDir,
            Self::ScriptDict => ColumnFamily::ScriptDict,
            Self::ScriptPost => ColumnFamily::ScriptPost,
            Self::SpendDir => ColumnFamily::SpendDir,
            Self::Filters => ColumnFamily::Filters,
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::TxDir => 0,
            Self::ScriptDict => 1,
            Self::ScriptPost => 2,
            Self::SpendDir => 3,
            Self::Filters => 5,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::TxDir,
            1 => Self::ScriptDict,
            2 => Self::ScriptPost,
            3 => Self::SpendDir,
            5 => Self::Filters,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TailBlock {
    pub height: u32,
    pub bytes: u64,
}

/// In-memory view of the tail, rebuilt from generation-0 rows, the undo logs,
/// and the sealed descriptors (`IndexWriter::open`).
#[derive(Clone, Debug, Default)]
pub struct TailWriterState {
    pub at: Option<(u32, [u8; 32])>,
    pub next_ordinal: u32,
    pub prev_filter_header: [u8; 32],
    pub txid_to_ordinal: hashbrown::HashMap<[u8; 32], u32>,
    pub script_id_map: hashbrown::HashMap<[u8; 32], u32>,
    pub next_script_id: u32,
    pub script_stats: hashbrown::HashMap<u32, ScriptStats>,
    pub posting_slots: hashbrown::HashMap<u32, u32>,
    pub window: VecDeque<TailBlock>,
    pub sealed: Vec<SealedGen>,
    pub next_gen_id: u64,
}

impl TailWriterState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn newest(&self) -> Option<SealedGen> {
        self.sealed.last().copied()
    }

    #[must_use]
    pub fn first_height(&self) -> Option<u32> {
        self.window.front().map(|block| block.height)
    }

    #[must_use]
    pub fn tail_blocks(&self) -> usize {
        self.window.len()
    }

    #[must_use]
    pub fn tail_bytes(&self) -> u64 {
        self.window
            .iter()
            .fold(0_u64, |total, block| total.saturating_add(block.bytes))
    }

    #[must_use]
    pub fn retention_cut(&self) -> Option<u32> {
        let mut bytes = 0_u64;
        let max_blocks = usize::try_from(block_bounds().reorg_window).unwrap_or(usize::MAX);
        for (kept, block) in self.window.iter().rev().enumerate() {
            let next_bytes = bytes.saturating_add(block.bytes);
            if kept >= max_blocks || next_bytes > TAIL_RETAIN_MAX_BYTES {
                return Some(block.height);
            }
            bytes = next_bytes;
        }
        None
    }

    /// Whether `blocks` more blocks of `bytes` in total keep the tail within
    /// both bounds (PRJ-05).
    #[must_use]
    pub fn admits(&self, blocks: usize, bytes: u64) -> bool {
        let max_blocks = usize::try_from(block_bounds().max_blocks).unwrap_or(usize::MAX);
        let max_bytes = u64::try_from(format::TAIL_MAX_BYTES).unwrap_or(u64::MAX);
        self.tail_blocks().saturating_add(blocks) <= max_blocks
            && self.tail_bytes().saturating_add(bytes) <= max_bytes
    }

    /// The cut that must seal before a block of `incoming` bytes appends
    /// (PRJ-05): the retention cut, raised until the kept suffix leaves room
    /// for the block within both bounds. `None` only for an empty window.
    #[must_use]
    pub fn cut_before_append(&self, incoming: u64) -> Option<u32> {
        let max_kept = usize::try_from(block_bounds().max_blocks).unwrap_or(usize::MAX) - 1;
        let max_bytes = u64::try_from(format::TAIL_MAX_BYTES).unwrap_or(u64::MAX);
        let mut kept_bytes = 0_u64;
        let mut fitted = None;
        for (kept_blocks, block) in self.window.iter().rev().enumerate() {
            let next_bytes = kept_bytes.saturating_add(block.bytes);
            if kept_blocks + 1 > max_kept || next_bytes.saturating_add(incoming) > max_bytes {
                fitted = Some(block.height);
                break;
            }
            kept_bytes = next_bytes;
        }
        match (self.retention_cut(), fitted) {
            (Some(retained), Some(fit)) => Some(retained.max(fit)),
            (retained, fit) => retained.or(fit),
        }
    }

    pub fn pop_newest_block(&mut self) {
        self.window.pop_back();
    }

    #[must_use]
    pub fn bounds(&self) -> TailBounds {
        TailBounds {
            newest: self.newest(),
            first_height: self.first_height(),
            at: self.at,
        }
    }
}

/// Publication bounds written into `gen/<cap>` descriptors.
#[derive(Clone, Copy, Debug, Default)]
pub struct TailBounds {
    pub newest: Option<SealedGen>,
    pub first_height: Option<u32>,
    pub at: Option<(u32, [u8; 32])>,
}

/// Undo-log recorder. Row keys are inserted, so undo deletes them; stats
/// changes are logged as deltas so that a sealed prefix can be subtracted.
struct Recorder<'a> {
    batch: &'a mut BufferedWriteBatch,
    log: Vec<u8>,
    bytes: u64,
}

impl Recorder<'_> {
    fn put(&mut self, family: Family, key: &[u8], value: &[u8]) {
        self.batch.put(family.column_family(), key, value);
        self.log.push(family.code());
        push_len_prefixed(&mut self.log, key);
        let row_bytes = u64::try_from(key.len().saturating_add(value.len())).unwrap_or(u64::MAX);
        self.bytes = self.bytes.saturating_add(row_bytes);
    }

    fn stats_delta(&mut self, script_id: u32, funding: bool, sats: u64) {
        self.log.push(LOG_CODE_STATS);
        self.log.extend_from_slice(&script_id.to_le_bytes());
        self.log.push(u8::from(funding));
        self.log.extend_from_slice(&sats.to_le_bytes());
        self.bytes = self.bytes.saturating_add(STATS_OP_LEN);
    }
    fn hash_anchor(&mut self, hash: &[u8; 32]) {
        self.log.push(LOG_CODE_HASH);
        self.log.extend_from_slice(hash);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(HASH_OP_LEN).unwrap_or(u64::MAX));
    }
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

pub(crate) fn log_key(height: u32) -> Vec<u8> {
    let mut key = LOG_PREFIX.to_vec();
    key.extend_from_slice(&height.to_be_bytes());
    key
}

pub(crate) fn log_height(key: &[u8]) -> Option<u32> {
    let rest = key.strip_prefix(LOG_PREFIX)?;
    Some(u32::from_be_bytes(rest.try_into().ok()?))
}

pub(crate) fn is_hash_only_log(value: &[u8]) -> bool {
    let Some(body) = value.get(LOG_HEADER_LEN..) else {
        return false;
    };
    let (anchors, remainder) = body.as_chunks::<HASH_OP_LEN>();
    let Some(first) = anchors.first() else {
        return false;
    };
    first[0] == LOG_CODE_HASH
        && remainder.is_empty()
        && u64::try_from(body.len()).ok() == Some(read_u64_le(value, 36))
        && anchors.iter().all(|anchor| anchor == first)
}

/// Upper bound on the tail bytes one block adds: row bytes plus its undo log
/// (PRJ-05). Every dictionary, spend, and posting row is counted as new, so
/// the bound never undercounts what `append_tail_block` records.
#[must_use]
pub fn block_tail_bytes_bound(block: &CommittedBlock) -> u64 {
    let row = |key: usize, value: usize| u64::try_from(2 * key + value + 5).unwrap_or(u64::MAX);
    let posting = format::encode_posting_items(&[PostingItem {
        delta_ordinal: u32::MAX,
        flags: format::POSTING_FLAG_SPENDING,
    }]);
    let occurrence = row(format::encode_script_post_key(0, 0, 0).len(), posting.len())
        + 2 * STATS_OP_LEN
        + u64::try_from(format::SCRIPT_STATS_KEY_LEN + format::SCRIPT_STATS_VALUE_LEN)
            .unwrap_or(u64::MAX);
    let dict = row(
        format::encode_script_dict_key(0, &[0; 32]).len(),
        format::encode_script_dict_value(0).len(),
    );
    let spend = row(format::SPEND_DIR_KEY_LEN, 0);
    let tx_rows = row(format::TX_DIR_KEY_LEN, format::TX_DIR_VALUE_LEN)
        + row(format::TX_ORDINAL_KEY_LEN, format::TX_ORDINAL_VALUE_LEN);
    let mut total = u64::try_from(LOG_HEADER_LEN + HASH_OP_LEN).unwrap_or(u64::MAX);
    let mut elements = 0_usize;
    for tx in &block.txs {
        total = total.saturating_add(tx_rows);
        for input in &tx.inputs {
            if input.txid == [0u8; 32] && input.vout == u32::MAX {
                continue;
            }
            elements += 1;
            total = total.saturating_add(spend);
            total = total.saturating_add(dict.saturating_add(occurrence));
        }
        for output in &tx.outputs {
            elements += 1;
            if output.script.first() != Some(&0x6a) {
                total = total.saturating_add(dict.saturating_add(occurrence));
            }
        }
    }
    const GCS_BYTES_PER_ELEMENT: usize = 3;
    const GCS_SLACK_BYTES: usize = 16;
    let filter_bytes = elements
        .saturating_mul(GCS_BYTES_PER_ELEMENT)
        .saturating_add(GCS_SLACK_BYTES);
    let filter_value = format::encode_filter_value(&[0; 32], &[0; 32], &[0; 32], &[]).len();
    let filter = row(
        format::encode_filter_key(0, 0).len(),
        filter_value.saturating_add(filter_bytes),
    );
    total.saturating_add(filter)
}

/// Rows of one block that depend on the block alone: the compact filter and
/// the hashes of the scripts the append keys its dictionary by. Prepare
/// builds them once; the tail append consumes them, so no path builds a
/// block's filter or hashes its scripts twice.
pub(crate) struct PreparedTail {
    pub(crate) capabilities: IndexCapabilities,
    pub(crate) filter_bytes: Vec<u8>,
    pub(crate) filter_hash: [u8; 32],
    pub(crate) inputs: Vec<Vec<Option<[u8; 32]>>>,
    pub(crate) outputs: Vec<Vec<Option<[u8; 32]>>>,
}

impl PreparedTail {
    pub(crate) fn for_capabilities(
        block: &CommittedBlock,
        capabilities: IndexCapabilities,
    ) -> Self {
        let needs_filter = capabilities.contains(IndexCapability::CompactFilters);
        let needs_hashes = capabilities.contains(IndexCapability::ScriptHistory);
        let (filter_bytes, filter_hash) = if needs_filter {
            build_filter(block)
        } else {
            Default::default()
        };
        let (inputs, outputs) = if needs_hashes {
            let inputs = block
                .txs
                .iter()
                .map(|tx| {
                    tx.inputs
                        .iter()
                        .map(|input| {
                            (!is_coinbase_marker(&input.txid, input.vout))
                                .then(|| script_hash(&input.script))
                        })
                        .collect()
                })
                .collect();
            let outputs = block
                .txs
                .iter()
                .map(|tx| {
                    tx.outputs
                        .iter()
                        .map(|output| {
                            (output.script.first() != Some(&0x6a))
                                .then(|| script_hash(&output.script))
                        })
                        .collect()
                })
                .collect();
            (inputs, outputs)
        } else {
            (Vec::new(), Vec::new())
        };
        Self {
            capabilities,
            filter_bytes,
            filter_hash,
            inputs,
            outputs,
        }
    }
}

fn script_hash(script: &[u8]) -> [u8; 32] {
    #[cfg(test)]
    SCRIPT_HASH_BUILDS.with(|builds| builds.set(builds.get() + 1));
    sha2::Sha256::digest(script).into()
}

pub(crate) fn is_coinbase_marker(txid: &[u8; 32], vout: u32) -> bool {
    *txid == [0u8; 32] && vout == u32::MAX
}

#[cfg(test)]
thread_local! {
    pub(crate) static FILTER_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static SCRIPT_HASH_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Appends one committed block to the tail (PRJ-05). Rows, the undo log, and
/// the state advance together; the caller commits the batch.
pub fn append_tail_block(
    batch: &mut BufferedWriteBatch,
    block: &CommittedBlock,
    state: &mut TailWriterState,
) -> Result<(), IndexError> {
    let prepared = PreparedTail::for_capabilities(
        block,
        IndexCapabilities::HISTORICAL.with_compact_filters(true),
    );
    append_prepared_tail_block(batch, block, &prepared, state, None)
}

fn ordinal_capacity_error() -> IndexError {
    IndexError::Storage(StorageError::IncompatibleData(
        "segment exceeds u32 ordinals".to_owned(),
    ))
}

fn check_new_ordinal_capacity(
    block: &CommittedBlock,
    state: &TailWriterState,
    existing_log: Option<&[u8]>,
    prepared: &PreparedTail,
) -> Result<(), IndexError> {
    let needs_directory = needs_transaction_directory(prepared);
    if !needs_directory {
        return Ok(());
    }
    let count = if existing_log.is_none() {
        block.txs.len()
    } else {
        let mut seen = std::collections::HashSet::new();
        let mut count = 0_usize;
        for tx in &block.txs {
            if !state.txid_to_ordinal.contains_key(&tx.txid) && seen.insert(tx.txid) {
                count = count.saturating_add(1);
            }
        }
        count
    };
    let count = u64::try_from(count).unwrap_or(u64::MAX);
    if u64::from(state.next_ordinal).saturating_add(count) > u64::from(u32::MAX) {
        return Err(ordinal_capacity_error());
    }
    Ok(())
}

/// Appends one block whose block-only rows were prepared from `block`.
pub(crate) fn append_prepared_tail_block(
    batch: &mut BufferedWriteBatch,
    block: &CommittedBlock,
    prepared: &PreparedTail,
    state: &mut TailWriterState,
    existing_log: Option<&[u8]>,
) -> Result<(), IndexError> {
    let needs_directory = needs_transaction_directory(prepared);
    check_new_ordinal_capacity(block, state, existing_log, prepared)?;
    if let Some(value) = existing_log {
        let ops =
            value
                .get(LOG_HEADER_LEN..)
                .and_then(parse_log)
                .ok_or(IndexError::CorruptTailLog {
                    height: block.height,
                })?;
        if !ops
            .iter()
            .any(|op| matches!(op, LogOp::Hash { hash } if *hash == block.hash))
        {
            return Err(IndexError::CorruptTailLog {
                height: block.height,
            });
        }
    }
    let mut rec = Recorder {
        batch,
        log: Vec::new(),
        bytes: 0,
    };
    rec.hash_anchor(&block.hash);
    let mut block_next_ordinal =
        existing_log.map_or(state.next_ordinal, |value| read_u32_le(value, 0));
    for (tx_index, tx) in block.txs.iter().enumerate() {
        let ordinal =
            if let Some(ordinal) = existing_log.and_then(|_| state.txid_to_ordinal.get(&tx.txid)) {
                *ordinal
            } else if needs_directory {
                let ordinal = state.next_ordinal;
                state.next_ordinal = state
                    .next_ordinal
                    .checked_add(1)
                    .ok_or_else(ordinal_capacity_error)?;
                ordinal
            } else {
                state.next_ordinal
            };
        if needs_directory {
            block_next_ordinal = block_next_ordinal.max(ordinal.saturating_add(1));
        }
        if needs_directory
            && (existing_log.is_none() || !state.txid_to_ordinal.contains_key(&tx.txid))
        {
            state.txid_to_ordinal.insert(tx.txid, ordinal);
            let tx_key = format::encode_tx_dir_key(0, &tx.txid, ordinal);
            let tx_val = format::encode_tx_dir_value(block.height, tx.offset, tx.len);
            rec.put(Family::TxDir, &tx_key, &tx_val);
            let rev_key = format::encode_tx_ordinal_key(0, ordinal);
            let rev_val = format::encode_tx_ordinal_value(&format::TxOrdinalRow {
                txid: tx.txid,
                block_hash: block.hash,
                height: block.height,
                offset: tx.offset,
                len: tx.len,
            });
            rec.put(Family::TxDir, &rev_key, &rev_val);
        }
        if prepared
            .capabilities
            .contains(IndexCapability::ScriptHistory)
        {
            let spends = SpendingInputs {
                ordinal,
                height: block.height,
                prevouts: &tx.inputs,
                hashes: &prepared.inputs[tx_index],
            };
            append_inputs(&mut rec, spends, state);
            let funding = FundingOutputs {
                ordinal,
                outputs: &tx.outputs,
                hashes: &prepared.outputs[tx_index],
            };
            append_outputs(&mut rec, funding, state);
        }
    }
    if prepared
        .capabilities
        .contains(IndexCapability::CompactFilters)
    {
        append_filter(&mut rec, block, prepared, state);
    }

    let block_bytes = rec
        .bytes
        .saturating_add(existing_log.map_or(0, |value| read_u64_le(value, 36)));
    let log = std::mem::take(&mut rec.log);
    let prior_ops = existing_log
        .and_then(|value| value.get(LOG_HEADER_LEN..))
        .unwrap_or(&[]);
    let mut value = Vec::with_capacity(LOG_HEADER_LEN + prior_ops.len() + log.len());
    value.extend_from_slice(&block_next_ordinal.to_le_bytes());
    value.extend_from_slice(&state.prev_filter_header);
    value.extend_from_slice(&block_bytes.to_le_bytes());
    value.extend_from_slice(prior_ops);
    value.extend_from_slice(&log);
    rec.batch
        .put(ColumnFamily::IdxMeta, &log_key(block.height), &value);

    let value_len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    let retained = TailBlock {
        height: block.height,
        bytes: block_bytes.saturating_add(value_len),
    };
    if let Some(prior) = state
        .window
        .iter_mut()
        .find(|entry| entry.height == block.height)
    {
        *prior = retained;
    } else {
        let at = state
            .window
            .partition_point(|entry| entry.height < block.height);
        state.window.insert(at, retained);
    }
    state.at = Some((block.height, block.hash));
    Ok(())
}

fn needs_transaction_directory(prepared: &PreparedTail) -> bool {
    prepared.capabilities.contains(IndexCapability::TxLookup)
        || prepared
            .capabilities
            .contains(IndexCapability::ScriptHistory)
}

/// The spending inputs of one transaction, with the script hash of each.
struct SpendingInputs<'a> {
    ordinal: u32,
    height: u32,
    prevouts: &'a [SpentPrevout],
    hashes: &'a [Option<[u8; 32]>],
}

/// The created outputs of one transaction, with the script hash of each.
struct FundingOutputs<'a> {
    ordinal: u32,
    outputs: &'a [CreatedOutput],
    hashes: &'a [Option<[u8; 32]>],
}

fn append_inputs(rec: &mut Recorder<'_>, spends: SpendingInputs<'_>, state: &mut TailWriterState) {
    let mut written = format::SpendKeysOfTransaction::new(spends.prevouts.len());
    for (input, hash) in spends.prevouts.iter().zip(spends.hashes) {
        if is_coinbase_marker(&input.txid, input.vout) {
            continue;
        }
        let key = format::encode_spend_dir_key(&format::SpendDirKey {
            gen_id: 0,
            txid_prefix: format::spend_txid_prefix(&input.txid),
            vout: input.vout,
            spending_height: spends.height,
            spending_ordinal: spends.ordinal,
        });
        if written.insert(&key) {
            rec.put(Family::SpendDir, &key, &[]);
        }
        if let Some(hash) = hash {
            let script_id = script_id_for(rec, hash, state);
            record_occurrence(
                rec,
                script_id,
                spends.ordinal,
                format::POSTING_FLAG_SPENDING,
                input.value,
                state,
            );
        }
    }
}

fn append_outputs(
    rec: &mut Recorder<'_>,
    funding: FundingOutputs<'_>,
    state: &mut TailWriterState,
) {
    for (output, hash) in funding.outputs.iter().zip(funding.hashes) {
        if let Some(hash) = hash {
            let script_id = script_id_for(rec, hash, state);
            record_occurrence(
                rec,
                script_id,
                funding.ordinal,
                format::POSTING_FLAG_FUNDING,
                output.value,
                state,
            );
        }
    }
}

fn script_id_for(rec: &mut Recorder<'_>, hash: &[u8; 32], state: &mut TailWriterState) -> u32 {
    if let Some(&id) = state.script_id_map.get(hash) {
        return id;
    }
    let id = state.next_script_id;
    state.next_script_id = state.next_script_id.saturating_add(1);
    state.script_id_map.insert(*hash, id);
    rec.put(
        Family::ScriptDict,
        &format::encode_script_dict_key(0, hash),
        &format::encode_script_dict_value(id),
    );
    id
}

fn record_occurrence(
    rec: &mut Recorder<'_>,
    script_id: u32,
    ordinal: u32,
    flags: u8,
    sats: u64,
    state: &mut TailWriterState,
) {
    let slot = state.posting_slots.entry(script_id).or_insert(0);
    let post_key = format::encode_script_post_key(0, script_id, *slot);
    *slot = slot.saturating_add(1);
    let post_val = format::encode_posting_items(&[PostingItem {
        delta_ordinal: ordinal,
        flags,
    }]);
    rec.put(Family::ScriptPost, &post_key, &post_val);

    let funding = flags == format::POSTING_FLAG_FUNDING;
    rec.stats_delta(script_id, funding, sats);
    let stats = state.script_stats.entry(script_id).or_default();
    apply_delta(stats, funding, sats);
    let key = format::encode_script_stats_key(0, script_id);
    let value = format::encode_script_stats_value(stats);
    let row_bytes = u64::try_from(key.len().saturating_add(value.len())).unwrap_or(u64::MAX);
    rec.bytes = rec.bytes.saturating_add(row_bytes);
    rec.batch.put(ColumnFamily::ScriptStats, &key, &value);
}

fn apply_delta(stats: &mut ScriptStats, funding: bool, sats: u64) {
    if funding {
        stats.funded_count = stats.funded_count.saturating_add(1);
        stats.funded_sats = stats.funded_sats.saturating_add(sats);
    } else {
        stats.spent_count = stats.spent_count.saturating_add(1);
        stats.spent_sats = stats.spent_sats.saturating_add(sats);
    }
}

fn minus(current: ScriptStats, delta: ScriptStats) -> Option<ScriptStats> {
    Some(ScriptStats {
        funded_count: current.funded_count.checked_sub(delta.funded_count)?,
        spent_count: current.spent_count.checked_sub(delta.spent_count)?,
        funded_sats: current.funded_sats.checked_sub(delta.funded_sats)?,
        spent_sats: current.spent_sats.checked_sub(delta.spent_sats)?,
    })
}

fn is_zero(stats: &ScriptStats) -> bool {
    stats.funded_count == 0
        && stats.spent_count == 0
        && stats.funded_sats == 0
        && stats.spent_sats == 0
}

/// Builds the compact filter of `block` (BIP 158 basic) and its hash.
fn build_filter(block: &CommittedBlock) -> (Vec<u8>, [u8; 32]) {
    #[cfg(test)]
    FILTER_BUILDS.with(|builds| builds.set(builds.get() + 1));
    let mut k0_b = [0u8; 8];
    k0_b.copy_from_slice(&block.hash[..8]);
    let k0 = u64::from_le_bytes(k0_b);
    let mut k1_b = [0u8; 8];
    k1_b.copy_from_slice(&block.hash[8..16]);
    let k1 = u64::from_le_bytes(k1_b);

    let mut filter_bytes = Vec::new();
    let mut writer = bitcoin::bip158::GcsFilterWriter::new(&mut filter_bytes, k0, k1, 784_931, 19);
    let mut created: hashbrown::HashMap<([u8; 32], u32), &[u8]> = hashbrown::HashMap::new();
    for tx in &block.txs {
        for input in &tx.inputs {
            if is_coinbase_marker(&input.txid, input.vout) {
                continue;
            }
            if let Some(&script) = created.get(&(input.txid, input.vout)) {
                writer.add_element(script);
            } else if !input.script.is_empty() {
                writer.add_element(&input.script);
            }
        }
        for output in &tx.outputs {
            created.insert((tx.txid, output.vout), &output.script);
            if !output.script.is_empty() && output.script[0] != 0x6a {
                writer.add_element(&output.script);
            }
        }
    }
    let _ = writer.finish();
    let filter_hash =
        bitcoin_rs_consensus::primitives::encode::double_sha256(&filter_bytes).to_le_bytes();
    (filter_bytes, filter_hash)
}

fn append_filter(
    rec: &mut Recorder<'_>,
    block: &CommittedBlock,
    prepared: &PreparedTail,
    state: &mut TailWriterState,
) {
    let header = format::filter_header(&prepared.filter_hash, &state.prev_filter_header);
    state.prev_filter_header = header;

    let key = format::encode_filter_key(0, block.height);
    let val = format::encode_filter_value(
        &block.hash,
        &prepared.filter_hash,
        &header,
        &prepared.filter_bytes,
    );
    rec.put(Family::Filters, &key, &val);
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LogOp {
    Row {
        family: Family,
        key: Vec<u8>,
    },
    Stats {
        script_id: u32,
        funding: bool,
        sats: u64,
    },
    Hash {
        hash: [u8; 32],
    },
}

fn parse_log(mut bytes: &[u8]) -> Option<Vec<LogOp>> {
    let mut ops = Vec::new();
    while let Some((&code, rest)) = bytes.split_first() {
        if code == LOG_CODE_STATS {
            let script_id = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?);
            let funding = *rest.get(4)? == 1;
            let sats = u64::from_le_bytes(rest.get(5..13)?.try_into().ok()?);
            ops.push(LogOp::Stats {
                script_id,
                funding,
                sats,
            });
            bytes = rest.get(13..)?;
        } else if code == LOG_CODE_HASH {
            let hash: [u8; 32] = rest.get(..32)?.try_into().ok()?;
            ops.push(LogOp::Hash { hash });
            bytes = rest.get(32..)?;
        } else {
            let family = Family::from_code(code)?;
            let (key, rest) = take_len_prefixed(rest)?;
            ops.push(LogOp::Row {
                family,
                key: key.to_vec(),
            });
            bytes = rest;
        }
    }
    Some(ops)
}

fn take_len_prefixed(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    let len = usize::try_from(len).ok()?;
    let body = bytes.get(4..)?;
    Some((body.get(..len)?, body.get(len..)?))
}

/// Replays the undo log of `height` backwards into `batch` and deletes the
/// log row. Stats are restored by subtracting the logged deltas. Returns
/// `false` when the tail holds no block at `height`.
pub fn unwind_tail_block(
    batch: &mut BufferedWriteBatch,
    snapshot: &dyn KvSnapshot,
    height: u32,
) -> Result<bool, IndexError> {
    let key = log_key(height);
    let Some(value) = snapshot.get(ColumnFamily::IdxMeta, &key)? else {
        return Ok(false);
    };
    let ops = parse_log(value.get(LOG_HEADER_LEN..).unwrap_or(&[]))
        .ok_or(IndexError::CorruptTailLog { height })?;
    let mut deltas: hashbrown::HashMap<u32, ScriptStats> = hashbrown::HashMap::new();
    let mut anchored = false;
    for op in ops {
        match op {
            LogOp::Row { family, key } => batch.delete(family.column_family(), &key),
            LogOp::Hash { .. } => {
                anchored = true;
            }
            LogOp::Stats {
                script_id,
                funding,
                sats,
            } => apply_delta(deltas.entry(script_id).or_default(), funding, sats),
        }
    }
    if !anchored {
        return Err(IndexError::CorruptTailLog { height });
    }
    for (script_id, delta) in deltas {
        let stats_key = format::encode_script_stats_key(0, script_id);
        let current = read_stats(snapshot, script_id)?;
        let remaining = minus(current, delta).ok_or(IndexError::CorruptTailLog { height })?;
        if is_zero(&remaining) {
            batch.delete(ColumnFamily::ScriptStats, &stats_key);
        } else {
            batch.put(
                ColumnFamily::ScriptStats,
                &stats_key,
                &format::encode_script_stats_value(&remaining),
            );
        }
    }
    batch.delete(ColumnFamily::IdxMeta, &key);
    Ok(true)
}

fn read_stats(snapshot: &dyn KvSnapshot, script_id: u32) -> Result<ScriptStats, IndexError> {
    let key = format::encode_script_stats_key(0, script_id);
    Ok(decode_stats(
        snapshot.get(ColumnFamily::ScriptStats, &key)?.as_deref(),
    ))
}

fn decode_stats(value: Option<&[u8]>) -> ScriptStats {
    value
        .and_then(format::decode_script_stats_value)
        .unwrap_or_default()
}

const MIN_CUT_BATCH: usize = 3;
const CUT_READ_BATCH: usize = 2048;

fn read_cut_rows(
    snapshot: &dyn KvSnapshot,
    height: u32,
    rows: &mut [(Family, Vec<u8>, Vec<u8>)],
) -> Result<(), IndexError> {
    for window in rows.chunks_mut(CUT_READ_BATCH) {
        let mut refs = window.iter_mut().collect::<Vec<_>>();
        refs.sort_unstable_by(|a, b| a.0.code().cmp(&b.0.code()).then_with(|| a.1.cmp(&b.1)));
        for group in refs.chunk_by_mut(|a, b| a.0 == b.0) {
            let cf = group[0].0.column_family();
            if group.len() < MIN_CUT_BATCH || group.windows(2).any(|pair| pair[0].1 == pair[1].1) {
                for row in group {
                    row.2 = snapshot
                        .get(cf, &row.1)?
                        .ok_or(IndexError::CorruptTailLog { height })?;
                }
                continue;
            }
            let keys = group.iter().map(|row| row.1.as_slice()).collect::<Vec<_>>();
            let values = snapshot.get_many_sorted(cf, &keys)?;
            if values.len() != group.len() {
                return Err(IndexError::CorruptTailLog { height });
            }
            for (row, value) in group.iter_mut().zip(values) {
                row.2 = value.ok_or(IndexError::CorruptTailLog { height })?;
            }
        }
    }
    Ok(())
}

/// Stable-prefix cut of the tail (PRJ-05): the rows, stats, and logs of every
/// tail height at or below `cut`, planned from the undo logs.
#[cfg_attr(test, derive(Default))]
pub(crate) struct PrefixCut {
    pub(crate) first: u32,
    pub(crate) cut: u32,
    pub(crate) cut_hash: [u8; 32],
    pub(crate) next_ordinal: u32,
    pub(crate) rows: Vec<(Family, Vec<u8>, Vec<u8>)>,
    pub(crate) script_hashes: hashbrown::HashMap<u32, [u8; 32]>,
    pub(crate) prefix_stats: hashbrown::HashMap<u32, ScriptStats>,
    pub(crate) dict_deletes: Vec<[u8; 32]>,
    pub(crate) gen0_stats: Vec<(u32, Option<ScriptStats>)>,
    pub(crate) tail_first: Option<u32>,
    pub(crate) tail_at: Option<(u32, [u8; 32])>,
}

fn read_cut_logs(
    snapshot: &dyn KvSnapshot,
    cut: u32,
    state: Option<&TailWriterState>,
    logs: &mut Vec<(u32, Vec<u8>)>,
) -> Result<Option<u32>, IndexError> {
    if let Some(state) = state {
        for block in state.window.iter().take_while(|block| block.height <= cut) {
            let height = block.height;
            let value = snapshot
                .get(ColumnFamily::IdxMeta, &log_key(height))?
                .ok_or(IndexError::CorruptTailLog { height })?;
            logs.push((height, value));
        }
        return Ok(state.window.back().map(|block| block.height));
    }
    let mut tip = None;
    for item in snapshot.iter_prefix(ColumnFamily::IdxMeta, LOG_PREFIX)? {
        let (key, value) = item?;
        let Some(height) = log_height(&key) else {
            continue;
        };
        tip = Some(height);
        if height <= cut {
            logs.push((height, value));
        }
    }
    Ok(tip)
}

pub(crate) fn plan_prefix_cut(
    snapshot: &dyn KvSnapshot,
    cut: u32,
    state: Option<&TailWriterState>,
) -> Result<PrefixCut, IndexError> {
    let mut logs = Vec::new();
    let tip_height = read_cut_logs(snapshot, cut, state, &mut logs)?;
    let first = logs
        .first()
        .map(|(height, _)| *height)
        .ok_or(IndexError::CorruptTailLog { height: cut })?;
    let contiguous = logs.iter().enumerate().all(|(offset, (height, _))| {
        u32::try_from(offset)
            .ok()
            .and_then(|o| first.checked_add(o))
            == Some(*height)
    });
    if !contiguous || logs.last().map(|(height, _)| *height) != Some(cut) {
        return Err(IndexError::CorruptTailLog { height: cut });
    }

    let mut rows = Vec::new();
    let mut prefix_stats: hashbrown::HashMap<u32, ScriptStats> = hashbrown::HashMap::new();
    let mut next_ordinal = 0_u32;
    let mut log_hashes: hashbrown::HashMap<u32, [u8; 32]> = hashbrown::HashMap::new();
    for (height, value) in &logs {
        if *height == cut {
            next_ordinal = read_u32_le(value, 0);
        }
        let ops = parse_log(value.get(LOG_HEADER_LEN..).unwrap_or(&[]))
            .ok_or(IndexError::CorruptTailLog { height: *height })?;
        let start = rows.len();
        for op in ops {
            match op {
                LogOp::Hash { hash } => {
                    log_hashes.insert(*height, hash);
                }
                LogOp::Row { family, key } => {
                    if family == Family::ScriptDict {
                        continue;
                    }
                    rows.push((family, key, Vec::new()));
                }
                LogOp::Stats {
                    script_id,
                    funding,
                    sats,
                } => apply_delta(prefix_stats.entry(script_id).or_default(), funding, sats),
            }
        }
        read_cut_rows(snapshot, *height, &mut rows[start..])?;
    }
    let cut_hash = log_hashes
        .get(&cut)
        .copied()
        .ok_or(IndexError::CorruptTailLog { height: cut })?;

    let mut script_hashes: hashbrown::HashMap<u32, [u8; 32]> = hashbrown::HashMap::new();
    if let Some(state) = state.filter(|_| !prefix_stats.is_empty()) {
        script_hashes.extend(
            state
                .script_id_map
                .iter()
                .filter_map(|(&hash, &id)| prefix_stats.contains_key(&id).then_some((id, hash))),
        );
    } else if !prefix_stats.is_empty() {
        #[cfg(test)]
        DICT_SCANS.with(|count| count.set(count.get() + 1));
        for item in snapshot.iter_prefix(ColumnFamily::ScriptDict, &0u64.to_be_bytes())? {
            let (key, value) = item?;
            if let (Some((_, hash)), Some(id)) = (
                format::decode_script_dict_key(&key),
                format::decode_script_dict_value(&value),
            ) {
                if prefix_stats.contains_key(&id) {
                    script_hashes.insert(id, hash);
                }
            }
        }
    }

    let mut gen0_stats = Vec::with_capacity(prefix_stats.len());
    let mut dict_deletes = Vec::new();
    let mut record = |script_id: u32, value: Option<Vec<u8>>| -> Result<(), IndexError> {
        let remaining = minus(decode_stats(value.as_deref()), prefix_stats[&script_id])
            .ok_or(IndexError::CorruptTailLog { height: cut })?;
        let hash = *script_hashes
            .get(&script_id)
            .ok_or(IndexError::CorruptTailLog { height: cut })?;
        if is_zero(&remaining) {
            dict_deletes.push(hash);
            gen0_stats.push((script_id, None));
        } else {
            gen0_stats.push((script_id, Some(remaining)));
        }
        Ok(())
    };
    let mut ids = prefix_stats.keys().copied();
    let mut group = Vec::new();
    while ids.len() >= MIN_CUT_BATCH {
        group.extend(ids.by_ref().take(CUT_READ_BATCH));
        group.sort_unstable();
        let encoded = group
            .iter()
            .map(|&id| format::encode_script_stats_key(0, id))
            .collect::<Vec<_>>();
        let keys = encoded.iter().map(|key| key.as_slice()).collect::<Vec<_>>();
        let values = snapshot.get_many_sorted(ColumnFamily::ScriptStats, &keys)?;
        if values.len() != group.len() {
            return Err(IndexError::CorruptTailLog { height: cut });
        }
        for (id, value) in group.drain(..).zip(values) {
            record(id, value)?;
        }
    }
    for id in ids {
        let key = format::encode_script_stats_key(0, id);
        record(id, snapshot.get(ColumnFamily::ScriptStats, &key)?)?;
    }

    let tip = tip_height.ok_or(IndexError::CorruptTailLog { height: cut })?;
    let tail_first = (tip > cut).then(|| cut.saturating_add(1));
    let tail_at = if tip == cut {
        Some((tip, cut_hash))
    } else {
        Some((tip, log_hash_for(snapshot, tip)?))
    };
    Ok(PrefixCut {
        first,
        cut,
        cut_hash,
        next_ordinal,
        rows,
        script_hashes,
        prefix_stats,
        dict_deletes,
        gen0_stats,
        tail_first,
        tail_at,
    })
}

/// Removes the cut rows, deltas, dictionary entries, and logs from generation
/// zero, in the caller's batch.
pub(crate) fn cut_generation_zero(batch: &mut BufferedWriteBatch, plan: &PrefixCut) {
    let mut end = log_key(plan.cut);
    end.push(0);
    batch.delete_range(ColumnFamily::IdxMeta, &log_key(plan.first), &end);
    if plan.tail_first.is_none() {
        for family in super::SEALED_FAMILIES {
            batch.delete_range(
                family,
                &format::gen_prefix_start(0),
                &format::gen_prefix_end(0),
            );
        }
        return;
    }
    for (family, key, _) in &plan.rows {
        batch.delete(family.column_family(), key);
    }
    for hash in &plan.dict_deletes {
        batch.delete(
            ColumnFamily::ScriptDict,
            &format::encode_script_dict_key(0, hash),
        );
    }
    for (script_id, remaining) in &plan.gen0_stats {
        let key = format::encode_script_stats_key(0, *script_id);
        match remaining {
            Some(stats) => batch.put(
                ColumnFamily::ScriptStats,
                &key,
                &format::encode_script_stats_value(stats),
            ),
            None => batch.delete(ColumnFamily::ScriptStats, &key),
        }
    }
}

pub(super) fn republish_retained(
    snapshot: &dyn KvSnapshot,
    state: &TailWriterState,
    batch: &mut BufferedWriteBatch,
) -> Result<(), IndexError> {
    if state.window.is_empty() {
        return Ok(());
    }
    for family in super::SEALED_FAMILIES {
        batch.delete_range(
            family,
            &format::gen_prefix_start(0),
            &format::gen_prefix_end(0),
        );
    }
    for block in &state.window {
        let height = block.height;
        let log = snapshot
            .get(ColumnFamily::IdxMeta, &log_key(height))?
            .ok_or(IndexError::CorruptTailLog { height })?;
        let ops = log
            .get(LOG_HEADER_LEN..)
            .and_then(parse_log)
            .ok_or(IndexError::CorruptTailLog { height })?;
        for op in ops {
            let LogOp::Row { family, key } = op else {
                continue;
            };
            if family == Family::ScriptDict {
                continue;
            }
            let cf = family.column_family();
            let value = snapshot
                .get(cf, &key)?
                .ok_or(IndexError::CorruptTailLog { height })?;
            batch.put_value(cf, &key, value.into());
        }
    }
    for (hash, &id) in &state.script_id_map {
        batch.put(
            ColumnFamily::ScriptDict,
            &format::encode_script_dict_key(0, hash),
            &format::encode_script_dict_value(id),
        );
        if let Some(stats) = state.script_stats.get(&id) {
            batch.put(
                ColumnFamily::ScriptStats,
                &format::encode_script_stats_key(0, id),
                &format::encode_script_stats_value(stats),
            );
        }
    }
    Ok(())
}

impl TailWriterState {
    pub(super) fn apply_cut(&mut self, plan: &PrefixCut, sealed: SealedGen) {
        self.at = plan.tail_at;
        self.sealed.push(sealed);
        self.next_gen_id = sealed.gen_id.saturating_add(1);
        if plan.tail_first.is_none() {
            self.window.clear();
            self.txid_to_ordinal.clear();
            self.script_id_map.clear();
            self.script_stats.clear();
            self.posting_slots.clear();
            self.next_script_id = 0;
            return;
        }
        while self
            .window
            .front()
            .is_some_and(|block| block.height <= plan.cut)
        {
            self.window.pop_front();
        }
        for (family, key, value) in &plan.rows {
            if *family == Family::TxDir
                && let Some(ordinal) = format::decode_tx_ordinal_key(key)
                && let Some(row) = format::decode_tx_ordinal_value(value)
                && self.txid_to_ordinal.get(&row.txid) == Some(&ordinal)
            {
                self.txid_to_ordinal.remove(&row.txid);
            }
        }
        for hash in &plan.dict_deletes {
            self.script_id_map.remove(hash);
        }
        for &(id, remaining) in &plan.gen0_stats {
            if let Some(stats) = remaining {
                self.script_stats.insert(id, stats);
            } else {
                self.script_stats.remove(&id);
                self.posting_slots.remove(&id);
            }
        }
        self.next_script_id = self
            .script_id_map
            .values()
            .max()
            .map_or(0, |id| id.saturating_add(1));
    }
}

const TAIL_SEALED: [IndexCapability; 3] = [
    IndexCapability::TxLookup,
    IndexCapability::ScriptHistory,
    IndexCapability::CompactFilters,
];

fn newest_sealed_for(
    snapshot: &dyn KvSnapshot,
    capability: IndexCapability,
) -> Result<Option<SealedGen>, IndexError> {
    Ok(sealed_generations(snapshot, capability)?.pop())
}

fn newest_tail_sealed(snapshot: &dyn KvSnapshot) -> Result<Option<SealedGen>, IndexError> {
    let mut newest: Option<SealedGen> = None;
    for capability in TAIL_SEALED {
        if let Some(sealed) = newest_sealed_for(snapshot, capability)?
            && newest.is_none_or(|current| sealed.gen_id > current.gen_id)
        {
            newest = Some(sealed);
        }
    }
    Ok(newest)
}

/// The generation id the next segment takes: the stored counter, or one past
/// the newest sealed tail-bound generation when the counter is behind.
pub fn next_gen_id(snapshot: &dyn KvSnapshot) -> Result<u64, IndexError> {
    let after_sealed =
        newest_tail_sealed(snapshot)?.map_or(1, |newest| newest.gen_id.saturating_add(1));
    let stored_next = snapshot
        .get(ColumnFamily::IdxMeta, crate::segment::SEAL_NEXT_GEN_KEY)?
        .and_then(|bytes| <[u8; 8]>::try_from(bytes.as_slice()).ok())
        .map_or(1, u64::from_le_bytes);
    Ok(stored_next.max(after_sealed))
}

pub(crate) fn validate_latest_log(snapshot: &dyn KvSnapshot) -> Result<(), IndexError> {
    let Some((key, value)) = snapshot.last_prefix(ColumnFamily::IdxMeta, LOG_PREFIX)? else {
        return Ok(());
    };
    if let Some(height) = log_height(&key) {
        latest_log_hash(height, &value)?;
        return Ok(());
    }

    let mut latest = None;
    for item in snapshot.iter_prefix(ColumnFamily::IdxMeta, LOG_PREFIX)? {
        let (key, value) = item?;
        if let Some(height) = log_height(&key) {
            latest = Some((height, value));
        }
    }
    if let Some((height, value)) = latest {
        latest_log_hash(height, &value)?;
    }
    Ok(())
}

/// Rebuilds the tail state from generation-0 rows, the undo logs, and the
/// sealed descriptors.
pub fn load(snapshot: &dyn KvSnapshot) -> Result<TailWriterState, IndexError> {
    let mut state = load_without_filter_head(snapshot)?;
    state.prev_filter_header = filter_chain_head(snapshot)?;
    Ok(state)
}

pub(crate) fn load_without_filter_head(
    snapshot: &dyn KvSnapshot,
) -> Result<TailWriterState, IndexError> {
    let mut sealed = sealed_generations(snapshot, IndexCapability::TxLookup)?;
    let mut history = sealed_generations(snapshot, IndexCapability::ScriptHistory)?;
    let next_ordinal = sealed
        .iter()
        .chain(&history)
        .map(|record| record.next_ordinal)
        .max()
        .unwrap_or(0);
    if sealed.is_empty() {
        sealed = std::mem::take(&mut history);
        if sealed.is_empty() {
            sealed = sealed_generations(snapshot, IndexCapability::CompactFilters)?;
        }
    }
    drop(history);
    let mut state = TailWriterState {
        next_ordinal,
        next_gen_id: next_gen_id(snapshot)?,
        sealed,
        ..TailWriterState::default()
    };

    let mut last_log: Option<(u32, Vec<u8>)> = None;
    for item in snapshot.iter_prefix(ColumnFamily::IdxMeta, LOG_PREFIX)? {
        let (key, value) = item?;
        let Some(height) = log_height(&key) else {
            continue;
        };
        let block_bytes = read_u64_le(&value, 36);
        let value_len = u64::try_from(value.len()).unwrap_or(u64::MAX);
        state.window.push_back(TailBlock {
            height,
            bytes: block_bytes.saturating_add(value_len),
        });
        state.next_ordinal = state.next_ordinal.max(read_u32_le(&value, 0));
        last_log = Some((height, value));
    }

    let ordinal_gen0 = format::tx_dir_kind_prefix(0, format::TX_KIND_ORDINAL);
    let row_bytes = format::TX_ORDINAL_KEY_LEN + format::TX_ORDINAL_VALUE_LEN;
    snapshot
        .visit_prefix_bounded(
            ColumnFamily::TxDir,
            &ordinal_gen0,
            row_bytes,
            &mut |key, value| {
                let (Some(ordinal), Some(row)) = (
                    format::decode_tx_ordinal_key(key),
                    format::decode_tx_ordinal_value(value),
                ) else {
                    return;
                };
                if row.txid != [0; 32] {
                    state.txid_to_ordinal.insert(row.txid, ordinal);
                }
                state.next_ordinal = state.next_ordinal.max(ordinal.saturating_add(1));
            },
        )
        .map_err(StorageError::backend)?;
    let gen0 = 0u64.to_be_bytes();
    #[cfg(test)]
    DICT_SCANS.with(|count| count.set(count.get() + 1));
    for item in snapshot.iter_prefix(ColumnFamily::ScriptDict, &gen0)? {
        let (key, value) = item?;
        if let (Some((_, hash)), Some(id)) = (
            format::decode_script_dict_key(&key),
            format::decode_script_dict_value(&value),
        ) {
            state.script_id_map.insert(hash, id);
            state.next_script_id = state.next_script_id.max(id.saturating_add(1));
        }
    }
    for item in snapshot.iter_prefix(ColumnFamily::ScriptStats, &gen0)? {
        let (key, value) = item?;
        if let (Some((_, id)), Some(stats)) = (
            format::decode_script_stats_key(&key),
            format::decode_script_stats_value(&value),
        ) {
            state.script_stats.insert(id, stats);
        }
    }
    for item in snapshot.iter_prefix(ColumnFamily::ScriptPost, &gen0)? {
        let (key, _value) = item?;
        if let Some((_, id, chunk)) = format::decode_script_post_key(&key) {
            let slot = state.posting_slots.entry(id).or_insert(0);
            *slot = (*slot).max(chunk.saturating_add(1));
        }
    }

    match last_log {
        Some((height, value)) => {
            state.at = Some((height, latest_log_hash(height, &value)?));
        }
        None => {
            if let Some(newest) = newest_tail_sealed(snapshot)? {
                let last = newest.coverage.last_height;
                state.at = Some((last, newest.coverage.last_hash));
            }
        }
    }
    Ok(state)
}

fn latest_log_hash(height: u32, value: &[u8]) -> Result<[u8; 32], IndexError> {
    let ops = value.get(LOG_HEADER_LEN..).and_then(parse_log);
    ops.into_iter()
        .flatten()
        .rev()
        .find_map(|op| match op {
            LogOp::Hash { hash } => Some(hash),
            _ => None,
        })
        .ok_or(IndexError::CorruptTailLog { height })
}

fn read_u32_le(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .map_or(0, u32::from_le_bytes)
}

fn read_u64_le(bytes: &[u8], at: usize) -> u64 {
    bytes
        .get(at..at + 8)
        .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
        .map_or(0, u64::from_le_bytes)
}
fn log_hash_for(snapshot: &dyn KvSnapshot, height: u32) -> Result<[u8; 32], IndexError> {
    let key = log_key(height);
    let Some(value) = snapshot.get(ColumnFamily::IdxMeta, &key)? else {
        return Err(IndexError::CorruptTailLog { height });
    };
    let ops = parse_log(value.get(LOG_HEADER_LEN..).unwrap_or(&[]))
        .ok_or(IndexError::CorruptTailLog { height })?;
    for op in ops {
        if let LogOp::Hash { hash } = op {
            return Ok(hash);
        }
    }
    Err(IndexError::CorruptTailLog { height })
}

pub(crate) fn filter_chain_head(snapshot: &dyn KvSnapshot) -> Result<[u8; 32], IndexError> {
    let header = |gen_id: u64| -> Result<Option<[u8; 32]>, IndexError> {
        #[cfg(test)]
        FILTER_HEAD_PROBES.with(|count| count.set(count.get() + 1));
        let prefix = gen_id.to_be_bytes();
        let Some((_, value)) = snapshot.last_prefix(ColumnFamily::Filters, &prefix)? else {
            return Ok(None);
        };
        let mut head = format::decode_filter_value(&value).map(|(_, _, header, _)| header);
        if head.is_none() {
            for item in snapshot.iter_prefix(ColumnFamily::Filters, &prefix)? {
                let (_, value) = item?;
                if let Some((_, _, header, _)) = format::decode_filter_value(&value) {
                    head = Some(header);
                }
            }
        }
        Ok(head)
    };
    if let Some(head) = header(0)? {
        return Ok(head);
    }
    let capability = IndexCapability::CompactFilters;
    let Some(newest) = newest_sealed_for(snapshot, capability)? else {
        return Ok([0; 32]);
    };
    if let Some(head) = header(newest.gen_id)? {
        return Ok(head);
    }
    for record in sealed_generations(snapshot, capability)?
        .into_iter()
        .rev()
        .skip(1)
    {
        if let Some(head) = header(record.gen_id)? {
            return Ok(head);
        }
    }
    Ok([0; 32])
}

/// Writes the `gen/<cap>` descriptor of every capability in `capabilities`
/// (`PRJ-05`, reader contract): the newest sealed generation plus the live
/// tail bounds. An empty tail encodes `tail_lo > tail_hi`.
pub fn put_generation_descriptors(
    batch: &mut BufferedWriteBatch,
    capabilities: impl IntoIterator<Item = IndexCapability>,
    bounds: TailBounds,
) {
    let hi = bounds.at.map_or(0, |(height, _)| height);
    let lo = bounds.first_height.unwrap_or_else(|| hi.saturating_add(1));
    let tail_hash = bounds.at.map_or([0u8; 32], |(_, hash)| hash);
    let (gen_id, coverage) = bounds.newest.map_or_else(
        || (0, Coverage::new(0, 0, [0u8; 32])),
        |newest| (newest.gen_id, newest.coverage),
    );
    let desc = super::GenerationDescriptor {
        gen_id,
        coverage,
        tail: super::TailDescriptor {
            tail_lo: lo,
            tail_hi: hi,
            tail_hash,
        },
    };
    for capability in capabilities {
        if capability == IndexCapability::ScriptLive {
            continue;
        }
        batch.put(
            ColumnFamily::IdxMeta,
            &super::meta_gen_key(capability),
            &super::IndexGeneration::encode_meta_value(&desc),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{ColumnFamily, Coverage, Family, IndexCapabilities, format, load, plan_prefix_cut};
    use crate::segment::publish_sealed;
    use bitcoin_rs_storage::{
        KvIter, KvSnapshot, KvStore, MemoryKvStore, PrefixScan, PrefixScanLimit, StorageError,
    };

    // PRJ-05, PRJ-07
    #[expect(clippy::expect_used)]
    #[test]
    fn tail_append_refuses_new_ordinals_past_the_last_representable_one()
    -> Result<(), crate::portable::TestError> {
        use super::super::tests::dense_block;
        use super::{PreparedTail, TailWriterState, append_prepared_tail_block, log_key};
        use crate::IndexError;
        use bitcoin_rs_storage::{
            BatchOp, BufferedWriteBatch, ColumnFamily as StorageColumnFamily, StorageError,
        };

        let capabilities = IndexCapabilities::HISTORICAL.with_compact_filters(true);

        let mut two_tx_block = dense_block(1, [0; 32], 1);
        let mut cloned_tx = two_tx_block.txs[0].clone();
        cloned_tx.txid[0] = 99;
        two_tx_block.txs.push(cloned_tx);

        let mut state = TailWriterState::new();
        state.next_ordinal = u32::MAX - 1;
        let prepared = PreparedTail::for_capabilities(&two_tx_block, capabilities);
        let mut batch = BufferedWriteBatch::default();
        assert!(matches!(
            append_prepared_tail_block(&mut batch, &two_tx_block, &prepared, &mut state, None),
            Err(IndexError::Storage(StorageError::IncompatibleData(message)))
                if message == "segment exceeds u32 ordinals"
        ));
        assert_eq!(state.next_ordinal, u32::MAX - 1);
        assert!(state.txid_to_ordinal.is_empty());
        assert!(batch.into_ops().is_empty());

        let one_tx_block = dense_block(1, [0; 32], 1);
        let mut state = TailWriterState::new();
        state.next_ordinal = u32::MAX - 1;
        let prepared = PreparedTail::for_capabilities(&one_tx_block, capabilities);
        let mut batch = BufferedWriteBatch::default();
        append_prepared_tail_block(&mut batch, &one_tx_block, &prepared, &mut state, None)?;
        assert_eq!(state.next_ordinal, u32::MAX);
        let mut captured_log = None;
        for op in batch.into_ops() {
            if let BatchOp::Put { cf, key, value } = op
                && cf == StorageColumnFamily::IdxMeta
                && key == log_key(1)
            {
                captured_log = Some(value.to_vec());
            }
        }
        let existing_log = captured_log.expect("the undo log put is captured");

        let following_block = dense_block(2, [0; 32], 1);
        let following_prepared = PreparedTail::for_capabilities(&following_block, capabilities);
        let mut batch = BufferedWriteBatch::default();
        assert!(matches!(
            append_prepared_tail_block(
                &mut batch,
                &following_block,
                &following_prepared,
                &mut state,
                None
            ),
            Err(IndexError::Storage(StorageError::IncompatibleData(message)))
                if message == "segment exceeds u32 ordinals"
        ));
        assert_eq!(state.next_ordinal, u32::MAX);
        assert_eq!(state.txid_to_ordinal.len(), 1);
        assert!(batch.into_ops().is_empty());

        let mut batch = BufferedWriteBatch::default();
        append_prepared_tail_block(
            &mut batch,
            &one_tx_block,
            &prepared,
            &mut state,
            Some(&existing_log),
        )?;
        assert_eq!(state.next_ordinal, u32::MAX);
        Ok(())
    }

    // PRJ-05
    #[test]
    fn tail_load_prefers_the_last_decodable_filter_over_sealed_history()
    -> Result<(), crate::portable::TestError> {
        let store = MemoryKvStore::new();
        publish_sealed(
            &store,
            1,
            Coverage::new(0, 1, [10; 32]),
            0,
            IndexCapabilities::COMPACT_FILTERS,
        )?;
        let mut batch = store.new_batch();
        for (gen_id, height, header) in [(1, 0, [1; 32]), (0, 2, [2; 32]), (0, 3, [3; 32])] {
            batch.put(
                ColumnFamily::Filters,
                &format::encode_filter_key(gen_id, height),
                &format::encode_filter_value(&[10; 32], &[20; 32], &header, &[0]),
            );
        }
        batch.put(
            ColumnFamily::Filters,
            &format::encode_filter_key(1, 1),
            &[0; format::FILTER_HEADER_PREFIX_LEN - 1],
        );
        store.write_durable(batch)?;

        for (height, expected) in [(4, [3; 32]), (3, [2; 32]), (2, [1; 32])] {
            let mut batch = store.new_batch();
            batch.put(
                ColumnFamily::Filters,
                &format::encode_filter_key(0, height),
                &[0; format::FILTER_HEADER_PREFIX_LEN - 1],
            );
            store.write_durable(batch)?;
            let state = load(store.snapshot()?.as_ref())?;
            assert_eq!(state.prev_filter_header, expected);
        }
        Ok(())
    }

    // PRJ-05, PRJ-08
    #[test]
    fn prefix_cut_batches_rows_in_log_order_and_keeps_later_stats()
    -> Result<(), crate::portable::TestError> {
        use super::super::tests::{commit_from_facts, dense_block};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Reads<'a> {
            inner: &'a dyn KvSnapshot,
            singles: AtomicUsize,
            batches: AtomicUsize,
            truncate: Option<ColumnFamily>,
        }
        impl KvSnapshot for Reads<'_> {
            fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
                self.singles.fetch_add(1, Ordering::Relaxed);
                self.inner.get(cf, key)
            }

            fn get_many_sorted(
                &self,
                cf: ColumnFamily,
                keys: &[&[u8]],
            ) -> Result<Vec<Option<Vec<u8>>>, StorageError> {
                assert!(
                    (3..=2048).contains(&keys.len()),
                    "{cf:?} batch length {}",
                    keys.len()
                );
                assert!(keys.windows(2).all(|pair| pair[0] < pair[1]));
                self.batches.fetch_add(1, Ordering::Relaxed);
                let mut values = self.inner.get_many_sorted(cf, keys)?;
                if self.truncate == Some(cf) {
                    values.pop();
                }
                Ok(values)
            }

            fn iter_prefix<'a>(
                &'a self,
                cf: ColumnFamily,
                prefix: &[u8],
            ) -> Result<KvIter<'a>, StorageError> {
                self.inner.iter_prefix(cf, prefix)
            }

            fn scan_prefix_from_bounded(
                &self,
                cf: ColumnFamily,
                prefix: &[u8],
                start: &[u8],
                limit: PrefixScanLimit,
            ) -> Result<PrefixScan, StorageError> {
                self.inner
                    .scan_prefix_from_bounded(cf, prefix, start, limit)
            }
        }

        let caps = crate::IndexCapabilities::TX_AND_SCRIPTS;
        for count in [1, 2, 3, 2049, 2050] {
            let store = Arc::new(MemoryKvStore::new());
            let mut writer = crate::IndexWriter::open(Arc::clone(&store), 1)?;
            commit_from_facts(&mut writer, caps, &dense_block(0, [0; 32], count))?;
            let snapshot = store.snapshot()?;
            let reads = Reads {
                inner: snapshot.as_ref(),
                singles: AtomicUsize::new(0),
                batches: AtomicUsize::new(0),
                truncate: None,
            };
            let plan = plan_prefix_cut(&reads, 0, None)?;
            assert_eq!(plan.gen0_stats.len(), usize::try_from(count)?);
            assert!(plan.gen0_stats.iter().all(|(_, stats)| stats.is_none()));
            assert_eq!(plan.dict_deletes.len(), plan.gen0_stats.len());
        }

        let store = Arc::new(MemoryKvStore::new());
        let mut writer = crate::IndexWriter::open(Arc::clone(&store), 1)?;
        let mut first = dense_block(0, [0; 32], 4104);
        for output in &mut first.txs[0].outputs {
            output.value = u64::from(output.vout) + 1;
        }
        let mut later = dense_block(2, [0; 32], 1).txs.remove(0);
        later.offset = 1;
        later.outputs[0].script = first.txs[0].outputs[0].script.clone();
        first.txs.push(later);
        let mut second = dense_block(1, first.hash, 1);
        second.txs[0].outputs[0].script = first.txs[0].outputs[2050].script.clone();
        commit_from_facts(&mut writer, caps, &first)?;
        commit_from_facts(&mut writer, caps, &second)?;
        let snapshot = store.snapshot()?;
        let mut reads = Reads {
            inner: snapshot.as_ref(),
            singles: AtomicUsize::new(0),
            batches: AtomicUsize::new(0),
            truncate: None,
        };
        let plan = plan_prefix_cut(&reads, 0, None)?;
        assert!(reads.singles.load(Ordering::Relaxed) < 10);
        assert!((1..=12).contains(&reads.batches.load(Ordering::Relaxed)));
        assert_eq!(plan.tail_at, Some((1, second.hash)));
        assert_eq!(plan.rows.len(), 4109);
        assert_eq!(plan.gen0_stats.len(), 4104);
        assert_eq!(plan.dict_deletes.len(), 4103);
        for (i, (family, key, _)) in plan.rows[2..4106].iter().enumerate() {
            assert_eq!(*family, Family::ScriptPost);
            assert_eq!(
                *key,
                format::encode_script_post_key(0, u32::try_from(i)?, 0)
            );
        }
        let (family, key, value) = &plan.rows[4108];
        assert_eq!(*family, Family::ScriptPost);
        assert_eq!(*key, format::encode_script_post_key(0, 0, 1));
        assert_eq!(
            *value,
            format::encode_posting_items(&[format::PostingItem {
                delta_ordinal: 1,
                flags: format::POSTING_FLAG_FUNDING
            }])
        );
        for (id, remaining) in plan.gen0_stats {
            let delta = plan.prefix_stats[&id];
            assert_eq!(
                (delta.funded_count, delta.funded_sats),
                if id == 0 {
                    (2, 2)
                } else {
                    (1, u64::from(id) + 1)
                }
            );
            let expected = (id == 2050).then_some(format::ScriptStats {
                funded_count: 1,
                funded_sats: 1,
                ..format::ScriptStats::default()
            });
            assert_eq!(remaining, expected);
        }
        for cf in [ColumnFamily::ScriptPost, ColumnFamily::ScriptStats] {
            reads.truncate = Some(cf);
            assert!(matches!(
                plan_prefix_cut(&reads, 0, None),
                Err(crate::IndexError::CorruptTailLog { height: 0 })
            ));
        }
        let mut batch = store.new_batch();
        batch.delete(
            ColumnFamily::ScriptPost,
            &format::encode_script_post_key(0, 2050, 0),
        );
        store.write(batch)?;
        assert!(matches!(
            plan_prefix_cut(store.snapshot()?.as_ref(), 1, None),
            Err(crate::IndexError::CorruptTailLog { height: 0 })
        ));
        Ok(())
    }

    #[test]
    fn next_gen_id_rejects_malformed_older_sealed_generation_records()
    -> Result<(), crate::portable::TestError> {
        use super::{IndexCapability, IndexError, next_gen_id};
        let store = MemoryKvStore::new();
        publish_sealed(
            &store,
            2,
            Coverage::new(2, 3, [20; 32]),
            4,
            IndexCapabilities::COMPACT_FILTERS,
        )?;
        let snapshot = store.snapshot()?;
        assert_eq!(next_gen_id(snapshot.as_ref())?, 3);
        drop(snapshot);

        let mut batch = store.new_batch();
        batch.put(
            ColumnFamily::IdxMeta,
            &super::super::sealed_gen_key(IndexCapability::CompactFilters, 1),
            &[0_u8; 7],
        );
        store.write_durable(batch)?;

        let snapshot = store.snapshot()?;
        assert!(matches!(
            next_gen_id(snapshot.as_ref()),
            Err(IndexError::Storage(StorageError::IncompatibleData(message)))
                if message.contains("malformed generation record")
        ));
        Ok(())
    }
}
