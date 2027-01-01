use super::capability::{IndexCapabilities, IndexCapability, IndexWatermark, IndexWatermarks};
use super::error::IndexError;
use super::prepared::PreparedBlock;
use super::rows::IndexRowBytes;
use super::write::IndexWriter;
use crate::segment::format::{
    FILTER_HEADER_PREFIX_LEN, FILTER_KEY_LEN, SCRIPT_DICT_KEY_LEN, SCRIPT_DICT_VALUE_LEN,
    SCRIPT_POST_KEY_LEN, SCRIPT_STATS_KEY_LEN, SCRIPT_STATS_VALUE_LEN, SPEND_DIR_KEY_LEN,
    TX_DIR_KEY_LEN, TX_DIR_VALUE_LEN, TX_ORDINAL_KEY_LEN, TX_ORDINAL_VALUE_LEN,
    decode_filter_value, encode_filter_key, encode_stale_filter_key,
};
use crate::segment::tail::{
    self, HASH_OP_LEN, LOG_HEADER_LEN, PreparedTail, STATS_OP_LEN, TailWriterState,
    is_coinbase_marker,
};
use crate::segment::{self, SealedGen, sealed_generations};
use bitcoin_rs_storage::{
    BufferedWriteBatch, ColumnFamily, CommittedBlock, KvSnapshot, KvStore, PrefixScanLimit,
};
use std::collections::BTreeMap;

/// A stats row's undo-log entry carries its prior value: a length prefix and
/// the fixed stats value.
const STATS_PRIOR_LOG_BYTES: usize = 4 + SCRIPT_STATS_VALUE_LEN;

const TAIL_RECOVERY_SCAN_LIMIT: PrefixScanLimit = PrefixScanLimit {
    max_rows: 1_000,
    max_bytes: 256 * 1024,
};

/// One rollback step's tail plan (`REO-04`, `REO-05`). The plan carries the
/// group's sealed generations, so neither the rewind nor the descriptor write
/// has to guess which capability's records are authoritative.
pub(super) enum RollbackTail {
    /// `current` still lives in the undo-logged tail; replay its log.
    Unwind { newest: Option<SealedGen> },
    /// `current` lies inside sealed generations; retire every one that reaches it.
    Retire {
        retired: Vec<SealedGen>,
        older: Option<SealedGen>,
    },
}

pub(super) struct RollbackStep<'a> {
    pub plan: RollbackTail,
    pub capabilities: IndexCapabilities,
    pub current: IndexWatermark,
    pub prev: Option<IndexWatermark>,
    pub batch: &'a mut BufferedWriteBatch,
}

impl RollbackTail {
    /// The generation the post-rollback descriptors publish: the newest
    /// generation the capability group still holds after this step.
    fn published_newest(&self) -> Option<SealedGen> {
        match self {
            Self::Unwind { newest } => *newest,
            Self::Retire { older, .. } => *older,
        }
    }

    /// The watermark this step rewinds to. Retiring a generation moves the
    /// group to the adjacent older generation, so the plan carries that
    /// generation itself instead of re-reading a TxLookup-only list.
    pub(super) fn rewind(
        &self,
        prev: Option<IndexWatermark>,
    ) -> Result<Option<IndexWatermark>, IndexError> {
        let Self::Retire { retired, older } = self else {
            return Ok(prev);
        };
        let Some(first_height) = retired
            .iter()
            .map(|sealed| sealed.coverage.first_height)
            .min()
        else {
            return Ok(prev);
        };
        if first_height == 0 {
            return Ok(None);
        }
        let Some(older) = older else {
            return Ok(None);
        };
        if older.coverage.last_height.checked_add(1) != Some(first_height) {
            return Err(IndexError::CorruptTailLog {
                height: first_height,
            });
        }
        Ok(Some(IndexWatermark {
            height: older.coverage.last_height,
            hash: older.coverage.last_hash,
        }))
    }
}

/// The sealed generations the capability group holds, ascending by generation
/// id (`REO-04`, `REO-05`).
///
/// Each tail-bound capability keeps its own sealed records, and a seal writes
/// records only for the capabilities enabled at the time. Reading one
/// capability's list therefore misses generations that a differently enabled
/// configuration sealed, so the plan unions every capability in the group and
/// refuses a generation whose records disagree on coverage.
fn group_sealed_generations(
    snapshot: &dyn KvSnapshot,
    capabilities: IndexCapabilities,
) -> Result<Vec<SealedGen>, IndexError> {
    let mut sealed: BTreeMap<u64, SealedGen> = BTreeMap::new();
    for capability in capabilities.without(IndexCapability::ScriptLive).iter() {
        for record in sealed_generations(snapshot, capability)? {
            let existing = sealed.get(&record.gen_id);
            if existing.is_some_and(|existing| existing != &record) {
                return Err(IndexError::CorruptTailLog {
                    height: record.coverage.first_height,
                });
            }
            sealed.entry(record.gen_id).or_insert(record);
        }
    }
    Ok(sealed.into_values().collect())
}

impl<S: KvStore> crate::writer::ReconcileWriter for parking_lot::RwLock<IndexWriter<S>> {
    fn filter_header_for(&self, block: IndexWatermark) -> Result<Option<[u8; 32]>, IndexError> {
        use crate::IndexReader;
        let writer = self.read();
        let snapshot = writer.snapshot()?;
        if let Some(filter) = snapshot.compact_filter(block.height, &block.hash)? {
            return Ok(Some(filter.header));
        }
        Ok(snapshot
            .stale_compact_filter(&block.hash)?
            .map(|row| row.header))
    }

    fn retain_replayed_filter(
        &self,
        fence: super::state::IndexWriteFence,
        block: PreparedBlock,
        previous: [u8; 32],
    ) -> Result<(), IndexError> {
        let writer = self.read();
        let store = writer.indexer.store.as_ref();
        if !block.capabilities.contains(IndexCapability::CompactFilters)
            || block.tail.filter_bytes.is_empty()
            || block.tail.filter_bytes.len() > segment::format::MAX_COMPACT_FILTER_BYTES
        {
            return Err(IndexError::CorruptTailLog {
                height: block.height,
            });
        }
        let header = segment::format::filter_header(&block.tail.filter_hash, &previous);
        let value = segment::format::encode_filter_value(
            &block.hash,
            &block.tail.filter_hash,
            &header,
            &block.tail.filter_bytes,
        );
        let mut batch = store.new_batch();
        batch.put_value(
            ColumnFamily::IdxMeta,
            &encode_stale_filter_key(&block.hash),
            value.into(),
        );
        super::state::commit_ordinary(store, writer.generation, &fence, batch)
    }
}

fn validated_filter(
    snapshot: &dyn KvSnapshot,
    generation: u64,
    height: u32,
    expected: [u8; 32],
) -> Result<Vec<u8>, IndexError> {
    let key = encode_filter_key(generation, height);
    let value = snapshot
        .get_bounded(
            ColumnFamily::Filters,
            &key,
            segment::format::FILTER_ROW_LIMIT,
        )
        .map_err(bitcoin_rs_storage::StorageError::backend)?
        .ok_or(IndexError::CorruptTailLog { height })?;
    let (block_hash, filter_hash, _, gcs) =
        decode_filter_value(&value).ok_or(IndexError::CorruptTailLog { height })?;
    if expected != block_hash
        || gcs.is_empty()
        || bitcoin_rs_consensus::primitives::encode::double_sha256(gcs).to_le_bytes() != filter_hash
    {
        return Err(IndexError::CorruptTailLog { height });
    }
    Ok(value)
}

fn retain_filter(
    snapshot: &dyn KvSnapshot,
    batch: &mut BufferedWriteBatch,
    generation: u64,
    height: u32,
    expected: [u8; 32],
) -> Result<usize, IndexError> {
    let value = validated_filter(snapshot, generation, height, expected)?;
    let stale = encode_stale_filter_key(&expected);
    let bytes = value.len() + stale.len();
    batch.put_value(ColumnFamily::IdxMeta, &stale, value.into());
    Ok(bytes)
}

fn disconnected_retention_range(
    record: &SealedGen,
    current: IndexWatermark,
    first_disconnected: Option<u32>,
) -> Result<(u32, u32), IndexError> {
    let last = record.coverage.last_height.min(current.height);
    if record.coverage.first_height > last {
        return Ok((record.coverage.first_height, last));
    }
    let first = record
        .coverage
        .first_height
        .max(first_disconnected.ok_or(IndexError::MissingRollbackBoundary)?);
    Ok((first, last))
}

fn disconnected_identity(
    current: IndexWatermark,
    disconnected_identities: &crate::writer::RollbackIdentities,
    height: u32,
) -> Result<[u8; 32], IndexError> {
    if height == current.height {
        return Ok(current.hash);
    }
    disconnected_identities
        .get(&height)
        .copied()
        .ok_or(IndexError::MissingRollbackIdentity { height })
}

impl<S: KvStore> IndexWriter<S> {
    pub(super) fn retain_disconnected_filters(
        &self,
        snapshot: &dyn KvSnapshot,
        retired: &[SealedGen],
        fence: &mut super::state::IndexWriteFence,
        flush_at: usize,
        disconnected_identities: &crate::writer::RollbackIdentities,
    ) -> Result<BufferedWriteBatch, IndexError> {
        let current = fence
            .watermarks
            .compact_filters
            .ok_or(IndexError::NonContiguousPrepared { watermark: None })?;
        let store = self.indexer.store.as_ref();
        let mut batch = store.new_batch();
        let mut pending = 0;
        for record in retired {
            let key = segment::sealed_gen_key(IndexCapability::CompactFilters, record.gen_id);
            if snapshot.get(ColumnFamily::IdxMeta, &key)?.is_none() {
                continue;
            }
            let (first, last) =
                disconnected_retention_range(record, current, fence.first_disconnected)?;
            for height in first..=last {
                let expected = disconnected_identity(current, disconnected_identities, height)?;
                drop(validated_filter(snapshot, record.gen_id, height, expected)?);
            }
        }
        for record in retired {
            let key = segment::sealed_gen_key(IndexCapability::CompactFilters, record.gen_id);
            if snapshot.get(ColumnFamily::IdxMeta, &key)?.is_none() {
                continue;
            }
            let (first, last) =
                disconnected_retention_range(record, current, fence.first_disconnected)?;
            for height in first..=last {
                if pending >= flush_at {
                    super::state::commit_ordinary(store, self.generation, fence, batch)?;
                    *fence = fence.committed();
                    batch = store.new_batch();
                    pending = 0;
                }
                let expected = disconnected_identity(current, disconnected_identities, height)?;
                pending += retain_filter(snapshot, &mut batch, record.gen_id, height, expected)?;
            }
        }
        Ok(batch)
    }

    pub(super) fn tail_for(
        &mut self,
        current: Option<IndexWatermark>,
    ) -> Result<TailWriterState, IndexError> {
        let expected = current.map(|watermark| (watermark.height, watermark.hash));
        if let Some(state) = self.tail.take().filter(|state| state.at == expected) {
            return Ok(state);
        }
        let snapshot = self.indexer.store.snapshot()?;
        self.tail_has_filter_head = false;
        tail::load_without_filter_head(snapshot.as_ref())
    }

    pub(super) fn append_forward_tail(
        &self,
        state: &mut TailWriterState,
        blocks: &[PreparedBlock],
        batch: &mut BufferedWriteBatch,
    ) -> Result<(), IndexError> {
        let snapshot = self.indexer.store.snapshot()?;
        if !self.tail_has_filter_head
            && let Some(first) = blocks.first()
            && first.height != 0
            && first.capabilities.contains(IndexCapability::CompactFilters)
        {
            state.prev_filter_header = tail::filter_chain_head(snapshot.as_ref())?;
        }
        for block in blocks {
            tail::append_prepared_tail_block(
                batch,
                &block.committed,
                &block.tail,
                state,
                snapshot
                    .get(ColumnFamily::IdxMeta, &tail::log_key(block.height))?
                    .as_deref(),
            )?;
        }
        Ok(())
    }

    /// Plans one rollback step from the sealed state of the capability group
    /// being rolled back (`REO-04`, `REO-05`): a generation counts as sealed
    /// only for the capabilities that hold its record.
    pub(super) fn plan_rollback_tail(
        snapshot: &dyn KvSnapshot,
        capabilities: IndexCapabilities,
        current: IndexWatermark,
    ) -> Result<RollbackTail, IndexError> {
        let (retired, kept): (Vec<SealedGen>, Vec<SealedGen>) =
            group_sealed_generations(snapshot, capabilities)?
                .into_iter()
                .partition(|sealed| sealed.coverage.last_height >= current.height);
        let older = kept.into_iter().max_by_key(|sealed| sealed.gen_id);
        if retired.is_empty() {
            return Ok(RollbackTail::Unwind { newest: older });
        }
        Ok(RollbackTail::Retire { retired, older })
    }

    pub(super) fn apply_rollback_tail(
        &self,
        state: &mut TailWriterState,
        step: RollbackStep<'_>,
    ) -> Result<(), IndexError> {
        if step.capabilities == IndexCapabilities::SCRIPT_LIVE
            && self
                .indexer
                .store
                .get(ColumnFamily::IdxMeta, &tail::log_key(step.current.height))?
                .is_none()
        {
            return Ok(());
        }
        let RollbackStep {
            plan,
            capabilities,
            current,
            prev,
            batch,
        } = step;
        let published_newest = plan.published_newest();
        let first_height = match plan {
            RollbackTail::Unwind { .. } => {
                let snapshot = self.indexer.store.snapshot()?;
                if capabilities.contains(IndexCapability::CompactFilters) {
                    retain_filter(snapshot.as_ref(), batch, 0, current.height, current.hash)?;
                }
                let undone = tail::unwind_tail_block(batch, snapshot.as_ref(), current.height)?;
                drop(snapshot);
                if !undone {
                    return Err(IndexError::CorruptTailLog {
                        height: current.height,
                    });
                }
                state.pop_newest_block();
                state.first_height()
            }
            RollbackTail::Retire { retired, .. } => {
                let sealed_capabilities = capabilities.without(IndexCapability::ScriptLive);
                for retiring in retired {
                    state
                        .sealed
                        .retain(|sealed| sealed.gen_id != retiring.gen_id);
                    segment::stage_retirement(
                        self.indexer.store.as_ref(),
                        batch,
                        sealed_capabilities,
                        retiring.gen_id,
                    )?;
                }
                None
            }
        };
        tail::put_generation_descriptors(
            batch,
            capabilities.without(IndexCapability::ScriptLive).iter(),
            tail::TailBounds {
                newest: published_newest,
                first_height,
                at: prev.map(|watermark| (watermark.height, watermark.hash)),
            },
        );
        Ok(())
    }

    pub fn restore_tail_bounds(&mut self) -> Result<(), IndexError> {
        let watermarks = self.prune_orphan_script_live_logs()?;
        let (mut fence, current) = self.fenced_watermarks()?;
        if current != watermarks {
            return Err(IndexError::StaleIndexState);
        }
        if self.tail_fence != Some(fence) {
            self.tail = None;
        }
        let state = self.tail_for(watermarks.tx_lookup)?;
        if !state.admits(0, 0) {
            let cut = state
                .cut_before_append(0)
                .ok_or(IndexError::CorruptTailLog { height: 0 })?;
            self.seal_fenced(state, cut, IndexCapabilities::ALL, &mut fence)?;
        } else {
            self.tail_fence = Some(fence);
            self.tail = Some(state);
        }
        Ok(())
    }

    fn prune_orphan_script_live_logs(&mut self) -> Result<IndexWatermarks, IndexError> {
        let mut from = tail::LOG_PREFIX.to_vec();
        let mut removed = 0_u64;
        let watermarks = loop {
            let (fence, watermarks) = self.fenced_watermarks()?;
            let snapshot = self.indexer.store.snapshot()?;
            let scan = snapshot.scan_prefix_from_bounded(
                ColumnFamily::IdxMeta,
                tail::LOG_PREFIX,
                &from,
                TAIL_RECOVERY_SCAN_LIMIT,
            )?;
            if !scan.complete {
                let Some((last, _)) = scan.rows.last() else {
                    return Err(bitcoin_rs_storage::StorageError::Backend(
                        "tail recovery scan returned an empty incomplete result".to_owned(),
                    )
                    .into());
                };
                from.clone_from(last);
                from.push(0);
            }
            if scan.rows.is_empty() {
                break watermarks;
            }
            let owned = owned_tail_log_ranges(snapshot.as_ref(), watermarks)?;
            drop(snapshot);

            let mut batch = None;
            for (key, value) in scan.rows {
                let Some(height) = tail::log_height(&key) else {
                    continue;
                };
                if !owned.iter().flatten().any(|range| range.contains(&height))
                    && tail::is_hash_only_log(&value)
                {
                    batch
                        .get_or_insert_with(|| self.indexer.store.new_batch())
                        .delete(ColumnFamily::IdxMeta, &key);
                    removed += 1;
                }
            }
            if let Some(batch) = batch {
                super::state::commit_ordinary(
                    self.indexer.store.as_ref(),
                    self.generation,
                    &fence,
                    batch,
                )?;
                self.tail = None;
            }
            if scan.complete {
                break watermarks;
            }
        };
        if removed > 0 {
            log::warn!("pruned {removed} orphan ScriptLive hash-only tail logs");
        }
        Ok(watermarks)
    }

    #[cfg(test)]
    pub(super) fn seal_through(
        &mut self,
        state: TailWriterState,
        cut: u32,
        capabilities: IndexCapabilities,
    ) -> Result<(), IndexError> {
        let (mut fence, _) = self.fenced_watermarks()?;
        self.seal_fenced(state, cut, capabilities, &mut fence)
    }

    pub(super) fn seal_fenced(
        &mut self,
        mut state: TailWriterState,
        cut: u32,
        capabilities: IndexCapabilities,
        fence: &mut super::IndexWriteFence,
    ) -> Result<(), IndexError> {
        self.tail = None;
        if self.seal_scratch.is_none() {
            return Err(IndexError::SealScratchUnset);
        }
        let store = self.indexer.store.as_ref();
        let snapshot = store.snapshot()?;
        let mut batch = store.new_batch();
        segment::stage_warm_seal(snapshot.as_ref(), &mut batch, &mut state, cut, capabilities)?;
        drop(snapshot);
        super::state::commit_ordinary(store, self.generation, fence, batch)?;
        segment::seal_fault(segment::SealFault::AfterCommitted)?;
        segment::seal_fault(segment::SealFault::AfterPublish)?;
        *fence = fence.committed();
        self.tail_fence = Some(*fence);
        self.tail = Some(state);
        Ok(())
    }
}

fn owned_tail_log_ranges(
    snapshot: &dyn KvSnapshot,
    watermarks: IndexWatermarks,
) -> Result<[Option<std::ops::RangeInclusive<u32>>; 3], IndexError> {
    let mut ranges = [None, None, None];
    for (range, (capability, watermark)) in ranges.iter_mut().zip([
        (IndexCapability::TxLookup, watermarks.tx_lookup),
        (IndexCapability::ScriptHistory, watermarks.script_history),
        (IndexCapability::CompactFilters, watermarks.compact_filters),
    ]) {
        let Some(watermark) = watermark else {
            continue;
        };
        *range = Some(segment::owned_tail_log_range(
            snapshot, capability, watermark,
        )?);
    }
    Ok(ranges)
}

/// Upper bound on the bytes one block's tail append writes. Every row the
/// append can write is counted at its widest: ordinals take the widest
/// varint, dictionary rows count every occurrence, and each stats row is
/// charged the prior value its undo-log entry may carry.
pub(super) fn planned_tail_bytes(
    block: &CommittedBlock,
    prepared: &PreparedTail,
) -> Result<IndexRowBytes, IndexError> {
    if prepared
        .capabilities
        .without(IndexCapability::ScriptLive)
        .is_empty()
    {
        return Ok(IndexRowBytes::ZERO);
    }
    let needs_directory = prepared.capabilities.contains(IndexCapability::TxLookup)
        || prepared
            .capabilities
            .contains(IndexCapability::ScriptHistory);
    let needs_history = prepared
        .capabilities
        .contains(IndexCapability::ScriptHistory);
    let needs_filter = prepared
        .capabilities
        .contains(IndexCapability::CompactFilters);
    let mut txs = 0usize;
    let mut spends = 0usize;
    let mut occurrences = 0usize;
    for (tx_index, tx) in block.txs.iter().enumerate() {
        txs = txs.checked_add(1).ok_or(IndexError::MutationSizeOverflow)?;
        if !needs_history {
            continue;
        }
        for (input, hash) in tx.inputs.iter().zip(prepared.inputs[tx_index].iter()) {
            if is_coinbase_marker(&input.txid, input.vout) {
                continue;
            }
            spends = spends
                .checked_add(1)
                .ok_or(IndexError::MutationSizeOverflow)?;
            if hash.is_some() {
                occurrences = occurrences
                    .checked_add(1)
                    .ok_or(IndexError::MutationSizeOverflow)?;
            }
        }
        for _ in tx
            .outputs
            .iter()
            .zip(prepared.outputs[tx_index].iter())
            .flat_map(|(_, hash)| hash)
        {
            occurrences = occurrences
                .checked_add(1)
                .ok_or(IndexError::MutationSizeOverflow)?;
        }
    }
    let widest_posting =
        crate::segment::format::encode_posting_items(&[crate::segment::format::PostingItem {
            delta_ordinal: u32::MAX,
            flags: crate::segment::format::POSTING_FLAG_SPENDING,
        }])
        .len();
    let mul = |count: usize, width: usize| {
        count
            .checked_mul(width)
            .ok_or(IndexError::MutationSizeOverflow)
    };
    let tx_lookup = if needs_directory {
        mul(
            txs,
            TX_DIR_KEY_LEN + TX_DIR_VALUE_LEN + TX_ORDINAL_KEY_LEN + TX_ORDINAL_VALUE_LEN,
        )?
    } else {
        0
    };
    let posting_row = SCRIPT_POST_KEY_LEN
        .checked_add(widest_posting)
        .ok_or(IndexError::MutationSizeOverflow)?;
    let script_history = if needs_history {
        mul(spends, SPEND_DIR_KEY_LEN)?
            .checked_add(mul(
                occurrences,
                posting_row
                    + SCRIPT_DICT_KEY_LEN
                    + SCRIPT_DICT_VALUE_LEN
                    + SCRIPT_STATS_KEY_LEN
                    + SCRIPT_STATS_VALUE_LEN,
            )?)
            .ok_or(IndexError::MutationSizeOverflow)?
    } else {
        0
    };
    let filters = if needs_filter {
        FILTER_KEY_LEN
            .checked_add(FILTER_HEADER_PREFIX_LEN)
            .and_then(|prefix| prefix.checked_add(prepared.filter_bytes.len()))
            .ok_or(IndexError::MutationSizeOverflow)?
    } else {
        0
    };
    let entry = |key_len: usize| {
        1usize
            .checked_add(4)
            .and_then(|prefix| prefix.checked_add(key_len))
            .ok_or(IndexError::MutationSizeOverflow)
    };
    let mut tail_log = tail::LOG_PREFIX
        .len()
        .checked_add(4)
        .and_then(|key| key.checked_add(LOG_HEADER_LEN + HASH_OP_LEN))
        .ok_or(IndexError::MutationSizeOverflow)?;
    if needs_filter {
        tail_log = tail_log
            .checked_add(entry(FILTER_KEY_LEN)?)
            .ok_or(IndexError::MutationSizeOverflow)?;
    }
    if needs_directory {
        tail_log = tail_log
            .checked_add(mul(
                txs,
                entry(TX_DIR_KEY_LEN)? + entry(TX_ORDINAL_KEY_LEN)?,
            )?)
            .ok_or(IndexError::MutationSizeOverflow)?;
    }
    if needs_history {
        for (count, key_len) in [
            (spends, SPEND_DIR_KEY_LEN),
            (occurrences, SCRIPT_DICT_KEY_LEN),
            (occurrences, SCRIPT_POST_KEY_LEN),
        ] {
            tail_log = tail_log
                .checked_add(mul(count, entry(key_len)?)?)
                .ok_or(IndexError::MutationSizeOverflow)?;
        }
        let stats_op =
            usize::try_from(STATS_OP_LEN).map_err(|_| IndexError::MutationSizeOverflow)?;
        tail_log = tail_log
            .checked_add(mul(occurrences, stats_op)?)
            .ok_or(IndexError::MutationSizeOverflow)?;
    }
    let prior_log_bytes = occurrences
        .checked_mul(STATS_PRIOR_LOG_BYTES)
        .ok_or(IndexError::MutationSizeOverflow)?;
    tail_log = tail_log
        .checked_add(prior_log_bytes)
        .ok_or(IndexError::MutationSizeOverflow)?;
    Ok(IndexRowBytes {
        tx_lookup,
        script_history,
        script_live: 0,
        headers: 0,
        filters,
        tail_log,
    })
}

#[cfg(test)]
mod rollback_retire_tests {
    use super::super::{
        ConsumerCursorUpdate, IndexCapabilities, IndexCapability, IndexError, IndexWatermark,
        IndexWriter, PreparedBatch, PreparedBatchLimits, SpentCoin, SpentCoins,
    };
    use crate::segment::{Coverage, SealedGen};
    use crate::{IndexReader, ScriptHash};
    use bitcoin_rs_consensus::primitives::{
        Amount, Block, BlockHash, CompactTarget, Hash256, Header, LockTime, OutPoint, Script,
        Sequence, Tx, TxIn, TxOut, Txid, Witness, consensus_bytes, encode,
    };
    use bitcoin_rs_storage::{
        ColumnFamily, KvStore, MemoryKvStore, PersistFault, PrefixScanLimit, RocksDbStore,
        StorageError,
    };
    use std::sync::Arc;

    #[derive(Debug, PartialEq, Eq)]
    struct StoredRow {
        family: ColumnFamily,
        key: Vec<u8>,
        value: Vec<u8>,
    }

    struct FixtureScripts;

    static FIXTURE_SPENT_SCRIPT: [u8; 2] = [0x51, 0x01];

    impl SpentCoins for FixtureScripts {
        fn spent_coin(&self, _txid: &[u8; 32], _vout: u32) -> Option<SpentCoin<'_>> {
            Some(SpentCoin {
                script: FIXTURE_SPENT_SCRIPT.as_slice(),
                value: 0,
                height: 0,
                coinbase: false,
            })
        }
    }

    fn tx(previous_output: OutPoint, script_pubkey: Vec<u8>) -> Tx {
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output,
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: script_pubkey.into(),
            }],
        }
    }

    fn block_with_prev(txs: Vec<Tx>, prev: BlockHash, nonce: u32) -> Block {
        Block {
            header: Header {
                version: 1,
                prev_blockhash: prev,
                merkle_root: Hash256::default(),
                time: 0,
                bits: CompactTarget::from_consensus(0),
                nonce,
            },
            txs,
        }
    }

    fn commit_block(
        writer: &mut IndexWriter<MemoryKvStore>,
        height: u32,
        body: &[u8],
    ) -> Result<IndexWatermark, crate::portable::TestError> {
        let header = body
            .get(..crate::types::HEADER_ROW_SIZE)
            .ok_or("short body")?;
        let hash = encode::double_sha256(header).to_le_bytes();
        let prepared = writer.prepare_block_with_spent_scripts(
            IndexCapabilities::HISTORICAL,
            height,
            hash,
            body,
            &FixtureScripts,
        )?;
        let mut batch = PreparedBatch::new(PreparedBatchLimits {
            max_rows: usize::MAX,
            max_bytes: usize::MAX,
        });
        if batch.try_push(prepared).is_err() {
            return Err("non-contiguous prepare".into());
        }
        Ok(writer.commit_forward(batch)?)
    }

    fn data_rows(store: &MemoryKvStore) -> Result<Vec<StoredRow>, crate::portable::TestError> {
        let mut rows = Vec::new();
        for cf in [
            ColumnFamily::TxDir,
            ColumnFamily::ScriptDict,
            ColumnFamily::ScriptPost,
            ColumnFamily::SpendDir,
            ColumnFamily::ScriptStats,
            ColumnFamily::Filters,
            ColumnFamily::BlockHeaders,
            ColumnFamily::ScriptLive,
        ] {
            for row in store.iter_prefix(cf, &[])? {
                let (key, value) = row?;
                rows.push(StoredRow {
                    family: cf,
                    key,
                    value,
                });
            }
        }
        rows.sort_by(|left, right| {
            (
                left.family.name(),
                left.key.as_slice(),
                left.value.as_slice(),
            )
                .cmp(&(
                    right.family.name(),
                    right.key.as_slice(),
                    right.value.as_slice(),
                ))
        });
        Ok(rows)
    }

    fn sealed_count(
        store: &MemoryKvStore,
        capability: IndexCapability,
    ) -> Result<usize, crate::portable::TestError> {
        Ok(store
            .iter_prefix(
                ColumnFamily::IdxMeta,
                &crate::segment::sealed_gen_prefix(capability),
            )?
            .count())
    }

    fn prefix_rows(
        store: &MemoryKvStore,
        family: ColumnFamily,
        prefix: &[u8],
    ) -> Result<Vec<Vec<u8>>, crate::portable::TestError> {
        let mut keys = Vec::new();
        for item in store.iter_prefix(family, prefix)? {
            let (key, _value) = item?;
            keys.push(key);
        }
        Ok(keys)
    }

    fn generation(
        store: &MemoryKvStore,
        capability: IndexCapability,
    ) -> Result<Option<crate::segment::GenerationDescriptor>, crate::portable::TestError> {
        Ok(store
            .get(
                ColumnFamily::IdxMeta,
                &crate::segment::meta_gen_key(capability),
            )?
            .as_deref()
            .and_then(crate::segment::IndexGeneration::decode_meta_value))
    }

    fn commit_filter_block(
        writer: &mut IndexWriter<MemoryKvStore>,
        height: u32,
        body: &[u8],
    ) -> Result<IndexWatermark, crate::portable::TestError> {
        let header = body
            .get(..crate::types::HEADER_ROW_SIZE)
            .ok_or("short body")?;
        let hash = encode::double_sha256(header).to_le_bytes();
        let prepared = writer.prepare_block_with_spent_scripts(
            IndexCapabilities::COMPACT_FILTERS,
            height,
            hash,
            body,
            &FixtureScripts,
        )?;
        let mut batch = PreparedBatch::new(PreparedBatchLimits {
            max_rows: usize::MAX,
            max_bytes: usize::MAX,
        });
        if batch.try_push(prepared).is_err() {
            return Err("non-contiguous prepare".into());
        }
        Ok(writer.commit_forward(batch)?)
    }

    fn filter_chain3() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let first = block_with_prev(
            vec![tx(
                OutPoint::new(Txid(Hash256::from_le_bytes(&[0xa1; 32])), 0),
                vec![0x51],
            )],
            BlockHash::default(),
            1,
        );
        let first_body = consensus_bytes(&first);
        let second = block_with_prev(
            vec![tx(
                OutPoint::new(Txid(Hash256::from_le_bytes(&[0xb2; 32])), 0),
                vec![0x52],
            )],
            first.block_hash(),
            2,
        );
        let second_body = consensus_bytes(&second);
        let third = block_with_prev(
            vec![tx(
                OutPoint::new(Txid(Hash256::from_le_bytes(&[0xc3; 32])), 0),
                vec![0x53],
            )],
            second.block_hash(),
            3,
        );
        (first_body, second_body, consensus_bytes(&third))
    }

    fn filter_chain() -> (Vec<u8>, Vec<u8>) {
        let (first, second, _) = filter_chain3();
        (first, second)
    }

    fn filter_chain4() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let (first_body, second_body, third_body) = filter_chain3();
        let third_header = &third_body[..crate::types::HEADER_ROW_SIZE];
        let third_hash = encode::double_sha256(third_header);
        let fourth = block_with_prev(
            vec![tx(
                OutPoint::new(Txid(Hash256::from_le_bytes(&[0xd4; 32])), 0),
                vec![0x54],
            )],
            BlockHash::from(third_hash),
            4,
        );
        (
            first_body,
            second_body,
            third_body,
            consensus_bytes(&fourth),
        )
    }

    // REO-04, IDX-06
    #[test]
    fn retention_range_above_the_current_watermark_stays_empty()
    -> Result<(), crate::portable::TestError> {
        let record = SealedGen {
            gen_id: 1,
            coverage: Coverage::new(8, 12, [0x22; 32]),
            next_ordinal: 0,
        };
        let current = IndexWatermark {
            height: 5,
            hash: [0x11; 32],
        };
        let (first, last) = super::disconnected_retention_range(&record, current, Some(1))?;
        assert!(
            first > last,
            "a generation starting above the watermark has no row at that watermark: {first}..={last}"
        );
        Ok(())
    }

    // PRJ-05, REO-04, REO-05
    #[test]
    fn filter_only_rollback_across_a_seal_retires_the_generation()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (first_body, second_body, third_body) = filter_chain3();
        let common = commit_filter_block(&mut writer, 0, &first_body)?;
        let base = commit_filter_block(&mut writer, 1, &second_body)?;
        let tip = commit_filter_block(&mut writer, 2, &third_body)?;

        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::COMPACT_FILTERS)?;
        writer.tail = None;
        assert_eq!(sealed_count(&store, IndexCapability::CompactFilters)?, 1);
        assert_eq!(sealed_count(&store, IndexCapability::TxLookup)?, 0);
        assert!(
            prefix_rows(
                &store,
                ColumnFamily::IdxMeta,
                crate::segment::tail::LOG_PREFIX
            )?
            .is_empty(),
            "the seal moves every undo log into the generation"
        );
        let sealed_filters = prefix_rows(
            &store,
            ColumnFamily::Filters,
            &crate::segment::format::gen_prefix_start(1),
        )?;
        assert_eq!(sealed_filters.len(), 3, "all heights live in generation 1");

        let snapshot = writer.snapshot()?;
        let base_filter = snapshot
            .compact_filter(base.height, &base.hash)?
            .ok_or("sealed disconnected base filter")?;
        let tip_filter = snapshot
            .compact_filter(tip.height, &tip.hash)?
            .ok_or("sealed tip filter")?;
        assert_eq!(
            snapshot.stale_compact_filter(&base.hash)?,
            None,
            "sealed active rows are not stale copies"
        );
        drop(snapshot);

        let mut witness = crate::writer::RollbackIdentities::new();
        witness.insert(base.height, base.hash);
        let (interrupted, _) = writer.fenced_watermarks()?;
        let mut interrupted = interrupted.for_rollback(base.height);
        let snapshot = store.snapshot()?;
        let plan = IndexWriter::<MemoryKvStore>::plan_rollback_tail(
            snapshot.as_ref(),
            IndexCapabilities::COMPACT_FILTERS,
            tip,
        )?;
        let super::RollbackTail::Retire { retired, .. } = plan else {
            return Err("sealed generation must retire".into());
        };
        drop(writer.retain_disconnected_filters(
            snapshot.as_ref(),
            &retired,
            &mut interrupted,
            1,
            &witness,
        )?);
        drop(snapshot);
        let view = writer.snapshot()?;
        assert_eq!(
            view.compact_filter(base.height, &base.hash)?.as_ref(),
            Some(&base_filter)
        );
        assert_eq!(
            view.stale_compact_filter(&base.hash)?.as_ref(),
            Some(&base_filter)
        );
        assert_eq!(view.stale_compact_filter(&tip.hash)?, None);
        assert_eq!(view.stale_compact_filter(&common.hash)?, None);
        drop(view);
        assert_eq!(sealed_count(&store, IndexCapability::CompactFilters)?, 1);

        let (fence, watermarks) = writer.fenced_watermarks()?;
        assert_eq!(watermarks.compact_filters, Some(tip));
        writer.commit_rollback_one_for_with_cursor_with_spent_scripts_and_identities(
            fence.for_rollback(base.height),
            IndexCapabilities::COMPACT_FILTERS,
            Some(base),
            &third_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
            &witness,
        )?;

        assert_eq!(
            writer.watermarks()?.compact_filters,
            None,
            "retiring the generation removes every covered height, including the block below the sealed tip"
        );
        assert_eq!(
            sealed_count(&store, IndexCapability::CompactFilters)?,
            0,
            "the retired generation leaves the published set"
        );
        assert!(
            prefix_rows(
                &store,
                ColumnFamily::Filters,
                &crate::segment::format::gen_prefix_start(1)
            )?
            .is_empty(),
            "retirement clears the sealed filter rows"
        );
        assert!(
            prefix_rows(&store, ColumnFamily::IdxMeta, b"retire/")?.is_empty(),
            "retirement leaves no tombstone behind"
        );
        let snapshot = writer.snapshot()?;
        assert_eq!(
            snapshot.compact_filter(base.height, &base.hash)?,
            None,
            "retired heights answer no active filter"
        );
        assert_eq!(snapshot.compact_filter(tip.height, &tip.hash)?, None);
        assert_eq!(
            snapshot.stale_compact_filter(&base.hash)?,
            Some(base_filter),
            "multi-height retirement retains the first disconnected filter"
        );
        assert_eq!(
            snapshot.stale_compact_filter(&tip.hash)?,
            Some(tip_filter),
            "multi-height retirement retains the sealed tip filter"
        );
        assert_eq!(
            snapshot.stale_compact_filter(&common.hash)?,
            None,
            "the common ancestor is not retained as disconnected"
        );
        drop(snapshot);
        let desc = generation(&store, IndexCapability::CompactFilters)?.ok_or("descriptor")?;
        assert_eq!(desc.gen_id, 0, "the descriptor names no retired generation");
        assert!(
            desc.tail.tail_lo > desc.tail.tail_hi,
            "the retired tail window is empty"
        );
        Ok(())
    }

    // REO-04, REO-05, IDX-06
    #[test]
    fn filter_only_tail_rollback_retains_disconnected_filters()
    -> Result<(), crate::portable::TestError> {
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?;
        let (first_body, second_body) = filter_chain();
        let base = commit_filter_block(&mut writer, 0, &first_body)?;
        let tip = commit_filter_block(&mut writer, 1, &second_body)?;

        let snapshot = writer.snapshot()?;
        let first_filter = snapshot
            .compact_filter(0, &base.hash)?
            .ok_or("first filter")?;
        let second_filter = snapshot
            .compact_filter(1, &tip.hash)?
            .ok_or("second filter")?;
        assert_eq!(
            snapshot.stale_compact_filter(&base.hash)?,
            None,
            "active rows are not stale copies"
        );
        drop(snapshot);

        let (fence, _) = writer.fenced_watermarks()?;
        writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence,
            IndexCapabilities::COMPACT_FILTERS,
            Some(base),
            &second_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        )?;

        let snapshot = writer.snapshot()?;
        assert_eq!(
            snapshot.stale_compact_filter(&tip.hash)?,
            Some(second_filter.clone()),
            "the tail unwind retains the disconnected tip filter"
        );
        assert_eq!(
            snapshot.stale_compact_filter(&base.hash)?,
            None,
            "the still-active block has no stale copy yet"
        );
        assert_eq!(
            snapshot.compact_filter(0, &base.hash)?,
            Some(first_filter.clone())
        );
        assert_eq!(snapshot.compact_filter(1, &tip.hash)?, None);
        drop(snapshot);

        let (fence, _) = writer.fenced_watermarks()?;
        writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence,
            IndexCapabilities::COMPACT_FILTERS,
            None,
            &first_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        )?;
        assert_eq!(writer.watermarks()?.compact_filters, None);

        let snapshot = writer.snapshot()?;
        assert_eq!(
            snapshot.stale_compact_filter(&base.hash)?,
            Some(first_filter.clone()),
            "the second unwind retains the genesis-side filter"
        );
        assert_eq!(
            snapshot.stale_compact_filter(&tip.hash)?,
            Some(second_filter)
        );
        assert_eq!(snapshot.compact_filter(0, &base.hash)?, None);
        drop(snapshot);

        use crate::writer::ReconcileWriter;
        let writer = parking_lot::RwLock::new(writer);
        assert_eq!(writer.filter_header_for(base)?, Some(first_filter.header));
        commit_filter_block(&mut writer.write(), 0, &first_body)?;
        let stale_key = crate::segment::format::encode_stale_filter_key(&base.hash);
        let mut row = store
            .get(ColumnFamily::IdxMeta, &stale_key)?
            .ok_or("missing retained row")?;
        assert!(row.len() > crate::segment::format::FILTER_HEADER_PREFIX_LEN);
        let mut stale_header = first_filter.header;
        stale_header[0] ^= 1;
        let stale_row = crate::segment::format::encode_filter_value(
            &base.hash,
            &first_filter.hash,
            &stale_header,
            &first_filter.filter,
        );
        let mut stale = store.new_batch();
        stale.put(ColumnFamily::IdxMeta, &stale_key, &stale_row);
        store.write_durable(stale)?;
        assert_eq!(writer.filter_header_for(base)?, Some(first_filter.header));
        let writer = writer.into_inner();
        for offset in [0, 32, crate::segment::format::FILTER_HEADER_PREFIX_LEN] {
            row[offset] ^= 1;
            let mut fault = store.new_batch();
            fault.put(ColumnFamily::IdxMeta, &stale_key, &row);
            store.write_durable(fault)?;
            assert!(writer.snapshot()?.stale_compact_filter(&base.hash).is_err());
            row[offset] ^= 1;
        }
        let mut corrupt = store.new_batch();
        corrupt.put(ColumnFamily::IdxMeta, &stale_key, &[0_u8; 8]);
        store.write_durable(corrupt)?;
        let snapshot = writer.snapshot()?;
        assert!(
            snapshot.stale_compact_filter(&base.hash).is_err(),
            "a malformed stale row is an error, not absence"
        );
        drop(snapshot);

        let mut remove = store.new_batch();
        remove.delete(ColumnFamily::IdxMeta, &stale_key);
        store.write_durable(remove)?;
        let snapshot = writer.snapshot()?;
        assert_eq!(
            snapshot.stale_compact_filter(&base.hash)?,
            None,
            "a never-retained block reads as absent"
        );
        Ok(())
    }

    #[test]
    fn filter_header_for_distinguishes_retained_and_active_siblings()
    -> Result<(), crate::portable::TestError> {
        use crate::writer::ReconcileWriter;

        let mut writer = IndexWriter::open(Arc::new(MemoryKvStore::new()), 1)?;
        let (base_body, old_body) = filter_chain();
        let base = commit_filter_block(&mut writer, 0, &base_body)?;
        let old = commit_filter_block(&mut writer, 1, &old_body)?;
        let old_header = writer
            .snapshot()?
            .compact_filter(old.height, &old.hash)?
            .ok_or("missing original filter")?
            .header;

        let (fence, _) = writer.fenced_watermarks()?;
        writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence,
            IndexCapabilities::COMPACT_FILTERS,
            Some(base),
            &old_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        )?;
        let sibling = block_with_prev(
            vec![tx(
                OutPoint::new(Txid(Hash256::from_le_bytes(&[0xc3; 32])), 0),
                vec![0x53],
            )],
            BlockHash::from(Hash256::from_le_bytes(&base.hash)),
            3,
        );
        let active = commit_filter_block(&mut writer, old.height, &consensus_bytes(&sibling))?;
        assert_ne!(old.hash, active.hash);
        let snapshot = writer.snapshot()?;
        let active_header = snapshot
            .compact_filter(active.height, &active.hash)?
            .ok_or("missing replacement filter")?
            .header;
        assert_ne!(old_header, active_header);
        assert_eq!(snapshot.compact_filter(old.height, &old.hash)?, None);
        assert_eq!(
            snapshot
                .stale_compact_filter(&old.hash)?
                .map(|row| row.header),
            Some(old_header)
        );
        drop(snapshot);

        let writer = parking_lot::RwLock::new(writer);
        let absent = IndexWatermark {
            height: old.height,
            hash: [0xee; 32],
        };
        assert_eq!(writer.filter_header_for(old)?, Some(old_header));
        assert_eq!(writer.filter_header_for(active)?, Some(active_header));
        assert_eq!(writer.filter_header_for(absent)?, None);
        assert_eq!(writer.filter_header_for(active)?, Some(active_header));
        assert_eq!(writer.filter_header_for(old)?, Some(old_header));
        Ok(())
    }

    // REO-04, IDX-06, IDX-10
    #[test]
    fn corrupt_sealed_filter_refuses_rollback_without_retiring()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (first_body, second_body) = filter_chain();
        let base = commit_filter_block(&mut writer, 0, &first_body)?;
        let tip = commit_filter_block(&mut writer, 1, &second_body)?;
        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::COMPACT_FILTERS)?;
        writer.tail = None;

        let mut corrupt = store.new_batch();
        corrupt.put(
            ColumnFamily::Filters,
            &crate::segment::format::encode_filter_key(1, 1),
            &[0_u8; 8],
        );
        store.write_durable(corrupt)?;

        let (fence, _) = writer.fenced_watermarks()?;
        let result = writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence.for_rollback(tip.height),
            IndexCapabilities::COMPACT_FILTERS,
            Some(base),
            &second_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        );
        assert!(
            matches!(&result, Err(IndexError::CorruptTailLog { height: 1 })),
            "a malformed sealed filter refuses the rollback, got {result:?}"
        );
        assert_eq!(
            writer.watermarks()?.compact_filters,
            Some(tip),
            "the refused rollback keeps the watermark"
        );
        assert_eq!(
            sealed_count(&store, IndexCapability::CompactFilters)?,
            1,
            "the refused rollback keeps the generation published"
        );
        assert!(
            prefix_rows(
                &store,
                ColumnFamily::IdxMeta,
                crate::segment::format::STALE_FILTER_PREFIX,
            )?
            .is_empty(),
            "the refused rollback writes no stale rows"
        );
        Ok(())
    }

    // REO-04, REO-05, IDX-06
    #[test]
    fn rollback_without_a_disconnected_boundary_refuses_to_cross_a_seal()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (first_body, second_body, third_body) = filter_chain3();
        commit_filter_block(&mut writer, 0, &first_body)?;
        let base = commit_filter_block(&mut writer, 1, &second_body)?;
        let tip = commit_filter_block(&mut writer, 2, &third_body)?;
        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::COMPACT_FILTERS)?;
        writer.tail = None;

        let (fence, _) = writer.fenced_watermarks()?;
        let result = writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence,
            IndexCapabilities::COMPACT_FILTERS,
            Some(base),
            &third_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        );
        assert!(
            matches!(&result, Err(IndexError::MissingRollbackBoundary)),
            "an untagged rollback fence refuses to cross a seal, got {result:?}"
        );
        assert_eq!(writer.watermarks()?.compact_filters, Some(tip));
        assert_eq!(sealed_count(&store, IndexCapability::CompactFilters)?, 1);
        assert!(
            prefix_rows(
                &store,
                ColumnFamily::IdxMeta,
                crate::segment::format::STALE_FILTER_PREFIX,
            )?
            .is_empty(),
            "the refused rollback writes no stale rows"
        );
        Ok(())
    }

    // REO-04, REO-05, IDX-06
    #[test]
    fn witnessless_disconnected_height_refuses_rollback_without_retiring()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (first_body, second_body, third_body) = filter_chain3();
        commit_filter_block(&mut writer, 0, &first_body)?;
        let base = commit_filter_block(&mut writer, 1, &second_body)?;
        let tip = commit_filter_block(&mut writer, 2, &third_body)?;
        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::COMPACT_FILTERS)?;
        writer.tail = None;

        let (fence, _) = writer.fenced_watermarks()?;
        let result = writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence.for_rollback(1),
            IndexCapabilities::COMPACT_FILTERS,
            Some(base),
            &third_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        );
        assert!(
            matches!(
                &result,
                Err(IndexError::MissingRollbackIdentity { height: 1 })
            ),
            "a missing disconnected identity refuses the rollback, got {result:?}"
        );
        assert_eq!(writer.watermarks()?.compact_filters, Some(tip));
        assert_eq!(sealed_count(&store, IndexCapability::CompactFilters)?, 1);
        assert!(
            prefix_rows(
                &store,
                ColumnFamily::IdxMeta,
                crate::segment::format::STALE_FILTER_PREFIX,
            )?
            .is_empty(),
            "the refused rollback writes no stale rows"
        );
        Ok(())
    }

    // REO-04, REO-05, IDX-06
    #[test]
    fn interrupted_retention_validates_every_witness_before_flushing()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (first_body, second_body, third_body, fourth_body) = filter_chain4();
        commit_filter_block(&mut writer, 0, &first_body)?;
        let first = commit_filter_block(&mut writer, 1, &second_body)?;
        let second = commit_filter_block(&mut writer, 2, &third_body)?;
        let tip = commit_filter_block(&mut writer, 3, &fourth_body)?;
        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::COMPACT_FILTERS)?;
        writer.tail = None;

        let mut witness = crate::writer::RollbackIdentities::new();
        witness.insert(first.height, first.hash);
        let (fence, _) = writer.fenced_watermarks()?;
        let mut fence = fence.for_rollback(first.height);
        let snapshot = store.snapshot()?;
        let plan = IndexWriter::<MemoryKvStore>::plan_rollback_tail(
            snapshot.as_ref(),
            IndexCapabilities::COMPACT_FILTERS,
            tip,
        )?;
        let super::RollbackTail::Retire { retired, .. } = plan else {
            return Err("sealed generation must retire".into());
        };
        let result = writer.retain_disconnected_filters(
            snapshot.as_ref(),
            &retired,
            &mut fence,
            1,
            &witness,
        );
        assert!(
            matches!(
                &result,
                Err(IndexError::MissingRollbackIdentity { height }) if *height == second.height
            ),
            "the missing intermediate witness refuses retention, got {:?}",
            result.as_ref().err()
        );
        assert!(
            prefix_rows(
                &store,
                ColumnFamily::IdxMeta,
                crate::segment::format::STALE_FILTER_PREFIX,
            )?
            .is_empty(),
            "validation precedes the first flush"
        );
        Ok(())
    }

    // REO-04, REO-05, IDX-06
    #[test]
    fn corrupted_disconnected_identity_refuses_rollback_without_retiring()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (first_body, second_body, third_body) = filter_chain3();
        commit_filter_block(&mut writer, 0, &first_body)?;
        let base = commit_filter_block(&mut writer, 1, &second_body)?;
        let tip = commit_filter_block(&mut writer, 2, &third_body)?;
        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::COMPACT_FILTERS)?;
        writer.tail = None;

        let key = crate::segment::format::encode_filter_key(1, 1);
        let mut value = store
            .get(ColumnFamily::Filters, &key)?
            .ok_or("sealed first filter")?;
        value[0] ^= 1;
        let mut corrupt = store.new_batch();
        corrupt.put(ColumnFamily::Filters, &key, &value);
        store.write_durable(corrupt)?;

        let mut witness = std::collections::BTreeMap::new();
        witness.insert(base.height, base.hash);
        let (fence, _) = writer.fenced_watermarks()?;
        let result = writer.commit_rollback_one_for_with_cursor_with_spent_scripts_and_identities(
            fence.for_rollback(1),
            IndexCapabilities::COMPACT_FILTERS,
            Some(base),
            &third_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
            &witness,
        );
        assert!(
            matches!(&result, Err(IndexError::CorruptTailLog { height: 1 })),
            "a forged disconnected identity refuses the rollback, got {result:?}"
        );
        assert_eq!(writer.watermarks()?.compact_filters, Some(tip));
        assert_eq!(sealed_count(&store, IndexCapability::CompactFilters)?, 1);
        assert!(
            prefix_rows(
                &store,
                ColumnFamily::IdxMeta,
                crate::segment::format::STALE_FILTER_PREFIX,
            )?
            .is_empty(),
            "the refused rollback writes no stale rows"
        );
        Ok(())
    }

    // REO-04, REO-05, IDX-06
    #[test]
    fn witnessed_disconnected_heights_retire_with_their_chain_identity()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (first_body, second_body, third_body) = filter_chain3();
        commit_filter_block(&mut writer, 0, &first_body)?;
        let base = commit_filter_block(&mut writer, 1, &second_body)?;
        let tip = commit_filter_block(&mut writer, 2, &third_body)?;
        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::COMPACT_FILTERS)?;
        writer.tail = None;
        let snapshot = writer.snapshot()?;
        let base_filter = snapshot
            .compact_filter(base.height, &base.hash)?
            .ok_or("sealed disconnected base filter")?;
        let tip_filter = snapshot
            .compact_filter(tip.height, &tip.hash)?
            .ok_or("sealed tip filter")?;
        drop(snapshot);

        let mut witness = crate::writer::RollbackIdentities::new();
        witness.insert(base.height, base.hash);
        let (fence, _) = writer.fenced_watermarks()?;
        writer.commit_rollback_one_for_with_cursor_with_spent_scripts_and_identities(
            fence.for_rollback(base.height),
            IndexCapabilities::COMPACT_FILTERS,
            Some(base),
            &third_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
            &witness,
        )?;

        let snapshot = writer.snapshot()?;
        assert_eq!(
            snapshot.stale_compact_filter(&base.hash)?,
            Some(base_filter),
            "the witnessed disconnected base keeps its exact filter"
        );
        assert_eq!(
            snapshot.stale_compact_filter(&tip.hash)?,
            Some(tip_filter),
            "the current disconnected tip is retained"
        );
        Ok(())
    }

    // REO-04, REO-05, IDX-06
    #[test]
    fn capability_rebuild_preserves_unrelated_retained_filters()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (first_body, second_body, third_body) = filter_chain3();
        commit_filter_block(&mut writer, 0, &first_body)?;
        let base = commit_filter_block(&mut writer, 1, &second_body)?;
        let tip = commit_filter_block(&mut writer, 2, &third_body)?;
        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::COMPACT_FILTERS)?;
        writer.tail = None;
        let snapshot = writer.snapshot()?;
        let base_filter = snapshot
            .compact_filter(base.height, &base.hash)?
            .ok_or("sealed disconnected base filter")?;
        let tip_filter = snapshot
            .compact_filter(tip.height, &tip.hash)?
            .ok_or("sealed tip filter")?;
        drop(snapshot);

        let mut witness = crate::writer::RollbackIdentities::new();
        witness.insert(base.height, base.hash);
        let (fence, _) = writer.fenced_watermarks()?;
        writer.commit_rollback_one_for_with_cursor_with_spent_scripts_and_identities(
            fence.for_rollback(base.height),
            IndexCapabilities::COMPACT_FILTERS,
            Some(base),
            &third_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
            &witness,
        )?;

        writer.reset_capabilities(IndexCapabilities::COMPACT_FILTERS)?;
        let snapshot = writer.snapshot()?;
        assert_eq!(
            snapshot.stale_compact_filter(&base.hash)?,
            Some(base_filter),
            "selective rebuild keeps the unrelated disconnected base filter"
        );
        assert_eq!(
            snapshot.stale_compact_filter(&tip.hash)?,
            Some(tip_filter),
            "selective rebuild keeps the unrelated disconnected tip filter"
        );
        assert_eq!(writer.watermarks()?.compact_filters, None);
        drop(snapshot);
        drop(writer);

        IndexWriter::reset_index(store.as_ref(), 2)?;
        assert!(
            prefix_rows(
                &store,
                ColumnFamily::IdxMeta,
                crate::segment::format::STALE_FILTER_PREFIX,
            )?
            .is_empty(),
            "full reset reclaims retained disconnected filters"
        );
        Ok(())
    }

    // REO-04, REO-05, IDX-06
    #[test]
    fn sealed_retirement_retains_only_disconnected_heights()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let first = block_with_prev(
            vec![tx(
                OutPoint::new(Txid(Hash256::from_le_bytes(&[0xa1; 32])), 0),
                vec![0x51],
            )],
            BlockHash::default(),
            1,
        );
        let first_body = consensus_bytes(&first);
        let second = block_with_prev(
            vec![tx(
                OutPoint::new(Txid(Hash256::from_le_bytes(&[0xb2; 32])), 0),
                vec![0x52],
            )],
            first.block_hash(),
            2,
        );
        let second_body = consensus_bytes(&second);
        let third = block_with_prev(
            vec![tx(
                OutPoint::new(Txid(Hash256::from_le_bytes(&[0xc3; 32])), 0),
                vec![0x53],
            )],
            second.block_hash(),
            3,
        );
        let third_body = consensus_bytes(&third);
        let base = commit_filter_block(&mut writer, 0, &first_body)?;
        let mid = commit_filter_block(&mut writer, 1, &second_body)?;
        let tip = commit_filter_block(&mut writer, 2, &third_body)?;
        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::COMPACT_FILTERS)?;
        writer.tail = None;

        let snapshot = writer.snapshot()?;
        let third_filter = snapshot
            .compact_filter(2, &tip.hash)?
            .ok_or("sealed third filter")?;
        drop(snapshot);

        let (fence, _) = writer.fenced_watermarks()?;
        writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence.for_rollback(2),
            IndexCapabilities::COMPACT_FILTERS,
            Some(mid),
            &third_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        )?;
        assert_eq!(writer.watermarks()?.compact_filters, None);

        let snapshot = writer.snapshot()?;
        assert_eq!(
            snapshot.stale_compact_filter(&tip.hash)?,
            Some(third_filter),
            "the disconnected sealed tip is retained"
        );
        assert_eq!(
            snapshot.stale_compact_filter(&mid.hash)?,
            None,
            "common-prefix heights below the fork are not retained"
        );
        assert_eq!(snapshot.stale_compact_filter(&base.hash)?, None);
        assert_eq!(snapshot.compact_filter(2, &tip.hash)?, None);
        drop(snapshot);
        assert_eq!(
            prefix_rows(
                &store,
                ColumnFamily::IdxMeta,
                crate::segment::format::STALE_FILTER_PREFIX,
            )?
            .len(),
            1,
            "only the disconnected height enters the stale namespace"
        );
        Ok(())
    }

    // REO-04, REO-05
    #[test]
    fn joint_historical_rollback_reclaims_the_shared_transaction_directory()
    -> Result<(), crate::portable::TestError> {
        const ROW_LIMIT: PrefixScanLimit = PrefixScanLimit {
            max_rows: 16,
            max_bytes: 1 << 20,
        };
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());

        let funded = tx(
            OutPoint::new(Txid(Hash256::from_le_bytes(&[0xa1; 32])), 0),
            vec![0x51],
        );
        let funding_txid = funded.txid();
        let first = block_with_prev(vec![funded], BlockHash::default(), 1);
        let first_body = consensus_bytes(&first);
        let base = commit_block(&mut writer, 0, &first_body)?;

        let spender = tx(
            OutPoint::new(Txid(Hash256::from_le_bytes(&[0xb2; 32])), 0),
            vec![0x52],
        );
        let second = block_with_prev(vec![spender], first.block_hash(), 2);
        let second_body = consensus_bytes(&second);
        let tip = commit_block(&mut writer, 1, &second_body)?;

        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::HISTORICAL)?;
        writer.tail = None;

        assert_eq!(sealed_count(&store, IndexCapability::TxLookup)?, 1);
        assert_eq!(sealed_count(&store, IndexCapability::ScriptHistory)?, 1);
        let gen_prefix = crate::segment::format::gen_prefix_start(1);
        assert!(!prefix_rows(&store, ColumnFamily::TxDir, &gen_prefix)?.is_empty());
        assert!(!prefix_rows(&store, ColumnFamily::ScriptPost, &gen_prefix)?.is_empty());
        assert_eq!(
            writer
                .snapshot()?
                .transaction_rows(&funding_txid, ROW_LIMIT)?
                .rows
                .len(),
            1,
            "the sealed generation answers the funding transaction"
        );

        let (fence, _) = writer.fenced_watermarks()?;
        writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence,
            IndexCapabilities::HISTORICAL,
            Some(base),
            &second_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        )?;

        for family in [
            ColumnFamily::TxDir,
            ColumnFamily::ScriptDict,
            ColumnFamily::ScriptPost,
            ColumnFamily::SpendDir,
            ColumnFamily::ScriptStats,
        ] {
            assert!(
                prefix_rows(&store, family, &gen_prefix)?.is_empty(),
                "joint retirement reclaims the generation's {family:?} rows"
            );
        }
        assert_eq!(sealed_count(&store, IndexCapability::TxLookup)?, 0);
        assert_eq!(sealed_count(&store, IndexCapability::ScriptHistory)?, 0);
        assert!(prefix_rows(&store, ColumnFamily::IdxMeta, b"retire/")?.is_empty());
        let snapshot = writer.snapshot()?;
        assert!(
            snapshot
                .transaction_rows(&funding_txid, ROW_LIMIT)?
                .rows
                .is_empty(),
            "the retired generation answers no transaction rows"
        );
        assert!(
            snapshot
                .funding_rows(ScriptHash::from_script_bytes(&[0x51]), ROW_LIMIT)?
                .rows
                .is_empty(),
            "the retired generation answers no funding rows"
        );
        Ok(())
    }

    // REO-04, REO-05, IDX-13
    #[test]
    fn rollback_retires_every_generation_that_covers_the_disconnected_block()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let first = block_with_prev(
            vec![tx(
                OutPoint::new(Txid(Hash256::from_le_bytes(&[0xa1; 32])), 0),
                vec![0x51],
            )],
            BlockHash::default(),
            1,
        );
        let first_body = consensus_bytes(&first);
        let second = block_with_prev(
            vec![tx(
                OutPoint::new(Txid(Hash256::from_le_bytes(&[0xb2; 32])), 0),
                vec![0x52],
            )],
            first.block_hash(),
            2,
        );
        let second_body = consensus_bytes(&second);
        let base = commit_block(&mut writer, 0, &first_body)?;
        let tip = commit_block(&mut writer, 1, &second_body)?;
        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::HISTORICAL)?;
        writer.tail = None;

        let joint = crate::segment::sealed_generations(
            store.snapshot()?.as_ref(),
            IndexCapability::ScriptHistory,
        )?;
        let [joint] = joint.as_slice() else {
            return Err("one joint generation".into());
        };
        let separate = crate::segment::SealedGen {
            gen_id: joint.gen_id + 1,
            ..*joint
        };
        let mut batch = store.new_batch();
        batch.delete(
            ColumnFamily::IdxMeta,
            &crate::segment::sealed_gen_key(IndexCapability::ScriptHistory, joint.gen_id),
        );
        crate::segment::import::put_streamed_segment(
            &mut batch,
            separate.gen_id,
            &crate::segment::import::StreamedSeal {
                coverage: separate.coverage,
                next_ordinal: separate.next_ordinal,
                records: 0,
            },
            IndexCapabilities::SCRIPT_HISTORY,
        );
        store.write_durable(batch)?;
        assert_eq!(sealed_count(&store, IndexCapability::TxLookup)?, 1);
        assert_eq!(sealed_count(&store, IndexCapability::ScriptHistory)?, 1);

        let (fence, _) = writer.fenced_watermarks()?;
        writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence,
            IndexCapabilities::HISTORICAL,
            Some(base),
            &second_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        )?;
        let watermarks = writer.watermarks()?;
        assert_eq!(watermarks.tx_lookup, None);
        assert_eq!(watermarks.script_history, None);
        assert_eq!(
            sealed_count(&store, IndexCapability::TxLookup)?,
            0,
            "a generation that covers the disconnected block cannot stay published"
        );
        assert_eq!(sealed_count(&store, IndexCapability::ScriptHistory)?, 0);
        for capability in [IndexCapability::TxLookup, IndexCapability::ScriptHistory] {
            let desc = generation(&store, capability)?.ok_or("descriptor")?;
            assert_eq!(desc.gen_id, 0, "{capability:?} names no retired generation");
        }

        assert_eq!(commit_block(&mut writer, 0, &first_body)?, base);
        assert_eq!(commit_block(&mut writer, 1, &second_body)?, tip);
        let (fence, _) = writer.fenced_watermarks()?;
        writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence,
            IndexCapabilities::HISTORICAL,
            Some(base),
            &second_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        )?;
        assert_eq!(
            writer.watermarks()?.tx_lookup,
            Some(base),
            "the reindexed block unwinds from the tail"
        );
        Ok(())
    }

    // REO-02, REO-04
    #[test]
    fn rollback_without_a_required_undo_log_refuses_as_corrupt_tail_log()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (first_body, second_body) = filter_chain();
        let base = commit_filter_block(&mut writer, 0, &first_body)?;
        let tip = commit_filter_block(&mut writer, 1, &second_body)?;

        let mut batch = store.new_batch();
        batch.delete(
            ColumnFamily::IdxMeta,
            &crate::segment::tail::log_key(tip.height),
        );
        store.write_durable(batch)?;
        writer.tail = None;

        let (fence, watermarks) = writer.fenced_watermarks()?;
        assert_eq!(watermarks.compact_filters, Some(tip));
        let outcome = writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence,
            IndexCapabilities::COMPACT_FILTERS,
            Some(base),
            &second_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        );
        assert!(
            matches!(
                outcome,
                Err(IndexError::CorruptTailLog { height }) if height == tip.height
            ),
            "a height that must hold an undo log refuses instead of committing a rewind: {outcome:?}"
        );
        assert_eq!(
            writer.watermarks()?.compact_filters,
            Some(tip),
            "the refused rollback commits nothing"
        );
        assert_eq!(
            prefix_rows(
                &store,
                ColumnFamily::Filters,
                &crate::segment::format::gen_prefix_start(0)
            )?
            .len(),
            2,
            "the refused rollback keeps every filter row"
        );
        Ok(())
    }

    // REO-04, REO-05
    #[test]
    fn fault_between_retire_plan_and_commit_leaves_watermark_and_rows_in_agreement()
    -> Result<(), crate::portable::TestError> {
        let dir = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());

        let funded = tx(
            OutPoint::new(Txid(Hash256::from_le_bytes(&[0xa1; 32])), 0),
            vec![0x51],
        );
        let first = block_with_prev(vec![funded], BlockHash::default(), 1);
        let first_body = consensus_bytes(&first);
        let base = commit_block(&mut writer, 0, &first_body)?;

        let spender = tx(
            OutPoint::new(Txid(Hash256::from_le_bytes(&[0xb2; 32])), 0),
            vec![0x52],
        );
        let second = block_with_prev(vec![spender], first.block_hash(), 2);
        let second_body = consensus_bytes(&second);
        let tip = commit_block(&mut writer, 1, &second_body)?;

        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, tip.height, IndexCapabilities::HISTORICAL)?;
        writer.tail = None;

        assert_eq!(writer.watermarks()?.tx_lookup, Some(tip));
        assert_eq!(sealed_count(&store, IndexCapability::TxLookup)?, 1);
        let before = data_rows(&store)?;
        assert!(!before.is_empty());

        crate::segment::arm_retire_fault(Some(crate::segment::RetireFault::AfterTombstone));
        let (fence, _) = writer.fenced_watermarks()?;
        let outcome = writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence,
            IndexCapabilities::HISTORICAL,
            Some(base),
            &second_body,
            ConsumerCursorUpdate::Clear,
            &FixtureScripts,
        );
        crate::segment::arm_retire_fault(None);
        assert!(matches!(
            outcome,
            Err(IndexError::InjectedFault { stage: "retire" })
        ));
        store.flush()?;
        store.checkpoint(dir.path())?;
        drop(writer);
        drop(store);

        let store = Arc::new(MemoryKvStore::open_checkpoint(dir.path())?);
        let writer = IndexWriter::open(Arc::clone(&store), 2)?;
        assert_eq!(writer.watermarks()?.tx_lookup, Some(tip));
        assert_eq!(sealed_count(&store, IndexCapability::TxLookup)?, 1);
        assert_eq!(data_rows(&store)?, before);
        Ok(())
    }

    struct FrontierCoins(Vec<Txid>);

    impl SpentCoins for FrontierCoins {
        fn spent_coin(&self, txid: &[u8; 32], vout: u32) -> Option<SpentCoin<'_>> {
            let height = self.0.iter().position(|id| id.as_bytes() == txid)?;
            (vout == 0).then_some(SpentCoin {
                script: &FIXTURE_SPENT_SCRIPT,
                value: 5_000,
                height: u32::try_from(height).ok()?,
                coinbase: height < 2,
            })
        }
    }

    struct PriorFrontierCoins<'a> {
        coins: &'a FrontierCoins,
        height: usize,
    }

    impl SpentCoins for PriorFrontierCoins<'_> {
        fn spent_coin(&self, txid: &[u8; 32], vout: u32) -> Option<SpentCoin<'_>> {
            self.coins.0[..self.height]
                .iter()
                .find(|id| id.as_bytes() == txid)?;
            self.coins.spent_coin(txid, vout)
        }
    }

    fn frontier_chain(len: u32) -> (Vec<Block>, FrontierCoins) {
        let mut blocks = Vec::new();
        let mut ids = Vec::new();
        let mut previous = OutPoint::null();
        let mut parent = BlockHash::default();
        for nonce in 0..len {
            let mut transaction = tx(previous, FIXTURE_SPENT_SCRIPT.to_vec());
            if nonce == 1 {
                transaction.inputs[0].previous_output = OutPoint::null();
                transaction.inputs[0].script_sig = vec![1].into();
            }
            previous = OutPoint::new(transaction.txid(), 0);
            ids.push(transaction.txid());
            let block = block_with_prev(vec![transaction], parent, nonce);
            parent = block.block_hash();
            blocks.push(block);
        }
        (blocks, FrontierCoins(ids))
    }

    fn commit_frontier_block<S: KvStore>(
        writer: &mut IndexWriter<S>,
        caps: IndexCapabilities,
        height: u32,
        block: &Block,
        coins: &FrontierCoins,
    ) -> Result<IndexWatermark, crate::portable::TestError> {
        let prepared = writer.prepare_block_with_spent_scripts(
            caps,
            height,
            *block.block_hash().as_bytes(),
            &consensus_bytes(block),
            &PriorFrontierCoins {
                coins,
                height: usize::try_from(height)?,
            },
        )?;
        let mut batch = PreparedBatch::new(PreparedBatchLimits {
            max_rows: usize::MAX,
            max_bytes: usize::MAX,
        });
        if batch.try_push(prepared).is_err() {
            return Err("one frontier fixture block must fit".into());
        }
        Ok(writer.commit_forward(batch)?)
    }

    const FRONTIER_LIMIT: PrefixScanLimit = PrefixScanLimit {
        max_rows: 100,
        max_bytes: 1 << 20,
    };

    fn assert_frontier_queries<S: KvStore>(
        writer: &IndexWriter<S>,
        blocks: &[Block],
        present: usize,
    ) -> Result<(), crate::portable::TestError> {
        let snapshot = writer.snapshot()?;
        for (height, block) in blocks.iter().enumerate() {
            let rows = snapshot.transaction_rows(&block.txs[0].txid(), FRONTIER_LIMIT)?;
            assert!(rows.complete);
            assert_eq!(rows.rows.len(), usize::from(height < present));
            if height < present {
                let positions = crate::types::TxPositionValue::decode(&rows.rows[0].value)
                    .ok_or("fixture transaction positions decode")?;
                assert_eq!(positions.len(), 1);
                assert_eq!(positions[0].offset(), 81);
                assert_eq!(
                    positions[0].byte_len(),
                    u32::try_from(consensus_bytes(block).len() - 81)?
                );
            }
        }
        let history = snapshot.funding_rows(
            ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT),
            FRONTIER_LIMIT,
        )?;
        assert!(history.complete);
        let mut actual = Vec::new();
        for row in history.rows {
            for occurrence in crate::types::ScriptHistoryOccurrence::decode_all(&row.value)
                .ok_or("fixture script occurrences decode")?
            {
                assert_eq!(
                    occurrence.scripthash,
                    ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT),
                );
                actual.push((
                    row.row.height(),
                    occurrence.txid,
                    occurrence.position.offset(),
                    occurrence.position.byte_len(),
                    occurrence.flags,
                ));
            }
        }
        actual.sort();
        let mut expected = Vec::new();
        for (height, block) in blocks.iter().take(present).enumerate() {
            let mut flags = crate::types::ScriptHistoryOccurrence::FUNDING;
            if block.txs[0].inputs[0].previous_output != OutPoint::null() {
                flags |= crate::types::ScriptHistoryOccurrence::SPENDING;
            }
            expected.push((
                u32::try_from(height)?,
                *block.txs[0].txid().as_bytes(),
                81,
                u32::try_from(consensus_bytes(block).len() - 81)?,
                flags,
            ));
        }
        expected.sort();
        assert_eq!(
            actual, expected,
            "fixture-derived transaction identities and positions"
        );
        Ok(())
    }

    // PRJ-05
    #[test]
    fn cold_history_skips_filter_probes_even_with_empty_filter_generations()
    -> Result<(), crate::portable::TestError> {
        use crate::segment::tail::FILTER_HEAD_PROBES;

        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (blocks, coins) = frontier_chain(17);
        let history = IndexCapabilities::HISTORICAL;
        for (height, block) in blocks.iter().take(16).enumerate() {
            let tip =
                commit_frontier_block(&mut writer, history, u32::try_from(height)?, block, &coins)?;
            let state = writer.tail_for(Some(tip))?;
            writer.seal_through(state, tip.height, IndexCapabilities::ALL)?;
        }
        drop(writer);
        assert_eq!(sealed_count(&store, IndexCapability::CompactFilters)?, 16);
        FILTER_HEAD_PROBES.with(|count| count.set(0));
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?;
        writer.restore_tail_bounds()?;
        commit_frontier_block(&mut writer, history, 16, &blocks[16], &coins)?;
        assert_eq!(writer.watermarks()?.compact_filters, None);
        assert_eq!(FILTER_HEAD_PROBES.with(core::cell::Cell::get), 0);
        assert_frontier_queries(&writer, &blocks, blocks.len())?;
        Ok(())
    }

    // PRJ-03, PRJ-05
    #[test]
    fn enabling_filters_on_a_warm_history_tail_resumes_the_durable_chain()
    -> Result<(), crate::portable::TestError> {
        use crate::segment::tail::FILTER_HEAD_PROBES;

        let (blocks, coins) = frontier_chain(3);
        for seal in [false, true] {
            let scratch = tempfile::tempdir()?;
            let store = Arc::new(MemoryKvStore::new());
            let mut writer = IndexWriter::open(Arc::clone(&store), 1)?;
            commit_frontier_block(
                &mut writer,
                IndexCapabilities::COMPACT_FILTERS,
                0,
                &blocks[0],
                &coins,
            )?;
            let first = writer
                .snapshot()?
                .compact_filter(0, blocks[0].block_hash().as_bytes())?
                .ok_or("initial filter")?;
            drop(writer);

            FILTER_HEAD_PROBES.with(|count| count.set(0));
            let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
                .with_seal_scratch(scratch.path().to_path_buf());
            writer.restore_tail_bounds()?;
            let history = IndexCapabilities::HISTORICAL;
            let base = commit_frontier_block(&mut writer, history, 0, &blocks[0], &coins)?;
            if seal {
                let state = writer.tail_for(Some(base))?;
                writer.seal_through(state, base.height, history)?;
                assert_eq!(sealed_count(&store, IndexCapability::CompactFilters)?, 1);
            }
            assert_eq!(FILTER_HEAD_PROBES.with(core::cell::Cell::get), 0);

            let both = history.with_compact_filters(true);
            for (height, block) in blocks.iter().enumerate().skip(1) {
                commit_frontier_block(&mut writer, both, u32::try_from(height)?, block, &coins)?;
            }
            assert!(FILTER_HEAD_PROBES.with(core::cell::Cell::get) <= 1 + usize::from(seal));
            let snapshot = writer.snapshot()?;
            let mut previous = first.header;
            assert_eq!(
                snapshot.compact_filter(0, blocks[0].block_hash().as_bytes())?,
                Some(first)
            );
            for (height, block) in blocks.iter().enumerate().skip(1) {
                let filter = snapshot
                    .compact_filter(u32::try_from(height)?, block.block_hash().as_bytes())?
                    .ok_or("resumed filter")?;
                let mut input = [0_u8; 64];
                input[..32].copy_from_slice(&filter.hash);
                input[32..].copy_from_slice(&previous);
                previous = encode::double_sha256(&input).to_le_bytes();
                assert_eq!(filter.header, previous, "seal={seal}, height={height}");
            }
            assert_frontier_queries(&writer, &blocks, blocks.len())?;
        }
        Ok(())
    }

    // PRJ-05, PRJ-06
    #[test]
    fn warm_seals_keep_duplicate_txids_and_posting_slots_without_dictionary_scans()
    -> Result<(), crate::portable::TestError> {
        use crate::segment::tail::{self, DICT_SCANS, ScaledBlockBounds};

        let _scaled = ScaledBlockBounds::install(3, 1);
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (mut blocks, coins) = frontier_chain(6);
        blocks[2].txs = blocks[0].txs.clone();
        let caps = IndexCapabilities::HISTORICAL.with_compact_filters(true);
        for (height, block) in blocks.iter().take(3).enumerate() {
            commit_frontier_block(&mut writer, caps, u32::try_from(height)?, block, &coins)?;
        }
        DICT_SCANS.with(|count| count.set(0));
        for (height, block) in blocks.iter().enumerate().skip(3) {
            commit_frontier_block(&mut writer, caps, u32::try_from(height)?, block, &coins)?;
            let scans = DICT_SCANS.with(|count| count.replace(0));
            let disk = tail::load(store.snapshot()?.as_ref())?;
            DICT_SCANS.with(|count| count.set(0));
            let warm = writer.tail.as_ref().ok_or("missing warm writer")?;
            assert_eq!(warm.txid_to_ordinal, disk.txid_to_ordinal);
            assert_eq!(warm.script_id_map, disk.script_id_map);
            assert_eq!(warm.script_stats, disk.script_stats);
            assert_eq!(warm.posting_slots, disk.posting_slots);
            assert_eq!(warm.next_script_id, disk.next_script_id);
            assert_eq!(warm.next_ordinal, disk.next_ordinal);
            assert_eq!(warm.prev_filter_header, disk.prev_filter_header);
            assert_eq!(warm.next_gen_id, disk.next_gen_id);
            assert_eq!(warm.sealed, disk.sealed);
            assert_eq!(scans, 0, "warm cut at height {height}");
        }
        assert_eq!(sealed_count(&store, IndexCapability::TxLookup)?, 2);
        Ok(())
    }

    // IDX-10, PRJ-05
    #[test]
    fn stale_forward_cannot_seal_a_full_tail() -> Result<(), crate::portable::TestError> {
        let _scaled = crate::segment::tail::ScaledBlockBounds::install(3, 1);
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (blocks, coins) = frontier_chain(4);
        let caps = IndexCapabilities::HISTORICAL;
        for (height, block) in blocks.iter().take(3).enumerate() {
            commit_frontier_block(&mut writer, caps, u32::try_from(height)?, block, &coins)?;
        }
        let (stale, _) = writer.fenced_watermarks()?;
        let mut batch = PreparedBatch::new(PreparedBatchLimits {
            max_rows: usize::MAX,
            max_bytes: usize::MAX,
        });
        let prepared = writer.prepare_block_with_spent_scripts(
            caps,
            3,
            *blocks[3].block_hash().as_bytes(),
            &consensus_bytes(&blocks[3]),
            &PriorFrontierCoins {
                coins: &coins,
                height: 3,
            },
        )?;
        assert!(batch.try_push(prepared).is_ok());
        writer.commit_consumer_cursor(stale, b"fresh")?;
        assert!(matches!(
            writer.commit_forward_with_cursor(stale, batch, ConsumerCursorUpdate::Keep),
            Err(IndexError::StaleIndexState)
        ));
        assert_eq!(sealed_count(&store, IndexCapability::TxLookup)?, 0);
        assert_frontier_queries(&writer, &blocks, 3)?;
        Ok(())
    }

    // PRJ-05, PRJ-09, REO-04
    #[test]
    fn small_seals_coalesce_without_reordering_history_or_mutating_snapshots()
    -> Result<(), crate::portable::TestError> {
        let _scaled = crate::segment::tail::ScaledBlockBounds::install(3, 1);
        let scratch = tempfile::tempdir()?;
        let data = tempfile::tempdir()?;
        let store = Arc::new(RocksDbStore::open(data.path())?);
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (blocks, coins) = frontier_chain(36);
        let witnesses = frontier_identities(&blocks)?;
        let caps = IndexCapabilities::ALL;
        for (height, block) in blocks.iter().take(33).enumerate() {
            commit_frontier_block(&mut writer, caps, u32::try_from(height)?, block, &coins)?;
        }
        let reader = IndexWriter::open(Arc::clone(&store), 1)?;
        let prior = reader.snapshot()?;
        let filter_hash = blocks[30].block_hash();
        let old_filter = prior
            .compact_filter(30, filter_hash.as_bytes())?
            .ok_or("prior filter")?;
        for (height, block) in blocks.iter().enumerate().skip(33) {
            commit_frontier_block(&mut writer, caps, u32::try_from(height)?, block, &coins)?;
        }
        assert_frontier_queries(&writer, &blocks, blocks.len())?;
        let page = writer.snapshot()?.funding_rows_from(
            ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT),
            32,
            PrefixScanLimit {
                max_rows: 3,
                ..FRONTIER_LIMIT
            },
        )?;
        let heights: Vec<_> = page.rows.iter().map(|row| row.row.height()).collect();
        assert_eq!(heights, [32, 31, 30]);
        let records = crate::segment::sealed_generations(
            store.snapshot()?.as_ref(),
            IndexCapability::TxLookup,
        )?;
        assert_eq!(records.len(), 2, "the first sixteen cuts form one segment");
        assert_eq!(records[0].coverage.first_height, 0);
        assert_eq!(records[0].coverage.last_height, 31);
        assert_eq!(records[1].coverage.first_height, 32);
        assert_eq!(records[1].coverage.last_height, 33);
        let merged_id = records[0].gen_id;
        let postings = store
            .iter_prefix(ColumnFamily::ScriptPost, &merged_id.to_be_bytes())?
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(
            postings.len(),
            1,
            "shared script is repacked across all cuts"
        );
        let stats = store
            .get(
                ColumnFamily::ScriptStats,
                &crate::segment::format::encode_script_stats_key(merged_id, 0),
            )?
            .ok_or("merged stats")?;
        let stats =
            crate::segment::format::decode_script_stats_value(&stats).ok_or("decoded stats")?;
        assert_eq!((stats.funded_count, stats.spent_count), (32, 30));
        let filter = writer
            .snapshot()?
            .compact_filter(30, filter_hash.as_bytes())?
            .ok_or("merged filter")?;
        assert_eq!(filter.header, old_filter.header);
        for height in (33..=35).rev() {
            let (fence, _) = writer.fenced_watermarks()?;
            writer.commit_rollback_one_for_with_cursor_with_spent_scripts_and_identities(
                fence.for_rollback(33),
                caps,
                fixture_mark(&blocks, height)?,
                &consensus_bytes(&blocks[height]),
                ConsumerCursorUpdate::Keep,
                &PriorFrontierCoins {
                    coins: &coins,
                    height,
                },
                &witnesses,
            )?;
        }
        assert_eq!(writer.watermarks()?.script_live, fixture_mark(&blocks, 33)?);
        assert_eq!(writer.watermarks()?.tx_lookup, fixture_mark(&blocks, 32)?);
        assert_frontier_queries(&writer, &blocks, 32)?;
        let (fence, _) = writer.fenced_watermarks()?;
        writer.commit_rollback_one_for_with_cursor_with_spent_scripts_and_identities(
            fence.for_rollback(31),
            IndexCapabilities::HISTORICAL.with_compact_filters(true),
            fixture_mark(&blocks, 31)?,
            &consensus_bytes(&blocks[31]),
            ConsumerCursorUpdate::Keep,
            &PriorFrontierCoins {
                coins: &coins,
                height: 31,
            },
            &witnesses,
        )?;
        assert_eq!(writer.watermarks()?.tx_lookup, None);
        assert_eq!(writer.watermarks()?.script_history, None);
        assert_eq!(writer.watermarks()?.compact_filters, None);
        assert!(
            store
                .iter_prefix(ColumnFamily::TxDir, &merged_id.to_be_bytes())?
                .next()
                .is_none()
        );
        let old = prior.transaction_rows(&blocks[0].txs[0].txid(), FRONTIER_LIMIT)?;
        assert_eq!(old.rows.len(), 1);
        assert!(
            prior
                .transaction_rows(&blocks[33].txs[0].txid(), FRONTIER_LIMIT)?
                .rows
                .is_empty()
        );
        Ok(())
    }

    // IDX-10, REO-04
    #[test]
    fn interrupted_coalescing_retains_old_generations_and_reclaims_staging()
    -> Result<(), crate::portable::TestError> {
        use crate::segment::{RetireFault, arm_retire_fault};

        let _scaled = crate::segment::tail::ScaledBlockBounds::install(3, 1);
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (blocks, coins) = frontier_chain(34);
        let caps = IndexCapabilities::HISTORICAL;
        for (height, block) in blocks.iter().take(33).enumerate() {
            commit_frontier_block(&mut writer, caps, u32::try_from(height)?, block, &coins)?;
        }
        arm_retire_fault(Some(RetireFault::AfterClear));
        let result = commit_frontier_block(&mut writer, caps, 33, &blocks[33], &coins);
        arm_retire_fault(None);
        assert!(result.is_err());
        assert_eq!(sealed_count(&store, IndexCapability::TxLookup)?, 16);
        assert_eq!(writer.watermark()?, fixture_mark(&blocks, 33)?);
        let pending = crate::segment::tail::next_gen_id(store.snapshot()?.as_ref())?;
        for family in [
            ColumnFamily::TxDir,
            ColumnFamily::ScriptDict,
            ColumnFamily::ScriptPost,
            ColumnFamily::ScriptStats,
            ColumnFamily::SpendDir,
        ] {
            assert!(prefix_rows(&store, family, &pending.to_be_bytes())?.is_empty());
        }
        let reopened = IndexWriter::open(store, 2)?;
        assert_frontier_queries(&reopened, &blocks, 33)?;
        Ok(())
    }

    struct AmbiguousPublicationStore {
        inner: RocksDbStore,
        slot: parking_lot::Mutex<AmbiguousPublicationSlot>,
    }

    const COALESCE_SOURCES: usize = 16;

    #[derive(Default)]
    struct AmbiguousPublicationSlot {
        fault: Option<PersistFault>,
        ownership: Option<CoalesceOwnership>,
    }

    impl KvStore for AmbiguousPublicationStore {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.get(cf, key)
        }

        fn iter_prefix<'a>(
            &'a self,
            cf: ColumnFamily,
            prefix: &[u8],
        ) -> Result<bitcoin_rs_storage::KvIter<'a>, StorageError> {
            self.inner.iter_prefix(cf, prefix)
        }

        fn scan_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            limit: PrefixScanLimit,
        ) -> Result<bitcoin_rs_storage::PrefixScan, StorageError> {
            self.inner
                .scan_prefix_from_bounded(cf, prefix, start, limit)
        }

        fn new_batch(&self) -> bitcoin_rs_storage::BufferedWriteBatch {
            self.inner.new_batch()
        }

        fn write(&self, batch: bitcoin_rs_storage::BufferedWriteBatch) -> Result<(), StorageError> {
            self.inner.write(batch)
        }

        fn write_durable(
            &self,
            batch: bitcoin_rs_storage::BufferedWriteBatch,
        ) -> Result<(), StorageError> {
            self.inner.write_durable(batch)
        }

        fn write_durable_if(
            &self,
            conditions: &[bitcoin_rs_storage::WriteCondition<'_>],
            batch: bitcoin_rs_storage::BufferedWriteBatch,
        ) -> Result<bool, StorageError> {
            let Some(fault) = self.slot.lock().fault else {
                return self.inner.write_durable_if(conditions, batch);
            };
            let ops = batch.into_ops();
            let mut publication = false;
            let mut replacement = None;
            for op in &ops {
                match op {
                    bitcoin_rs_storage::BatchOp::Put {
                        cf: ColumnFamily::IdxMeta,
                        key,
                        value,
                    } => {
                        if key.starts_with(b"retire/") {
                            publication = true;
                        }
                        if key.as_slice() == crate::segment::SEAL_NEXT_GEN_KEY {
                            replacement = <[u8; 8]>::try_from(value.as_ref())
                                .ok()
                                .and_then(|bytes| u64::from_le_bytes(bytes).checked_sub(1));
                        }
                    }
                    bitcoin_rs_storage::BatchOp::Delete {
                        cf: ColumnFamily::IdxMeta,
                        key,
                    } if key.starts_with(b"retire/") => {
                        publication = true;
                    }
                    _ => {}
                }
            }
            let mut rebuilt = bitcoin_rs_storage::BufferedWriteBatch::default();
            for op in ops {
                match op {
                    bitcoin_rs_storage::BatchOp::Put { cf, key, value } => {
                        rebuilt.put_value(cf, &key, value);
                    }
                    bitcoin_rs_storage::BatchOp::Delete { cf, key } => {
                        rebuilt.delete(cf, &key);
                    }
                    bitcoin_rs_storage::BatchOp::DeleteRange { cf, start, end } => {
                        rebuilt.delete_range(cf, &start, &end);
                    }
                }
            }
            if publication {
                let ownership =
                    CoalesceOwnership::capture(self.inner.snapshot()?.as_ref(), fault, replacement)
                        .map_err(|error| StorageError::Backend(error.to_string()))?;
                let mut slot = self.slot.lock();
                slot.fault = None;
                slot.ownership = Some(ownership);
                drop(slot);
                self.inner.arm_persist_fault(fault);
            }
            self.inner.write_durable_if(conditions, rebuilt)
        }

        fn flush(&self) -> Result<(), StorageError> {
            self.inner.flush()
        }

        fn snapshot(&self) -> Result<Box<dyn bitcoin_rs_storage::KvSnapshot + '_>, StorageError> {
            self.inner.snapshot()
        }

        fn multi_get(
            &self,
            cf: ColumnFamily,
            keys: &[&[u8]],
        ) -> Result<Vec<Option<bitcoin_rs_storage::Bytes>>, StorageError> {
            self.inner.multi_get(cf, keys)
        }

        fn ingest_sorted(
            &self,
            cf: ColumnFamily,
            rows: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
            scratch: &std::path::Path,
        ) -> Result<u64, StorageError> {
            self.inner.ingest_sorted(cf, rows, scratch)
        }

        fn delete_range(
            &self,
            cf: ColumnFamily,
            start: &[u8],
            end: &[u8],
        ) -> Result<(), StorageError> {
            self.inner.delete_range(cf, start, end)
        }

        fn checkpoint(&self, dir: &std::path::Path) -> Result<(), StorageError> {
            self.inner.checkpoint(dir)
        }

        fn engine_cache_bytes(&self) -> u64 {
            self.inner.engine_cache_bytes()
        }

        fn arm_persist_fault(&self, fault: PersistFault) {
            self.inner.arm_persist_fault(fault);
        }
    }

    type SpendRow = (u32, Vec<(u32, u32)>);

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct FrontierOracle {
        history: Vec<(u32, [u8; 32], u32, u32, u8)>,
        spends: Vec<Vec<SpendRow>>,
        filters: Vec<Option<crate::BasicFilter>>,
    }

    fn frontier_oracle(
        snapshot: &dyn crate::TxIndexSnapshot,
        blocks: &[Block],
    ) -> Result<FrontierOracle, crate::portable::TestError> {
        let history_page = snapshot.funding_rows(
            ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT),
            FRONTIER_LIMIT,
        )?;
        assert!(history_page.complete);
        let mut history = Vec::new();
        for row in &history_page.rows {
            for occurrence in crate::types::ScriptHistoryOccurrence::decode_all(&row.value)
                .ok_or("fixture script occurrences decode")?
            {
                history.push((
                    row.row.height(),
                    occurrence.txid,
                    occurrence.position.offset(),
                    occurrence.position.byte_len(),
                    occurrence.flags,
                ));
            }
        }
        history.sort_unstable();
        let mut spends = Vec::new();
        for block in blocks {
            let outpoint = OutPoint::new(block.txs[0].txid(), 0);
            let answer = snapshot.spending_rows(&outpoint, FRONTIER_LIMIT)?;
            assert!(answer.complete);
            let mut rows = Vec::new();
            for row in &answer.rows {
                let positions = crate::types::TxPositionValue::decode(&row.value)
                    .ok_or("spender positions must decode")?;
                rows.push((
                    row.row.height(),
                    positions
                        .iter()
                        .map(|position| (position.offset(), position.byte_len()))
                        .collect(),
                ));
            }
            spends.push(rows);
        }
        let mut filters = Vec::new();
        for (height, block) in blocks.iter().enumerate() {
            filters.push(
                snapshot.compact_filter(u32::try_from(height)?, block.block_hash().as_bytes())?,
            );
        }
        Ok(FrontierOracle {
            history,
            spends,
            filters,
        })
    }

    fn sealed_sequence<S: KvStore>(
        store: &S,
    ) -> Result<Vec<SealedGen>, crate::portable::TestError> {
        let snapshot = store.snapshot()?;
        Ok(crate::segment::sealed_generations(
            snapshot.as_ref(),
            IndexCapability::TxLookup,
        )?)
    }

    const COALESCE_FAMILIES: [ColumnFamily; 6] = [
        ColumnFamily::TxDir,
        ColumnFamily::ScriptDict,
        ColumnFamily::ScriptPost,
        ColumnFamily::SpendDir,
        ColumnFamily::ScriptStats,
        ColumnFamily::Filters,
    ];

    fn generation_rows(
        snapshot: &dyn bitcoin_rs_storage::KvSnapshot,
        gen_id: u64,
    ) -> Result<Vec<StoredRow>, StorageError> {
        let mut rows = Vec::new();
        for family in COALESCE_FAMILIES {
            for entry in snapshot.iter_prefix(family, &gen_id.to_be_bytes())? {
                let (key, value) = entry?;
                rows.push(StoredRow { family, key, value });
            }
        }
        Ok(rows)
    }

    struct CoalesceOwnership {
        sealed: Vec<SealedGen>,
        rows: Vec<(u64, Vec<StoredRow>)>,
        tail_height: u32,
        next_gen_id: u64,
    }

    impl CoalesceOwnership {
        fn capture(
            snapshot: &dyn bitcoin_rs_storage::KvSnapshot,
            fault: PersistFault,
            replacement: Option<u64>,
        ) -> Result<Self, IndexError> {
            let state = crate::segment::tail::load_without_filter_head(snapshot)?;
            let sources = &state.sealed;
            assert_eq!(sources.len(), COALESCE_SOURCES);
            for pair in sources.windows(2) {
                assert_eq!(
                    pair[0].coverage.last_height + 1,
                    pair[1].coverage.first_height
                );
            }
            let first = sources[0].coverage.first_height;
            let last = sources[COALESCE_SOURCES - 1];
            let tail_height = last.coverage.last_height + 1;
            assert_eq!(state.first_height(), Some(tail_height));
            assert_eq!(state.tail_blocks(), 1);
            let candidate = state.next_gen_id;
            assert_eq!(replacement, Some(candidate));
            let persisted = fault == PersistFault::FailSync;
            let mut rows = Vec::with_capacity(COALESCE_SOURCES + 1);
            for source in sources {
                let original = generation_rows(snapshot, source.gen_id)?;
                assert!(original.iter().any(|row| row.family == ColumnFamily::TxDir));
                rows.push((source.gen_id, if persisted { Vec::new() } else { original }));
            }
            let staged = generation_rows(snapshot, candidate)?;
            for family in COALESCE_FAMILIES {
                assert!(staged.iter().any(|row| row.family == family), "{family:?}");
            }
            rows.push((candidate, if persisted { staged } else { Vec::new() }));
            let sealed = if persisted {
                vec![SealedGen {
                    gen_id: candidate,
                    coverage: Coverage::new(
                        first,
                        last.coverage.last_height,
                        last.coverage.last_hash,
                    ),
                    next_ordinal: last.next_ordinal,
                }]
            } else {
                assert_eq!(fault, PersistFault::FailApply);
                state.sealed
            };
            Ok(Self {
                sealed,
                rows,
                tail_height,
                next_gen_id: candidate + u64::from(persisted),
            })
        }

        fn assert_durable<S: KvStore>(
            &self,
            writer: &IndexWriter<S>,
            blocks: &[Block],
            prior: &FrontierOracle,
        ) -> Result<(), crate::portable::TestError> {
            let snapshot = writer.indexer.store.snapshot()?;
            for cap in IndexCapabilities::ALL
                .without(IndexCapability::ScriptLive)
                .iter()
            {
                assert_eq!(
                    crate::segment::sealed_generations(snapshot.as_ref(), cap)?,
                    self.sealed,
                    "{cap:?} must publish exactly the surviving generations"
                );
            }
            let state = crate::segment::tail::load_without_filter_head(snapshot.as_ref())?;
            assert_eq!(state.next_gen_id, self.next_gen_id);
            assert_eq!(state.first_height(), Some(self.tail_height));
            assert_eq!(state.tail_blocks(), 1);
            for (id, rows) in &self.rows {
                assert_eq!(
                    &generation_rows(snapshot.as_ref(), *id)?,
                    rows,
                    "generation {id}"
                );
            }
            let present = usize::try_from(self.tail_height)? + 1;
            let tip = fixture_mark(blocks, present)?;
            let marks = writer.watermarks()?;
            assert_eq!(marks.tx_lookup, tip);
            assert_eq!(marks.script_history, tip);
            assert_eq!(marks.compact_filters, tip);
            assert_eq!(marks.script_live, tip);
            assert_eq!(
                &frontier_oracle(writer.snapshot()?.as_ref(), blocks)?,
                prior
            );
            assert_frontier_queries(writer, blocks, present)
        }
    }

    // IDX-10, PRJ-05, REO-04
    #[test]
    fn ambiguous_coalesce_publication_recovers_from_durable_ownership()
    -> Result<(), crate::portable::TestError> {
        let _scaled = crate::segment::tail::ScaledBlockBounds::install(3, 1);
        let (blocks, coins) = frontier_chain(36);
        let caps = IndexCapabilities::ALL;

        let control_dir = tempfile::tempdir()?;
        let control_scratch = tempfile::tempdir()?;
        let control_store = Arc::new(RocksDbStore::open(control_dir.path())?);
        let mut control_writer = IndexWriter::open(Arc::clone(&control_store), 1)?
            .with_seal_scratch(control_scratch.path().to_path_buf());
        for (height, block) in blocks.iter().enumerate() {
            commit_frontier_block(
                &mut control_writer,
                caps,
                u32::try_from(height)?,
                block,
                &coins,
            )?;
        }
        let control_oracle = frontier_oracle(control_writer.snapshot()?.as_ref(), &blocks)?;
        drop(control_writer);
        drop(control_store);

        for fault in [PersistFault::FailApply, PersistFault::FailSync] {
            let data = tempfile::tempdir()?;
            let scratch = tempfile::tempdir()?;
            let store = Arc::new(AmbiguousPublicationStore {
                inner: RocksDbStore::open(data.path())?,
                slot: parking_lot::Mutex::new(AmbiguousPublicationSlot::default()),
            });
            let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
                .with_seal_scratch(scratch.path().to_path_buf());
            let reader = crate::Indexer::new(Arc::clone(&store));
            let mut trigger = None;
            for (height, block) in blocks.iter().enumerate() {
                let sealed = sealed_sequence(store.as_ref())?;
                let prior = if sealed.len() + 1 == COALESCE_SOURCES {
                    store.slot.lock().fault = Some(fault);
                    let snapshot = reader.snapshot()?;
                    let answers = frontier_oracle(snapshot.as_ref(), &blocks)?;
                    Some((snapshot, answers))
                } else {
                    None
                };
                let committed =
                    commit_frontier_block(&mut writer, caps, u32::try_from(height)?, block, &coins);
                if let Err(error) = committed {
                    assert!(
                        matches!(
                            error,
                            crate::portable::TestError::Index(IndexError::Storage(
                                StorageError::Io(_)
                            ))
                        ),
                        "publication fault must surface as a storage error: {error:?}"
                    );
                    let (snapshot, answers) = prior.ok_or("expected the final warm seal")?;
                    assert_eq!(frontier_oracle(snapshot.as_ref(), &blocks)?, answers);
                    trigger = Some((height, answers));
                    break;
                }
            }
            let (trigger_height, pre_oracle) =
                trigger.ok_or("coalesce publication fault must fire within the fixture")?;
            let ownership = store
                .slot
                .lock()
                .ownership
                .take()
                .ok_or("the final publication batch must be intercepted")?;
            assert_eq!(usize::try_from(ownership.tail_height)? + 1, trigger_height);
            ownership.assert_durable(&writer, &blocks, &pre_oracle)?;
            drop(reader);
            drop(writer);
            drop(store);

            for generation in [2_u64, 3] {
                let reopened_store = Arc::new(RocksDbStore::open(data.path())?);
                let mut reopened = IndexWriter::open(Arc::clone(&reopened_store), generation)?
                    .with_seal_scratch(scratch.path().to_path_buf());
                ownership.assert_durable(&reopened, &blocks, &pre_oracle)?;
                if generation == 3 {
                    for (height, block) in blocks.iter().enumerate().skip(trigger_height) {
                        commit_frontier_block(
                            &mut reopened,
                            caps,
                            u32::try_from(height)?,
                            block,
                            &coins,
                        )?;
                    }
                    assert_eq!(
                        frontier_oracle(reopened.snapshot()?.as_ref(), &blocks)?,
                        control_oracle,
                        "finishing the chain must match the clean build"
                    );
                    assert_frontier_queries(&reopened, &blocks, blocks.len())?;
                }
            }
        }
        Ok(())
    }

    fn fixture_mark(
        blocks: &[Block],
        count: usize,
    ) -> Result<Option<IndexWatermark>, std::num::TryFromIntError> {
        count
            .checked_sub(1)
            .map(|height| frontier_mark(blocks, height))
            .transpose()
    }

    fn frontier_identities(
        blocks: &[Block],
    ) -> Result<crate::writer::RollbackIdentities, std::num::TryFromIntError> {
        blocks
            .iter()
            .enumerate()
            .map(|(height, block)| Ok((u32::try_from(height)?, *block.block_hash().as_bytes())))
            .collect()
    }

    #[derive(Clone, Copy, Debug)]
    enum IndexStep {
        Live,
        History,
        FailHistory,
        Seal,
        Rollback,
        Reopen,
    }

    fn open_split_horizon_writer(
        dir: &std::path::Path,
        scratch: &std::path::Path,
        generation: u64,
    ) -> Result<IndexWriter<RocksDbStore>, crate::portable::TestError> {
        let store = Arc::new(RocksDbStore::open_with_cache(dir, 8 << 20)?);
        let mut writer =
            IndexWriter::open(store, generation)?.with_seal_scratch(scratch.to_path_buf());
        writer.restore_tail_bounds()?;
        Ok(writer)
    }

    fn split_horizon_rollback_target(
        steps: &[IndexStep],
        start: usize,
        mut history: usize,
        sealed: &[usize],
    ) -> usize {
        let mut seals = sealed.to_vec();
        let mut target = history;
        for step in &steps[start..] {
            match step {
                IndexStep::History => break,
                IndexStep::Rollback if history > 0 => {
                    if seals.last() == Some(&history) {
                        seals.pop();
                        history = seals.last().copied().unwrap_or(0);
                    } else {
                        history -= 1;
                    }
                    target = target.min(history);
                }
                IndexStep::Seal if history > seals.last().copied().unwrap_or(0) => {
                    seals.push(history);
                }
                _ => {}
            }
        }
        target
    }

    fn run_split_horizon(
        seal_blocks: usize,
        tail_blocks: usize,
        extra: &[IndexStep],
    ) -> Result<(), crate::portable::TestError> {
        use IndexStep::{FailHistory, History, Live, Reopen, Rollback, Seal};
        use std::iter::repeat_n;

        let historical = IndexCapabilities::HISTORICAL.with_compact_filters(true);
        let count = seal_blocks + tail_blocks + extra.len() + 2;
        let (blocks, coins) = frontier_chain(u32::try_from(count)?);
        let witnesses = frontier_identities(&blocks)?;
        let dir = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let open = |generation| open_split_horizon_writer(dir.path(), scratch.path(), generation);
        let mut generation = 1;
        let mut writer = open(generation)?;
        assert_durable_split_horizon(&writer, &blocks, None, None)?;
        let mut live = seal_blocks + 1;
        let seed = fixture_mark(&blocks, live)?.ok_or("missing snapshot anchor")?;
        let coin = crate::ScriptLiveCoin::new(
            ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT),
            5_000,
            seed.height,
            false,
        );
        writer.seed_script_live([(OutPoint::new(coins.0[live - 1], 0), coin)], seed)?;
        assert_durable_split_horizon(&writer, &blocks, None, live.checked_sub(1))?;
        let mut steps = vec![Live, History];
        steps.extend(repeat_n(Live, tail_blocks));
        steps.extend(repeat_n(History, seal_blocks - 1));
        steps.extend([Seal, FailHistory, Reopen]);
        steps.extend(repeat_n(History, tail_blocks));
        steps.extend(repeat_n(Rollback, tail_blocks + 1));
        steps.extend(extra);
        let mut history = 0;
        let mut seals = Vec::new();
        for (step_index, step) in steps.iter().copied().enumerate() {
            match step {
                Live | History | FailHistory => {
                    let (capabilities, cursor) = if matches!(step, Live) {
                        (IndexCapabilities::SCRIPT_LIVE, &mut live)
                    } else {
                        (historical, &mut history)
                    };
                    if matches!(step, FailHistory) {
                        writer
                            .indexer
                            .store
                            .arm_persist_fault(PersistFault::FailApply);
                    }
                    let result = commit_frontier_block(
                        &mut writer,
                        capabilities,
                        u32::try_from(*cursor)?,
                        &blocks[*cursor],
                        &coins,
                    );
                    if matches!(step, FailHistory) {
                        assert!(
                            matches!(
                                result,
                                Err(crate::portable::TestError::Index(IndexError::Storage(
                                    StorageError::Io(_)
                                )))
                            ),
                            "{result:?}"
                        );
                    } else {
                        result?;
                        *cursor += 1;
                    }
                }
                Seal if history > seals.last().copied().unwrap_or(0) => {
                    let mark = writer.watermarks()?.tx_lookup;
                    let tail = writer.tail_for(mark)?;
                    writer.seal_through(tail, u32::try_from(history - 1)?, historical)?;
                    seals.push(history);
                }
                Rollback if history > 0 => {
                    let i = history - 1;
                    let prev = fixture_mark(&blocks, i)?;
                    let (fence, _) = writer.fenced_watermarks()?;
                    let first_disconnected = u32::try_from(split_horizon_rollback_target(
                        &steps, step_index, history, &seals,
                    ))?;
                    writer.commit_rollback_one_for_with_cursor_with_spent_scripts_and_identities(
                        fence.for_rollback(first_disconnected),
                        historical,
                        prev,
                        &consensus_bytes(&blocks[i]),
                        ConsumerCursorUpdate::Keep,
                        &PriorFrontierCoins {
                            coins: &coins,
                            height: i,
                        },
                        &witnesses,
                    )?;
                    if seals.last() == Some(&history) {
                        seals.pop();
                        history = seals.last().copied().unwrap_or(0);
                    } else {
                        history -= 1;
                    }
                }
                Seal | Rollback => {}
                Reopen => {
                    drop(writer);
                    generation += 1;
                    writer = open(generation)?;
                }
            }
            assert_durable_split_horizon(
                &writer,
                &blocks,
                history.checked_sub(1),
                live.checked_sub(1),
            )?;
        }
        for (caps, cursor) in [
            (historical, history),
            (IndexCapabilities::SCRIPT_LIVE, live),
        ] {
            for (i, block) in blocks.iter().enumerate().skip(cursor) {
                commit_frontier_block(&mut writer, caps, u32::try_from(i)?, block, &coins)?;
            }
        }
        drop(writer);
        assert_durable_split_horizon(
            &open(generation + 1)?,
            &blocks,
            count.checked_sub(1),
            count.checked_sub(1),
        )
    }

    fn split_horizon_proptest_config(default_cases: u32) -> proptest::test_runner::Config {
        proptest::test_runner::Config {
            cases: std::env::var("PROPTEST_CASES")
                .ok()
                .and_then(|cases| cases.parse().ok())
                .unwrap_or(default_cases),
            failure_persistence: Some(Box::new(
                proptest::test_runner::FileFailurePersistence::Direct(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../testdata/projection/regressions/split_horizon_writer.txt"
                )),
            )),
            ..proptest::test_runner::Config::default()
        }
    }

    proptest::proptest! {
        #![proptest_config(split_horizon_proptest_config(8))]
        // IDX-05, IDX-06, PRJ-05
        #[test]
        fn split_horizon_history_recovers_across_seal_fault_and_reopen(
            seal_blocks in 2usize..=4,
            tail_blocks in 1usize..=3,
            extra in proptest::collection::vec(proptest::sample::select(vec![
                IndexStep::Live, IndexStep::History, IndexStep::FailHistory,
                IndexStep::Seal, IndexStep::Rollback, IndexStep::Reopen,
            ]), 4..=12),
        ) {
            run_split_horizon(seal_blocks, tail_blocks, &extra)
                .map_err(|error| proptest::test_runner::TestCaseError::fail(error.to_string()))?;
        }
    }

    fn frontier_mark(
        blocks: &[Block],
        height: usize,
    ) -> Result<IndexWatermark, std::num::TryFromIntError> {
        Ok(IndexWatermark {
            height: u32::try_from(height)?,
            hash: *blocks[height].block_hash().as_bytes(),
        })
    }

    fn assert_durable_split_horizon(
        writer: &IndexWriter<RocksDbStore>,
        blocks: &[Block],
        historical_tip: Option<usize>,
        live_tip: Option<usize>,
    ) -> Result<(), crate::portable::TestError> {
        let marks = writer.watermarks()?;
        let history = historical_tip
            .map(|height| frontier_mark(blocks, height))
            .transpose()?;
        assert_eq!(marks.tx_lookup, history);
        assert_eq!(marks.script_history, history);
        assert_eq!(marks.compact_filters, history);
        assert_eq!(
            marks.script_live,
            live_tip
                .map(|height| frontier_mark(blocks, height))
                .transpose()?
        );

        let present = historical_tip.map_or(0, |height| height + 1);
        assert_frontier_queries(writer, blocks, present)?;
        let snapshot = writer.snapshot()?;
        let script = ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT);
        let live = snapshot.live_rows(script, FRONTIER_LIMIT)?;
        assert!(live.complete);
        match marks.script_live {
            None | Some(IndexWatermark { height: 0, .. }) => assert!(live.rows.is_empty()),
            Some(mark) => {
                let block = &blocks[usize::try_from(mark.height)?];
                let outpoint = OutPoint::new(block.txs[0].txid(), 0);
                assert_eq!(live.rows, [crate::ScriptLiveRow::new(script, &outpoint)]);
            }
        }
        for (index, block) in blocks.iter().enumerate() {
            let height = u32::try_from(index)?;
            assert_eq!(
                snapshot
                    .compact_filter(height, block.block_hash().as_bytes())?
                    .is_some(),
                index < present,
                "filter coverage at height {height}"
            );
            if index >= present {
                assert!(
                    writer
                        .indexer
                        .store
                        .get(
                            ColumnFamily::IdxMeta,
                            &crate::segment::tail::log_key(height),
                        )?
                        .is_none(),
                    "height {height} outside history must not own a historical undo log"
                );
            }
        }
        Ok(())
    }

    // IDX-05, IDX-06, PRJ-05, REO-04, REO-05
    #[test]
    fn rocksdb_split_horizon_keeps_seeded_live_rows_through_historical_retry_and_retirement()
    -> Result<(), crate::portable::TestError> {
        let dir = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let (blocks, coins) = frontier_chain(7);
        let witnesses = frontier_identities(&blocks)?;
        let historical = IndexCapabilities::HISTORICAL.with_compact_filters(true);
        let open = |generation| open_split_horizon_writer(dir.path(), scratch.path(), generation);
        let commit = |writer: &mut IndexWriter<RocksDbStore>, caps, height: usize| {
            commit_frontier_block(
                writer,
                caps,
                u32::try_from(height)?,
                &blocks[height],
                &coins,
            )
        };

        let mut writer = open(1)?;
        assert_durable_split_horizon(&writer, &blocks, None, None)?;

        let seed = frontier_mark(&blocks, 5)?;
        let outpoint = OutPoint::new(coins.0[5], 0);
        let coin = crate::ScriptLiveCoin::new(
            ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT),
            5_000,
            seed.height,
            false,
        );
        writer.seed_script_live([(outpoint, coin)], seed)?;
        assert_durable_split_horizon(&writer, &blocks, None, Some(5))?;
        commit(&mut writer, IndexCapabilities::SCRIPT_LIVE, 6)?;
        assert_durable_split_horizon(&writer, &blocks, None, Some(6))?;

        for base in [0, 2] {
            commit(&mut writer, historical, base)?;
            let tip = commit(&mut writer, historical, base + 1)?;
            let tail = writer.tail_for(Some(tip))?;
            writer.seal_through(tail, tip.height, historical)?;
            assert_durable_split_horizon(&writer, &blocks, Some(base + 1), Some(6))?;
        }

        writer
            .indexer
            .store
            .arm_persist_fault(PersistFault::FailApply);
        let failed = commit(&mut writer, historical, 4);
        assert!(
            matches!(
                failed,
                Err(crate::portable::TestError::Index(IndexError::Storage(
                    StorageError::Io(_)
                )))
            ),
            "{failed:?}"
        );
        assert_durable_split_horizon(&writer, &blocks, Some(3), Some(6))?;
        drop(writer);
        let mut writer = open(2)?;
        assert_durable_split_horizon(&writer, &blocks, Some(3), Some(6))?;
        commit(&mut writer, historical, 4)?;
        assert_durable_split_horizon(&writer, &blocks, Some(4), Some(6))?;

        for (height, remaining) in [(4_usize, Some(3)), (3, Some(1)), (1, None)] {
            let (fence, _) = writer.fenced_watermarks()?;
            writer.commit_rollback_one_for_with_cursor_with_spent_scripts_and_identities(
                fence.for_rollback(1),
                historical,
                Some(frontier_mark(&blocks, height - 1)?),
                &consensus_bytes(&blocks[height]),
                ConsumerCursorUpdate::Keep,
                &PriorFrontierCoins {
                    coins: &coins,
                    height,
                },
                &witnesses,
            )?;
            assert_durable_split_horizon(&writer, &blocks, remaining, Some(6))?;
        }

        drop(writer);
        let mut writer = open(3)?;
        assert_durable_split_horizon(&writer, &blocks, None, Some(6))?;
        for height in 0..blocks.len() {
            commit(&mut writer, historical, height)?;
        }
        drop(writer);
        let writer = open(4)?;
        assert_durable_split_horizon(&writer, &blocks, Some(6), Some(6))?;
        writer.reset_capabilities(IndexCapabilities::SCRIPT_LIVE)?;
        assert_durable_split_horizon(&writer, &blocks, Some(6), None)
    }

    // REO-02, REO-04, REO-05
    #[test]
    fn sealed_history_rollback_rewinds_every_script_live_block()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (blocks, coins) = frontier_chain(3);
        let mut marks = Vec::new();
        for (height, block) in blocks.iter().enumerate() {
            marks.push(commit_frontier_block(
                &mut writer,
                IndexCapabilities::TX_AND_SCRIPTS,
                u32::try_from(height)?,
                block,
                &coins,
            )?);
        }
        assert_frontier_queries(&writer, &blocks, 3)?;
        let state = writer.tail_for(Some(marks[2]))?;
        writer.seal_through(state, 2, IndexCapabilities::HISTORICAL)?;
        writer.tail = None;
        assert_eq!(sealed_count(&store, IndexCapability::ScriptHistory)?, 1);
        for height in (0..3).rev() {
            let before = writer.snapshot()?.live_rows(
                ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT),
                FRONTIER_LIMIT,
            )?;
            assert!(before.complete);
            assert_eq!(
                before.rows.len(),
                usize::from(height > 0),
                "only the current non-genesis fixture output is live"
            );
            if height > 0 {
                assert_eq!(
                    before.rows[0].as_bytes(),
                    crate::ScriptLiveRow::new(
                        ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT),
                        &OutPoint::new(coins.0[height], 0),
                    )
                    .as_bytes(),
                );
                let encoded = store
                    .get(ColumnFamily::ScriptLive, before.rows[0].as_bytes())?
                    .ok_or("queried fixture coin must be stored")?;
                let coin = crate::ScriptLiveCoin::decode_value(&encoded)?;
                assert_eq!(coin.value, 5_000);
                assert_eq!(coin.height, u32::try_from(height)?);
                assert_eq!(coin.coinbase, height == 1);
            }
            let prev = height.checked_sub(1).map(|index| marks[index]);
            let (fence, _) = writer.fenced_watermarks()?;
            writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
                fence,
                if height == 2 {
                    IndexCapabilities::TX_AND_SCRIPTS
                } else {
                    IndexCapabilities::SCRIPT_LIVE
                },
                prev,
                &consensus_bytes(&blocks[height]),
                ConsumerCursorUpdate::Keep,
                &PriorFrontierCoins {
                    coins: &coins,
                    height,
                },
            )?;
            assert_eq!(
                writer.watermarks()?.script_live,
                prev,
                "live frontier moves one actual block even when history retires as a group",
            );
            assert_eq!(writer.watermarks()?.script_history, None);
            assert_eq!(writer.watermarks()?.tx_lookup, None);
        }
        assert!(
            writer
                .snapshot()?
                .live_rows(
                    ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT),
                    FRONTIER_LIMIT,
                )?
                .rows
                .is_empty()
        );
        Ok(())
    }

    // PRJ-05, REO-02, IDX-07
    #[test]
    fn filter_first_restart_preserves_backfilled_transaction_identities()
    -> Result<(), crate::portable::TestError> {
        let checkpoint = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?;
        let (blocks, coins) = frontier_chain(3);
        for (height, block) in blocks.iter().take(2).enumerate() {
            commit_frontier_block(
                &mut writer,
                IndexCapabilities::COMPACT_FILTERS,
                u32::try_from(height)?,
                block,
                &coins,
            )?;
        }
        commit_frontier_block(
            &mut writer,
            IndexCapabilities::HISTORICAL,
            0,
            &blocks[0],
            &coins,
        )?;
        store.flush()?;
        store.checkpoint(checkpoint.path())?;
        drop(writer);
        drop(store);
        let store = Arc::new(MemoryKvStore::open_checkpoint(checkpoint.path())?);
        let mut writer = IndexWriter::open(store, 2)?;
        commit_frontier_block(
            &mut writer,
            IndexCapabilities::HISTORICAL,
            1,
            &blocks[1],
            &coins,
        )?;
        assert_frontier_queries(&writer, &blocks, 2)?;
        Ok(())
    }

    // PRJ-05, REO-02, IDX-07
    #[test]
    fn filter_artifact_restart_preserves_transaction_ordinal_frontier()
    -> Result<(), crate::portable::TestError> {
        use crate::portable::{
            ManifestArtifactTarget, SpillBudget, attach_compact_filter_artifact,
            write_compact_filter_artifact,
        };
        let scratch = tempfile::tempdir()?;
        let checkpoint = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (blocks, coins) = frontier_chain(3);
        let mut base = None;
        let source_store = Arc::new(MemoryKvStore::new());
        let mut source = IndexWriter::open(source_store, 1)?;
        for (height, block) in blocks.iter().take(2).enumerate() {
            base = Some(commit_frontier_block(
                &mut writer,
                IndexCapabilities::HISTORICAL,
                u32::try_from(height)?,
                block,
                &coins,
            )?);
            commit_frontier_block(
                &mut source,
                IndexCapabilities::COMPACT_FILTERS,
                u32::try_from(height)?,
                block,
                &coins,
            )?;
        }
        let base = base.ok_or("fixture base")?;
        assert_frontier_queries(&writer, &blocks, 2)?;
        let state = writer.tail_for(Some(base))?;
        writer.seal_through(state, 1, IndexCapabilities::HISTORICAL)?;
        let hashes: Vec<_> = blocks
            .iter()
            .take(2)
            .map(|block| *block.block_hash().as_bytes())
            .collect();
        let artifact_path = scratch.path().join("frontier-filters.dat");
        let artifact = write_compact_filter_artifact(
            &source,
            bitcoin_rs_consensus::primitives::Network::Regtest,
            &hashes,
            &artifact_path,
        )?;
        let receiver = parking_lot::RwLock::new(writer);
        let target = ManifestArtifactTarget {
            artifact_path,
            base_height: base.height,
            base_hash: base.hash,
            floor: 0,
            network: bitcoin_rs_consensus::primitives::Network::Regtest,
            index_format: crate::index_format_version(),
            sha256: artifact.sha256,
            size_bytes: artifact.bytes,
            chain_tx_count: 2,
        };
        assert_eq!(
            attach_compact_filter_artifact(
                &receiver,
                &target,
                scratch.path(),
                &SpillBudget::new(u64::MAX),
            )?,
            2
        );
        assert_frontier_queries(&receiver.read(), &blocks, 2)?;
        store.flush()?;
        store.checkpoint(checkpoint.path())?;
        drop(receiver);
        drop(store);
        let store = Arc::new(MemoryKvStore::open_checkpoint(checkpoint.path())?);
        let mut writer = IndexWriter::open(store, 2)?;
        commit_frontier_block(
            &mut writer,
            IndexCapabilities::HISTORICAL,
            2,
            &blocks[2],
            &coins,
        )?;
        assert_frontier_queries(&writer, &blocks, 3)?;
        assert_eq!(
            writer
                .tail_for(Some(IndexWatermark {
                    height: 2,
                    hash: *blocks[2].block_hash().as_bytes(),
                }))?
                .next_ordinal,
            3,
            "three fixture transactions occupy distinct ordinals"
        );
        Ok(())
    }

    // IDX-07, REO-02, REO-04
    #[test]
    fn lagging_backfill_preserves_original_undo_and_preblock_ordinal()
    -> Result<(), crate::portable::TestError> {
        for backfill in [
            IndexCapabilities::SCRIPT_HISTORY,
            IndexCapabilities::COMPACT_FILTERS,
        ] {
            let store = Arc::new(MemoryKvStore::new());
            let mut writer = IndexWriter::open(Arc::clone(&store), 1)?;
            let (blocks, coins) = frontier_chain(3);
            let initial = if backfill == IndexCapabilities::SCRIPT_HISTORY {
                IndexCapabilities::TX_LOOKUP
            } else {
                IndexCapabilities::HISTORICAL
            };
            let base = commit_frontier_block(&mut writer, initial, 0, &blocks[0], &coins)?;
            let tip = commit_frontier_block(&mut writer, initial, 1, &blocks[1], &coins)?;
            for (height, block) in blocks.iter().take(2).enumerate() {
                commit_frontier_block(
                    &mut writer,
                    backfill,
                    u32::try_from(height)?,
                    block,
                    &coins,
                )?;
            }
            assert_frontier_queries(&writer, &blocks, 2)?;
            let (fence, _) = writer.fenced_watermarks()?;
            writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
                fence,
                IndexCapabilities::HISTORICAL,
                Some(base),
                &consensus_bytes(&blocks[1]),
                ConsumerCursorUpdate::Keep,
                &PriorFrontierCoins {
                    coins: &coins,
                    height: 1,
                },
            )?;
            assert_frontier_queries(&writer, &blocks, 1)?;
            assert_eq!(
                writer.tail_for(Some(base))?.next_ordinal,
                1,
                "rollback restores the ordinal before the original block, not before backfill"
            );
            assert_eq!(
                commit_frontier_block(
                    &mut writer,
                    IndexCapabilities::HISTORICAL,
                    1,
                    &blocks[1],
                    &coins,
                )?,
                tip
            );
            assert_frontier_queries(&writer, &blocks, 2)?;
            for height in (0_usize..2).rev() {
                let (fence, _) = writer.fenced_watermarks()?;
                writer.commit_rollback_one_for_with_cursor_with_spent_scripts(
                    fence,
                    IndexCapabilities::HISTORICAL,
                    height.checked_sub(1).map(|_| base),
                    &consensus_bytes(&blocks[height]),
                    ConsumerCursorUpdate::Keep,
                    &PriorFrontierCoins {
                        coins: &coins,
                        height,
                    },
                )?;
                assert_frontier_queries(&writer, &blocks, height)?;
            }
            for family in [
                ColumnFamily::TxDir,
                ColumnFamily::ScriptDict,
                ColumnFamily::ScriptPost,
                ColumnFamily::ScriptStats,
                ColumnFamily::SpendDir,
                ColumnFamily::Filters,
            ] {
                assert!(
                    prefix_rows(&store, family, &crate::segment::format::gen_prefix_start(0),)?
                        .is_empty(),
                    "rollback reclaims every fixture-owned {family:?} row"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn script_live_only_forward_commits_do_not_write_tail_logs()
    -> Result<(), crate::portable::TestError> {
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?;
        let (blocks, coins) = frontier_chain(3);

        for (height, block) in blocks.iter().take(2).enumerate() {
            commit_frontier_block(
                &mut writer,
                IndexCapabilities::HISTORICAL,
                u32::try_from(height)?,
                block,
                &coins,
            )?;
        }

        let mut live_batch = PreparedBatch::new(PreparedBatchLimits {
            max_rows: usize::MAX,
            max_bytes: usize::MAX,
        });
        for (height, block) in blocks.iter().enumerate() {
            let prepared = writer.prepare_block_with_spent_scripts(
                IndexCapabilities::SCRIPT_LIVE,
                u32::try_from(height)?,
                *block.block_hash().as_bytes(),
                &consensus_bytes(block),
                &PriorFrontierCoins {
                    coins: &coins,
                    height,
                },
            )?;
            assert_eq!(prepared.family_bytes.tail_log, 0);
            live_batch
                .try_push(prepared)
                .map_err(|_| "ScriptLive batch must admit block")?;
        }
        writer.commit_forward(live_batch)?;

        let (_, watermarks) = writer.fenced_watermarks()?;
        assert_eq!(watermarks.tx_lookup.map(|w| w.height), Some(1));
        assert_eq!(watermarks.script_live.map(|w| w.height), Some(2));
        assert!(
            store
                .get(ColumnFamily::IdxMeta, &crate::segment::tail::log_key(0))?
                .is_some()
        );
        assert!(
            store
                .get(ColumnFamily::IdxMeta, &crate::segment::tail::log_key(1))?
                .is_some()
        );
        assert!(
            store
                .get(ColumnFamily::IdxMeta, &crate::segment::tail::log_key(2))?
                .is_none(),
            "ScriptLive-only commits must never write tail/log entries"
        );
        Ok(())
    }

    // PRJ-05
    #[test]
    fn restore_tail_bounds_prunes_orphan_hash_only_logs_above_tail_watermark()
    -> Result<(), crate::portable::TestError> {
        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (blocks, coins) = frontier_chain(3);
        for (height, block) in blocks.iter().take(2).enumerate() {
            commit_frontier_block(
                &mut writer,
                IndexCapabilities::HISTORICAL,
                u32::try_from(height)?,
                block,
                &coins,
            )?;
        }

        let mut orphan_state = crate::segment::tail::TailWriterState::new();
        let mut orphan_batch = store.new_batch();
        for height in 100_u32..=1_100 {
            let orphan_block = super::CommittedBlock {
                height,
                hash: [0x5a; 32],
                parent_hash: [0; 32],
                header: [0; 80],
                txs: Vec::new(),
            };
            let prepared = crate::segment::tail::PreparedTail::for_capabilities(
                &orphan_block,
                IndexCapabilities::SCRIPT_LIVE,
            );
            crate::segment::tail::append_prepared_tail_block(
                &mut orphan_batch,
                &orphan_block,
                &prepared,
                &mut orphan_state,
                None,
            )?;
        }
        store.write_durable(orphan_batch)?;

        let revision_key = super::super::state::ORDINARY_STATE_REVISION_KEY;
        let before_revision = u64::from_le_bytes(
            store
                .get(ColumnFamily::UtxoMeta, revision_key)?
                .ok_or("historical commits must publish a revision")?
                .try_into()
                .map_err(|_| "revision must have eight bytes")?,
        );
        let mut reopened = IndexWriter::open(Arc::clone(&store), 2)?
            .with_seal_scratch(scratch.path().to_path_buf());
        reopened.restore_tail_bounds()?;
        let expected_revision = (before_revision + 2).to_le_bytes();
        assert_eq!(
            store.get(ColumnFamily::UtxoMeta, revision_key)?.as_deref(),
            Some(expected_revision.as_slice()),
            "over 1,000 orphan logs require two fenced commits"
        );

        assert!(
            store
                .get(ColumnFamily::IdxMeta, &crate::segment::tail::log_key(0))?
                .is_some()
        );
        assert!(
            store
                .get(ColumnFamily::IdxMeta, &crate::segment::tail::log_key(1))?
                .is_some()
        );
        for height in 100..=1_100 {
            assert!(
                store
                    .get(
                        ColumnFamily::IdxMeta,
                        &crate::segment::tail::log_key(height)
                    )?
                    .is_none()
            );
        }
        reopened.restore_tail_bounds()?;
        assert_eq!(
            store.get(ColumnFamily::UtxoMeta, revision_key)?.as_deref(),
            Some(expected_revision.as_slice()),
            "a second restore must not write another batch"
        );

        commit_frontier_block(
            &mut reopened,
            IndexCapabilities::HISTORICAL,
            2,
            &blocks[2],
            &coins,
        )?;
        Ok(())
    }

    // PRJ-05
    #[test]
    fn restore_tail_bounds_prunes_below_sealed_tail_without_removing_owned_hash_only_log()
    -> Result<(), crate::portable::TestError> {
        use super::{CommittedBlock, tail};

        let scratch = tempfile::tempdir()?;
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?
            .with_seal_scratch(scratch.path().to_path_buf());
        let (blocks, coins) = frontier_chain(4);
        for (height, block) in blocks.iter().take(3).enumerate() {
            commit_frontier_block(
                &mut writer,
                IndexCapabilities::HISTORICAL,
                u32::try_from(height)?,
                block,
                &coins,
            )?;
        }

        let empty = CommittedBlock {
            height: 3,
            hash: *blocks[3].block_hash().as_bytes(),
            parent_hash: *blocks[2].block_hash().as_bytes(),
            header: [0; 80],
            txs: Vec::new(),
        };
        let prepared = writer.prepare_block_from_facts(IndexCapabilities::HISTORICAL, empty)?;
        let mut batch = PreparedBatch::new(PreparedBatchLimits {
            max_rows: usize::MAX,
            max_bytes: usize::MAX,
        });
        batch
            .try_push(prepared)
            .map_err(|_| "empty block must fit")?;
        let tip = writer.commit_forward(batch)?;
        let state = writer.tail_for(Some(tip))?;
        writer.seal_through(state, 1, IndexCapabilities::HISTORICAL)?;

        let replay = CommittedBlock {
            height: 0,
            hash: *blocks[0].block_hash().as_bytes(),
            parent_hash: [0; 32],
            header: [0; 80],
            txs: Vec::new(),
        };
        let prepared =
            tail::PreparedTail::for_capabilities(&replay, IndexCapabilities::SCRIPT_LIVE);
        let mut legacy = store.new_batch();
        tail::append_prepared_tail_block(
            &mut legacy,
            &replay,
            &prepared,
            &mut tail::TailWriterState::new(),
            None,
        )?;
        store.write_durable(legacy)?;
        drop(writer);

        let mut reopened = IndexWriter::open(Arc::clone(&store), 2)?
            .with_seal_scratch(scratch.path().to_path_buf());
        reopened.restore_tail_bounds()?;
        let snapshot = store.snapshot()?;
        assert!(
            snapshot
                .get(ColumnFamily::IdxMeta, &tail::log_key(0))?
                .is_none()
        );
        let state = tail::load(snapshot.as_ref())?;
        assert_eq!((state.tail_blocks(), state.at), (2, Some((3, tip.hash))));
        assert_eq!(reopened.watermark()?, Some(tip));

        let plan = tail::plan_prefix_cut(snapshot.as_ref(), 2, None)?;
        assert_eq!(
            (plan.first, plan.cut, plan.cut_hash),
            (2, 2, *blocks[2].block_hash().as_bytes()),
        );
        Ok(())
    }

    mod split_horizon {
        use super::{
            ConsumerCursorUpdate, FIXTURE_SPENT_SCRIPT, FRONTIER_LIMIT, FrontierCoins,
            IndexCapabilities, IndexWatermark, IndexWriter, PreparedBatch, PreparedBatchLimits,
            PriorFrontierCoins, assert_frontier_queries, frontier_chain,
            split_horizon_proptest_config,
        };
        use crate::segment::tail::ScaledBlockBounds;
        use crate::{IndexReader, ScriptHash};
        use bitcoin_rs_consensus::primitives::{Block, OutPoint, consensus_bytes};
        use bitcoin_rs_storage::{KvStore, MemoryKvStore, PersistFault};
        use proptest::prelude::*;
        use std::ops::RangeInclusive;
        use std::sync::Arc;

        type TestError = crate::portable::TestError;

        const CHAIN_BLOCKS: u32 = 24;

        #[derive(Clone, Copy, Debug)]
        enum Group {
            Live,
            Historical,
            Joint,
        }

        impl Group {
            const fn capabilities(self) -> IndexCapabilities {
                match self {
                    Self::Live => IndexCapabilities::SCRIPT_LIVE,
                    Self::Historical => IndexCapabilities::HISTORICAL,
                    Self::Joint => IndexCapabilities::TX_AND_SCRIPTS,
                }
            }
        }

        #[derive(Clone, Copy, Debug)]
        enum Step {
            Forward {
                group: Group,
                blocks: u32,
                fault: bool,
            },
            Rollback {
                joint: bool,
                fault: bool,
            },
            Restart,
        }

        impl Step {
            const fn faulted(self) -> bool {
                matches!(
                    self,
                    Self::Forward { fault: true, .. } | Self::Rollback { fault: true, .. }
                )
            }
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct Heights {
            historical: Option<u32>,
            live: Option<u32>,
        }

        enum Planned {
            Forward {
                group: Group,
                heights: RangeInclusive<u32>,
            },
            Rollback {
                joint: bool,
                height: u32,
            },
        }

        struct Run {
            blocks: Vec<Block>,
            coins: FrontierCoins,
            snapshot_base: Option<u32>,
            max_blocks: usize,
            scratch: tempfile::TempDir,
            store: Arc<MemoryKvStore>,
            writer: IndexWriter<MemoryKvStore>,
            generation: u64,
        }

        impl Run {
            fn new(snapshot_base: Option<u32>, max_blocks: u32) -> Result<Self, TestError> {
                let (blocks, coins) = frontier_chain(CHAIN_BLOCKS);
                let scratch = tempfile::tempdir()?;
                let store = Arc::new(MemoryKvStore::new());
                let writer = IndexWriter::open(Arc::clone(&store), 1)?
                    .with_seal_scratch(scratch.path().to_path_buf());
                let mut run = Self {
                    blocks,
                    coins,
                    snapshot_base,
                    max_blocks: usize::try_from(max_blocks)?,
                    scratch,
                    store,
                    writer,
                    generation: 1,
                };
                if let Some(base) = snapshot_base {
                    let outpoint = OutPoint::new(run.coins.0[usize::try_from(base)?], 0);
                    let coin = crate::ScriptLiveCoin {
                        scripthash: ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT),
                        value: 5_000,
                        height: base,
                        coinbase: base < 2,
                    };
                    let seed_tip = run.mark(base)?;
                    run.writer.seed_script_live([(outpoint, coin)], seed_tip)?;
                }
                Ok(run)
            }

            fn mark(&self, height: u32) -> Result<IndexWatermark, TestError> {
                Ok(IndexWatermark {
                    height,
                    hash: *self.blocks[usize::try_from(height)?]
                        .block_hash()
                        .as_bytes(),
                })
            }

            fn heights(&self) -> Result<Heights, TestError> {
                let marks = self.writer.watermarks()?;
                assert_eq!(
                    marks.tx_lookup, marks.script_history,
                    "the historical group moves as one"
                );
                assert_eq!(marks.compact_filters, None, "filters stay disabled");
                for mark in [marks.tx_lookup, marks.script_live].into_iter().flatten() {
                    assert_eq!(mark, self.mark(mark.height)?, "a watermark names its block");
                }
                Ok(Heights {
                    historical: marks.tx_lookup.map(|mark| mark.height),
                    live: marks.script_live.map(|mark| mark.height),
                })
            }

            fn check(&self) -> Result<Heights, TestError> {
                let at = self.heights()?;
                assert!(
                    at.historical <= at.live,
                    "history never passes the live frontier: {at:?}"
                );
                if let Some(base) = self.snapshot_base {
                    assert!(
                        at.live >= Some(base),
                        "the live frontier stays at or above the snapshot base: {at:?}"
                    );
                }
                let present = match at.historical {
                    Some(height) => usize::try_from(height)? + 1,
                    None => 0,
                };
                assert_frontier_queries(&self.writer, &self.blocks, present)?;
                let scripthash = ScriptHash::from_script_bytes(&FIXTURE_SPENT_SCRIPT);
                let scan = self
                    .writer
                    .snapshot()?
                    .live_rows(scripthash, FRONTIER_LIMIT)?;
                assert!(scan.complete);
                let actual: Vec<Vec<u8>> = scan
                    .rows
                    .iter()
                    .map(|row| row.as_bytes().to_vec())
                    .collect();
                let expected: Vec<Vec<u8>> = match at.live {
                    None | Some(0) => Vec::new(),
                    Some(live) => {
                        let txid = self.coins.0[usize::try_from(live)?];
                        vec![
                            crate::ScriptLiveRow::new(scripthash, &OutPoint::new(txid, 0))
                                .as_bytes()
                                .to_vec(),
                        ]
                    }
                };
                assert_eq!(
                    actual, expected,
                    "exactly the live frontier's output is live"
                );
                let tail = {
                    let snapshot = self.store.snapshot()?;
                    crate::segment::tail::load(snapshot.as_ref())?
                };
                assert!(
                    tail.tail_blocks() <= self.max_blocks,
                    "the mutable tail stays within its block bound: {} blocks",
                    tail.tail_blocks()
                );
                Ok(at)
            }

            fn plan(&self, step: Step, at: Heights) -> Option<Planned> {
                let last = CHAIN_BLOCKS - 1;
                let next = |height: Option<u32>| height.map_or(0, |height| height + 1);
                match step {
                    Step::Forward { group, blocks, .. } => {
                        let (start, ceiling) = match group {
                            Group::Live if at.historical <= at.live => (next(at.live), last),
                            Group::Historical if at.historical < at.live => {
                                (next(at.historical), at.live?)
                            }
                            Group::Joint if at.historical == at.live => (next(at.live), last),
                            Group::Live | Group::Historical | Group::Joint => return None,
                        };
                        let end = start.saturating_add(blocks.saturating_sub(1)).min(ceiling);
                        (start <= end).then_some(Planned::Forward {
                            group,
                            heights: start..=end,
                        })
                    }
                    Step::Rollback { joint, .. } => {
                        let height = at.live?;
                        let above_base = self.snapshot_base.is_none_or(|base| height > base);
                        (above_base && joint == (at.historical == at.live))
                            .then_some(Planned::Rollback { joint, height })
                    }
                    Step::Restart => None,
                }
            }

            fn execute(&mut self, planned: &Planned) -> Result<(), TestError> {
                match planned {
                    Planned::Forward { group, heights } => {
                        let mut batch = PreparedBatch::new(PreparedBatchLimits {
                            max_rows: usize::MAX,
                            max_bytes: usize::MAX,
                        });
                        for height in heights.clone() {
                            let index = usize::try_from(height)?;
                            let block = &self.blocks[index];
                            let prepared = self.writer.prepare_block_with_spent_scripts(
                                group.capabilities(),
                                height,
                                *block.block_hash().as_bytes(),
                                &consensus_bytes(block),
                                &PriorFrontierCoins {
                                    coins: &self.coins,
                                    height: index,
                                },
                            )?;
                            if batch.try_push(prepared).is_err() {
                                return Err("a contiguous run fits one batch".into());
                            }
                        }
                        self.writer.commit_forward(batch)?;
                    }
                    Planned::Rollback { joint, height } => {
                        let index = usize::try_from(*height)?;
                        let prev = match height.checked_sub(1) {
                            Some(parent) => Some(self.mark(parent)?),
                            None => None,
                        };
                        let (fence, _) = self.writer.fenced_watermarks()?;
                        self.writer
                            .commit_rollback_one_for_with_cursor_with_spent_scripts(
                                fence,
                                if *joint {
                                    IndexCapabilities::TX_AND_SCRIPTS
                                } else {
                                    IndexCapabilities::SCRIPT_LIVE
                                },
                                prev,
                                &consensus_bytes(&self.blocks[index]),
                                ConsumerCursorUpdate::Keep,
                                &PriorFrontierCoins {
                                    coins: &self.coins,
                                    height: index,
                                },
                            )?;
                    }
                }
                Ok(())
            }

            fn restart(&mut self) -> Result<(), TestError> {
                let image = tempfile::tempdir()?;
                self.store.checkpoint(image.path())?;
                self.store = Arc::new(MemoryKvStore::open_checkpoint(image.path())?);
                self.generation += 1;
                self.writer = IndexWriter::open(Arc::clone(&self.store), self.generation)?
                    .with_seal_scratch(self.scratch.path().to_path_buf());
                self.writer.restore_tail_bounds()?;
                Ok(())
            }

            fn step(&mut self, step: Step) -> Result<(), TestError> {
                let before = self.check()?;
                if matches!(step, Step::Restart) {
                    self.restart()?;
                    assert_eq!(self.check()?, before, "a restart keeps every watermark");
                    return Ok(());
                }
                let Some(planned) = self.plan(step, before) else {
                    return Ok(());
                };
                if step.faulted() {
                    self.store.arm_persist_fault(PersistFault::FailApply);
                    assert!(
                        self.execute(&planned).is_err(),
                        "the injected write failure fails the commit"
                    );
                    self.restart()?;
                    assert_eq!(
                        self.check()?,
                        before,
                        "a failed commit and restart keep every watermark"
                    );
                    return Ok(());
                }
                self.execute(&planned)?;
                let after = self.check()?;
                match planned {
                    Planned::Forward { group, heights } => {
                        let end = Some(*heights.end());
                        let expected = match group {
                            Group::Live => Heights {
                                live: end,
                                ..before
                            },
                            Group::Historical => Heights {
                                historical: end,
                                ..before
                            },
                            Group::Joint => Heights {
                                historical: end,
                                live: end,
                            },
                        };
                        assert_eq!(after, expected, "a forward commit moves only its group");
                    }
                    Planned::Rollback { joint, height } => {
                        let parent = height.checked_sub(1);
                        assert_eq!(
                            after.live, parent,
                            "a rollback moves the live frontier one block"
                        );
                        if !joint {
                            assert_eq!(
                                after.historical, before.historical,
                                "a live-only rollback keeps history"
                            );
                        }
                    }
                }
                Ok(())
            }

            fn converge(&mut self) -> Result<(), TestError> {
                let tip = Some(CHAIN_BLOCKS - 1);
                for _ in 0..2 * CHAIN_BLOCKS {
                    let at = self.check()?;
                    if at.historical == tip && at.live == tip {
                        self.restart()?;
                        assert_eq!(self.check()?, at, "a restart at the tip keeps it");
                        return Ok(());
                    }
                    let group = if at.historical < at.live {
                        Group::Historical
                    } else {
                        Group::Joint
                    };
                    let step = Step::Forward {
                        group,
                        blocks: CHAIN_BLOCKS,
                        fault: false,
                    };
                    let planned = self
                        .plan(step, at)
                        .ok_or("a lagging group can always advance")?;
                    self.execute(&planned)?;
                }
                Err("every group reaches the tip".into())
            }
        }

        fn step_strategy() -> impl Strategy<Value = Step> {
            let group = prop_oneof![
                Just(Group::Live),
                Just(Group::Historical),
                Just(Group::Joint),
            ];
            let fault = proptest::bool::weighted(0.1);
            prop_oneof![
                4 => (group, 1_u32..=4, fault)
                    .prop_map(|(group, blocks, fault)| Step::Forward { group, blocks, fault }),
                2 => (any::<bool>(), fault)
                    .prop_map(|(joint, fault)| Step::Rollback { joint, fault }),
                1 => Just(Step::Restart),
            ]
        }

        fn run(
            (max_blocks, reorg_window): (u32, u32),
            snapshot_base: Option<u32>,
            steps: &[Step],
        ) -> Result<(), TestCaseError> {
            let _scaled = ScaledBlockBounds::install(max_blocks, reorg_window);
            let fail = |at: &str, error: TestError| TestCaseError::fail(format!("{at}: {error}"));
            let mut run =
                Run::new(snapshot_base, max_blocks).map_err(|error| fail("open", error))?;
            for (index, step) in steps.iter().enumerate() {
                run.step(*step)
                    .map_err(|error| fail(&format!("step {index} {step:?}"), error))?;
            }
            run.converge().map_err(|error| fail("converge", error))
        }

        // PRJ-05, REO-04, REO-05, IDX-06, IDX-10
        proptest! {
            #![proptest_config(split_horizon_proptest_config(64))]
            #[test]
            fn split_horizon_writer_survives_restarts_rollbacks_and_failed_commits(
                bounds in (3_u32..=7).prop_flat_map(|max_blocks| (Just(max_blocks), 1..max_blocks)),
                snapshot_base in proptest::option::of(2_u32..16),
                steps in proptest::collection::vec(step_strategy(), 1..48),
            ) {
                run(bounds, snapshot_base, &steps)?;
            }
        }
    }
}

#[cfg(test)]
mod planned_tail_bytes_tests {
    use super::super::capability::IndexCapability;
    use super::super::rows::IndexRowBytes;
    use super::super::{IndexCapabilities, IndexError};
    use super::planned_tail_bytes;
    use crate::segment::format::spend_txid_prefix;
    use crate::segment::tail::{self, PreparedTail, TailWriterState};
    use bitcoin_rs_storage::committed_facts::{CreatedOutput, SpentPrevout, TxFacts};
    use bitcoin_rs_storage::{
        BatchOp, BufferedWriteBatch, ColumnFamily, CommittedBlock, FactsScript,
    };
    use std::collections::HashSet;

    const STATS_PRIOR_LOG_BYTES: usize = super::STATS_PRIOR_LOG_BYTES;

    fn appended_family_bytes(
        block: &CommittedBlock,
        prepared: &PreparedTail,
        state: &mut TailWriterState,
    ) -> Result<IndexRowBytes, IndexError> {
        let mut batch = BufferedWriteBatch::default();
        tail::append_prepared_tail_block(&mut batch, block, prepared, state, None)?;
        let mut bytes = IndexRowBytes::ZERO;
        let mut stats_rows = 0usize;
        for op in batch.into_ops() {
            let BatchOp::Put { cf, key, value } = op else {
                continue;
            };
            if cf == ColumnFamily::ScriptStats {
                stats_rows += 1;
            }
            let family = match cf {
                ColumnFamily::TxDir => &mut bytes.tx_lookup,
                ColumnFamily::ScriptDict
                | ColumnFamily::ScriptPost
                | ColumnFamily::SpendDir
                | ColumnFamily::ScriptStats => &mut bytes.script_history,
                ColumnFamily::Filters => &mut bytes.filters,
                ColumnFamily::IdxMeta => &mut bytes.tail_log,
                _ => continue,
            };
            let added = key
                .len()
                .checked_add(value.len())
                .ok_or(IndexError::MutationSizeOverflow)?;
            *family = family
                .checked_add(added)
                .ok_or(IndexError::MutationSizeOverflow)?;
        }
        let prior_log_bytes = stats_rows
            .checked_mul(STATS_PRIOR_LOG_BYTES)
            .ok_or(IndexError::MutationSizeOverflow)?;
        bytes.tail_log = bytes
            .tail_log
            .checked_add(prior_log_bytes)
            .ok_or(IndexError::MutationSizeOverflow)?;
        Ok(bytes)
    }

    fn script(seed: u64, kind: u8) -> Vec<u8> {
        match kind {
            0 => Vec::new(),
            1 => vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef],
            _ => {
                let mut out = vec![0x00, 0x14];
                out.extend_from_slice(&seed.to_le_bytes());
                out.extend_from_slice(&seed.wrapping_mul(0x9E3779B97F4A7C15).to_le_bytes());
                out.extend_from_slice(&[seed.to_le_bytes()[0]; 4]);
                out
            }
        }
    }

    fn created(vout: u32, script: &[u8]) -> CreatedOutput {
        CreatedOutput {
            vout,
            value: u64::from(vout).saturating_add(1),
            script: FactsScript::copy_from_slice(script),
        }
    }

    fn spent(txid: [u8; 32], vout: u32, script: &[u8]) -> SpentPrevout {
        SpentPrevout {
            txid,
            vout,
            value: 1,
            script: FactsScript::copy_from_slice(script),
            height: 0,
            coinbase: false,
        }
    }

    fn txid(seed: u64) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&seed.to_le_bytes());
        id[8..16].copy_from_slice(&seed.wrapping_mul(0xD1B54A32D192ED03).to_le_bytes());
        id
    }

    fn block(height: u32, txs: Vec<TxFacts>) -> CommittedBlock {
        CommittedBlock {
            height,
            hash: txid(
                u64::from(height)
                    .wrapping_mul(0x9E3779B97F4A7C15)
                    .wrapping_add(1),
            ),
            parent_hash: [0; 32],
            header: [0; 80],
            txs,
        }
    }

    fn shapes() -> Vec<CommittedBlock> {
        let mut blocks = Vec::new();
        blocks.push(block(
            0,
            vec![TxFacts {
                txid: txid(1),
                offset: 0,
                len: 1,
                inputs: Vec::new(),
                outputs: vec![created(0, &script(7, 2))],
            }],
        ));
        let fund_txid = txid(11);
        let fund_script = script(12, 2);
        blocks.push(block(
            1,
            vec![
                TxFacts {
                    txid: txid(10),
                    offset: 0,
                    len: 1,
                    inputs: Vec::new(),
                    outputs: vec![created(0, &script(9, 2))],
                },
                TxFacts {
                    txid: fund_txid,
                    offset: 1,
                    len: 1,
                    inputs: Vec::new(),
                    outputs: vec![created(0, &fund_script)],
                },
                TxFacts {
                    txid: txid(12),
                    offset: 2,
                    len: 1,
                    inputs: vec![spent(fund_txid, 0, &fund_script)],
                    outputs: vec![created(0, &fund_script)],
                },
            ],
        ));
        blocks.push(block(
            2,
            vec![TxFacts {
                txid: txid(20),
                offset: 0,
                len: 1,
                inputs: Vec::new(),
                outputs: vec![
                    created(0, &script(0, 1)),
                    created(1, &script(0, 0)),
                    created(2, &script(21, 2)),
                ],
            }],
        ));
        let mut reuse = Vec::new();
        for tx in 0..50_u64 {
            let pool = script(tx % 3, 2);
            let prev = txid(100 + tx);
            reuse.push(TxFacts {
                txid: txid(1_000 + tx),
                offset: 0,
                len: 1,
                inputs: vec![spent(prev, 0, &pool)],
                outputs: vec![created(0, &pool), created(1, &script(tx, 2))],
            });
        }
        blocks.push(block(3, reuse));
        blocks.push(block(
            4,
            vec![TxFacts {
                txid: txid(40),
                offset: 0,
                len: 1,
                inputs: vec![
                    SpentPrevout {
                        txid: [0u8; 32],
                        vout: u32::MAX,
                        value: 0,
                        script: FactsScript::default(),
                        height: 4,
                        coinbase: true,
                    },
                    spent(txid(41), 0, &script(42, 2)),
                ],
                outputs: vec![created(0, &script(43, 2))],
            }],
        ));
        let mut prefix_a = txid(50);
        let mut prefix_b = txid(51);
        prefix_b[..8].copy_from_slice(&prefix_a[..8]);
        prefix_a[8] = 0xA0;
        prefix_b[8] = 0xB0;
        blocks.push(block(
            5,
            vec![TxFacts {
                txid: txid(52),
                offset: 0,
                len: 1,
                inputs: vec![
                    spent(prefix_a, 3, &script(53, 2)),
                    spent(prefix_b, 3, &script(53, 2)),
                ],
                outputs: vec![created(0, &script(54, 2))],
            }],
        ));
        blocks
    }

    fn heavy_block() -> CommittedBlock {
        let mut state = 0x1234_5678_9ABC_DEF0_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut txs = Vec::with_capacity(800);
        txs.push(TxFacts {
            txid: txid(900_000),
            offset: 0,
            len: 1,
            inputs: Vec::new(),
            outputs: vec![created(0, &script(1, 2))],
        });
        for tx in 1..800_u64 {
            let mut inputs = Vec::with_capacity(2);
            for input in 0..2 {
                let draw = next();
                if draw % 50 == 0 {
                    inputs.push(spent(txid(700_000 + tx * 2 + input), 0, &[]));
                } else {
                    let reuse = draw % 10 < 3;
                    let seed = if reuse {
                        draw % 64
                    } else {
                        800_000 + tx * 2 + input
                    };
                    inputs.push(spent(txid(700_000 + tx * 2 + input), 0, &script(seed, 2)));
                }
            }
            let draw = next();
            let outputs = if draw % 47 == 0 {
                vec![created(0, &script(0, 1))]
            } else {
                let seed = if draw % 10 < 3 {
                    draw % 64
                } else {
                    900_000 + tx
                };
                vec![created(0, &script(seed, 2)), created(1, &script(tx, 2))]
            };
            txs.push(TxFacts {
                txid: txid(900_000 + tx),
                offset: 0,
                len: 1,
                inputs,
                outputs,
            });
        }
        block(6, txs)
    }

    const CAPABILITY_CASES: [IndexCapabilities; 7] = [
        IndexCapabilities::ALL,
        IndexCapabilities::HISTORICAL,
        IndexCapabilities::TX_LOOKUP,
        IndexCapabilities::SCRIPT_HISTORY,
        IndexCapabilities::COMPACT_FILTERS,
        IndexCapabilities::TX_AND_SCRIPTS,
        IndexCapabilities::SCRIPT_LIVE,
    ];

    fn assert_covers(planned: IndexRowBytes, actual: IndexRowBytes, context: &str) {
        assert!(
            planned.tx_lookup >= actual.tx_lookup,
            "{context}: planned tx_lookup {} < actual {}",
            planned.tx_lookup,
            actual.tx_lookup
        );
        assert!(
            planned.script_history >= actual.script_history,
            "{context}: planned script_history {} < actual {}",
            planned.script_history,
            actual.script_history
        );
        assert!(
            planned.filters >= actual.filters,
            "{context}: planned filters {} < actual {}",
            planned.filters,
            actual.filters
        );
        assert!(
            planned.tail_log >= actual.tail_log,
            "{context}: planned tail_log {} < actual {}",
            planned.tail_log,
            actual.tail_log
        );
    }

    // PRJ-05
    #[test]
    fn planned_tail_bytes_covers_appended_bytes() -> Result<(), crate::portable::TestError> {
        let mut blocks = shapes();
        blocks.push(heavy_block());
        for (shape, block) in blocks.iter().enumerate() {
            for capabilities in CAPABILITY_CASES {
                let prepared = PreparedTail::for_capabilities(block, capabilities);
                let planned = planned_tail_bytes(block, &prepared)?;
                let context = std::format!("shape {shape} capabilities {capabilities:?}");
                let needs_history = capabilities.contains(IndexCapability::ScriptHistory);
                let mut expected_spends = 0usize;
                let mut expected_occurrences = 0usize;
                let mut distinct_hashes = HashSet::new();
                let mut deduped_spends = 0usize;
                if needs_history {
                    for (tx_index, tx) in block.txs.iter().enumerate() {
                        let mut seen = HashSet::new();
                        for (input, hash) in tx.inputs.iter().zip(prepared.inputs[tx_index].iter())
                        {
                            if tail::is_coinbase_marker(&input.txid, input.vout) {
                                continue;
                            }
                            expected_spends += 1;
                            if seen.insert((spend_txid_prefix(&input.txid), input.vout)) {
                                deduped_spends += 1;
                            }
                            if let Some(hash) = hash {
                                expected_occurrences += 1;
                                distinct_hashes.insert(*hash);
                            }
                        }
                        for hash in tx
                            .outputs
                            .iter()
                            .zip(prepared.outputs[tx_index].iter())
                            .flat_map(|(_, hash)| hash)
                        {
                            expected_occurrences += 1;
                            distinct_hashes.insert(*hash);
                        }
                    }
                }
                let dict_slack = expected_occurrences - distinct_hashes.len();
                let spend_slack = expected_spends - deduped_spends;
                if capabilities == IndexCapabilities::SCRIPT_LIVE {
                    assert_eq!(
                        planned,
                        IndexRowBytes::ZERO,
                        "{context}: a ScriptLive-only prepare plans no tail bytes"
                    );
                    continue;
                }
                let mut state = TailWriterState::new();
                state.next_ordinal = u32::MAX;
                let fresh = appended_family_bytes(block, &prepared, &mut state)?;
                assert_covers(planned, fresh, &context);
                assert_eq!(
                    planned.script_history - fresh.script_history,
                    dict_slack * 44 + spend_slack * 28,
                    "{context}: history slack is only repeated dictionary rows and duplicate spend keys"
                );
                assert_eq!(
                    planned.tail_log - fresh.tail_log,
                    dict_slack * 45 + spend_slack * 33,
                    "{context}: log slack is only repeated dictionary rows and duplicate spend keys"
                );
                assert_eq!(
                    planned.tx_lookup, fresh.tx_lookup,
                    "{context}: the directory count is exact"
                );
                assert_eq!(
                    planned.filters, fresh.filters,
                    "{context}: the filter row is exact"
                );
                let mut warm = TailWriterState::new();
                if shape > 0 {
                    for prior in &blocks[..shape] {
                        let prior_prepared = PreparedTail::for_capabilities(prior, capabilities);
                        let mut batch = BufferedWriteBatch::default();
                        tail::append_prepared_tail_block(
                            &mut batch,
                            prior,
                            &prior_prepared,
                            &mut warm,
                            None,
                        )?;
                    }
                }
                let warmed = appended_family_bytes(block, &prepared, &mut warm)?;
                assert_covers(planned, warmed, &context);
            }
        }
        Ok(())
    }
}
