use super::format::{self, PostingChunker, ScriptStats};
use super::import::{StreamedFamily, stage_streamed};
use super::spill::{SpillBudget, SpillSet, SpillSorter, merge};
use super::tail::TailWriterState;
use super::{
    Coverage, SealedGen, encode_sealed_gen, put_sealed_records, sealed_gen_key, stage_retirement,
};
use crate::{IndexCapabilities, IndexCapability, IndexError};
use bitcoin_rs_storage::{BufferedWriteBatch, ColumnFamily, KvSnapshot, KvStore, StorageError};
use std::path::Path;

mod ordered;

const FAN_IN: usize = 16;
const SORT_BYTES: u64 = 8 << 20;
const MAX_MERGE_ORDINALS: u32 = 2_000_000;
const MAX_MERGE_BLOCKS: u32 = 32_768;

fn candidate(state: &TailWriterState) -> Option<&[SealedGen]> {
    let start = state.sealed.len().checked_sub(FAN_IN)?;
    let group = &state.sealed[start..];
    if group
        .windows(2)
        .any(|pair| pair[0].next_ordinal > pair[1].next_ordinal)
    {
        return None;
    }
    let ordinal_base = start
        .checked_sub(1)
        .map_or(0, |i| state.sealed[i].next_ordinal);
    if group.last()?.next_ordinal.saturating_sub(ordinal_base) > MAX_MERGE_ORDINALS {
        return None;
    }
    let mut previous = group.first()?.coverage.first_height;
    let mut largest = 0;
    for record in group {
        let coverage = record.coverage;
        if previous != coverage.first_height {
            return None;
        }
        previous = coverage.last_height.checked_add(1)?;
        largest = largest.max(previous.checked_sub(coverage.first_height)?);
    }
    let span = previous.checked_sub(group.first()?.coverage.first_height)?;
    (largest <= span / 4 && span <= MAX_MERGE_BLOCKS && state.next_gen_id < u64::MAX)
        .then_some(group)
}

fn adjacent_ordinals(
    snapshot: &dyn KvSnapshot,
    record: &SealedGen,
    expected: Option<u32>,
) -> Result<bool, IndexError> {
    let prefix = format::tx_dir_kind_prefix(record.gen_id, format::TX_KIND_ORDINAL);
    let limit = format::TX_ORDINAL_KEY_LEN + format::TX_ORDINAL_VALUE_LEN;
    let first = snapshot
        .first_prefix_from_bounded(ColumnFamily::TxDir, &prefix, &prefix, limit)
        .map_err(StorageError::backend)?
        .and_then(|(key, _)| format::decode_tx_ordinal_key(&key));
    let end = format::encode_tx_ordinal_key(record.gen_id, u32::MAX);
    let last = snapshot
        .last_prefix_from_bounded(ColumnFamily::TxDir, &prefix, &end, limit)
        .map_err(StorageError::backend)?
        .and_then(|(key, _)| format::decode_tx_ordinal_key(&key));
    Ok(first.is_some()
        && expected.is_none_or(|next| first == Some(next))
        && last.and_then(|id| id.checked_add(1)) == Some(record.next_ordinal))
}

fn same_owners(
    snapshot: &dyn KvSnapshot,
    group: &[SealedGen],
    capabilities: IndexCapabilities,
) -> Result<bool, IndexError> {
    let has_directory = capabilities.contains(IndexCapability::TxLookup)
        || capabilities.contains(IndexCapability::ScriptHistory);
    if has_directory
        && group
            .windows(2)
            .any(|pair| pair[0].next_ordinal == pair[1].next_ordinal)
    {
        return Ok(false);
    }
    if group.last().map(|newest| newest.gen_id)
        != super::tail::next_gen_id(snapshot)?.checked_sub(1)
    {
        return Ok(false);
    }
    let mut lower = None;
    for record in group {
        let encoded = encode_sealed_gen(record);
        if has_directory && !adjacent_ordinals(snapshot, record, lower)? {
            return Ok(false);
        }
        lower = Some(record.next_ordinal);
        for cap in IndexCapabilities::ALL
            .without(IndexCapability::ScriptLive)
            .iter()
        {
            let key = sealed_gen_key(cap, record.gen_id);
            let value = snapshot.get(ColumnFamily::IdxMeta, &key)?;
            if value.as_deref() != capabilities.contains(cap).then_some(encoded.as_slice()) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

struct Output<'a> {
    sorter: SpillSorter<'a>,
    family: ColumnFamily,
    rows: u64,
}

impl<'a> Output<'a> {
    fn new(set: &'a SpillSet<'a>, family: ColumnFamily, name: &str) -> Self {
        Self {
            sorter: set.sorter(name),
            family,
            rows: 0,
        }
    }

    fn push(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), IndexError> {
        self.sorter.push(key, value).map_err(StorageError::Io)?;
        self.rows += 1;
        Ok(())
    }

    fn stage(self, store: &impl KvStore, id: u64, dir: &Path) -> Result<(), IndexError> {
        if self.rows != 0 {
            let runs = self.sorter.finish().map_err(StorageError::Io)?;
            stage_streamed(
                store,
                id,
                self.family,
                &StreamedFamily {
                    runs,
                    rows: self.rows,
                },
                dir,
            )?;
        }
        Ok(())
    }
}

fn collect_scripts(
    snapshot: &dyn KvSnapshot,
    group: &[SealedGen],
    scripts: &mut SpillSorter<'_>,
) -> Result<bool, IndexError> {
    for source in group {
        let prefix = source.gen_id.to_be_bytes();
        let mut stats = snapshot.iter_prefix(ColumnFamily::ScriptStats, &prefix)?;
        let mut posts = snapshot.iter_prefix(ColumnFamily::ScriptPost, &prefix)?;
        let mut post = posts.next().transpose()?;
        for entry in snapshot.iter_prefix(ColumnFamily::ScriptDict, &prefix)? {
            let (key, value) = entry?;
            let (_, hash) =
                format::decode_script_dict_key(&key).ok_or(IndexError::InvalidSealMarker)?;
            let id =
                format::decode_script_dict_value(&value).ok_or(IndexError::InvalidSealMarker)?;
            let Some((stats_key, stats_value)) = stats.next().transpose()? else {
                return Ok(false);
            };
            if stats_key != format::encode_script_stats_key(source.gen_id, id) {
                return Ok(false);
            }
            scripts
                .push(hash.to_vec(), stats_value)
                .map_err(StorageError::Io)?;
            let mut found = false;
            while let Some((key, value)) = post.take() {
                let (_, script, base) = format::decode_script_post_chunk_key(&key)
                    .ok_or(IndexError::InvalidSealMarker)?;
                if script != id {
                    post = Some((key, value));
                    break;
                }
                let mut order = Vec::with_capacity(36);
                order.extend_from_slice(&hash);
                order.extend_from_slice(&base.to_be_bytes());
                scripts.push(order, value).map_err(StorageError::Io)?;
                found = true;
                post = posts.next().transpose()?;
            }
            if !found {
                return Ok(false);
            }
        }
        if stats.next().transpose()?.is_some() || post.is_some() {
            return Ok(false);
        }
    }
    Ok(true)
}

#[derive(Default)]
struct Script {
    stats: ScriptStats,
    ordinal: Option<u32>,
}

impl Script {
    fn add_stats(&mut self, value: &[u8]) -> Result<(), IndexError> {
        let add = format::decode_script_stats_value(value).ok_or(IndexError::InvalidSealMarker)?;
        let sum = |a: u64, b: u64| a.checked_add(b).ok_or(IndexError::InvalidSealMarker);
        self.stats.funded_count = sum(self.stats.funded_count, add.funded_count)?;
        self.stats.spent_count = sum(self.stats.spent_count, add.spent_count)?;
        self.stats.funded_sats = sum(self.stats.funded_sats, add.funded_sats)?;
        self.stats.spent_sats = sum(self.stats.spent_sats, add.spent_sats)?;
        Ok(())
    }

    fn append(
        &mut self,
        base: u32,
        value: &[u8],
        chunker: &mut PostingChunker,
        mut emit: impl FnMut(Vec<u8>, Vec<u8>) -> Result<(), IndexError>,
    ) -> Result<(), IndexError> {
        if self.ordinal.is_some_and(|last| last >= base) {
            return Err(IndexError::InvalidSealMarker);
        }
        let items =
            format::decode_chunk_postings(base, value).ok_or(IndexError::InvalidSealMarker)?;
        for (ordinal, flags) in items {
            let delta = ordinal - self.ordinal.unwrap_or(0);
            if let Some((key, value)) = chunker.push(delta, flags) {
                emit(key, value)?;
            }
            self.ordinal = Some(ordinal);
        }
        Ok(())
    }
}

fn script_rows(
    input: SpillSorter<'_>,
    set: &SpillSet<'_>,
    id: u64,
    store: &impl KvStore,
    dir: &Path,
) -> Result<(), IndexError> {
    let runs = input.finish().map_err(StorageError::Io)?;
    let mut entries = merge(&runs).map_err(StorageError::Io)?;
    let mut dict = Output::new(set, ColumnFamily::ScriptDict, "dict");
    let mut stats = Output::new(set, ColumnFamily::ScriptStats, "stats");
    let mut post = Output::new(set, ColumnFamily::ScriptPost, "post");
    let mut row = entries.next().transpose().map_err(StorageError::Io)?;
    while let Some((key, _)) = &row {
        let hash: [u8; 32] = key
            .as_slice()
            .try_into()
            .map_err(|_| IndexError::InvalidSealMarker)?;
        let dense = u32::try_from(dict.rows).map_err(|_| IndexError::InvalidSealMarker)?;
        let mut script = Script::default();
        let mut chunker = PostingChunker::new(id, dense);
        while let Some((key, value)) = row.as_ref().filter(|(key, _)| key.starts_with(&hash)) {
            if key.len() == hash.len() {
                script.add_stats(value)?;
            } else {
                let base = key[hash.len()..]
                    .try_into()
                    .map_err(|_| IndexError::InvalidSealMarker)?;
                script.append(u32::from_be_bytes(base), value, &mut chunker, |k, v| {
                    post.push(k, v)
                })?;
            }
            row = entries.next().transpose().map_err(StorageError::Io)?;
        }
        let (key, value) = chunker.finish().ok_or(IndexError::InvalidSealMarker)?;
        post.push(key, value)?;
        dict.push(
            format::encode_script_dict_key(id, &hash).to_vec(),
            format::encode_script_dict_value(dense).to_vec(),
        )?;
        stats.push(
            format::encode_script_stats_key(id, dense).to_vec(),
            format::encode_script_stats_value(&script.stats).to_vec(),
        )?;
    }
    for output in [dict, stats, post] {
        output.stage(store, id, dir)?;
    }
    Ok(())
}

pub(crate) struct Replacement {
    pub(crate) batch: BufferedWriteBatch,
    pub(crate) sealed: SealedGen,
    pub(crate) kept: usize,
}

// PRJ-05, PRJ-08, PRJ-09, REO-04
pub(crate) fn stage(
    store: &impl KvStore,
    state: &TailWriterState,
    capabilities: IndexCapabilities,
    scratch: &Path,
) -> Result<Option<Replacement>, IndexError> {
    let Some(group) = candidate(state) else {
        return Ok(None);
    };
    let capabilities = capabilities.without(IndexCapability::ScriptLive);
    let snapshot = store.snapshot()?;
    if !same_owners(snapshot.as_ref(), group, capabilities)? {
        return Ok(None);
    }
    let id = state.next_gen_id;
    std::fs::create_dir_all(scratch).map_err(StorageError::Io)?;
    let work = tempfile::Builder::new()
        .prefix("coalesce-")
        .tempdir_in(scratch)
        .map_err(StorageError::Io)?;
    let budget = SpillBudget::new(SORT_BYTES);
    let set = SpillSet::new(&budget, work.path().to_path_buf());
    let merge = ordered::Merge {
        snapshot: snapshot.as_ref(),
        group,
        generation: id,
        store,
        dir: work.path(),
    };
    if capabilities.contains(IndexCapability::ScriptHistory) && !merge.scripts()? {
        let mut input = set.sorter("scripts");
        if !collect_scripts(snapshot.as_ref(), group, &mut input)? {
            return Ok(None);
        }
        script_rows(input, &set, id, store, work.path())?;
    }
    for (family, name, owners) in [
        (ColumnFamily::TxDir, "tx", IndexCapabilities::HISTORICAL),
        (
            ColumnFamily::SpendDir,
            "spend",
            IndexCapabilities::SCRIPT_HISTORY,
        ),
        (
            ColumnFamily::Filters,
            "filter",
            IndexCapabilities::COMPACT_FILTERS,
        ),
    ] {
        if !owners.iter().any(|owner| capabilities.contains(owner)) {
            continue;
        }
        if matches!(family, ColumnFamily::TxDir | ColumnFamily::SpendDir)
            && merge.directory(family)?
        {
            continue;
        }
        let mut rows = Output::new(&set, family, name);
        for record in group {
            for item in snapshot.iter_prefix(family, &record.gen_id.to_be_bytes())? {
                let (mut key, value) = item?;
                key[..8].copy_from_slice(&id.to_be_bytes());
                rows.push(key, value)?;
            }
        }
        rows.stage(store, id, work.path())?;
    }
    let mut batch = store.new_batch();
    super::tail::republish_retained(snapshot.as_ref(), state, &mut batch)?;
    drop(snapshot);
    let last = group.last().ok_or(IndexError::InvalidSealMarker)?;
    let sealed = SealedGen {
        gen_id: id,
        coverage: Coverage::new(
            group[0].coverage.first_height,
            last.coverage.last_height,
            last.coverage.last_hash,
        ),
        next_ordinal: last.next_ordinal,
    };
    for source in group {
        stage_retirement(store, &mut batch, capabilities, source.gen_id)?;
    }
    let mut bounds = state.bounds();
    bounds.newest = Some(sealed);
    put_sealed_records(&mut batch, &sealed, capabilities, bounds);
    Ok(Some(Replacement {
        batch,
        sealed,
        kept: state.sealed.len() - group.len(),
    }))
}
