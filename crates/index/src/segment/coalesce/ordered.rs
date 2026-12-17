use super::{FAN_IN, SORT_BYTES, Script, SealedGen};
use crate::IndexError;
use crate::segment::format::{self, PostingChunker};
use bitcoin_rs_storage::{
    ColumnFamily, KvIter, KvPair, KvSnapshot, KvStore, StagedIngest, StorageError,
};
use std::{cmp::Reverse, collections::BinaryHeap, path::Path};

const _: () = assert!(FAN_IN <= 16);
const MAX_MASKS: usize = 1 << 21;
const POST_BUFFER_BYTES: usize = 1536 << 10;
const MAX_HEAD_BYTES: usize = 2 * format::SCRIPT_POST_CHUNK_MAX_BYTES;
const _: () = assert!(
    SORT_BYTES >= 8 << 20 && MAX_MASKS * size_of::<u16>() + 2 * POST_BUFFER_BYTES <= 7 << 20
);

pub(super) struct Merge<'a, S> {
    pub(super) snapshot: &'a dyn KvSnapshot,
    pub(super) group: &'a [SealedGen],
    pub(super) generation: u64,
    pub(super) store: &'a S,
    pub(super) dir: &'a Path,
}

struct Staged<'a> {
    install: StagedIngest<'a>,
    count: u64,
}

impl Staged<'_> {
    fn install(self) -> Result<(), IndexError> {
        if (self.install)()? != self.count {
            return Err(IndexError::InvalidSealMarker);
        }
        Ok(())
    }
}

fn stage_rows<'a>(
    store: &'a impl KvStore,
    family: ColumnFamily,
    dir: &Path,
    mut read: impl FnMut() -> Result<Option<KvPair>, IndexError>,
) -> Result<Option<Staged<'a>>, IndexError> {
    let mut end = Err(IndexError::InvalidSealMarker);
    let mut count = 0;
    let mut rows = std::iter::from_fn(|| match read() {
        Ok(Some(row)) => {
            count += 1;
            Some(row)
        }
        result => {
            end = result.map(|_| ());
            None
        }
    })
    .fuse();
    let Some(install) = store.stage_sorted(family, &mut rows, dir)? else {
        return Ok(None);
    };
    end?;
    Ok(Some(Staged { install, count }))
}

fn members(mask: u16) -> impl Iterator<Item = usize> {
    (0..FAN_IN).filter(move |i| mask & (1 << i) != 0)
}

impl<S: KvStore> Merge<'_, S> {
    fn sources(&self, family: ColumnFamily) -> Result<Vec<KvIter<'_>>, StorageError> {
        self.group
            .iter()
            .map(|s| self.snapshot.iter_prefix(family, &s.gen_id.to_be_bytes()))
            .collect()
    }

    fn merge_keys(
        &self,
        family: ColumnFamily,
        complete: &mut bool,
    ) -> impl Iterator<Item = Result<(usize, KvPair), IndexError>> {
        let mut heap = BinaryHeap::with_capacity(self.group.len());
        let mut sources = Vec::new();
        let mut read = move || -> Result<_, IndexError> {
            let fill = |i: usize,
                        stream: &mut KvIter<'_>,
                        heap: &mut BinaryHeap<_>|
             -> Result<bool, IndexError> {
                if let Some((mut key, value)) = stream.next().transpose()? {
                    if key.capacity().saturating_add(value.capacity()) > MAX_HEAD_BYTES {
                        return Ok(false);
                    }
                    *key.first_chunk_mut::<8>()
                        .ok_or(IndexError::InvalidSealMarker)? = self.generation.to_be_bytes();
                    heap.push(Reverse((key, i, value)));
                }
                Ok(true)
            };
            if sources.is_empty() {
                sources = self.sources(family)?;
                for (i, stream) in sources.iter_mut().enumerate() {
                    if !fill(i, stream, &mut heap)? {
                        return Ok(None);
                    }
                }
            }
            let Some(Reverse((key, i, value))) = heap.pop() else {
                *complete = true;
                return Ok(None);
            };
            if !fill(i, &mut sources[i], &mut heap)? {
                return Ok(None);
            }
            Ok(Some((i, (key, value))))
        };
        std::iter::from_fn(move || read().transpose()).fuse()
    }

    pub(super) fn directory(&self, family: ColumnFamily) -> Result<bool, IndexError> {
        let mut complete = false;
        let staged = {
            let mut input = self.merge_keys(family, &mut complete);
            stage_rows(self.store, family, self.dir, || {
                Ok(input.next().transpose()?.map(|(_, pair)| pair))
            })?
        };
        let Some(staged) = staged.filter(|_| complete) else {
            return Ok(false);
        };
        staged.install()?;
        Ok(true)
    }

    /// Each mask records the source generations for one script in hash order.
    /// The number of earlier masks that contain a source bit is its next local script ID.
    pub(super) fn scripts(&self) -> Result<bool, IndexError> {
        let mut masks = Vec::new();
        let Some(dict) = self.dictionary(&mut masks)? else {
            return Ok(false);
        };
        let Some(stats) = self.stats(&masks)? else {
            return Ok(false);
        };
        let Some(posts) = self.posts(&masks)? else {
            return Ok(false);
        };
        for family in [dict, stats, posts] {
            family.install()?;
        }
        Ok(true)
    }

    fn dictionary(&self, masks: &mut Vec<u16>) -> Result<Option<Staged<'_>>, IndexError> {
        let cf = ColumnFamily::ScriptDict;
        let mut complete = false;
        let mut rows = self.merge_keys(cf, &mut complete).peekable();
        let mut next_local = [0u32; FAN_IN];
        let staged = stage_rows(self.store, cf, self.dir, || {
            let Some((mut i, (key, mut value))) = rows.next().transpose()? else {
                return Ok(None);
            };
            if masks.len() == MAX_MASKS {
                return Ok(None);
            }
            format::decode_script_dict_key(&key).ok_or(IndexError::InvalidSealMarker)?;
            let mut mask = 0u16;
            loop {
                if format::decode_script_dict_value(&value) != Some(next_local[i]) {
                    return Ok(None);
                }
                mask |= 1 << i;
                next_local[i] += 1;
                if !matches!(rows.peek(), Some(Ok((_, (next, _)))) if next == &key) {
                    break;
                }
                (i, (_, value)) = rows
                    .next()
                    .transpose()?
                    .ok_or(IndexError::InvalidSealMarker)?;
            }
            let index = u32::try_from(masks.len()).map_err(|_| IndexError::InvalidSealMarker)?;
            masks.push(mask);
            Ok(Some((
                key,
                format::encode_script_dict_value(index).to_vec(),
            )))
        })?;
        drop(rows);
        Ok(staged.filter(|_| complete && !masks.is_empty()))
    }

    fn stats(&self, masks: &[u16]) -> Result<Option<Staged<'_>>, IndexError> {
        let cf = ColumnFamily::ScriptStats;
        let mut inputs = self.sources(cf)?;
        let mut next_local = [0u32; FAN_IN];
        let mut plan = (0u32..).zip(masks);
        let staged = stage_rows(self.store, cf, self.dir, || {
            let Some((index, &mask)) = plan.next() else {
                return Ok(None);
            };
            let mut script = Script::default();
            for i in members(mask) {
                let Some((key, value)) = inputs[i].next().transpose()? else {
                    return Ok(None);
                };
                if format::decode_script_stats_key(&key)
                    != Some((self.group[i].gen_id, next_local[i]))
                {
                    return Ok(None);
                }
                next_local[i] += 1;
                script.add_stats(&value)?;
            }
            let key = format::encode_script_stats_key(self.generation, index);
            Ok(Some((
                key.to_vec(),
                format::encode_script_stats_value(&script.stats).to_vec(),
            )))
        })?;
        let Some(staged) = staged.filter(|s| usize::try_from(s.count) == Ok(masks.len())) else {
            return Ok(None);
        };
        for mut input in inputs {
            if input.next().transpose()?.is_some() {
                return Ok(None);
            }
        }
        Ok(Some(staged))
    }

    fn posts(&self, masks: &[u16]) -> Result<Option<Staged<'_>>, IndexError> {
        let cf = ColumnFamily::ScriptPost;
        let mut inputs = self.sources(cf)?;
        let oversized = |row: &Option<KvPair>| {
            row.as_ref().is_some_and(|(key, value)| {
                key.len() != format::SCRIPT_POST_KEY_LEN || value.capacity() > MAX_HEAD_BYTES
            })
        };
        let mut heads = Vec::with_capacity(inputs.len());
        for stream in &mut inputs {
            let head = stream.next().transpose()?;
            if oversized(&head) {
                return Ok(None);
            }
            heads.push(head);
        }
        let mut next_local = [0u32; FAN_IN];
        let mut plan = (0u32..).zip(masks);
        let mut chunks = Vec::new();
        let mut pending = Vec::new();
        let mut complete = false;
        let staged = stage_rows(self.store, cf, self.dir, || {
            if let Some(pair) = pending.pop() {
                return Ok(Some(pair));
            }
            let Some((index, &mask)) = plan.next() else {
                complete = true;
                return Ok(None);
            };
            let mut bytes = 0usize;
            for i in members(mask) {
                let start = chunks.len();
                while let Some((key, value)) = heads[i].take() {
                    let (src, local, base) = format::decode_script_post_chunk_key(&key)
                        .ok_or(IndexError::InvalidSealMarker)?;
                    if (src, local) != (self.group[i].gen_id, next_local[i]) {
                        heads[i] = Some((key, value));
                        break;
                    }
                    bytes = bytes
                        .saturating_add(value.capacity())
                        .saturating_add(2 * size_of::<(u32, Vec<u8>)>());
                    if bytes > POST_BUFFER_BYTES {
                        return Ok(None);
                    }
                    chunks.push((base, value));
                    heads[i] = inputs[i].next().transpose()?;
                    if oversized(&heads[i]) {
                        return Ok(None);
                    }
                }
                if chunks.len() == start {
                    return Ok(None);
                }
                next_local[i] += 1;
            }
            chunks.sort_unstable_by_key(|(base, _)| *base);
            let mut chunker = PostingChunker::new(self.generation, index);
            let mut script = Script::default();
            let mut encoded = 0usize;
            for (base, value) in chunks.drain(..) {
                script.append(base, &value, &mut chunker, |k, mut v| {
                    v.shrink_to_fit();
                    encoded = encoded
                        .saturating_add(k.capacity())
                        .saturating_add(v.capacity())
                        .saturating_add(2 * size_of::<KvPair>());
                    if encoded <= POST_BUFFER_BYTES {
                        pending.push((k, v));
                    }
                    Ok(())
                })?;
                if encoded > POST_BUFFER_BYTES {
                    return Ok(None);
                }
            }
            Ok(Some(chunker.finish().ok_or(IndexError::InvalidSealMarker)?))
        })?;
        Ok(staged.filter(|_| complete && heads.iter().all(Option::is_none)))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Coverage, SpillBudget, SpillSet, collect_scripts, script_rows};
    use super::{
        ColumnFamily, IndexError, KvStore, Merge, SORT_BYTES, SealedGen, StorageError, format,
    };
    use crate::portable::TestError;
    use bitcoin_rs_storage::BufferedWriteBatch;
    use bitcoin_rs_storage::RocksDbStore;
    use format::ScriptStats;
    use format::{POSTING_FLAG_FUNDING, POSTING_FLAG_SPENDING, PostingItem};

    fn source(n: u32) -> SealedGen {
        SealedGen {
            gen_id: u64::from(n) + 1,
            coverage: Coverage::new(n, n, [0; 32]),
            next_ordinal: (n + 1) * 4096,
        }
    }

    fn put_script(
        batch: &mut BufferedWriteBatch,
        generation: u64,
        local: u32,
        hash: u8,
        base: u32,
        size: u32,
    ) {
        batch.put(
            ColumnFamily::ScriptDict,
            &format::encode_script_dict_key(generation, &[hash; 32]),
            &format::encode_script_dict_value(local),
        );
        let totals = ScriptStats {
            funded_count: size.into(),
            ..ScriptStats::default()
        };
        batch.put(
            ColumnFamily::ScriptStats,
            &format::encode_script_stats_key(generation, local),
            &format::encode_script_stats_value(&totals),
        );
        let items = (0..size)
            .map(|i| PostingItem {
                delta_ordinal: if i == 0 { base } else { 1 },
                flags: POSTING_FLAG_FUNDING,
            })
            .collect();
        for (key, value) in format::chunk_postings(generation, local, items) {
            batch.put(ColumnFamily::ScriptPost, &key, &value);
        }
    }

    // PRJ-05, PRJ-08, PRJ-09
    #[test]
    fn merged_script_rows_match_the_sorted_runs() -> Result<(), TestError> {
        let data = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let store = RocksDbStore::open(data.path())?;
        let group: Vec<_> = (0..16).map(source).collect();
        let mut batch = store.new_batch();
        for n in 0u32..16 {
            let generation = u64::from(n) + 1;
            let first = n * 4096;
            let shared = n % 2;
            put_script(&mut batch, generation, shared, 32, first, 3100);
            put_script(
                &mut batch,
                generation,
                1 - shared,
                u8::try_from(n + 64 * (1 - shared))?,
                first + 3500,
                1,
            );
        }
        store.write(batch)?;
        let snapshot = store.snapshot()?;
        let scratch = scratch.path();
        let merge = Merge {
            snapshot: snapshot.as_ref(),
            group: &group,
            generation: 17,
            store: &store,
            dir: scratch,
        };
        assert!(merge.scripts()?);
        let budget = SpillBudget::new(SORT_BYTES);
        let set = SpillSet::new(&budget, scratch.to_path_buf());
        let mut input = set.sorter("scripts");
        assert!(collect_scripts(snapshot.as_ref(), &group, &mut input)?);
        script_rows(input, &set, 18, &store, scratch)?;
        for family in [
            ColumnFamily::ScriptDict,
            ColumnFamily::ScriptStats,
            ColumnFamily::ScriptPost,
        ] {
            let rows = |id: u64| -> Result<Vec<_>, StorageError> {
                store
                    .iter_prefix(family, &id.to_be_bytes())?
                    .map(|row| {
                        let (key, value) = row?;
                        Ok((key[8..].to_vec(), value))
                    })
                    .collect()
            };
            let actual = rows(17)?;
            assert!(actual.len() >= 17);
            assert_eq!(actual, rows(18)?);
        }
        Ok(())
    }

    // PRJ-05, PRJ-08, REO-04
    #[test]
    fn abandoned_script_merge_installs_no_rows() -> Result<(), TestError> {
        let data = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let store = RocksDbStore::open(data.path())?;
        let group = [source(0)];
        let mut batch = store.new_batch();
        put_script(&mut batch, 1, 0, 0, 0, 1);
        put_script(&mut batch, 1, 1, 1, 1, 1);
        store.write(batch)?;
        let key = format::encode_script_post_chunk_key(1, 1, 1);
        let attempt = || {
            Merge {
                snapshot: store.snapshot()?.as_ref(),
                group: &group,
                generation: 2,
                store: &store,
                dir: scratch.path(),
            }
            .scripts()
        };
        let empty = || -> Result<(), TestError> {
            for family in [
                ColumnFamily::ScriptDict,
                ColumnFamily::ScriptStats,
                ColumnFamily::ScriptPost,
            ] {
                assert!(
                    store
                        .iter_prefix(family, &2u64.to_be_bytes())?
                        .next()
                        .is_none()
                );
            }
            assert!(scratch.path().read_dir()?.next().is_none());
            Ok(())
        };
        store.put(
            ColumnFamily::ScriptPost,
            &key,
            &[0, POSTING_FLAG_SPENDING].repeat(5000),
        )?;
        assert!(!attempt()?);
        empty()?;
        store.put(ColumnFamily::ScriptPost, &key, &[0x80])?;
        assert!(matches!(attempt(), Err(IndexError::InvalidSealMarker)));
        empty()?;
        store.put(ColumnFamily::ScriptPost, &key, &[0, POSTING_FLAG_SPENDING])?;
        assert!(attempt()?);
        Ok(())
    }

    // PRJ-05, PRJ-09
    #[test]
    fn oversized_directory_input_discards_the_staged_prefix() -> Result<(), TestError> {
        let data = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let store = RocksDbStore::open(data.path())?;
        let cf = ColumnFamily::TxDir;
        let key = |id, n| format::encode_tx_dir_key(id, &[n; 32], u32::from(n));
        let value = format::encode_tx_dir_value(1, 2, 3);
        let group = [source(0), source(1)];
        store.put(cf, &key(1, 1), &value)?;
        store.put(cf, &key(2, 2), &value)?;
        store.put(cf, &key(1, 3), &value)?;
        store.put(cf, &key(2, 4), &vec![0; super::MAX_HEAD_BYTES + 1])?;
        let attempt = || {
            Merge {
                snapshot: store.snapshot()?.as_ref(),
                group: &group,
                generation: 3,
                store: &store,
                dir: scratch.path(),
            }
            .directory(cf)
        };
        assert!(!attempt()?);
        assert!(store.iter_prefix(cf, &3u64.to_be_bytes())?.next().is_none());
        assert!(scratch.path().read_dir()?.next().is_none());
        store.put(cf, &key(2, 4), &value)?;
        assert!(attempt()?);
        for n in 1..=4 {
            assert_eq!(
                store.get(cf, &key(3, n))?.as_deref(),
                Some(value.as_slice())
            );
        }
        Ok(())
    }
}
