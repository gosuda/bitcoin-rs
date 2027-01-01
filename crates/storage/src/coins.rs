use std::sync::Arc;

use bitcoin_rs_consensus::primitives::Hash256;
use bytes::Bytes;
use hashbrown::{HashMap, HashSet};
use parking_lot::{Mutex, MutexGuard, RwLock};
use rayon::prelude::*;

use crate::batch::BufferedWriteBatch;
use crate::durable_head::DurableHead;
use crate::utxo::UtxoError;
use crate::utxo::record::{EncodedStatsScratch, UtxoRecord};
use crate::utxo::snapshot::{SerializedUtxoHasher, SnapshotCoin, SnapshotCoinObserver};
use crate::utxo::stats::coin_stats::COIN_STATS_KEY;
use crate::utxo::stats::{CoinStats, CoinStatsAccumulator, CoinStatsListener, StatsDelta};
use crate::{ColumnFamily, KvStore, StorageError};

pub struct CoinCommitment {
    pub hash_serialized: bitcoin_rs_consensus::primitives::Hash256,
    pub stats: CoinStats,
}

impl CoinCommitment {
    pub fn from_rows(
        rows: impl IntoIterator<Item = Result<crate::KvPair, crate::StorageError>>,
        height: u32,
        snapshot_height: Option<u32>,
    ) -> Result<Self, UtxoError> {
        let mut hasher = SerializedUtxoHasher::new();
        let mut accumulator = CoinStatsAccumulator::with_muhash(height);
        for item in rows {
            let (key_bytes, value) = item.map_err(UtxoError::Storage)?;
            let key = CoinKey::from_slice(&key_bytes)?;
            let record = UtxoRecord::from_encoded(&key, value.into_boxed_slice())?;
            let txid = record.txid();
            let mut outputs: Vec<_> = record.outputs().collect();
            outputs.sort_unstable_by_key(|output| output.vout);
            for output in outputs {
                accumulator.observe_coin(SnapshotCoin {
                    txid,
                    vout: output.vout,
                    value: output.value,
                    script_pubkey: output.script_pubkey,
                    height: output.height,
                    coinbase: output.coinbase,
                });
                hasher.add(key.0, output, snapshot_height)?;
            }
        }
        Ok(Self {
            hash_serialized: hasher.finish(),
            stats: accumulator.into_stats(),
        })
    }
}

mod cache;
pub use cache::CoinCache;

pub const COIN_KEY_LEN: usize = 32;
const INGEST_BATCH_TARGET_BYTES: u64 = 64 * 1024 * 1024;
const STATS_CHANGE_KEYS_PER_READ: usize = 4096;
const STATS_CHANGE_SMALL_ROW_BYTES: usize = 128;
const DEMAND_READ_LANES: usize = 4;
const DEMAND_READ_LANE_MIN_KEYS: usize = 256;

#[derive(Clone, Copy)]
enum EngineRead {
    CallingThread,
    PoolLanes,
}

/// Exclusive upper bound for full-keyspace scans over the `coins` family.
pub const COIN_KEYSPACE_END: &[u8] = &[0xff_u8; 64];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CoinKey(pub [u8; COIN_KEY_LEN]);

impl CoinKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, StorageError> {
        let key: [u8; COIN_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| StorageError::InvalidOperation("coin key must be exactly 32 bytes"))?;
        Ok(Self(key))
    }

    #[must_use]
    pub const fn shard(self) -> u8 {
        self.0[0]
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; COIN_KEY_LEN] {
        &self.0
    }
}

/// One final coin image per touched txid for the valid prefix of a window.
///
/// Each key's last entry is its final image; `None` commits as a delete
/// (create-and-spend txids never enter the store), `Some` as a replacement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowDelta {
    pub records: Vec<(CoinKey, Option<Bytes>)>,
}

impl WindowDelta {
    pub fn push_final(&mut self, key: CoinKey, record: Option<Bytes>) {
        self.records.push((key, record));
    }
}

/// Evidence about the prior row when a writer first stages a key.
///
/// Only `Absent` lets a later spend remove the dirty row without a delete
/// (WIN-04). `AbsentForStats` skips the prior-image read but keeps deletes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PriorCoin {
    Absent,
    AbsentForStats,
    Present,
}

#[derive(Clone, Debug)]
struct DirtyCoin {
    record: Option<Bytes>,
    prior: PriorCoin,
}

const DIRTY_ENTRY_BYTES: usize = size_of::<CoinKey>() + size_of::<DirtyCoin>();

#[derive(Default)]
struct DirtyCoins {
    entries: HashMap<CoinKey, DirtyCoin>,
    bytes: usize,
    #[cfg(debug_assertions)]
    absent_checks: HashSet<CoinKey>,
}

impl DirtyCoins {
    fn stage(&mut self, key: CoinKey, record: Option<Bytes>, prior: PriorCoin) {
        let existing_prior = self.entries.get(&key).map(|entry| entry.prior);
        #[cfg(debug_assertions)]
        if existing_prior.is_none() && prior != PriorCoin::Present {
            self.absent_checks.insert(key);
        }
        let prior = match (&record, existing_prior) {
            (None, Some(PriorCoin::Absent)) => {
                if let Some(removed) = self.entries.remove(&key) {
                    self.bytes -= entry_bytes(&removed);
                }
                return;
            }
            (None, None) if prior == PriorCoin::Absent => PriorCoin::AbsentForStats,
            (_, Some(prior)) => prior,
            (_, None) => prior,
        };
        let entry = DirtyCoin { record, prior };
        self.bytes += entry_bytes(&entry);
        if let Some(previous) = self.entries.insert(key, entry) {
            self.bytes -= entry_bytes(&previous);
        }
    }

    fn delta(&self) -> WindowDelta {
        let mut records: Vec<_> = self
            .entries
            .iter()
            .map(|(key, entry)| (*key, entry.record.clone()))
            .collect();
        records.sort_unstable_by_key(|(key, _)| *key);
        WindowDelta { records }
    }

    fn sorted_stats_rows(&self) -> Vec<(CoinKey, Option<Bytes>, bool)> {
        let mut rows: Vec<_> = self
            .entries
            .iter()
            .map(|(key, entry)| {
                (
                    *key,
                    entry.record.clone(),
                    entry.prior != PriorCoin::Present,
                )
            })
            .collect();
        rows.sort_unstable_by_key(|row| row.0);
        rows
    }
}

#[cfg(all(feature = "prevout-prefetch", feature = "test-seam"))]
fn measure_read_group(keys: usize, records: &[Option<Bytes>]) {
    metrics::counter!("storage.coins.backend_read_groups").increment(1);
    metrics::counter!("storage.coins.backend_requested_keys")
        .increment(u64::try_from(keys).unwrap_or(u64::MAX));
    let bytes = records
        .iter()
        .flatten()
        .map(|record| u64::try_from(record.len()).unwrap_or(u64::MAX))
        .sum();
    metrics::counter!("storage.coins.backend_value_bytes").increment(bytes);
}

fn entry_bytes(entry: &DirtyCoin) -> usize {
    DIRTY_ENTRY_BYTES + entry.record.as_ref().map_or(0, Bytes::len)
}

/// The coin view of the apply owner: the engine at the durable head, a
/// clean resident cache of engine rows, and the dirty records of the open
/// epoch.
///
/// Invariant: a dirty record reaches the engine only in the batch that
/// commits its epoch head (RCV-03). A dirty row with an absence hint has no
/// engine row. Committed readers never see a dirty record.
pub struct CoinStore {
    store: Arc<dyn KvStore>,
    cache: CoinCache,
    dirty: Mutex<DirtyCoins>,
    coin_stats: RwLock<Option<CoinStatsListener>>,
}

impl CoinStore {
    pub fn open(store: Arc<dyn KvStore>, budget_bytes: u64) -> Self {
        Self::open_with_charge(store, budget_bytes, None)
    }

    pub fn open_with_charge(
        store: Arc<dyn KvStore>,
        budget_bytes: u64,
        charge: Option<crate::budget::ChargeHandle>,
    ) -> Self {
        Self {
            store,
            cache: CoinCache::with_charge(budget_bytes, charge),
            dirty: Mutex::new(DirtyCoins::default()),
            coin_stats: RwLock::new(None),
        }
    }

    pub fn track_coin_stats(&self, listener: CoinStatsListener) {
        *self.coin_stats.write() = Some(listener);
    }

    pub fn append_stats(
        &self,
        batch: &mut BufferedWriteBatch,
        stats: &StatsDelta,
        head: &DurableHead,
    ) {
        if let Some(listener) = self.coin_stats.read().as_ref() {
            batch.put(
                ColumnFamily::UtxoMeta,
                COIN_STATS_KEY,
                &listener.snapshot().with_delta(stats).row(head.commit_id),
            );
        }
    }

    pub fn append_stats_at(
        &self,
        batch: &mut BufferedWriteBatch,
        stats: &StatsDelta,
        head: &DurableHead,
        height: u32,
        tx_count: u64,
    ) {
        if let Some(listener) = self.coin_stats.read().as_ref() {
            let mut snapped = listener.snapshot().with_delta(stats);
            snapped.height = height;
            snapped.tx_count = tx_count;
            batch.put(
                ColumnFamily::UtxoMeta,
                COIN_STATS_KEY,
                &snapped.row(head.commit_id),
            );
        }
    }

    pub fn committed_stats(&self, head: &DurableHead) -> Result<Option<CoinStats>, StorageError> {
        Ok(self
            .store
            .get(ColumnFamily::UtxoMeta, COIN_STATS_KEY)?
            .and_then(|row| CoinStats::from_row(&row, head)))
    }

    #[must_use]
    pub fn tracks_coin_stats(&self) -> bool {
        self.coin_stats.read().is_some()
    }

    /// Coin statistics change from the committed rows to the final rows of
    /// `delta`. When a key repeats, its last row counts. The calling thread
    /// reads the committed rows; the global pool only decodes and hashes them
    /// (BUD-04).
    pub fn stats_change(&self, delta: &WindowDelta) -> Result<StatsDelta, StorageError> {
        let mut seen = HashSet::with_capacity(delta.records.len());
        let mut rows: Vec<(CoinKey, Option<Bytes>, bool)> = delta
            .records
            .iter()
            .rev()
            .filter(|(key, _)| seen.insert(*key))
            .map(|(key, record)| (*key, record.clone(), false))
            .collect();
        rows.sort_unstable_by_key(|row| row.0);
        self.rows_stats_change(&rows)
    }

    #[cfg(debug_assertions)]
    pub(crate) fn validate_dirty_absence(&self) -> Result<(), StorageError> {
        let dirty = self.dirty.lock();
        if dirty.absent_checks.is_empty() {
            return Ok(());
        }
        let keys: Vec<&[u8]> = dirty
            .absent_checks
            .iter()
            .map(|key| key.as_bytes().as_slice())
            .collect();
        let engine = self.store.multi_get(ColumnFamily::Coins, &keys)?;
        assert!(
            engine.iter().all(Option::is_none),
            "an absence hint names a key with a committed coin row"
        );
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn dirty_stats_change(&self) -> Result<StatsDelta, StorageError> {
        let rows = self.dirty.lock().sorted_stats_rows();
        self.rows_stats_change(&rows)
    }

    pub(crate) fn dirty_delta_and_stats(
        &self,
        compute_stats: bool,
    ) -> Result<(WindowDelta, Option<StatsDelta>), StorageError> {
        if !compute_stats {
            return Ok((self.dirty_delta(), None));
        }
        let rows = self.dirty.lock().sorted_stats_rows();
        let stats = self.rows_stats_change(&rows)?;
        let records = rows
            .into_iter()
            .map(|(key, record, _)| (key, record))
            .collect();
        Ok((WindowDelta { records }, Some(stats)))
    }

    fn rows_stats_change(
        &self,
        rows: &[(CoinKey, Option<Bytes>, bool)],
    ) -> Result<StatsDelta, StorageError> {
        let mut total = StatsDelta::default();
        for chunk in rows.chunks(STATS_CHANGE_KEYS_PER_READ) {
            let known: Vec<CoinKey> = chunk.iter().filter(|row| !row.2).map(|row| row.0).collect();
            let mut before = self
                .read_rows(&known, None, EngineRead::CallingThread)?
                .into_iter();
            let mut max_row_bytes = 0;
            let images: Vec<(&CoinKey, Option<Bytes>, &Option<Bytes>)> = chunk
                .iter()
                .map(|(key, record, absent)| {
                    let before = if *absent {
                        None
                    } else {
                        before.next().flatten()
                    };
                    let row_bytes = before.as_ref().map_or(0, Bytes::len)
                        + record.as_ref().map_or(0, Bytes::len);
                    max_row_bytes = max_row_bytes.max(row_bytes);
                    (key, before, record)
                })
                .collect();
            let min_len = if max_row_bytes <= STATS_CHANGE_SMALL_ROW_BYTES {
                8
            } else {
                1
            };
            let part = images
                .par_iter()
                .with_min_len(min_len)
                .try_fold(
                    || (StatsDelta::default(), EncodedStatsScratch::default()),
                    |(mut stats, mut scratch), (key, before, record)| {
                        let txid = Hash256::from_le_bytes(key.as_bytes());
                        scratch
                            .diff_records(txid, before.as_deref(), record.as_deref(), &mut stats)
                            .map_err(|error| {
                                StorageError::IncompatibleData(format!(
                                    "coin row is not a valid UTXO record: {error:?}"
                                ))
                            })?;
                        Ok::<_, StorageError>((stats, scratch))
                    },
                )
                .map(|result| result.map(|(stats, _)| stats))
                .try_reduce(StatsDelta::default, |mut stats, part| {
                    stats.combine(&part);
                    Ok(stats)
                })?;
            total.combine(&part);
        }
        Ok(total)
    }

    /// Point-in-time image of the `coins` keyspace for streaming scans.
    ///
    /// Callers pair the snapshot with the chain-transition lock so the image
    /// and the applied head describe the same committed state.
    pub fn scan_snapshot(&self) -> Result<Box<dyn crate::KvSnapshot + '_>, StorageError> {
        self.store.snapshot()
    }

    /// Reads the apply owner's view: the dirty record of the open epoch
    /// first, then the committed state.
    pub fn get(&self, key: &CoinKey) -> Result<Option<Bytes>, StorageError> {
        if let Some(entry) = self.dirty.lock().entries.get(key) {
            return Ok(entry.record.clone());
        }
        self.get_committed(key)
    }

    pub fn get_committed(&self, key: &CoinKey) -> Result<Option<Bytes>, StorageError> {
        if let Some(cached) = self.cache.lookup(key) {
            return Ok(Some(cached));
        }
        let epoch = self.cache.epoch(key.shard());
        match self.store.get(ColumnFamily::Coins, key.as_bytes())? {
            Some(value) => {
                let value = Bytes::from(value);
                self.cache
                    .fill_after_read_guarded(key, value.clone(), epoch);
                Ok(Some(value))
            }
            None => Ok(None),
        }
    }

    pub fn multi_get(&self, keys: &[CoinKey]) -> Result<Vec<Option<Bytes>>, StorageError> {
        self.read_rows(keys, Some(self.dirty.lock()), EngineRead::PoolLanes)
    }

    fn read_engine(
        &self,
        keys: &[&[u8]],
        mode: EngineRead,
    ) -> Result<Vec<Option<Bytes>>, StorageError> {
        let lanes = match mode {
            EngineRead::PoolLanes if keys.len() >= DEMAND_READ_LANE_MIN_KEYS => keys
                .par_chunks(keys.len().div_ceil(DEMAND_READ_LANES))
                .map(|lane| self.store.multi_get(ColumnFamily::Coins, lane))
                .collect::<Vec<_>>(),
            EngineRead::PoolLanes | EngineRead::CallingThread => {
                return self.store.multi_get(ColumnFamily::Coins, keys);
            }
        };
        let mut rows = Vec::with_capacity(keys.len());
        for lane in lanes {
            rows.extend(lane?);
        }
        Ok(rows)
    }

    fn read_rows(
        &self,
        keys: &[CoinKey],
        dirty: Option<MutexGuard<'_, DirtyCoins>>,
        mode: EngineRead,
    ) -> Result<Vec<Option<Bytes>>, StorageError> {
        let mut results: Vec<Option<Bytes>> = vec![None; keys.len()];
        let mut missed_keys: Vec<&[u8]> = Vec::new();
        let mut missed: Vec<(usize, u64)> = Vec::new();
        #[cfg(all(feature = "prevout-prefetch", feature = "test-seam"))]
        let mut cache_hits = 0_u64;
        for (position, key) in keys.iter().enumerate() {
            if let Some(entry) = dirty.as_ref().and_then(|dirty| dirty.entries.get(key)) {
                results[position].clone_from(&entry.record);
                continue;
            }
            match self.cache.lookup(key) {
                Some(value) => {
                    results[position] = Some(value);
                    #[cfg(all(feature = "prevout-prefetch", feature = "test-seam"))]
                    {
                        cache_hits += 1;
                    }
                }
                None => {
                    missed_keys.push(key.as_bytes());
                    missed.push((position, self.cache.epoch(key.shard())));
                }
            }
        }
        drop(dirty);
        #[cfg(all(feature = "prevout-prefetch", feature = "test-seam"))]
        metrics::counter!("storage.coins.batch_cache_hits").increment(cache_hits);
        if !missed_keys.is_empty() {
            let resolved = self.read_engine(&missed_keys, mode);
            #[cfg(all(feature = "prevout-prefetch", feature = "test-seam"))]
            measure_read_group(missed_keys.len(), resolved.as_deref().unwrap_or_default());
            let resolved = resolved?;
            for ((position, expected_epoch), value) in missed.into_iter().zip(resolved) {
                if let Some(value) = value {
                    self.cache.fill_after_read_guarded(
                        &keys[position],
                        value.clone(),
                        expected_epoch,
                    );
                    results[position] = Some(value);
                }
            }
        }
        Ok(results)
    }

    #[cfg(all(feature = "prevout-prefetch", feature = "test-seam"))]
    pub fn prefetch_bounded(&self, keys: &[CoinKey], max_bytes: usize) {
        let mut cache_hits = 0_u64;
        let misses: Vec<_> = {
            let dirty = self.dirty.lock();
            keys.iter()
                .filter_map(|key| {
                    if dirty.entries.contains_key(key) {
                        return None;
                    }
                    if self.cache.lookup(key).is_some() {
                        cache_hits += 1;
                        return None;
                    }
                    Some((key, self.cache.epoch(key.shard())))
                })
                .collect()
        };
        metrics::counter!("storage.coins.batch_cache_hits").increment(cache_hits);
        if misses.is_empty() {
            return;
        }
        let raw_keys: Vec<&[u8]> = misses
            .iter()
            .map(|(key, _)| key.as_bytes().as_slice())
            .collect();
        let records = self
            .store
            .prefetch_values(ColumnFamily::Coins, &raw_keys, max_bytes);
        measure_read_group(misses.len(), &records);
        for ((key, epoch), value) in misses.into_iter().zip(records) {
            if let Some(value) = value {
                self.cache.fill_after_read_guarded(key, value, epoch);
            }
        }
    }

    /// Emits the window's final coin images into `batch` so they commit in the
    /// same atomic write as the durable head, undo rows, and body index.
    ///
    /// Invariant: this never mutates the resident cache; only a successful
    /// durable receipt followed by `install_committed` does.
    pub fn append_window(
        &self,
        batch: &mut BufferedWriteBatch,
        delta: &WindowDelta,
    ) -> Result<(), StorageError> {
        for (key, record) in &delta.records {
            match record {
                Some(record) => {
                    batch.put_value(ColumnFamily::Coins, key.as_bytes(), record.clone());
                }
                None => batch.delete(ColumnFamily::Coins, key.as_bytes()),
            }
        }
        Ok(())
    }

    /// Installs the delta into the resident cache and adds the statistics
    /// change to the tracked listener. The caller passes a delta whose batch already
    /// returned success; a failed or ambiguous batch must not reach this method.
    pub fn install_committed(&self, delta: &WindowDelta, stats: Option<&StatsDelta>) {
        if let (Some(stats), Some(listener)) = (stats, self.coin_stats.read().as_ref()) {
            listener.apply_delta(stats);
        }
        for (key, record) in &delta.records {
            self.cache.install(key, record.clone());
        }
    }

    /// Merges one change into the dirty records of the open epoch, by the
    /// rules of the epoch reference model (`coins_model`).
    pub fn stage(&self, key: CoinKey, record: Option<Bytes>, prior: PriorCoin) {
        self.dirty.lock().stage(key, record, prior);
    }

    #[must_use]
    pub fn dirty_bytes(&self) -> usize {
        self.dirty.lock().bytes
    }

    #[must_use]
    pub fn has_dirty(&self) -> bool {
        !self.dirty.lock().entries.is_empty()
    }

    /// One final row for each dirty key, sorted by key.
    pub(crate) fn dirty_delta(&self) -> WindowDelta {
        self.dirty.lock().delta()
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn dirty_rows(&self) -> WindowDelta {
        self.dirty_delta()
    }

    /// Drops the dirty records. The engine and the clean cache keep the
    /// state at the durable head.
    pub fn discard_dirty(&self) {
        *self.dirty.lock() = DirtyCoins::default();
    }

    pub fn note_bytes(&self, shard: u8, bytes: usize) {
        self.cache.note_bytes(shard, bytes);
    }

    pub fn evict_to_budget(&self) {
        self.cache.evict_to_budget();
    }

    pub fn ingest_chunk(&self, delta: &WindowDelta) -> Result<(), StorageError> {
        let mut batch = self.store.new_batch();
        self.append_window(&mut batch, delta)?;
        self.store.write_durable(batch)
    }

    /// Bulk-writes a strictly increasing sorted run into the `coins` keyspace.
    ///
    /// On error, earlier durable batches stay committed and the cache is
    /// cleared; the caller must not publish the namespace after an error.
    pub fn ingest_sorted(
        &self,
        records: impl Iterator<Item = (CoinKey, Bytes)>,
    ) -> Result<(), StorageError> {
        let outcome = self.write_sorted_run(records);
        self.cache.clear();
        outcome
    }

    /// Deletes every engine coin row and clears the resident cache (CMT-03).
    ///
    /// Boot recovery uses this to discard staged snapshot coins after an
    /// interrupted activation; the canonical set is rebuilt from the durable
    /// head's own replay paths.
    pub fn wipe(&self) -> Result<(), StorageError> {
        let outcome = self
            .store
            .delete_range(ColumnFamily::Coins, &[], COIN_KEYSPACE_END);
        self.cache.clear();
        outcome
    }

    fn write_sorted_run(
        &self,
        records: impl Iterator<Item = (CoinKey, Bytes)>,
    ) -> Result<(), StorageError> {
        let mut batch = self.store.new_batch();
        let mut pending_bytes = 0_u64;
        let mut previous: Option<CoinKey> = None;
        for (key, value) in records {
            if let Some(previous) = previous {
                if key <= previous {
                    return Err(StorageError::InvalidOperation(
                        "coin ingest keys must be strictly increasing",
                    ));
                }
            }
            let row_bytes = u64::try_from(COIN_KEY_LEN + value.len()).unwrap_or(u64::MAX);
            if pending_bytes > 0 && pending_bytes + row_bytes > INGEST_BATCH_TARGET_BYTES {
                let full = std::mem::take(&mut batch);
                self.store.write_durable(full)?;
                pending_bytes = 0;
            }
            batch.put_value(ColumnFamily::Coins, key.as_bytes(), value);
            pending_bytes += row_bytes;
            previous = Some(key);
        }
        if pending_bytes > 0 {
            self.store.write_durable(batch)?;
        }
        Ok(())
    }
    #[must_use]
    pub fn store(&self) -> &Arc<dyn KvStore> {
        &self.store
    }

    pub fn commitment(
        &self,
        height: u32,
        snapshot_height: Option<u32>,
    ) -> Result<CoinCommitment, UtxoError> {
        let rows = self
            .store
            .iter_prefix(ColumnFamily::Coins, &[])
            .map_err(UtxoError::Storage)?;
        CoinCommitment::from_rows(rows, height, snapshot_height)
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn cache(&self) -> &CoinCache {
        &self.cache
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod commitment_tests {
    use super::*;
    use crate::MemoryKvStore;
    use crate::utxo::record::{OneUtxoOut, OwnedUtxoOut, UtxoRecord};
    use bitcoin_rs_consensus::primitives::Hash256;

    fn output(vout: u32) -> OwnedUtxoOut {
        OwnedUtxoOut::new(
            vout,
            1_000 + u64::from(vout),
            vec![0x51, u8::try_from(vout).expect("vout fits a byte")],
            false,
            5,
        )
    }
    fn engine_with(record: &UtxoRecord) -> CoinStore {
        let coins = CoinStore::open(Arc::new(MemoryKvStore::new()), 1 << 20);
        let mut delta = WindowDelta::default();
        delta.push_final(
            CoinKey(record.txid().to_le_bytes()),
            Some(Bytes::copy_from_slice(record.bytes())),
        );
        coins.ingest_chunk(&delta).expect("ingest");
        coins
    }

    // WIN-03
    #[cfg(debug_assertions)]
    #[test]
    fn stats_feed_refuses_an_absent_hint_for_an_engine_coin() {
        let record =
            UtxoRecord::from_owned_outputs(Hash256::from_le_bytes(&[9_u8; 32]), &[output(0)])
                .expect("record");
        let key = CoinKey(record.txid().to_le_bytes());
        for cancel_before_commit in [false, true] {
            let coins = Arc::new(engine_with(&record));
            let authority =
                crate::CommitAuthority::new(Arc::clone(coins.store()), Arc::clone(&coins));
            assert!(!coins.tracks_coin_stats());
            if cancel_before_commit {
                coins.stage(
                    key,
                    Some(Bytes::copy_from_slice(record.bytes())),
                    PriorCoin::Absent,
                );
                coins.stage(key, None, PriorCoin::Present);
                assert!(!coins.has_dirty());
            } else {
                coins.stage(key, None, PriorCoin::AbsentForStats);
            }
            let prefix = crate::AcceptedPrefix {
                expected_head: None,
                next_head: DurableHead {
                    commit_id: 1,
                    height: 5,
                    tip: Hash256::default(),
                    chain_tx_count: 1,
                    body_extent: None,
                    undo_extent: None,
                },
                undo_rows: Vec::new(),
                body_rows: Vec::new(),
                attestation: None,
            };

            let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                authority.commit_prefix(prefix.clone())
            }));
            assert!(refused.is_err());
            assert_eq!(
                coins
                    .store()
                    .get(ColumnFamily::Coins, key.as_bytes())
                    .expect("committed coin read")
                    .as_deref(),
                Some(record.bytes())
            );
            assert!(
                coins
                    .store()
                    .get(
                        ColumnFamily::UtxoMeta,
                        crate::durable_head::DURABLE_HEAD_KEY
                    )
                    .expect("durable head read")
                    .is_none()
            );
            coins.discard_dirty();
            coins.stage(key, None, PriorCoin::Present);
            let receipt = authority
                .commit_prefix(prefix)
                .expect("valid epoch commits");
            assert_eq!((receipt.commit_id(), receipt.height()), (1, 5));
            assert!(
                coins
                    .store()
                    .get(ColumnFamily::Coins, key.as_bytes())
                    .expect("committed coin read")
                    .is_none()
            );
        }
    }

    #[test]
    fn commitment_is_independent_of_stored_output_order() {
        let txid = Hash256::from_le_bytes(&[7_u8; 32]);
        let unsorted = UtxoRecord::from_owned_outputs(txid, &[output(2), output(0), output(1)])
            .expect("record");
        let sorted = UtxoRecord::from_owned_outputs(txid, &[output(0), output(1), output(2)])
            .expect("record");
        let from_unsorted = engine_with(&unsorted)
            .commitment(10, None)
            .expect("commitment");
        let from_sorted = engine_with(&sorted)
            .commitment(10, None)
            .expect("commitment");
        assert_eq!(from_unsorted.hash_serialized, from_sorted.hash_serialized);
    }

    #[test]
    fn commitment_matches_an_independent_fold_of_the_coin_list() {
        let coin_list = vec![
            (
                Hash256::from_le_bytes(&[3_u8; 32]),
                vec![
                    OwnedUtxoOut::new(0, 900, vec![0x51], false, 5),
                    OwnedUtxoOut::new(2, 700, vec![0x52, 0x53], true, 7),
                ],
            ),
            (
                Hash256::from_le_bytes(&[1_u8; 32]),
                vec![OwnedUtxoOut::new(1, 1_500, vec![0x54], false, 2)],
            ),
            (
                Hash256::from_le_bytes(&[2_u8; 32]),
                vec![
                    OwnedUtxoOut::new(0, 10, vec![0x55], false, 1),
                    OwnedUtxoOut::new(1, 20, vec![0x56], false, 1),
                    OwnedUtxoOut::new(3, 30, vec![], true, 4),
                ],
            ),
        ];
        let coins = CoinStore::open(Arc::new(MemoryKvStore::new()), 1 << 20);
        let mut delta = WindowDelta::default();
        for (txid, outputs) in &coin_list {
            let record = UtxoRecord::from_owned_outputs(*txid, outputs).expect("record");
            delta.push_final(
                CoinKey(txid.to_le_bytes()),
                Some(Bytes::copy_from_slice(record.bytes())),
            );
        }
        coins.ingest_chunk(&delta).expect("ingest");

        let mut coins_by_key: Vec<(Hash256, &OwnedUtxoOut)> = coin_list
            .iter()
            .flat_map(|(txid, outputs)| outputs.iter().map(move |output| (*txid, output)))
            .collect();
        coins_by_key.sort_by_key(|(txid, output)| (txid.to_le_bytes(), output.vout));
        let mut hasher = SerializedUtxoHasher::new();
        let mut accumulator = CoinStatsAccumulator::with_muhash(10);
        for (txid, output) in coins_by_key {
            hasher
                .add(
                    txid.to_le_bytes(),
                    OneUtxoOut {
                        vout: output.vout,
                        value: output.value,
                        script_pubkey: &output.script_pubkey,
                        coinbase: output.coinbase,
                        height: output.height,
                    },
                    None,
                )
                .expect("hash");
            accumulator.observe_coin(SnapshotCoin {
                txid,
                vout: output.vout,
                value: output.value,
                script_pubkey: &output.script_pubkey,
                height: output.height,
                coinbase: output.coinbase,
            });
        }

        let commitment = coins.commitment(10, None).expect("commitment");
        assert_eq!(commitment.hash_serialized, hasher.finish());
        assert_eq!(commitment.stats, accumulator.into_stats());
        assert_eq!(commitment.stats.utxo_count, 6);
    }

    #[test]
    fn commitment_uses_the_whole_key_and_rejects_malformed_rows() {
        let txid = Hash256::from_le_bytes(&[5_u8; 32]);
        let record = UtxoRecord::from_owned_outputs(txid, &[output(0)]).expect("record");
        let original = engine_with(&record).commitment(10, None).expect("original");
        let mut other_key = txid.to_le_bytes();
        other_key[31] ^= 1;
        let moved = CoinCommitment::from_rows(
            [Ok((other_key.to_vec(), record.bytes().to_vec()))],
            10,
            None,
        )
        .expect("same outputs under a different txid");
        assert_ne!(original.hash_serialized, moved.hash_serialized);
        assert_ne!(original.stats.muhash, moved.stats.muhash);

        for len in [31, 33] {
            let rows = [Ok((vec![5_u8; len], record.bytes().to_vec()))];
            assert!(matches!(
                CoinCommitment::from_rows(rows, 10, None),
                Err(UtxoError::Storage(StorageError::InvalidOperation(_)))
            ));
        }

        let store = Arc::new(MemoryKvStore::new());
        store
            .put(ColumnFamily::Coins, &txid.to_le_bytes(), &[0xff; 3])
            .expect("put");
        let coin_store = CoinStore::open(store, 1 << 20);
        assert!(matches!(
            coin_store.commitment(10, None),
            Err(UtxoError::CorruptRecord)
        ));
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "test fixtures panic on setup failure")]
mod stats_change_tests {
    use super::*;
    use crate::utxo::record::OwnedUtxoOut;
    use crate::{
        KvIter, KvSnapshot, MemoryKvStore, PersistFault, PrefixScan, PrefixScanLimit,
        WriteCondition,
    };
    use std::path::Path;
    use std::thread::ThreadId;

    struct CoinRead {
        thread: ThreadId,
        pool_worker: bool,
        keys: usize,
        sorted: bool,
        first_key: Option<CoinKey>,
        last_key: Option<CoinKey>,
    }

    struct ReadThreads {
        inner: MemoryKvStore,
        coin_reads: Mutex<Vec<CoinRead>>,
    }

    impl ReadThreads {
        fn note(&self, cf: ColumnFamily, keys: &[&[u8]]) {
            if cf == ColumnFamily::Coins {
                let to_coin_key = |raw: &&[u8]| <[u8; 32]>::try_from(*raw).ok().map(CoinKey);
                self.coin_reads.lock().push(CoinRead {
                    thread: std::thread::current().id(),
                    pool_worker: rayon::current_thread_index().is_some(),
                    keys: keys.len(),
                    sorted: keys.windows(2).all(|pair| pair[0] < pair[1]),
                    first_key: keys.first().and_then(to_coin_key),
                    last_key: keys.last().and_then(to_coin_key),
                });
            }
        }
    }

    impl KvStore for ReadThreads {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.note(cf, &[key]);
            self.inner.get(cf, key)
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

        fn new_batch(&self) -> BufferedWriteBatch {
            self.inner.new_batch()
        }

        fn write(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
            self.inner.write(batch)
        }

        fn write_durable_if(
            &self,
            conditions: &[WriteCondition<'_>],
            batch: BufferedWriteBatch,
        ) -> Result<bool, StorageError> {
            self.inner.write_durable_if(conditions, batch)
        }

        fn flush(&self) -> Result<(), StorageError> {
            self.inner.flush()
        }

        fn snapshot(&self) -> Result<Box<dyn KvSnapshot + '_>, StorageError> {
            self.inner.snapshot()
        }

        fn multi_get(
            &self,
            cf: ColumnFamily,
            keys: &[&[u8]],
        ) -> Result<Vec<Option<Bytes>>, StorageError> {
            self.note(cf, keys);
            self.inner.multi_get(cf, keys)
        }

        fn ingest_sorted(
            &self,
            cf: ColumnFamily,
            rows: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
            scratch: &Path,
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

        fn checkpoint(&self, dir: &Path) -> Result<(), StorageError> {
            self.inner.checkpoint(dir)
        }

        fn engine_cache_bytes(&self) -> u64 {
            self.inner.engine_cache_bytes()
        }

        fn arm_persist_fault(&self, fault: PersistFault) {
            self.inner.arm_persist_fault(fault);
        }
    }

    fn row(seed: u16, amount: u64) -> (CoinKey, Bytes) {
        let [low, high] = seed.to_le_bytes();
        let mut txid_bytes = [0x5a; 32];
        txid_bytes[..2].copy_from_slice(&[low, high]);
        let txid = Hash256::from_le_bytes(&txid_bytes);
        let record = UtxoRecord::from_owned_outputs(
            txid,
            &[OwnedUtxoOut::new(
                0,
                amount,
                vec![0x51, low, high],
                false,
                9,
            )],
        )
        .expect("record");
        (
            CoinKey(txid.to_le_bytes()),
            Bytes::copy_from_slice(record.bytes()),
        )
    }

    fn store_with(seeds: std::ops::RangeInclusive<u16>) -> Arc<ReadThreads> {
        let store = Arc::new(ReadThreads {
            inner: MemoryKvStore::new(),
            coin_reads: Mutex::new(Vec::new()),
        });
        for seed in seeds {
            let (key, bytes) = row(seed, 1_000);
            store
                .put(ColumnFamily::Coins, key.as_bytes(), &bytes)
                .expect("engine row");
        }
        store
    }

    fn owned(rows: &[Option<Bytes>]) -> Vec<Option<Vec<u8>>> {
        rows.iter()
            .map(|row| row.as_deref().map(<[u8]>::to_vec))
            .collect()
    }

    // BUD-04
    #[test]
    fn demand_reads_of_256_or_more_missing_keys_run_in_four_ordered_pool_lanes() {
        let store = store_with(1..=300);
        let engine: Arc<dyn KvStore> = Arc::<ReadThreads>::clone(&store);
        let keys: Vec<CoinKey> = (1..=300)
            .flat_map(|seed| [row(seed, 1_000).0, row(seed + 1_000, 1_000).0])
            .collect();
        let expected: Vec<Option<Vec<u8>>> = keys
            .iter()
            .map(|key| {
                store
                    .inner
                    .get(ColumnFamily::Coins, key.as_bytes())
                    .expect("reference read")
            })
            .collect();

        let rows = CoinStore::open(Arc::clone(&engine), 1 << 20)
            .multi_get(&keys)
            .expect("lane read");
        assert_eq!(owned(&rows), expected);
        let mut lanes: Vec<(bool, usize)> = store
            .coin_reads
            .lock()
            .iter()
            .map(|read| (read.pool_worker, read.keys))
            .collect();
        lanes.sort_unstable();
        assert_eq!(lanes, vec![(true, 150); 4]);

        store.coin_reads.lock().clear();
        let rows = CoinStore::open(engine, 1 << 20)
            .multi_get(&keys[..255])
            .expect("caller read");
        assert_eq!(owned(&rows), &expected[..255]);
        let reads: Vec<(ThreadId, bool, usize)> = store
            .coin_reads
            .lock()
            .iter()
            .map(|read| (read.thread, read.pool_worker, read.keys))
            .collect();
        assert_eq!(reads, vec![(std::thread::current().id(), false, 255)]);
    }

    // BUD-04
    #[test]
    fn committed_reads_of_the_stats_change_run_on_the_calling_thread() {
        let store = store_with(1..=600);
        let engine: Arc<dyn KvStore> = Arc::<ReadThreads>::clone(&store);
        let coins = CoinStore::open(engine, 1 << 20);
        let delta = WindowDelta {
            records: (1..=300)
                .map(|seed| {
                    let (key, bytes) = row(seed, 2_000);
                    (key, Some(bytes))
                })
                .collect(),
        };
        let caller = std::thread::current().id();
        let all_on_caller = || {
            let reads = store.coin_reads.lock();
            !reads.is_empty() && reads.iter().all(|read| read.thread == caller)
        };
        coins.stats_change(&delta).expect("batch change");
        assert!(
            all_on_caller(),
            "every committed read of a batch change runs on the calling thread"
        );
        store.coin_reads.lock().clear();
        let (fresh_key, fresh_row) = row(1_000, 5);
        coins.stage(fresh_key, Some(fresh_row), PriorCoin::Absent);
        for seed in 301..=600 {
            coins.stage(row(seed, 1_000).0, None, PriorCoin::Present);
        }
        coins.dirty_stats_change().expect("epoch change");
        assert!(
            all_on_caller(),
            "every committed read of an epoch change runs on the calling thread"
        );
    }

    #[test]
    fn stats_change_and_dirty_stats_change_read_sorted_non_overlapping_key_chunks() {
        let total_keys = 5_000_u16;
        let store = store_with(1..=total_keys);
        let engine: Arc<dyn KvStore> = Arc::<ReadThreads>::clone(&store);
        let coins = CoinStore::open(engine, 1 << 20);

        let delta = WindowDelta {
            records: (1..=total_keys)
                .map(|seed| {
                    let (key, bytes) = row(seed, 2_000);
                    (key, Some(bytes))
                })
                .collect(),
        };
        let from_delta = coins.stats_change(&delta).expect("sorted batch stats");
        {
            let reads = store.coin_reads.lock();
            assert_eq!(reads.len(), 2);
            assert_eq!(reads[0].keys, STATS_CHANGE_KEYS_PER_READ);
            assert_eq!(
                reads[1].keys,
                usize::from(total_keys) - STATS_CHANGE_KEYS_PER_READ
            );
            assert!(reads.iter().all(|read| read.sorted));
            assert!(reads[0].last_key < reads[1].first_key);
        }

        coins.cache().clear();
        store.coin_reads.lock().clear();
        for seed in (1..=total_keys).rev() {
            let (key, bytes) = row(seed, 2_000);
            coins.stage(key, Some(bytes), PriorCoin::Present);
        }
        let (dirty_delta, from_dirty) = coins
            .dirty_delta_and_stats(true)
            .expect("sorted epoch stats");
        assert_eq!(dirty_delta.records.len(), usize::from(total_keys));
        assert!(
            dirty_delta
                .records
                .windows(2)
                .all(|pair| pair[0].0 < pair[1].0)
        );
        assert_eq!(from_dirty.expect("stats present"), from_delta);
        {
            let reads = store.coin_reads.lock();
            assert_eq!(reads.len(), 2);
            assert_eq!(reads[0].keys, STATS_CHANGE_KEYS_PER_READ);
            assert_eq!(
                reads[1].keys,
                usize::from(total_keys) - STATS_CHANGE_KEYS_PER_READ
            );
            assert!(reads.iter().all(|read| read.sorted));
            assert!(reads[0].last_key < reads[1].first_key);
        }
    }
}

#[cfg(all(test, feature = "prevout-prefetch", feature = "test-seam"))]
mod prefetch_tests {
    use super::{CoinKey, CoinStore, ColumnFamily, KvStore, PriorCoin, StorageError};
    use crate::MemoryKvStore;
    use std::sync::Arc;

    #[test]
    fn dirty_tombstone_does_not_displace_a_clean_prefetch_hint() -> Result<(), StorageError> {
        let db = Arc::new(MemoryKvStore::new());
        let keys = [CoinKey([1; 32]), CoinKey([2; 32])];
        db.put(ColumnFamily::Coins, keys[0].as_bytes(), b"stale")?;
        db.put(ColumnFamily::Coins, keys[1].as_bytes(), b"clean")?;
        let coins = CoinStore::open(db, 1 << 20);
        coins.stage(keys[0], None, PriorCoin::Present);
        coins.prefetch_bounded(&keys, b"clean".len());
        assert!(coins.get(&keys[0])?.is_none());
        assert_eq!(
            coins.cache().lookup(&keys[1]).as_deref(),
            Some(b"clean".as_slice())
        );
        Ok(())
    }

    #[test]
    fn oversized_prefetch_retains_earlier_hints_and_defers_the_large_value_to_demand()
    -> Result<(), StorageError> {
        let directory = tempfile::tempdir()?;
        let db = Arc::new(crate::rocksdb_impl::RocksDbStore::open(directory.path())?);
        let keys = [CoinKey([1; 32]), CoinKey([2; 32])];
        let oversized = vec![0xab; 128 * 1024];
        db.put(ColumnFamily::Coins, keys[0].as_bytes(), b"small")?;
        db.put(ColumnFamily::Coins, keys[1].as_bytes(), &oversized)?;
        let coins = CoinStore::open(db, 1024 * 1024);
        coins.prefetch_bounded(&keys, 64);
        assert_eq!(
            coins.cache().lookup(&keys[0]).as_deref(),
            Some(b"small".as_slice())
        );
        assert!(coins.cache().lookup(&keys[1]).is_none());
        assert_eq!(coins.get(&keys[1])?.as_deref(), Some(oversized.as_slice()));
        Ok(())
    }
}
