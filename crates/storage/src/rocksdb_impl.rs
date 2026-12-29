use crate::batch::{BatchOp, BufferedWriteBatch};
use bytes::Bytes;
use rust_rocksdb::checkpoint::Checkpoint;
use rust_rocksdb::{
    BlockBasedIndexType, BlockBasedOptions, BlockBasedPinningTier, BottommostLevelCompaction,
    Cache, ColumnFamilyDescriptor, CompactOptions, DBCompressionType, Direction, FlushOptions,
    IngestExternalFileOptions, IteratorMode, Options, PrefixRange, ReadOptions, SstFileWriter,
    WriteBatch as RocksWriteBatch, WriteBufferManager, WriteOptions,
};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::trait_::WriteDurability;
use crate::{ColumnFamily, KvSnapshot, KvStore, StorageError, WriteCondition};

const DEFAULT_BLOCK_SIZE: usize = 4 * 1024 * 1024;
const POINT_READ_BLOCK_SIZE: usize = 64 * 1024;
pub const ROCKSDB_DEFAULT_CACHE_BYTES: u64 = 256 * 1024 * 1024;
const LEGACY_COLUMN_FAMILIES: [&str; 1] = ["coin_records"];
const FILTER_BITS_PER_KEY: f64 = 10.0;
const BLOOM_BEFORE_LEVEL: i32 = 0;
const WRITE_BUFFER_SIZE: usize = 128 << 20;

const fn level_compression(cf: ColumnFamily) -> DBCompressionType {
    match cf {
        ColumnFamily::Coins => DBCompressionType::None,
        _ => DBCompressionType::Lz4,
    }
}

const fn bottommost_compression(cf: ColumnFamily) -> DBCompressionType {
    match cf {
        ColumnFamily::Coins => DBCompressionType::None,
        _ => DBCompressionType::Zstd,
    }
}

const COIN_BLOCK_SIZE: usize = 8 * 1024;
const GENERATION_FAMILIES: [ColumnFamily; 6] = [
    ColumnFamily::TxDir,
    ColumnFamily::ScriptDict,
    ColumnFamily::ScriptPost,
    ColumnFamily::SpendDir,
    ColumnFamily::ScriptStats,
    ColumnFamily::Filters,
];
const TAIL_LOG_START: &[u8] = b"tail/log/";
const TAIL_LOG_END: &[u8] = b"tail/log0";
const TAIL_COMPACTION_INTERVAL: u64 = 8;
const MAX_GENERATIONS_PER_COMPACTION: u64 = 16;

fn generation_range(cf: ColumnFamily, start: &[u8], end: &[u8]) -> Option<(u64, u64)> {
    if !GENERATION_FAMILIES.contains(&cf) {
        return None;
    }
    let start = u64::from_be_bytes(start.try_into().ok()?);
    let end = u64::from_be_bytes(end.try_into().ok()?);
    (start < end && end - start <= MAX_GENERATIONS_PER_COMPACTION).then_some((start, end))
}

fn tail_log_range(cf: ColumnFamily, start: &[u8], end: &[u8]) -> bool {
    cf == ColumnFamily::IdxMeta && start >= TAIL_LOG_START && start < end && end <= TAIL_LOG_END
}

#[derive(Default)]
struct IndexDeletes {
    tail: bool,
    retired: Vec<(ColumnFamily, u64, u64)>,
}

impl IndexDeletes {
    fn record(&mut self, cf: ColumnFamily, start: &[u8], end: &[u8]) {
        if let Some((first, limit)) = generation_range(cf, start, end) {
            if first == 0 && limit == 1 {
                self.tail = true;
            } else {
                self.retired.push((cf, first, limit));
            }
        } else if tail_log_range(cf, start, end) {
            self.tail = true;
        }
    }

    fn reclaim(mut self, store: &RocksDbStore) {
        if self.tail
            && store.tail_cuts.fetch_add(1, Ordering::SeqCst) % TAIL_COMPACTION_INTERVAL
                == TAIL_COMPACTION_INTERVAL - 1
        {
            for cf in GENERATION_FAMILIES {
                store.compact_range(cf, &0_u64.to_be_bytes(), &1_u64.to_be_bytes());
            }
            store.compact_range(ColumnFamily::IdxMeta, TAIL_LOG_START, TAIL_LOG_END);
        }

        if self.retired.is_empty() {
            return;
        }
        self.retired
            .sort_unstable_by_key(|&(cf, start, end)| (cf.index(), start, end));
        let mut ranges = self.retired.into_iter().peekable();
        while let Some((cf, first, mut limit)) = ranges.next() {
            while let Some((_, _, end)) = ranges.next_if(|&(family, start, end)| {
                family == cf && start <= limit && end - first <= MAX_GENERATIONS_PER_COMPACTION
            }) {
                limit = limit.max(end);
            }
            store.compact_range(cf, &first.to_be_bytes(), &limit.to_be_bytes());
        }
    }
}

/// The table format of every SST file, from a flush, a compaction, or `ingest_sorted`.
///
/// A flush writes a Bloom filter. Each other file gets a Ribbon filter with the false
/// positive rate of a Bloom filter at `FILTER_BITS_PER_KEY`.
fn table_options(cf: ColumnFamily, cache: &Cache) -> BlockBasedOptions {
    let mut table_options = BlockBasedOptions::default();
    let partitioned = matches!(cf, ColumnFamily::ScriptLive | ColumnFamily::IdxMeta)
        || GENERATION_FAMILIES.contains(&cf);
    table_options.set_block_size(match cf {
        ColumnFamily::Coins => COIN_BLOCK_SIZE,
        ColumnFamily::BlockBodies => POINT_READ_BLOCK_SIZE,
        _ if partitioned => POINT_READ_BLOCK_SIZE,
        _ => DEFAULT_BLOCK_SIZE,
    });
    if partitioned {
        table_options.set_index_type(BlockBasedIndexType::TwoLevelIndexSearch);
        table_options.set_partition_filters(true);
    }
    if cf == ColumnFamily::Coins {
        table_options.set_unpartitioned_pinning_tier(BlockBasedPinningTier::FlushAndSimilar);
    }
    table_options.set_hybrid_ribbon_filter(FILTER_BITS_PER_KEY, BLOOM_BEFORE_LEVEL);
    table_options.set_block_cache(cache);
    table_options.set_cache_index_and_filter_blocks(true);
    table_options
}

pub struct RocksDbResources {
    cache: Cache,
    write_buffers: WriteBufferManager,
    charge: crate::budget::ChargeHandle,
    bytes: u64,
}

impl RocksDbResources {
    pub fn new(bytes: u64, charge: crate::budget::ChargeHandle) -> Result<Self, StorageError> {
        let native_bytes = usize::try_from(bytes).map_err(StorageError::backend)?;
        let write_bytes = native_bytes / 4;
        if write_bytes == 0 {
            return Err(StorageError::InvalidOperation(
                "RocksDB resource allowance is too small",
            ));
        }
        charge.charge(bytes).map_err(StorageError::backend)?;
        let cache_bytes = native_bytes - write_bytes;
        metrics::gauge!("storage.cache_capacity_bytes", "backend" => "rocksdb").set(
            bitcoin_rs_consensus::primitives::u64_to_f64(
                u64::try_from(cache_bytes).unwrap_or(u64::MAX),
            ),
        );
        Ok(Self {
            cache: Cache::new_lru_cache(cache_bytes),
            write_buffers: WriteBufferManager::new_write_buffer_manager(write_bytes, true),
            charge,
            bytes,
        })
    }
}

impl Drop for RocksDbResources {
    fn drop(&mut self) {
        self.charge.release(self.bytes);
    }
}

pub struct RocksDbStore {
    db: rust_rocksdb::DB,
    write_lock: parking_lot::Mutex<()>,
    tail_cuts: AtomicU64,
    body_locator_generation: AtomicU64,
    cache: Cache,
    resources: Option<Arc<RocksDbResources>>,
    #[cfg(any(test, feature = "test-seam"))]
    faults: crate::trait_::PersistFaultSlot,
    /// Last field: drops after the database handle above has closed.
    guard: Option<crate::StoreGuard>,
}

#[cfg(target_os = "linux")]
fn tmpfs_probe_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
        Some(parent) => parent,
        None => path,
    }
}

impl RocksDbStore {
    #[must_use]
    pub fn guarded_by(self, guard: crate::StoreGuard) -> Self {
        assert!(
            self.guard.is_none(),
            "a RocksDB store takes exactly one lifetime guard"
        );
        Self {
            guard: Some(guard),
            ..self
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_cache(path, ROCKSDB_DEFAULT_CACHE_BYTES)
    }

    pub fn open_with_cache(path: impl AsRef<Path>, cache_bytes: u64) -> Result<Self, StorageError> {
        let cache_bytes = if cache_bytes == 0 {
            ROCKSDB_DEFAULT_CACHE_BYTES
        } else {
            cache_bytes
        };
        let cache_bytes = usize::try_from(cache_bytes).unwrap_or(usize::MAX);
        metrics::gauge!("storage.cache_capacity_bytes", "backend" => "rocksdb").set(
            bitcoin_rs_consensus::primitives::u64_to_f64(
                u64::try_from(cache_bytes).unwrap_or(u64::MAX),
            ),
        );
        Self::open_configured(path.as_ref(), Cache::new_lru_cache(cache_bytes), None)
    }

    pub fn open_shared(
        path: impl AsRef<Path>,
        resources: Arc<RocksDbResources>,
    ) -> Result<Self, StorageError> {
        Self::open_configured(path.as_ref(), resources.cache.clone(), Some(resources))
    }

    fn open_configured(
        path: &Path,
        cache: Cache,
        resources: Option<Arc<RocksDbResources>>,
    ) -> Result<Self, StorageError> {
        let mut db_options = Options::default();
        db_options.create_if_missing(true);
        db_options.create_missing_column_families(true);
        db_options.set_compression_type(DBCompressionType::Lz4);
        db_options.set_atomic_flush(false);
        if std::thread::available_parallelism().is_ok_and(|cpus| cpus.get() >= 4) {
            db_options.set_max_background_jobs(4);
        }
        #[cfg(target_os = "linux")]
        {
            const TMPFS_MAGIC: rustix::fs::FsWord = 0x0102_1994;
            let filesystem = rustix::fs::statfs(path).or_else(|error| match error {
                rustix::io::Errno::NOENT => rustix::fs::statfs(tmpfs_probe_parent(path)),
                _ => Err(error),
            });
            if filesystem.is_ok_and(|fs| fs.f_type == TMPFS_MAGIC) {
                db_options.set_allow_fallocate(false);
            }
        }

        let write_buffer_size = resources.as_ref().map_or(WRITE_BUFFER_SIZE, |resources| {
            db_options.set_write_buffer_manager(&resources.write_buffers);
            WRITE_BUFFER_SIZE.min((resources.write_buffers.get_buffer_size() / 4).max(1))
        });
        let sst_options_for = |cf: ColumnFamily| {
            let mut options = Options::default();
            options.set_compression_type(level_compression(cf));
            options.set_write_buffer_size(write_buffer_size);
            options.set_level_compaction_dynamic_level_bytes(true);
            if cf == ColumnFamily::IdxMeta || GENERATION_FAMILIES.contains(&cf) {
                options.add_compact_on_deletion_collector_factory(4096, 1024, 0.25);
                options.set_memtable_max_range_deletions(16);
            }
            options.set_block_based_table_factory(&table_options(cf, &cache));
            options
        };

        let on_disk = rust_rocksdb::DB::list_cf(&db_options, path).unwrap_or_default();
        let legacy = LEGACY_COLUMN_FAMILIES
            .iter()
            .filter(|name| on_disk.iter().any(|found| found == *name))
            .map(|name| {
                ColumnFamilyDescriptor::new(*name, sst_options_for(ColumnFamily::UndoData))
            });
        let descriptors = ColumnFamily::ALL
            .iter()
            .copied()
            .map(|cf| {
                let mut options = sst_options_for(cf);
                options.set_bottommost_compression_type(bottommost_compression(cf));
                ColumnFamilyDescriptor::new(cf.name(), options)
            })
            .chain(legacy);
        let db = rust_rocksdb::DB::open_cf_descriptors(&db_options, path, descriptors)
            .map_err(StorageError::backend)?;
        Ok(Self {
            db,
            write_lock: parking_lot::Mutex::new(()),
            tail_cuts: AtomicU64::new(0),
            body_locator_generation: AtomicU64::new(0),
            cache,
            resources,
            #[cfg(any(test, feature = "test-seam"))]
            faults: crate::trait_::PersistFaultSlot::default(),
            guard: None,
        })
    }

    fn cf_handle(&self, cf: ColumnFamily) -> Result<&rust_rocksdb::ColumnFamily, StorageError> {
        self.db
            .cf_handle(cf.name())
            .ok_or(StorageError::UnknownColumnFamily(cf))
    }

    fn rocks_batch(
        &self,
        batch: BufferedWriteBatch,
    ) -> Result<(RocksWriteBatch, IndexDeletes), StorageError> {
        let mut rocks_batch = RocksWriteBatch::default();
        let mut deletes = IndexDeletes::default();
        let mut handles = [None; ColumnFamily::ALL.len()];
        for op in batch.ops {
            match op {
                BatchOp::Put { cf, key, value } => {
                    rocks_batch.put_cf(cached_cf_handle(self, &mut handles, cf)?, key, value);
                }
                BatchOp::Delete { cf, key } => {
                    rocks_batch.delete_cf(cached_cf_handle(self, &mut handles, cf)?, key);
                }
                BatchOp::DeleteRange { cf, start, end } => {
                    deletes.record(cf, &start, &end);
                    rocks_batch.delete_range_cf(
                        cached_cf_handle(self, &mut handles, cf)?,
                        start,
                        end,
                    );
                }
            }
        }
        Ok((rocks_batch, deletes))
    }

    fn write_with_durability(
        &self,
        batch: BufferedWriteBatch,
        durability: WriteDurability,
        guard: parking_lot::MutexGuard<'_, ()>,
    ) -> Result<(), StorageError> {
        let touches_body_locator = batch.touches_block_body_locator();
        count_write(durability.label(), batch.encoded_bytes);
        #[cfg(any(test, feature = "test-seam"))]
        if let Some(fault) = self.faults.take_at(crate::trait_::PersistBoundary::Apply) {
            return Err(fault.strike());
        }
        #[cfg(any(test, feature = "test-seam"))]
        let sync_fault = if durability.syncs() {
            self.faults.take_at(crate::trait_::PersistBoundary::Sync)
        } else {
            None
        };
        #[cfg(any(test, feature = "test-seam"))]
        let effective_sync = sync_fault.is_none() && durability.syncs();
        #[cfg(not(any(test, feature = "test-seam")))]
        let effective_sync = durability.syncs();
        let (rocks_batch, deletes) = self.rocks_batch(batch)?;
        let outcome = if effective_sync {
            let mut write_options = WriteOptions::default();
            write_options.set_sync(true);
            self.db
                .write_opt(&rocks_batch, &write_options)
                .map_err(StorageError::backend)
        } else {
            self.db.write(&rocks_batch).map_err(StorageError::backend)
        };
        outcome?;
        if touches_body_locator {
            self.body_locator_generation.fetch_add(1, Ordering::AcqRel);
        }
        #[cfg(any(test, feature = "test-seam"))]
        if let Some(fault) = sync_fault {
            return Err(fault.strike());
        }
        drop(guard);
        drop(rocks_batch);
        deletes.reclaim(self);
        Ok(())
    }
}

fn prefix_read_options(prefix: &[u8]) -> ReadOptions {
    let mut options = ReadOptions::default();
    if let Some(end) = crate::trait_::prefix_successor(prefix) {
        options.set_iterate_upper_bound(end);
    }
    options
}

impl KvStore for RocksDbStore {
    fn get_bounded(
        &self,
        cf: ColumnFamily,
        key: &[u8],
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        self.db
            .get_pinned_cf(self.cf_handle(cf)?, key)
            .map_err(StorageError::backend)?
            .map(|value| crate::error::copy_bounded(&value, max_bytes))
            .transpose()
    }

    fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.db
            .get_cf(self.cf_handle(cf)?, key)
            .map_err(StorageError::backend)
    }

    fn iter_prefix<'a>(
        &'a self,
        cf: ColumnFamily,
        prefix: &[u8],
    ) -> Result<crate::trait_::KvIter<'a>, StorageError> {
        let handle = self.cf_handle(cf)?;
        let prefix = prefix.to_vec();
        let iterator = self.db.iterator_cf_opt(
            handle,
            prefix_read_options(&prefix),
            IteratorMode::From(&prefix, Direction::Forward),
        );
        Ok(Box::new(
            iterator
                .map(|item| {
                    item.map(|(key, value)| (key.to_vec(), value.to_vec()))
                        .map_err(StorageError::backend)
                })
                .take_while(move |item| match item {
                    Ok((key, _)) => key.starts_with(&prefix),
                    Err(_) => true,
                }),
        ))
    }

    fn scan_prefix_from_bounded(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
        start: &[u8],
        limit: crate::PrefixScanLimit,
    ) -> Result<crate::PrefixScan, StorageError> {
        let rows = self
            .db
            .iterator_cf_opt(
                self.cf_handle(cf)?,
                prefix_read_options(prefix),
                IteratorMode::From(core::cmp::max(start, prefix), Direction::Forward),
            )
            .map(|item| item.map_err(StorageError::backend));
        crate::trait_::collect_bounded_prefix(rows, prefix, limit)
    }

    fn new_batch(&self) -> BufferedWriteBatch {
        BufferedWriteBatch::default()
    }

    fn block_body_locator_generation(&self) -> Option<u64> {
        Some(self.body_locator_generation.load(Ordering::Acquire))
    }

    fn put(&self, cf: ColumnFamily, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        let _guard = self.write_lock.lock();
        self.db
            .put_cf(self.cf_handle(cf)?, key, value)
            .map_err(StorageError::backend)?;
        if crate::pruning::is_block_body_locator_key(cf, key) {
            self.body_locator_generation.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }

    fn write(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
        self.write_with_durability(batch, WriteDurability::Default, self.write_lock.lock())
    }

    fn write_deferred(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
        self.write_with_durability(batch, WriteDurability::Deferred, self.write_lock.lock())
    }

    fn write_durable(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
        self.write_with_durability(batch, WriteDurability::Durable, self.write_lock.lock())
    }

    fn write_durable_if(
        &self,
        conditions: &[WriteCondition<'_>],
        batch: BufferedWriteBatch,
    ) -> Result<bool, StorageError> {
        let guard = self.write_lock.lock();
        let mut handles = [None; ColumnFamily::ALL.len()];
        for condition in conditions {
            let (cf, key) = condition.location();
            let handle = cached_cf_handle(self, &mut handles, cf)?;
            let current = self.db.get_cf(handle, key).map_err(StorageError::backend)?;
            if !condition.matches(current.as_deref()) {
                return Ok(false);
            }
        }
        self.write_with_durability(batch, WriteDurability::Durable, guard)?;
        Ok(true)
    }

    fn flush(&self) -> Result<(), StorageError> {
        metrics::counter!("storage.flushes_total", "backend" => "rocksdb").increment(1);
        #[cfg(any(test, feature = "test-seam"))]
        if let Some(fault) = self.faults.take_at(crate::trait_::PersistBoundary::Flush) {
            return Err(fault.strike());
        }
        self.db.flush_wal(true).map_err(StorageError::backend)
    }

    fn snapshot(&self) -> Result<Box<dyn KvSnapshot + '_>, StorageError> {
        Ok(Box::new(RocksDbSnapshot {
            db: self,
            snapshot: self.db.snapshot(),
        }))
    }

    #[cfg(any(test, feature = "test-seam"))]
    fn arm_persist_fault(&self, fault: crate::PersistFault) {
        self.faults.arm(fault);
    }

    fn multi_get(
        &self,
        cf: ColumnFamily,
        keys: &[&[u8]],
    ) -> Result<Vec<Option<Bytes>>, StorageError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }

        let handle = self.cf_handle(cf)?;
        let read_options = ReadOptions::default();
        let is_sorted = keys.windows(2).all(|w| w[0] <= w[1]);

        #[cfg(all(feature = "prevout-prefetch", feature = "test-seam"))]
        if cf == ColumnFamily::Coins {
            metrics::counter!("storage.coins.rocksdb_read_api_calls").increment(1);
        }

        if is_sorted {
            let results =
                self.db
                    .batched_multi_get_cf_opt(handle, keys.iter().copied(), true, &read_options);
            let mut out = Vec::with_capacity(results.len());
            for res in results {
                match res {
                    Ok(Some(pinned)) => out.push(Some(Bytes::copy_from_slice(&pinned))),
                    Ok(None) => out.push(None),
                    Err(e) => return Err(StorageError::backend(e)),
                }
            }
            Ok(out)
        } else {
            let mut indexed: Vec<(usize, &&[u8])> = keys.iter().enumerate().collect();
            indexed.sort_by_key(|(_, a)| *a);
            let results = self.db.batched_multi_get_cf_opt(
                handle,
                indexed.iter().map(|(_, k)| **k),
                true,
                &read_options,
            );

            let mut out = vec![None; keys.len()];
            for ((orig_idx, _), res) in indexed.into_iter().zip(results) {
                match res {
                    Ok(Some(pinned)) => out[orig_idx] = Some(Bytes::copy_from_slice(&pinned)),
                    Ok(None) => out[orig_idx] = None,
                    Err(e) => return Err(StorageError::backend(e)),
                }
            }
            Ok(out)
        }
    }

    #[cfg(all(feature = "prevout-prefetch", feature = "test-seam"))]
    fn prefetch_values(
        &self,
        cf: ColumnFamily,
        keys: &[&[u8]],
        mut remaining: usize,
    ) -> Vec<Option<Bytes>> {
        let Ok(handle) = self.cf_handle(cf) else {
            return Vec::new();
        };
        let mut options = ReadOptions::default();
        options.fill_cache(false);
        let mut records = Vec::with_capacity(keys.len());
        let mut read_api_calls = 0;
        for (index, &key) in keys.iter().enumerate() {
            read_api_calls = index + 1;
            let Ok(value) = self.db.get_pinned_cf_opt(handle, key, &options) else {
                break;
            };
            let copied = value
                .and_then(|value| crate::error::copy_bounded(&value, remaining).ok())
                .map(Bytes::from);
            remaining -= copied.as_ref().map_or(0, Bytes::len);
            records.push(copied);
            if remaining == 0 {
                break;
            }
        }
        if cf == ColumnFamily::Coins {
            metrics::counter!("storage.coins.rocksdb_read_api_calls")
                .increment(u64::try_from(read_api_calls).unwrap_or(u64::MAX));
        }
        records
    }

    fn stage_sorted(
        &self,
        cf: ColumnFamily,
        rows: &mut dyn Iterator<Item = crate::KvPair>,
        scratch: &Path,
    ) -> Result<Option<crate::StagedIngest<'_>>, StorageError> {
        let files = self.build_ssts(cf, rows, scratch)?;
        Ok(Some(Box::new(move || {
            let _guard = self.write_lock.lock();
            self.install_ssts(cf, files)
        })))
    }

    fn ingest_sorted(
        &self,
        cf: ColumnFamily,
        rows: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
        scratch: &Path,
    ) -> Result<u64, StorageError> {
        let _guard = self.write_lock.lock();
        let files = self.build_ssts(cf, rows, scratch)?;
        self.install_ssts(cf, files)
    }

    fn stage_family_clear(
        &self,
        cf: ColumnFamily,
        batch: &mut BufferedWriteBatch,
    ) -> Result<Option<u64>, StorageError> {
        let mut options = ReadOptions::default();
        options.fill_cache(false);
        let mut rows = self.db.raw_iterator_cf_opt(self.cf_handle(cf)?, options);
        rows.seek_to_first();
        let mut removed = 0_u64;
        while rows.valid() {
            removed = removed
                .checked_add(1)
                .ok_or(StorageError::InvalidOperation("family row count overflow"))?;
            rows.next();
        }
        rows.status().map_err(StorageError::backend)?;
        if removed != 0 {
            rows.seek_to_last();
            rows.status().map_err(StorageError::backend)?;
            let last = rows.key().ok_or(StorageError::InvalidOperation(
                "nonempty family has no last key",
            ))?;
            if removed > 1 {
                batch.delete_range(cf, &[], last);
            }
            batch.delete(cf, last);
        }
        Ok(Some(removed))
    }

    fn delete_range(&self, cf: ColumnFamily, start: &[u8], end: &[u8]) -> Result<(), StorageError> {
        if start >= end {
            return Ok(());
        }
        let guard = self.write_lock.lock();
        let cf_handle = self.cf_handle(cf)?;

        #[cfg(any(test, feature = "test-seam"))]
        if let Some(fault) = self.faults.take_at(crate::trait_::PersistBoundary::Apply) {
            return Err(fault.strike());
        }
        #[cfg(any(test, feature = "test-seam"))]
        let sync_fault = self.faults.take_at(crate::trait_::PersistBoundary::Sync);
        #[cfg(any(test, feature = "test-seam"))]
        let effective_sync = sync_fault.is_none();
        #[cfg(not(any(test, feature = "test-seam")))]
        let effective_sync = true;

        let mut write_opts = WriteOptions::default();
        write_opts.set_sync(effective_sync);

        self.db
            .delete_range_cf_opt(cf_handle, start, end, &write_opts)
            .map_err(StorageError::backend)?;
        if cf == crate::pruning::BLOCK_DATA_CF {
            self.body_locator_generation.fetch_add(1, Ordering::AcqRel);
        }

        #[cfg(any(test, feature = "test-seam"))]
        if let Some(fault) = sync_fault {
            return Err(fault.strike());
        }

        drop(guard);
        self.compact_range(cf, start, end);
        Ok(())
    }

    fn compact_range(&self, cf: ColumnFamily, start: &[u8], end: &[u8]) -> bool {
        if !tail_log_range(cf, start, end) && generation_range(cf, start, end).is_none() {
            return false;
        }
        let Ok(handle) = self.cf_handle(cf) else {
            return false;
        };
        let mut options = CompactOptions::default();
        options.set_exclusive_manual_compaction(false);
        options.set_bottommost_level_compaction(BottommostLevelCompaction::ForceOptimized);
        self.db
            .compact_range_cf_opt(handle, Some(start), Some(end), &options);
        true
    }

    fn checkpoint(&self, dir: &Path) -> Result<(), StorageError> {
        self.checkpoint_with_image_sync(dir, crate::checkpoint::fs::sync_dir)
    }

    fn engine_cache_bytes(&self) -> u64 {
        let block_cache = u64::try_from(self.cache.get_usage()).unwrap_or(u64::MAX);
        if let Some(resources) = &self.resources {
            return block_cache.saturating_add(
                u64::try_from(resources.write_buffers.get_usage()).unwrap_or(u64::MAX),
            );
        }
        let memtables = self
            .db
            .property_int_value("rocksdb.cur-size-all-mem-tables")
            .ok()
            .flatten()
            .unwrap_or(0);
        block_cache.saturating_add(memtables)
    }
}
static NEXT_INGEST_ID: AtomicU64 = AtomicU64::new(1);

fn create_sst_writer<'opts>(
    scratch: &Path,
    call_id: u64,
    index: usize,
    opts: &'opts Options,
) -> Result<(SstFileWriter<'opts>, std::path::PathBuf), StorageError> {
    let path = scratch.join(format!("ingest-{call_id}-{index}.sst"));
    let mut writer = SstFileWriter::create(opts);
    writer.open(&path).map_err(StorageError::backend)?;
    Ok((writer, path))
}

#[derive(Default)]
struct PendingSsts {
    paths: Vec<std::path::PathBuf>,
    count: u64,
}

impl Drop for PendingSsts {
    fn drop(&mut self) {
        for path in &self.paths {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl RocksDbStore {
    fn checkpoint_with_image_sync(
        &self,
        dir: &Path,
        sync_dir: impl FnOnce(&cap_std::fs::Dir) -> std::io::Result<()>,
    ) -> Result<(), StorageError> {
        let mut flush_options = FlushOptions::default();
        flush_options.set_wait(true);
        for family in ColumnFamily::ALL {
            let handle = self.cf_handle(*family)?;
            self.db
                .flush_cf_opt(handle, &flush_options)
                .map_err(StorageError::backend)?;
        }
        let cp = Checkpoint::new(&self.db).map_err(StorageError::backend)?;
        cp.create_checkpoint(dir).map_err(StorageError::backend)?;
        for entry in std::fs::read_dir(dir).map_err(StorageError::Io)? {
            let entry = entry.map_err(StorageError::Io)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.ends_with(".log") {
                std::fs::remove_file(entry.path()).map_err(StorageError::Io)?;
            }
        }
        #[cfg(any(test, feature = "test-seam"))]
        if let Some(fault) = self.faults.take_at(crate::trait_::PersistBoundary::Sync) {
            return Err(fault.strike());
        }
        let image_dir = cap_std::fs::Dir::open_ambient_dir(dir, cap_std::ambient_authority())
            .map_err(StorageError::Io)?;
        sync_dir(&image_dir).map_err(StorageError::Io)
    }

    fn build_ssts(
        &self,
        cf: ColumnFamily,
        rows: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
        scratch: &Path,
    ) -> Result<PendingSsts, StorageError> {
        const TARGET_BYTES: u64 = 256 * 1024 * 1024;

        self.cf_handle(cf)?;
        std::fs::create_dir_all(scratch).map_err(StorageError::Io)?;

        let mut writer_opts = Options::default();
        writer_opts.set_compression_type(level_compression(cf));
        writer_opts.set_bottommost_compression_type(bottommost_compression(cf));
        writer_opts.set_block_based_table_factory(&table_options(cf, &self.cache));

        let mut files = PendingSsts::default();
        let call_id = NEXT_INGEST_ID.fetch_add(1, Ordering::SeqCst);
        let mut file_idx = 0usize;
        let mut current_writer: Option<SstFileWriter<'_>> = None;
        let mut writer_rows = 0u64;
        let mut prev_key: Option<Vec<u8>> = None;

        for (k, v) in rows {
            if let Some(prev) = &prev_key {
                if k.as_slice() <= prev.as_slice() {
                    return Err(StorageError::InvalidOperation(
                        "keys not strictly ascending",
                    ));
                }
            }

            let row_bytes = u64::try_from(k.len().saturating_add(v.len())).unwrap_or(u64::MAX);

            if row_bytes >= TARGET_BYTES {
                if let Some(mut w) = current_writer.take() {
                    if writer_rows > 0 {
                        w.finish().map_err(StorageError::backend)?;
                    }
                    writer_rows = 0;
                }

                let (mut solo_writer, path) =
                    create_sst_writer(scratch, call_id, file_idx, &writer_opts)?;
                files.paths.push(path);
                file_idx += 1;
                solo_writer.put(&k, &v).map_err(|e| {
                    let _ = solo_writer.finish();
                    StorageError::backend(e)
                })?;
                solo_writer.finish().map_err(StorageError::backend)?;
            } else {
                if let Some(mut w) = current_writer.take() {
                    if writer_rows > 0 && w.file_size() >= TARGET_BYTES {
                        w.finish().map_err(StorageError::backend)?;
                        writer_rows = 0;
                    } else {
                        current_writer = Some(w);
                    }
                }

                if current_writer.is_none() {
                    let (w, path) = create_sst_writer(scratch, call_id, file_idx, &writer_opts)?;
                    files.paths.push(path);
                    file_idx += 1;
                    current_writer = Some(w);
                    writer_rows = 0;
                }

                let Some(writer) = current_writer.as_mut() else {
                    return Err(StorageError::InvalidOperation("writer unavailable"));
                };
                writer.put(&k, &v).map_err(|e| {
                    let _ = writer.finish();
                    StorageError::backend(e)
                })?;
                writer_rows += 1;
            }

            prev_key = Some(k);
            files.count += 1;
        }

        if let Some(mut w) = current_writer.take() {
            if writer_rows > 0 {
                w.finish().map_err(StorageError::backend)?;
            }
        }

        Ok(files)
    }

    fn install_ssts(&self, cf: ColumnFamily, mut files: PendingSsts) -> Result<u64, StorageError> {
        if !files.paths.is_empty() {
            let mut opts = IngestExternalFileOptions::default();
            opts.set_move_files(true);
            self.db
                .ingest_external_file_cf_opts(self.cf_handle(cf)?, &opts, files.paths.clone())
                .map_err(StorageError::backend)?;
            files.paths.clear();
        }
        if cf == crate::pruning::BLOCK_DATA_CF && files.count != 0 {
            self.body_locator_generation.fetch_add(1, Ordering::AcqRel);
        }
        Ok(files.count)
    }
}

fn count_write(durability: &'static str, encoded_bytes: usize) {
    metrics::counter!("storage.writes_total", "backend" => "rocksdb", "durability" => durability)
        .increment(1);
    metrics::histogram!("storage.write_bytes", "backend" => "rocksdb").record(
        bitcoin_rs_consensus::primitives::u64_to_f64(
            u64::try_from(encoded_bytes).unwrap_or(u64::MAX),
        ),
    );
}

fn cached_cf_handle<'store>(
    store: &'store RocksDbStore,
    handles: &mut [Option<&'store rust_rocksdb::ColumnFamily>],
    cf: ColumnFamily,
) -> Result<&'store rust_rocksdb::ColumnFamily, StorageError> {
    let slot = handles
        .get_mut(cf.index())
        .ok_or(StorageError::UnknownColumnFamily(cf))?;
    if slot.is_none() {
        *slot = Some(store.cf_handle(cf)?);
    }
    slot.ok_or(StorageError::UnknownColumnFamily(cf))
}

struct RocksDbSnapshot<'a> {
    db: &'a RocksDbStore,
    snapshot: rust_rocksdb::Snapshot<'a>,
}

impl KvSnapshot for RocksDbSnapshot<'_> {
    fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.snapshot
            .get_cf(self.db.cf_handle(cf)?, key)
            .map_err(StorageError::backend)
    }

    fn get_bounded(
        &self,
        cf: ColumnFamily,
        key: &[u8],
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        let mut read_options = ReadOptions::default();
        read_options.set_snapshot(&self.snapshot);
        self.db
            .db
            .get_pinned_cf_opt(self.db.cf_handle(cf)?, key, &read_options)
            .map_err(StorageError::backend)?
            .map(|value| crate::error::copy_bounded(value.as_ref(), max_bytes))
            .transpose()
    }

    fn get_many_sorted_bounded(
        &self,
        cf: ColumnFamily,
        keys: &[&[u8]],
        max_bytes: usize,
    ) -> Result<Vec<Option<Vec<u8>>>, crate::BoundedReadError> {
        crate::trait_::check_sorted_snapshot_keys(keys)?;
        let mut read_options = ReadOptions::default();
        read_options.set_snapshot(&self.snapshot);
        self.db
            .db
            .batched_multi_get_cf_slice_opt(
                self.db.cf_handle(cf)?,
                keys.iter().copied(),
                true,
                &read_options,
            )
            .into_iter()
            .map(|result| {
                result
                    .map_err(StorageError::backend)?
                    .map(|value| crate::error::copy_bounded(value.as_ref(), max_bytes))
                    .transpose()
            })
            .collect()
    }

    fn first_prefix_from_bounded(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
        start: &[u8],
        max_bytes: usize,
    ) -> Result<Option<crate::KvPair>, crate::BoundedReadError> {
        let mut options = prefix_read_options(prefix);
        options.set_snapshot(&self.snapshot);
        let mut rows = self
            .db
            .db
            .raw_iterator_cf_opt(self.db.cf_handle(cf)?, options);
        rows.seek(core::cmp::max(prefix, start));
        rows.status().map_err(StorageError::backend)?;
        rows.key()
            .zip(rows.value())
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| crate::error::copy_row_bounded(key, value, max_bytes))
            .transpose()
    }

    fn visit_prefix_bounded(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
        max_row_bytes: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<(), crate::BoundedReadError> {
        let mut options = ReadOptions::default();
        options.set_iterate_range(PrefixRange(prefix));
        let mut rows = self
            .snapshot
            .raw_iterator_cf_opt(self.db.cf_handle(cf)?, options);
        rows.seek_to_first();
        while let Some((key, value)) = rows.item() {
            crate::error::check_row_size(key, value, max_row_bytes)?;
            visit(key, value);
            rows.next();
        }
        rows.status().map_err(StorageError::backend)?;
        Ok(())
    }

    fn last_prefix_from_bounded(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
        start: &[u8],
        max_bytes: usize,
    ) -> Result<Option<crate::KvPair>, crate::BoundedReadError> {
        if start < prefix {
            return Ok(None);
        }
        let mut options = ReadOptions::default();
        options.set_snapshot(&self.snapshot);
        let mut rows = self
            .db
            .db
            .raw_iterator_cf_opt(self.db.cf_handle(cf)?, options);
        if let Some(end) = crate::trait_::prefix_successor(prefix)
            && start >= end.as_slice()
        {
            rows.seek_for_prev(&end);
            if rows.key() == Some(end.as_slice()) {
                rows.prev();
            }
        } else {
            rows.seek_for_prev(start);
        }
        rows.status().map_err(StorageError::backend)?;
        rows.key()
            .zip(rows.value())
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| crate::error::copy_row_bounded(key, value, max_bytes))
            .transpose()
    }

    fn get_many_sorted(
        &self,
        cf: ColumnFamily,
        keys: &[&[u8]],
    ) -> Result<Vec<Option<Vec<u8>>>, StorageError> {
        crate::trait_::check_sorted_snapshot_keys(keys)?;

        let mut read_options = ReadOptions::default();
        read_options.set_snapshot(&self.snapshot);
        self.db
            .db
            .batched_multi_get_cf_slice_opt(
                self.db.cf_handle(cf)?,
                keys.iter().copied(),
                true,
                &read_options,
            )
            .into_iter()
            .map(|result| {
                result
                    .map(|value| value.map(|pinned| pinned.as_ref().to_vec()))
                    .map_err(StorageError::backend)
            })
            .collect()
    }

    fn iter_prefix<'a>(
        &'a self,
        cf: ColumnFamily,
        prefix: &[u8],
    ) -> Result<crate::trait_::KvIter<'a>, StorageError> {
        let handle = self.db.cf_handle(cf)?;
        let prefix = prefix.to_vec();
        let iterator = self.snapshot.iterator_cf_opt(
            handle,
            prefix_read_options(&prefix),
            IteratorMode::From(&prefix, Direction::Forward),
        );
        Ok(Box::new(
            iterator
                .map(|item| {
                    item.map(|(key, value)| (key.into_vec(), value.into_vec()))
                        .map_err(StorageError::backend)
                })
                .take_while(move |item| match item {
                    Ok((key, _)) => key.starts_with(&prefix),
                    Err(_) => true,
                }),
        ))
    }

    fn last_prefix(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
    ) -> Result<Option<crate::KvPair>, StorageError> {
        let handle = self.db.cf_handle(cf)?;
        let prefix = prefix.to_vec();
        let mut read_opts = ReadOptions::default();
        read_opts.set_iterate_range(PrefixRange(prefix.as_slice()));
        let mut iterator = self
            .snapshot
            .iterator_cf_opt(handle, read_opts, IteratorMode::End);
        if let Some(item) = iterator.next() {
            let (key, value) = item.map_err(StorageError::backend)?;
            let key_slice: &[u8] = &key;
            let prefix_slice: &[u8] = &prefix;
            if key_slice.starts_with(prefix_slice) {
                return Ok(Some((key.to_vec(), value.to_vec())));
            }
            return Ok(None);
        }
        Ok(None)
    }

    fn scan_prefix_from_bounded(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
        start: &[u8],
        limit: crate::PrefixScanLimit,
    ) -> Result<crate::PrefixScan, StorageError> {
        let rows = self
            .snapshot
            .iterator_cf_opt(
                self.db.cf_handle(cf)?,
                prefix_read_options(prefix),
                IteratorMode::From(core::cmp::max(start, prefix), Direction::Forward),
            )
            .map(|item| item.map_err(StorageError::backend));
        crate::trait_::collect_bounded_prefix(rows, prefix, limit)
    }
}

#[cfg(test)]
mod bounded_snapshot_tests {
    use super::{KvStore, RocksDbStore};
    use crate::{BoundedReadError, ColumnFamily};

    // ARCH-02
    #[test]
    fn forward_prefix_reads_do_not_skip_deletions_in_the_next_prefix()
    -> Result<(), crate::test_support::TestError> {
        use crate::{PrefixScan, PrefixScanLimit};
        use rust_rocksdb::perf::{PerfContext, PerfMetric, PerfStatsLevel, set_perf_stats};

        let dir = tempfile::tempdir()?;
        let store = RocksDbStore::open(dir.path())?;
        let cf = ColumnFamily::TxDir;
        let prefix = b"p\xff";
        let mut rows = store.new_batch();
        rows.put(cf, prefix, b"hit");
        rows.put(cf, b"r", b"outside");
        let mut deletes = store.new_batch();
        for n in 0..32 {
            rows.put(cf, &[b'q', n], b"old");
            deletes.delete(cf, &[b'q', n]);
        }
        store.write(rows)?;
        let before = store.snapshot()?;
        store.write(deletes)?;
        let after = store.snapshot()?;
        let limit = PrefixScanLimit {
            max_rows: 1,
            max_bytes: 5,
        };
        let hit = PrefixScan {
            rows: vec![(prefix.to_vec(), b"hit".to_vec())],
            complete: true,
        };
        let page = before.scan_prefix_bounded(cf, b"q", limit)?;
        assert!(!page.complete);
        assert_eq!(page.rows, [(b"q\0".to_vec(), b"old".to_vec())]);
        assert_eq!(
            before.first_prefix_from_bounded(cf, b"q", b"q\x01", 5)?,
            Some((b"q\x01".to_vec(), b"old".to_vec()))
        );

        set_perf_stats(PerfStatsLevel::EnableCount);
        let mut stats = PerfContext::default();
        stats.reset();
        assert!(after.scan_prefix_bounded(cf, b"q", limit)?.rows.is_empty());
        let control = stats.metric(PerfMetric::InternalDeleteSkippedCount);
        stats.reset();
        assert_eq!(store.scan_prefix_bounded(cf, prefix, limit)?, hit);
        assert_eq!(after.scan_prefix_bounded(cf, prefix, limit)?, hit);
        assert_eq!(store.scan_prefix_from_bounded(cf, prefix, b"", limit)?, hit);
        assert_eq!(
            after.scan_prefix_from_bounded(cf, prefix, prefix, limit)?,
            hit
        );
        assert!(
            after
                .first_prefix_from_bounded(cf, prefix, b"p\xff\0", 5)?
                .is_none()
        );
        let skipped = stats.metric(PerfMetric::InternalDeleteSkippedCount);
        set_perf_stats(PerfStatsLevel::Disable);
        assert!(control > 0);
        assert_eq!(skipped, 0);
        Ok(())
    }

    // BUD-01
    #[test]
    fn bounded_batch_preserves_snapshot_order_missing_rows_and_width_rejection()
    -> Result<(), crate::test_support::TestError> {
        let dir = tempfile::tempdir()?;
        let store = RocksDbStore::open(dir.path())?;
        let cf = ColumnFamily::BlockBodies;
        store.put(cf, b"a", b"old")?;
        store.put(cf, b"c", b"width")?;
        let snapshot = store.snapshot()?;
        store.put(cf, b"a", b"new")?;
        store.put(cf, b"b", b"row")?;
        store.put(cf, b"c", b"fit")?;
        assert_eq!(
            snapshot.get_many_sorted_bounded(cf, &[b"a", b"b"], 3),
            Ok(vec![Some(b"old".to_vec()), None])
        );
        assert_eq!(
            snapshot.get_many_sorted_bounded(cf, &[b"a", b"c"], 3),
            Err(BoundedReadError::Limit { size: 5, limit: 3 })
        );
        assert_eq!(
            snapshot.get_bounded(cf, b"c", 3),
            Err(BoundedReadError::Limit { size: 5, limit: 3 })
        );
        assert!(
            snapshot
                .get_many_sorted_bounded(cf, &[b"c", b"a"], 5)
                .is_err()
        );
        Ok(())
    }

    // BUD-01
    #[test]
    fn bounded_visit_uses_snapshot_order_and_stops_before_an_oversized_row()
    -> Result<(), crate::test_support::TestError> {
        let dir = tempfile::tempdir()?;
        let disk = RocksDbStore::open(dir.path())?;
        let memory = crate::memory_kv::MemoryKvStore::default();
        let cf = ColumnFamily::TxDir;
        let data: &[(&[u8], &[u8])] = &[
            (b"a", b"outside"),
            (b"p", b"one"),
            (b"p\0", b"ok"),
            (b"px", b"big"),
            (b"py", b"ok"),
            (b"q", b"outside"),
            (b"\xff", b"end"),
            (b"\xff\xff", b"last"),
        ];
        let stores: [&dyn KvStore; 2] = [&disk, &memory];
        for store in stores {
            for &(key, value) in data {
                store.put(cf, key, value)?;
            }
            let snapshot = store.snapshot()?;
            store.put(cf, b"px", b"x")?;
            let mut rows = Vec::new();
            let collect = |prefix: &[u8], limit, rows: &mut Vec<_>| {
                snapshot.visit_prefix_bounded(cf, prefix, limit, &mut |key, value| {
                    rows.push((key.to_vec(), value.to_vec()));
                })
            };
            let first = collect(b"p", 3, &mut rows);
            assert_eq!(first, Err(BoundedReadError::Limit { size: 4, limit: 3 }));
            assert!(rows.is_empty());
            let result = collect(b"p", 4, &mut rows);
            assert_eq!(result, Err(BoundedReadError::Limit { size: 5, limit: 4 }));
            assert_eq!(
                rows,
                [
                    (b"p".to_vec(), b"one".to_vec()),
                    (b"p\0".to_vec(), b"ok".to_vec())
                ]
            );
            for (prefix, limit) in [(b"".as_slice(), 8), (b"p", 5), (b"z", 0), (b"\xff", 6)] {
                rows.clear();
                collect(prefix, limit, &mut rows)?;
                assert!(
                    rows.iter()
                        .map(|(k, v)| (k.as_slice(), v.as_slice()))
                        .eq(data
                            .iter()
                            .copied()
                            .filter(|(key, _)| key.starts_with(prefix)))
                );
            }
        }
        Ok(())
    }

    // BUD-01
    #[test]
    fn bounded_prefix_seek_rejects_oversize_first_row_and_honors_inclusive_cursor()
    -> Result<(), crate::test_support::TestError> {
        let dir = tempfile::tempdir()?;
        let disk = RocksDbStore::open(dir.path())?;
        let memory = crate::memory_kv::MemoryKvStore::default();
        let cf = ColumnFamily::BlockBodies;
        let stores: [&dyn KvStore; 2] = [&disk, &memory];
        for store in stores {
            for (key, value) in [
                (b"p:1".as_slice(), b"large".as_slice()),
                (b"p:2", b"x"),
                (b"p:2x", b"y"),
                (b"q:0", b"z"),
            ] {
                store.put(cf, key, value)?;
            }
            let snapshot = store.snapshot()?;
            assert_eq!(
                snapshot.first_prefix_from_bounded(cf, b"p:", b"", 4),
                Err(BoundedReadError::Limit { size: 8, limit: 4 })
            );
            assert_eq!(
                snapshot.last_prefix_from_bounded(cf, b"p:", b"p:1", 4),
                Err(BoundedReadError::Limit { size: 8, limit: 4 })
            );
            assert_eq!(
                snapshot.last_prefix_from_bounded(cf, b"p:", b"p:2", 4),
                Ok(Some((b"p:2".to_vec(), b"x".to_vec())))
            );
            assert_eq!(
                snapshot.first_prefix_from_bounded(cf, b"p:", b"p:2", 4),
                Ok(Some((b"p:2".to_vec(), b"x".to_vec())))
            );
            assert_eq!(
                snapshot.last_prefix_from_bounded(cf, b"p:", b"z", 5),
                Ok(Some((b"p:2x".to_vec(), b"y".to_vec())))
            );
            assert_eq!(
                snapshot.last_prefix_from_bounded(cf, b"p:", b"o", 8),
                Ok(None)
            );
            assert_eq!(
                snapshot.first_prefix_from_bounded(cf, b"p:", b"q:0", 8),
                Ok(None)
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rust_rocksdb::{BottommostLevelCompaction, CompactOptions};

    use super::RocksDbStore;
    use crate::{ColumnFamily, KvStore, StorageError};
    #[cfg(target_os = "linux")]
    use std::path::Path;

    const ROWS: u32 = 4096;
    const VALUE_LEN: u16 = 1024;

    #[test]
    fn failed_family_clear_preserves_pending_writes() -> Result<(), crate::test_support::TestError>
    {
        let dir = tempfile::tempdir()?;
        let mut store = RocksDbStore::open(dir.path())?;
        let missing = ColumnFamily::TxDir;
        store
            .db
            .drop_cf(missing.name())
            .map_err(StorageError::backend)?;

        let mut batch = store.new_batch();
        batch.put(ColumnFamily::IdxMeta, b"key", b"value");
        let before = batch.ops.clone();
        let bytes = batch.encoded_bytes;
        assert!(matches!(
            store.stage_family_clear(missing, &mut batch),
            Err(StorageError::UnknownColumnFamily(ColumnFamily::TxDir))
        ));
        assert_eq!(batch.encoded_bytes, bytes);
        assert_eq!(batch.into_ops(), before);
        Ok(())
    }

    #[test]
    fn staged_clear_counts_visible_keys_and_includes_the_last_key()
    -> Result<(), crate::test_support::TestError> {
        let dir = tempfile::tempdir()?;
        let store = RocksDbStore::open(dir.path())?;
        let cf = ColumnFamily::TxDir;
        let keys: &[&[u8]] = &[b"", b"\x00", b"p", b"p\x00", b"\xff", b"\xff\xff"];
        let mut seed = store.new_batch();
        for key in keys {
            seed.put(cf, key, b"value");
        }
        seed.put(cf, b"p", b"updated");
        seed.delete(cf, b"\x00");
        store.write_durable(seed)?;

        let old = store.snapshot()?;
        let mut clear = store.new_batch();
        assert_eq!(store.stage_family_clear(cf, &mut clear)?, Some(5));
        assert_eq!(store.get(cf, b"p")?.as_deref(), Some(b"updated".as_slice()));
        clear.put(cf, b"p", b"replacement");
        store.write_durable(clear)?;
        assert_eq!(old.get(cf, b"p")?.as_deref(), Some(b"updated".as_slice()));
        drop(old);
        drop(store);

        let reopened = RocksDbStore::open(dir.path())?;
        let kept = reopened
            .iter_prefix(cf, &[])?
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(kept, [(b"p".to_vec(), b"replacement".to_vec())]);
        let mut clear = reopened.new_batch();
        assert_eq!(reopened.stage_family_clear(cf, &mut clear)?, Some(1));
        reopened.write_durable(clear)?;
        let mut empty = reopened.new_batch();
        assert_eq!(reopened.stage_family_clear(cf, &mut empty)?, Some(0));
        assert!(empty.into_ops().is_empty());
        Ok(())
    }

    fn six_bit_rows() -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..ROWS)
            .map(|row| {
                let value = (0..VALUE_LEN)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        u8::try_from(state >> 58).unwrap_or(u8::MAX)
                    })
                    .collect();
                (row.to_be_bytes().to_vec(), value)
            })
            .collect()
    }

    fn assert_rows_stored_below_seven_eighths(
        store: &RocksDbStore,
        rows: &[(Vec<u8>, Vec<u8>)],
    ) -> Result<(), StorageError> {
        let cf = store.cf_handle(ColumnFamily::UndoData)?;
        let logical_bytes: u64 = rows
            .iter()
            .map(|(key, value)| u64::try_from(key.len() + value.len()).unwrap_or(u64::MAX))
            .sum();
        let stored_bytes = store
            .db
            .property_int_value_cf(cf, "rocksdb.total-sst-files-size")
            .map_err(StorageError::backend)?;
        assert!(
            stored_bytes.is_some_and(|stored| stored * 8 < logical_bytes * 7),
            "{stored_bytes:?} SST bytes hold {logical_bytes} logical bytes"
        );
        for (key, value) in rows {
            assert_eq!(
                store.get(ColumnFamily::UndoData, key)?.as_ref(),
                Some(value)
            );
        }
        Ok(())
    }

    #[test]
    fn bottommost_level_round_trips_six_bit_rows_below_seven_eighths_of_their_bytes()
    -> Result<(), StorageError> {
        let dir = tempfile::tempdir().map_err(StorageError::Io)?;
        let store = RocksDbStore::open(dir.path())?;
        let rows = six_bit_rows();
        for (key, value) in &rows {
            store.put(ColumnFamily::UndoData, key, value)?;
        }

        let cf = store.cf_handle(ColumnFamily::UndoData)?;
        store.db.flush_cf(cf).map_err(StorageError::backend)?;
        let mut compact = CompactOptions::default();
        compact.set_bottommost_level_compaction(BottommostLevelCompaction::Force);
        store
            .db
            .compact_range_cf_opt(cf, None::<&[u8]>, None::<&[u8]>, &compact);

        assert_rows_stored_below_seven_eighths(&store, &rows)
    }

    // PRJ-09
    #[test]
    fn staged_tables_are_private_until_installed() -> Result<(), StorageError> {
        let dir = tempfile::tempdir().map_err(StorageError::Io)?;
        let scratch = tempfile::tempdir().map_err(StorageError::Io)?;
        let store = RocksDbStore::open(dir.path())?;
        let cf = ColumnFamily::TxDir;
        store.put(cf, b"k", b"old")?;
        for commit in [false, true] {
            let mut rows = std::iter::once((b"k".to_vec(), b"new".to_vec()));
            let Some(install) = store.stage_sorted(cf, &mut rows, scratch.path())? else {
                panic!("RocksDB must stage the table");
            };
            assert!(rows.next().is_none());
            assert_eq!(store.get(cf, b"k")?.as_deref(), Some(b"old".as_slice()));
            if commit {
                assert_eq!(install()?, 1);
                assert_eq!(store.get(cf, b"k")?.as_deref(), Some(b"new".as_slice()));
            } else {
                drop(install);
                assert_eq!(store.get(cf, b"k")?.as_deref(), Some(b"old".as_slice()));
            }
            assert_eq!(
                std::fs::read_dir(scratch.path())
                    .map_err(StorageError::Io)?
                    .count(),
                0
            );
        }
        Ok(())
    }

    #[test]
    fn ingested_sst_round_trips_six_bit_rows_below_seven_eighths_of_their_bytes()
    -> Result<(), StorageError> {
        let dir = tempfile::tempdir().map_err(StorageError::Io)?;
        let scratch = tempfile::tempdir().map_err(StorageError::Io)?;
        let store = RocksDbStore::open(dir.path())?;
        let rows = six_bit_rows();

        let ingested = store.ingest_sorted(
            ColumnFamily::UndoData,
            &mut rows.clone().into_iter(),
            scratch.path(),
        )?;

        assert_eq!(ingested, u64::from(ROWS));
        assert_rows_stored_below_seven_eighths(&store, &rows)
    }

    fn live_ssts(store: &RocksDbStore, cf: ColumnFamily) -> Result<Vec<String>, StorageError> {
        Ok(store
            .db
            .live_files()
            .map_err(StorageError::backend)?
            .into_iter()
            .filter(|file| file.column_family_name == cf.name())
            .map(|file| file.name)
            .collect())
    }

    // IDX-10
    #[test]
    fn dense_point_deletes_reclaim_filter_ssts_without_a_manual_cut() -> Result<(), StorageError> {
        let dir = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let store = RocksDbStore::open(dir.path())?;
        let cf = ColumnFamily::Filters;
        let key = |height: u32| [0_u64.to_be_bytes().as_slice(), &height.to_be_bytes()].concat();
        let mut rows = (0..=1024).map(|height| (key(height), vec![1]));
        store.ingest_sorted(cf, &mut rows, scratch.path())?;
        let before = live_ssts(&store, cf)?;
        assert!(!before.is_empty());

        let mut batch = store.new_batch();
        for height in 0..1024 {
            batch.delete(cf, &key(height));
        }
        store.write_deferred(batch)?;
        store
            .db
            .flush_cf(store.cf_handle(cf)?)
            .map_err(StorageError::backend)?;
        let mut wait = rust_rocksdb::WaitForCompactOptions::default();
        wait.set_timeout(5_000_000);
        store
            .db
            .wait_for_compact(&wait)
            .map_err(StorageError::backend)?;
        let after = live_ssts(&store, cf)?;
        assert!(before.iter().all(|name| !after.contains(name)));
        assert_eq!(store.get(cf, &key(1023))?, None);
        assert_eq!(store.get(cf, &key(1024))?, Some(vec![1]));
        Ok(())
    }

    // IDX-03, IDX-10, REO-04
    #[test]
    fn retired_generations_reclaim_live_ssts_and_preserve_snapshot_rows() -> Result<(), StorageError>
    {
        let dir = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let store = RocksDbStore::open(dir.path())?;
        for cf in [ColumnFamily::TxDir, ColumnFamily::Filters] {
            let key = |id: u64| [id.to_be_bytes().as_slice(), b"row"].concat();
            for id in 1..=17_u64 {
                let mut rows = std::iter::once((key(id), id.to_be_bytes().to_vec()));
                store.ingest_sorted(cf, &mut rows, scratch.path())?;
            }
            let before = live_ssts(&store, cf)?;
            assert!(before.len() >= 17);
            let mut batch = store.new_batch();
            for id in (1..=16_u64).rev() {
                batch.delete_range(cf, &id.to_be_bytes(), &(id + 1).to_be_bytes());
            }
            assert!(store.write_durable_if(&[], batch)?);
            let after = live_ssts(&store, cf)?;
            assert!(
                after.len() < before.len(),
                "{cf:?}: {before:?} -> {after:?}"
            );
            for id in 1..=16 {
                assert_eq!(store.get(cf, &key(id))?, None);
            }
            let snapshot = store.snapshot()?;
            store.delete_range(cf, &17_u64.to_be_bytes(), &18_u64.to_be_bytes())?;
            assert_eq!(store.get(cf, &key(17))?, None);
            assert_eq!(
                snapshot.get(cf, &key(17))?,
                Some(17_u64.to_be_bytes().to_vec())
            );
        }
        Ok(())
    }

    // IDX-03, IDX-10
    #[test]
    fn tail_cuts_reclaim_filter_and_log_ssts_without_crossing_live_keys() -> Result<(), StorageError>
    {
        let dir = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let store = RocksDbStore::open(dir.path())?;
        let filters = ColumnFamily::Filters;
        let meta = ColumnFamily::IdxMeta;
        let key = |prefix: &[u8], height: u32| [prefix, &height.to_be_bytes()].concat();
        let zero = 0_u64.to_be_bytes();
        for (cf, prefix) in [(filters, zero.as_slice()), (meta, b"tail/log/".as_slice())] {
            let mut rows = (0..=8).map(|height| (key(prefix, height), vec![1]));
            store.ingest_sorted(cf, &mut rows, scratch.path())?;
        }
        let old_filters = live_ssts(&store, filters)?;
        let old_logs = live_ssts(&store, meta)?;
        assert!(!old_filters.is_empty() && !old_logs.is_empty());
        for height in 0..8 {
            let mut batch = store.new_batch();
            batch.delete(filters, &key(&zero, height));
            let log = key(b"tail/log/", height);
            let mut end = log.clone();
            end.push(0);
            batch.delete_range(meta, &log, &end);
            store.write_durable(batch)?;
        }
        for (cf, prefix, old) in [
            (filters, zero.as_slice(), old_filters),
            (meta, b"tail/log/".as_slice(), old_logs),
        ] {
            let files = live_ssts(&store, cf)?;
            assert!(
                old.iter().all(|name| !files.contains(name)),
                "{cf:?}: {files:?}"
            );
            assert_eq!(store.get(cf, &key(prefix, 7))?, None);
            assert_eq!(store.get(cf, &key(prefix, 8))?, Some(vec![1]));
        }
        assert!(!store.compact_range(meta, b"tail/", b"tail0"));
        assert!(!store.compact_range(ColumnFamily::Coins, &zero, &1_u64.to_be_bytes()));
        assert!(!store.compact_range(filters, &zero, &17_u64.to_be_bytes()));
        assert!(!store.compact_range(filters, &zero, &zero));
        Ok(())
    }

    const FILTER_KEYS: u32 = 200_000;

    fn filter_rows() -> Vec<(Vec<u8>, Vec<u8>)> {
        (0..FILTER_KEYS)
            .map(|row| (row.to_be_bytes().to_vec(), vec![0]))
            .collect()
    }

    fn table_property(
        store: &RocksDbStore,
        family: ColumnFamily,
        name: &str,
    ) -> Result<Option<u64>, StorageError> {
        let cf = store.cf_handle(family)?;
        let properties = store
            .db
            .property_value_cf(cf, "rocksdb.aggregated-table-properties")
            .map_err(StorageError::backend)?
            .unwrap_or_default();
        Ok(properties.split(';').find_map(|field| {
            let (key, value) = field.trim().split_once('=')?;
            (key == name).then(|| value.parse().ok())?
        }))
    }

    #[test]
    fn coin_sst_uses_flat_uncompressed_eight_kib_point_read_blocks() -> Result<(), StorageError> {
        let dir = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let store = RocksDbStore::open(dir.path())?;
        let cf = ColumnFamily::Coins;
        let mut rows = (0..4096_u32).map(|id| (id.to_be_bytes().to_vec(), vec![1; 128]));
        store.ingest_sorted(cf, &mut rows, scratch.path())?;
        let blocks = table_property(&store, cf, "# data blocks")?;
        assert!(
            blocks.is_some_and(|count| (60..=80).contains(&count)),
            "{blocks:?}"
        );
        assert_eq!(
            table_property(&store, cf, "# index partitions")?.unwrap_or(0),
            0
        );
        assert!(table_property(&store, cf, "filter block size")?.is_some_and(|n| n > 0));
        let data_bytes = table_property(&store, cf, "data block size")?;
        assert!(
            data_bytes.is_some_and(|bytes| bytes >= 4096 * 128),
            "expected uncompressed Coins blocks, got {data_bytes:?}"
        );
        assert_eq!(store.get(cf, &4095_u32.to_be_bytes())?, Some(vec![1; 128]));
        Ok(())
    }

    fn assert_filter_below_one_byte_for_each_key(store: &RocksDbStore) -> Result<(), StorageError> {
        let filter_bytes = table_property(store, ColumnFamily::UndoData, "filter block size")?;
        assert!(
            filter_bytes.is_some_and(|bytes| bytes > 0 && bytes < u64::from(FILTER_KEYS)),
            "{filter_bytes:?} filter bytes for {FILTER_KEYS} keys"
        );
        Ok(())
    }

    #[test]
    fn compacted_file_filter_is_below_the_ten_bits_of_a_bloom_filter() -> Result<(), StorageError> {
        let dir = tempfile::tempdir().map_err(StorageError::Io)?;
        let store = RocksDbStore::open(dir.path())?;
        for (key, value) in &filter_rows() {
            store.put(ColumnFamily::UndoData, key, value)?;
        }

        let cf = store.cf_handle(ColumnFamily::UndoData)?;
        store.db.flush_cf(cf).map_err(StorageError::backend)?;
        let mut compact = CompactOptions::default();
        compact.set_bottommost_level_compaction(BottommostLevelCompaction::Force);
        store
            .db
            .compact_range_cf_opt(cf, None::<&[u8]>, None::<&[u8]>, &compact);

        assert_filter_below_one_byte_for_each_key(&store)
    }

    #[test]
    fn ingested_sst_has_the_filter_and_the_block_size_of_its_family() -> Result<(), StorageError> {
        let dir = tempfile::tempdir().map_err(StorageError::Io)?;
        let scratch = tempfile::tempdir().map_err(StorageError::Io)?;
        let store = RocksDbStore::open(dir.path())?;
        let rows = filter_rows();
        let row_bytes: usize = rows
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum();
        assert!(row_bytes < super::DEFAULT_BLOCK_SIZE);

        store.ingest_sorted(
            ColumnFamily::UndoData,
            &mut rows.into_iter(),
            scratch.path(),
        )?;

        assert_eq!(
            table_property(&store, ColumnFamily::UndoData, "# data blocks")?,
            Some(1)
        );
        assert_filter_below_one_byte_for_each_key(&store)
    }

    #[test]
    fn block_body_sst_is_cut_into_point_read_blocks() -> Result<(), StorageError> {
        let dir = tempfile::tempdir().map_err(StorageError::Io)?;
        let scratch = tempfile::tempdir().map_err(StorageError::Io)?;
        let store = RocksDbStore::open(dir.path())?;
        let rows: Vec<(Vec<u8>, Vec<u8>)> = (0..32_u32)
            .map(|row| (row.to_be_bytes().to_vec(), vec![0; 8 * 1024]))
            .collect();
        let row_bytes: usize = rows
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum();
        assert!(row_bytes < super::DEFAULT_BLOCK_SIZE);

        store.ingest_sorted(
            ColumnFamily::BlockBodies,
            &mut rows.into_iter(),
            scratch.path(),
        )?;

        let point_read_blocks = u64::try_from(row_bytes / super::POINT_READ_BLOCK_SIZE)
            .map_err(|_| StorageError::InvalidOperation("block count does not fit u64"))?;
        assert_eq!(
            table_property(&store, ColumnFamily::BlockBodies, "# data blocks")?,
            Some(point_read_blocks)
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn new_tmpfs_database_disables_file_preallocation() -> Result<(), StorageError> {
        let root = Path::new("/dev/shm");
        if !rustix::fs::statfs(root).is_ok_and(|fs| fs.f_type == 0x0102_1994) {
            return Ok(());
        }
        let dir = tempfile::tempdir_in(root)?;
        let path = dir.path().join("chainstate");
        drop(RocksDbStore::open(&path)?);
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let name = entry.file_name();
            if !name.as_encoded_bytes().starts_with(b"OPTIONS-") {
                continue;
            }
            let options = std::fs::read_to_string(entry.path())?;
            assert!(options.contains("allow_fallocate=false"));
            return Ok(());
        }
        Err(StorageError::InvalidOperation(
            "missing RocksDB options file",
        ))
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn bare_relative_path_probes_current_directory_for_tmpfs() {
        assert_eq!(
            super::tmpfs_probe_parent(Path::new("chainstate")),
            Path::new(".")
        );
        assert_eq!(
            super::tmpfs_probe_parent(Path::new("nested/db")),
            Path::new("nested")
        );
        assert_eq!(super::tmpfs_probe_parent(Path::new("/db")), Path::new("/"));
        assert!(rustix::fs::statfs(super::tmpfs_probe_parent(Path::new("chainstate"))).is_ok());
    }

    // RCV-10
    #[test]
    fn checkpoint_image_directory_sync_failure_propagates_after_log_removal()
    -> Result<(), crate::test_support::TestError> {
        let dir = tempfile::tempdir()?;
        let store = RocksDbStore::open(dir.path().join("db"))?;
        let mut batch = store.new_batch();
        batch.put(ColumnFamily::Coins, b"image-sync-key", b"committed");
        store.write(batch)?;
        let image = dir.path().join("image");
        let mut syncs = 0;
        let result = store.checkpoint_with_image_sync(&image, |image_dir| {
            assert!(image_dir.metadata("CURRENT")?.is_file());
            for entry in image_dir.entries()? {
                let name = entry?.file_name();
                assert!(!name.to_string_lossy().ends_with(".log"), "{name:?}");
            }
            syncs += 1;
            Err(std::io::ErrorKind::PermissionDenied.into())
        });
        assert_eq!(syncs, 1);
        assert!(matches!(
            result,
            Err(StorageError::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied
        ));
        Ok(())
    }

    // RCV-10
    #[test]
    fn checkpoint_without_sync_fault_reopens_with_committed_rows()
    -> Result<(), crate::test_support::TestError> {
        let dir = tempfile::tempdir()?;
        let store = RocksDbStore::open(dir.path().join("db"))?;
        let mut batch = store.new_batch();
        batch.put(ColumnFamily::Coins, b"image-sync-key", b"committed");
        store.write(batch)?;
        let image = dir.path().join("image");
        store.checkpoint(&image)?;
        drop(store);
        let reopened = RocksDbStore::open(&image)?;
        assert_eq!(
            reopened.get(ColumnFamily::Coins, b"image-sync-key")?,
            Some(b"committed".to_vec())
        );
        Ok(())
    }
}
