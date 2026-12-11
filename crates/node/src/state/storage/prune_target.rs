use bitcoin_rs_consensus::latch::LatchReader;
use bitcoin_rs_consensus::primitives::chain_constants::CORE_REORG_SAFETY_MARGIN;
use bitcoin_rs_storage::KvStore;
use bitcoin_rs_storage::pruning::{BLOCK_DATA_CF, block_body_row_len};
use bitcoin_rs_wire::context::PruneServiceError;
use std::collections::BTreeMap;

pub(super) fn select_target_height<S: KvStore>(
    store: &S,
    applied_tip_height: u32,
    durable_tip_height: u32,
    target_size_bytes: u64,
    shutdown: &LatchReader,
) -> Result<Option<u32>, PruneServiceError> {
    if shutdown.is_triggered() {
        return Ok(None);
    }
    if target_size_bytes == 0 {
        return Ok(None);
    }
    let max_line = applied_tip_height
        .min(durable_tip_height)
        .saturating_sub(CORE_REORG_SAFETY_MARGIN);
    if max_line == 0 {
        return Ok(None);
    }
    let mut per_height: BTreeMap<u32, u64> = BTreeMap::new();
    let mut total: u64 = 0;
    let rows = store
        .iter_prefix(BLOCK_DATA_CF, b"b")
        .map_err(|error| PruneServiceError::failed(error.to_string()))?;
    for (index, row) in rows.enumerate() {
        if index % 1024 == 0 && shutdown.is_triggered() {
            return Ok(None);
        }
        let (key, value) = row.map_err(|error| PruneServiceError::failed(error.to_string()))?;
        if key.len() != 37 || key[0] != b'b' {
            continue;
        }
        let mut height_bytes = [0_u8; 4];
        height_bytes.copy_from_slice(&key[1..5]);
        let height = u32::from_be_bytes(height_bytes);
        let size = block_body_row_len(&value).ok_or_else(|| {
            PruneServiceError::failed(format!(
                "block-body index row for height {height} is not a flat-file position"
            ))
        })?;
        per_height
            .entry(height)
            .and_modify(|entry| *entry = entry.saturating_add(size))
            .or_insert(size);
        total = total.saturating_add(size);
    }
    if total <= target_size_bytes {
        return Ok(None);
    }
    let mut remaining = total;
    let mut deleted_any = false;
    for (height, size) in &per_height {
        if *height >= max_line {
            if deleted_any {
                return Ok(Some(max_line));
            }
            return Ok(None);
        }
        if remaining <= target_size_bytes {
            let requested = (*height).min(max_line);
            if requested == 0 {
                return Ok(None);
            }
            if !deleted_any {
                return Ok(None);
            }
            return Ok(Some(requested));
        }
        remaining = remaining.saturating_sub(*size);
        deleted_any = true;
    }
    if deleted_any {
        return Ok(Some(max_line));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::select_target_height;
    use crate::test_support::{TestError, TestResult};
    use bitcoin_rs_consensus::latch::LatchWriter;
    use bitcoin_rs_consensus::primitives::Hash256;
    use bitcoin_rs_storage::BlockFilePosition;
    use bitcoin_rs_storage::KvStore;
    use bitcoin_rs_storage::MemoryKvStore;
    use bitcoin_rs_storage::pruning::{BLOCK_DATA_CF, block_body_key};
    use bitcoin_rs_storage::{
        BufferedWriteBatch, Bytes, ColumnFamily, KvIter, KvSnapshot, PersistFault, PrefixScan,
        PrefixScanLimit, StorageError, WriteCondition,
    };
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const TIP: u32 = 400;
    const BODY_LEN: u32 = 10;

    fn store_with_bodies(heights: u32, body_len: u32) -> Result<MemoryKvStore, TestError> {
        let store = MemoryKvStore::default();
        for height in 1..=heights {
            let position = BlockFilePosition {
                file_no: 0,
                offset: u64::from(height) * 64,
                len: body_len,
            };
            let key = block_body_key(height, Hash256::from_le_bytes(&[1_u8; 32]));
            store.put(BLOCK_DATA_CF, &key, &position.encode())?;
        }
        Ok(store)
    }

    fn select(store: &MemoryKvStore, target_bytes: u64) -> Result<Option<u32>, TestError> {
        let shutdown = LatchWriter::new();
        select_target_height(store, TIP, TIP, target_bytes, &shutdown.reader())
            .map_err(|error| TestError::message(error.to_string()))
    }

    struct TriggerMidScanStore {
        inner: MemoryKvStore,
        yielded: AtomicUsize,
        shutdown: LatchWriter,
    }

    impl KvStore for TriggerMidScanStore {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.get(cf, key)
        }

        fn iter_prefix<'a>(
            &'a self,
            cf: ColumnFamily,
            prefix: &[u8],
        ) -> Result<KvIter<'a>, StorageError> {
            let rows = self.inner.iter_prefix(cf, prefix)?;
            Ok(Box::new(rows.inspect(|_| {
                if self.yielded.fetch_add(1, Ordering::SeqCst) == 10 {
                    self.shutdown.trigger();
                }
            })))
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

    #[test]
    fn selects_the_first_height_whose_retained_suffix_fits_the_target() -> TestResult {
        let store = store_with_bodies(TIP, BODY_LEN)?;
        assert_eq!(select(&store, 3_000)?, Some(101));
        Ok(())
    }

    #[test]
    fn margin_cap_bounds_the_selected_height_even_when_the_target_needs_more() -> TestResult {
        let store = store_with_bodies(TIP, BODY_LEN)?;
        assert_eq!(select(&store, 10)?, Some(TIP - 288));
        Ok(())
    }

    #[test]
    fn a_chain_already_within_target_selects_nothing() -> TestResult {
        let store = store_with_bodies(TIP, BODY_LEN)?;
        assert_eq!(select(&store, 4_000)?, None);
        Ok(())
    }

    #[test]
    fn malformed_index_row_fails_closed_instead_of_counting_as_zero() -> TestResult {
        let store = store_with_bodies(TIP, BODY_LEN)?;
        let key = block_body_key(7, Hash256::from_le_bytes(&[1_u8; 32]));
        store.put(BLOCK_DATA_CF, &key, &[0_u8; 3])?;
        assert!(select(&store, 10).is_err());
        Ok(())
    }

    #[test]
    fn shutdown_aborts_the_scan() -> TestResult {
        let store = store_with_bodies(TIP, BODY_LEN)?;
        let shutdown = LatchWriter::new();
        shutdown.trigger();
        assert_eq!(
            select_target_height(&store, TIP, TIP, 10, &shutdown.reader())
                .map_err(|error| TestError::message(error.to_string()))?,
            None
        );
        Ok(())
    }

    #[test]
    fn shutdown_during_the_scan_selects_nothing() -> TestResult {
        let store = TriggerMidScanStore {
            inner: store_with_bodies(1100, BODY_LEN)?,
            yielded: AtomicUsize::new(0),
            shutdown: LatchWriter::new(),
        };
        assert_eq!(
            select_target_height(&store, 1400, 1400, 10, &store.shutdown.reader())
                .map_err(|error| TestError::message(error.to_string()))?,
            None
        );
        Ok(())
    }
}
