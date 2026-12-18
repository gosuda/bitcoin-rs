use bitcoin_rs_storage::{ColumnFamily, KvStore, PrefixScanLimit};

use crate::IndexError;

/// Every column family the derived-index projection owns inside its
/// namespace store. `UtxoMeta` carries only index metadata there: watermark
/// rows, the consumer cursor, reset fencing state, and compact filters.
const INDEX_FAMILIES: [ColumnFamily; 13] = [
    ColumnFamily::TxConfirmed,
    ColumnFamily::BlockHeaders,
    ColumnFamily::Funding,
    ColumnFamily::Spending,
    ColumnFamily::UtxoMeta,
    ColumnFamily::ScriptLive,
    ColumnFamily::IdxMeta,
    ColumnFamily::TxDir,
    ColumnFamily::ScriptDict,
    ColumnFamily::ScriptPost,
    ColumnFamily::SpendDir,
    ColumnFamily::ScriptStats,
    ColumnFamily::Filters,
];

const WIPE_PAGE: PrefixScanLimit = PrefixScanLimit {
    max_rows: 10_000,
    max_bytes: 1 << 20,
};

const SNAPSHOT_PROVENANCE_KEY: &[u8] = &[0x00, b'P'];

pub fn record_snapshot_provenance(
    store: &dyn KvStore,
    manifest_sha256: &[u8; 32],
) -> Result<(), IndexError> {
    let mut batch = store.new_batch();
    batch.put(
        ColumnFamily::UtxoMeta,
        SNAPSHOT_PROVENANCE_KEY,
        manifest_sha256,
    );
    store.write_durable(batch).map_err(IndexError::from)
}

pub fn snapshot_provenance(store: &dyn KvStore) -> Result<Option<[u8; 32]>, IndexError> {
    store
        .get(ColumnFamily::UtxoMeta, SNAPSHOT_PROVENANCE_KEY)?
        .map(|value| {
            let bytes: &[u8] = value.as_ref();
            <[u8; 32]>::try_from(bytes).map_err(|_| {
                IndexError::Storage(bitcoin_rs_storage::StorageError::IncompatibleData(
                    "the snapshot provenance row is not 32 bytes".to_owned(),
                ))
            })
        })
        .transpose()
}

/// Row counts removed per column family.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexResetReport {
    pub families: Vec<(ColumnFamily, u64)>,
    pub format_version: u32,
}

/// Offline equivalent of the node's format-mismatch reset: wipes every
/// derived row and metadata marker, then stamps the current format version so
/// the node rebuilds the projection from retained chainstate on its next
/// start. The datadir must be closed. The caller must exclude other writers
/// until the reset completes. A repeat reset counts and replaces the marker.
pub fn reset_offline(store: &dyn KvStore) -> Result<IndexResetReport, IndexError> {
    let mut batch = store.new_batch();
    let mut families = Vec::with_capacity(INDEX_FAMILIES.len());
    for cf in INDEX_FAMILIES {
        let removed = match store.stage_family_clear(cf, &mut batch)? {
            Some(count) => count,
            None => wipe_family(store, cf)?,
        };
        families.push((cf, removed));
    }
    batch.put(
        ColumnFamily::UtxoMeta,
        crate::types::INDEX_FORMAT_VERSION_KEY,
        &crate::types::INDEX_FORMAT_VERSION_VALUE,
    );
    store.write_durable(batch).map_err(IndexError::from)?;
    Ok(IndexResetReport {
        families,
        format_version: u32::from_le_bytes(crate::types::INDEX_FORMAT_VERSION_VALUE),
    })
}

fn wipe_family(store: &dyn KvStore, cf: ColumnFamily) -> Result<u64, IndexError> {
    let mut start = Vec::new();
    let mut removed = 0_u64;
    loop {
        let mut scan = store.scan_prefix_from_bounded(cf, &[], &start, WIPE_PAGE)?;
        let len = u64::try_from(scan.rows.len()).map_err(|_| IndexError::MutationSizeOverflow)?;
        let Some((last, _)) = scan.rows.pop() else {
            return Ok(removed);
        };
        removed = removed
            .checked_add(len)
            .ok_or(IndexError::MutationSizeOverflow)?;
        let mut batch = store.new_batch();
        if let Some((first, _)) = scan.rows.first() {
            batch.delete_range(cf, first, &last);
        }
        batch.delete(cf, &last);
        store.write_durable(batch)?;
        if scan.complete {
            return Ok(removed);
        }
        start = last;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portable::TestError;
    use bitcoin_rs_storage::RocksDbStore;

    #[test]
    fn reset_counts_prefix_extensions_and_singleton_pages() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let cf = ColumnFamily::TxDir;
        let store = RocksDbStore::open(dir.path())?;
        let mut batch = store.new_batch();
        for n in 0..10_000_u32 {
            batch.put(cf, &n.to_be_bytes(), b"x");
        }
        batch.put(cf, &[0, 0, 39, 15, 0], &vec![0; WIPE_PAGE.max_bytes]);
        batch.put(cf, &[255; 32], b"last");
        batch.put(ColumnFamily::Funding, b"keep", b"other");
        store.write_durable(batch)?;
        assert_eq!(wipe_family(&store, cf)?, 10_002);
        drop(store);
        let reopened = RocksDbStore::open(dir.path())?;
        assert!(reopened.iter_prefix(cf, &[])?.next().is_none());
        assert_eq!(wipe_family(&reopened, cf)?, 0);
        assert_eq!(
            reopened.get(ColumnFamily::Funding, b"keep")?.as_deref(),
            Some(b"other".as_slice())
        );
        Ok(())
    }
}
