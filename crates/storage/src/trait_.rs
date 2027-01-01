use crate::batch::BufferedWriteBatch;
use crate::{ColumnFamily, StorageError};
use bytes::Bytes;
use std::path::Path;

pub type KvPair = (Vec<u8>, Vec<u8>);

/// Installs one sorted family into the store that staged it. Dropping the
/// operation before installation discards its private files.
pub type StagedIngest<'a> = Box<dyn FnOnce() -> Result<u64, StorageError> + 'a>;

pub type KvIter<'a> = Box<dyn Iterator<Item = Result<KvPair, StorageError>> + 'a>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrefixScanLimit {
    pub max_rows: usize,
    pub max_bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrefixScan {
    pub rows: Vec<KvPair>,
    pub complete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteCondition<'a> {
    Absent {
        cf: ColumnFamily,
        key: &'a [u8],
    },
    Equals {
        cf: ColumnFamily,
        key: &'a [u8],
        expected: &'a [u8],
    },
}

impl WriteCondition<'_> {
    pub const fn location(&self) -> (ColumnFamily, &[u8]) {
        match self {
            Self::Absent { cf, key } | Self::Equals { cf, key, .. } => (*cf, key),
        }
    }

    pub fn matches(&self, current: Option<&[u8]>) -> bool {
        match self {
            Self::Absent { .. } => current.is_none(),
            Self::Equals { expected, .. } => current == Some(*expected),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WriteDurability {
    Default,
    Deferred,
    Durable,
}

impl WriteDurability {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Deferred => "deferred",
            Self::Durable => "durable",
        }
    }

    pub(crate) const fn syncs(self) -> bool {
        matches!(self, Self::Durable)
    }
}

#[cfg(any(test, feature = "test-seam"))]
#[doc(hidden)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum PersistBoundary {
    Apply,
    Sync,
    Flush,
}

#[cfg(any(test, feature = "test-seam"))]
#[doc(hidden)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PersistFault {
    FailApply,
    LostApply,
    PartialApply,
    FailSync,
    LostSync,
    FailFlush,
    LostFlush,
    KillBeforeSync,
}

#[cfg(any(test, feature = "test-seam"))]
impl PersistFault {
    pub(crate) const fn boundary(self) -> PersistBoundary {
        match self {
            Self::FailApply | Self::LostApply | Self::PartialApply => PersistBoundary::Apply,
            Self::FailSync | Self::LostSync | Self::KillBeforeSync => PersistBoundary::Sync,
            Self::FailFlush | Self::LostFlush => PersistBoundary::Flush,
        }
    }

    pub(crate) fn strike(self) -> StorageError {
        if self == Self::KillBeforeSync {
            kill_process();
        }
        let boundary = self.boundary();
        StorageError::Io(std::io::Error::other(format!(
            "injected persistence fault {self:?} at the {boundary:?} boundary"
        )))
    }
}

#[cfg(any(test, feature = "test-seam"))]
fn kill_process() -> ! {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "redox"
    ))]
    if rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL)
        .is_ok()
    {
        loop {
            std::thread::park();
        }
    }
    std::process::abort()
}

#[cfg(any(test, feature = "test-seam"))]
#[doc(hidden)]
#[derive(Default)]
pub(crate) struct PersistFaultSlot(parking_lot::Mutex<Option<PersistFault>>);

#[cfg(any(test, feature = "test-seam"))]
impl PersistFaultSlot {
    pub(crate) fn arm(&self, fault: PersistFault) {
        *self.0.lock() = Some(fault);
    }

    pub(crate) fn take_at(&self, boundary: PersistBoundary) -> Option<PersistFault> {
        let mut guard = self.0.lock();
        match *guard {
            Some(fault) if fault.boundary() == boundary => {
                *guard = None;
                Some(fault)
            }
            _ => None,
        }
    }
}

pub trait KvStore: Send + Sync + 'static {
    fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError>;

    fn get_bounded(
        &self,
        _cf: ColumnFamily,
        _key: &[u8],
        _max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        Err(crate::BoundedReadError::Unsupported)
    }

    fn iter_prefix<'a>(
        &'a self,
        cf: ColumnFamily,
        prefix: &[u8],
    ) -> Result<KvIter<'a>, StorageError>;

    fn scan_prefix_bounded(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
        limit: PrefixScanLimit,
    ) -> Result<PrefixScan, StorageError> {
        collect_bounded_prefix(self.iter_prefix(cf, prefix)?, &[], limit)
    }

    fn scan_prefix_from_bounded(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
        start: &[u8],
        limit: PrefixScanLimit,
    ) -> Result<PrefixScan, StorageError>;

    fn new_batch(&self) -> BufferedWriteBatch;

    fn block_body_locator_generation(&self) -> Option<u64> {
        None
    }

    fn put(&self, cf: ColumnFamily, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        let mut batch = self.new_batch();
        batch.put(cf, key, value);
        self.write(batch)
    }

    fn put_value(&self, cf: ColumnFamily, key: &[u8], value: Bytes) -> Result<(), StorageError> {
        let mut batch = self.new_batch();
        batch.put_value(cf, key, value);
        self.write(batch)
    }

    fn write(&self, batch: BufferedWriteBatch) -> Result<(), StorageError>;

    fn write_deferred(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
        self.write(batch)
    }

    /// For a persistent implementation, `Ok` means the batch and preceding
    /// applied writes were synced before returning. An `Err` leaves durability
    /// uncertain even when readback shows the batch applied, so callers must
    /// confirm via a later barrier or restart before acting irreversibly on
    /// the visible rows. Volatile implementations do not survive power loss.
    fn write_durable(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
        self.write_deferred(batch)?;
        self.flush()
    }

    fn write_durable_if(
        &self,
        conditions: &[WriteCondition<'_>],
        batch: BufferedWriteBatch,
    ) -> Result<bool, StorageError>;

    /// For a persistent implementation, `Ok` is a durability barrier meaning
    /// every write applied before the call survives power loss; `Err` means
    /// durability is unconfirmed and visible rows must not be trusted for
    /// irreversible actions such as file removal. Volatile implementations
    /// do not survive power loss.
    fn flush(&self) -> Result<(), StorageError>;

    fn snapshot(&self) -> Result<Box<dyn KvSnapshot + '_>, StorageError>;

    fn multi_get(
        &self,
        cf: ColumnFamily,
        keys: &[&[u8]],
    ) -> Result<Vec<Option<Bytes>>, StorageError>;

    /// A missing or omitted slot is an unavailable hint. Only the ordered read
    /// can establish absence. The sum of returned value bytes fits the limit.
    #[cfg(all(feature = "prevout-prefetch", feature = "test-seam"))]
    fn prefetch_values(
        &self,
        cf: ColumnFamily,
        keys: &[&[u8]],
        mut remaining: usize,
    ) -> Vec<Option<Bytes>> {
        let mut records = Vec::with_capacity(keys.len());
        for key in keys {
            let value = match self.get_bounded(cf, key, remaining) {
                Ok(value) => value.map(Bytes::from),
                Err(crate::BoundedReadError::Limit { .. }) => None,
                Err(_) => break,
            };
            remaining -= value.as_ref().map_or(0, Bytes::len);
            records.push(value);
            if remaining == 0 {
                break;
            }
        }
        records
    }

    /// A supported store consumes the entire stream without changing the
    /// visible rows. A store that returns `None` leaves the iterator untouched.
    fn stage_sorted(
        &self,
        _cf: ColumnFamily,
        _rows: &mut dyn Iterator<Item = KvPair>,
        _scratch: &Path,
    ) -> Result<Option<StagedIngest<'_>>, StorageError> {
        Ok(None)
    }

    fn ingest_sorted(
        &self,
        cf: ColumnFamily,
        rows: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
        scratch: &Path,
    ) -> Result<u64, StorageError>;

    /// If supported, append a clear of the family to `batch` and return the
    /// number of visible rows. Both `Ok(None)` and `Err` leave `batch` unchanged.
    /// The batch must have no pending writes to this family. The caller must
    /// exclude writes to the family from the scan through batch commit.
    fn stage_family_clear(
        &self,
        _cf: ColumnFamily,
        _batch: &mut BufferedWriteBatch,
    ) -> Result<Option<u64>, StorageError> {
        Ok(None)
    }

    fn delete_range(&self, cf: ColumnFamily, start: &[u8], end: &[u8]) -> Result<(), StorageError>;

    fn compact_range(&self, _cf: ColumnFamily, _start: &[u8], _end: &[u8]) -> bool {
        false
    }

    fn checkpoint(&self, dir: &Path) -> Result<(), StorageError>;

    fn engine_cache_bytes(&self) -> u64;
    #[doc(hidden)]
    #[cfg(any(test, feature = "test-seam"))]
    fn arm_persist_fault(&self, fault: PersistFault);
}

fn _kv_store_is_dyn_compatible(_: &dyn KvStore) {}

pub(crate) fn prefix_successor(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut next = prefix.to_vec();
    while let Some(last) = next.pop() {
        if last < u8::MAX {
            next.push(last + 1);
            return Some(next);
        }
    }
    None
}

pub(crate) fn check_sorted_snapshot_keys(keys: &[&[u8]]) -> Result<(), StorageError> {
    if keys.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(StorageError::InvalidOperation(
            "snapshot batch keys are not strictly ascending",
        ));
    }
    Ok(())
}

pub trait KvSnapshot: Send + Sync {
    fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError>;

    fn get_bounded(
        &self,
        _cf: ColumnFamily,
        _key: &[u8],
        _max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        Err(crate::BoundedReadError::Unsupported)
    }

    fn get_many_sorted_bounded(
        &self,
        cf: ColumnFamily,
        keys: &[&[u8]],
        max_bytes: usize,
    ) -> Result<Vec<Option<Vec<u8>>>, crate::BoundedReadError> {
        check_sorted_snapshot_keys(keys)?;
        keys.iter()
            .map(|key| self.get_bounded(cf, key, max_bytes))
            .collect()
    }

    /// Read the first prefix row at or after `start`. Bound the key and value together before copying.
    fn first_prefix_from_bounded(
        &self,
        _cf: ColumnFamily,
        _prefix: &[u8],
        _start: &[u8],
        _max_bytes: usize,
    ) -> Result<Option<KvPair>, crate::BoundedReadError> {
        Err(crate::BoundedReadError::Unsupported)
    }

    /// Visit matching rows in key order. Reject a key and value that together
    /// exceed `max_row_bytes` before copying them or calling `visit` for that row.
    fn visit_prefix_bounded(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
        max_row_bytes: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<(), crate::BoundedReadError> {
        let mut seek = prefix.to_vec();
        while let Some((key, value)) =
            self.first_prefix_from_bounded(cf, prefix, &seek, max_row_bytes)?
        {
            visit(&key, &value);
            seek.clear();
            seek.extend_from_slice(&key);
            seek.push(0);
        }
        Ok(())
    }

    /// Read the last prefix row at or before `start`. Bound the key and value together before copying.
    fn last_prefix_from_bounded(
        &self,
        _cf: ColumnFamily,
        _prefix: &[u8],
        _start: &[u8],
        _max_bytes: usize,
    ) -> Result<Option<KvPair>, crate::BoundedReadError> {
        Err(crate::BoundedReadError::Unsupported)
    }

    fn get_many_sorted(
        &self,
        cf: ColumnFamily,
        keys: &[&[u8]],
    ) -> Result<Vec<Option<Vec<u8>>>, StorageError> {
        check_sorted_snapshot_keys(keys)?;
        keys.iter().map(|key| self.get(cf, key)).collect()
    }

    fn iter_prefix<'a>(
        &'a self,
        cf: ColumnFamily,
        prefix: &[u8],
    ) -> Result<KvIter<'a>, StorageError>;

    fn last_prefix(&self, cf: ColumnFamily, prefix: &[u8]) -> Result<Option<KvPair>, StorageError> {
        let mut last = None;
        for item in self.iter_prefix(cf, prefix)? {
            last = Some(item?);
        }
        Ok(last)
    }

    fn scan_prefix_bounded(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
        limit: PrefixScanLimit,
    ) -> Result<PrefixScan, StorageError> {
        collect_bounded_prefix(self.iter_prefix(cf, prefix)?, &[], limit)
    }

    fn scan_prefix_from_bounded(
        &self,
        cf: ColumnFamily,
        prefix: &[u8],
        start: &[u8],
        limit: PrefixScanLimit,
    ) -> Result<PrefixScan, StorageError>;
}

pub(crate) fn push_bounded_row<V>(
    rows: &mut Vec<KvPair>,
    bytes: &mut usize,
    key: &[u8],
    value: V,
    limit: PrefixScanLimit,
) -> bool
where
    V: AsRef<[u8]> + Into<Vec<u8>>,
{
    let Some(row_bytes) = key.len().checked_add(value.as_ref().len()) else {
        return false;
    };
    let Some(next_bytes) = bytes.checked_add(row_bytes) else {
        return false;
    };
    if rows.len() >= limit.max_rows || (!rows.is_empty() && next_bytes > limit.max_bytes) {
        return false;
    }
    rows.push((key.to_vec(), value.into()));
    *bytes = next_bytes;
    true
}

pub(crate) fn collect_bounded_prefix<K, V>(
    rows: impl Iterator<Item = Result<(K, V), StorageError>>,
    prefix: &[u8],
    limit: PrefixScanLimit,
) -> Result<PrefixScan, StorageError>
where
    K: AsRef<[u8]>,
    V: AsRef<[u8]> + Into<Vec<u8>>,
{
    let mut out = Vec::new();
    let mut bytes = 0;
    for item in rows {
        let (key, value) = item?;
        let key = key.as_ref();
        if !key.starts_with(prefix) {
            break;
        }
        if !push_bounded_row(&mut out, &mut bytes, key, value, limit) {
            return Ok(PrefixScan {
                rows: out,
                complete: false,
            });
        }
    }
    Ok(PrefixScan {
        rows: out,
        complete: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_condition_matches_pre_batch_value() {
        let absent = WriteCondition::Absent {
            cf: ColumnFamily::TxConfirmed,
            key: b"k",
        };
        assert!(absent.matches(None));
        assert!(!absent.matches(Some(b"v")));

        let equals = WriteCondition::Equals {
            cf: ColumnFamily::TxConfirmed,
            key: b"k",
            expected: b"v",
        };
        assert!(!equals.matches(None));
        assert!(equals.matches(Some(b"v")));
        assert!(!equals.matches(Some(b"w")));
    }
}
