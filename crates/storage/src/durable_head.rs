use bitcoin_rs_consensus::primitives::Hash256;

pub(crate) fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
        }
    }
    !crc
}
use crate::{ColumnFamily, KvSnapshot, KvStore, StorageError, WriteCondition};

pub const DURABLE_HEAD_KEY: &[u8] = b"node:durable-head";

pub const DURABLE_HEAD_UNREADABLE_MESSAGE: &str =
    "durable head row is unreadable; refusing to treat it as absent";

pub const SCRIPT_ATTESTATION_KEY: &[u8] = b"node:script-attestation";

const SCRIPT_ATTESTATION_ROW_LEN: usize = 9;

const SCRIPT_ATTESTATION_UNREADABLE_MESSAGE: &str = "script attestation row is unreadable";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScriptAttestation {
    Unattested,
    AssumeValid,
    Full,
}

impl ScriptAttestation {
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Unattested => 0,
            Self::AssumeValid => 1,
            Self::Full => 2,
        }
    }

    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Unattested),
            1 => Some(Self::AssumeValid),
            2 => Some(Self::Full),
            _ => None,
        }
    }

    pub(crate) fn row(self, commit_id: u64) -> [u8; SCRIPT_ATTESTATION_ROW_LEN] {
        let mut row = [0_u8; SCRIPT_ATTESTATION_ROW_LEN];
        row[..8].copy_from_slice(&commit_id.to_le_bytes());
        row[8] = self.byte();
        row
    }

    pub(crate) fn from_row(row: &[u8], head: &DurableHead) -> Result<Self, StorageError> {
        let corrupt =
            || StorageError::IncompatibleData(SCRIPT_ATTESTATION_UNREADABLE_MESSAGE.to_owned());
        let row: &[u8; SCRIPT_ATTESTATION_ROW_LEN] = row.try_into().map_err(|_| corrupt())?;
        let commit_id = u64::from_le_bytes(row[..8].try_into().map_err(|_| corrupt())?);
        let level = Self::from_byte(row[8]).ok_or_else(corrupt)?;
        Ok(if commit_id == head.commit_id {
            level
        } else {
            Self::Unattested
        })
    }
}

pub const DURABLE_HEAD_FORMAT_VERSION: u8 = 4;

const DURABLE_HEAD_MAGIC: [u8; 4] = *b"BRSD";

pub(crate) const CANONICAL_HEAD_PAYLOAD_LEN: usize = 102;
const DURABLE_HEAD_PAYLOAD_LEN: usize =
    CANONICAL_HEAD_PAYLOAD_LEN + crate::assumeutxo::AssumeUtxoDiskStatus::ENCODED_LEN;

const DURABLE_HEAD_FRAME_LEN: usize = DURABLE_HEAD_MAGIC.len() + 1 + 4 + DURABLE_HEAD_PAYLOAD_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyExtent {
    pub file_no: u32,
    pub offset: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurableHead {
    pub commit_id: u64,
    pub height: u32,
    pub tip: Hash256,
    pub chain_tx_count: u64,
    pub body_extent: Option<BodyExtent>,
    pub undo_extent: Option<(u32, Hash256)>,
}

impl DurableHead {
    #[must_use]
    pub fn encode(&self) -> [u8; DURABLE_HEAD_FRAME_LEN] {
        let mut payload = [0_u8; DURABLE_HEAD_PAYLOAD_LEN];
        payload[0..8].copy_from_slice(&self.commit_id.to_be_bytes());
        payload[8..12].copy_from_slice(&self.height.to_be_bytes());
        payload[12..44].copy_from_slice(self.tip.as_byte_array());
        payload[44..52].copy_from_slice(&self.chain_tx_count.to_be_bytes());
        payload[52] = u8::from(self.body_extent.is_some());
        if let Some(extent) = self.body_extent {
            payload[53..57].copy_from_slice(&extent.file_no.to_be_bytes());
            payload[57..65].copy_from_slice(&extent.offset.to_be_bytes());
        }
        payload[65] = u8::from(self.undo_extent.is_some());
        if let Some((height, hash)) = self.undo_extent {
            payload[66..70].copy_from_slice(&height.to_be_bytes());
            payload[70..102].copy_from_slice(hash.as_byte_array());
        }

        let mut frame = [0_u8; DURABLE_HEAD_FRAME_LEN];
        frame[..DURABLE_HEAD_MAGIC.len()].copy_from_slice(&DURABLE_HEAD_MAGIC);
        frame[DURABLE_HEAD_MAGIC.len()] = DURABLE_HEAD_FORMAT_VERSION;
        let checksum = crc32c(&payload);
        frame[5..9].copy_from_slice(&checksum.to_le_bytes());
        frame[9..].copy_from_slice(&payload);
        frame
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let header = DURABLE_HEAD_MAGIC.len() + 1 + 4;
        if bytes.len() != DURABLE_HEAD_FRAME_LEN
            || bytes[..DURABLE_HEAD_MAGIC.len()] != DURABLE_HEAD_MAGIC
            || bytes[DURABLE_HEAD_MAGIC.len()] != DURABLE_HEAD_FORMAT_VERSION
        {
            return None;
        }
        let checksum = u32::from_le_bytes(
            bytes[DURABLE_HEAD_MAGIC.len() + 1..header]
                .try_into()
                .ok()?,
        );
        let payload = &bytes[header..];
        if crc32c(payload) != checksum {
            return None;
        }
        if payload[CANONICAL_HEAD_PAYLOAD_LEN..]
            .iter()
            .any(|byte| *byte != 0)
        {
            return None;
        }
        parse_payload(&payload[..CANONICAL_HEAD_PAYLOAD_LEN])
    }
}

pub(crate) fn parse_payload(payload: &[u8]) -> Option<DurableHead> {
    if payload.len() != CANONICAL_HEAD_PAYLOAD_LEN {
        return None;
    }
    let commit_id = u64::from_be_bytes(payload[0..8].try_into().ok()?);
    let height = u32::from_be_bytes(payload[8..12].try_into().ok()?);
    let tip = Hash256::from_le_bytes(&payload[12..44].try_into().ok()?);
    let chain_tx_count = u64::from_be_bytes(payload[44..52].try_into().ok()?);
    let body_present = payload[52];
    let undo_present = payload[65];
    if body_present > 1 || undo_present > 1 {
        return None;
    }
    let body_extent = if body_present == 1 {
        Some(BodyExtent {
            file_no: u32::from_be_bytes(payload[53..57].try_into().ok()?),
            offset: u64::from_be_bytes(payload[57..65].try_into().ok()?),
        })
    } else {
        None
    };
    let undo_extent = if undo_present == 1 {
        let height = u32::from_be_bytes(payload[66..70].try_into().ok()?);
        let hash = Hash256::from_le_bytes(&payload[70..102].try_into().ok()?);
        Some((height, hash))
    } else {
        None
    };
    Some(DurableHead {
        commit_id,
        height,
        tip,
        chain_tx_count,
        body_extent,
        undo_extent,
    })
}

#[derive(Debug, Default)]
pub struct CommitRecords<'a> {
    pub undo_rows: Vec<(u32, Hash256, &'a [u8])>,
    pub body_rows: Vec<(u32, Hash256, crate::block_file::BlockFilePosition)>,
    pub attestation: Option<ScriptAttestation>,
}

pub trait DurableHeadStore: Send + Sync + 'static {
    fn load(&self) -> Result<Option<DurableHead>, StorageError>;

    fn load_attestation(&self, head: &DurableHead) -> Result<ScriptAttestation, StorageError>;

    fn attest(&self, head: &DurableHead, level: ScriptAttestation) -> Result<(), StorageError>;
}

pub fn read_snapshot_head(snapshot: &dyn KvSnapshot) -> Result<Option<DurableHead>, StorageError> {
    let row = snapshot
        .get_bounded(
            ColumnFamily::UtxoMeta,
            DURABLE_HEAD_KEY,
            DURABLE_HEAD_FRAME_LEN,
        )
        .map_err(|error| row_read_error(error, DURABLE_HEAD_UNREADABLE_MESSAGE))?;
    decode_head_row(row)
}

pub fn read_snapshot_attestation(
    snapshot: &dyn KvSnapshot,
    head: &DurableHead,
) -> Result<ScriptAttestation, StorageError> {
    let row = snapshot
        .get_bounded(
            ColumnFamily::UtxoMeta,
            SCRIPT_ATTESTATION_KEY,
            SCRIPT_ATTESTATION_ROW_LEN,
        )
        .map_err(|error| row_read_error(error, SCRIPT_ATTESTATION_UNREADABLE_MESSAGE))?;
    decode_attestation_row(row, head)
}

fn row_read_error(error: crate::BoundedReadError, unreadable_message: &str) -> StorageError {
    match error {
        crate::BoundedReadError::Limit { .. } => {
            StorageError::IncompatibleData(unreadable_message.to_owned())
        }
        error => StorageError::backend(error.to_string()),
    }
}

fn decode_head_row(row: Option<Vec<u8>>) -> Result<Option<DurableHead>, StorageError> {
    row.map(|bytes| {
        DurableHead::decode(&bytes).ok_or_else(|| {
            StorageError::IncompatibleData(DURABLE_HEAD_UNREADABLE_MESSAGE.to_owned())
        })
    })
    .transpose()
}

fn decode_attestation_row(
    row: Option<Vec<u8>>,
    head: &DurableHead,
) -> Result<ScriptAttestation, StorageError> {
    row.map_or(Ok(ScriptAttestation::Unattested), |row| {
        ScriptAttestation::from_row(&row, head)
    })
}

pub struct KvDurableHeadStore<S: KvStore> {
    store: std::sync::Arc<S>,
}

impl<S: KvStore> KvDurableHeadStore<S> {
    #[must_use]
    pub const fn new(store: std::sync::Arc<S>) -> Self {
        Self { store }
    }

    fn load_bytes(&self) -> Result<Option<Vec<u8>>, StorageError> {
        self.store
            .get_bounded(
                ColumnFamily::UtxoMeta,
                DURABLE_HEAD_KEY,
                DURABLE_HEAD_FRAME_LEN,
            )
            .map_err(|error| row_read_error(error, DURABLE_HEAD_UNREADABLE_MESSAGE))
    }

    fn load_attestation_row(&self) -> Result<Option<Vec<u8>>, StorageError> {
        self.store
            .get_bounded(
                ColumnFamily::UtxoMeta,
                SCRIPT_ATTESTATION_KEY,
                SCRIPT_ATTESTATION_ROW_LEN,
            )
            .map_err(|error| row_read_error(error, SCRIPT_ATTESTATION_UNREADABLE_MESSAGE))
    }

    fn write_attestation(
        &self,
        head: &DurableHead,
        level: ScriptAttestation,
    ) -> Result<(), StorageError> {
        let mut batch = self.store.new_batch();
        batch.put(
            ColumnFamily::UtxoMeta,
            SCRIPT_ATTESTATION_KEY,
            &level.row(head.commit_id),
        );
        let condition = WriteCondition::Equals {
            cf: ColumnFamily::UtxoMeta,
            key: DURABLE_HEAD_KEY,
            expected: &head.encode(),
        };
        if !self.store.write_durable_if(&[condition], batch)? {
            return Err(StorageError::InvalidOperation(
                "durable head moved since it was read",
            ));
        }
        Ok(())
    }
}

impl<S: KvStore> DurableHeadStore for KvDurableHeadStore<S> {
    fn load(&self) -> Result<Option<DurableHead>, StorageError> {
        decode_head_row(self.load_bytes()?)
    }

    fn load_attestation(&self, head: &DurableHead) -> Result<ScriptAttestation, StorageError> {
        decode_attestation_row(self.load_attestation_row()?, head)
    }

    fn attest(&self, head: &DurableHead, level: ScriptAttestation) -> Result<(), StorageError> {
        self.write_attestation(head, level)
    }
}

#[derive(Debug, Default)]
pub struct InMemoryDurableHeadStore {
    head: parking_lot::RwLock<Option<DurableHead>>,
    attestation: parking_lot::RwLock<Option<(u64, ScriptAttestation)>>,
}

impl InMemoryDurableHeadStore {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            head: parking_lot::RwLock::new(None),
            attestation: parking_lot::RwLock::new(None),
        }
    }
}

impl DurableHeadStore for InMemoryDurableHeadStore {
    fn load(&self) -> Result<Option<DurableHead>, StorageError> {
        Ok(*self.head.read())
    }

    fn load_attestation(&self, head: &DurableHead) -> Result<ScriptAttestation, StorageError> {
        let attestation = *self.attestation.read();
        Ok(match attestation {
            Some((commit_id, level)) if commit_id == head.commit_id => level,
            _ => ScriptAttestation::Unattested,
        })
    }

    fn attest(&self, head: &DurableHead, level: ScriptAttestation) -> Result<(), StorageError> {
        let current = self.head.read();
        if current.as_ref() != Some(head) {
            return Err(StorageError::InvalidOperation(
                "durable head moved since it was read",
            ));
        }
        *self.attestation.write() = Some((head.commit_id, level));
        Ok(())
    }
}

impl InMemoryDurableHeadStore {
    /// Test-seam head mutation for the in-memory stub; production code writes
    /// heads only through [`CommitAuthority`](crate::CommitAuthority).
    pub fn commit(
        &self,
        expected: Option<&DurableHead>,
        next: &DurableHead,
        records: &CommitRecords<'_>,
    ) -> Result<(), StorageError> {
        let mut head = self.head.write();
        if head.as_ref() != expected {
            return Err(StorageError::InvalidOperation(
                "durable head moved since it was read",
            ));
        }
        let previous = match expected {
            Some(current) => self.load_attestation(current)?,
            None => ScriptAttestation::Full,
        };
        let level = records
            .attestation
            .map_or(previous, |batch| previous.min(batch));
        *self.attestation.write() = Some((next.commit_id, level));
        *head = Some(*next);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn sample(commit_id: u64) -> DurableHead {
        DurableHead {
            commit_id,
            height: 41,
            tip: Hash256::from_le_bytes(&[0x5A_u8; 32]),
            chain_tx_count: 123_456,
            body_extent: Some(BodyExtent {
                file_no: 1,
                offset: 9_876,
            }),
            undo_extent: Some((41, Hash256::from_le_bytes(&[0x5A_u8; 32]))),
        }
    }

    #[test]
    fn frame_round_trips_extents() {
        let head = sample(7);
        assert_eq!(DurableHead::decode(&head.encode()), Some(head));

        let bare = DurableHead {
            body_extent: None,
            undo_extent: None,
            ..sample(1)
        };
        assert_eq!(DurableHead::decode(&bare.encode()), Some(bare));
    }

    #[test]
    fn frame_fails_closed_on_corruption() {
        let mut frame = sample(7).encode();
        frame[DURABLE_HEAD_MAGIC.len()] = DURABLE_HEAD_FORMAT_VERSION + 1;
        assert_eq!(DurableHead::decode(&frame), None);

        let mut frame = sample(7).encode();
        let last = frame.len() - 1;
        frame[last] ^= 0x80;
        assert_eq!(DurableHead::decode(&frame), None);

        let mut frame = sample(7).encode();
        frame[0] = b'X';
        assert_eq!(DurableHead::decode(&frame), None);

        let frame = sample(7).encode();
        assert_eq!(DurableHead::decode(&frame[..frame.len() - 1]), None);
    }

    #[test]
    fn memory_store_honors_the_fence() -> Result<(), StorageError> {
        let store = InMemoryDurableHeadStore::new();
        let first = sample(1);
        store.commit(None, &first, &CommitRecords::default())?;
        let second = DurableHead {
            commit_id: 2,
            ..sample(2)
        };
        let stale = DurableHead {
            commit_id: 9,
            ..first
        };
        assert!(
            store
                .commit(Some(&stale), &second, &CommitRecords::default())
                .is_err()
        );
        assert_eq!(store.load()?, Some(first));
        store.commit(Some(&first), &second, &CommitRecords::default())?;
        assert_eq!(store.load()?, Some(second));
        Ok(())
    }

    // RCV-02
    #[test]
    fn memory_attest_holds_the_head_until_the_attestation_is_written() -> Result<(), StorageError> {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let store = Arc::new(InMemoryDurableHeadStore::new());
        let head = sample(1);
        store.commit(None, &head, &CommitRecords::default())?;
        let attestation = store.attestation.write();
        let worker = {
            let store = Arc::clone(&store);
            std::thread::spawn(move || store.attest(&head, ScriptAttestation::Full))
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if store.head.try_write().is_none() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "attest released the head before writing the attestation"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(attestation);
        worker
            .join()
            .map_err(|_| StorageError::InvalidOperation("attest thread panicked"))??;
        assert_eq!(
            store.load_attestation(&head)?,
            ScriptAttestation::Full,
            "the attestation names the head it was checked against"
        );
        Ok(())
    }

    #[derive(Default)]
    struct CountingStore {
        inner: crate::MemoryKvStore,
        unbounded_gets: std::sync::atomic::AtomicUsize,
    }

    struct CountingSnapshot<'a> {
        inner: Box<dyn KvSnapshot + 'a>,
        unbounded_gets: &'a std::sync::atomic::AtomicUsize,
    }

    impl KvSnapshot for CountingSnapshot<'_> {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.unbounded_gets.fetch_add(1, Ordering::SeqCst);
            self.inner.get(cf, key)
        }

        fn get_bounded(
            &self,
            cf: ColumnFamily,
            key: &[u8],
            max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
            self.inner.get_bounded(cf, key, max_bytes)
        }

        fn iter_prefix<'a>(
            &'a self,
            cf: ColumnFamily,
            prefix: &[u8],
        ) -> Result<crate::KvIter<'a>, StorageError> {
            self.inner.iter_prefix(cf, prefix)
        }

        fn scan_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            limit: crate::PrefixScanLimit,
        ) -> Result<crate::PrefixScan, StorageError> {
            self.inner
                .scan_prefix_from_bounded(cf, prefix, start, limit)
        }
    }

    impl KvStore for CountingStore {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.unbounded_gets.fetch_add(1, Ordering::SeqCst);
            self.inner.get(cf, key)
        }

        fn get_bounded(
            &self,
            cf: ColumnFamily,
            key: &[u8],
            max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
            self.inner.get_bounded(cf, key, max_bytes)
        }

        fn iter_prefix<'a>(
            &'a self,
            cf: ColumnFamily,
            prefix: &[u8],
        ) -> Result<crate::KvIter<'a>, StorageError> {
            self.inner.iter_prefix(cf, prefix)
        }

        fn scan_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            limit: crate::PrefixScanLimit,
        ) -> Result<crate::PrefixScan, StorageError> {
            self.inner
                .scan_prefix_from_bounded(cf, prefix, start, limit)
        }

        fn new_batch(&self) -> crate::BufferedWriteBatch {
            self.inner.new_batch()
        }

        fn write(&self, batch: crate::BufferedWriteBatch) -> Result<(), StorageError> {
            self.inner.write(batch)
        }

        fn write_durable_if(
            &self,
            conditions: &[WriteCondition<'_>],
            batch: crate::BufferedWriteBatch,
        ) -> Result<bool, StorageError> {
            self.inner.write_durable_if(conditions, batch)
        }

        fn flush(&self) -> Result<(), StorageError> {
            self.inner.flush()
        }

        fn snapshot(&self) -> Result<Box<dyn KvSnapshot + '_>, StorageError> {
            let inner = self.inner.snapshot()?;
            Ok(Box::new(CountingSnapshot {
                inner,
                unbounded_gets: &self.unbounded_gets,
            }))
        }

        fn multi_get(
            &self,
            cf: ColumnFamily,
            keys: &[&[u8]],
        ) -> Result<Vec<Option<crate::Bytes>>, StorageError> {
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

        fn arm_persist_fault(&self, fault: crate::PersistFault) {
            self.inner.arm_persist_fault(fault)
        }
    }

    impl CountingStore {
        fn unbounded_gets(&self) -> usize {
            self.unbounded_gets.load(Ordering::SeqCst)
        }
    }

    // BUD-01
    #[test]
    fn head_and_attestation_rows_are_read_through_their_frame_bounds() -> Result<(), StorageError> {
        use std::sync::Arc;

        let head = sample(7);
        let attested = ScriptAttestation::AssumeValid.row(head.commit_id);
        let store = Arc::new(CountingStore::default());
        let durable = KvDurableHeadStore::new(Arc::clone(&store));
        store.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head.encode())?;
        store.put(ColumnFamily::UtxoMeta, SCRIPT_ATTESTATION_KEY, &attested)?;
        assert_eq!(read_snapshot_head(store.snapshot()?.as_ref())?, Some(head));
        assert_eq!(
            read_snapshot_attestation(store.snapshot()?.as_ref(), &head)?,
            ScriptAttestation::AssumeValid
        );
        assert_eq!(durable.load()?, Some(head));
        assert_eq!(
            durable.load_attestation(&head)?,
            ScriptAttestation::AssumeValid
        );
        assert_eq!(store.unbounded_gets(), 0);

        store.put(
            ColumnFamily::UtxoMeta,
            DURABLE_HEAD_KEY,
            &[0_u8; DURABLE_HEAD_FRAME_LEN + 1],
        )?;
        let head_row = read_snapshot_head(store.snapshot()?.as_ref());
        assert!(
            matches!(head_row, Err(StorageError::IncompatibleData(_))),
            "an oversized head row must stay unreadable: {head_row:?}"
        );
        let loaded_head = durable.load();
        assert!(
            matches!(loaded_head, Err(StorageError::IncompatibleData(_))),
            "an oversized head row must stay unreadable: {loaded_head:?}"
        );
        store.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head.encode())?;

        store.put(
            ColumnFamily::UtxoMeta,
            SCRIPT_ATTESTATION_KEY,
            &[0_u8; SCRIPT_ATTESTATION_ROW_LEN + 1],
        )?;
        let attestation_row = read_snapshot_attestation(store.snapshot()?.as_ref(), &head);
        assert!(
            matches!(attestation_row, Err(StorageError::IncompatibleData(_))),
            "an oversized attestation row must stay unreadable: {attestation_row:?}"
        );
        let loaded_attestation = durable.load_attestation(&head);
        assert!(
            matches!(loaded_attestation, Err(StorageError::IncompatibleData(_))),
            "an oversized attestation row must stay unreadable: {loaded_attestation:?}"
        );
        assert_eq!(store.unbounded_gets(), 0);
        Ok(())
    }
}
