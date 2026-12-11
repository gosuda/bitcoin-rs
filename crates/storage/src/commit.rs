use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bitcoin_rs_consensus::primitives::{Hash256, Header};
use bytes::Bytes;

use crate::block_file::BlockFilePosition;
use crate::coins::{CoinStore, WindowDelta};
use crate::durable_head::{
    DURABLE_HEAD_KEY, DurableHead, SCRIPT_ATTESTATION_KEY, ScriptAttestation,
};
use crate::pruning::{BLOCK_DATA_CF, block_body_key};
use crate::undo::block_undo_key;
use crate::utxo::stats::StatsDelta;
use crate::{ColumnFamily, KvStore, StorageError, WriteCondition};

const OPERATOR_KEY_PREFIX_LEN: usize = b"operator-invalid-root:".len();
const OPERATOR_INVALID_ROOT_PREFIX: &[u8; OPERATOR_KEY_PREFIX_LEN] = b"operator-invalid-root:";
const OPERATOR_HEADER_PREFIX: &[u8; OPERATOR_KEY_PREFIX_LEN] = b"operator-saved-header:";

pub type OperatorHeader = (Hash256, [u8; Header::LEN]);

fn operator_header_key(
    prefix: &[u8; OPERATOR_KEY_PREFIX_LEN],
    hash: Hash256,
) -> [u8; OPERATOR_KEY_PREFIX_LEN + 32] {
    let mut key = [0; OPERATOR_KEY_PREFIX_LEN + 32];
    key[..prefix.len()].copy_from_slice(prefix);
    key[prefix.len()..].copy_from_slice(hash.as_byte_array());
    key
}

fn stage_operator_invalidation(
    batch: &mut crate::BufferedWriteBatch,
    hash: Hash256,
    header: &[u8; Header::LEN],
) {
    batch.put(
        ColumnFamily::UtxoMeta,
        &operator_header_key(OPERATOR_INVALID_ROOT_PREFIX, hash),
        header,
    );
}

fn stage_operator_headers(batch: &mut crate::BufferedWriteBatch, headers: &[OperatorHeader]) {
    for (hash, header) in headers {
        batch.put(
            ColumnFamily::UtxoMeta,
            &operator_header_key(OPERATOR_HEADER_PREFIX, *hash),
            header,
        );
    }
}

#[derive(Clone, Copy)]
pub enum DisconnectMode<'a> {
    Ordinary,
    Invalidate {
        root_header: &'a [u8; Header::LEN],
        headers: &'a [OperatorHeader],
    },
}

/// Receipt certifying that an accepted prefix has committed durably.
///
/// Only [`CommitAuthority`] issues a receipt: the fields are private and the
/// only constructor is crate-private, so a caller cannot fabricate one. Every
/// receipt a caller holds was returned by a durable commit (MOD-02).
///
/// ```compile_fail
/// use bitcoin_rs_consensus::primitives::Hash256;
/// let _receipt = bitcoin_rs_storage::DurableReceipt {
///     commit_id: 1,
///     height: 1,
///     tip: Hash256::from_le_bytes(&[0_u8; 32]),
///     chain_tx_count: 1,
/// };
/// ```
// MOD-02
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurableReceipt {
    commit_id: u64,
    height: u32,
    tip: Hash256,
    chain_tx_count: u64,
}

impl DurableReceipt {
    #[must_use]
    pub const fn commit_id(&self) -> u64 {
        self.commit_id
    }

    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    #[must_use]
    pub const fn tip(&self) -> Hash256 {
        self.tip
    }

    #[must_use]
    pub const fn chain_tx_count(&self) -> u64 {
        self.chain_tx_count
    }

    #[must_use]
    pub(crate) const fn from_head(head: &DurableHead) -> Self {
        Self {
            commit_id: head.commit_id,
            height: head.height,
            tip: head.tip,
            chain_tx_count: head.chain_tx_count,
        }
    }
}

/// Staged rows of one epoch ready for atomic commit. The coin rows are the
/// dirty records of the coin store.
#[derive(Clone, Debug)]
pub struct AcceptedPrefix {
    pub expected_head: Option<DurableHead>,
    pub next_head: DurableHead,
    pub undo_rows: Vec<(u32, Hash256, Bytes)>,
    pub body_rows: Vec<(u32, Hash256, BlockFilePosition)>,
    pub attestation: Option<ScriptAttestation>,
}

#[derive(Debug, thiserror::Error)]
pub enum CommitError {
    #[error("mutation admission is closed due to a prior ambiguous storage failure")]
    AdmissionClosed,
    #[error("durable head moved since it was read")]
    PreconditionFailed,
    #[error("a direct coin write was requested while an epoch holds dirty coin records")]
    EpochOpen,
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// Test-only injection point for durable-commit failures and kill points.
///
/// `before_commit` runs before the atomic batch is built so an injected
/// failure leaves the engine exactly at the previous committed prefix, on
/// every engine. `after_commit` runs once the batch is durable and before the
/// receipt returns, matching a crash between durability and publication.
#[cfg(any(test, feature = "test-seam"))]
pub trait CommitFault: Send + Sync {
    fn before_commit(&self, prefix: &AcceptedPrefix) -> Result<(), CommitError> {
        let _ = prefix;
        Ok(())
    }

    fn after_commit(&self, prefix: &AcceptedPrefix, receipt: &DurableReceipt) {
        let _ = (prefix, receipt);
    }
}

/// Single commit authority for canonical chain mutation (CMT-01).
pub struct CommitAuthority {
    store: Arc<dyn KvStore>,
    coins: Arc<CoinStore>,
    admission_closed: AtomicBool,
    #[cfg(any(test, feature = "test-seam"))]
    fault: parking_lot::Mutex<Option<Arc<dyn CommitFault>>>,
}

impl CommitAuthority {
    pub fn new(store: Arc<dyn KvStore>, coins: Arc<CoinStore>) -> Self {
        Self {
            store,
            coins,
            admission_closed: AtomicBool::new(false),
            #[cfg(any(test, feature = "test-seam"))]
            fault: parking_lot::Mutex::new(None),
        }
    }

    #[must_use]
    pub fn is_admission_closed(&self) -> bool {
        self.admission_closed.load(Ordering::Acquire)
    }

    pub fn close_admission(&self) {
        self.admission_closed.store(true, Ordering::Release);
    }

    #[must_use]
    pub fn coins(&self) -> &Arc<CoinStore> {
        &self.coins
    }

    #[must_use]
    pub fn store(&self) -> &Arc<dyn KvStore> {
        &self.store
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn set_fault(&self, fault: Arc<dyn CommitFault>) {
        *self.fault.lock() = Some(fault);
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn clear_fault(&self) {
        *self.fault.lock() = None;
    }

    #[cfg(any(test, feature = "test-seam"))]
    fn check_fault(&self, prefix: &AcceptedPrefix) -> Result<(), CommitError> {
        let fault = self.fault.lock().clone();
        match fault {
            Some(fault) => fault.before_commit(prefix),
            None => Ok(()),
        }
    }

    /// One atomic engine batch: head, attestation, undo rows, body index and
    /// the dirty coin records of the epoch (TLA `CommitBatch`, RCV-02,
    /// CMT-01, CMT-02 step 4), plus the coin statistics row of a new head
    /// (RCV-19).
    ///
    /// The dirty records become clean strictly after durable success (TLA
    /// `InstallCache`, CMT-02 step 5, CMT-03). Every failure drops the dirty
    /// records; ambiguous storage failures also close admission permanently
    /// (TLA `FailAmbiguous`, CMT-04).
    ///
    /// The parameter is the accepted-prefix type, never a plain block (MOD-02):
    ///
    /// ```compile_fail
    /// use bitcoin_rs_storage::{CommitAuthority, AcceptedPrefix};
    /// fn commit_image(
    ///     authority: &CommitAuthority,
    ///     image: bitcoin_rs_consensus::primitives::BlockImage,
    /// ) {
    ///     let _ = authority.commit_prefix(image);
    /// }
    /// ```
    pub fn commit_prefix(&self, prefix: AcceptedPrefix) -> Result<DurableReceipt, CommitError> {
        let committed = self.commit_epoch(&prefix);
        if committed.is_err() {
            self.coins.discard_dirty();
        }
        committed
    }

    fn commit_epoch(&self, prefix: &AcceptedPrefix) -> Result<DurableReceipt, CommitError> {
        if self.is_admission_closed() {
            return Err(CommitError::AdmissionClosed);
        }
        #[cfg(any(test, feature = "test-seam"))]
        self.check_fault(prefix)?;

        #[cfg(debug_assertions)]
        self.coins.validate_dirty_absence()?;
        let coin_delta = self.coins.dirty_delta();
        let mut batch = self.store.new_batch();
        self.stage_commit_rows(&mut batch, prefix)?;
        self.coins.append_window(&mut batch, &coin_delta)?;
        let new_head = prefix.expected_head != Some(prefix.next_head);
        let stats = (new_head && self.coins.tracks_coin_stats())
            .then(|| self.coins.dirty_stats_change())
            .transpose()?;
        if let Some(stats) = &stats {
            self.coins
                .append_stats(&mut batch, stats, &prefix.next_head);
        }
        let fence = self.head_fence(prefix.expected_head.as_ref())?;
        batch.put(
            ColumnFamily::UtxoMeta,
            DURABLE_HEAD_KEY,
            &prefix.next_head.encode(),
        );

        let write_result = self.store.write_durable_if(&[fence.as_condition()], batch);
        match write_result {
            Ok(true) => {
                #[cfg(any(test, feature = "test-seam"))]
                self.notify_commit(prefix);
                self.coins.install_committed(&coin_delta, stats.as_ref());
                self.coins.discard_dirty();
                Ok(DurableReceipt::from_head(&prefix.next_head))
            }
            Ok(false) => Err(CommitError::PreconditionFailed),
            Err(err) => {
                self.close_admission();
                Err(CommitError::Storage(err))
            }
        }
    }

    fn head_fence(&self, expected: Option<&DurableHead>) -> Result<HeadFence, CommitError> {
        let stored = self.store.get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?;
        match (stored, expected) {
            (Some(bytes), Some(current)) => {
                if current.encode().as_slice() != bytes.as_slice() {
                    return Err(CommitError::PreconditionFailed);
                }
                Ok(HeadFence {
                    expected: Some(bytes),
                })
            }
            (Some(bytes), None) => Ok(HeadFence {
                expected: Some(bytes),
            }),
            (None, Some(_)) | (None, None) => Ok(HeadFence { expected: None }),
        }
    }

    fn stage_commit_rows(
        &self,
        batch: &mut crate::batch::BufferedWriteBatch,
        prefix: &AcceptedPrefix,
    ) -> Result<(), CommitError> {
        self.stage_attestation_rows(
            batch,
            prefix.expected_head.as_ref(),
            &prefix.next_head,
            prefix.attestation,
        )?;

        for (height, hash, record) in &prefix.undo_rows {
            batch.put_value(
                ColumnFamily::UndoData,
                &block_undo_key(*height, *hash),
                record.clone(),
            );
        }

        let mut file_heights = std::collections::BTreeMap::<u32, u32>::new();
        for (height, hash, position) in &prefix.body_rows {
            batch.put(
                BLOCK_DATA_CF,
                &block_body_key(*height, *hash),
                &position.encode(),
            );
            file_heights
                .entry(position.file_no)
                .and_modify(|maximum| *maximum = (*maximum).max(*height))
                .or_insert(*height);
        }
        for (file_no, maximum) in file_heights {
            let key = crate::block_file_max_height_key(file_no);
            let prior = self.store.get(BLOCK_DATA_CF, &key)?;
            let maximum = match prior {
                Some(bytes) => crate::decode_block_file_max_height(&bytes)
                    .ok_or_else(|| {
                        StorageError::IncompatibleData(
                            "invalid block-file maximum height".to_owned(),
                        )
                    })?
                    .max(maximum),
                None => maximum,
            };
            batch.put(
                BLOCK_DATA_CF,
                &key,
                &crate::encode_block_file_max_height(maximum),
            );
        }
        Ok(())
    }

    fn stage_attestation_rows(
        &self,
        batch: &mut crate::batch::BufferedWriteBatch,
        expected_head: Option<&DurableHead>,
        next_head: &DurableHead,
        batch_attestation: Option<ScriptAttestation>,
    ) -> Result<(), CommitError> {
        let previous = match expected_head {
            Some(current) => self.load_attestation(current)?,
            None => ScriptAttestation::Full,
        };
        let attestation = batch_attestation.map_or(previous, |batch| previous.min(batch));
        batch.put(
            ColumnFamily::UtxoMeta,
            SCRIPT_ATTESTATION_KEY,
            &attestation.row(next_head.commit_id),
        );
        Ok(())
    }

    #[cfg(any(test, feature = "test-seam"))]
    fn notify_commit(&self, prefix: &AcceptedPrefix) {
        let receipt = DurableReceipt::from_head(&prefix.next_head);
        let fault = self.fault.lock().clone();
        if let Some(fault) = fault {
            fault.after_commit(prefix, &receipt);
        }
    }
    pub fn operator_invalid_roots(&self) -> Result<Vec<OperatorHeader>, StorageError> {
        self.operator_header_rows(OPERATOR_INVALID_ROOT_PREFIX)
    }

    pub fn operator_headers(&self) -> Result<Vec<OperatorHeader>, StorageError> {
        self.operator_header_rows(OPERATOR_HEADER_PREFIX)
    }

    fn operator_header_rows(&self, prefix: &[u8]) -> Result<Vec<OperatorHeader>, StorageError> {
        self.store
            .iter_prefix(ColumnFamily::UtxoMeta, prefix)?
            .map(|row| {
                let (key, value) = row?;
                let hash: &[u8; 32] = key[prefix.len()..].try_into().map_err(|_| {
                    StorageError::InvalidOperation("invalid operator invalidation key")
                })?;
                let header = value.as_slice().try_into().map_err(|_| {
                    StorageError::InvalidOperation("invalid operator invalidation value")
                })?;
                Ok((Hash256::from_le_bytes(hash), header))
            })
            .collect()
    }

    pub fn invalidate_side_branch(
        &self,
        root: Hash256,
        header: &[u8; Header::LEN],
        headers: &[OperatorHeader],
    ) -> Result<(), CommitError> {
        let mut batch = self.store.new_batch();
        stage_operator_invalidation(&mut batch, root, header);
        stage_operator_headers(&mut batch, headers);
        self.commit_operator_invalidations(batch)
    }

    pub fn reconsider_blocks(
        &self,
        cleared: &[Hash256],
        retained: &[OperatorHeader],
    ) -> Result<(), CommitError> {
        let mut batch = self.store.new_batch();
        for &root in cleared {
            batch.delete(
                ColumnFamily::UtxoMeta,
                &operator_header_key(OPERATOR_INVALID_ROOT_PREFIX, root),
            );
        }
        for (hash, header) in retained {
            stage_operator_invalidation(&mut batch, *hash, header);
        }
        self.commit_operator_invalidations(batch)
    }

    fn commit_operator_invalidations(
        &self,
        batch: crate::BufferedWriteBatch,
    ) -> Result<(), CommitError> {
        if self.is_admission_closed() {
            return Err(CommitError::AdmissionClosed);
        }
        self.store
            .write_durable(batch)
            .inspect_err(|_| self.close_admission())?;
        Ok(())
    }

    /// Commit a chain disconnection durably.
    pub fn commit_disconnect(
        &self,
        expected_head: &DurableHead,
        next_head: &DurableHead,
        coin_delta: WindowDelta,
        mode: DisconnectMode<'_>,
    ) -> Result<DurableReceipt, CommitError> {
        if self.is_admission_closed() {
            return Err(CommitError::AdmissionClosed);
        }
        if self.coins.has_dirty() {
            return Err(CommitError::EpochOpen);
        }
        let stored_bytes = self.store.get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?;
        let condition = match &stored_bytes {
            Some(bytes) => {
                if expected_head.encode() != bytes.as_slice() {
                    return Err(CommitError::PreconditionFailed);
                }
                WriteCondition::Equals {
                    cf: ColumnFamily::UtxoMeta,
                    key: DURABLE_HEAD_KEY,
                    expected: bytes,
                }
            }
            None => WriteCondition::Absent {
                cf: ColumnFamily::UtxoMeta,
                key: DURABLE_HEAD_KEY,
            },
        };
        let mut batch = self.store.new_batch();
        self.stage_attestation_rows(&mut batch, Some(expected_head), next_head, None)?;
        batch.put(
            ColumnFamily::UtxoMeta,
            DURABLE_HEAD_KEY,
            &next_head.encode(),
        );
        if let DisconnectMode::Invalidate {
            root_header,
            headers,
        } = mode
        {
            stage_operator_invalidation(&mut batch, expected_head.tip, root_header);
            stage_operator_headers(&mut batch, headers);
        }
        self.coins.append_window(&mut batch, &coin_delta)?;
        let stats = self.batch_stats(&coin_delta)?;
        if let Some(stats) = &stats {
            self.coins.append_stats_at(
                &mut batch,
                stats,
                next_head,
                next_head.height,
                next_head.chain_tx_count,
            );
        }
        let write_result = self.store.write_durable_if(&[condition], batch);
        match write_result {
            Ok(true) => {
                self.coins.install_committed(&coin_delta, stats.as_ref());
                Ok(DurableReceipt::from_head(next_head))
            }
            Ok(false) => Err(CommitError::PreconditionFailed),
            Err(err) => {
                self.close_admission();
                Err(CommitError::Storage(err))
            }
        }
    }

    /// Write a coin-only delta under the current head precondition.
    ///
    /// Used during boot rewind when the checkpoint image has coins ahead of
    /// the durable head. The head row and the coin statistics row are unchanged.
    pub fn rewind_coins(&self, coin_delta: &WindowDelta) -> Result<(), CommitError> {
        if self.is_admission_closed() {
            return Err(CommitError::AdmissionClosed);
        }
        if self.coins.has_dirty() {
            return Err(CommitError::EpochOpen);
        }
        let Some(head_bytes) = self.store.get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)? else {
            return Ok(());
        };
        let condition = WriteCondition::Equals {
            cf: ColumnFamily::UtxoMeta,
            key: DURABLE_HEAD_KEY,
            expected: &head_bytes,
        };
        let mut batch = self.store.new_batch();
        batch.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head_bytes);
        self.coins.append_window(&mut batch, coin_delta)?;
        let stats = self.batch_stats(coin_delta)?;
        let write_result = self.store.write_durable_if(&[condition], batch);
        match write_result {
            Ok(true) => {
                self.coins.install_committed(coin_delta, stats.as_ref());
                Ok(())
            }
            Ok(false) => Err(CommitError::PreconditionFailed),
            Err(err) => {
                self.close_admission();
                Err(CommitError::Storage(err))
            }
        }
    }

    fn batch_stats(&self, coin_delta: &WindowDelta) -> Result<Option<StatsDelta>, StorageError> {
        self.coins
            .tracks_coin_stats()
            .then(|| self.coins.stats_change(coin_delta))
            .transpose()
    }

    fn load_attestation(&self, head: &DurableHead) -> Result<ScriptAttestation, StorageError> {
        self.store
            .get(ColumnFamily::UtxoMeta, SCRIPT_ATTESTATION_KEY)?
            .map_or(Ok(ScriptAttestation::Unattested), |row| {
                ScriptAttestation::from_row(&row, head)
            })
    }
}

/// The stored durable-head bytes held as a compare-and-write fence.
struct HeadFence {
    expected: Option<Vec<u8>>,
}

impl HeadFence {
    fn as_condition(&self) -> WriteCondition<'_> {
        match &self.expected {
            Some(bytes) => WriteCondition::Equals {
                cf: ColumnFamily::UtxoMeta,
                key: DURABLE_HEAD_KEY,
                expected: bytes,
            },
            None => WriteCondition::Absent {
                cf: ColumnFamily::UtxoMeta,
                key: DURABLE_HEAD_KEY,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // MOD-02
    #[test]
    fn receipts_are_issued_only_by_the_commit_authority() {
        let store: Arc<dyn KvStore> = Arc::new(crate::MemoryKvStore::new());
        let coins = Arc::new(CoinStore::open(Arc::clone(&store), 64 * 1024 * 1024));
        let authority = CommitAuthority::new(Arc::clone(&store), coins);
        let next = DurableHead {
            commit_id: 1,
            height: 5,
            tip: Hash256::from_le_bytes(&[7_u8; 32]),
            chain_tx_count: 42,
            body_extent: None,
            undo_extent: None,
        };
        let receipt = authority
            .commit_prefix(AcceptedPrefix {
                expected_head: None,
                next_head: next,
                undo_rows: Vec::new(),
                body_rows: Vec::new(),
                attestation: None,
            })
            .unwrap_or_else(|error| panic!("first commit: {error}"));
        assert_eq!(receipt.commit_id(), 1);
        assert_eq!(receipt.height(), 5);
        assert_eq!(receipt.tip(), next.tip);
        assert_eq!(receipt.chain_tx_count(), 42);
        let row = store
            .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)
            .unwrap_or_else(|error| panic!("head row: {error}"))
            .unwrap_or_else(|| panic!("head row is present"));
        let stored = DurableHead::decode(&row);
        assert_eq!(stored.as_ref(), Some(&next));
    }
}
