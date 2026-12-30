use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use bitcoin_rs_consensus::primitives::chain_constants::CORE_REORG_SAFETY_MARGIN;
use core::mem::size_of;

mod block_pruner;
mod lease;

pub use crate::undo::block_undo_key;
pub(crate) use block_pruner::{BLOCK_BODY_PREFIX_BYTES, decode_block_body_locator};
pub use block_pruner::{BLOCK_DATA_CF, block_body_key};

pub use lease::{
    HistoryAccess, HistoryLease, HistoryUnavailable, MandatoryRetention, PruneReservation,
    RetentionBudget, RetentionError, RetentionLease, RetentionRegistry,
};

#[must_use]
pub fn block_body_row_len(row: &[u8]) -> Option<u64> {
    crate::BlockFilePosition::decode(row).map(|position| u64::from(position.len))
}

const BYTES_PER_MIB: u64 = 1024 * 1024;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PrunePolicy {
    pub target_size_mb: u64,
    pub keep_below_tip: u32,
}

impl PrunePolicy {
    #[must_use]
    pub const fn is_full_node(self) -> bool {
        self.target_size_mb == u64::MAX
    }

    #[must_use]
    pub const fn target_size_bytes(self) -> u64 {
        self.target_size_mb.saturating_mul(BYTES_PER_MIB)
    }

    #[must_use]
    pub fn retention_depth(self) -> u32 {
        self.keep_below_tip.max(CORE_REORG_SAFETY_MARGIN)
    }
}

use crate::{BufferedWriteBatch, StorageError};
use thiserror::Error;

const PRUNEHEIGHT_METADATA_KEY: &[u8] = b"node:pruneheight";
const PRUNE_EXECUTED_METADATA_KEY: &[u8] = b"node:prune_executed";
/// Monotonic per-pass receipt: each prune batch stores its sequence value,
/// so a failed `write_durable` can prove whether *this* batch applied even
/// when a retry repeats the same frontier and requested height.
const PRUNE_BATCH_METADATA_KEY: &[u8] = b"node:prune_batch";

pub(crate) fn is_block_body_locator_key(cf: crate::ColumnFamily, key: &[u8]) -> bool {
    cf == BLOCK_DATA_CF && key.len() == block_pruner::KEY_LEN && key[0] == b'b'
}

fn load_u32_metadata<S: crate::KvStore + ?Sized>(
    store: &S,
    key: &[u8],
    what: &str,
) -> Result<Option<u32>, StorageError> {
    let Some(bytes) = store.get(crate::ColumnFamily::UtxoMeta, key)? else {
        return Ok(None);
    };
    if bytes.len() != size_of::<u32>() {
        return Err(StorageError::IncompatibleData(format!(
            "invalid persisted {what} length {}",
            bytes.len()
        )));
    }
    let mut encoded = [0_u8; size_of::<u32>()];
    encoded.copy_from_slice(&bytes);
    Ok(Some(u32::from_be_bytes(encoded)))
}

fn load_prune_batch<S: crate::KvStore + ?Sized>(store: &S) -> Result<Option<u64>, StorageError> {
    let Some(bytes) = store.get(crate::ColumnFamily::UtxoMeta, PRUNE_BATCH_METADATA_KEY)? else {
        return Ok(None);
    };
    if bytes.len() != size_of::<u64>() {
        return Err(StorageError::IncompatibleData(format!(
            "invalid persisted prune batch length {}",
            bytes.len()
        )));
    }
    let mut encoded = [0_u8; size_of::<u64>()];
    encoded.copy_from_slice(&bytes);
    Ok(Some(u64::from_be_bytes(encoded)))
}

pub fn load_pruneheight(store: &dyn crate::KvStore) -> Result<Option<u32>, StorageError> {
    load_u32_metadata(store, PRUNEHEIGHT_METADATA_KEY, "pruneheight")
}

pub fn load_executed_frontier(
    store: &dyn crate::KvStore,
) -> Result<Option<ExecutedFrontier>, StorageError> {
    let height = load_u32_metadata(store, PRUNE_EXECUTED_METADATA_KEY, "prune frontier")?;
    Ok(height.map(ExecutedFrontier::new))
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ExecutedFrontier(u32);

impl ExecutedFrontier {
    pub const NONE: Self = Self(0);

    #[must_use]
    pub const fn new(height: u32) -> Self {
        Self(height)
    }

    #[must_use]
    pub(crate) const fn get(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn height(self) -> u32 {
        self.0
    }

    #[must_use]
    pub(crate) const fn advance(self, other: Self) -> Self {
        if self.0 >= other.0 { self } else { other }
    }

    pub fn reconstruct(store: &dyn crate::KvStore) -> Result<Self, StorageError> {
        if let Some(frontier) = load_executed_frontier(store)? {
            return Ok(frontier);
        }
        if load_pruneheight(store)?.is_some() || load_prune_batch(store)?.is_some() {
            return Err(StorageError::IncompatibleData(
                "missing executed prune frontier; preserve this store and replay into a separately named datadir".into(),
            ));
        }
        Ok(Self::NONE)
    }
}

#[derive(Debug, Default)]
pub struct StagedPrune {
    pub blocks: PruneOutcome,
    pub undo: PruneOutcome,
    pub file_numbers: Vec<u32>,
    pub pruned_below: u32,
    pub reclaim_error: Option<String>,
}

pub fn prune_to_height<S: crate::KvStore>(
    store: &S,
    block_files: &crate::FlatFileBlockStore,
    retention: &Arc<RetentionRegistry>,
    applied_tip_height: u32,
    durable_tip_height: u32,
    pruneheight: u32,
    before_commit: impl FnOnce(u32) -> Result<(), StorageError>,
) -> Result<StagedPrune, PruneError> {
    let safe_prune_height = applied_tip_height.saturating_sub(CORE_REORG_SAFETY_MARGIN);
    if pruneheight > safe_prune_height {
        return Err(
            StorageError::InvalidOperation("prune height is within reorg safety margin").into(),
        );
    }
    let pruner_tip = pruneheight + CORE_REORG_SAFETY_MARGIN;
    let policy = PrunePolicy {
        target_size_mb: 0,
        keep_below_tip: CORE_REORG_SAFETY_MARGIN,
    };
    let policy_line = pruner_tip
        .min(durable_tip_height)
        .saturating_sub(policy.retention_depth());
    let reservation = retention.reserve(policy_line);

    let mut batch = store.new_batch();
    let mut staged =
        stage_block_and_undo_prune(store, &mut batch, block_files, policy, &reservation)?;
    before_commit(staged.pruned_below)?;
    let stored_pruneheight =
        load_pruneheight(store)?.map_or(pruneheight, |persisted| persisted.max(pruneheight));
    batch.put(
        crate::ColumnFamily::UtxoMeta,
        PRUNEHEIGHT_METADATA_KEY,
        &stored_pruneheight.to_be_bytes(),
    );
    let pending = retention.pending_prune();
    let executed =
        ExecutedFrontier::reconstruct(store)?.advance(ExecutedFrontier::new(staged.pruned_below));
    batch.put(
        crate::ColumnFamily::UtxoMeta,
        PRUNE_EXECUTED_METADATA_KEY,
        &executed.get().to_be_bytes(),
    );
    let receipt = load_prune_batch(store)?.unwrap_or(0).wrapping_add(1);
    batch.put(
        crate::ColumnFamily::UtxoMeta,
        PRUNE_BATCH_METADATA_KEY,
        &receipt.to_be_bytes(),
    );
    if let Err(error) = store.write_durable(batch) {
        return match (
            load_executed_frontier(store),
            load_pruneheight(store),
            load_prune_batch(store),
        ) {
            (Ok(Some(persisted)), Ok(Some(persisted_height)), Ok(Some(persisted_receipt)))
                if persisted.get() >= executed.get()
                    && persisted_height == stored_pruneheight
                    && persisted_receipt == receipt =>
            {
                reservation.fail_closed();
                Err(error.into())
            }
            (Ok(_), Ok(_), Ok(_)) => Err(error.into()),
            _ => {
                reservation.fail_closed();
                Err(error.into())
            }
        };
    }
    reservation.commit(executed.get());
    if let Some(pending) = pending {
        pending.confirm(executed);
    }
    if let Err(error) = unlink_pruned_files_after_sync(store, block_files, &staged.file_numbers) {
        staged.reclaim_error = Some(error.to_string());
    }
    Ok(staged)
}

pub fn stage_block_and_undo_prune<S: crate::KvStore>(
    store: &S,
    batch: &mut BufferedWriteBatch,
    block_files: &crate::FlatFileBlockStore,
    policy: PrunePolicy,
    reservation: &PruneReservation,
) -> Result<StagedPrune, PruneError> {
    if policy.is_full_node() {
        return Ok(StagedPrune::default());
    }

    let prune_line = reservation.line();
    let (blocks, file_numbers) =
        block_pruner::stage_flat_block_file_prune(store, batch, block_files, prune_line, policy)?;
    let undo = block_pruner::prune_prefixed_rows_into_batch(
        store,
        batch,
        crate::ColumnFamily::UndoData,
        crate::undo::BLOCK_UNDO_PREFIX_BYTES,
        prune_line,
        policy,
    )?;

    let pruned_below = blocks
        .max_height
        .max(undo.max_height)
        .map_or(0, |height| height.saturating_add(1));
    Ok(StagedPrune {
        blocks,
        undo,
        file_numbers,
        pruned_below,
        reclaim_error: None,
    })
}

pub fn reclaim_staged_flat_block_files<S: crate::KvStore>(
    store: &S,
    block_files: &crate::FlatFileBlockStore,
    file_numbers: &[u32],
) -> Result<(), PruneError> {
    let current_file_number = block_files.current_file_number();
    if file_numbers
        .iter()
        .all(|&file_no| file_no == current_file_number)
    {
        return Ok(());
    }
    store.flush()?;
    unlink_pruned_files_after_sync(store, block_files, file_numbers)
}

/// Unlink pruned flat block files after a confirmed durability barrier.
///
/// Precondition: the caller has just completed a successful `write_durable`
/// or `flush` covering the prune batch. Never call this on an uncertain
/// `Err`/readback path: visible readback proves application, not durability.
fn unlink_pruned_files_after_sync<S: crate::KvStore>(
    store: &S,
    block_files: &crate::FlatFileBlockStore,
    file_numbers: &[u32],
) -> Result<(), PruneError> {
    let current_file_number = block_files.current_file_number();
    let mut batch = store.new_batch();
    let mut removed_metadata = false;
    let mut first_error = None;
    for &file_no in file_numbers {
        if file_no == current_file_number {
            continue;
        }
        match block_files.delete_file_if_not_current(file_no) {
            Ok(_) => {
                batch.delete(
                    block_pruner::BLOCK_DATA_CF,
                    &crate::block_file_max_height_key(file_no),
                );
                removed_metadata = true;
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    if removed_metadata {
        store.write(batch)?;
    }
    if let Some(error) = first_error {
        return Err(error.into());
    }
    Ok(())
}

pub fn pruned_flat_block_file_candidates<S: crate::KvStore>(
    store: &S,
    block_files: &crate::FlatFileBlockStore,
) -> Result<(u32, Vec<u32>, Option<u64>), PruneError> {
    let locator_generation = store.block_body_locator_generation();
    let current_file_number = block_files.current_file_number();
    let frontier = ExecutedFrontier::reconstruct(store)?;
    let mut file_numbers = Vec::new();
    if frontier.height() != 0 {
        let prefix_len = block_pruner::BLOCK_FILE_PREFIX_BYTES.len();
        for row in store.iter_prefix(
            block_pruner::BLOCK_DATA_CF,
            block_pruner::BLOCK_FILE_PREFIX_BYTES,
        )? {
            let (key, value) = row?;
            if key.len() != prefix_len + 4 {
                continue;
            }
            if !crate::decode_block_file_max_height(&value)
                .is_some_and(|max_height| max_height < frontier.height())
            {
                continue;
            }
            let mut file_number_encoded = [0_u8; size_of::<u32>()];
            file_number_encoded.copy_from_slice(&key[prefix_len..]);
            let file_number = u32::from_be_bytes(file_number_encoded);
            if file_number == current_file_number {
                continue;
            }
            file_numbers.push(file_number);
        }
        file_numbers.sort_unstable();
    }
    Ok((frontier.height(), file_numbers, locator_generation))
}

pub fn reclaim_pruned_flat_block_files<S: crate::KvStore>(
    store: &S,
    block_files: &crate::FlatFileBlockStore,
) -> Result<(), PruneError> {
    let (frontier_height, file_numbers, _) = pruned_flat_block_file_candidates(store, block_files)?;
    reclaim_scanned_pruned_flat_block_files(store, block_files, frontier_height, &file_numbers)
}

pub fn reclaim_scanned_pruned_flat_block_files<S: crate::KvStore>(
    store: &S,
    block_files: &crate::FlatFileBlockStore,
    frontier_height: u32,
    file_numbers: &[u32],
) -> Result<(), PruneError> {
    if frontier_height == 0 {
        return Ok(());
    }
    let file_numbers = retained_pruned_file_numbers(store, frontier_height, file_numbers)?;
    reclaim_staged_flat_block_files(store, block_files, &file_numbers)
}

fn retained_pruned_file_numbers<S: crate::KvStore>(
    store: &S,
    frontier_height: u32,
    file_numbers: &[u32],
) -> Result<Vec<u32>, PruneError> {
    debug_assert!(file_numbers.is_sorted());
    let mut retained_file_numbers = BTreeSet::new();
    if !file_numbers.is_empty() {
        for row in store.iter_prefix(
            block_pruner::BLOCK_DATA_CF,
            block_pruner::BLOCK_BODY_PREFIX_BYTES,
        )? {
            let (key, value) = row?;
            let Some((height, _hash)) = decode_block_body_locator(&key) else {
                continue;
            };
            if height < frontier_height {
                continue;
            }
            let position = crate::BlockFilePosition::decode(&value).ok_or_else(|| {
                StorageError::IncompatibleData(format!(
                    "invalid persisted block body position at height {height}"
                ))
            })?;
            if file_numbers.binary_search(&position.file_no).is_ok() {
                retained_file_numbers.insert(position.file_no);
            }
        }
    }
    Ok(file_numbers
        .iter()
        .copied()
        .filter(|file_number| !retained_file_numbers.contains(file_number))
        .collect())
}

impl RetentionRegistry {
    /// Reconcile any uncertain prune on this store before reclaiming its files.
    pub fn reclaim_pruned_flat_block_files<S: crate::KvStore>(
        &self,
        store: &S,
        block_files: &crate::FlatFileBlockStore,
    ) -> Result<(), PruneError> {
        let Some(pending) = self.pending_prune() else {
            return reclaim_pruned_flat_block_files(store, block_files);
        };
        let file_numbers = confirm_pruned_files(store, block_files, Some(pending))?;
        unlink_pruned_files_after_sync(store, block_files, &file_numbers)
    }

    /// `Ok` confirms the visible prune even when no files are eligible or no
    /// reservation remains. Its optional error concerns only post-sync cleanup.
    pub fn confirm_unpublished_prune<S: crate::KvStore>(
        &self,
        store: &S,
        block_files: &crate::FlatFileBlockStore,
    ) -> Result<Option<PruneError>, PruneError> {
        let file_numbers = confirm_pruned_files(store, block_files, self.pending_prune())?;
        Ok(unlink_pruned_files_after_sync(store, block_files, &file_numbers).err())
    }
}

fn confirm_pruned_files<S: crate::KvStore>(
    store: &S,
    block_files: &crate::FlatFileBlockStore,
    pending: Option<lease::PendingPrune<'_>>,
) -> Result<Vec<u32>, PruneError> {
    let frontier = ExecutedFrontier::reconstruct(store)?;
    let (_, candidates, _) = pruned_flat_block_file_candidates(store, block_files)?;
    let file_numbers = retained_pruned_file_numbers(store, frontier.height(), &candidates)?;
    store.flush()?;
    if let Some(pending) = pending {
        pending.confirm(frontier);
    }
    Ok(file_numbers)
}

#[derive(Copy, Clone, Debug, Default)]
pub struct PruneOutcome {
    pub bytes_freed: u64,
    pub blocks_removed: u64,
    pub max_height: Option<u32>,
}

impl PruneOutcome {
    pub(crate) fn record_removed(&mut self, bytes: u64, height: u32) {
        self.bytes_freed = self.bytes_freed.saturating_add(bytes);
        self.blocks_removed = self.blocks_removed.saturating_add(1);
        self.max_height = Some(self.max_height.map_or(height, |seen| seen.max(height)));
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.blocks_removed == 0
    }
}

#[derive(Debug, Error)]
pub enum PruneError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("storage row length {size} does not fit in u64")]
    RowSizeOverflow { size: usize },
}

pub(crate) fn row_len_u64(value: &[u8]) -> Result<u64, PruneError> {
    u64::try_from(value.len()).map_err(|_| PruneError::RowSizeOverflow { size: value.len() })
}
