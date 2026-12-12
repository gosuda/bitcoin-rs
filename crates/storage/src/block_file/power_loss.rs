use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;

use super::{
    BLOCK_FILE_DIRECTORY, FlatFileBlockStore, WriterState, block_file_path, parse_block_file_name,
};
use crate::StorageError;

pub(super) struct PowerLoss {
    durable_lengths: BTreeMap<u32, u64>,
    syncs_before_cut: Option<usize>,
}

impl PowerLoss {
    pub(super) fn load(blocks_dir: &Path) -> Result<Self, StorageError> {
        let mut durable_lengths = BTreeMap::new();
        for entry in fs::read_dir(blocks_dir)? {
            let entry = entry?;
            if let Some(file_no) = entry.file_name().to_str().and_then(parse_block_file_name) {
                durable_lengths.insert(file_no, entry.metadata()?.len());
            }
        }
        Ok(Self {
            durable_lengths,
            syncs_before_cut: None,
        })
    }

    pub(super) fn before_sync(&mut self) -> io::Result<()> {
        if let Some(remaining) = &mut self.syncs_before_cut {
            *remaining = remaining.checked_sub(1).ok_or(io::ErrorKind::Interrupted)?;
        }
        Ok(())
    }

    pub(super) fn record(&mut self, file_no: u32, end: u64) {
        self.durable_lengths.insert(file_no, end);
    }
}

impl FlatFileBlockStore {
    pub fn open_with_file_limit_for_test(
        dir: &Path,
        max_file_bytes: u64,
    ) -> Result<Self, StorageError> {
        Self::open_with_max_file_bytes(dir, max_file_bytes, None)
    }

    pub fn interrupt_after_syncs(&self, completed: usize) {
        self.writer.lock().power_loss.syncs_before_cut = Some(completed);
    }

    pub fn simulate_power_loss(self, dir: &Path) -> Result<(), StorageError> {
        self.simulate_power_loss_with_garbage_tail(dir, &[])
    }

    /// Retains only synced block-file prefixes. A directory entry may survive
    /// without its new file data. The key-value index is not part of this model.
    pub fn simulate_power_loss_with_garbage_tail(
        self,
        dir: &Path,
        tail: &[u8],
    ) -> Result<(), StorageError> {
        if self.blocks_dir != dir.join(BLOCK_FILE_DIRECTORY) {
            return Err(StorageError::InvalidOperation(
                "power loss must target the observed block directory",
            ));
        }
        let WriterState { power_loss, .. } = self.writer.into_inner();
        let mut highest = None;
        for entry in fs::read_dir(&self.blocks_dir)? {
            let entry = entry?;
            let Some(file_no) = entry.file_name().to_str().and_then(parse_block_file_name) else {
                continue;
            };
            let file = OpenOptions::new().write(true).open(entry.path())?;
            let durable_len = power_loss
                .durable_lengths
                .get(&file_no)
                .copied()
                .unwrap_or(0);
            if file.metadata()?.len() < durable_len {
                return Err(StorageError::InvalidOperation(
                    "power loss cannot restore a truncated durable prefix",
                ));
            }
            file.set_len(durable_len)?;
            highest = Some(highest.map_or(file_no, |current: u32| current.max(file_no)));
        }
        if let Some(file_no) = highest
            && !tail.is_empty()
        {
            OpenOptions::new()
                .append(true)
                .open(block_file_path(&self.blocks_dir, file_no))?
                .write_all(tail)?;
        }
        Ok(())
    }
}
