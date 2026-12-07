use std::collections::HashMap;
use std::ops::Range;
use std::path::{Path, PathBuf};

use bitcoin_rs_consensus::primitives::Network;

use crate::snapshot::{BootstrapError, header_hash};

const FRAME_HEADER_LEN: usize = 8;
const HEADER_LEN: usize = 80;

/// Core-framed block files: Core `blk*.dat` files written without
/// obfuscation, or one concatenated block archive.
pub(crate) struct BlockFiles {
    files: Vec<Vec<u8>>,
    frames: HashMap<[u8; 32], (usize, Range<usize>)>,
}

impl BlockFiles {
    pub(crate) fn read(paths: &[PathBuf], network: Network) -> Result<Self, BootstrapError> {
        let mut files = Vec::with_capacity(paths.len());
        let mut frames = HashMap::new();
        for (index, path) in paths.iter().enumerate() {
            let bytes = std::fs::read(path).map_err(BootstrapError::io(path))?;
            index_frames(&bytes, index, path, network, &mut frames)?;
            files.push(bytes);
        }
        Ok(Self { files, frames })
    }

    /// The bodies from genesis to `tip`, by height, linked through their
    /// previous-block hashes.
    pub(crate) fn chain(&self, tip: [u8; 32], blocks: u32) -> Result<Vec<&[u8]>, BootstrapError> {
        let mut chain = Vec::with_capacity(usize::try_from(blocks).unwrap_or(0));
        let mut next = tip;
        for height in (0..blocks).rev() {
            let body = self
                .frames
                .get(&next)
                .and_then(|(file, range)| self.files.get(*file)?.get(range.clone()))
                .ok_or(BootstrapError::BlockMissing { height })?;
            next.copy_from_slice(&body[4..36]);
            chain.push(body);
        }
        chain.reverse();
        Ok(chain)
    }
}

fn index_frames(
    bytes: &[u8],
    file: usize,
    path: &Path,
    network: Network,
    frames: &mut HashMap<[u8; 32], (usize, Range<usize>)>,
) -> Result<(), BootstrapError> {
    let bad = |offset: usize| BootstrapError::BlockFrame {
        path: path.to_path_buf(),
        offset,
    };
    let mut offset = 0_usize;
    while offset < bytes.len() {
        let header = offset
            .checked_add(FRAME_HEADER_LEN)
            .and_then(|end| bytes.get(offset..end))
            .ok_or_else(|| bad(offset))?;
        if header[..4] == [0; 4] {
            return Ok(());
        }
        if header[..4] != network.magic() {
            return Err(bad(offset));
        }
        let length = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        let start = offset.saturating_add(FRAME_HEADER_LEN);
        let end = usize::try_from(length)
            .ok()
            .filter(|length| *length >= HEADER_LEN)
            .and_then(|length| start.checked_add(length))
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| bad(offset))?;
        let mut head = [0_u8; HEADER_LEN];
        head.copy_from_slice(&bytes[start..start + HEADER_LEN]);
        frames
            .entry(header_hash(&head))
            .or_insert((file, start..end));
        offset = end;
    }
    Ok(())
}
