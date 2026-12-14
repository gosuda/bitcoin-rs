use bytes::Bytes;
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
    files: Vec<Bytes>,
    frames: HashMap<[u8; 32], (usize, Range<usize>)>,
}

impl BlockFiles {
    pub(crate) fn read(paths: &[PathBuf], network: Network) -> Result<Self, BootstrapError> {
        let mut files = Vec::with_capacity(paths.len());
        let mut frames = HashMap::new();
        for (index, path) in paths.iter().enumerate() {
            let bytes = std::fs::read(path).map_err(BootstrapError::io(path))?;
            index_frames(&bytes, index, path, network, &mut frames)?;
            files.push(Bytes::from(bytes));
        }
        Ok(Self { files, frames })
    }

    /// The bodies from genesis to `tip`, by height, linked through their
    /// previous-block hashes.
    pub(crate) fn chain(&self, tip: [u8; 32], blocks: u32) -> Result<Vec<&[u8]>, BootstrapError> {
        self.collect_chain(tip, blocks, |file, range, _| Ok(&file[range]))
    }

    #[cfg(any(test, feature = "ibd-research"))]
    pub(super) fn images(
        &self,
        tip: [u8; 32],
        blocks: u32,
    ) -> Result<Vec<bitcoin_rs_consensus::primitives::BlockImage>, BootstrapError> {
        use bitcoin_rs_consensus::primitives::BlockImage;
        self.collect_chain(tip, blocks, |file, range, height| {
            BlockImage::from_raw(file.slice(range))
                .map_err(|source| BootstrapError::BlockDecode { height, source })
        })
    }

    fn collect_chain<'a, T>(
        &'a self,
        tip: [u8; 32],
        blocks: u32,
        mut read: impl FnMut(&'a Bytes, Range<usize>, u32) -> Result<T, BootstrapError>,
    ) -> Result<Vec<T>, BootstrapError> {
        let mut chain =
            Vec::with_capacity(usize::try_from(blocks).unwrap_or(0).min(self.frames.len()));
        let mut next = tip;
        for height in (0..blocks).rev() {
            let (index, range) = self
                .frames
                .get(&next)
                .ok_or(BootstrapError::BlockMissing { height })?;
            let file = &self.files[*index];
            let body = &file[range.clone()];
            next.copy_from_slice(&body[4..36]);
            chain.push(read(file, range.clone(), height)?);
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
            if header[4..] != [0; 4] {
                return Err(bad(offset));
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    // RCV-20
    #[test]
    fn zero_magic_with_a_nonzero_length_is_a_frame_error() {
        let path = Path::new("blk00000.dat");
        let network = Network::Regtest;
        let mut frames = HashMap::new();
        let mut bad = vec![0_u8; 4];
        bad.extend_from_slice(&80_u32.to_le_bytes());
        bad.extend(vec![0_u8; 80]);
        assert!(matches!(
            index_frames(&bad, 0, path, network, &mut frames),
            Err(BootstrapError::BlockFrame { .. })
        ));
        let mut padding = vec![0_u8; FRAME_HEADER_LEN];
        padding.extend(vec![0_u8; 16]);
        assert!(index_frames(&padding, 0, path, network, &mut frames).is_ok());
        let mut good = Vec::from(network.magic());
        good.extend_from_slice(&80_u32.to_le_bytes());
        good.extend(vec![0_u8; 80]);
        assert!(index_frames(&good, 1, path, network, &mut frames).is_ok());
        assert_eq!(frames.len(), 1);
    }
}
