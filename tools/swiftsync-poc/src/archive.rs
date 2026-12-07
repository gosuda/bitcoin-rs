use std::ops::Range;
use std::path::Path;

use bitcoin_rs_consensus::primitives::Network;

use crate::error::Error;

const FRAME_HEADER_LEN: usize = 8;

#[derive(Debug)]
pub struct Archive {
    bytes: Vec<u8>,
    frames: Vec<Range<usize>>,
}

impl Archive {
    pub fn read(path: &Path, network: Network) -> Result<Self, Error> {
        let bytes = std::fs::read(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let mut frames = Vec::new();
        let mut offset = 0_usize;
        while offset < bytes.len() {
            let header = offset
                .checked_add(FRAME_HEADER_LEN)
                .and_then(|end| bytes.get(offset..end))
                .ok_or(Error::ArchiveFrame { offset })?;
            if header[..4] != network.magic() {
                return Err(Error::ArchiveFrame { offset });
            }
            let length = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            let start = offset.saturating_add(FRAME_HEADER_LEN);
            let end = usize::try_from(length)
                .ok()
                .and_then(|length| start.checked_add(length))
                .filter(|end| *end <= bytes.len())
                .ok_or(Error::ArchiveFrame { offset })?;
            frames.push(start..end);
            offset = end;
        }
        Ok(Self { bytes, frames })
    }

    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub fn byte_len(&self) -> usize {
        self.bytes.len()
    }

    pub fn block(&self, height: usize) -> Option<&[u8]> {
        self.frames
            .get(height)
            .and_then(|frame| self.bytes.get(frame.clone()))
    }
}
