use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use bitcoin_rs_consensus::primitives::Network;

use super::artifact::{Digest, digest};
use crate::snapshot::{BootstrapError, header_hash};

const FRAME_HEADER_LEN: usize = 8;
const HEADER_LEN: usize = 80;

#[derive(Debug)]
pub(super) struct InputBudget {
    limit: usize,
    live: AtomicUsize,
    #[cfg(test)]
    peak: AtomicUsize,
}

impl InputBudget {
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            limit,
            live: AtomicUsize::new(0),
            #[cfg(test)]
            peak: AtomicUsize::new(0),
        }
    }

    pub(super) fn remaining(&self) -> usize {
        self.limit - self.live.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(super) fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }

    pub(super) fn reserve(&self, path: &Path, bytes: usize) -> Result<Charge<'_>, BootstrapError> {
        let _previous = self
            .live
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |live| {
                live.checked_add(bytes).filter(|&next| next <= self.limit)
            })
            .map_err(|live| BootstrapError::ArtifactFormat {
                path: path.to_owned(),
                reason: format!(
                    "input needs {bytes} bytes with {live} of {} bytes in use",
                    self.limit
                ),
            })?;
        #[cfg(test)]
        self.peak.fetch_max(_previous + bytes, Ordering::SeqCst);
        Ok(Charge {
            budget: self,
            bytes,
        })
    }

    fn read_exact(
        &self,
        file: &mut impl Read,
        path: &Path,
        len: usize,
    ) -> Result<InputBytes<'_>, BootstrapError> {
        let charge = self.reserve(path, len)?;
        let mut bytes = vec![0; len];
        file.read_exact(&mut bytes)
            .map_err(BootstrapError::io(path))?;
        Ok(InputBytes {
            bytes: Cow::Owned(bytes),
            charge: Some(charge),
        })
    }

    pub(super) fn read_file(
        &self,
        path: &Path,
        len: u64,
    ) -> Result<InputBytes<'_>, BootstrapError> {
        let mut file = File::open(path).map_err(BootstrapError::io(path))?;
        let bytes = self.read_exact(&mut file, path, usize::try_from(len).unwrap_or(usize::MAX))?;
        if file.read(&mut [0]).map_err(BootstrapError::io(path))? != 0 {
            return Err(BootstrapError::ArtifactFormat {
                path: path.to_owned(),
                reason: "input grew during read".to_owned(),
            });
        }
        Ok(bytes)
    }
}

#[derive(Debug)]
pub(super) struct Charge<'a> {
    budget: &'a InputBudget,
    bytes: usize,
}

impl Drop for Charge<'_> {
    fn drop(&mut self) {
        self.budget.live.fetch_sub(self.bytes, Ordering::SeqCst);
    }
}

#[derive(Debug)]
pub(super) struct InputBytes<'a> {
    bytes: Cow<'a, [u8]>,
    charge: Option<Charge<'a>>,
}

impl<'a> InputBytes<'a> {
    pub(super) fn charge_index(
        &self,
        path: &Path,
        bytes: usize,
    ) -> Result<Option<Charge<'a>>, BootstrapError> {
        self.charge
            .as_ref()
            .map(|charge| charge.budget.reserve(path, bytes))
            .transpose()
    }
}

impl Deref for InputBytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
impl From<Vec<u8>> for InputBytes<'_> {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Cow::Owned(bytes),
            charge: None,
        }
    }
}

pub(super) enum Body<'a> {
    Frame {
        path: &'a Path,
        start: usize,
        len: usize,
        expected: Digest,
        budget: &'a InputBudget,
    },
    #[cfg(test)]
    Fixture(&'a [u8]),
}

impl Body<'_> {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Frame { len, .. } => *len,
            #[cfg(test)]
            Self::Fixture(bytes) => bytes.len(),
        }
    }

    pub(super) fn read(&self) -> Result<InputBytes<'_>, BootstrapError> {
        match self {
            Self::Frame {
                path,
                start,
                len,
                expected,
                budget,
            } => {
                let mut file = File::open(path).map_err(BootstrapError::io(*path))?;
                file.seek(SeekFrom::Start(u64::try_from(*start).unwrap_or(u64::MAX)))
                    .map_err(BootstrapError::io(*path))?;
                let bytes = budget.read_exact(&mut file, path, *len)?;
                if digest(&bytes) != *expected {
                    return Err(BootstrapError::BlockFrame {
                        path: path.to_path_buf(),
                        offset: start - FRAME_HEADER_LEN,
                    });
                }
                Ok(bytes)
            }
            #[cfg(test)]
            Self::Fixture(bytes) => Ok(InputBytes {
                bytes: Cow::Borrowed(bytes),
                charge: None,
            }),
        }
    }
}

pub(super) struct BlockFiles<'a> {
    frames: HashMap<Digest, (Digest, Body<'a>)>,
    network: Network,
    budget: &'a InputBudget,
}

impl<'a> BlockFiles<'a> {
    pub(super) fn read(
        paths: &'a [PathBuf],
        network: Network,
        budget: &'a InputBudget,
    ) -> Result<Self, BootstrapError> {
        let mut files = Self {
            frames: HashMap::new(),
            network,
            budget,
        };
        for path in paths {
            let mut file = File::open(path).map_err(BootstrapError::io(path))?;
            let len = file.metadata().map_err(BootstrapError::io(path))?.len();
            let len = usize::try_from(len).map_err(|_| BootstrapError::BlockFrame {
                path: path.clone(),
                offset: 0,
            })?;
            files.index_frames(&mut file, len, path)?;
        }
        Ok(files)
    }

    pub(super) fn chain(
        mut self,
        tip: Digest,
        blocks: u32,
    ) -> Result<Vec<Body<'a>>, BootstrapError> {
        let count = usize::try_from(blocks).unwrap_or(usize::MAX);
        let mut chain = Vec::with_capacity(count.min(self.frames.len()));
        let mut next = tip;
        for height in (0..blocks).rev() {
            let (previous, body) = self
                .frames
                .remove(&next)
                .ok_or(BootstrapError::BlockMissing { height })?;
            next = previous;
            chain.push(body);
        }
        chain.reverse();
        Ok(chain)
    }

    fn index_frames(
        &mut self,
        file: &mut impl Read,
        file_len: usize,
        path: &'a Path,
    ) -> Result<(), BootstrapError> {
        let bad = |offset| BootstrapError::BlockFrame {
            path: path.to_path_buf(),
            offset,
        };
        let mut offset = 0;
        while offset < file_len {
            let mut header = [0; FRAME_HEADER_LEN];
            if file_len - offset < header.len() {
                return Err(bad(offset));
            }
            file.read_exact(&mut header)
                .map_err(BootstrapError::io(path))?;
            if header == [0; FRAME_HEADER_LEN] {
                break;
            }
            if header[..4] != self.network.magic() {
                return Err(bad(offset));
            }
            let start = offset + FRAME_HEADER_LEN;
            let length = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            let len = usize::try_from(length)
                .ok()
                .filter(|&len| (HEADER_LEN..=file_len - start).contains(&len))
                .ok_or_else(|| bad(offset))?;
            let bytes = self.budget.read_exact(file, path, len)?;
            let head = bytes[..HEADER_LEN].try_into().map_err(|_| bad(offset))?;
            let previous = bytes[4..36].try_into().map_err(|_| bad(offset))?;
            self.frames.entry(header_hash(head)).or_insert_with(|| {
                (
                    previous,
                    Body::Frame {
                        path,
                        start,
                        len,
                        expected: digest(&bytes),
                        budget: self.budget,
                    },
                )
            });
            offset = start + len;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RCV-20
    #[test]
    fn zero_magic_with_a_nonzero_length_is_a_frame_error() {
        let path = Path::new("blk00000.dat");
        let network = Network::Regtest;
        let budget = InputBudget::new(HEADER_LEN);
        let mut files = BlockFiles {
            frames: HashMap::new(),
            network,
            budget: &budget,
        };
        let mut bad = vec![0_u8; 4];
        bad.extend_from_slice(&80_u32.to_le_bytes());
        bad.extend(vec![0_u8; 80]);
        assert!(matches!(
            files.index_frames(&mut &bad[..], bad.len(), path),
            Err(BootstrapError::BlockFrame { .. })
        ));
        let mut padding = vec![0_u8; FRAME_HEADER_LEN];
        padding.extend(vec![0_u8; 16]);
        assert!(
            files
                .index_frames(&mut &padding[..], padding.len(), path)
                .is_ok()
        );
        let mut good = Vec::from(network.magic());
        good.extend_from_slice(&80_u32.to_le_bytes());
        good.extend(vec![0_u8; 80]);
        assert!(files.index_frames(&mut &good[..], good.len(), path).is_ok());
        assert_eq!(files.frames.len(), 1);
    }
}
