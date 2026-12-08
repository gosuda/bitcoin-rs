use std::io::{self, Read, Write};
use std::path::Path;

use super::chunk::chunk_error;
use super::error::BootstrapError;

const MAGIC: [u8; 8] = *b"BRSUNDO1";
pub(crate) const HEADER_LEN: usize = 8 + 4 + 4 + 4 + 4 + 4 + 32 + 8;
const MAX_RECORD_BYTES: u32 = 64 << 20;

/// The `undo.dat` header: the stored undo values cover `floor..=anchor_height`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UndoArchiveHeader {
    pub(crate) network_magic: [u8; 4],
    pub(crate) schema: u32,
    pub(crate) undo_codec: u32,
    pub(crate) floor: u32,
    pub(crate) anchor_height: u32,
    pub(crate) anchor_hash_le: [u8; 32],
}

impl UndoArchiveHeader {
    fn records(&self) -> Option<u64> {
        self.anchor_height
            .checked_sub(self.floor)
            .map(|span| u64::from(span) + 1)
    }

    pub(crate) fn encode(&self) -> Result<[u8; HEADER_LEN], BootstrapError> {
        let records = self
            .records()
            .ok_or(BootstrapError::UndoArchive("the floor is above the anchor"))?;
        let mut out = [0_u8; HEADER_LEN];
        out[0..8].copy_from_slice(&MAGIC);
        out[8..12].copy_from_slice(&self.network_magic);
        out[12..16].copy_from_slice(&self.schema.to_le_bytes());
        out[16..20].copy_from_slice(&self.undo_codec.to_le_bytes());
        out[20..24].copy_from_slice(&self.floor.to_be_bytes());
        out[24..28].copy_from_slice(&self.anchor_height.to_be_bytes());
        out[28..60].copy_from_slice(&self.anchor_hash_le);
        out[60..68].copy_from_slice(&records.to_le_bytes());
        Ok(out)
    }
}

pub(crate) fn write_record(
    out: &mut impl Write,
    height: u32,
    hash_le: &[u8; 32],
    value: &[u8],
) -> io::Result<()> {
    let len = u32::try_from(value.len())
        .ok()
        .filter(|len| *len <= MAX_RECORD_BYTES)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "undo record too large"))?;
    out.write_all(&height.to_be_bytes())?;
    out.write_all(hash_le)?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(value)
}

pub(crate) struct UndoRecord {
    #[cfg(test)]
    pub(crate) height: u32,
    pub(crate) hash_le: [u8; 32],
    pub(crate) value: Vec<u8>,
}

/// Reads `undo.dat` and refuses a header other than the expected one, a gap, a
/// height out of order, and trailing bytes.
pub(crate) struct UndoArchiveReader<'a, R> {
    inner: R,
    path: &'a Path,
    expected: UndoArchiveHeader,
    next_height: u32,
    finished: bool,
}

impl<'a, R: Read> UndoArchiveReader<'a, R> {
    pub(crate) fn open(
        mut inner: R,
        path: &'a Path,
        expected: UndoArchiveHeader,
    ) -> Result<Self, BootstrapError> {
        let mut header = [0_u8; HEADER_LEN];
        inner
            .read_exact(&mut header)
            .map_err(|error| chunk_error(path, error))?;
        if header != expected.encode()? {
            return Err(BootstrapError::UndoArchive(
                "the header does not match the manifest",
            ));
        }
        Ok(Self {
            inner,
            path,
            expected,
            next_height: expected.floor,
            finished: false,
        })
    }

    pub(crate) fn next_record(&mut self) -> Result<Option<UndoRecord>, BootstrapError> {
        if self.finished {
            return Ok(None);
        }
        if self.next_height > self.expected.anchor_height {
            let mut probe = [0_u8; 1];
            let trailing = self
                .inner
                .read(&mut probe)
                .map_err(|error| chunk_error(self.path, error))?;
            if trailing != 0 {
                return Err(BootstrapError::UndoArchive("bytes follow the last record"));
            }
            self.finished = true;
            return Ok(None);
        }
        let mut fixed = [0_u8; 4 + 32 + 4];
        self.inner.read_exact(&mut fixed).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                BootstrapError::UndoCoverage {
                    height: self.next_height,
                }
            } else {
                chunk_error(self.path, error)
            }
        })?;
        let height = u32::from_be_bytes([fixed[0], fixed[1], fixed[2], fixed[3]]);
        if height < self.next_height {
            return Err(BootstrapError::UndoArchive(
                "a record repeats or precedes an earlier height",
            ));
        }
        if height != self.next_height {
            return Err(BootstrapError::UndoCoverage {
                height: self.next_height,
            });
        }
        let mut hash_le = [0_u8; 32];
        hash_le.copy_from_slice(&fixed[4..36]);
        let len = u32::from_le_bytes([fixed[36], fixed[37], fixed[38], fixed[39]]);
        if len > MAX_RECORD_BYTES {
            return Err(BootstrapError::UndoArchive(
                "a record exceeds its size bound",
            ));
        }
        let mut value = vec![0_u8; usize::try_from(len).unwrap_or(usize::MAX)];
        self.inner
            .read_exact(&mut value)
            .map_err(|error| chunk_error(self.path, error))?;
        if height == self.expected.anchor_height && hash_le != self.expected.anchor_hash_le {
            return Err(BootstrapError::UndoArchive(
                "the last record is not the anchor block",
            ));
        }
        self.next_height = height.saturating_add(1);
        if height == u32::MAX {
            let mut probe = [0_u8; 1];
            let trailing = self
                .inner
                .read(&mut probe)
                .map_err(|error| chunk_error(self.path, error))?;
            if trailing != 0 {
                return Err(BootstrapError::UndoArchive("bytes follow the last record"));
            }
            self.finished = true;
        }
        Ok(Some(UndoRecord {
            #[cfg(test)]
            height,
            hash_le,
            value,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> UndoArchiveHeader {
        UndoArchiveHeader {
            network_magic: [0xfa, 0xbf, 0xb5, 0xda],
            schema: 6,
            undo_codec: 2,
            floor: 1,
            anchor_height: 2,
            anchor_hash_le: [2; 32],
        }
    }

    fn archive(records: &[(u32, [u8; 32], &[u8])], trailing: &[u8]) -> Vec<u8> {
        let mut out = header()
            .encode()
            .map(|bytes| bytes.to_vec())
            .unwrap_or_default();
        for (height, hash, value) in records {
            let _ = write_record(&mut out, *height, hash, value);
        }
        out.extend_from_slice(trailing);
        out
    }

    fn read_all(bytes: &[u8]) -> Result<Vec<UndoRecord>, BootstrapError> {
        let path = Path::new("undo.dat");
        let mut reader = UndoArchiveReader::open(bytes, path, header())?;
        let mut out = Vec::new();
        while let Some(record) = reader.next_record()? {
            out.push(record);
        }
        Ok(out)
    }

    // RCV-17
    #[test]
    fn undo_archive_reads_back_its_records_in_height_order() -> Result<(), BootstrapError> {
        let bytes = archive(&[(1, [1; 32], b"one"), (2, [2; 32], b"two")], &[]);
        assert_eq!(bytes.len(), HEADER_LEN + 2 * (4 + 32 + 4 + 3));
        let records = read_all(&bytes)?;
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].height, 1);
        assert_eq!(records[1].value, b"two");
        Ok(())
    }

    // RCV-17
    #[test]
    fn undo_archive_refuses_order_gaps_headers_and_trailing_bytes() {
        let swapped = archive(&[(2, [2; 32], b"two"), (1, [1; 32], b"one")], &[]);
        assert!(matches!(
            read_all(&swapped),
            Err(BootstrapError::UndoCoverage { height: 1 })
        ));
        let gap = archive(&[(1, [1; 32], b"one")], &[]);
        assert!(matches!(
            read_all(&gap),
            Err(BootstrapError::UndoCoverage { height: 2 })
        ));
        let repeated = archive(&[(1, [1; 32], b"one"), (1, [1; 32], b"one")], &[]);
        assert!(matches!(
            read_all(&repeated),
            Err(BootstrapError::UndoArchive(_))
        ));
        let trailing = archive(&[(1, [1; 32], b"one"), (2, [2; 32], b"two")], &[0]);
        assert!(matches!(
            read_all(&trailing),
            Err(BootstrapError::UndoArchive(_))
        ));
        let wrong_tip = archive(&[(1, [1; 32], b"one"), (2, [3; 32], b"two")], &[]);
        assert!(matches!(
            read_all(&wrong_tip),
            Err(BootstrapError::UndoArchive(_))
        ));
        let mut bad_header = archive(&[(1, [1; 32], b"one"), (2, [2; 32], b"two")], &[]);
        bad_header[12] = 5;
        assert!(matches!(
            read_all(&bad_header),
            Err(BootstrapError::UndoArchive(_))
        ));
    }

    // RCV-17
    #[test]
    fn undo_archive_refuses_a_record_length_above_its_bound_before_reading_the_body() {
        let mut oversized = archive(&[], &[]);
        oversized.extend_from_slice(&1_u32.to_be_bytes());
        oversized.extend_from_slice(&[1; 32]);
        oversized.extend_from_slice(&(MAX_RECORD_BYTES + 1).to_le_bytes());
        assert!(matches!(
            read_all(&oversized),
            Err(BootstrapError::UndoArchive(_))
        ));
    }
    // RCV-17
    #[test]
    fn an_archive_at_the_height_ceiling_refuses_trailing_bytes() -> Result<(), BootstrapError> {
        let header = UndoArchiveHeader {
            network_magic: [0xfa, 0xbf, 0xb5, 0xda],
            schema: 6,
            undo_codec: 2,
            floor: u32::MAX,
            anchor_height: u32::MAX,
            anchor_hash_le: [7; 32],
        };
        let path = Path::new("undo.dat");
        let mut clean = header
            .encode()
            .map(|bytes| bytes.to_vec())
            .unwrap_or_default();
        let _ = write_record(&mut clean, u32::MAX, &[7; 32], b"last");
        let mut reader = UndoArchiveReader::open(&clean[..], path, header)?;
        assert!(reader.next_record()?.is_some());
        assert!(reader.next_record()?.is_none());
        let mut dirty = clean.clone();
        dirty.push(0xaa);
        let mut reader = UndoArchiveReader::open(&dirty[..], path, header)?;
        assert!(matches!(
            reader.next_record(),
            Err(BootstrapError::UndoArchive(_))
        ));
        Ok(())
    }
}
