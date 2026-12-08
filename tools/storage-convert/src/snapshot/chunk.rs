use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

use super::error::BootstrapError;
use super::manifest::{Artifact, hex, parse_hex32};

pub(crate) fn chunk_file_name(artifact: &str, index: usize) -> String {
    format!("{artifact}.{index:04}")
}

pub(crate) fn chunk_lengths(len: u64, chunk_bytes: u64) -> Vec<u64> {
    let mut lengths = Vec::new();
    let mut remaining = len;
    while remaining > 0 && chunk_bytes > 0 {
        let take = remaining.min(chunk_bytes);
        lengths.push(take);
        remaining -= take;
    }
    lengths
}

pub(crate) struct ChunkWriter {
    dir: PathBuf,
    name: String,
    chunk_bytes: u64,
    current: Option<(BufWriter<File>, Sha256, u64)>,
    chunks: Vec<[u8; 32]>,
    whole: Sha256,
    total: u64,
}

impl ChunkWriter {
    pub(crate) fn new(dir: &Path, name: &str, chunk_bytes: u64) -> Self {
        Self {
            dir: dir.to_path_buf(),
            name: name.to_owned(),
            chunk_bytes,
            current: None,
            chunks: Vec::new(),
            whole: Sha256::new(),
            total: 0,
        }
    }

    fn close_current(&mut self) -> io::Result<()> {
        if let Some((writer, hasher, _)) = self.current.take() {
            let file = writer
                .into_inner()
                .map_err(io::IntoInnerError::into_error)?;
            file.sync_all()?;
            self.chunks.push(hasher.finalize().into());
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<Artifact> {
        self.close_current()?;
        if self.total == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a snapshot artifact is never empty",
            ));
        }
        Ok(Artifact {
            name: self.name,
            bytes: self.total,
            sha256: hex(&self.whole.finalize()),
            chunks: self.chunks.iter().map(|chunk| hex(chunk)).collect(),
        })
    }
}

impl Write for ChunkWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self
            .current
            .as_ref()
            .is_some_and(|(_, _, written)| *written >= self.chunk_bytes)
        {
            self.close_current()?;
        }
        if self.current.is_none() {
            let path = self
                .dir
                .join(chunk_file_name(&self.name, self.chunks.len()));
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?;
            self.current = Some((BufWriter::with_capacity(1 << 20, file), Sha256::new(), 0));
        }
        let Some((writer, hasher, written)) = self.current.as_mut() else {
            return Err(io::Error::other("chunk writer lost its open chunk"));
        };
        let room = self.chunk_bytes.saturating_sub(*written);
        let take = usize::try_from(room).map_or(buf.len(), |room| room.min(buf.len()));
        let accepted = writer.write(&buf[..take])?;
        hasher.update(&buf[..accepted]);
        self.whole.update(&buf[..accepted]);
        let accepted_u64 = u64::try_from(accepted).unwrap_or(u64::MAX);
        *written = written.saturating_add(accepted_u64);
        self.total = self.total.saturating_add(accepted_u64);
        Ok(accepted)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.current.as_mut() {
            Some((writer, _, _)) => writer.flush(),
            None => Ok(()),
        }
    }
}

pub(crate) fn split_file(
    source: &Path,
    dir: &Path,
    name: &str,
    chunk_bytes: u64,
) -> Result<Artifact, BootstrapError> {
    let mut input = BufReader::new(File::open(source).map_err(BootstrapError::io(source))?);
    let mut writer = ChunkWriter::new(dir, name, chunk_bytes);
    io::copy(&mut input, &mut writer).map_err(BootstrapError::io(dir))?;
    writer.finish().map_err(BootstrapError::io(dir))
}

pub(crate) fn precheck(
    dir: &Path,
    artifact: &Artifact,
    chunk_bytes: u64,
) -> Result<(), BootstrapError> {
    let needed = artifact.bytes.div_ceil(chunk_bytes.max(1));
    if u64::try_from(artifact.chunks.len()).ok() != Some(needed) {
        return Err(BootstrapError::CoverageArtifactMismatch(format!(
            "artifact {} lists {} chunks, its length needs {needed}",
            artifact.name,
            artifact.chunks.len(),
        )));
    }
    let lengths = chunk_lengths(artifact.bytes, chunk_bytes);
    for (index, expected) in lengths.into_iter().enumerate() {
        let path = dir.join(chunk_file_name(&artifact.name, index));
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => metadata,
            Ok(_) => {
                return Err(BootstrapError::ChunkMissing {
                    artifact: artifact.name.clone(),
                    index,
                });
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(BootstrapError::ChunkMissing {
                    artifact: artifact.name.clone(),
                    index,
                });
            }
            Err(error) => return Err(BootstrapError::io(path)(error)),
        };
        if metadata.len() != expected {
            return Err(BootstrapError::ChunkLength {
                artifact: artifact.name.clone(),
                index,
                expected,
                actual: metadata.len(),
            });
        }
    }
    Ok(())
}

#[derive(Debug)]
struct ChunkFault(BootstrapError);

impl std::fmt::Display for ChunkFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for ChunkFault {}

pub(crate) fn chunk_error(path: &Path, error: io::Error) -> BootstrapError {
    if error
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<ChunkFault>().is_some())
    {
        if let Some(inner) = error.into_inner()
            && let Ok(fault) = inner.downcast::<ChunkFault>()
        {
            return fault.0;
        }
        return BootstrapError::UndoArchive("chunk fault lost its cause");
    }
    BootstrapError::io(path)(error)
}

/// Reads an artifact through its chunks and checks each chunk digest as the chunk ends.
///
/// Bytes stream out before the whole-artifact digest check at the end, so a
/// caller MUST discard every effect of a read that returns an error: bytes
/// already delivered are untrusted.
pub(crate) struct ChunkReader {
    dir: PathBuf,
    artifact: Artifact,
    digests: Vec<[u8; 32]>,
    whole_expected: [u8; 32],
    next: usize,
    current: Option<(BufReader<File>, Sha256)>,
    whole: Sha256,
    read: u64,
    done: bool,
}

impl ChunkReader {
    pub(crate) fn open(dir: &Path, artifact: &Artifact) -> Result<Self, BootstrapError> {
        let digests = artifact
            .chunks
            .iter()
            .map(|chunk| parse_hex32("artifacts.chunks", chunk))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            dir: dir.to_path_buf(),
            artifact: artifact.clone(),
            digests,
            whole_expected: parse_hex32("artifacts.sha256", &artifact.sha256)?,
            next: 0,
            current: None,
            whole: Sha256::new(),
            read: 0,
            done: false,
        })
    }

    fn fault(error: BootstrapError) -> io::Error {
        io::Error::other(ChunkFault(error))
    }

    fn finish_chunk(&mut self) -> io::Result<()> {
        if let Some((_, hasher)) = self.current.take() {
            let index = self.next.saturating_sub(1);
            let digest: [u8; 32] = hasher.finalize().into();
            if self.digests.get(index) != Some(&digest) {
                return Err(Self::fault(BootstrapError::ChunkDigestMismatch {
                    artifact: self.artifact.name.clone(),
                    index,
                }));
            }
        }
        Ok(())
    }

    fn open_next(&mut self) -> io::Result<bool> {
        if self.next >= self.digests.len() {
            let digest: [u8; 32] = std::mem::take(&mut self.whole).finalize().into();
            if digest != self.whole_expected || self.read != self.artifact.bytes {
                return Err(Self::fault(BootstrapError::ArtifactDigestMismatch(
                    self.artifact.name.clone(),
                )));
            }
            self.done = true;
            return Ok(false);
        }
        let path = self
            .dir
            .join(chunk_file_name(&self.artifact.name, self.next));
        let file = File::open(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Self::fault(BootstrapError::ChunkMissing {
                    artifact: self.artifact.name.clone(),
                    index: self.next,
                })
            } else {
                error
            }
        })?;
        self.current = Some((BufReader::with_capacity(1 << 20, file), Sha256::new()));
        self.next += 1;
        Ok(true)
    }
}

impl Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.done {
                return Ok(0);
            }
            if self.current.is_none() && !self.open_next()? {
                return Ok(0);
            }
            let Some((reader, hasher)) = self.current.as_mut() else {
                return Ok(0);
            };
            let read = reader.read(buf)?;
            if read == 0 {
                self.finish_chunk()?;
                continue;
            }
            hasher.update(&buf[..read]);
            self.whole.update(&buf[..read]);
            self.read = self
                .read
                .saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
            return Ok(read);
        }
    }
}

pub(crate) fn assemble_file(
    dir: &Path,
    artifact: &Artifact,
    target: &Path,
) -> Result<(), BootstrapError> {
    let mut reader = ChunkReader::open(dir, artifact)?;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .map_err(BootstrapError::io(target))?;
    let mut writer = BufWriter::with_capacity(1 << 20, file);
    copy_chunks(&mut reader, dir, &mut writer, target)?;
    let file = writer
        .into_inner()
        .map_err(|error| BootstrapError::io(target)(error.into_error()))?;
    file.sync_all().map_err(BootstrapError::io(target))
}

fn copy_chunks(
    reader: &mut impl Read,
    dir: &Path,
    writer: &mut impl Write,
    target: &Path,
) -> Result<(), BootstrapError> {
    let mut buf = vec![0_u8; 1 << 16];
    loop {
        let read = match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(chunk_error(dir, error)),
        };
        writer
            .write_all(&buf[..read])
            .map_err(BootstrapError::io(target))?;
    }
}

pub(crate) fn drain(reader: &mut ChunkReader, dir: &Path) -> Result<(), BootstrapError> {
    io::copy(reader, &mut io::sink())
        .map(drop)
        .map_err(|error| chunk_error(dir, error))
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: u64 = 8;

    // RCV-17
    #[test]
    fn chunk_lengths_follow_the_cut_rule_at_the_boundaries() {
        assert_eq!(chunk_lengths(C - 1, C), vec![C - 1]);
        assert_eq!(chunk_lengths(C, C), vec![C]);
        assert_eq!(chunk_lengths(C + 1, C), vec![C, 1]);
        assert_eq!(chunk_lengths(3 * C, C), vec![C, C, C]);
        assert_eq!(chunk_file_name("utxo.dat", 7), "utxo.dat.0007");
    }

    fn written(dir: &Path, bytes: &[u8]) -> Result<Artifact, BootstrapError> {
        let mut writer = ChunkWriter::new(dir, "a.dat", C);
        writer.write_all(bytes).map_err(BootstrapError::io(dir))?;
        writer.finish().map_err(BootstrapError::io(dir))
    }

    // RCV-17
    #[test]
    fn written_chunks_read_back_and_damage_is_named() -> Result<(), BootstrapError> {
        let dir = tempfile::tempdir().map_err(BootstrapError::io("tempdir"))?;
        let bytes: Vec<u8> = (0..=u8::try_from(C * 2).unwrap_or(0)).collect();
        let artifact = written(dir.path(), &bytes)?;
        assert_eq!(artifact.bytes, C * 2 + 1);
        assert_eq!(artifact.chunks.len(), 3);
        assert_eq!(artifact.sha256, hex(&Sha256::digest(&bytes)));
        assert_eq!(artifact.chunks[2], hex(&Sha256::digest(&bytes[16..])));
        precheck(dir.path(), &artifact, C)?;
        let mut back = Vec::new();
        ChunkReader::open(dir.path(), &artifact)?
            .read_to_end(&mut back)
            .map_err(|error| chunk_error(dir.path(), error))?;
        assert_eq!(back, bytes);

        let second = dir.path().join(chunk_file_name("a.dat", 1));
        let mut damaged = std::fs::read(&second).map_err(BootstrapError::io(&second))?;
        damaged[0] ^= 1;
        std::fs::write(&second, &damaged).map_err(BootstrapError::io(&second))?;
        let mut reader = ChunkReader::open(dir.path(), &artifact)?;
        assert!(matches!(
            drain(&mut reader, dir.path()),
            Err(BootstrapError::ChunkDigestMismatch { index: 1, .. })
        ));

        std::fs::write(&second, &damaged[..3]).map_err(BootstrapError::io(&second))?;
        assert!(matches!(
            precheck(dir.path(), &artifact, C),
            Err(BootstrapError::ChunkLength { index: 1, .. })
        ));
        std::fs::remove_file(&second).map_err(BootstrapError::io(&second))?;
        assert!(matches!(
            precheck(dir.path(), &artifact, C),
            Err(BootstrapError::ChunkMissing { index: 1, .. })
        ));
        Ok(())
    }

    struct FullDisk;

    impl Write for FullDisk {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::StorageFull))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_write_failure_names_the_target_not_the_chunk_directory() -> Result<(), BootstrapError> {
        let dir = tempfile::tempdir().map_err(BootstrapError::io("tempdir"))?;
        let artifact = written(dir.path(), b"bytes")?;
        let target = dir.path().join("assembled.dat");
        let mut reader = ChunkReader::open(dir.path(), &artifact)?;
        let result = copy_chunks(&mut reader, dir.path(), &mut FullDisk, &target);
        assert!(
            matches!(&result, Err(BootstrapError::Io { path, .. }) if *path == target),
            "{result:?}"
        );
        Ok(())
    }
}
