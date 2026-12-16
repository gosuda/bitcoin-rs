use std::collections::{HashMap, HashSet};
use std::io::{self, BufReader, BufWriter, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;

use bitcoin_rs_storage::durable_head::{BodyExtent, DURABLE_HEAD_KEY};
use bitcoin_rs_storage::legacy_durable_head::LegacyDurableHead as DurableHead;
use bitcoin_rs_storage::{
    BlockFilePosition, ColumnFamily, KvStore, encode_block_record, read_block_record,
};
use cap_fs_ext::DirExt as _;
use cap_std::fs::Dir;
use sha2::{Digest as _, Sha256};

use crate::error::ConvertError;
use crate::fs_util::{create_file_no_follow, open_file_read_no_follow, sync_dir};
use crate::report::RecodedBlockFileReport;
use crate::target::BatchWriter;

const BLOCKS_DIR: &str = "blocks";
const LEGACY_MAGIC: [u8; 4] = *b"BRSB";
const LEGACY_HEADER_LEN: usize = 44;
const LEGACY_HEADER_LEN_U64: u64 = 44;
const BODY_KEY_LEN: usize = 37;
const POSITION_LEN: usize = 16;

pub(crate) struct LegacyBlockReader {
    dir: Dir,
    file: Option<LegacyBlockFile>,
}

struct LegacyBlockFile {
    number: u32,
    len: u64,
    reader: BufReader<cap_std::fs::File>,
}

impl LegacyBlockReader {
    pub(crate) fn open(root: &Dir) -> io::Result<Option<Self>> {
        match root.open_dir_nofollow(BLOCKS_DIR) {
            Ok(dir) => Ok(Some(Self { dir, file: None })),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn read(
        &mut self,
        position: BlockFilePosition,
        height: u32,
        hash: [u8; 32],
    ) -> io::Result<Option<Vec<u8>>> {
        if self
            .file
            .as_ref()
            .is_none_or(|file| file.number != position.file_no)
        {
            let name = format!("blk{:05}.dat", position.file_no);
            let metadata = match self.dir.symlink_metadata(&name) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            };
            if !metadata.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "legacy block file is not a regular file",
                ));
            }
            let file = match open_file_read_no_follow(&self.dir, &name) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            };
            self.file = Some(LegacyBlockFile {
                number: position.file_no,
                len: metadata.len(),
                reader: BufReader::new(file),
            });
        }
        let file = self
            .file
            .as_mut()
            .filter(|file| {
                position
                    .offset
                    .checked_add(LEGACY_HEADER_LEN_U64 + u64::from(position.len))
                    .is_some_and(|end| end <= file.len)
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "legacy block record exceeds file bounds",
                )
            })?;
        file.reader.seek(SeekFrom::Start(position.offset))?;
        let mut header = [0_u8; LEGACY_HEADER_LEN];
        file.reader.read_exact(&mut header)?;
        if !legacy_header_matches(&header, position.len, height.to_le_bytes(), &hash) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy block record does not match position",
            ));
        }
        let len = usize::try_from(position.len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "legacy block record length exceeds usize",
            )
        })?;
        let mut body = vec![0_u8; len];
        file.reader.read_exact(&mut body)?;
        Ok(Some(body))
    }
}

fn legacy_header_matches(
    header: &[u8; LEGACY_HEADER_LEN],
    len: u32,
    height: [u8; 4],
    hash: &[u8],
) -> bool {
    header[..4] == LEGACY_MAGIC
        && header[4..8] == len.to_le_bytes()
        && header[8..12] == height
        && &header[12..] == hash
}

/// Maps each record of the retired `BRSB` block files to its place in the recoded files.
///
/// File numbers do not change. `starts` maps a record start and `ends` maps a record
/// boundary, which is where a committed body extent points.
#[derive(Default)]
pub(crate) struct BlockOffsetMap {
    files: HashSet<u32>,
    starts: HashMap<(u32, u64), u64>,
    ends: HashMap<(u32, u64), u64>,
    unframed: HashMap<u32, UnframedSource>,
}

/// The bytes of a source block file after the last record that the recode read.
///
/// The recode does not copy these bytes. The epoch 6 reader loads a record by its position
/// and does not read the file from its start, so a record in these bytes can be readable
/// in the source.
struct UnframedSource {
    file: std::fs::File,
    start: u64,
    end: u64,
}

impl BlockOffsetMap {
    /// Tells if the source holds, in the bytes that the recode did not copy, the record
    /// that the row `key` and `position` name. The header comparison is that of the
    /// epoch 6 reader.
    fn source_record_after_unframed_bytes(
        &self,
        key: &[u8],
        position: BlockFilePosition,
    ) -> Result<Option<u64>, ConvertError> {
        let Some(source) = self.unframed.get(&position.file_no) else {
            return Ok(None);
        };
        let record_end = position
            .offset
            .checked_add(LEGACY_HEADER_LEN_U64 + u64::from(position.len));
        if position.offset < source.start || record_end.is_none_or(|end| end > source.end) {
            return Ok(None);
        }
        let mut file = &source.file;
        file.seek(SeekFrom::Start(position.offset))?;
        let mut header = [0_u8; LEGACY_HEADER_LEN];
        file.read_exact(&mut header)?;
        let mut height = [0_u8; 4];
        height.copy_from_slice(&key[1..5]);
        height.reverse();
        let named = legacy_header_matches(&header, position.len, height, &key[5..]);
        Ok(named.then_some(source.start))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtentPolicy {
    Exact,
    Image,
    Replayed,
}

struct RecodedRecord {
    offset: u64,
    len: u32,
    height: u32,
    hash: [u8; 32],
}

pub(crate) fn block_file_number(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("blk")?.strip_suffix(".dat")?;
    if digits.len() < 5 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

pub(crate) fn recode_block_files(
    from_root: &Dir,
    to_root: &Dir,
    to_base: &Path,
    reports: &mut Vec<RecodedBlockFileReport>,
) -> Result<BlockOffsetMap, ConvertError> {
    let mut map = BlockOffsetMap::default();
    let src_dir = match from_root.open_dir_nofollow(BLOCKS_DIR) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(map),
        Err(error) => return Err(ConvertError::Io(error)),
    };
    to_root.create_dir(BLOCKS_DIR)?;
    let dst_dir = to_root.open_dir_nofollow(BLOCKS_DIR)?;

    let mut names = Vec::new();
    for entry in src_dir.entries()? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| {
            ConvertError::IncompatibleData("blocks directory entry name is not UTF-8".into())
        })?;
        if !entry.file_type()?.is_file() {
            return Err(ConvertError::IncompatibleData(format!(
                "blocks directory entry '{name}' is not a regular file"
            )));
        }
        names.push(name);
    }
    names.sort();

    for name in names {
        let Some(file_no) = block_file_number(&name) else {
            let mut source = open_file_read_no_follow(&src_dir, &name)?;
            let mut target = create_file_no_follow(&dst_dir, &name)?;
            io::copy(&mut source, &mut target)?;
            target.sync_all()?;
            continue;
        };
        let report = recode_block_file(&src_dir, &dst_dir, to_base, &name, file_no, &mut map)?;
        reports.push(report);
    }
    sync_dir(&dst_dir)?;
    Ok(map)
}

fn recode_block_file(
    src_dir: &Dir,
    dst_dir: &Dir,
    to_base: &Path,
    name: &str,
    file_no: u32,
    map: &mut BlockOffsetMap,
) -> Result<RecodedBlockFileReport, ConvertError> {
    let source = open_file_read_no_follow(src_dir, name)?;
    let source_len = source.metadata()?.len();
    let mut reader = BufReader::new(source);
    let target = create_file_no_follow(dst_dir, name)?;
    let mut writer = BufWriter::new(target);

    map.files.insert(file_no);
    map.ends.insert((file_no, 0), 0);
    let mut records = Vec::new();
    let mut source_digest = Sha256::new();
    let mut old_offset = 0_u64;
    let mut new_offset = 0_u64;
    while source_len - old_offset >= LEGACY_HEADER_LEN_U64 {
        let mut header = [0_u8; LEGACY_HEADER_LEN];
        reader.read_exact(&mut header)?;
        if header[..4] != LEGACY_MAGIC {
            break;
        }
        let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
        let height = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        let mut hash = [0_u8; 32];
        hash.copy_from_slice(&header[12..]);
        let old_end = old_offset + LEGACY_HEADER_LEN_U64 + u64::from(len);
        if old_end > source_len {
            break;
        }
        let mut body = vec![
            0_u8;
            usize::try_from(len).map_err(|_| ConvertError::IncompatibleData(
                "block record length exceeds usize".into()
            ))?
        ];
        reader.read_exact(&mut body)?;
        source_digest.update(&body);

        let record = encode_block_record(height, hash, &body)?;
        writer.write_all(&record)?;
        map.starts.insert((file_no, old_offset), new_offset);
        records.push(RecodedRecord {
            offset: new_offset,
            len,
            height,
            hash,
        });
        new_offset += u64::try_from(record.len()).map_err(|_| {
            ConvertError::IncompatibleData("recoded block record exceeds u64".into())
        })?;
        old_offset = old_end;
        map.ends.insert((file_no, old_offset), new_offset);
    }
    let target = writer
        .into_inner()
        .map_err(|error| ConvertError::Io(error.into_error()))?;
    target.sync_all()?;
    drop(target);
    if source_len - old_offset >= LEGACY_HEADER_LEN_U64 {
        map.unframed.insert(
            file_no,
            UnframedSource {
                file: reader.into_inner().into_std(),
                start: old_offset,
                end: source_len,
            },
        );
    }

    let path = to_base.join(BLOCKS_DIR).join(name);
    let mut target_digest = Sha256::new();
    for record in &records {
        let body = read_block_record(
            &path,
            record.offset,
            record.len,
            record.height,
            record.hash,
            None,
        )?
        .ok_or_else(|| {
            ConvertError::IncompatibleData(format!("recoded block file '{name}' is absent"))
        })?;
        target_digest.update(&body);
    }
    let source_digest = hex(&source_digest.finalize());
    if source_digest != hex(&target_digest.finalize()) {
        return Err(ConvertError::IncompatibleData(format!(
            "recoded block file '{name}' does not reproduce the source bodies"
        )));
    }
    Ok(RecodedBlockFileReport {
        path: format!("{BLOCKS_DIR}/{name}"),
        records: u64::try_from(records.len())
            .map_err(|_| ConvertError::IncompatibleData("block record count exceeds u64".into()))?,
        source_bytes: old_offset,
        unframed_source_bytes: source_len - old_offset,
        bytes: new_offset,
        body_sha256: source_digest,
    })
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Rewrites every block body position and the durable head body extent of `store`.
///
/// A row that names no source record keeps its bytes. It named no body before the
/// run, and the record header check refuses it after the run.
///
/// The recode of a file stops at the first unframed record. A row can name a complete
/// record after that point, which the epoch 6 reader loads and the target does not hold.
/// Such a row stops the run.
///
/// The head extent must name a record boundary of a recoded file. With
/// `ExtentPolicy::Exact`, any other extent stops the run. `ExtentPolicy::Image` is for
/// a checkpoint image: it also keeps an extent whose block file is absent from the
/// source, because pruning can remove that file after the image was taken. With
/// `ExtentPolicy::Replayed`, the function keeps an unbound extent and returns it, so
/// that the replay can first name a missing body. The caller must refuse the returned
/// extent before publication.
pub(crate) fn rebind_block_positions(
    store: &dyn KvStore,
    map: &BlockOffsetMap,
    extent_policy: ExtentPolicy,
) -> Result<Option<BodyExtent>, ConvertError> {
    let mut rebound = Vec::new();
    for row in store.iter_prefix(ColumnFamily::BlockBodies, &[])? {
        let (key, value) = row?;
        if key.len() != BODY_KEY_LEN || value.len() != POSITION_LEN {
            continue;
        }
        let position = decode_position(&value)?;
        let Some(&offset) = map.starts.get(&(position.file_no, position.offset)) else {
            if let Some(unframed) = map.source_record_after_unframed_bytes(&key, position)? {
                return Err(ConvertError::IncompatibleData(format!(
                    "block file {} holds the record of a body position at offset {} after an unframed record at offset {unframed}",
                    position.file_no, position.offset
                )));
            }
            continue;
        };
        rebound.push((key, BlockFilePosition { offset, ..position }.encode()));
    }
    let mut writer = BatchWriter::new(store);
    for (key, value) in &rebound {
        writer.put(ColumnFamily::BlockBodies, key, value)?;
    }

    let mut unbound = None;
    if let Some(bytes) = store.get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)? {
        let mut head = DurableHead::decode(&bytes)
            .ok_or_else(|| ConvertError::IncompatibleData("corrupt durable head frame".into()))?;
        if let Some(extent) = &mut head.body_extent {
            match map.ends.get(&(extent.file_no, extent.offset)) {
                Some(&offset) => {
                    extent.offset = offset;
                    writer.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head.encode())?;
                }
                None if extent_policy == ExtentPolicy::Replayed => unbound = Some(*extent),
                None if extent_policy == ExtentPolicy::Image
                    && !map.files.contains(&extent.file_no) => {}
                None => return Err(unbound_extent(*extent)),
            }
        }
    }
    writer.flush()?;
    Ok(unbound)
}

pub(crate) fn unbound_extent(extent: BodyExtent) -> ConvertError {
    ConvertError::IncompatibleData(format!(
        "durable head body extent {}:{} is not a record boundary of a recoded block file",
        extent.file_no, extent.offset
    ))
}

fn decode_position(bytes: &[u8]) -> Result<BlockFilePosition, ConvertError> {
    let malformed = || ConvertError::IncompatibleData("block body position is malformed".into());
    Ok(BlockFilePosition {
        file_no: u32::from_le_bytes(bytes[..4].try_into().map_err(|_| malformed())?),
        offset: u64::from_le_bytes(bytes[4..12].try_into().map_err(|_| malformed())?),
        len: u32::from_le_bytes(bytes[12..].try_into().map_err(|_| malformed())?),
    })
}
