use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Seek as _, SeekFrom, Write as _},
    path::{Path, PathBuf},
};

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::Mutex;

use crate::{BodyExtent, KvStore, StorageError};

#[cfg(feature = "test-seam")]
mod power_loss;
#[cfg(feature = "test-seam")]
use power_loss::PowerLoss;

pub(crate) const BLOCK_FILE_MAGIC: [u8; 4] = *b"BRSZ";
pub(crate) const BLOCK_FILE_MAX_BYTES: u64 = 128 * 1024 * 1024;

pub(crate) const BLOCK_FILE_DIRECTORY: &str = "blocks";
const BLOCK_FILE_PREFIX: &str = "blk";
const BLOCK_FILE_SUFFIX: &str = ".dat";
const FILE_MAX_HEIGHT_PREFIX: &[u8; 7] = b"blkfile";
const RECORD_HEADER_LEN: usize = 48;
#[expect(
    clippy::as_conversions,
    reason = "the fixed 48-byte record header fits in u64"
)]
const RECORD_HEADER_LEN_U64: u64 = RECORD_HEADER_LEN as u64;
const STORED_LEN_OFFSET: usize = 44;
const CHUNK_BYTES: u32 = 64 * 1024;
const CHUNK_ENTRY_LEN: u64 = 4;
const RAW_CHUNK_FLAG: u32 = 1 << 31;
const ZSTD_LEVEL: i32 = 3;
pub const MIN_COMPRESSED_CHUNK_BYTES: usize = 1024;
const BLOCK_READER_BUFFER_BYTES: usize = 256 << 10;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct BlockFilePosition {
    pub file_no: u32,
    /// Byte offset of the record header, not its body.
    pub offset: u64,
    pub len: u32,
}

impl BlockFilePosition {
    pub(crate) const ENCODED_LEN: usize = 16;

    #[must_use]
    pub fn encode(self) -> [u8; Self::ENCODED_LEN] {
        let mut bytes = [0_u8; Self::ENCODED_LEN];
        bytes[..4].copy_from_slice(&self.file_no.to_le_bytes());
        bytes[4..12].copy_from_slice(&self.offset.to_le_bytes());
        bytes[12..].copy_from_slice(&self.len.to_le_bytes());
        bytes
    }

    #[must_use]
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::ENCODED_LEN {
            return None;
        }
        Some(Self {
            file_no: u32::from_le_bytes(bytes[..4].try_into().ok()?),
            offset: u64::from_le_bytes(bytes[4..12].try_into().ok()?),
            len: u32::from_le_bytes(bytes[12..].try_into().ok()?),
        })
    }
}

#[must_use]
pub fn block_file_max_height_key(file_no: u32) -> [u8; 11] {
    let mut key = [0_u8; 11];
    key[..FILE_MAX_HEIGHT_PREFIX.len()].copy_from_slice(FILE_MAX_HEIGHT_PREFIX);
    key[FILE_MAX_HEIGHT_PREFIX.len()..].copy_from_slice(&file_no.to_be_bytes());
    key
}

#[must_use]
pub fn encode_block_file_max_height(height: u32) -> [u8; 4] {
    height.to_le_bytes()
}

#[must_use]
pub fn decode_block_file_max_height(bytes: &[u8]) -> Option<u32> {
    if bytes.len() != 4 {
        return None;
    }
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

pub(crate) fn stage_block_file_max_height(
    index: &dyn KvStore,
    batch: &mut crate::BufferedWriteBatch,
    key: &[u8; 11],
    height: u32,
) -> Result<Option<[u8; 4]>, StorageError> {
    let cf = crate::pruning::BLOCK_DATA_CF;
    let prior = index
        .get(cf, key)?
        .map(|bytes| {
            decode_block_file_max_height(&bytes).ok_or_else(|| {
                StorageError::IncompatibleData("invalid block-file maximum height".to_owned())
            })
        })
        .transpose()?;
    if prior.is_none_or(|previous| previous < height) {
        batch.put(cf, key, &encode_block_file_max_height(height));
    }
    Ok(prior.map(encode_block_file_max_height))
}

pub struct FlatFileBlockStore {
    blocks_dir: PathBuf,
    max_file_bytes: u64,
    writer: Mutex<WriterState>,
    encoder: Mutex<RecordEncoder>,
    usage: AtomicU64,
    usage_dirty: AtomicBool,
    /// Last field: drops after the writer's file handle above has closed.
    guard: Option<crate::StoreGuard>,
}

struct WriterState {
    file: File,
    file_no: u32,
    append_offset: u64,
    directory_dirty: bool,
    rollback_offset: Option<u64>,
    #[cfg(feature = "test-seam")]
    power_loss: PowerLoss,
}

impl WriterState {
    fn sync_file(&mut self) -> Result<(), StorageError> {
        self.file.flush()?;
        #[cfg(feature = "test-seam")]
        self.power_loss.before_sync()?;
        self.file.sync_data()?;
        #[cfg(feature = "test-seam")]
        self.power_loss.record(self.file_no, self.append_offset);
        Ok(())
    }

    fn sync_directory(&mut self, blocks_dir: &Path) -> Result<(), StorageError> {
        #[cfg(feature = "test-seam")]
        self.power_loss.before_sync()?;
        sync_blocks_dir(blocks_dir)?;
        self.directory_dirty = false;
        Ok(())
    }
}

pub(crate) struct FlatFileBlockReader {
    blocks_dir: PathBuf,
    state: Option<ReaderState>,
}

struct ReaderState {
    file_no: u32,
    file_len: u64,
    reader: BufReader<File>,
    cursor: Option<u64>,
}

impl FlatFileBlockStore {
    /// Keeps `guard` alive until this store's block-file handle is closed.
    ///
    /// Panics when a guard is already installed: replacing it would release the first
    /// guard while the block-file handle it protects is still open.
    #[must_use]
    pub fn guarded_by(self, guard: crate::StoreGuard) -> Self {
        assert!(
            self.guard.is_none(),
            "a flat-file block store takes exactly one lifetime guard"
        );
        Self {
            guard: Some(guard),
            ..self
        }
    }

    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_max_file_bytes(data_dir.as_ref(), BLOCK_FILE_MAX_BYTES, None)
    }

    /// Opens a store after admitting the durable head's committed body extent.
    ///
    /// The extent file must contain complete frames through the committed offset.
    /// Corruption there refuses open without changing any block file. Records named
    /// by committed body-locator rows in `index` must also decode, because a payload
    /// that does not decode makes the committed prefix malformed; unreferenced orphan
    /// frames past the committed prefix stay structurally valid only (`RCV-03`).
    /// Past the extent, an incomplete or structurally invalid suffix is discarded;
    /// a complete structurally valid orphan frame stays in its file.
    pub fn open_with_committed_extent(
        data_dir: impl AsRef<Path>,
        committed: BodyExtent,
        index: &dyn KvStore,
    ) -> Result<Self, StorageError> {
        Self::open_with_max_file_bytes(
            data_dir.as_ref(),
            BLOCK_FILE_MAX_BYTES,
            Some((committed, index)),
        )
    }

    /// Persists a block body unless `existing` already names its complete matching
    /// record.
    ///
    /// `hash` is the 32-byte consensus little-endian hash representation. Callers
    /// normally obtain `existing` from their key-value index before calling this
    /// method. Supplying it makes replay after an interrupted index update idempotent
    /// without making this store depend on a particular key-value backend.
    pub fn persist(
        &self,
        existing: Option<BlockFilePosition>,
        height: u32,
        hash: [u8; 32],
        body: &[u8],
    ) -> Result<BlockFilePosition, StorageError> {
        let body_len = body_len(body)?;
        if let Some(position) = existing
            && position.len == body_len
            && self.load(position, height, hash)?.as_deref() == Some(body)
        {
            return Ok(position);
        }
        self.append(height, hash, body)
    }

    pub fn append(
        &self,
        height: u32,
        hash: [u8; 32],
        body: &[u8],
    ) -> Result<BlockFilePosition, StorageError> {
        let len = body_len(body)?;
        let record = {
            let mut encoder = self.encoder.lock();
            encoder.encode(height, hash, body)?
        };
        let record_len = u64::try_from(record.len())
            .map_err(|_| StorageError::InvalidOperation("block record length overflow"))?;
        let mut writer = self.writer.lock();
        self.recover_failed_append(&mut writer)?;

        if writer.append_offset > 0
            && writer
                .append_offset
                .checked_add(record_len)
                .is_none_or(|end| end > self.max_file_bytes)
        {
            writer.sync_file()?;
            let file_no = writer
                .file_no
                .checked_add(1)
                .ok_or(StorageError::InvalidOperation("block file number overflow"))?;
            let file = open_new_block_file(&self.blocks_dir, file_no)?;
            writer.file = file;
            writer.file_no = file_no;
            writer.append_offset = 0;
            writer.directory_dirty = true;
            writer.sync_directory(&self.blocks_dir)?;
        }

        let position = BlockFilePosition {
            file_no: writer.file_no,
            offset: writer.append_offset,
            len,
        };
        let (header, payload) = record.split_at(RECORD_HEADER_LEN);

        let next_offset = position
            .offset
            .checked_add(record_len)
            .ok_or(StorageError::InvalidOperation("block file offset overflow"))?;
        let append_result =
            write_record(&mut writer.file, header, payload).and_then(|()| writer.file.flush());
        if let Err(append_error) = append_result {
            writer.rollback_offset = Some(position.offset);
            self.usage_dirty.store(true, Ordering::Release);
            if let Err(rollback_error) = writer
                .file
                .set_len(position.offset)
                .and_then(|()| writer.file.seek(SeekFrom::Start(position.offset)).map(drop))
            {
                return Err(StorageError::BodyAppendRecovery(io::Error::new(
                    rollback_error.kind(),
                    format!(
                        "failed to roll back block file after append error ({append_error}): \
                         {rollback_error}"
                    ),
                )));
            }
            writer.rollback_offset = None;
            self.usage_dirty.store(false, Ordering::Release);
            return Err(append_error.into());
        }
        writer.append_offset = next_offset;
        let _ = self.usage.fetch_add(record_len, Ordering::Relaxed);
        Ok(position)
    }

    #[must_use]
    pub(crate) fn disk_usage(&self) -> u64 {
        if self.usage_dirty.load(Ordering::Acquire) {
            let _writer = self.writer.lock();
            if self.usage_dirty.load(Ordering::Relaxed) {
                if let Ok(usage) = measure_blocks_dir(&self.blocks_dir) {
                    self.usage.store(usage, Ordering::Relaxed);
                    self.usage_dirty.store(false, Ordering::Release);
                    return usage;
                }
                return self.usage.load(Ordering::Relaxed);
            }
        }

        #[cfg(debug_assertions)]
        {
            let _writer = self.writer.lock();
            let usage = self.usage.load(Ordering::Relaxed);
            debug_assert_eq!(
                usage,
                measure_blocks_dir(&self.blocks_dir).unwrap_or(usage),
                "running block-file usage drifted from the files on disk"
            );
            usage
        }
        #[cfg(not(debug_assertions))]
        {
            self.usage.load(Ordering::Relaxed)
        }
    }

    pub fn sync(&self) -> Result<(), StorageError> {
        self.sync_extent().map(drop)
    }

    pub(crate) fn sync_extent(&self) -> Result<BodyExtent, StorageError> {
        let mut writer = self.writer.lock();
        self.recover_failed_append(&mut writer)?;
        writer.sync_file()?;
        if writer.directory_dirty {
            writer.sync_directory(&self.blocks_dir)?;
        }
        Ok(BodyExtent {
            file_no: writer.file_no,
            offset: writer.append_offset,
        })
    }

    #[must_use]
    pub(crate) fn reader(&self) -> FlatFileBlockReader {
        FlatFileBlockReader {
            blocks_dir: self.blocks_dir.clone(),
            state: None,
        }
    }

    pub fn load(
        &self,
        position: BlockFilePosition,
        height: u32,
        hash: [u8; 32],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.reader().load(position, height, hash)
    }

    /// Loads `len` body bytes starting `offset` bytes into the body.
    ///
    /// `offset` is relative to the **body**, not to the record header, so a caller
    /// holding a transaction's offset within the serialized block passes it unchanged.
    /// Missing files, malformed frames, mismatched targets, out-of-bounds ranges and
    /// short reads all return `Ok(None)`.
    pub fn load_range(
        &self,
        position: BlockFilePosition,
        height: u32,
        hash: [u8; 32],
        offset: u32,
        len: u32,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.reader()
            .load_range(position, height, hash, offset, len)
    }

    /// The end of the last appended record: the next append starts here.
    #[must_use]
    pub fn append_cursor(&self) -> crate::durable_head::BodyExtent {
        let writer = self.writer.lock();
        crate::durable_head::BodyExtent {
            file_no: writer.file_no,
            offset: writer.append_offset,
        }
    }

    #[must_use]
    pub(crate) fn current_file_number(&self) -> u32 {
        self.writer.lock().file_no
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn append_offset(&self) -> u64 {
        self.writer.lock().append_offset
    }

    #[must_use]
    pub fn file_path(&self, file_no: u32) -> PathBuf {
        block_file_path(&self.blocks_dir, file_no)
    }

    pub(crate) fn delete_file_if_not_current(&self, file_no: u32) -> Result<bool, StorageError> {
        let writer = self.writer.lock();
        if writer.file_no == file_no {
            return Ok(false);
        }
        let path = block_file_path(&self.blocks_dir, file_no);
        let reclaimed = fs::metadata(&path).map(|metadata| metadata.len()).ok();
        match fs::remove_file(path) {
            Ok(()) => {
                if let Some(bytes) = reclaimed {
                    let _ = self.usage.fetch_sub(bytes, Ordering::Relaxed);
                }
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    fn recover_failed_append(&self, writer: &mut WriterState) -> Result<(), StorageError> {
        let Some(offset) = writer.rollback_offset else {
            return Ok(());
        };
        self.usage_dirty.store(true, Ordering::Release);
        writer
            .file
            .set_len(offset)
            .map_err(StorageError::BodyAppendRecovery)?;
        writer
            .file
            .seek(SeekFrom::Start(offset))
            .map_err(StorageError::BodyAppendRecovery)?;
        let usage = measure_blocks_dir(&self.blocks_dir)?;
        writer.append_offset = offset;
        writer.rollback_offset = None;
        self.usage.store(usage, Ordering::Relaxed);
        self.usage_dirty.store(false, Ordering::Release);
        Ok(())
    }

    fn open_with_max_file_bytes(
        data_dir: &Path,
        max_file_bytes: u64,
        committed: Option<(BodyExtent, &dyn KvStore)>,
    ) -> Result<Self, StorageError> {
        if max_file_bytes < RECORD_HEADER_LEN_U64 {
            return Err(StorageError::InvalidOperation(
                "block file cap is smaller than a header",
            ));
        }
        let blocks_dir = data_dir.join(BLOCK_FILE_DIRECTORY);
        if let Some((extent, index)) = committed {
            validate_committed_extent(&blocks_dir, extent, index)?;
        }
        fs::create_dir_all(&blocks_dir)?;
        sync_blocks_dir(data_dir)?;
        let file_no = highest_block_file_number(&blocks_dir)?.unwrap_or(0);
        let path = block_file_path(&blocks_dir, file_no);
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)?;
        sync_blocks_dir(&blocks_dir)?;
        let file_len = file.metadata()?.len();
        let scan_start = committed
            .filter(|(extent, _)| extent.file_no == file_no)
            .map(|(extent, _)| extent.offset)
            .unwrap_or(0);
        if file_len < scan_start {
            return Err(StorageError::IncompatibleData(
                "committed block file shortened after extent admission; preserving block files"
                    .to_owned(),
            ));
        }
        let recovered_offset = framed_end_between(&mut file, scan_start, file_len)?;
        if recovered_offset != file_len {
            tracing::info!(
                target: "bitcoin_rs_storage::block_file",
                file_no,
                recovered_offset,
                file_len,
                "discarding incomplete block-file tail"
            );
            file.set_len(recovered_offset)?;
        }
        file.seek(SeekFrom::Start(recovered_offset))?;
        #[cfg(feature = "test-seam")]
        let power_loss = PowerLoss::load(&blocks_dir)?;

        let usage = AtomicU64::new(measure_blocks_dir(&blocks_dir)?);

        Ok(Self {
            blocks_dir,
            max_file_bytes,
            writer: Mutex::new(WriterState {
                file,
                file_no,
                append_offset: recovered_offset,
                directory_dirty: false,
                rollback_offset: None,
                #[cfg(feature = "test-seam")]
                power_loss,
            }),
            encoder: Mutex::new(RecordEncoder::new()?),
            usage,
            usage_dirty: AtomicBool::new(false),
            guard: None,
        })
    }
}

impl FlatFileBlockReader {
    pub(crate) fn load(
        &mut self,
        position: BlockFilePosition,
        height: u32,
        hash: [u8; 32],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.load_bytes(position, height, hash, 0, None)
    }

    pub(crate) fn load_prefix(
        &mut self,
        position: BlockFilePosition,
        height: u32,
        hash: [u8; 32],
        limit: usize,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let take = u64::try_from(limit)
            .map_err(|_| StorageError::InvalidOperation("block prefix limit does not fit u64"))?;
        self.load_bytes(position, height, hash, 0, Some(take))
    }

    pub(crate) fn load_range(
        &mut self,
        position: BlockFilePosition,
        height: u32,
        hash: [u8; 32],
        offset: u32,
        len: u32,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let Some(end) = offset.checked_add(len) else {
            return Ok(None);
        };
        if end > position.len {
            return Ok(None);
        }
        self.load_bytes(
            position,
            height,
            hash,
            u64::from(offset),
            Some(u64::from(len)),
        )
    }

    fn load_bytes(
        &mut self,
        position: BlockFilePosition,
        height: u32,
        hash: [u8; 32],
        skip: u64,
        take: Option<u64>,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        match self.load_frame_bytes(position, height, hash, skip, take) {
            Err(StorageError::CorruptBlockFrame(_)) => Ok(None),
            result => result,
        }
    }

    /// Preserves corrupt referenced frames as errors, separately from missing files.
    pub(crate) fn load_frame_bytes(
        &mut self,
        position: BlockFilePosition,
        height: u32,
        hash: [u8; 32],
        skip: u64,
        take: Option<u64>,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        if !self.select_file(position.file_no)? {
            return Ok(None);
        }
        let Some(state) = self.state.as_mut() else {
            unreachable!("selected file has reader state");
        };
        let payload_offset = position
            .offset
            .checked_add(RECORD_HEADER_LEN_U64)
            .ok_or(StorageError::CorruptBlockFrame("record end overflow"))?;
        if payload_offset > state.file_len {
            state.file_len = state.reader.get_ref().metadata()?.len();
            if payload_offset > state.file_len {
                return Err(StorageError::CorruptBlockFrame("truncated header"));
            }
        }
        if state.cursor != Some(position.offset) {
            if let Err(error) = state.reader.seek(SeekFrom::Start(position.offset)) {
                state.cursor = None;
                return Err(error.into());
            }
        }
        state.cursor = None;

        let mut header = [0_u8; RECORD_HEADER_LEN];
        if !read_exact_or_none(&mut state.reader, &mut header)? {
            return Err(StorageError::CorruptBlockFrame("truncated header"));
        }
        if header[..4] != BLOCK_FILE_MAGIC
            || header[4..8] != position.len.to_le_bytes()
            || header[8..12] != height.to_le_bytes()
            || header[12..STORED_LEN_OFFSET] != hash
        {
            return Err(StorageError::CorruptBlockFrame("frame header mismatch"));
        }
        let stored_len = u64::from(read_u32(&header[STORED_LEN_OFFSET..])?);
        let record_end = payload_offset
            .checked_add(stored_len)
            .ok_or(StorageError::CorruptBlockFrame("record end overflow"))?;
        if record_end > state.file_len {
            state.file_len = state.reader.get_ref().metadata()?.len();
            if record_end > state.file_len {
                return Err(StorageError::CorruptBlockFrame("truncated record"));
            }
        }

        let body_len = u64::from(position.len);
        if skip > body_len {
            return Ok(None);
        }
        let max_len = body_len - skip;
        let read_len = take.map_or(max_len, |take| take.min(max_len));

        let entries = read_chunk_table(&mut state.reader, position.len, stored_len)?;
        let table_len = u64::try_from(entries.len())
            .map_err(|_| StorageError::InvalidOperation("chunk table does not fit u64"))?
            * CHUNK_ENTRY_LEN;
        if read_len == 0 {
            return Ok(Some(Vec::new()));
        }

        let chunk_bytes = u64::from(CHUNK_BYTES);
        let first = skip / chunk_bytes;
        let last = (skip + read_len - 1) / chunk_bytes;
        let first_index = usize::try_from(first)
            .map_err(|_| StorageError::InvalidOperation("chunk index does not fit usize"))?;
        let last_index = usize::try_from(last)
            .map_err(|_| StorageError::InvalidOperation("chunk index does not fit usize"))?;
        let skipped: u64 = entries
            .iter()
            .take(first_index)
            .map(|entry| u64::from(entry & !RAW_CHUNK_FLAG))
            .sum();
        if skipped > 0 {
            let relative = i64::try_from(skipped)
                .map_err(|_| StorageError::InvalidOperation("chunk offset does not fit i64"))?;
            state.reader.seek_relative(relative)?;
        }

        let read_len_usize = usize::try_from(read_len)
            .map_err(|_| StorageError::InvalidOperation("block read length does not fit usize"))?;
        let mut bytes = Vec::with_capacity(read_len_usize);
        let mut stored = Vec::new();
        let mut consumed = payload_offset + table_len + skipped;
        for (index, entry) in entries
            .iter()
            .enumerate()
            .take(last_index + 1)
            .skip(first_index)
        {
            let chunk_start = u64::try_from(index)
                .map_err(|_| StorageError::InvalidOperation("chunk index does not fit u64"))?
                * chunk_bytes;
            let plain_len = chunk_bytes.min(body_len - chunk_start);
            let plain_len_usize = usize::try_from(plain_len)
                .map_err(|_| StorageError::InvalidOperation("chunk length does not fit usize"))?;
            let stored_chunk = entry & !RAW_CHUNK_FLAG;
            stored.resize(
                usize::try_from(stored_chunk).map_err(|_| {
                    StorageError::InvalidOperation("stored chunk length does not fit usize")
                })?,
                0,
            );
            if !read_exact_or_none(&mut state.reader, &mut stored)? {
                return Err(StorageError::CorruptBlockFrame("truncated body"));
            }
            consumed += u64::from(stored_chunk);
            let decoded;
            let plain: &[u8] = if entry & RAW_CHUNK_FLAG == 0 {
                decoded = zstd::bulk::decompress(&stored, plain_len_usize)
                    .map_err(|_| StorageError::CorruptBlockFrame("chunk does not decompress"))?;
                &decoded
            } else {
                &stored
            };
            if plain.len() != plain_len_usize {
                return Err(StorageError::CorruptBlockFrame("chunk length mismatch"));
            }
            let from = usize::try_from(skip.saturating_sub(chunk_start))
                .map_err(|_| StorageError::InvalidOperation("chunk offset does not fit usize"))?;
            let until = usize::try_from((skip + read_len - chunk_start).min(plain_len))
                .map_err(|_| StorageError::InvalidOperation("chunk end does not fit usize"))?;
            bytes.extend_from_slice(
                plain
                    .get(from..until)
                    .ok_or(StorageError::CorruptBlockFrame("chunk range mismatch"))?,
            );
        }
        state.cursor = Some(consumed);
        Ok(Some(bytes))
    }

    fn select_file(&mut self, file_no: u32) -> Result<bool, StorageError> {
        if self
            .state
            .as_ref()
            .is_some_and(|state| state.file_no == file_no)
        {
            return Ok(true);
        }

        let path = block_file_path(&self.blocks_dir, file_no);
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.state = None;
                return Ok(false);
            }
            Err(error) => return Err(error.into()),
        };
        let file_len = file.metadata()?.len();
        self.state = Some(ReaderState {
            file_no,
            file_len,
            reader: BufReader::with_capacity(BLOCK_READER_BUFFER_BYTES, file),
            cursor: None,
        });
        Ok(true)
    }
}

/// Reads block records of one blocks directory without opening a store.
///
/// The reader opens each block file read-only and changes no file. It keeps the last
/// file open, so reads in file order open each file one time.
pub struct BlockRecordReader {
    reader: FlatFileBlockReader,
}

impl BlockRecordReader {
    #[must_use]
    pub fn new(blocks_dir: &Path) -> Self {
        Self {
            reader: FlatFileBlockReader {
                blocks_dir: blocks_dir.to_path_buf(),
                state: None,
            },
        }
    }

    /// Reads up to `limit` body bytes of the record at `position`.
    ///
    /// An absent block file returns `Ok(None)`. A frame that is damaged or names
    /// another block is an error.
    pub fn read(
        &mut self,
        position: BlockFilePosition,
        height: u32,
        hash: [u8; 32],
        limit: Option<u64>,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.reader
            .load_frame_bytes(position, height, hash, 0, limit)
    }
}

/// Reads up to `limit` body bytes of the record at `offset` in the block file `path`.
///
/// The call opens the file read-only and changes no file. A missing file returns
/// `Ok(None)`; a frame that is damaged or names another block is an error.
pub fn read_block_record(
    path: &Path,
    offset: u64,
    len: u32,
    height: u32,
    hash: [u8; 32],
    limit: Option<u64>,
) -> Result<Option<Vec<u8>>, StorageError> {
    let file_no = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(parse_block_file_name);
    let (Some(blocks_dir), Some(file_no)) = (path.parent(), file_no) else {
        return Ok(None);
    };
    BlockRecordReader::new(blocks_dir).read(
        BlockFilePosition {
            file_no,
            offset,
            len,
        },
        height,
        hash,
        limit,
    )
}

#[cfg(unix)]
fn sync_blocks_dir(blocks_dir: &Path) -> Result<(), StorageError> {
    File::open(blocks_dir)?.sync_all()?;
    Ok(())
}

#[cfg(windows)]
fn sync_blocks_dir(blocks_dir: &Path) -> Result<(), StorageError> {
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(blocks_dir)?
        .sync_all()?;
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn sync_blocks_dir(_blocks_dir: &Path) -> Result<(), StorageError> {
    Ok(())
}

fn body_len(body: &[u8]) -> Result<u32, StorageError> {
    u32::try_from(body.len())
        .map_err(|_| StorageError::InvalidOperation("block body exceeds u32 length"))
}

const fn chunk_count(body_len: u32) -> u32 {
    body_len.div_ceil(CHUNK_BYTES)
}

/// Reads the chunk table of a record and returns its entries.
///
/// The table is valid when it has one entry for each 64 KiB of the body, a raw entry
/// stores exactly its plain bytes, a compressed entry stores fewer bytes than its
/// plain bytes, and the table and the chunks together fill the stored length.
fn read_chunk_table(
    reader: &mut impl io::Read,
    body_len: u32,
    stored_len: u64,
) -> Result<Vec<u32>, StorageError> {
    let chunks = chunk_count(body_len);
    let table_len = u64::from(chunks) * CHUNK_ENTRY_LEN;
    if table_len > stored_len || stored_len > table_len + u64::from(body_len) {
        return Err(StorageError::CorruptBlockFrame(
            "stored length disagrees with body length",
        ));
    }
    let table_len_usize = usize::try_from(table_len)
        .map_err(|_| StorageError::InvalidOperation("chunk table does not fit usize"))?;
    let mut table = vec![0_u8; table_len_usize];
    if !read_exact_or_none(reader, &mut table)? {
        return Err(StorageError::CorruptBlockFrame("truncated chunk table"));
    }
    let mut entries = Vec::with_capacity(table.len() / 4);
    let mut stored_total = table_len;
    let mut plain_left = body_len;
    for entry in table.as_chunks::<4>().0 {
        let entry = u32::from_le_bytes(*entry);
        let stored = entry & !RAW_CHUNK_FLAG;
        let plain = plain_left.min(CHUNK_BYTES);
        plain_left -= plain;
        let raw = entry & RAW_CHUNK_FLAG != 0;
        if (raw && stored != plain) || (!raw && (stored == 0 || stored >= plain)) {
            return Err(StorageError::CorruptBlockFrame(
                "chunk entry disagrees with chunk length",
            ));
        }
        stored_total += u64::from(stored);
        entries.push(entry);
    }
    if stored_total != stored_len {
        return Err(StorageError::CorruptBlockFrame(
            "chunk table disagrees with record length",
        ));
    }
    Ok(entries)
}

fn read_u32(bytes: &[u8]) -> Result<u32, StorageError> {
    Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| {
        StorageError::InvalidOperation("block file length field is malformed")
    })?))
}

struct RecordEncoder {
    compressor: zstd::bulk::Compressor<'static>,
    scratch: Vec<u8>,
}

impl RecordEncoder {
    fn new() -> Result<Self, StorageError> {
        let mut compressor = zstd::bulk::Compressor::new(ZSTD_LEVEL)?;
        compressor.include_checksum(true)?;
        Ok(Self {
            compressor,
            scratch: Vec::new(),
        })
    }

    fn encode(
        &mut self,
        height: u32,
        hash: [u8; 32],
        body: &[u8],
    ) -> Result<Vec<u8>, StorageError> {
        let len = body_len(body)?;
        let chunk_bytes = usize::try_from(CHUNK_BYTES)
            .map_err(|_| StorageError::InvalidOperation("chunk size does not fit usize"))?;
        let table_start = RECORD_HEADER_LEN;
        let table_len = body.len().div_ceil(chunk_bytes) * 4;
        let mut payload = vec![0_u8; table_start + table_len];
        payload.reserve(body.len() / 2);
        payload[..4].copy_from_slice(&BLOCK_FILE_MAGIC);
        payload[4..8].copy_from_slice(&len.to_le_bytes());
        payload[8..12].copy_from_slice(&height.to_le_bytes());
        payload[12..STORED_LEN_OFFSET].copy_from_slice(&hash);
        for (index, chunk) in body.chunks(chunk_bytes).enumerate() {
            let compressed: &[u8] = if chunk.len() < MIN_COMPRESSED_CHUNK_BYTES {
                &[]
            } else {
                self.scratch.clear();
                self.scratch
                    .reserve(zstd::zstd_safe::compress_bound(chunk.len()));
                let written = self
                    .compressor
                    .compress_to_buffer(chunk, &mut self.scratch)?;
                &self.scratch[..written]
            };
            let (stored, flag) = if !compressed.is_empty() && compressed.len() < chunk.len() {
                (compressed, 0)
            } else {
                (chunk, RAW_CHUNK_FLAG)
            };
            let entry = body_len(stored)? | flag;
            let at = table_start + index * 4;
            payload[at..at + 4].copy_from_slice(&entry.to_le_bytes());
            payload.extend_from_slice(stored);
        }
        let stored_len = body_len(&payload[RECORD_HEADER_LEN..])?;
        payload[STORED_LEN_OFFSET..RECORD_HEADER_LEN].copy_from_slice(&stored_len.to_le_bytes());
        Ok(payload)
    }
}

/// Encodes one complete block-file record: the 48-byte header, the chunk table, and
/// the chunks. This function is the only writer of the record format.
///
/// A chunk holds 64 KiB of the body. It is stored as one zstd frame, or raw when it is
/// shorter than 1 KiB or when zstd does not make it smaller. A compressed frame
/// carries a zstd content checksum, so a stored byte change cannot decode.
pub fn encode_block_record(
    height: u32,
    hash: [u8; 32],
    body: &[u8],
) -> Result<Vec<u8>, StorageError> {
    RecordEncoder::new()?.encode(height, hash, body)
}

fn write_record(writer: &mut impl io::Write, header: &[u8], body: &[u8]) -> io::Result<()> {
    let mut slices: &mut [io::IoSlice<'_>] =
        &mut [io::IoSlice::new(header), io::IoSlice::new(body)];
    while !slices.is_empty() {
        match writer.write_vectored(slices) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole block record",
                ));
            }
            Ok(written) => io::IoSlice::advance_slices(&mut slices, written),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn corrupt_committed_extent(extent: BodyExtent) -> StorageError {
    StorageError::IncompatibleData(format!(
        "committed block-file extent {}:{} is missing or malformed; preserving block files",
        extent.file_no, extent.offset,
    ))
}

fn validate_committed_extent(
    blocks_dir: &Path,
    extent: BodyExtent,
    index: &dyn KvStore,
) -> Result<(), StorageError> {
    let path = block_file_path(blocks_dir, extent.file_no);
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(corrupt_committed_extent(extent));
        }
        Err(error) => return Err(error.into()),
    };
    if file.metadata()?.len() < extent.offset
        || framed_end_between(&mut file, 0, extent.offset)? != extent.offset
    {
        return Err(corrupt_committed_extent(extent));
    }
    verify_committed_bodies(blocks_dir, extent, index)
}

/// Verifies the payload of every record named by a committed body-locator row that
/// falls inside the committed extent. Records no row references (orphans) stay
/// structural-only, matching the append-tail scan.
fn verify_committed_bodies(
    blocks_dir: &Path,
    extent: BodyExtent,
    index: &dyn KvStore,
) -> Result<(), StorageError> {
    let mut reader = FlatFileBlockReader {
        blocks_dir: blocks_dir.to_path_buf(),
        state: None,
    };
    for row in index.iter_prefix(
        crate::pruning::BLOCK_DATA_CF,
        crate::pruning::BLOCK_BODY_PREFIX_BYTES,
    )? {
        let (key, value) = row?;
        let Some((height, hash)) = crate::pruning::decode_block_body_locator(&key) else {
            continue;
        };
        let Some(position) = BlockFilePosition::decode(&value) else {
            return Err(corrupt_committed_extent(extent));
        };
        if position.file_no != extent.file_no || position.offset >= extent.offset {
            continue;
        }
        match reader.load_frame_bytes(position, height, hash, 0, None) {
            Ok(Some(_)) => {}
            Ok(None) => return Err(corrupt_committed_extent(extent)),
            Err(StorageError::CorruptBlockFrame(_)) => {
                return Err(corrupt_committed_extent(extent));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Selects the chunk check of one framing scan.
///
/// The append-tail scan needs frame structure only: every frame past the committed
/// extent stays in its file (`RCV-03`), and every frame inside the committed extent
/// must be structurally complete. Payload decoding for committed records happens
/// separately in `verify_committed_bodies`.
fn framed_end_between(
    file: &mut File,
    mut offset: u64,
    file_len: u64,
) -> Result<u64, StorageError> {
    while offset < file_len {
        let remaining = file_len
            .checked_sub(offset)
            .ok_or(StorageError::InvalidOperation(
                "block file offset exceeds file length",
            ))?;
        if remaining < RECORD_HEADER_LEN_U64 {
            break;
        }

        let mut header = [0_u8; RECORD_HEADER_LEN];
        file.seek(SeekFrom::Start(offset))?;
        if !read_exact_or_none(file, &mut header)? || header[..4] != BLOCK_FILE_MAGIC {
            break;
        }
        let body_len = read_u32(&header[4..8])?;
        let stored_len = read_u32(&header[STORED_LEN_OFFSET..])?;
        let next = match offset.checked_add(RECORD_HEADER_LEN_U64 + u64::from(stored_len)) {
            Some(next) if next <= file_len => next,
            _ => break,
        };
        let checked = read_chunk_table(file, body_len, u64::from(stored_len));
        match checked {
            Ok(_) => {}
            Err(StorageError::CorruptBlockFrame(_)) => break,
            Err(error) => return Err(error),
        }
        offset = next;
    }
    Ok(offset)
}

fn read_exact_or_none(reader: &mut impl io::Read, bytes: &mut [u8]) -> Result<bool, StorageError> {
    match reader.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn measure_blocks_dir(blocks_dir: &Path) -> Result<u64, StorageError> {
    let mut total = 0_u64;
    for entry in fs::read_dir(blocks_dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if parse_block_file_name(name).is_none() {
            continue;
        }
        total = total.saturating_add(fs::metadata(entry.path())?.len());
    }
    Ok(total)
}

fn highest_block_file_number(blocks_dir: &Path) -> Result<Option<u32>, StorageError> {
    let mut highest = None;
    for entry in fs::read_dir(blocks_dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(file_no) = parse_block_file_name(name) else {
            continue;
        };
        highest = Some(highest.map_or(file_no, |current: u32| current.max(file_no)));
    }
    Ok(highest)
}

fn parse_block_file_name(name: &str) -> Option<u32> {
    let digits = name
        .strip_prefix(BLOCK_FILE_PREFIX)?
        .strip_suffix(BLOCK_FILE_SUFFIX)?;
    if digits.len() < 5 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

fn block_file_path(blocks_dir: &Path, file_no: u32) -> PathBuf {
    blocks_dir.join(format!(
        "{BLOCK_FILE_PREFIX}{file_no:05}{BLOCK_FILE_SUFFIX}"
    ))
}

fn open_new_block_file(blocks_dir: &Path, file_no: u32) -> Result<File, StorageError> {
    OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(block_file_path(blocks_dir, file_no))
        .map_err(StorageError::from)
}

#[cfg(test)]
mod tests {
    use std::{
        fs::OpenOptions,
        io::{self, Write as _},
    };

    use tempfile::tempdir;

    use bitcoin_rs_consensus::primitives::Hash256;

    use super::{
        BLOCK_FILE_MAGIC, BlockFilePosition, FlatFileBlockStore, RECORD_HEADER_LEN_U64,
        write_record,
    };
    use crate::{KvStore as _, MemoryKvStore};

    fn body_index(
        rows: &[(u32, [u8; 32], BlockFilePosition)],
    ) -> Result<MemoryKvStore, crate::StorageError> {
        let index = MemoryKvStore::new();
        for (height, hash, position) in rows {
            index.put(
                crate::pruning::BLOCK_DATA_CF,
                &crate::pruning::block_body_key(*height, Hash256::from_le_bytes(hash)),
                &position.encode(),
            )?;
        }
        Ok(index)
    }

    fn hash(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    struct VectoredTestWriter {
        bytes: Vec<u8>,
        max_write: usize,
        interrupt_once: bool,
    }

    impl io::Write for VectoredTestWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let written = bytes.len().min(self.max_write);
            self.bytes.extend_from_slice(&bytes[..written]);
            Ok(written)
        }

        fn write_vectored(&mut self, slices: &[io::IoSlice<'_>]) -> io::Result<usize> {
            if self.interrupt_once {
                self.interrupt_once = false;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "try again"));
            }
            let requested = slices.iter().map(|slice| slice.len()).sum::<usize>();
            let written = requested.min(self.max_write);
            let mut remaining = written;
            for slice in slices {
                let count = remaining.min(slice.len());
                self.bytes.extend_from_slice(&slice[..count]);
                remaining -= count;
                if remaining == 0 {
                    break;
                }
            }
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_record_handles_short_interrupted_and_zero_writes() -> io::Result<()> {
        let mut writer = VectoredTestWriter {
            bytes: Vec::new(),
            max_write: 1,
            interrupt_once: true,
        };
        write_record(&mut writer, b"header", b"body")?;
        assert_eq!(writer.bytes, b"headerbody");

        let mut writer = VectoredTestWriter {
            bytes: Vec::new(),
            max_write: 0,
            interrupt_once: false,
        };
        let Err(error) = write_record(&mut writer, b"header", b"body") else {
            return Err(io::Error::other("a zero write must fail"));
        };
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
        Ok(())
    }

    #[test]
    fn disk_usage_follows_the_files_through_appends_and_deletion() -> Result<(), crate::StorageError>
    {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open_with_max_file_bytes(data_dir.path(), 132, None)?;
        let blocks_dir = data_dir.path().join(super::BLOCK_FILE_DIRECTORY);
        assert_eq!(store.disk_usage(), 0, "a fresh store occupies nothing");

        let _first = store.persist(None, 1, hash(1), b"first")?;
        let after_first = store.disk_usage();
        assert_eq!(after_first, super::measure_blocks_dir(&blocks_dir)?);
        assert!(after_first > 0, "an appended body occupies bytes");

        let third = store.persist(None, 2, hash(2), b"a longer second body")?;
        let third = store.persist(None, 3, hash(3), b"third").map(|_| third)?;
        assert_eq!(third.file_no, 0, "the fixture must roll over");
        let after_rollover = store.disk_usage();
        assert_eq!(after_rollover, super::measure_blocks_dir(&blocks_dir)?);
        assert!(after_rollover > after_first, "appends add bytes");

        assert!(
            store.delete_file_if_not_current(0)?,
            "the fixture must have a prunable file"
        );
        let after_prune = store.disk_usage();
        assert_eq!(
            after_prune,
            super::measure_blocks_dir(&blocks_dir)?,
            "usage must follow the files after a deletion"
        );
        assert!(
            after_prune < after_rollover,
            "pruning a file must reduce the reported size, which is the whole \
             reason this is not a sum of block lengths"
        );
        Ok(())
    }

    #[test]
    fn retry_recovers_an_append_whose_rollback_failed() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let read_only = std::fs::File::open(store.file_path(0))?;
        let writable = {
            let mut writer = store.writer.lock();
            std::mem::replace(&mut writer.file, read_only)
        };

        let _error = match store.append(1, hash(1), b"fails") {
            Ok(position) => panic!(
                "the read-only file accepted an append at {}:{}",
                position.file_no, position.offset
            ),
            Err(error) => error,
        };
        assert_eq!(
            store.disk_usage(),
            0,
            "a dirty counter must be reconciled against the file"
        );

        {
            let mut writer = store.writer.lock();
            assert_eq!(
                writer.rollback_offset,
                Some(0),
                "the retry must know where the valid prefix ends"
            );
            writer.file = writable;
        }

        let position = store.append(2, hash(2), b"retry")?;
        assert_eq!(position.offset, 0, "the retry must replace the torn frame");
        assert_eq!(
            store.load(position, 2, hash(2))?.as_deref(),
            Some(b"retry".as_slice())
        );
        assert_eq!(
            store.disk_usage(),
            super::measure_blocks_dir(&store.blocks_dir)?
        );
        Ok(())
    }

    #[test]
    fn disk_usage_counts_only_block_files() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let blocks_dir = data_dir.path().join(super::BLOCK_FILE_DIRECTORY);
        let expected = {
            let store = FlatFileBlockStore::open_with_max_file_bytes(data_dir.path(), 132, None)?;
            let _ = store.persist(None, 1, hash(1), b"first")?;
            store.disk_usage()
        };

        std::fs::write(blocks_dir.join("blk00000.dat.bak"), vec![9_u8; 8_192])?;
        std::fs::write(blocks_dir.join("notes.txt"), vec![9_u8; 8_192])?;

        assert_eq!(
            super::measure_blocks_dir(&blocks_dir)?,
            expected,
            "the walk must ignore files that are not block files"
        );
        let reopened = FlatFileBlockStore::open_with_max_file_bytes(data_dir.path(), 132, None)?;
        assert_eq!(
            reopened.disk_usage(),
            expected,
            "a stray file must not be seeded into the usage figure"
        );
        Ok(())
    }

    #[test]
    fn disk_usage_is_seeded_from_an_existing_directory() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let expected = {
            let store = FlatFileBlockStore::open_with_max_file_bytes(data_dir.path(), 132, None)?;
            let _ = store.persist(None, 1, hash(1), b"first")?;
            let _ = store.persist(None, 2, hash(2), b"second")?;
            store.disk_usage()
        };
        assert!(expected > 0, "the fixture must write something");

        let reopened = FlatFileBlockStore::open_with_max_file_bytes(data_dir.path(), 132, None)?;
        assert_eq!(
            reopened.disk_usage(),
            expected,
            "a reopened store must account for the files already there"
        );
        Ok(())
    }

    #[test]
    fn round_trips_and_rolls_over_without_large_allocations() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open_with_max_file_bytes(data_dir.path(), 132, None)?;
        let first = store.persist(None, 1, hash(1), b"first")?;
        let second = store.persist(None, 2, hash(2), b"a longer second body")?;
        let third = store.persist(None, 3, hash(3), b"third")?;

        assert_eq!(first.file_no, 0);
        assert_eq!(second.file_no, 0);
        assert_eq!(third.file_no, 1);
        assert_eq!(store.load(first, 1, hash(1))?, Some(b"first".to_vec()));
        assert_eq!(
            store.load(second, 2, hash(2))?,
            Some(b"a longer second body".to_vec())
        );
        assert_eq!(store.load(third, 3, hash(3))?, Some(b"third".to_vec()));
        assert_eq!(
            store.reader().load_prefix(second, 2, hash(2), 4)?,
            Some(b"a lo".to_vec())
        );
        Ok(())
    }

    #[test]
    fn complete_frame_above_the_consensus_limit_round_trips() -> Result<(), crate::StorageError> {
        let limit = usize::try_from(bitcoin_rs_consensus::MAX_BLOCK_SERIALIZED_SIZE)
            .map_err(|_| crate::StorageError::InvalidOperation("test limit exceeds usize"))?;
        let body: Vec<u8> = (0..=255_u8).cycle().take(limit + 1).collect();
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let position = store.append(21, hash(21), &body)?;
        let file = store.file_path(position.file_no);
        let appended = std::fs::metadata(&file)?.len();
        let tail = u32::try_from(limit - 3)
            .map_err(|_| crate::StorageError::InvalidOperation("test range exceeds u32"))?;

        assert_eq!(
            store.load(position, 21, hash(21))?.as_deref(),
            Some(body.as_slice())
        );
        let ranged = store.load_range(position, 21, hash(21), tail, 4)?;
        assert_eq!(ranged.as_deref(), Some(&body[limit - 3..]));
        let mut reader = store.reader();
        let frame = reader.load_frame_bytes(position, 21, hash(21), 0, None)?;
        assert_eq!(frame.as_deref(), Some(body.as_slice()));
        assert_eq!(
            store.persist(Some(position), 21, hash(21), &body)?,
            position,
            "a complete matching frame must be reused, not appended again"
        );
        assert_eq!(
            std::fs::metadata(file)?.len(),
            appended,
            "an idempotent persist must not grow the block file"
        );
        Ok(())
    }

    #[test]
    fn load_range_agrees_with_slicing_the_whole_body() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let body: Vec<u8> = (0..=255_u8).cycle().take(1_000).collect();
        let position = store.persist(None, 9, hash(9), &body)?;

        for offset in (0_u32..1_000).step_by(37) {
            for len in [0_u32, 1, 2, 33, 256, 999] {
                let Some(end) = offset.checked_add(len) else {
                    continue;
                };
                let ranged = store.load_range(position, 9, hash(9), offset, len)?;
                if end > 1_000 {
                    assert_eq!(
                        ranged, None,
                        "a range past the body end must not be served short"
                    );
                    continue;
                }
                let start = usize::try_from(offset).unwrap_or_default();
                let stop = usize::try_from(end).unwrap_or_default();
                assert_eq!(
                    ranged.as_deref(),
                    Some(&body[start..stop]),
                    "load_range({offset}, {len}) diverged from slicing load()"
                );
            }
        }
        Ok(())
    }

    fn noise(len: usize) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[7]
            })
            .collect()
    }

    #[test]
    fn load_range_agrees_with_slicing_a_body_of_several_chunks() -> Result<(), crate::StorageError>
    {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let mut body = vec![7_u8; 100_000];
        body.extend(noise(100_000));
        let position = store.persist(None, 9, hash(9), &body)?;

        assert_eq!(
            store.load(position, 9, hash(9))?.as_deref(),
            Some(&body[..])
        );
        for (offset, len) in [
            (0_u32, 65_536_u32),
            (65_535, 2),
            (65_536, 1),
            (60_000, 80_000),
            (131_071, 68_929),
            (199_999, 1),
            (200_000, 0),
        ] {
            let start = usize::try_from(offset).unwrap_or_default();
            let stop = start + usize::try_from(len).unwrap_or_default();
            assert_eq!(
                store
                    .load_range(position, 9, hash(9), offset, len)?
                    .as_deref(),
                Some(&body[start..stop]),
                "load_range({offset}, {len}) diverged from slicing the body"
            );
        }
        assert_eq!(store.load_range(position, 9, hash(9), 199_999, 2)?, None);
        Ok(())
    }

    #[test]
    fn a_repetitive_body_occupies_less_than_half_its_length() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let body = vec![0x51_u8; 300_000];
        let position = store.append(1, hash(1), &body)?;

        assert!(store.disk_usage() * 2 < 300_000);
        assert_eq!(store.load(position, 1, hash(1))?, Some(body));
        Ok(())
    }

    #[test]
    fn an_incompressible_body_is_stored_raw_behind_its_chunk_table()
    -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let body = noise(70_000);
        let position = store.append(1, hash(1), &body)?;

        assert_eq!(store.disk_usage(), 48 + 2 * 4 + 70_000);
        assert_eq!(store.load(position, 1, hash(1))?, Some(body));
        Ok(())
    }

    #[test]
    fn a_chunk_below_one_kibibyte_is_stored_raw() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let body = vec![0x51_u8; 1023];
        let position = store.append(1, hash(1), &body)?;

        assert_eq!(store.disk_usage(), 48 + 4 + 1023);
        assert_eq!(store.load(position, 1, hash(1))?, Some(body));
        Ok(())
    }

    #[test]
    fn a_damaged_chunk_is_a_corrupt_frame_and_never_foreign_bytes()
    -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let position = store.append(1, hash(1), &vec![0x51_u8; 100_000])?;
        let path = store.file_path(position.file_no);
        let mut damaged = std::fs::read(&path)?;
        let first_chunk = 48 + 2 * 4;
        for byte in &mut damaged[first_chunk..first_chunk + 4] {
            *byte ^= 0xff;
        }
        std::fs::write(&path, &damaged)?;

        assert_eq!(store.load(position, 1, hash(1))?, None);
        assert!(matches!(
            store
                .reader()
                .load_frame_bytes(position, 1, hash(1), 0, None),
            Err(crate::StorageError::CorruptBlockFrame(_))
        ));
        Ok(())
    }

    #[test]
    fn load_range_refuses_a_frame_that_is_not_the_requested_block()
    -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let position = store.persist(None, 11, hash(11), b"the original body")?;

        assert_eq!(store.load_range(position, 12, hash(11), 0, 4)?, None);
        assert_eq!(store.load_range(position, 11, hash(12), 0, 4)?, None);
        assert_eq!(
            store.load_range(position, 11, hash(11), 0, 4)?,
            Some(b"the ".to_vec())
        );
        Ok(())
    }

    #[test]
    fn load_range_rejects_out_of_bounds_and_overflowing_ranges() -> Result<(), crate::StorageError>
    {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let position = store.persist(None, 5, hash(5), b"0123456789")?;

        assert_eq!(store.load_range(position, 5, hash(5), 10, 1)?, None);
        assert_eq!(store.load_range(position, 5, hash(5), 11, 0)?, None);
        assert_eq!(store.load_range(position, 5, hash(5), 0, 11)?, None);
        assert_eq!(store.load_range(position, 5, hash(5), u32::MAX, 1)?, None);
        assert_eq!(
            store.load_range(position, 5, hash(5), 10, 0)?,
            Some(Vec::new())
        );
        assert_eq!(
            store.load_range(position, 5, hash(5), 9, 1)?,
            Some(b"9".to_vec())
        );
        Ok(())
    }

    #[test]
    fn reader_matches_one_shot_across_order_and_rollover() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open_with_max_file_bytes(data_dir.path(), 132, None)?;
        let first = store.persist(None, 1, hash(1), b"first")?;
        let second = store.persist(None, 2, hash(2), b"a longer second body")?;
        let third = store.persist(None, 3, hash(3), b"third")?;
        let mut reader = store.reader();

        assert_eq!(reader.load(first, 1, hash(1))?, Some(b"first".to_vec()));
        assert_eq!(
            reader.load(second, 2, hash(2))?,
            Some(b"a longer second body".to_vec())
        );
        assert_eq!(reader.load(third, 3, hash(3))?, Some(b"third".to_vec()));
        assert_eq!(
            reader.load(second, 2, hash(2))?,
            store.load(second, 2, hash(2))?
        );
        assert_eq!(
            reader.load_prefix(second, 2, hash(2), 4)?,
            Some(b"a lo".to_vec())
        );
        assert_eq!(reader.load(first, 2, hash(1))?, None);
        assert_eq!(reader.load(first, 1, hash(1))?, Some(b"first".to_vec()));
        Ok(())
    }

    #[test]
    fn reader_observes_a_later_append_to_the_open_file() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let first = store.append(1, hash(1), b"first")?;
        let mut reader = store.reader();
        assert_eq!(reader.load(first, 1, hash(1))?, Some(b"first".to_vec()));

        let second = store.append(2, hash(2), b"second")?;
        assert_eq!(reader.load(second, 2, hash(2))?, Some(b"second".to_vec()));
        Ok(())
    }

    #[test]
    fn reader_and_one_shot_reject_a_short_record() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let position = store.append(11, hash(1), b"expected")?;
        let path = store.file_path(position.file_no);
        let record_end = std::fs::metadata(&path)?.len();
        OpenOptions::new()
            .write(true)
            .open(path)?
            .set_len(record_end - 1)?;

        assert_eq!(store.load(position, 11, hash(1))?, None);
        assert_eq!(store.reader().load(position, 11, hash(1))?, None);
        Ok(())
    }

    // RCV-03
    #[test]
    fn reorg_hashes_at_one_height_remain_independent() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let original = store.persist(None, 42, hash(1), b"original branch")?;
        let replacement = store.persist(None, 42, hash(2), b"replacement branch")?;

        assert_eq!(
            store.load(original, 42, hash(1))?,
            Some(b"original branch".to_vec())
        );
        assert_eq!(
            store.load(replacement, 42, hash(2))?,
            Some(b"replacement branch".to_vec())
        );
        Ok(())
    }

    // RCV-03, RCV-04
    #[test]
    fn recovery_discards_a_torn_tail_before_the_next_append() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let position = {
            let store = FlatFileBlockStore::open(data_dir.path())?;
            store.append(7, hash(7), b"complete")?
        };
        let path = data_dir.path().join("blocks/blk00000.dat");
        let complete_end = std::fs::metadata(&path)?.len();
        let mut file = OpenOptions::new().append(true).open(&path)?;
        file.write_all(&BLOCK_FILE_MAGIC[..2])?;
        file.flush()?;

        let reopened = FlatFileBlockStore::open(data_dir.path())?;
        assert_eq!(
            reopened.load(position, 7, hash(7))?,
            Some(b"complete".to_vec())
        );
        let replacement = reopened.append(8, hash(8), b"replacement")?;
        assert_eq!(replacement.offset, complete_end);
        assert_eq!(
            std::fs::metadata(path)?.len(),
            complete_end
                + RECORD_HEADER_LEN_U64
                + super::CHUNK_ENTRY_LEN
                + u64::from(replacement.len)
        );
        Ok(())
    }

    // RCV-03
    #[test]
    fn committed_extent_refuses_corruption_without_changing_any_file()
    -> Result<(), crate::StorageError> {
        for damage in ["magic", "stored length", "chunk table"] {
            for newer_orphan in [false, true] {
                let dir = tempdir()?;
                let store = FlatFileBlockStore::open(dir.path())?;
                store.append(1, hash(1), b"first")?;
                let middle = store.append(2, hash(2), b"middle")?;
                store.append(3, hash(3), b"last")?;
                let extent = crate::BodyExtent {
                    file_no: store.current_file_number(),
                    offset: store.append_offset(),
                };
                let path = store.file_path(extent.file_no);
                drop(store);
                let mut damaged = std::fs::read(&path)?;
                let offset = usize::try_from(middle.offset).map_err(|_| {
                    crate::StorageError::InvalidOperation("test offset exceeds usize")
                })?;
                match damage {
                    "magic" => damaged[offset] ^= 0xff,
                    "stored length" => damaged
                        [offset + super::STORED_LEN_OFFSET..offset + super::RECORD_HEADER_LEN]
                        .copy_from_slice(&u32::MAX.to_le_bytes()),
                    _ => damaged[offset + super::RECORD_HEADER_LEN + 3] ^= 0x80,
                }
                std::fs::write(&path, &damaged)?;
                let orphan = dir.path().join("blocks/blk00001.dat");
                if newer_orphan {
                    std::fs::write(&orphan, b"BR")?;
                }
                assert!(matches!(
                    FlatFileBlockStore::open_with_committed_extent(
                        dir.path(),
                        extent,
                        &body_index(&[])?
                    ),
                    Err(crate::StorageError::IncompatibleData(_))
                ));
                assert_eq!(std::fs::read(path)?, damaged);
                if newer_orphan {
                    assert_eq!(std::fs::read(orphan)?, b"BR");
                }
            }
        }
        Ok(())
    }

    // RCV-03
    #[test]
    fn committed_extent_refuses_a_damaged_compressed_chunk() -> Result<(), crate::StorageError> {
        let dir = tempdir()?;
        let body = vec![0x51_u8; 70_000];
        let store = FlatFileBlockStore::open(dir.path())?;
        let position = store.append(1, hash(1), &body)?;
        let extent = crate::BodyExtent {
            file_no: store.current_file_number(),
            offset: store.append_offset(),
        };
        let path = store.file_path(extent.file_no);
        drop(store);
        let chunks =
            body.len()
                .div_ceil(usize::try_from(super::CHUNK_BYTES).map_err(|_| {
                    crate::StorageError::InvalidOperation("test chunk size exceeds usize")
                })?);
        let table_at = usize::try_from(position.offset)
            .map_err(|_| crate::StorageError::InvalidOperation("test offset exceeds usize"))?
            + super::RECORD_HEADER_LEN;
        let admitted = std::fs::read(&path)?;
        let first_entry = u32::from_le_bytes(
            admitted[table_at..table_at + size_of::<u32>()]
                .try_into()
                .map_err(|_| {
                    crate::StorageError::InvalidOperation("test table entry exceeds usize")
                })?,
        );
        assert_eq!(first_entry & super::RAW_CHUNK_FLAG, 0);
        let index = body_index(&[(1, hash(1), position)])?;
        FlatFileBlockStore::open_with_committed_extent(dir.path(), extent, &index)?;
        let mut damaged = admitted.clone();
        damaged[table_at + chunks * size_of::<u32>()] = 0;
        std::fs::write(&path, &damaged)?;
        assert!(matches!(
            FlatFileBlockStore::open_with_committed_extent(dir.path(), extent, &index),
            Err(crate::StorageError::IncompatibleData(_))
        ));
        assert_eq!(std::fs::read(path)?, damaged);
        Ok(())
    }

    // RCV-03
    #[test]
    fn complete_orphan_frames_after_a_damaged_payload_survive_restart()
    -> Result<(), crate::StorageError> {
        let dir = tempdir()?;
        let body = vec![0x51_u8; 70_000];
        let store = FlatFileBlockStore::open(dir.path())?;
        let committed = store.append(1, hash(1), b"committed")?;
        let extent = crate::BodyExtent {
            file_no: store.current_file_number(),
            offset: store.append_offset(),
        };
        let damaged = store.append(2, hash(2), &body)?;
        let intact = store.append(3, hash(3), b"intact")?;
        let path = store.file_path(extent.file_no);
        let admitted = std::fs::read(&path)?;
        drop(store);
        let chunks =
            body.len()
                .div_ceil(usize::try_from(super::CHUNK_BYTES).map_err(|_| {
                    crate::StorageError::InvalidOperation("test chunk size exceeds usize")
                })?);
        let table_at = usize::try_from(damaged.offset)
            .map_err(|_| crate::StorageError::InvalidOperation("test offset exceeds usize"))?
            + super::RECORD_HEADER_LEN;
        let mut corrupted = admitted.clone();
        corrupted[table_at + chunks * size_of::<u32>()] = 0;
        std::fs::write(&path, &corrupted)?;

        let reopened =
            FlatFileBlockStore::open_with_committed_extent(dir.path(), extent, &body_index(&[])?)?;
        assert_eq!(
            std::fs::read(&path)?,
            corrupted,
            "a complete orphan frame must survive restart"
        );
        assert_eq!(
            reopened.load(committed, 1, hash(1))?,
            Some(b"committed".to_vec())
        );
        assert_eq!(
            reopened.load(damaged, 2, hash(2))?,
            None,
            "a payload that does not decode is never served"
        );
        assert_eq!(reopened.load(intact, 3, hash(3))?, Some(b"intact".to_vec()));
        assert_eq!(
            reopened.append_cursor(),
            crate::BodyExtent {
                file_no: extent.file_no,
                offset: u64::try_from(corrupted.len()).map_err(|_| {
                    crate::StorageError::InvalidOperation("test file length exceeds u64")
                })?,
            },
            "the append cursor must follow every complete frame"
        );
        Ok(())
    }

    // RCV-03
    #[test]
    fn a_damaged_orphan_swept_into_a_later_extent_still_opens() -> Result<(), crate::StorageError> {
        let dir = tempdir()?;
        let body = vec![0x51_u8; 70_000];
        let store = FlatFileBlockStore::open(dir.path())?;
        let committed = store.append(1, hash(1), b"committed")?;
        let extent = crate::BodyExtent {
            file_no: store.current_file_number(),
            offset: store.append_offset(),
        };
        let damaged = store.append(2, hash(2), &body)?;
        let path = store.file_path(extent.file_no);
        drop(store);
        let chunks =
            body.len()
                .div_ceil(usize::try_from(super::CHUNK_BYTES).map_err(|_| {
                    crate::StorageError::InvalidOperation("test chunk size exceeds usize")
                })?);
        let table_at = usize::try_from(damaged.offset)
            .map_err(|_| crate::StorageError::InvalidOperation("test offset exceeds usize"))?
            + super::RECORD_HEADER_LEN;
        let mut corrupted = std::fs::read(&path)?;
        corrupted[table_at + chunks * size_of::<u32>()] = 0;
        std::fs::write(&path, &corrupted)?;

        let index = body_index(&[(1, hash(1), committed)])?;
        let reopened = FlatFileBlockStore::open_with_committed_extent(dir.path(), extent, &index)?;
        let replacement = reopened.persist(Some(damaged), 2, hash(2), &body)?;
        assert_ne!(
            replacement.offset, damaged.offset,
            "the damaged orphan must not stand in for a fresh record"
        );
        let later = reopened.append_cursor();
        assert!(
            later.offset > damaged.offset,
            "the later extent must sweep past the damaged orphan"
        );
        drop(reopened);

        let later_index = body_index(&[(1, hash(1), committed), (2, hash(2), replacement)])?;
        let reopened =
            FlatFileBlockStore::open_with_committed_extent(dir.path(), later, &later_index)?;
        assert_eq!(
            reopened.load(replacement, 2, hash(2))?,
            Some(body),
            "the committed replacement must still decode"
        );
        assert_eq!(
            reopened.load(committed, 1, hash(1))?,
            Some(b"committed".to_vec())
        );
        Ok(())
    }

    // RCV-03
    #[test]
    fn a_compressed_chunk_rejects_a_payload_change_that_would_alter_it()
    -> Result<(), crate::StorageError> {
        let dir = tempdir()?;
        let body = vec![0x51_u8; 70_000];
        let store = FlatFileBlockStore::open(dir.path())?;
        let position = store.append(1, hash(1), &body)?;
        let path = store.file_path(position.file_no);
        drop(store);
        let record = std::fs::read(&path)?;
        let chunk_bytes = usize::try_from(super::CHUNK_BYTES)
            .map_err(|_| crate::StorageError::InvalidOperation("test chunk size exceeds usize"))?;
        let table_at = usize::try_from(position.offset)
            .map_err(|_| crate::StorageError::InvalidOperation("test offset exceeds usize"))?
            + super::RECORD_HEADER_LEN;
        let table_len = body.len().div_ceil(chunk_bytes) * size_of::<u32>();
        let mut stored_at = table_at + table_len;
        let mut plain_at = 0;
        for entry in record[table_at..stored_at].as_chunks::<4>().0 {
            let entry = u32::from_le_bytes(*entry);
            assert_eq!(
                entry & super::RAW_CHUNK_FLAG,
                0,
                "the fixture must compress every chunk"
            );
            let stored_len = usize::try_from(entry & !super::RAW_CHUNK_FLAG).map_err(|_| {
                crate::StorageError::InvalidOperation("test chunk length exceeds usize")
            })?;
            let plain_len = chunk_bytes.min(body.len() - plain_at);
            let stored = &record[stored_at..stored_at + stored_len];
            let plain = &body[plain_at..plain_at + plain_len];
            for index in 0..stored.len() {
                for bit in [1_u8, 2, 4, 8, 16, 32, 64, 128] {
                    let mut changed = stored.to_vec();
                    changed[index] ^= bit;
                    if let Ok(decoded) = zstd::bulk::decompress(&changed, plain_len) {
                        assert_eq!(
                            decoded, plain,
                            "stored chunk byte {index} bit {bit:#04x} decoded to other bytes"
                        );
                    }
                }
            }
            stored_at += stored_len;
            plain_at += plain_len;
        }
        Ok(())
    }

    #[test]
    fn missing_or_short_committed_file_is_not_recreated_or_repaired()
    -> Result<(), crate::StorageError> {
        for missing in [false, true] {
            let dir = tempdir()?;
            let store = FlatFileBlockStore::open(dir.path())?;
            store.append(1, hash(1), b"committed")?;
            let extent = crate::BodyExtent {
                file_no: store.current_file_number(),
                offset: store.append_offset(),
            };
            let path = store.file_path(extent.file_no);
            drop(store);
            if missing {
                std::fs::remove_file(&path)?;
            } else {
                std::fs::write(&path, b"BR")?;
            }
            assert!(matches!(
                FlatFileBlockStore::open_with_committed_extent(
                    dir.path(),
                    extent,
                    &body_index(&[])?
                ),
                Err(crate::StorageError::IncompatibleData(_))
            ));
            if missing {
                assert!(!path.exists());
            } else {
                assert_eq!(std::fs::read(path)?, b"BR");
            }
        }
        Ok(())
    }

    #[test]
    fn admitted_extent_preserves_bodies_and_recovers_only_the_orphan_tail()
    -> Result<(), crate::StorageError> {
        for newer_orphan in [false, true] {
            let dir = tempdir()?;
            let store = FlatFileBlockStore::open(dir.path())?;
            let committed = store.append(1, hash(1), b"committed")?;
            let extent = crate::BodyExtent {
                file_no: store.current_file_number(),
                offset: store.append_offset(),
            };
            let committed_path = store.file_path(extent.file_no);
            let committed_bytes = std::fs::read(&committed_path)?;
            drop(store);
            let tail_path = if newer_orphan {
                dir.path().join("blocks/blk00001.dat")
            } else {
                committed_path.clone()
            };
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&tail_path)?
                .write_all(b"BR")?;
            let reopened = FlatFileBlockStore::open_with_committed_extent(
                dir.path(),
                extent,
                &body_index(&[])?,
            )?;
            assert_eq!(std::fs::read(committed_path)?, committed_bytes);
            assert_eq!(
                reopened.load(committed, 1, hash(1))?,
                Some(b"committed".to_vec())
            );
            assert_eq!(reopened.disk_usage(), extent.offset);
            let next = reopened.append(2, hash(2), b"next")?;
            assert_eq!(next.offset, if newer_orphan { 0 } else { extent.offset });
            assert_eq!(reopened.load(next, 2, hash(2))?, Some(b"next".to_vec()));
        }
        Ok(())
    }

    #[test]
    fn committed_extent_allows_pruned_older_file_gaps() -> Result<(), crate::StorageError> {
        let dir = tempdir()?;
        let store = FlatFileBlockStore::open_with_max_file_bytes(dir.path(), 60, None)?;
        let old = store.append(1, hash(1), b"older")?;
        let retained = store.append(2, hash(2), b"retained")?;
        assert!(retained.file_no > old.file_no);
        let extent = crate::BodyExtent {
            file_no: store.current_file_number(),
            offset: store.append_offset(),
        };
        assert!(store.delete_file_if_not_current(old.file_no)?);
        drop(store);
        let reopened =
            FlatFileBlockStore::open_with_committed_extent(dir.path(), extent, &body_index(&[])?)?;
        assert_eq!(
            reopened.load(retained, 2, hash(2))?,
            Some(b"retained".to_vec())
        );
        Ok(())
    }

    #[test]
    fn wrong_target_returns_none_instead_of_foreign_bytes() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let position = store.append(11, hash(1), b"expected")?;

        assert_eq!(store.load(position, 12, hash(1))?, None);
        assert_eq!(store.load(position, 11, hash(2))?, None);
        Ok(())
    }

    #[test]
    fn overflowing_position_returns_none() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let _ = store.append(11, hash(1), b"expected")?;

        assert_eq!(
            store.load(
                BlockFilePosition {
                    file_no: 0,
                    offset: u64::MAX,
                    len: 1,
                },
                11,
                hash(1),
            )?,
            None
        );
        Ok(())
    }

    #[test]
    fn persist_reuses_only_a_matching_existing_position() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let position = store.append(11, hash(1), b"expected")?;
        let before = std::fs::metadata(store.file_path(position.file_no))?.len();

        assert_eq!(
            store.persist(Some(position), 11, hash(1), b"expected")?,
            position
        );
        assert_eq!(
            std::fs::metadata(store.file_path(position.file_no))?.len(),
            before
        );

        let corrected = store.persist(Some(position), 11, hash(1), b"replaced")?;
        assert_ne!(corrected, position);
        assert_eq!(
            store.load(corrected, 11, hash(1))?.as_deref(),
            Some(b"replaced".as_slice())
        );

        let replacement = store.persist(Some(position), 11, hash(2), b"expected")?;
        assert_ne!(replacement, position);
        assert!(std::fs::metadata(store.file_path(position.file_no))?.len() > before);
        assert_eq!(
            store.load(replacement, 11, hash(2))?.as_deref(),
            Some(b"expected".as_slice())
        );
        Ok(())
    }

    #[test]
    fn reader_recovers_cursor_after_mismatch_error() -> Result<(), crate::StorageError> {
        let data_dir = tempdir()?;
        let store = FlatFileBlockStore::open(data_dir.path())?;
        let pos1 = store.append(1, hash(1), b"")?;
        let pos2 = store.append(2, hash(2), b"body_two")?;
        assert_eq!(pos2.offset, pos1.offset + RECORD_HEADER_LEN_U64);

        let mut reader = store.reader();
        assert_eq!(reader.load(pos1, 1, hash(1))?.as_deref(), Some(&[][..]));
        assert_eq!(reader.load(pos1, 1, hash(99))?, None);
        let Some(state) = reader.state.as_ref() else {
            panic!("reader opened the block file");
        };
        assert_eq!(state.cursor, None);
        assert_eq!(
            reader.load(pos2, 2, hash(2))?.as_deref(),
            Some(b"body_two".as_slice())
        );
        assert_eq!(reader.load(pos2, 2, hash(99))?, None);
        let Some(state) = reader.state.as_ref() else {
            panic!("reader opened the block file");
        };
        assert_eq!(state.cursor, None);
        assert_eq!(
            reader.load(pos2, 2, hash(2))?.as_deref(),
            Some(b"body_two".as_slice())
        );
        Ok(())
    }

    #[test]
    fn torn_tail_recovery_is_visible_to_operator_filter() -> Result<(), crate::StorageError> {
        use parking_lot::Mutex;
        use std::sync::Arc;

        #[derive(Debug, Default, PartialEq, Eq)]
        struct RecoveryFields {
            file_no: Option<u64>,
            recovered_offset: Option<u64>,
            file_len: Option<u64>,
        }

        impl tracing::field::Visit for RecoveryFields {
            fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                match field.name() {
                    "file_no" => self.file_no = Some(value),
                    "recovered_offset" => self.recovered_offset = Some(value),
                    "file_len" => self.file_len = Some(value),
                    _ => {}
                }
            }

            fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
        }

        #[derive(Clone, Default)]
        struct OperatorFilter(Arc<Mutex<RecoveryFields>>);

        impl tracing::Subscriber for OperatorFilter {
            fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
                *metadata.level() <= tracing::Level::INFO
                    && metadata.target() == "bitcoin_rs_storage::block_file"
            }

            fn new_span(&self, _attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }

            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }

            fn event(&self, event: &tracing::Event<'_>) {
                if self.enabled(event.metadata()) {
                    event.record(&mut *self.0.lock());
                }
            }

            fn enter(&self, _span: &tracing::span::Id) {}

            fn exit(&self, _span: &tracing::span::Id) {}
        }

        fn torn_tail_dir() -> Result<(tempfile::TempDir, u64), crate::StorageError> {
            let data_dir = tempdir()?;
            FlatFileBlockStore::open(data_dir.path())?.append(7, hash(7), b"complete")?;
            let mut file = OpenOptions::new()
                .append(true)
                .open(data_dir.path().join("blocks/blk00000.dat"))?;
            let complete_len = file.metadata()?.len();
            file.write_all(&BLOCK_FILE_MAGIC[..2])?;
            file.flush()?;
            Ok((data_dir, complete_len))
        }

        let (other_dir, _) = torn_tail_dir()?;
        let (data_dir, complete_len) = torn_tail_dir()?;
        let seen = OperatorFilter::default();
        let dispatch = tracing::Dispatch::new(seen.clone());
        let quiet_dispatch = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tracing::dispatcher::with_default(&quiet_dispatch, || {
                        FlatFileBlockStore::open(other_dir.path())
                    })
                })
                .join()
        })
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
        assert_eq!(*seen.0.lock(), RecoveryFields::default());

        tracing::dispatcher::with_default(&dispatch, || FlatFileBlockStore::open(data_dir.path()))?;
        assert_eq!(
            *seen.0.lock(),
            RecoveryFields {
                file_no: Some(0),
                recovered_offset: Some(complete_len),
                file_len: Some(complete_len + 2),
            }
        );
        Ok(())
    }
}
