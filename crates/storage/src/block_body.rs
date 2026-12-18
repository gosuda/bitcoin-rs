use crate::durable_head::BodyExtent;
use bitcoin_rs_consensus::primitives::{BlockBodyMetadata, Hash256, varint};

use crate::block_file::{FlatFileBlockReader, stage_block_file_max_height};
use crate::{
    BlockFilePosition, FlatFileBlockStore, KvSnapshot, KvStore, StorageError,
    block_file_max_height_key,
};

use std::sync::Arc;

const SERIALIZED_BLOCK_METADATA_PREFIX_LEN: usize =
    bitcoin_rs_consensus::primitives::Header::LEN + 9;

fn decode_block_tx_count(bytes: &[u8]) -> Option<usize> {
    let cursor = bytes.get(bitcoin_rs_consensus::primitives::Header::LEN..)?;
    let (count, _) = varint::decode(cursor).ok()?;
    usize::try_from(count).ok()
}

pub trait BlockBodyReader {
    fn prefetch_positions(
        &mut self,
        requests: &[(u32, bitcoin_rs_consensus::primitives::Hash256)],
    ) -> Result<(), StorageError> {
        let _ = requests;
        Ok(())
    }

    /// Prefetches positions with each locator read capped at one encoded position.
    ///
    /// Bounded replay calls this in place of [`Self::prefetch_positions`]; it never
    /// falls back to an unbounded locator read. The default skips the prefetch. That
    /// is safe only because each later bounded body read resolves its position with
    /// a bounded read.
    fn prefetch_positions_bounded(
        &mut self,
        requests: &[(u32, bitcoin_rs_consensus::primitives::Hash256)],
    ) -> Result<(), StorageError> {
        let _ = requests;
        Ok(())
    }

    fn load_block_body(
        &mut self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<Vec<u8>>, StorageError>;

    fn load_block_body_bounded(
        &mut self,
        _height: u32,
        _hash: Hash256,
        _max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        Err(crate::BoundedReadError::Unsupported)
    }
}

struct DirectBlockBodyReader<'a, S: BlockBodyStore + ?Sized> {
    store: &'a S,
}

impl<S: BlockBodyStore + ?Sized> BlockBodyReader for DirectBlockBodyReader<'_, S> {
    fn load_block_body(
        &mut self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.store.load_block_body(height, hash)
    }

    fn load_block_body_bounded(
        &mut self,
        height: u32,
        hash: Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        self.store.load_block_body_bounded(height, hash, max_bytes)
    }
}

pub trait BlockBodyStore: Send + Sync {
    fn load_staged_body(
        &self,
        height: u32,
        hash: Hash256,
        _position: Option<BlockFilePosition>,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.load_block_body(height, hash)
    }
    fn stage_block_body(
        &self,
        _height: u32,
        _hash: Hash256,
        _body: &[u8],
    ) -> Result<Option<BlockFilePosition>, StorageError> {
        Err(StorageError::InvalidOperation(
            "isolated body staging is unsupported",
        ))
    }
    fn persist_block_body(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
        body: &[u8],
    ) -> Result<(), StorageError>;

    fn persist_block_body_value(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
        body: bytes::Bytes,
    ) -> Result<(), StorageError> {
        self.persist_block_body(height, hash, &body)
    }

    fn load_block_body(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<Vec<u8>>, StorageError>;

    /// Reads for integrity verification.
    ///
    /// Backends with framed bodies preserve malformed or truncated referenced frames as
    /// `StorageError::CorruptBlockFrame`. Missing locators/files remain `None`;
    /// ordinary read failures remain errors.
    fn load_block_body_for_verification(
        &self,
        height: u32,
        hash: Hash256,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.load_block_body(height, hash)
    }
    fn load_block_body_for_verification_bounded(
        &self,
        height: u32,
        hash: Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        self.load_block_body_bounded(height, hash, max_bytes)
    }
    fn load_block_body_bounded(
        &self,
        _height: u32,
        _hash: Hash256,
        _max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        Err(crate::BoundedReadError::Unsupported)
    }

    fn reader(&self) -> Result<Box<dyn BlockBodyReader + '_>, StorageError> {
        Ok(Box::new(DirectBlockBodyReader { store: self }))
    }

    fn undo_record(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let _ = (height, hash);
        Ok(None)
    }

    fn undo_record_bounded(
        &self,
        _height: u32,
        _hash: Hash256,
        _max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        Err(crate::BoundedReadError::Unsupported)
    }

    fn load_block_body_range(
        &self,
        _height: u32,
        _hash: bitcoin_rs_consensus::primitives::Hash256,
        _offset: u32,
        _len: u32,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(None)
    }

    /// Reads at most `len` body bytes without copying an unbounded locator or body.
    fn load_block_body_range_bounded(
        &self,
        _height: u32,
        _hash: Hash256,
        _offset: u32,
        _len: u32,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        Err(crate::BoundedReadError::Unsupported)
    }

    fn block_body_metadata(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<BlockBodyMetadata>, StorageError> {
        let Some(body) = self.load_block_body(height, hash)? else {
            return Ok(None);
        };
        let Some(tx_count) = decode_block_tx_count(&body) else {
            return Ok(None);
        };
        Ok(Some(BlockBodyMetadata {
            body_size: body.len(),
            tx_count,
        }))
    }

    /// Reads metadata from a bounded prefix without materializing the complete body.
    fn block_body_metadata_bounded(
        &self,
        _height: u32,
        _hash: Hash256,
    ) -> Result<Option<BlockBodyMetadata>, crate::BoundedReadError> {
        Err(crate::BoundedReadError::Unsupported)
    }

    fn append_cursor(&self) -> Option<BodyExtent> {
        None
    }

    fn block_position(
        &self,
        _height: u32,
        _hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<crate::block_file::BlockFilePosition>, StorageError> {
        Ok(None)
    }

    fn disk_usage(&self) -> Option<u64> {
        None
    }

    fn sync(&self) -> Result<(), StorageError>;

    fn sync_extent(&self) -> Result<Option<BodyExtent>, StorageError> {
        let cursor = self.append_cursor();
        self.sync()?;
        Ok(cursor)
    }

    fn flush_index(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

pub struct IndexedBlockBodyStore<S: KvStore> {
    index: Arc<S>,
    files: Arc<FlatFileBlockStore>,
    persist_lock: parking_lot::Mutex<()>,
}
type PrefetchedPositions = hashbrown::HashMap<(u32, Hash256), Option<BlockFilePosition>>;

enum PositionLookup {
    Direct,
    Prefetched { entries: PrefetchedPositions },
    PrefetchedBounded { entries: PrefetchedPositions },
}

fn decode_body_position(
    height: u32,
    encoded: Option<&[u8]>,
) -> Result<Option<BlockFilePosition>, StorageError> {
    encoded
        .map(|bytes| {
            BlockFilePosition::decode(bytes).ok_or_else(|| {
                StorageError::IncompatibleData(format!(
                    "block-body index row for height {height} is not a 16-byte flat-file position"
                ))
            })
        })
        .transpose()
}

fn locator_read_error(error: crate::BoundedReadError) -> StorageError {
    match error {
        error @ crate::BoundedReadError::Limit { .. } => {
            StorageError::IncompatibleData(error.to_string())
        }
        error => StorageError::backend(error.to_string()),
    }
}

pub(crate) fn indexed_position_bounded(
    index: &dyn KvStore,
    key: &[u8],
    height: u32,
) -> Result<Option<BlockFilePosition>, StorageError> {
    let row = index
        .get_bounded(
            crate::pruning::BLOCK_DATA_CF,
            key,
            BlockFilePosition::ENCODED_LEN,
        )
        .map_err(locator_read_error)?;
    decode_body_position(height, row.as_deref())
}

fn check_body_len(
    position: BlockFilePosition,
    max_bytes: usize,
) -> Result<(), crate::BoundedReadError> {
    let size = usize::try_from(position.len).unwrap_or(usize::MAX);
    if size > max_bytes {
        return Err(crate::BoundedReadError::Limit {
            size,
            limit: max_bytes,
        });
    }
    Ok(())
}

struct IndexedBlockBodyReader<'a> {
    index: Box<dyn KvSnapshot + 'a>,
    files: FlatFileBlockReader,
    positions: PositionLookup,
}

impl IndexedBlockBodyReader<'_> {
    fn position<E: From<StorageError>>(
        &self,
        height: u32,
        hash: Hash256,
        lookup: impl FnOnce(&[u8]) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<Option<BlockFilePosition>, E> {
        match &self.positions {
            PositionLookup::Direct => {
                let key = crate::pruning::block_body_key(height, hash);
                decode_body_position(height, lookup(&key)?.as_deref()).map_err(E::from)
            }
            PositionLookup::Prefetched { entries }
            | PositionLookup::PrefetchedBounded { entries } => {
                Self::prefetched_position(entries, height, hash)
            }
        }
    }

    fn bounded_position(
        &self,
        height: u32,
        hash: Hash256,
    ) -> Result<Option<BlockFilePosition>, crate::BoundedReadError> {
        match &self.positions {
            PositionLookup::PrefetchedBounded { entries } => {
                return Self::prefetched_position(entries, height, hash);
            }
            PositionLookup::Prefetched { entries } => {
                let _ =
                    Self::prefetched_position::<crate::BoundedReadError>(entries, height, hash)?;
            }
            PositionLookup::Direct => {}
        }
        let key = crate::pruning::block_body_key(height, hash);
        let raw_position = self.index.get_bounded(
            crate::pruning::BLOCK_DATA_CF,
            &key,
            BlockFilePosition::ENCODED_LEN,
        )?;
        decode_body_position(height, raw_position.as_deref()).map_err(Into::into)
    }

    fn prefetched_position<E: From<StorageError>>(
        entries: &PrefetchedPositions,
        height: u32,
        hash: Hash256,
    ) -> Result<Option<BlockFilePosition>, E> {
        entries.get(&(height, hash)).copied().ok_or_else(|| {
            StorageError::InvalidOperation("body position was not prefetched").into()
        })
    }

    fn prefetched_positions(
        &self,
        requests: &[(u32, Hash256)],
        read: impl FnOnce(&[&[u8]]) -> Result<Vec<Option<Vec<u8>>>, StorageError>,
    ) -> Result<PrefetchedPositions, StorageError> {
        let keys: Vec<_> = requests
            .iter()
            .map(|&(height, hash)| crate::pruning::block_body_key(height, hash))
            .collect();
        let key_refs: Vec<_> = keys.iter().map(<[u8; 37]>::as_slice).collect();
        let values = read(&key_refs)?;
        if values.len() != requests.len() {
            return Err(StorageError::InvalidOperation(
                "snapshot batch returned the wrong number of values",
            ));
        }
        let entries = requests
            .iter()
            .copied()
            .zip(values)
            .map(|((height, hash), value)| {
                let position = decode_body_position(height, value.as_deref())?;
                Ok(((height, hash), position))
            })
            .collect::<Result<PrefetchedPositions, StorageError>>()?;
        Ok(entries)
    }
}

impl BlockBodyReader for IndexedBlockBodyReader<'_> {
    fn prefetch_positions(&mut self, requests: &[(u32, Hash256)]) -> Result<(), StorageError> {
        let entries = self.prefetched_positions(requests, |keys| {
            self.index
                .get_many_sorted(crate::pruning::BLOCK_DATA_CF, keys)
        })?;
        self.positions = PositionLookup::Prefetched { entries };
        Ok(())
    }

    fn prefetch_positions_bounded(
        &mut self,
        requests: &[(u32, Hash256)],
    ) -> Result<(), StorageError> {
        let entries = self.prefetched_positions(requests, |keys| {
            self.index
                .get_many_sorted_bounded(
                    crate::pruning::BLOCK_DATA_CF,
                    keys,
                    BlockFilePosition::ENCODED_LEN,
                )
                .map_err(locator_read_error)
        })?;
        self.positions = PositionLookup::PrefetchedBounded { entries };
        Ok(())
    }

    fn load_block_body(
        &mut self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let Some(position) = self.position(height, hash, |key| {
            self.index.get(crate::pruning::BLOCK_DATA_CF, key)
        })?
        else {
            return Ok(None);
        };
        self.files.load(position, height, *hash.as_byte_array())
    }

    fn load_block_body_bounded(
        &mut self,
        height: u32,
        hash: Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        let Some(position) = self.bounded_position(height, hash)? else {
            return Ok(None);
        };
        check_body_len(position, max_bytes)?;
        self.files
            .load(position, height, *hash.as_byte_array())
            .map_err(Into::into)
    }
}

impl<S: KvStore> IndexedBlockBodyStore<S> {
    #[must_use]
    pub fn new(index: Arc<S>, files: Arc<FlatFileBlockStore>) -> Self {
        Self {
            index,
            files,
            persist_lock: parking_lot::Mutex::new(()),
        }
    }
    /// Resolves the flat-file position of a block body, or `None` when the block is
    /// unknown.
    ///
    /// An index row that is not a decodable 16-byte flat-file position is
    /// `IncompatibleData`, never a silent `None`: the row's presence means the body
    /// must exist, so treating a decode failure as absence would hide a schema mismatch
    /// behind a missing-block answer.
    fn body_position(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<BlockFilePosition>, StorageError> {
        let key = crate::pruning::block_body_key(height, hash);
        decode_body_position(
            height,
            self.index
                .get(crate::pruning::BLOCK_DATA_CF, &key)?
                .as_deref(),
        )
    }

    fn bounded_body_position(
        &self,
        height: u32,
        hash: Hash256,
    ) -> Result<Option<BlockFilePosition>, crate::BoundedReadError> {
        let key = crate::pruning::block_body_key(height, hash);
        let raw_position = self.index.get_bounded(
            crate::pruning::BLOCK_DATA_CF,
            &key,
            BlockFilePosition::ENCODED_LEN,
        )?;
        decode_body_position(height, raw_position.as_deref()).map_err(Into::into)
    }

    fn metadata_at_position(
        &self,
        height: u32,
        hash: Hash256,
        position: BlockFilePosition,
    ) -> Result<Option<BlockBodyMetadata>, StorageError> {
        let Some(prefix) = self.files.reader().load_prefix(
            position,
            height,
            *hash.as_byte_array(),
            SERIALIZED_BLOCK_METADATA_PREFIX_LEN,
        )?
        else {
            return Ok(None);
        };
        let Some(tx_count) = decode_block_tx_count(&prefix) else {
            return Ok(None);
        };
        let body_size = usize::try_from(position.len)
            .map_err(|_| StorageError::InvalidOperation("block body length does not fit usize"))?;
        Ok(Some(BlockBodyMetadata {
            body_size,
            tx_count,
        }))
    }
}

impl<S: KvStore> BlockBodyStore for IndexedBlockBodyStore<S> {
    fn load_block_body_bounded(
        &self,
        height: u32,
        hash: Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        let Some(position) = self.bounded_body_position(height, hash)? else {
            return Ok(None);
        };
        check_body_len(position, max_bytes)?;
        self.files
            .load(position, height, *hash.as_byte_array())
            .map_err(Into::into)
    }

    fn load_block_body_for_verification_bounded(
        &self,
        height: u32,
        hash: Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        let Some(position) = self.bounded_body_position(height, hash)? else {
            return Ok(None);
        };
        check_body_len(position, max_bytes)?;
        self.files
            .reader()
            .load_frame_bytes(position, height, *hash.as_byte_array(), 0, None)
            .map_err(Into::into)
    }

    fn load_staged_body(
        &self,
        height: u32,
        hash: Hash256,
        position: Option<BlockFilePosition>,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        match position {
            Some(position) => self.files.load(position, height, *hash.as_byte_array()),
            None => self.load_block_body(height, hash),
        }
    }
    fn stage_block_body(
        &self,
        height: u32,
        hash: Hash256,
        body: &[u8],
    ) -> Result<Option<BlockFilePosition>, StorageError> {
        let existing = self.body_position(height, hash)?;
        self.files
            .persist(existing, height, *hash.as_byte_array(), body)
            .map(Some)
    }

    fn undo_record(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        self.index.get(
            crate::ColumnFamily::UndoData,
            &crate::pruning::block_undo_key(height, hash),
        )
    }

    fn undo_record_bounded(
        &self,
        height: u32,
        hash: Hash256,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        self.index.get_bounded(
            crate::ColumnFamily::UndoData,
            &crate::pruning::block_undo_key(height, hash),
            max_bytes,
        )
    }

    fn disk_usage(&self) -> Option<u64> {
        Some(self.files.disk_usage())
    }

    fn persist_block_body(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
        body: &[u8],
    ) -> Result<(), StorageError> {
        let _persist = self.persist_lock.lock();
        let key = crate::pruning::block_body_key(height, hash);
        let existing = decode_body_position(
            height,
            self.index
                .get(crate::pruning::BLOCK_DATA_CF, &key)?
                .as_deref(),
        )?;
        let position = self
            .files
            .persist(existing, height, *hash.as_byte_array(), body)?;
        if existing == Some(position) {
            return Ok(());
        }
        let mut batch = self.index.new_batch();
        batch.put(crate::pruning::BLOCK_DATA_CF, &key, &position.encode());
        let _ = stage_block_file_max_height(
            &*self.index,
            &mut batch,
            &block_file_max_height_key(position.file_no),
            height,
        )?;
        self.index.write_deferred(batch)
    }

    fn reader(&self) -> Result<Box<dyn BlockBodyReader + '_>, StorageError> {
        Ok(Box::new(IndexedBlockBodyReader {
            index: self.index.snapshot()?,
            files: self.files.reader(),
            positions: PositionLookup::Direct,
        }))
    }

    fn load_block_body(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let Some(position) = self.body_position(height, hash)? else {
            return Ok(None);
        };
        self.files.load(position, height, *hash.as_byte_array())
    }

    fn load_block_body_for_verification(
        &self,
        height: u32,
        hash: Hash256,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let Some(position) = self.body_position(height, hash)? else {
            return Ok(None);
        };
        self.files
            .reader()
            .load_frame_bytes(position, height, *hash.as_byte_array(), 0, None)
    }

    fn load_block_body_range(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
        offset: u32,
        len: u32,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let Some(position) = self.body_position(height, hash)? else {
            return Ok(None);
        };
        self.files
            .load_range(position, height, *hash.as_byte_array(), offset, len)
    }

    fn load_block_body_range_bounded(
        &self,
        height: u32,
        hash: Hash256,
        offset: u32,
        len: u32,
    ) -> Result<Option<Vec<u8>>, crate::BoundedReadError> {
        let Some(position) = self.bounded_body_position(height, hash)? else {
            return Ok(None);
        };
        self.files
            .load_range(position, height, *hash.as_byte_array(), offset, len)
            .map_err(Into::into)
    }

    fn block_body_metadata(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<BlockBodyMetadata>, StorageError> {
        let Some(position) = self.body_position(height, hash)? else {
            return Ok(None);
        };
        self.metadata_at_position(height, hash, position)
    }

    fn block_body_metadata_bounded(
        &self,
        height: u32,
        hash: Hash256,
    ) -> Result<Option<BlockBodyMetadata>, crate::BoundedReadError> {
        let Some(position) = self.bounded_body_position(height, hash)? else {
            return Ok(None);
        };
        self.metadata_at_position(height, hash, position)
            .map_err(Into::into)
    }

    fn append_cursor(&self) -> Option<BodyExtent> {
        Some(self.files.append_cursor())
    }

    fn block_position(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) -> Result<Option<crate::block_file::BlockFilePosition>, StorageError> {
        self.body_position(height, hash)
    }

    fn sync(&self) -> Result<(), StorageError> {
        self.files.sync()
    }

    fn sync_extent(&self) -> Result<Option<BodyExtent>, StorageError> {
        self.files.sync_extent().map(Some)
    }

    fn flush_index(&self) -> Result<(), StorageError> {
        self.index.flush()
    }
}

#[cfg(test)]
mod body_position_prefetch_tests {
    use super::*;
    use crate::test_support::{TestError, TestResult};
    use crate::{
        BoundedReadError, BufferedWriteBatch, Bytes, ColumnFamily, KvIter, PersistFault,
        PrefixScan, PrefixScanLimit, RocksDbStore, WriteCondition,
    };
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Copy)]
    enum BoundedSupport {
        Unsupported,
        Forwarded,
    }

    type BeforeIndexWrite = Box<dyn FnOnce() -> Result<(), StorageError> + Send>;

    #[derive(Default)]
    struct ReadCounts {
        unbounded_copies: AtomicUsize,
        bounded_locators: AtomicUsize,
        guarded_body_puts: AtomicUsize,
        before_write: parking_lot::Mutex<Option<BeforeIndexWrite>>,
    }

    impl ReadCounts {
        fn run_before_write(&self) -> Result<(), StorageError> {
            let before_write = self.before_write.lock().take();
            if let Some(before_write) = before_write {
                before_write()?;
            }
            Ok(())
        }
    }

    struct AccountedReads<S>(S, Arc<ReadCounts>, BoundedSupport);

    impl KvStore for AccountedReads<RocksDbStore> {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.0.get(cf, key)
        }

        fn get_bounded(
            &self,
            cf: ColumnFamily,
            key: &[u8],
            max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, BoundedReadError> {
            match self.2 {
                BoundedSupport::Unsupported => Err(BoundedReadError::Unsupported),
                BoundedSupport::Forwarded => self.0.get_bounded(cf, key, max_bytes),
            }
        }

        fn iter_prefix(&self, cf: ColumnFamily, prefix: &[u8]) -> Result<KvIter<'_>, StorageError> {
            self.0.iter_prefix(cf, prefix)
        }

        fn scan_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            limit: PrefixScanLimit,
        ) -> Result<PrefixScan, StorageError> {
            self.0.scan_prefix_from_bounded(cf, prefix, start, limit)
        }

        fn new_batch(&self) -> BufferedWriteBatch {
            self.0.new_batch()
        }

        fn write(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
            self.0.write(batch)
        }

        fn write_deferred(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
            self.1.run_before_write()?;
            self.0.write_deferred(batch)
        }

        fn write_durable_if(
            &self,
            conditions: &[WriteCondition<'_>],
            batch: BufferedWriteBatch,
        ) -> Result<bool, StorageError> {
            self.1.run_before_write()?;
            self.1.guarded_body_puts.fetch_add(
                batch
                    .ops
                    .iter()
                    .filter(|op| {
                        matches!(
                            op,
                            crate::BatchOp::Put {
                                cf: ColumnFamily::BlockBodies,
                                ..
                            }
                        )
                    })
                    .count(),
                Ordering::SeqCst,
            );
            self.0.write_durable_if(conditions, batch)
        }

        fn flush(&self) -> Result<(), StorageError> {
            self.0.flush()
        }

        fn snapshot(&self) -> Result<Box<dyn KvSnapshot + '_>, StorageError> {
            Ok(Box::new(AccountedReads(
                self.0.snapshot()?,
                Arc::clone(&self.1),
                self.2,
            )))
        }

        fn multi_get(
            &self,
            cf: ColumnFamily,
            keys: &[&[u8]],
        ) -> Result<Vec<Option<Bytes>>, StorageError> {
            self.0.multi_get(cf, keys)
        }

        fn ingest_sorted(
            &self,
            cf: ColumnFamily,
            rows: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
            scratch: &Path,
        ) -> Result<u64, StorageError> {
            self.0.ingest_sorted(cf, rows, scratch)
        }

        fn delete_range(
            &self,
            cf: ColumnFamily,
            start: &[u8],
            end: &[u8],
        ) -> Result<(), StorageError> {
            self.0.delete_range(cf, start, end)
        }

        fn checkpoint(&self, dir: &Path) -> Result<(), StorageError> {
            self.0.checkpoint(dir)
        }

        fn engine_cache_bytes(&self) -> u64 {
            self.0.engine_cache_bytes()
        }

        fn arm_persist_fault(&self, fault: PersistFault) {
            self.0.arm_persist_fault(fault);
        }
    }

    impl KvSnapshot for AccountedReads<Box<dyn KvSnapshot + '_>> {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.1.unbounded_copies.fetch_add(1, Ordering::SeqCst);
            self.0.get(cf, key)
        }

        fn get_bounded(
            &self,
            cf: ColumnFamily,
            key: &[u8],
            max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, BoundedReadError> {
            self.1.bounded_locators.fetch_add(1, Ordering::SeqCst);
            match self.2 {
                BoundedSupport::Unsupported => Err(BoundedReadError::Unsupported),
                BoundedSupport::Forwarded => self.0.get_bounded(cf, key, max_bytes),
            }
        }

        fn iter_prefix(&self, cf: ColumnFamily, prefix: &[u8]) -> Result<KvIter<'_>, StorageError> {
            self.0.iter_prefix(cf, prefix)
        }

        fn scan_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            limit: PrefixScanLimit,
        ) -> Result<PrefixScan, StorageError> {
            self.0.scan_prefix_from_bounded(cf, prefix, start, limit)
        }
    }

    #[test]
    fn legacy_locator_reads_work_without_bounded_get() -> TestResult {
        use bitcoin_rs_consensus::primitives::{Network, consensus_bytes};

        let temp = tempfile::tempdir()?;
        let index = Arc::new(AccountedReads(
            RocksDbStore::open(temp.path().join("index"))?,
            Arc::default(),
            BoundedSupport::Unsupported,
        ));
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(index, files);
        let block = Network::Regtest.genesis_block();
        let hash = block.block_hash().0;
        let body = consensus_bytes(&block);
        store.persist_block_body(0, hash, &body)?;

        let position = store.block_position(0, hash)?;
        assert!(position.is_some());
        assert_eq!(store.stage_block_body(0, hash, &body)?, position);
        assert_eq!(
            store.load_block_body(0, hash)?.as_deref(),
            Some(body.as_slice())
        );
        assert_eq!(
            store.load_block_body_for_verification(0, hash)?.as_deref(),
            Some(body.as_slice())
        );
        assert_eq!(
            store.load_block_body_range(0, hash, 80, 1)?.as_deref(),
            Some(&body[80..81])
        );
        assert_eq!(
            store.block_body_metadata(0, hash)?,
            Some(BlockBodyMetadata {
                body_size: body.len(),
                tx_count: block.txs.len(),
            })
        );
        let mut reader = store.reader()?;
        assert_eq!(
            reader.load_block_body(0, hash)?.as_deref(),
            Some(body.as_slice())
        );
        assert_eq!(
            reader.load_block_body_bounded(0, hash, body.len()),
            Err(BoundedReadError::Unsupported)
        );
        assert_eq!(
            store.load_block_body_bounded(0, hash, body.len()),
            Err(BoundedReadError::Unsupported)
        );
        assert_eq!(
            store.load_block_body_for_verification_bounded(0, hash, body.len()),
            Err(BoundedReadError::Unsupported)
        );
        assert_eq!(
            store.load_block_body_range_bounded(0, hash, 80, 1),
            Err(BoundedReadError::Unsupported)
        );
        assert_eq!(
            store.block_body_metadata_bounded(0, hash),
            Err(BoundedReadError::Unsupported)
        );
        reader.prefetch_positions(&[(0, hash)])?;
        assert_eq!(
            reader.load_block_body(0, hash)?.as_deref(),
            Some(body.as_slice())
        );
        assert_eq!(
            reader.load_block_body_bounded(0, hash, body.len()),
            Err(BoundedReadError::Unsupported),
            "a legacy prefetch read its locator unbounded"
        );
        let absent = Hash256::from_le_bytes(&[1_u8; 32]);
        assert!(matches!(
            reader.load_block_body(0, absent),
            Err(StorageError::InvalidOperation(_))
        ));
        assert_eq!(
            reader.load_block_body(0, hash)?.as_deref(),
            Some(body.as_slice()),
            "the refused bounded read must leave legacy reads intact"
        );
        Ok(())
    }

    #[test]
    fn legacy_reads_round_trip_a_complete_frame_above_the_consensus_limit() -> TestResult {
        let limit = usize::try_from(bitcoin_rs_consensus::MAX_BLOCK_SERIALIZED_SIZE)?;
        let body: Vec<u8> = (0..=255_u8).cycle().take(limit + 1).collect();
        let temp = tempfile::tempdir()?;
        let index = Arc::new(crate::RocksDbStore::open(temp.path().join("index"))?);
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(index, files);
        let hash = Hash256::from_le_bytes(&[0x5a; 32]);
        store.persist_block_body(21, hash, &body)?;
        let block_file = temp.path().join("blocks").join("blk00000.dat");
        let appended = std::fs::metadata(&block_file)?.len();
        let Some(position) = store.block_position(21, hash)? else {
            return Err(TestError::Missing("position of the persisted legacy frame"));
        };

        store.persist_block_body(21, hash, &body)?;
        assert_eq!(
            std::fs::metadata(&block_file)?.len(),
            appended,
            "persisting the same complete legacy frame again must reuse it"
        );
        assert_eq!(
            store.stage_block_body(21, hash, &body)?,
            Some(position),
            "staging must reuse the complete legacy frame"
        );
        assert_eq!(
            store.load_block_body(21, hash)?.as_deref(),
            Some(body.as_slice())
        );
        let verified = store.load_block_body_for_verification(21, hash)?;
        assert_eq!(verified.as_deref(), Some(body.as_slice()));
        assert_eq!(
            store.load_block_body_range(21, hash, 80, 4)?.as_deref(),
            Some(&body[80..84])
        );
        assert_eq!(
            store.block_body_metadata(21, hash)?,
            Some(BlockBodyMetadata {
                body_size: body.len(),
                tx_count: usize::from(body[bitcoin_rs_consensus::primitives::Header::LEN]),
            })
        );
        let mut reader = store.reader()?;
        assert_eq!(
            reader.load_block_body(21, hash)?.as_deref(),
            Some(body.as_slice())
        );
        reader.prefetch_positions(&[(21, hash)])?;
        assert_eq!(
            reader.load_block_body(21, hash)?.as_deref(),
            Some(body.as_slice())
        );

        let oversized = crate::BoundedReadError::Limit {
            size: limit + 1,
            limit,
        };
        assert_eq!(
            store.load_block_body_bounded(21, hash, limit),
            Err(oversized.clone())
        );
        assert_eq!(
            store.load_block_body_for_verification_bounded(21, hash, limit),
            Err(oversized.clone())
        );
        assert_eq!(
            reader.load_block_body_bounded(21, hash, limit),
            Err(oversized)
        );
        let admitted = store.load_block_body_bounded(21, hash, limit + 1)?;
        assert_eq!(
            admitted.as_deref(),
            Some(body.as_slice()),
            "a bounded read copies whatever its own limit admits"
        );
        Ok(())
    }

    // CMT-02, RCV-02, RCV-03
    #[test]
    fn head_receipt_reuses_only_same_store_body_rows_across_restart() -> TestResult {
        use crate::{
            AcceptedPrefix, CoinStore, CommitAuthority, DurableHead, DurableHeadStore,
            KvDurableHeadStore,
        };

        let temp = tempfile::tempdir()?;
        let path = temp.path().join("index");
        let first = Hash256::from_le_bytes(&[1; 32]);
        let second = Hash256::from_le_bytes(&[2; 32]);
        let fork = Hash256::from_le_bytes(&[3; 32]);
        let head = {
            let hooks: Arc<ReadCounts> = Arc::default();
            let index = Arc::new(AccountedReads(
                RocksDbStore::open(&path)?,
                Arc::clone(&hooks),
                BoundedSupport::Forwarded,
            ));
            let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
            let bodies = IndexedBlockBodyStore::new(Arc::clone(&index), files);
            bodies.persist_block_body(5, first, b"early")?;
            bodies.persist_block_body(9, fork, b"fork")?;
            let early = bodies
                .block_position(5, first)?
                .ok_or(TestError::Missing("early body"))?;
            let isolated = bodies
                .stage_block_body(6, second, b"isolated")?
                .ok_or(TestError::Missing("isolated body"))?;
            assert_eq!(bodies.block_position(6, second)?, None);
            let head = DurableHead {
                commit_id: 1,
                height: 6,
                tip: second,
                chain_tx_count: 7,
                body_extent: bodies.sync_extent()?,
                undo_extent: None,
            };
            let coins = Arc::new(CoinStore::open(index.clone(), 64 * 1024 * 1024));
            let authority = CommitAuthority::new(index, coins);
            authority
                .commit_prefix(AcceptedPrefix {
                    expected_head: None,
                    next_head: head,
                    undo_rows: Vec::new(),
                    body_rows: vec![(5, first, early), (6, second, isolated)],
                    attestation: None,
                })
                .unwrap_or_else(|error| panic!("commit: {error}"));
            assert_eq!(hooks.guarded_body_puts.load(Ordering::SeqCst), 1);
            head
        };

        let index = Arc::new(RocksDbStore::open(path)?);
        assert_eq!(KvDurableHeadStore::new(index.clone()).load()?, Some(head));
        let files = Arc::new(FlatFileBlockStore::open_with_committed_extent(
            temp.path(),
            head.body_extent.ok_or(TestError::Missing("body extent"))?,
            &*index,
        )?);
        let bodies = IndexedBlockBodyStore::new(index.clone(), files);
        for (height, hash, expected) in [
            (5, first, b"early".as_slice()),
            (6, second, b"isolated".as_slice()),
            (9, fork, b"fork".as_slice()),
        ] {
            assert_eq!(
                bodies.load_block_body(height, hash)?.as_deref(),
                Some(expected)
            );
        }
        let maximum = index.get(ColumnFamily::BlockBodies, &block_file_max_height_key(0))?;
        assert_eq!(maximum.as_deref(), Some(9_u32.to_le_bytes().as_slice()));
        Ok(())
    }

    // CMT-02, RCV-02
    #[test]
    fn a_separate_body_store_does_not_substitute_for_the_head_index() -> TestResult {
        use crate::{AcceptedPrefix, CoinStore, CommitAuthority, DurableHead, MemoryKvStore};

        let temp = tempfile::tempdir()?;
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let source = IndexedBlockBodyStore::new(Arc::new(MemoryKvStore::new()), files.clone());
        let index = Arc::new(MemoryKvStore::new());
        let target = IndexedBlockBodyStore::new(index.clone(), files);
        let hash = Hash256::from_le_bytes(&[8; 32]);
        target.persist_block_body(3, Hash256::from_le_bytes(&[3; 32]), b"old")?;
        source.persist_block_body(8, hash, b"new")?;
        let position = source
            .block_position(8, hash)?
            .ok_or(TestError::Missing("source body"))?;
        assert_eq!(target.block_position(8, hash)?, None);
        let coins = Arc::new(CoinStore::open(index.clone(), 64 * 1024 * 1024));
        let authority = CommitAuthority::new(index.clone(), coins);
        authority
            .commit_prefix(AcceptedPrefix {
                expected_head: None,
                next_head: DurableHead {
                    commit_id: 1,
                    height: 8,
                    tip: hash,
                    chain_tx_count: 9,
                    body_extent: source.sync_extent()?,
                    undo_extent: None,
                },
                undo_rows: Vec::new(),
                body_rows: vec![(8, hash, position)],
                attestation: None,
            })
            .unwrap_or_else(|error| panic!("commit: {error}"));
        assert_eq!(
            target.load_block_body(8, hash)?.as_deref(),
            Some(b"new".as_slice())
        );
        let maximum = index.get(ColumnFamily::BlockBodies, &block_file_max_height_key(0))?;
        assert_eq!(maximum.as_deref(), Some(8_u32.to_le_bytes().as_slice()));
        Ok(())
    }

    fn staged_body_prefix(
        bodies: &dyn BlockBodyStore,
        height: u32,
        hash: Hash256,
    ) -> TestResult<crate::AcceptedPrefix> {
        let position = bodies
            .stage_block_body(height, hash, b"staged")?
            .ok_or(TestError::Missing("staged body position"))?;
        Ok(crate::AcceptedPrefix {
            expected_head: None,
            next_head: crate::DurableHead {
                commit_id: 1,
                height,
                tip: hash,
                chain_tx_count: u64::from(height) + 1,
                body_extent: bodies.sync_extent()?,
                undo_extent: Some((height, hash)),
            },
            undo_rows: vec![(height, hash, Bytes::from_static(b"undo"))],
            body_rows: vec![(height, hash, position)],
            attestation: None,
        })
    }

    // CMT-02, RCV-02
    #[test]
    fn concurrent_locator_insert_or_replacement_rejects_the_entire_prefix() -> TestResult {
        use crate::{
            CoinStore, CommitAuthority, CommitError, DurableHeadStore, KvDurableHeadStore,
        };

        let hash = Hash256::from_le_bytes(&[7; 32]);
        for existing in [false, true] {
            let temp = tempfile::tempdir()?;
            let hooks: Arc<ReadCounts> = Arc::default();
            let index = Arc::new(AccountedReads(
                RocksDbStore::open(temp.path().join("index"))?,
                Arc::clone(&hooks),
                BoundedSupport::Forwarded,
            ));
            let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
            let bodies = Arc::new(IndexedBlockBodyStore::new(index.clone(), files));
            bodies.persist_block_body(9, Hash256::from_le_bytes(&[9; 32]), b"fork")?;
            if existing {
                bodies.persist_block_body(7, hash, b"old")?;
            }
            let prefix = staged_body_prefix(&*bodies, 7, hash)?;
            let coins = Arc::new(CoinStore::open(index.clone(), 64 * 1024 * 1024));
            let authority = CommitAuthority::new(index.clone(), coins);
            *hooks.before_write.lock() = Some(Box::new({
                let bodies = Arc::clone(&bodies);
                move || bodies.persist_block_body(7, hash, b"concurrent")
            }));
            let result = authority.commit_prefix(prefix.clone());
            assert!(matches!(result, Err(CommitError::PreconditionFailed)));
            assert_eq!(KvDurableHeadStore::new(index.clone()).load()?, None);
            assert_eq!(
                index.get(ColumnFamily::UtxoMeta, crate::SCRIPT_ATTESTATION_KEY)?,
                None
            );
            assert_eq!(bodies.undo_record(7, hash)?, None);
            assert_eq!(
                bodies.load_block_body(7, hash)?.as_deref(),
                Some(b"concurrent".as_slice())
            );
            authority
                .commit_prefix(prefix)
                .unwrap_or_else(|error| panic!("commit with stable locator: {error}"));
            assert_eq!(
                bodies.load_block_body(7, hash)?.as_deref(),
                Some(b"staged".as_slice())
            );
        }
        Ok(())
    }

    // CMT-02, RCV-02
    #[test]
    fn unsupported_locator_reads_reject_the_entire_prefix() -> TestResult {
        use crate::{CoinStore, CommitAuthority, CommitError};

        let temp = tempfile::tempdir()?;
        let index = Arc::new(AccountedReads(
            RocksDbStore::open(temp.path().join("index"))?,
            Arc::default(),
            BoundedSupport::Unsupported,
        ));
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let bodies = IndexedBlockBodyStore::new(index.clone(), files);
        let hash = Hash256::from_le_bytes(&[7; 32]);
        bodies.persist_block_body(7, hash, b"staged")?;
        let prefix = staged_body_prefix(&bodies, 7, hash)?;
        let coins = Arc::new(CoinStore::open(index.clone(), 64 * 1024 * 1024));
        let authority = CommitAuthority::new(index.clone(), coins);
        assert!(matches!(
            authority.commit_prefix(prefix),
            Err(CommitError::Storage(StorageError::Backend(_)))
        ));
        assert_eq!(
            index.get(
                ColumnFamily::UtxoMeta,
                crate::durable_head::DURABLE_HEAD_KEY
            )?,
            None
        );
        assert_eq!(bodies.undo_record(7, hash)?, None);
        assert_eq!(
            bodies.load_block_body(7, hash)?.as_deref(),
            Some(b"staged".as_slice())
        );
        Ok(())
    }

    // CMT-02, RCV-02
    #[test]
    fn deletion_of_a_deferred_locator_or_file_maximum_fences_the_whole_head_batch() -> TestResult {
        use crate::{
            AcceptedPrefix, CoinStore, CommitAuthority, CommitError, DurableHead, DurableHeadStore,
            KvDurableHeadStore,
        };

        let hash = Hash256::from_le_bytes(&[7; 32]);
        for key in [
            crate::pruning::block_body_key(7, hash).to_vec(),
            block_file_max_height_key(0).to_vec(),
        ] {
            let temp = tempfile::tempdir()?;
            let hooks: Arc<ReadCounts> = Arc::default();
            let index = Arc::new(AccountedReads(
                RocksDbStore::open(temp.path().join("index"))?,
                Arc::clone(&hooks),
                BoundedSupport::Forwarded,
            ));
            let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
            let bodies = IndexedBlockBodyStore::new(index.clone(), files);
            bodies.persist_block_body(7, hash, b"body")?;
            let position = bodies
                .block_position(7, hash)?
                .ok_or(TestError::Missing("body locator"))?;
            let head = DurableHead {
                commit_id: 1,
                height: 7,
                tip: hash,
                chain_tx_count: 8,
                body_extent: bodies.sync_extent()?,
                undo_extent: Some((7, hash)),
            };
            let coins = Arc::new(CoinStore::open(index.clone(), 64 * 1024 * 1024));
            let authority = CommitAuthority::new(index.clone(), coins);
            let mut deletion = index.new_batch();
            deletion.delete(ColumnFamily::BlockBodies, &key);
            *hooks.before_write.lock() = Some(Box::new({
                let index = index.clone();
                move || index.0.write_durable(deletion)
            }));
            let result = authority.commit_prefix(AcceptedPrefix {
                expected_head: None,
                next_head: head,
                undo_rows: vec![(7, hash, Bytes::from_static(b"undo"))],
                body_rows: vec![(7, hash, position)],
                attestation: None,
            });
            assert!(matches!(result, Err(CommitError::PreconditionFailed)));
            assert_eq!(index.get(ColumnFamily::BlockBodies, &key)?, None);
            assert_eq!(KvDurableHeadStore::new(index).load()?, None);
            assert_eq!(bodies.undo_record(7, hash)?, None);
        }
        Ok(())
    }

    // RCV-03
    #[test]
    fn failed_body_index_write_preserves_an_extent_certified_during_publication() -> TestResult {
        use crate::{DurableHead, DurableHeadStore, KvDurableHeadStore};
        use bitcoin_rs_consensus::primitives::{Network, consensus_bytes};
        let temp = tempfile::tempdir()?;
        let index = RocksDbStore::open(temp.path().join("index"))?;
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let hooks: Arc<ReadCounts> = Arc::default();
        let index = Arc::new(AccountedReads(
            index,
            Arc::clone(&hooks),
            BoundedSupport::Forwarded,
        ));
        let store = IndexedBlockBodyStore::new(Arc::clone(&index), Arc::clone(&files));
        let block = Network::Regtest.genesis_block();
        let active_hash = block.block_hash().0;
        let body = consensus_bytes(&block);
        let orphan_hash = Hash256::from_le_bytes(&[1; 32]);
        store.persist_block_body(0, active_hash, &body)?;
        *hooks.before_write.lock() = Some(Box::new({
            let index = Arc::clone(&index);
            let files = Arc::clone(&files);
            move || {
                files.sync()?;
                let head = DurableHead {
                    commit_id: 1,
                    tip: active_hash,
                    height: 0,
                    chain_tx_count: 1,
                    body_extent: Some(files.append_cursor()),
                    undo_extent: None,
                };
                let mut batch = index.0.new_batch();
                batch.put(
                    ColumnFamily::UtxoMeta,
                    crate::durable_head::DURABLE_HEAD_KEY,
                    &head.encode(),
                );
                index.0.write_durable(batch)?;
                index.0.arm_persist_fault(PersistFault::FailApply);
                Ok(())
            }
        }));
        assert!(store.persist_block_body(1, orphan_hash, &body).is_err());
        assert_eq!(store.load_block_body(1, orphan_hash)?, None);
        drop(store);
        drop(index);
        drop(files);
        let index = Arc::new(RocksDbStore::open(temp.path().join("index"))?);
        let extent = KvDurableHeadStore::new(Arc::clone(&index))
            .load()?
            .and_then(|head| head.body_extent)
            .ok_or(TestError::Missing("concurrently certified body extent"))?;
        let files = Arc::new(FlatFileBlockStore::open_with_committed_extent(
            temp.path(),
            extent,
            &*index,
        )?);
        let store = IndexedBlockBodyStore::new(index, files);
        assert_eq!(
            store.load_block_body(0, active_hash)?.as_deref(),
            Some(body.as_slice())
        );
        assert_eq!(store.load_block_body(1, orphan_hash)?, None);
        store.persist_block_body(1, orphan_hash, &body)?;
        assert_eq!(
            store.load_block_body(1, orphan_hash)?.as_deref(),
            Some(body.as_slice())
        );
        Ok(())
    }

    #[test]
    fn bounded_prefetch_refuses_unsupported_storage() -> TestResult {
        let temp = tempfile::tempdir()?;
        let reads: Arc<ReadCounts> = Arc::default();
        let index = Arc::new(AccountedReads(
            RocksDbStore::open(temp.path().join("index"))?,
            Arc::clone(&reads),
            BoundedSupport::Unsupported,
        ));
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(Arc::clone(&index), files);
        let hash = Hash256::from_le_bytes(&[7_u8; 32]);
        store.persist_block_body(7, hash, b"body")?;
        let mut reader = store.reader()?;

        assert!(matches!(
            reader.prefetch_positions_bounded(&[(7, hash)]),
            Err(StorageError::Backend(_))
        ));
        assert_eq!(
            reader.load_block_body_bounded(7, hash, 4),
            Err(BoundedReadError::Unsupported)
        );
        assert_eq!(reads.unbounded_copies.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn bounded_prefetch_refuses_oversized_locators_without_copying() -> TestResult {
        let temp = tempfile::tempdir()?;
        let reads: Arc<ReadCounts> = Arc::default();
        let index = Arc::new(AccountedReads(
            RocksDbStore::open(temp.path().join("index"))?,
            Arc::clone(&reads),
            BoundedSupport::Forwarded,
        ));
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(Arc::clone(&index), files);
        let hash = Hash256::from_le_bytes(&[7_u8; 32]);
        let oversized = Hash256::from_le_bytes(&[9_u8; 32]);
        store.persist_block_body(7, hash, b"body")?;
        let mut batch = index.new_batch();
        batch.put(
            crate::pruning::BLOCK_DATA_CF,
            &crate::pruning::block_body_key(7, oversized),
            b"legacy-inline-body",
        );
        index.write(batch)?;

        let mut reader = store.reader()?;
        assert_eq!(
            reader.load_block_body(7, hash)?.as_deref(),
            Some(b"body".as_slice())
        );
        assert_eq!(reads.unbounded_copies.swap(0, Ordering::SeqCst), 1);
        reader.prefetch_positions_bounded(&[(7, hash)])?;
        let locator_reads = reads.bounded_locators.load(Ordering::SeqCst);
        assert_eq!(
            reader.load_block_body_bounded(7, hash, 4)?.as_deref(),
            Some(b"body".as_slice())
        );
        assert_eq!(
            reads.bounded_locators.load(Ordering::SeqCst),
            locator_reads,
            "a bounded prefetch must spare a bounded body read its locator read"
        );
        assert!(matches!(
            reader.prefetch_positions_bounded(&[(7, hash), (7, oversized)]),
            Err(StorageError::IncompatibleData(_))
        ));
        assert_eq!(
            reader.load_block_body_bounded(7, hash, 4)?.as_deref(),
            Some(b"body".as_slice())
        );
        assert_eq!(reads.unbounded_copies.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn verification_distinguishes_corrupt_frames_from_missing_bodies() -> TestResult {
        let temp = tempfile::tempdir()?;
        let index = Arc::new(crate::RocksDbStore::open(temp.path().join("index"))?);
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(index, files.clone());
        let hash = Hash256::from_le_bytes(&[7_u8; 32]);
        assert_eq!(store.load_block_body_for_verification(1, hash)?, None);
        assert_eq!(
            store.load_block_body_for_verification_bounded(1, hash, 16)?,
            None
        );
        store.persist_block_body(1, hash, b"body")?;
        assert!(matches!(
            store.load_block_body_for_verification_bounded(1, hash, 3),
            Err(BoundedReadError::Limit { size: 4, limit: 3 })
        ));
        let path = files.file_path(0);
        let original = std::fs::read(&path)?;
        assert_eq!(
            store.load_block_body_for_verification(1, hash)?.as_deref(),
            Some(b"body".as_slice())
        );

        let mut damaged = Vec::new();
        for offset in [0, 4, 8, 12] {
            let mut bytes = original.clone();
            bytes[offset] ^= 1;
            damaged.push(bytes);
        }
        damaged.push(original[..3].to_vec());
        damaged.push(original[..original.len() - 1].to_vec());
        for bytes in damaged {
            std::fs::write(&path, &bytes)?;
            assert!(matches!(
                store.load_block_body_for_verification(1, hash),
                Err(StorageError::CorruptBlockFrame(_))
            ));
            assert!(matches!(
                store.load_block_body_for_verification_bounded(1, hash, 16),
                Err(BoundedReadError::CorruptFrame(_))
            ));
            assert_eq!(store.load_block_body(1, hash)?, None);
            assert_eq!(store.load_block_body_range(1, hash, 0, 1)?, None);
            assert_eq!(store.block_body_metadata(1, hash)?, None);
            assert_eq!(store.reader()?.load_block_body(1, hash)?, None);
            assert_eq!(std::fs::read(&path)?, bytes, "reads must not repair frames");
        }
        std::fs::remove_file(&path)?;
        assert_eq!(store.load_block_body_for_verification(1, hash)?, None);
        assert_eq!(
            store.load_block_body_for_verification_bounded(1, hash, 16)?,
            None
        );
        std::fs::write(&path, original)?;
        Ok(())
    }

    #[test]
    fn prefetched_positions_are_keyed_not_positional() -> TestResult {
        let temp = tempfile::tempdir()?;
        let index = Arc::new(crate::RocksDbStore::open(temp.path().join("index"))?);
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(index, files);
        let hash1 = Hash256::from_le_bytes(&[1_u8; 32]);
        let hash2 = Hash256::from_le_bytes(&[2_u8; 32]);
        let hash3 = Hash256::from_le_bytes(&[3_u8; 32]);
        let hash4 = Hash256::from_le_bytes(&[4_u8; 32]);
        store.persist_block_body(1, hash1, b"first body")?;
        store.persist_block_body(2, hash2, b"second body")?;
        store.persist_block_body(3, hash3, b"third body")?;
        let mut reader = store.reader()?;
        reader.prefetch_positions(&[(1, hash1), (2, hash2), (3, hash3)])?;
        assert!(matches!(
            reader.load_block_body_bounded(2, hash2, b"second body".len() - 1),
            Err(BoundedReadError::Limit {
                size: 11,
                limit: 10
            })
        ));
        assert_eq!(
            reader
                .load_block_body_bounded(2, hash2, b"second body".len())?
                .as_deref(),
            Some(b"second body".as_slice())
        );
        assert_eq!(
            reader.load_block_body(3, hash3)?.as_deref(),
            Some(b"third body".as_slice())
        );
        assert_eq!(
            reader.load_block_body(1, hash1)?.as_deref(),
            Some(b"first body".as_slice())
        );
        assert!(matches!(
            reader.load_block_body(4, hash4),
            Err(StorageError::InvalidOperation(_))
        ));
        assert!(matches!(
            reader.load_block_body_bounded(4, hash4, 16),
            Err(BoundedReadError::Storage(_))
        ));
        reader.prefetch_positions(&[(1, hash1)])?;
        assert_eq!(
            reader.load_block_body(1, hash1)?.as_deref(),
            Some(b"first body".as_slice())
        );
        Ok(())
    }

    #[test]
    fn prefetched_bodies_resolve_by_key_with_bounded_retention() -> TestResult {
        let temp = tempfile::tempdir()?;
        let index = Arc::new(crate::RocksDbStore::open(temp.path().join("index"))?);
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(index, files);
        let hash1 = Hash256::from_le_bytes(&[1_u8; 32]);
        let hash2 = Hash256::from_le_bytes(&[2_u8; 32]);
        let hash3 = Hash256::from_le_bytes(&[3_u8; 32]);
        let hash4 = Hash256::from_le_bytes(&[9_u8; 32]);
        store.persist_block_body(1, hash1, b"first body")?;
        store.persist_block_body(2, hash2, b"second body")?;
        store.persist_block_body(3, hash3, b"third body")?;
        let mut reader = store.reader()?;
        reader.prefetch_positions(&[(1, hash1), (2, hash2), (3, hash3)])?;
        assert_eq!(
            reader.load_block_body(3, hash3)?.as_deref(),
            Some(b"third body".as_slice())
        );
        assert_eq!(
            reader.load_block_body(1, hash1)?.as_deref(),
            Some(b"first body".as_slice())
        );
        assert_eq!(
            reader.load_block_body(2, hash2)?.as_deref(),
            Some(b"second body".as_slice())
        );
        assert!(matches!(
            reader.load_block_body(4, hash4),
            Err(StorageError::InvalidOperation(_))
        ));
        reader.prefetch_positions(&[(2, hash2)])?;
        assert!(matches!(
            reader.load_block_body(1, hash1),
            Err(StorageError::InvalidOperation(_))
        ));
        assert_eq!(
            reader.load_block_body(2, hash2)?.as_deref(),
            Some(b"second body".as_slice())
        );
        assert_eq!(
            reader.load_block_body(2, hash2)?.as_deref(),
            Some(b"second body".as_slice())
        );
        Ok(())
    }

    #[test]
    fn persisting_same_block_body_twice_appends_once() -> TestResult {
        let temp = tempfile::tempdir()?;
        let index = Arc::new(crate::RocksDbStore::open(temp.path().join("index"))?);
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(index, files);
        let hash = Hash256::from_le_bytes(&[7_u8; 32]);
        let body = b"idempotent block body";

        store.persist_block_body(42, hash, body)?;
        let block_file = temp.path().join("blocks").join("blk00000.dat");
        let first_len = std::fs::metadata(&block_file)?.len();
        store.persist_block_body(42, hash, body)?;
        let second_len = std::fs::metadata(block_file)?.len();

        assert_eq!(second_len, first_len);
        assert_eq!(
            store.load_block_body(42, hash)?.as_deref(),
            Some(body.as_slice())
        );
        assert!(store.block_position(42, hash)?.is_some());
        Ok(())
    }

    #[test]
    fn malformed_body_row_is_incompatible_not_missing() -> TestResult {
        let temp = tempfile::tempdir()?;
        let index = Arc::new(crate::RocksDbStore::open(temp.path().join("index"))?);
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(index.clone(), files);
        let hash = Hash256::from_le_bytes(&[9_u8; 32]);
        store.persist_block_body(7, hash, b"body")?;
        let key = crate::pruning::block_body_key(7, hash);
        let mut batch = index.new_batch();
        batch.put(crate::pruning::BLOCK_DATA_CF, &key, b"legacy-inline-body");
        index.write(batch)?;
        let Err(error) = store.load_block_body(7, hash) else {
            return Err(TestError::UnexpectedSuccess(
                "malformed body row must fail closed",
            ));
        };
        assert!(matches!(error, StorageError::IncompatibleData(_)));

        let mut reader = store.reader()?;
        let Err(error) = reader.load_block_body(7, hash) else {
            return Err(TestError::UnexpectedSuccess(
                "malformed body row must fail closed in the direct reader",
            ));
        };
        assert!(matches!(error, StorageError::IncompatibleData(_)));
        Ok(())
    }

    #[test]
    fn missing_prefetched_body_row_is_missing_not_incompatible() -> TestResult {
        let temp = tempfile::tempdir()?;
        let index = Arc::new(crate::RocksDbStore::open(temp.path().join("index"))?);
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(index, files);
        let hash = Hash256::from_le_bytes(&[8_u8; 32]);
        let mut reader = store.reader()?;

        reader.prefetch_positions(&[(7, hash)])?;
        assert_eq!(reader.load_block_body(7, hash)?, None);
        Ok(())
    }

    #[test]
    fn malformed_prefetched_body_row_is_incompatible_not_missing() -> TestResult {
        let temp = tempfile::tempdir()?;
        let index = Arc::new(crate::RocksDbStore::open(temp.path().join("index"))?);
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(index.clone(), files);
        let hash = Hash256::from_le_bytes(&[7_u8; 32]);
        let key = crate::pruning::block_body_key(7, hash);
        let mut batch = index.new_batch();
        batch.put(crate::pruning::BLOCK_DATA_CF, &key, b"legacy-inline-body");
        index.write(batch)?;

        let mut reader = store.reader()?;
        let Err(error) = reader.prefetch_positions(&[(7, hash)]) else {
            return Err(TestError::UnexpectedSuccess(
                "malformed prefetched body row must fail closed",
            ));
        };
        assert!(matches!(error, StorageError::IncompatibleData(_)));
        Ok(())
    }
}
#[cfg(test)]
mod persist_atomicity_tests {
    use super::*;
    use crate::RocksDbStore;
    use crate::test_support::{TestError, TestResult};

    // RCV-02
    #[test]
    fn a_deferred_body_cannot_overwrite_a_malformed_pruning_maximum() -> TestResult {
        let temp = tempfile::tempdir()?;
        let index = Arc::new(crate::MemoryKvStore::new());
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = IndexedBlockBodyStore::new(index.clone(), files);
        let key = block_file_max_height_key(0);
        let cf = crate::pruning::BLOCK_DATA_CF;
        let mut batch = index.new_batch();
        batch.put(cf, &key, b"bad");
        index.write_durable(batch)?;
        let hash = Hash256::from_le_bytes(&[5; 32]);
        assert!(matches!(
            store.persist_block_body(5, hash, b"new"),
            Err(StorageError::IncompatibleData(_))
        ));
        assert_eq!(index.get(cf, &key)?.as_deref(), Some(b"bad".as_slice()));
        assert_eq!(store.block_position(5, hash)?, None);
        Ok(())
    }

    #[test]
    fn concurrent_persists_keep_the_file_height_maximum() -> TestResult {
        let temp = tempfile::tempdir()?;
        let index = Arc::new(RocksDbStore::open(temp.path().join("index"))?);
        let files = Arc::new(FlatFileBlockStore::open(temp.path())?);
        let store = Arc::new(IndexedBlockBodyStore::new(
            Arc::clone(&index),
            Arc::clone(&files),
        ));
        std::thread::scope(|scope| {
            for lane in 0..8u32 {
                let store = Arc::clone(&store);
                scope.spawn(move || {
                    for step in 0..200u32 {
                        let height = lane * 200 + step;
                        let mut raw = [0u8; 32];
                        raw[..4].copy_from_slice(&height.to_le_bytes());
                        let hash = Hash256::from_le_bytes(&raw);
                        let body = height.to_le_bytes().to_vec();
                        store
                            .persist_block_body(height, hash, &body)
                            .unwrap_or_else(|error| panic!("concurrent persist: {error:?}"));
                    }
                });
            }
        });
        let max_key = crate::block_file::block_file_max_height_key(0);
        let max = index
            .get(crate::pruning::BLOCK_DATA_CF, &max_key)?
            .as_deref()
            .and_then(crate::block_file::decode_block_file_max_height)
            .ok_or(TestError::Missing("file height maximum"))?;
        assert_eq!(max, 1599);
        for height in 0..1600u32 {
            let mut raw = [0u8; 32];
            raw[..4].copy_from_slice(&height.to_le_bytes());
            let hash = Hash256::from_le_bytes(&raw);
            let body = store
                .load_block_body(height, hash)?
                .ok_or(TestError::Missing("persisted body"))?;
            assert_eq!(body, height.to_le_bytes());
        }
        Ok(())
    }
}

#[cfg(test)]
mod metadata_tests {
    use super::*;
    use bitcoin_rs_consensus::primitives::Network;
    use bitcoin_rs_consensus::primitives::consensus_bytes;
    #[test]
    fn decode_block_tx_count_reads_the_varint_after_the_header() {
        let block = Network::Regtest.genesis_block();
        let bytes = consensus_bytes(&block);
        assert_eq!(decode_block_tx_count(&bytes), Some(block.txs.len()));
        assert_eq!(
            decode_block_tx_count(&bytes[..bitcoin_rs_consensus::primitives::Header::LEN]),
            None
        );
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum BlockBodyReadError {
    #[error("{0}")]
    Corrupt(String),
    #[error("{0}")]
    Read(String),
}

pub trait BlockBodySource: Send + Sync {
    fn block_body(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::BlockHash,
    ) -> Result<Option<Vec<u8>>, BlockBodyReadError>;

    fn has_block_body(
        &self,
        height: u32,
        hash: bitcoin_rs_consensus::primitives::BlockHash,
    ) -> Result<bool, BlockBodyReadError> {
        self.block_body(height, hash).map(|body| body.is_some())
    }

    fn block_body_metadata(
        &self,
        _height: u32,
        _hash: bitcoin_rs_consensus::primitives::BlockHash,
    ) -> Option<bitcoin_rs_consensus::primitives::BlockBodyMetadata> {
        None
    }

    fn disk_usage(&self) -> Option<u64> {
        None
    }

    fn block_body_range(
        &self,
        _height: u32,
        _hash: bitcoin_rs_consensus::primitives::BlockHash,
        _offset: u32,
        _len: u32,
    ) -> Option<Vec<u8>> {
        None
    }
}
