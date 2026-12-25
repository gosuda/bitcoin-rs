use super::prepared::PreparedFacts;
use super::tail_writes::{RollbackStep, RollbackTail, planned_tail_bytes};
use super::{
    block::BodyFacts, block::NoSpentScripts, block::SpentCoins, block::committed_block_from_image,
    block::parse_body, block::pending_rows_for_facts, block::pending_rows_for_image,
    capability::IndexCapabilities, capability::IndexCapability, capability::IndexWatermark,
    capability::IndexWatermarks, capability::SCRIPT_LIVE_WATERMARK_KEY,
    capability::put_selected_watermarks, error::IndexError, prepared::PreparedBatch,
    prepared::PreparedBatchLimits, prepared::PreparedBlock, reader::Indexer, rows::IndexRowBytes,
    rows::PendingRows, rows::delete_rows, rows::delete_rows_with_headers, rows::put_rows,
    state::CONSUMER_CURSOR_KEY, state::ConsumerCursorUpdate, state::FORMAT_VERSION_KEY,
    state::FORMAT_VERSION_VALUE, state::IndexWriteFence, state::ORDINARY_STATE_REVISION_KEY,
    state::ResetRequest, state::capture_write_fence, state::commit_ordinary,
    state::ensure_fence_live, state::resume_capability_reset,
};
use crate::segment::tail::{PreparedTail, TailWriterState};
use bitcoin_rs_consensus::primitives::{BlockImage, OutPoint, encode};
use bitcoin_rs_storage::{BatchOp, BufferedWriteBatch, ColumnFamily, KvStore, PrefixScanLimit};
use std::collections::VecDeque;
pub struct IndexWriter<S: KvStore> {
    pub(super) indexer: Indexer<S>,
    pub(super) generation: u64,
    pub(super) tail: Option<TailWriterState>,
    pub(super) tail_has_filter_head: bool,
    pub(super) tail_fence: Option<IndexWriteFence>,
    pub(super) seal_scratch: Option<std::path::PathBuf>,
}

#[cfg(feature = "silent-payments")]
mod tweaks {
    use super::super::capability::TweakPublication;
    use super::super::rows::{delete_all_tweak_rows, read_tweak_row, tweak_key};
    use super::super::state::TweakFence;
    use super::{
        BlockImage, ColumnFamily, FORMAT_VERSION_KEY, FORMAT_VERSION_VALUE, IndexError,
        IndexWatermark, IndexWriter, Indexer, KvStore,
    };
    use crate::silent_payments::{BlockTweaks, committed_block_tweaks};
    use crate::types::{TweakIndexError, tweak_row};
    use bitcoin_rs_consensus::BlockRuleContext;
    use bitcoin_rs_storage::CommittedBlock;

    impl<S: KvStore> Indexer<S> {
        pub fn block_tweaks(
            &self,
            expected: IndexWatermark,
            tip: IndexWatermark,
            taproot_active: bool,
        ) -> Result<BlockTweaks, TweakIndexError> {
            let snapshot = self.store.snapshot().map_err(IndexError::from)?;
            TweakPublication::read(snapshot.as_ref())?.require(tip)?;
            if expected.height > tip.height || (expected.height == tip.height && expected != tip) {
                return Err(TweakIndexError::NotReady {
                    expected,
                    actual: Some(tip),
                });
            }
            read_tweak_row(snapshot.as_ref(), expected, |row| {
                if row.active != taproot_active {
                    return None;
                }
                row.decode()
            })
        }
    }

    impl<S: KvStore> IndexWriter<S> {
        pub fn block_tweaks_watermark(&self) -> Result<Option<IndexWatermark>, TweakIndexError> {
            let snapshot = self.indexer.store.snapshot().map_err(IndexError::from)?;
            Ok(TweakPublication::read(snapshot.as_ref())?.watermark)
        }

        pub fn commit_block_tweaks(
            &self,
            block: &CommittedBlock,
            image: &BlockImage,
            rules: BlockRuleContext,
            taproot_active: bool,
        ) -> Result<IndexWatermark, TweakIndexError> {
            let store = self.indexer.store.as_ref();
            let fence = TweakFence::capture(store.snapshot().map_err(IndexError::from)?.as_ref())?;
            let current = fence.publication.watermark;
            let contiguous = match current {
                Some(mark) => {
                    mark.height.checked_add(1) == Some(block.height)
                        && mark.hash == block.parent_hash
                }
                None => block.height == 0 && block.parent_hash == [0; 32],
            };
            if !contiguous {
                return Err(IndexError::NonContiguousPrepared { watermark: current }.into());
            }
            let material = committed_block_tweaks(block, image, rules, taproot_active)?;
            let bytes =
                tweak_row::encode(block.height, block.parent_hash, taproot_active, &material)?;
            let mark = IndexWatermark {
                height: block.height,
                hash: block.hash,
            };
            let mut batch = store.new_batch();
            batch.put_value(
                ColumnFamily::IdxMeta,
                &tweak_key(block.height),
                bytes.into(),
            );
            batch.put(
                ColumnFamily::UtxoMeta,
                FORMAT_VERSION_KEY,
                &FORMAT_VERSION_VALUE,
            );
            fence.commit(store, Some(mark), batch)?;
            Ok(mark)
        }

        pub fn rollback_block_tweaks(
            &self,
            current: IndexWatermark,
        ) -> Result<Option<IndexWatermark>, TweakIndexError> {
            let store = self.indexer.store.as_ref();
            let snapshot = store.snapshot().map_err(IndexError::from)?;
            let fence = TweakFence::capture(snapshot.as_ref())?;
            fence.publication.require(current)?;
            let parent = read_tweak_row(snapshot.as_ref(), current, |row| Some(row.parent))?;
            let prev = current.height.checked_sub(1).map(|height| IndexWatermark {
                height,
                hash: parent,
            });
            if let Some(mark) = prev {
                read_tweak_row(snapshot.as_ref(), mark, |_| Some(()))?;
            } else if parent != [0; 32] {
                return Err(TweakIndexError::Corrupt { height: 0 });
            }
            drop(snapshot);
            let mut batch = store.new_batch();
            batch.delete(ColumnFamily::IdxMeta, &tweak_key(current.height));
            fence.commit(store, prev, batch)?;
            Ok(prev)
        }

        pub fn reset_block_tweaks(&self) -> Result<(), TweakIndexError> {
            let store = self.indexer.store.as_ref();
            let fence = TweakFence::capture(store.snapshot().map_err(IndexError::from)?.as_ref())?;
            let mut batch = store.new_batch();
            delete_all_tweak_rows(&mut batch);
            batch.put(
                ColumnFamily::UtxoMeta,
                FORMAT_VERSION_KEY,
                &FORMAT_VERSION_VALUE,
            );
            fence.commit(store, None, batch)?;
            Ok(())
        }
    }
}

impl<S: KvStore> IndexWriter<S> {
    pub fn indexer(&self) -> &Indexer<S> {
        &self.indexer
    }

    pub fn open(store: std::sync::Arc<S>, generation: u64) -> Result<Self, IndexError> {
        let indexer = Indexer::new(store);
        let format_opt = indexer
            .store
            .get(ColumnFamily::UtxoMeta, FORMAT_VERSION_KEY)?;
        match format_opt {
            Some(value) if value.as_slice() == FORMAT_VERSION_VALUE => {}
            Some(value) => {
                let version = value
                    .get(..4)
                    .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                    .map_or(0, u32::from_le_bytes);
                return Err(IndexError::UnsupportedTxIndexFormatVersion { version });
            }
            None => {
                if has_any_index_row(&*indexer.store)? {
                    return Err(IndexError::LegacyCursorlessIndex);
                }
            }
        }
        crate::segment::recover_segments(indexer.store.as_ref())?;
        crate::segment::import::clear_unpublished_segment_rows(indexer.store.as_ref())?;
        resume_capability_reset(indexer.store.as_ref(), generation, ResetRequest::Resume)?;
        crate::segment::tail::validate_latest_log(indexer.store.snapshot()?.as_ref())?;
        Ok(Self {
            indexer,
            generation,
            tail: None,
            tail_has_filter_head: false,
            tail_fence: None,
            seal_scratch: None,
        })
    }

    pub fn with_seal_scratch(mut self, scratch: std::path::PathBuf) -> Self {
        self.seal_scratch = Some(scratch);
        self
    }

    /// The node-owned directory for large transient spill artifacts.
    pub fn scratch_dir(&self) -> Option<&std::path::Path> {
        self.seal_scratch.as_deref()
    }

    pub fn watermark(&self) -> Result<Option<IndexWatermark>, IndexError> {
        self.indexer.watermark()
    }

    pub fn watermarks(&self) -> Result<IndexWatermarks, IndexError> {
        self.indexer.watermarks()
    }

    pub fn fenced_watermarks(&mut self) -> Result<(IndexWriteFence, IndexWatermarks), IndexError> {
        let fence = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        Ok((fence, fence.watermarks))
    }

    pub fn reset_index(store: &S, generation: u64) -> Result<(), IndexError> {
        resume_capability_reset(store, generation, ResetRequest::Full)
    }

    pub fn stage_script_live_rows(
        &self,
        rows: &mut dyn Iterator<Item = Vec<u8>>,
    ) -> Result<usize, IndexError> {
        const SEED_STAGE_BATCH_ROWS: usize = 4_096;
        let mut fence = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        if fence.watermarks.script_live.is_some() {
            return Err(IndexError::LiveAlreadySeeded);
        }
        let mut written = 0usize;
        let mut in_batch = 0usize;
        let mut batch = self.indexer.store.new_batch();
        for row in rows {
            if in_batch == 0 {
                batch.put(
                    ColumnFamily::UtxoMeta,
                    FORMAT_VERSION_KEY,
                    &FORMAT_VERSION_VALUE,
                );
            }
            if row.len() < crate::types::SCRIPT_LIVE_ROW_SIZE {
                return Err(IndexError::InvalidLiveRowValue { len: row.len() });
            }
            let key = &row[..crate::types::SCRIPT_LIVE_ROW_SIZE];
            let value = &row[crate::types::SCRIPT_LIVE_ROW_SIZE..];
            crate::types::ScriptLiveCoin::decode_value(value)
                .map_err(|_| IndexError::InvalidLiveRowValue { len: row.len() })?;
            batch.put(ColumnFamily::ScriptLive, key, value);
            written += 1;
            in_batch += 1;
            if in_batch >= SEED_STAGE_BATCH_ROWS {
                let next = self.indexer.store.new_batch();
                let old = std::mem::replace(&mut batch, next);
                commit_ordinary(self.indexer.store.as_ref(), self.generation, &fence, old)?;
                fence = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
                if fence.watermarks.script_live.is_some() {
                    return Err(IndexError::LiveAlreadySeeded);
                }
                in_batch = 0;
            }
        }
        if in_batch > 0 {
            commit_ordinary(self.indexer.store.as_ref(), self.generation, &fence, batch)?;
        }
        Ok(written)
    }

    pub fn publish_script_live_seed(&self, seed_tip: IndexWatermark) -> Result<(), IndexError> {
        let fence = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        if fence.watermarks.script_live.is_some() {
            return Err(IndexError::LiveAlreadySeeded);
        }
        let mut batch = self.indexer.store.new_batch();
        batch.put(
            ColumnFamily::UtxoMeta,
            FORMAT_VERSION_KEY,
            &FORMAT_VERSION_VALUE,
        );
        batch.put(
            ColumnFamily::UtxoMeta,
            SCRIPT_LIVE_WATERMARK_KEY,
            &seed_tip.to_bytes(),
        );
        commit_ordinary(self.indexer.store.as_ref(), self.generation, &fence, batch)
    }

    pub(crate) fn reset_unpublished_script_live(&self) -> Result<bool, IndexError> {
        if self.watermarks()?.script_live.is_some() {
            return Ok(false);
        }
        let probe = self.indexer.store.scan_prefix_bounded(
            ColumnFamily::ScriptLive,
            &[],
            PrefixScanLimit {
                max_rows: 1,
                max_bytes: usize::MAX,
            },
        )?;
        if probe.rows.is_empty() {
            return Ok(false);
        }
        self.reset_capabilities(IndexCapabilities::SCRIPT_LIVE)?;
        Ok(true)
    }

    pub fn seed_script_live<I>(
        &mut self,
        coins: I,
        seed_tip: IndexWatermark,
    ) -> Result<usize, IndexError>
    where
        I: IntoIterator<Item = (OutPoint, crate::types::ScriptLiveCoin)>,
    {
        let mut rows = Vec::new();
        for (outpoint, coin) in coins {
            let row = crate::types::ScriptLiveRow::new(coin.scripthash, &outpoint);
            let value = coin.encode_value()?;
            let mut bytes = Vec::with_capacity(crate::types::SCRIPT_LIVE_ROW_SIZE + value.len());
            bytes.extend_from_slice(row.as_bytes());
            bytes.extend_from_slice(&value);
            rows.push(bytes);
        }
        let written = self.stage_script_live_rows(&mut rows.into_iter())?;
        self.publish_script_live_seed(seed_tip)?;
        Ok(written)
    }

    pub fn attach_tx_lookup_segment(
        &self,
        segment: &crate::segment::import::ImportedSegment,
        attachment: &crate::writer::TxLookupAttachment<'_>,
    ) -> Result<u64, IndexError> {
        let existing = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        refuse_tx_lookup_populated(&existing)?;
        self.reset_capabilities(IndexCapabilities::TX_LOOKUP)?;
        let fence = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        refuse_tx_lookup_populated(&fence)?;
        let store = self.indexer.store.as_ref();
        let gen_id = crate::segment::import::next_segment_id(store)?;
        crate::segment::import::clear_unpublished_segment_rows(store)?;
        crate::segment::import::stage_segment(store, gen_id, segment, attachment.scratch)?;
        let mut batch = self.indexer.store.new_batch();
        batch.put(
            ColumnFamily::UtxoMeta,
            FORMAT_VERSION_KEY,
            &FORMAT_VERSION_VALUE,
        );
        for header in attachment.headers {
            if store.get(ColumnFamily::BlockHeaders, *header)?.is_none() {
                batch.put(ColumnFamily::BlockHeaders, *header, &[]);
            }
        }
        put_selected_watermarks(
            &mut batch,
            IndexCapabilities::TX_LOOKUP,
            Some(attachment.base),
        );
        crate::index::capability::put_selected_floors(
            &mut batch,
            IndexCapabilities::TX_LOOKUP,
            attachment.floor,
        );
        crate::segment::import::put_segment(
            &mut batch,
            gen_id,
            segment,
            IndexCapabilities::TX_LOOKUP,
        );
        commit_ordinary(store, self.generation, &fence, batch)?;
        Ok(segment.records)
    }

    pub fn clear_unpublished_segments(&self) -> Result<(), IndexError> {
        crate::segment::import::clear_unpublished_segment_rows(self.indexer.store.as_ref())
    }

    pub fn attach_script_history_segment(
        &self,
        segment: &crate::segment::import::ImportedSegment,
        attachment: &crate::writer::ScriptHistoryAttachment<'_>,
    ) -> Result<u64, IndexError> {
        let existing = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        refuse_script_history_populated(self.indexer.store.as_ref(), &existing)?;
        self.reset_capabilities(IndexCapabilities::SCRIPT_HISTORY)?;
        let fence = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        refuse_script_history_populated(self.indexer.store.as_ref(), &fence)?;
        let store = self.indexer.store.as_ref();
        let gen_id = crate::segment::import::next_segment_id(store)?;
        crate::segment::import::clear_unpublished_segment_rows(store)?;
        crate::segment::import::stage_segment(store, gen_id, segment, attachment.scratch)?;
        let mut batch = self.indexer.store.new_batch();
        batch.put(
            ColumnFamily::UtxoMeta,
            FORMAT_VERSION_KEY,
            &FORMAT_VERSION_VALUE,
        );
        put_selected_watermarks(
            &mut batch,
            IndexCapabilities::SCRIPT_HISTORY,
            Some(attachment.base),
        );
        crate::index::capability::put_selected_floors(
            &mut batch,
            IndexCapabilities::SCRIPT_HISTORY,
            attachment.floor,
        );
        crate::segment::import::put_segment(
            &mut batch,
            gen_id,
            segment,
            IndexCapabilities::SCRIPT_HISTORY,
        );
        commit_ordinary(store, self.generation, &fence, batch)?;
        Ok(segment.records)
    }

    pub fn attach_compact_filter_segment(
        &self,
        by_height: &mut dyn Iterator<Item = crate::writer::CompactFilterRow>,
        attachment: &crate::writer::CompactFilterAttachment<'_>,
    ) -> Result<u64, IndexError> {
        let fence = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        refuse_compact_filters_populated(self.indexer.store.as_ref(), &fence)?;
        let store = self.indexer.store.as_ref();
        let gen_id = crate::segment::import::next_segment_id(store)?;
        crate::segment::import::clear_unpublished_segment_rows(store)?;
        let mut height_rows = by_height.map(|row| {
            let key = crate::segment::format::encode_filter_key(gen_id, row.height);
            let value = crate::segment::format::encode_filter_value(
                &row.block_hash,
                &row.filter_hash,
                &row.header,
                &row.filter,
            );
            (key.to_vec(), value)
        });
        let staged =
            store.ingest_sorted(ColumnFamily::Filters, &mut height_rows, attachment.scratch)?;
        if staged != attachment.records {
            return Err(IndexError::CompactFiltersIncomplete {
                expected: attachment.records,
                actual: staged,
            });
        }
        let segment = crate::segment::import::ImportedSegment {
            coverage: crate::segment::Coverage::new(
                0,
                attachment.base.height,
                attachment.base.hash,
            ),
            next_ordinal: 0,
            records: attachment.records,
            families: Vec::new(),
        };
        let mut batch = store.new_batch();
        batch.put(
            ColumnFamily::UtxoMeta,
            FORMAT_VERSION_KEY,
            &FORMAT_VERSION_VALUE,
        );
        put_selected_watermarks(
            &mut batch,
            IndexCapabilities::COMPACT_FILTERS,
            Some(attachment.base),
        );
        crate::segment::import::put_segment(
            &mut batch,
            gen_id,
            &segment,
            IndexCapabilities::COMPACT_FILTERS,
        );
        commit_ordinary(store, self.generation, &fence, batch)?;
        Ok(attachment.records)
    }

    pub fn attach_streamed_tx_lookup(
        &self,
        tx_dir: &crate::segment::import::StreamedFamily,
        seal: &crate::segment::import::StreamedSeal,
        attachment: &crate::writer::TxLookupAttachment<'_>,
    ) -> Result<u64, IndexError> {
        let existing = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        refuse_tx_lookup_populated(&existing)?;
        self.reset_capabilities(IndexCapabilities::TX_LOOKUP)?;
        let fence = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        refuse_tx_lookup_populated(&fence)?;
        let store = self.indexer.store.as_ref();
        let gen_id = crate::segment::import::next_segment_id(store)?;
        crate::segment::import::clear_unpublished_segment_rows(store)?;
        crate::segment::import::stage_streamed(
            store,
            gen_id,
            ColumnFamily::TxDir,
            tx_dir,
            attachment.scratch,
        )?;
        let mut batch = self.indexer.store.new_batch();
        batch.put(
            ColumnFamily::UtxoMeta,
            FORMAT_VERSION_KEY,
            &FORMAT_VERSION_VALUE,
        );
        for header in attachment.headers {
            if store.get(ColumnFamily::BlockHeaders, *header)?.is_none() {
                batch.put(ColumnFamily::BlockHeaders, *header, &[]);
            }
        }
        put_selected_watermarks(
            &mut batch,
            IndexCapabilities::TX_LOOKUP,
            Some(attachment.base),
        );
        crate::index::capability::put_selected_floors(
            &mut batch,
            IndexCapabilities::TX_LOOKUP,
            attachment.floor,
        );
        crate::segment::import::put_streamed_segment(
            &mut batch,
            gen_id,
            seal,
            IndexCapabilities::TX_LOOKUP,
        );
        commit_ordinary(store, self.generation, &fence, batch)?;
        Ok(seal.records)
    }

    pub fn attach_streamed_script_history(
        &self,
        families: &[(ColumnFamily, crate::segment::import::StreamedFamily)],
        seal: &crate::segment::import::StreamedSeal,
        attachment: &crate::writer::ScriptHistoryAttachment<'_>,
    ) -> Result<u64, IndexError> {
        let existing = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        refuse_script_history_populated(self.indexer.store.as_ref(), &existing)?;
        self.reset_capabilities(IndexCapabilities::SCRIPT_HISTORY)?;
        let fence = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        refuse_script_history_populated(self.indexer.store.as_ref(), &fence)?;
        let store = self.indexer.store.as_ref();
        let gen_id = crate::segment::import::next_segment_id(store)?;
        crate::segment::import::clear_unpublished_segment_rows(store)?;
        for (cf, family) in families {
            crate::segment::import::stage_streamed(store, gen_id, *cf, family, attachment.scratch)?;
        }
        let mut batch = self.indexer.store.new_batch();
        batch.put(
            ColumnFamily::UtxoMeta,
            FORMAT_VERSION_KEY,
            &FORMAT_VERSION_VALUE,
        );
        put_selected_watermarks(
            &mut batch,
            IndexCapabilities::SCRIPT_HISTORY,
            Some(attachment.base),
        );
        crate::index::capability::put_selected_floors(
            &mut batch,
            IndexCapabilities::SCRIPT_HISTORY,
            attachment.floor,
        );
        crate::segment::import::put_streamed_segment(
            &mut batch,
            gen_id,
            seal,
            IndexCapabilities::SCRIPT_HISTORY,
        );
        commit_ordinary(store, self.generation, &fence, batch)?;
        Ok(seal.records)
    }

    pub fn reset_capabilities(&self, capabilities: IndexCapabilities) -> Result<(), IndexError> {
        if capabilities.is_empty() {
            return Err(IndexError::InvalidResetMarker);
        }
        resume_capability_reset(
            self.indexer.store.as_ref(),
            self.generation,
            ResetRequest::Capabilities(capabilities),
        )?;
        crate::segment::import::clear_unpublished_segment_rows(self.indexer.store.as_ref())
    }

    pub(crate) fn anchor_watermark(
        &self,
        capabilities: IndexCapabilities,
        watermark: IndexWatermark,
        floor: u32,
    ) -> Result<(), IndexError> {
        if capabilities.is_empty()
            || capabilities.contains(IndexCapability::ScriptLive)
            || capabilities.contains(IndexCapability::CompactFilters)
        {
            return Err(IndexError::AnchorUnsupportedSelection);
        }
        let fence = capture_write_fence(self.indexer.store.as_ref(), self.generation)?;
        let mut batch = self.indexer.store.new_batch();
        batch.put(
            ColumnFamily::UtxoMeta,
            FORMAT_VERSION_KEY,
            &FORMAT_VERSION_VALUE,
        );
        put_selected_watermarks(&mut batch, capabilities, Some(watermark));
        crate::index::capability::put_selected_floors(&mut batch, capabilities, floor);
        commit_ordinary(self.indexer.store.as_ref(), self.generation, &fence, batch)
    }
}

impl PreparedBlock {
    pub(crate) fn from_facts(
        capabilities: IndexCapabilities,
        block: PreparedFacts,
    ) -> Result<Self, IndexError> {
        let tail = PreparedTail::for_capabilities(&block, capabilities);
        let mut rows = pending_rows_for_facts(&block, capabilities, &tail)?;
        rows.sort();
        let row_count = rows.total();
        let family_bytes = rows
            .encoded_bytes_by_family()?
            .checked_add(&planned_tail_bytes(&block, &tail)?)?;
        let encoded_bytes = family_bytes.total()?;
        Ok(Self {
            height: block.height,
            hash: block.hash,
            parent_hash: block.parent_hash,
            row_count,
            encoded_bytes,
            family_bytes,
            capabilities,
            rows,
            committed: block,
            tail,
            build_credit: None,
        })
    }

    pub(crate) fn from_image(
        capabilities: IndexCapabilities,
        height: u32,
        hash: [u8; 32],
        image: &BlockImage,
        spent_scripts: &dyn SpentCoins,
    ) -> Result<Self, IndexError> {
        let actual = *image.block_hash().as_bytes();
        if actual != hash {
            return Err(IndexError::BlockIdentityMismatch {
                height,
                expected: hash,
                actual,
            });
        }
        spent_scripts
            .bind_block(image)
            .map_err(|source| IndexError::BlockTransactionCommitment { height, source })?;
        let parent_hash = image.header().prev_blockhash.0.to_le_bytes();
        let needs_scripts = capabilities.contains(IndexCapability::ScriptHistory)
            || capabilities.contains(IndexCapability::CompactFilters);
        let committed = Box::new(committed_block_from_image(
            image,
            hash,
            parent_hash,
            &BodyFacts {
                height,
                needs_scripts,
                spent_coins: spent_scripts,
            },
        )?);
        let tail = PreparedTail::for_capabilities(&committed, capabilities);
        let mut rows = pending_rows_for_image(image, height, capabilities, spent_scripts, &tail)?;
        rows.sort();
        let row_count = rows.total();
        let family_bytes = rows
            .encoded_bytes_by_family()?
            .checked_add(&planned_tail_bytes(&committed, &tail)?)?;
        let encoded_bytes = family_bytes.total()?;
        Ok(Self {
            height,
            hash,
            parent_hash,
            row_count,
            encoded_bytes,
            family_bytes,
            capabilities,
            rows,
            committed: PreparedFacts::Owned(committed),
            tail,
            build_credit: None,
        })
    }
}

impl<S: KvStore> IndexWriter<S> {
    pub fn prepare_block(
        &self,
        height: u32,
        hash: [u8; 32],
        body: &[u8],
    ) -> Result<PreparedBlock, IndexError> {
        self.prepare_block_for(IndexCapabilities::HISTORICAL, height, hash, body)
    }

    pub fn prepare_block_for(
        &self,
        capabilities: IndexCapabilities,
        height: u32,
        hash: [u8; 32],
        body: &[u8],
    ) -> Result<PreparedBlock, IndexError> {
        if capabilities.contains(IndexCapability::ScriptLive)
            || capabilities.contains(IndexCapability::CompactFilters)
        {
            return Err(IndexError::MissingSpentScripts);
        }
        self.prepare_block_with_spent_scripts(capabilities, height, hash, body, &NoSpentScripts)
    }

    pub fn prepare_block_with_spent_scripts(
        &self,
        capabilities: IndexCapabilities,
        height: u32,
        hash: [u8; 32],
        body: &[u8],
        spent_scripts: &dyn SpentCoins,
    ) -> Result<PreparedBlock, IndexError> {
        if capabilities.is_empty() {
            return Err(IndexError::NonContiguousPrepared {
                watermark: self.watermark()?,
            });
        }
        let image = parse_body(body)?;
        PreparedBlock::from_image(capabilities, height, hash, &image, spent_scripts)
    }

    pub fn prepare_block_from_facts(
        &self,
        capabilities: IndexCapabilities,
        block: bitcoin_rs_storage::CommittedBlock,
    ) -> Result<PreparedBlock, IndexError> {
        if capabilities.is_empty() {
            return Err(IndexError::NonContiguousPrepared {
                watermark: self.watermark()?,
            });
        }
        PreparedBlock::from_facts(capabilities, PreparedFacts::Owned(Box::new(block)))
    }

    pub fn commit_block(&mut self, height: u32, body: &[u8]) -> Result<IndexWatermark, IndexError> {
        let header = body.get(..crate::types::HEADER_ROW_SIZE).ok_or_else(|| {
            IndexError::InvalidHeaderLength {
                len: body.len().min(crate::types::HEADER_ROW_SIZE),
            }
        })?;
        let hash = encode::double_sha256(header).to_le_bytes();
        let prepared = self.prepare_block(height, hash, body)?;
        let mut batch = PreparedBatch::new(PreparedBatchLimits {
            max_rows: usize::MAX,
            max_bytes: usize::MAX,
        });
        if let Err(_block) = batch.try_push(prepared) {
            return Err(IndexError::NonContiguousPrepared {
                watermark: self.watermark()?,
            });
        }
        self.commit_forward(batch)
    }

    pub fn commit_forward(&mut self, batch: PreparedBatch) -> Result<IndexWatermark, IndexError> {
        let (fence, _) = self.fenced_watermarks()?;
        self.commit_forward_with_cursor(fence, batch, ConsumerCursorUpdate::Keep)
    }

    pub fn commit_forward_with_cursor(
        &mut self,
        fence: IndexWriteFence,
        batch: PreparedBatch,
        cursor: ConsumerCursorUpdate<'_>,
    ) -> Result<IndexWatermark, IndexError> {
        validate_cursor_update(cursor)?;
        if batch.is_empty() {
            return Err(IndexError::NonContiguousPrepared {
                watermark: fence.watermarks.tx_lookup,
            });
        }
        let capabilities = batch
            .capabilities()
            .ok_or(IndexError::NonContiguousPrepared {
                watermark: fence.watermarks.tx_lookup,
            })?;
        if self.tail_fence != Some(fence) {
            self.tail = None;
        }
        let mut pending: VecDeque<PreparedBlock> = batch.into_blocks().into();
        let mut fence = fence;
        let mut last = None;
        while !pending.is_empty() {
            if let Some(watermark) =
                self.commit_next_step(&mut fence, capabilities, &mut pending, cursor)?
            {
                last = Some(watermark);
            }
        }
        last.ok_or(IndexError::NonContiguousPrepared {
            watermark: fence.watermarks.tx_lookup,
        })
    }

    fn commit_next_step(
        &mut self,
        fence: &mut IndexWriteFence,
        capabilities: IndexCapabilities,
        pending: &mut VecDeque<PreparedBlock>,
        cursor: ConsumerCursorUpdate<'_>,
    ) -> Result<Option<IndexWatermark>, IndexError> {
        if capabilities.without(IndexCapability::ScriptLive).is_empty() {
            let run = pending.drain(..).collect();
            return self.forward_run(fence, capabilities, run, cursor).map(Some);
        }
        let current = fence.watermarks.selected(capabilities)?;
        let state = self.tail_for(current)?;
        let take = Self::admitted_prefix(&state, pending);
        if take > 0 {
            let run = pending.drain(..take).collect();
            let run_cursor = if pending.is_empty() {
                cursor
            } else {
                ConsumerCursorUpdate::Keep
            };
            self.tail = Some(state);
            return self
                .forward_run(fence, capabilities, run, run_cursor)
                .map(Some);
        }
        ensure_fence_live(self.indexer.store.as_ref(), self.generation, fence)?;
        let Some(head) = pending.front() else {
            return Ok(None);
        };
        let head_bytes = crate::segment::tail::block_tail_bytes_bound(&head.committed);
        if head_bytes > u64::try_from(crate::segment::format::TAIL_MAX_BYTES).unwrap_or(u64::MAX) {
            if let Some(newest) = state.window.back().map(|block| block.height) {
                self.seal_fenced(state, newest, capabilities, fence)?;
            } else {
                self.tail = Some(state);
            }
            let run = pending.drain(..1).collect();
            let run_cursor = if pending.is_empty() {
                cursor
            } else {
                ConsumerCursorUpdate::Keep
            };
            let watermark = self.forward_run(fence, capabilities, run, run_cursor)?;
            if let Some(alone) = self.tail.take() {
                self.seal_fenced(alone, watermark.height, capabilities, fence)?;
            }
            self.coalesce_seals(fence, capabilities)?;
            return Ok(Some(watermark));
        }
        let cut = state
            .cut_before_append(head_bytes)
            .ok_or(IndexError::NonContiguousPrepared { watermark: current })?;
        self.seal_fenced(state, cut, capabilities, fence)?;
        self.coalesce_seals(fence, capabilities)?;
        Ok(None)
    }

    fn coalesce_seals(
        &mut self,
        fence: &mut IndexWriteFence,
        capabilities: IndexCapabilities,
    ) -> Result<(), IndexError> {
        use crate::segment::{coalesce, import::clear_unpublished_segment_rows};

        let other_owners = capabilities
            .leftover(fence.watermarks)
            .without(IndexCapability::ScriptLive);
        if !other_owners.is_empty() {
            return Ok(());
        }
        let Some(mut state) = self.tail.take() else {
            return Ok(());
        };
        let store = self.indexer.store.as_ref();
        let scratch = self
            .seal_scratch
            .as_deref()
            .ok_or(IndexError::SealScratchUnset)?;
        let staged = coalesce::stage(store, &state, capabilities, scratch);
        let replacement = match staged {
            Ok(result) => result,
            Err(error) => {
                clear_unpublished_segment_rows(store)?;
                return Err(error);
            }
        };
        if let Some(replacement) = replacement {
            if let Err(error) = commit_ordinary(store, self.generation, fence, replacement.batch) {
                clear_unpublished_segment_rows(store)?;
                return Err(error);
            }
            state.sealed.truncate(replacement.kept);
            state.sealed.push(replacement.sealed);
            state.next_gen_id += 1;
            *fence = fence.committed();
            self.tail_fence = Some(*fence);
        }
        self.tail = Some(state);
        Ok(())
    }

    fn admitted_prefix(state: &TailWriterState, pending: &VecDeque<PreparedBlock>) -> usize {
        let mut take = 0_usize;
        let mut bytes = 0_u64;
        for block in pending {
            let next = bytes.saturating_add(crate::segment::tail::block_tail_bytes_bound(
                &block.committed,
            ));
            if !state.admits(take + 1, next) {
                break;
            }
            take += 1;
            bytes = next;
        }
        take
    }

    fn forward_run(
        &mut self,
        fence: &mut IndexWriteFence,
        capabilities: IndexCapabilities,
        run: Vec<PreparedBlock>,
        cursor: ConsumerCursorUpdate<'_>,
    ) -> Result<IndexWatermark, IndexError> {
        let current = fence.watermarks.selected(capabilities)?;
        let expected_height = match current {
            None => 0,
            Some(w) => w
                .height
                .checked_add(1)
                .ok_or(IndexError::NonContiguousPrepared { watermark: current })?,
        };
        let expected_parent = current.map(|w| w.hash);
        let mut batch = PreparedBatch::new(PreparedBatchLimits {
            max_rows: usize::MAX,
            max_bytes: usize::MAX,
        });
        for block in run {
            batch
                .try_push(block)
                .map_err(|_| IndexError::NonContiguousPrepared { watermark: current })?;
        }
        let batch_family_bytes = batch.family_bytes();
        let tail_capabilities = capabilities.without(IndexCapability::ScriptLive);
        let (merged, final_watermark, blocks) =
            chain_forward_blocks(batch, current, expected_height, expected_parent)?;
        let mut store_batch = self.indexer.store.new_batch();
        put_rows(&mut store_batch, &merged)?;
        store_batch.put(
            ColumnFamily::UtxoMeta,
            FORMAT_VERSION_KEY,
            &FORMAT_VERSION_VALUE,
        );
        put_selected_watermarks(&mut store_batch, capabilities, Some(final_watermark));
        let next_tail = if tail_capabilities.is_empty() {
            None
        } else {
            let mut tail = self.tail_for(current)?;
            self.append_forward_tail(&mut tail, &blocks, &mut store_batch)?;
            crate::segment::tail::put_generation_descriptors(
                &mut store_batch,
                tail_capabilities.iter(),
                tail.bounds(),
            );
            Some(tail)
        };
        apply_cursor_update(&mut store_batch, cursor);
        commit_ordinary(
            self.indexer.store.as_ref(),
            self.generation,
            fence,
            store_batch,
        )?;
        record_family_byte_histograms(&batch_family_bytes);
        let mut published = fence.committed();
        for capability in capabilities.iter() {
            published.watermarks.set(capability, Some(final_watermark));
        }
        *fence = published;
        self.tail_fence = Some(published);
        if let Some(tail) = next_tail {
            self.tail_has_filter_head |=
                tail_capabilities.contains(IndexCapability::CompactFilters);
            self.tail = Some(tail);
        }
        Ok(final_watermark)
    }

    pub fn commit_rollback_one_for_with_cursor(
        &mut self,
        fence: IndexWriteFence,
        capabilities: IndexCapabilities,
        prev: Option<IndexWatermark>,
        body: &[u8],
        cursor: ConsumerCursorUpdate<'_>,
    ) -> Result<(), IndexError> {
        if capabilities.contains(IndexCapability::ScriptLive)
            || capabilities.contains(IndexCapability::CompactFilters)
        {
            return Err(IndexError::MissingSpentScripts);
        }
        self.commit_rollback_one_for_with_cursor_with_spent_scripts(
            fence,
            capabilities,
            prev,
            body,
            cursor,
            &NoSpentScripts,
        )
    }

    pub fn commit_rollback_one_for_with_cursor_with_spent_scripts(
        &mut self,
        fence: IndexWriteFence,
        capabilities: IndexCapabilities,
        prev: Option<IndexWatermark>,
        body: &[u8],
        cursor: ConsumerCursorUpdate<'_>,
        spent_scripts: &dyn SpentCoins,
    ) -> Result<(), IndexError> {
        let disconnected_identities = crate::writer::RollbackIdentities::new();
        self.commit_rollback_one_for_with_cursor_with_spent_scripts_and_identities(
            fence,
            capabilities,
            prev,
            body,
            cursor,
            spent_scripts,
            &disconnected_identities,
        )
    }

    pub(crate) fn commit_rollback_one_for_with_cursor_with_spent_scripts_and_identities(
        &mut self,
        fence: IndexWriteFence,
        capabilities: IndexCapabilities,
        prev: Option<IndexWatermark>,
        body: &[u8],
        cursor: ConsumerCursorUpdate<'_>,
        spent_scripts: &dyn SpentCoins,
        disconnected_identities: &crate::writer::RollbackIdentities,
    ) -> Result<(), IndexError> {
        validate_cursor_update(cursor)?;
        let capabilities = tail_rollback_group(fence.watermarks, capabilities);
        let current = fence
            .watermarks
            .selected(capabilities)?
            .ok_or(IndexError::NonContiguousPrepared { watermark: None })?;
        let prepared = self.prepare_block_with_spent_scripts(
            rollback_prepare_capabilities(capabilities),
            current.height,
            current.hash,
            body,
            spent_scripts,
        )?;
        validate_rollback_prev(current, prepared.parent_hash, prev.as_ref())?;
        let header =
            prepared
                .rows
                .header_rows
                .first()
                .ok_or(IndexError::MissingWatermarkIdentity {
                    height: current.height,
                    hash: current.hash,
                })?;
        verify_rollback_header_present(
            self.indexer.store.as_ref(),
            self.generation,
            &fence,
            current,
            header,
        )?;
        let mut tail = self.tail_for(Some(current))?;
        let snapshot = self.indexer.store.snapshot()?;
        let tail_plan = Self::plan_rollback_tail(snapshot.as_ref(), capabilities, current)?;
        let historical_prev = tail_plan.rewind(prev)?;
        let mut fence = fence;
        let mut store_batch = if capabilities.contains(IndexCapability::CompactFilters)
            && let RollbackTail::Retire { retired, .. } = &tail_plan
        {
            self.retain_disconnected_filters(
                snapshot.as_ref(),
                retired,
                &mut fence,
                crate::segment::format::TAIL_MAX_BYTES,
                disconnected_identities,
            )?
        } else {
            self.indexer.store.new_batch()
        };
        drop(snapshot);
        let unselected_keeps_identity = IndexCapability::ALL.into_iter().any(|capability| {
            !capabilities.contains(capability)
                && fence
                    .watermarks
                    .get(capability)
                    .is_some_and(|watermark| watermark.height >= current.height)
        });
        if unselected_keeps_identity {
            delete_rows(&mut store_batch, &prepared.rows)?;
        } else {
            delete_rows_with_headers(&mut store_batch, &prepared.rows)?;
        }
        store_batch.put(
            ColumnFamily::UtxoMeta,
            FORMAT_VERSION_KEY,
            &FORMAT_VERSION_VALUE,
        );
        put_selected_watermarks(
            &mut store_batch,
            capabilities.without(IndexCapability::ScriptLive),
            historical_prev,
        );
        if capabilities.contains(IndexCapability::ScriptLive) {
            put_selected_watermarks(&mut store_batch, IndexCapabilities::SCRIPT_LIVE, prev);
        }
        self.apply_rollback_tail(
            &mut tail,
            RollbackStep {
                plan: tail_plan,
                capabilities,
                current,
                prev: historical_prev,
                batch: &mut store_batch,
            },
        )?;
        apply_cursor_update(&mut store_batch, cursor);
        commit_ordinary(
            self.indexer.store.as_ref(),
            self.generation,
            &fence,
            store_batch,
        )?;
        Ok(())
    }

    pub fn consumer_cursor(&self) -> Result<Option<Vec<u8>>, IndexError> {
        Ok(self
            .indexer
            .store
            .get(ColumnFamily::UtxoMeta, CONSUMER_CURSOR_KEY)?)
    }

    pub fn commit_consumer_cursor(
        &mut self,
        fence: IndexWriteFence,
        cursor: &[u8],
    ) -> Result<(), IndexError> {
        validate_cursor_update(ConsumerCursorUpdate::Set(cursor))?;
        let mut store_batch = self.indexer.store.new_batch();
        store_batch.put(ColumnFamily::UtxoMeta, CONSUMER_CURSOR_KEY, cursor);
        commit_ordinary(
            self.indexer.store.as_ref(),
            self.generation,
            &fence,
            store_batch,
        )?;
        if self.tail_fence == Some(fence) {
            self.tail_fence = Some(fence.committed());
        }
        Ok(())
    }
}

pub const fn index_format_version() -> u32 {
    u32::from_le_bytes(FORMAT_VERSION_VALUE)
}

fn has_any_index_row<S: KvStore>(store: &S) -> Result<bool, IndexError> {
    for cf in [
        ColumnFamily::TxConfirmed,
        ColumnFamily::Funding,
        ColumnFamily::Spending,
        ColumnFamily::BlockHeaders,
        ColumnFamily::ScriptLive,
        ColumnFamily::IdxMeta,
        ColumnFamily::TxDir,
        ColumnFamily::ScriptDict,
        ColumnFamily::ScriptPost,
        ColumnFamily::SpendDir,
        ColumnFamily::ScriptStats,
        ColumnFamily::Filters,
    ] {
        let mut iter = store.iter_prefix(cf, &[])?;
        if let Some(entry) = iter.next() {
            let _ = entry?;
            return Ok(true);
        }
    }
    Ok(false)
}

const FAMILY_PLANNED_WRITE_BYTES_HISTOGRAM: &str = "index.family_planned_write_bytes";
const FAMILY_LABEL: &str = "family";

const FAMILY_TX_LOOKUP: &str = "tx_lookup";
const FAMILY_SCRIPT_HISTORY: &str = "script_history";
const FAMILY_SCRIPT_LIVE: &str = "script_live";
const FAMILY_HEADERS: &str = "headers";
const FAMILY_TAIL_LOG: &str = "tail_log";
const FAMILY_FILTERS: &str = "filters";

#[expect(clippy::expect_used, reason = "usize metric value fits in u64")]
pub(crate) fn record_family_byte_histograms(family_bytes: &IndexRowBytes) {
    for (label, bytes) in [
        (FAMILY_TX_LOOKUP, family_bytes.tx_lookup),
        (FAMILY_SCRIPT_HISTORY, family_bytes.script_history),
        (FAMILY_SCRIPT_LIVE, family_bytes.script_live),
        (FAMILY_HEADERS, family_bytes.headers),
        (FAMILY_FILTERS, family_bytes.filters),
        (FAMILY_TAIL_LOG, family_bytes.tail_log),
    ] {
        if bytes > 0 {
            metrics::histogram!(FAMILY_PLANNED_WRITE_BYTES_HISTOGRAM, FAMILY_LABEL => label)
                .record(bitcoin_rs_consensus::primitives::u64_to_f64(
                    u64::try_from(bytes).expect("usize fits in u64"),
                ));
        }
    }
}

/// Bytes a forward commit writes outside the planned families: the format
/// marker, the ordinary revision, the watermarks, the generation descriptors,
/// and the consumer cursor at its widest, a full cursor value. The figure
/// comes from the same writers the commit runs.
pub(crate) fn commit_overhead_bytes(capabilities: IndexCapabilities) -> usize {
    let mut batch = BufferedWriteBatch::default();
    batch.put(
        ColumnFamily::UtxoMeta,
        FORMAT_VERSION_KEY,
        &FORMAT_VERSION_VALUE,
    );
    batch.put(
        ColumnFamily::UtxoMeta,
        ORDINARY_STATE_REVISION_KEY,
        &0_u64.to_le_bytes(),
    );
    put_selected_watermarks(
        &mut batch,
        capabilities,
        Some(IndexWatermark {
            height: 0,
            hash: [0; 32],
        }),
    );
    crate::segment::tail::put_generation_descriptors(
        &mut batch,
        capabilities.iter(),
        crate::segment::tail::TailBounds::default(),
    );
    batch.put(
        ColumnFamily::UtxoMeta,
        CONSUMER_CURSOR_KEY,
        &[0_u8; crate::reconcile::CURSOR_BYTE_LEN],
    );
    batch
        .into_ops()
        .iter()
        .map(batch_op_bytes)
        .fold(0_usize, usize::saturating_add)
}

fn batch_op_bytes(op: &BatchOp) -> usize {
    match op {
        BatchOp::Put { key, value, .. } => key.len().saturating_add(value.len()),
        BatchOp::Delete { key, .. } => key.len(),
        BatchOp::DeleteRange { start, end, .. } => start.len().saturating_add(end.len()),
    }
}

/// TxLookup, ScriptHistory, and CompactFilters share one tail and one undo log,
/// so a rollback of any of them at height h is one group rollback. The group is
/// the tail-bound capabilities whose watermark sits at the requested height.
pub(crate) fn tail_rollback_group(
    watermarks: IndexWatermarks,
    requested: IndexCapabilities,
) -> IndexCapabilities {
    let tail_bound = IndexCapabilities::ALL.without(IndexCapability::ScriptLive);
    let requested_height = tail_bound
        .iter()
        .find(|capability| requested.contains(*capability))
        .and_then(|capability| watermarks.get(capability))
        .map(|watermark| watermark.height);

    let Some(height) = requested_height else {
        return requested;
    };
    tail_bound
        .iter()
        .filter(|capability| watermarks.get(*capability).map(|w| w.height) == Some(height))
        .fold(requested, IndexCapabilities::insert)
}

/// A rollback needs the block's header and parent. Tail-bound rows come from the
/// tail's own undo log, so only ScriptLive needs spent scripts to prepare.
pub(crate) fn rollback_prepare_capabilities(capabilities: IndexCapabilities) -> IndexCapabilities {
    if capabilities.contains(IndexCapability::ScriptLive) {
        capabilities
    } else {
        IndexCapabilities::TX_LOOKUP
    }
}

fn refuse_tx_lookup_populated(fence: &IndexWriteFence) -> Result<(), IndexError> {
    match fence.watermarks.tx_lookup {
        Some(actual) => Err(IndexError::WatermarkMismatch {
            expected: None,
            actual: Some(actual),
        }),
        None => Ok(()),
    }
}

fn refuse_script_history_populated<S: KvStore>(
    store: &S,
    fence: &IndexWriteFence,
) -> Result<(), IndexError> {
    if let Some(actual) = fence.watermarks.script_history {
        return Err(IndexError::WatermarkMismatch {
            expected: None,
            actual: Some(actual),
        });
    }
    for cf in [ColumnFamily::Funding, ColumnFamily::Spending] {
        if let Some(entry) = store.iter_prefix(cf, &[])?.next() {
            let _ = entry?;
            return Err(IndexError::ScriptHistoryPopulated);
        }
    }
    Ok(())
}

fn refuse_compact_filters_populated<S: KvStore>(
    store: &S,
    fence: &IndexWriteFence,
) -> Result<(), IndexError> {
    if let Some(actual) = fence.watermarks.compact_filters {
        return Err(IndexError::WatermarkMismatch {
            expected: None,
            actual: Some(actual),
        });
    }
    if let Some(entry) = store
        .iter_prefix(
            ColumnFamily::UtxoMeta,
            super::state::LEGACY_FILTER_ROW_PREFIX,
        )?
        .next()
    {
        let _ = entry?;
        return Err(IndexError::CompactFiltersPopulated);
    }
    if let Some(entry) = store.iter_prefix(ColumnFamily::Filters, &[])?.next() {
        let _ = entry?;
        return Err(IndexError::CompactFiltersPopulated);
    }
    Ok(())
}

/// The merged rows, final watermark, and per-block committed facts with their
/// prepared tail rows, in height order.
type ChainedForward = (PendingRows, IndexWatermark, Vec<PreparedBlock>);

fn chain_forward_blocks(
    batch: PreparedBatch,
    current: Option<IndexWatermark>,
    mut expected_height: u32,
    mut expected_parent: Option<[u8; 32]>,
) -> Result<ChainedForward, IndexError> {
    let mut merged = PendingRows::default();
    let mut last = None;
    let mut blocks = batch.into_blocks();
    let block_count = blocks.len();
    for (block_index, block) in blocks.iter_mut().enumerate() {
        if block.height != expected_height {
            return Err(IndexError::NonContiguousPrepared { watermark: current });
        }
        if let Some(parent) = expected_parent {
            if block.parent_hash != parent {
                return Err(IndexError::NonContiguousPrepared { watermark: current });
            }
        }
        merged.append(std::mem::take(&mut block.rows));
        if block_index + 1 < block_count {
            expected_height = expected_height
                .checked_add(1)
                .ok_or(IndexError::NonContiguousPrepared { watermark: current })?;
        }
        expected_parent = Some(block.hash);
        last = Some(IndexWatermark {
            height: block.height,
            hash: block.hash,
        });
    }
    merged.sort();
    let final_watermark = last.ok_or(IndexError::NonContiguousPrepared { watermark: current })?;
    Ok((merged, final_watermark, blocks))
}

fn validate_cursor_update(cursor: ConsumerCursorUpdate<'_>) -> Result<(), IndexError> {
    match cursor {
        ConsumerCursorUpdate::Set(bytes) if bytes.len() > crate::reconcile::CURSOR_BYTE_LEN => {
            Err(IndexError::CursorLength { len: bytes.len() })
        }
        _ => Ok(()),
    }
}

fn apply_cursor_update(store_batch: &mut BufferedWriteBatch, cursor: ConsumerCursorUpdate<'_>) {
    match cursor {
        ConsumerCursorUpdate::Keep => {}
        ConsumerCursorUpdate::Set(bytes) => {
            store_batch.put(ColumnFamily::UtxoMeta, CONSUMER_CURSOR_KEY, bytes);
        }
        ConsumerCursorUpdate::Clear => {
            store_batch.delete(ColumnFamily::UtxoMeta, CONSUMER_CURSOR_KEY);
        }
    }
}

fn validate_rollback_prev(
    current: IndexWatermark,
    parent_hash: [u8; 32],
    prev: Option<&IndexWatermark>,
) -> Result<(), IndexError> {
    if let Some(prev) = prev {
        let expected_prev_height =
            current
                .height
                .checked_sub(1)
                .ok_or(IndexError::NonContiguousPrepared {
                    watermark: Some(current),
                })?;
        if prev.height != expected_prev_height || prev.hash != parent_hash {
            return Err(IndexError::WatermarkMismatch {
                expected: Some(*prev),
                actual: Some(current),
            });
        }
    } else if current.height != 0 {
        return Err(IndexError::NonContiguousPrepared {
            watermark: Some(current),
        });
    }
    Ok(())
}

fn verify_rollback_header_present<S: KvStore>(
    store: &S,
    generation: u64,
    fence: &IndexWriteFence,
    current: IndexWatermark,
    header: &[u8],
) -> Result<(), IndexError> {
    let header_present = store.get(ColumnFamily::BlockHeaders, header)?.is_some();
    ensure_fence_live(store, generation, fence)?;
    if !header_present {
        return Err(IndexError::MissingWatermarkIdentity {
            height: current.height,
            hash: current.hash,
        });
    }
    Ok(())
}

#[cfg(test)]
mod prepare_from_facts_tests {
    use super::*;

    // PRJ-01
    #[test]
    fn owned_facts_prepare_carries_the_input_identity() -> Result<(), crate::portable::TestError> {
        let block = bitcoin_rs_storage::CommittedBlock {
            height: 7,
            hash: [0x07; 32],
            parent_hash: [0x06; 32],
            header: [0x07; 80],
            txs: vec![bitcoin_rs_storage::committed_facts::TxFacts {
                txid: [0x07; 32],
                offset: 0,
                len: 100,
                inputs: vec![bitcoin_rs_storage::committed_facts::SpentPrevout {
                    txid: [0x06; 32],
                    vout: 0,
                    value: 5_000,
                    script: bitcoin_rs_storage::FactsScript::copy_from_slice(&[0x51]),
                    height: 6,
                    coinbase: false,
                }],
                outputs: vec![bitcoin_rs_storage::committed_facts::CreatedOutput {
                    vout: 0,
                    value: 5_000,
                    script: bitcoin_rs_storage::FactsScript::copy_from_slice(&[0x52]),
                }],
            }],
        };
        let store = std::sync::Arc::new(bitcoin_rs_storage::MemoryKvStore::new());
        let writer = IndexWriter::open(store, 1)?;
        let prepared = writer.prepare_block_from_facts(IndexCapabilities::HISTORICAL, block)?;
        assert_eq!(
            prepared.watermark(),
            IndexWatermark {
                height: 7,
                hash: [0x07; 32]
            }
        );
        Ok(())
    }
}

#[cfg(all(test, feature = "silent-payments"))]
mod tweak_tests {
    use super::*;
    use crate::types::TweakIndexError;
    use bitcoin_rs_consensus::BlockRuleContext;
    use bitcoin_rs_consensus::primitives::{Block, Network, consensus_bytes};
    use bitcoin_rs_storage::{CommittedBlock, MemoryKvStore, PersistFault};
    use std::sync::Arc;

    const SEGWIT: BlockRuleContext = BlockRuleContext {
        segwit_active: true,
    };

    fn facts(height: u32, block: &Block) -> Result<(CommittedBlock, BlockImage), IndexError> {
        let image = parse_body(&consensus_bytes(block))?;
        let committed = super::super::block::committed_tweak_block(
            height,
            *block.block_hash().as_bytes(),
            &image,
            &NoSpentScripts,
        )?;
        Ok((committed, image))
    }

    // IDX-03, IDX-04, IDX-06, IDX-10
    #[test]
    fn tweak_reorg_and_failed_commits_leave_sibling_publications_intact()
    -> Result<(), TweakIndexError> {
        let store = Arc::new(MemoryKvStore::new());
        let mut writer = IndexWriter::open(Arc::clone(&store), 1)?;
        let genesis = Network::Regtest.genesis_block();
        let (first, first_image) = facts(0, &genesis)?;
        let sibling = writer.commit_block(0, first_image.bytes())?;
        let (fence, ordinary) = writer.fenced_watermarks()?;
        assert_eq!(writer.block_tweaks_watermark()?, None);
        let mut child = genesis.clone();
        child.header.prev_blockhash = genesis.block_hash();
        let (second, second_image) = facts(1, &child)?;
        assert!(
            writer
                .commit_block_tweaks(&second, &second_image, SEGWIT, true)
                .is_err()
        );
        let base = writer.commit_block_tweaks(&first, &first_image, SEGWIT, false)?;
        assert_eq!(base, sibling);
        assert!(
            writer
                .indexer()
                .block_tweaks(base, base, false)?
                .transactions
                .is_empty()
        );
        assert!(writer.indexer().block_tweaks(base, base, true).is_err());
        let (orphan, orphan_image) = facts(1, &genesis)?;
        assert!(
            writer
                .commit_block_tweaks(&orphan, &orphan_image, SEGWIT, true)
                .is_err()
        );
        store.arm_persist_fault(PersistFault::FailApply);
        assert!(matches!(
            writer.commit_block_tweaks(&second, &second_image, SEGWIT, true),
            Err(TweakIndexError::Index(IndexError::Storage(_)))
        ));
        assert_eq!(writer.block_tweaks_watermark()?, Some(base));
        let tip = writer.commit_block_tweaks(&second, &second_image, SEGWIT, true)?;
        writer.commit_consumer_cursor(fence, b"other")?;
        assert!(matches!(
            writer.indexer().block_tweaks(base, base, false),
            Err(TweakIndexError::NotReady { .. })
        ));
        assert_eq!(
            writer.indexer().block_tweaks(base, tip, false)?.hash,
            genesis.block_hash()
        );
        assert!(writer.rollback_block_tweaks(base).is_err());
        store.arm_persist_fault(PersistFault::FailApply);
        assert!(writer.rollback_block_tweaks(tip).is_err());
        assert_eq!(writer.block_tweaks_watermark()?, Some(tip));
        assert_eq!(
            writer.indexer().block_tweaks(tip, tip, true)?.hash,
            child.block_hash()
        );
        assert_eq!(writer.rollback_block_tweaks(tip)?, Some(base));
        assert_eq!(
            store.get_bounded(
                ColumnFamily::IdxMeta,
                &super::super::rows::tweak_key(tip.height),
                crate::types::TWEAK_ROW_BYTES,
            )?,
            None
        );
        assert_eq!(
            writer.indexer().block_tweaks(base, base, false)?.hash,
            genesis.block_hash()
        );
        child.header.nonce ^= 1;
        let (fork, fork_image) = facts(1, &child)?;
        let replacement = writer.commit_block_tweaks(&fork, &fork_image, SEGWIT, true)?;
        assert!(matches!(
            writer.indexer().block_tweaks(tip, replacement, true),
            Err(TweakIndexError::NotReady { .. })
        ));
        assert_eq!(writer.rollback_block_tweaks(replacement)?, Some(base));
        assert_eq!(writer.rollback_block_tweaks(base)?, None);
        writer.commit_block_tweaks(&first, &first_image, SEGWIT, false)?;
        writer.reset_block_tweaks()?;
        assert_eq!(writer.block_tweaks_watermark()?, None);
        assert_eq!(writer.watermarks()?, ordinary);
        assert_eq!(
            writer.consumer_cursor()?.as_deref(),
            Some(b"other".as_slice())
        );
        Ok(())
    }

    // IDX-04, IDX-05
    #[test]
    fn resetting_ordinary_capabilities_does_not_drop_tweaks_but_full_reset_does()
    -> Result<(), TweakIndexError> {
        let store = Arc::new(MemoryKvStore::new());
        let writer = IndexWriter::open(Arc::clone(&store), 1)?;
        let genesis = Network::Regtest.genesis_block();
        let (block, image) = facts(0, &genesis)?;
        let tip = writer.commit_block_tweaks(&block, &image, SEGWIT, false)?;
        writer.reset_capabilities(IndexCapabilities::ALL)?;
        assert_eq!(
            writer.indexer().block_tweaks(tip, tip, false)?.hash,
            genesis.block_hash()
        );
        IndexWriter::reset_index(store.as_ref(), 2)?;
        let reopened = IndexWriter::open(store, 2)?;
        assert_eq!(reopened.block_tweaks_watermark()?, None);
        assert!(matches!(
            reopened.indexer().block_tweaks(tip, tip, false),
            Err(TweakIndexError::NotReady { actual: None, .. })
        ));
        Ok(())
    }

    // IDX-03, IDX-05, IDX-10
    #[test]
    fn tweak_rows_preserve_duplicates_and_refuse_damaged_coverage() -> Result<(), TweakIndexError> {
        use bitcoin_hashes::hash160;
        use bitcoin_rs_consensus::primitives::{
            Amount, LockTime, Script, Sequence, Tx, TxIn, TxOut, Witness,
        };
        use sha2::{Digest as _, Sha256};

        let key = [
            2, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ];
        let mut block = Network::Regtest.genesis_block();
        let mut funding = vec![0x76, 0xa9, 20];
        funding.extend_from_slice(hash160::Hash::hash(&key).as_byte_array());
        funding.extend_from_slice(&[0x88, 0xac]);
        block.txs[0].outputs[0].script_pubkey = Script::from_bytes(funding);
        let output = TxOut {
            value: Amount::from_sat(1),
            script_pubkey: Script::from_bytes([&[0x51, 32][..], &[7; 32]].concat()),
        };
        block.txs.push(Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(block.txs[0].txid(), 0),
                script_sig: Script::from_bytes([&[33][..], &key].concat()),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![output.clone(), output],
        });
        block.header.merkle_root =
            bitcoin_rs_chain::chain::regtest_fixture::merkle_root(&block.txs)
                .ok_or(TweakIndexError::Corrupt { height: 0 })?;
        let (committed, image) = facts(0, &block)?;
        let store = Arc::new(MemoryKvStore::new());
        let writer = IndexWriter::open(Arc::clone(&store), 1)?;
        let mark = writer.commit_block_tweaks(&committed, &image, SEGWIT, true)?;
        drop(writer);
        let writer = IndexWriter::open(Arc::clone(&store), 2)?;
        let row = writer.indexer().block_tweaks(mark, mark, true)?;
        let [tx] = row.transactions.as_slice() else {
            return Err(TweakIndexError::Corrupt { height: 0 });
        };
        assert_eq!(tx.txid, block.txs[1].txid());
        assert_eq!(tx.input_public_key_sum, key);
        let mut inputs = bitcoin_rs_consensus::primitives::consensus_bytes(
            &block.txs[1].inputs[0].previous_output,
        );
        inputs.extend_from_slice(&key);
        let tag = Sha256::digest(b"BIP0352/Inputs");
        let expected_hash: [u8; 32] = Sha256::new()
            .chain_update(tag)
            .chain_update(tag)
            .chain_update(inputs)
            .finalize()
            .into();
        assert_eq!(tx.input_hash, expected_hash);
        let scalar = secp256k1::Scalar::from_be_bytes(expected_hash)
            .map_err(|_| TweakIndexError::Corrupt { height: 0 })?;
        let expected_point = secp256k1::PublicKey::from_slice(&key)
            .and_then(|point| point.mul_tweak(&scalar))
            .map_err(|_| TweakIndexError::Corrupt { height: 0 })?;
        assert_eq!(tx.tweak, expected_point.serialize());
        assert_eq!(tx.outputs.len(), 2);
        for (vout, output) in [0, 1].into_iter().zip(&tx.outputs) {
            assert_eq!(output.vout, vout);
            assert_eq!(output.output_key, [7; 32]);
        }
        let row_key = super::super::rows::tweak_key(0);
        let mut remove = store.new_batch();
        remove.delete(ColumnFamily::IdxMeta, &row_key);
        store.write_durable(remove).map_err(IndexError::from)?;
        assert!(matches!(
            writer.indexer().block_tweaks(mark, mark, true),
            Err(TweakIndexError::Corrupt { height: 0 })
        ));
        store
            .put_value(
                ColumnFamily::IdxMeta,
                &row_key,
                vec![0; crate::types::TWEAK_ROW_BYTES + 1].into(),
            )
            .map_err(IndexError::from)?;
        assert!(matches!(
            writer.indexer().block_tweaks(mark, mark, true),
            Err(TweakIndexError::Read(
                bitcoin_rs_storage::BoundedReadError::Limit { .. }
            ))
        ));
        store
            .put(ColumnFamily::IdxMeta, &row_key, &[1, 0])
            .map_err(IndexError::from)?;
        assert!(matches!(
            writer.indexer().block_tweaks(mark, mark, true),
            Err(TweakIndexError::Corrupt { height: 0 })
        ));
        assert!(writer.rollback_block_tweaks(mark).is_err());
        assert_eq!(writer.block_tweaks_watermark()?, Some(mark));
        Ok(())
    }
}
