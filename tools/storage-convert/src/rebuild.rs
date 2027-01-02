use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use bitcoin_rs_consensus::primitives::BlockImage;
use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_consensus::verify_block::check_image_transaction_commitment;
use bitcoin_rs_index::segment::Coverage;
use bitcoin_rs_index::segment::bulk_builder::{BulkSegmentBuilder, StreamingSegmentBuilder};
use bitcoin_rs_index::{IndexCapabilities, IndexResetReport};
use bitcoin_rs_storage::budget::{BudgetCharge, BudgetError, BudgetOwner};
use bitcoin_rs_storage::committed_facts::{
    CommittedBlock, CreatedOutput, FactsScript, SpentPrevout, TxFacts,
};
use bitcoin_rs_storage::durable_head::{DURABLE_HEAD_KEY, DurableHead};
use bitcoin_rs_storage::pruning::ExecutedFrontier;
use bitcoin_rs_storage::utxo::contract::decode_undo_record;
use bitcoin_rs_storage::{
    BlockFilePosition, BlockRecordReader, ColumnFamily, KvStore, StorageBackend, block_undo_key,
};
use bytes::Bytes;
use sha2::{Digest, Sha256};

use crate::error::{ConvertError, ScratchCleanupError};
use crate::fs_util::check_symlink_final_component;
use crate::report::{FamilyResetReport, RebuildIndexReport};
use crate::target::open_destination_store;

use bitcoin_rs_storage::checkpoint::{fs::require_current_schema, open_data_dir};

const BLOCK_FILE_MAGIC: [u8; 4] = *b"BRSZ";
const RECORD_HEADER_LEN: usize = 48;
const RECORD_HEADER_LEN_U64: u64 = 48;
const BLOCK_HEADER_LEN: usize = 80;
const MAX_BLOCK_RECORD_BYTES: usize = 4 * 1024 * 1024;
const MAX_BLOCK_RECORD_BYTES_U64: u64 = 4 * 1024 * 1024;
const ZERO_HASH: [u8; 32] = [0u8; 32];

fn block_file_number(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("blk")?.strip_suffix(".dat")?;
    if digits.len() < 5 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Refuses any reservation past `cap`, so the index builder spills sorted runs instead of exceeding the operator's budget.
struct RebuildBudget {
    cap: u64,
    ledger: Mutex<RebuildLedger>,
    refusals: AtomicU64,
}

#[derive(Default)]
struct RebuildLedger {
    reserved: u64,
    charged: u64,
}

impl RebuildBudget {
    fn new(cap: u64) -> Self {
        Self {
            cap,
            ledger: Mutex::new(RebuildLedger::default()),
            refusals: AtomicU64::new(0),
        }
    }

    fn refusals(&self) -> u64 {
        self.refusals.load(Ordering::SeqCst)
    }

    fn lock(&self) -> MutexGuard<'_, RebuildLedger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn headroom(&self, ledger: &RebuildLedger) -> u64 {
        self.cap
            .saturating_sub(ledger.reserved.saturating_add(ledger.charged))
    }
}

impl BudgetCharge for RebuildBudget {
    fn reserve_bytes(&self, _owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
        let mut ledger = self.lock();
        if bytes > self.headroom(&ledger) {
            self.refusals.fetch_add(1, Ordering::SeqCst);
            return Err(BudgetError::BudgetExhausted);
        }
        ledger.reserved = ledger.reserved.saturating_add(bytes);
        Ok(())
    }

    fn allocate_bytes(&self, _owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
        let mut ledger = self.lock();
        if bytes > ledger.reserved {
            return Err(BudgetError::UnreservedAllocation);
        }
        ledger.reserved = ledger.reserved.saturating_sub(bytes);
        ledger.charged = ledger.charged.saturating_add(bytes);
        Ok(())
    }

    fn release_bytes(&self, _owner: BudgetOwner, bytes: u64) {
        let mut ledger = self.lock();
        ledger.charged = ledger.charged.saturating_sub(bytes);
    }

    fn available_bytes(&self, _owner: BudgetOwner) -> u64 {
        let ledger = self.lock();
        self.headroom(&ledger)
    }

    fn ensure_available_bytes(&self, owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
        if bytes > self.available_bytes(owner) {
            return Err(BudgetError::BudgetExhausted);
        }
        Ok(())
    }
}

#[must_use]
struct Scratch {
    path: PathBuf,
    created_parent: bool,
}

impl Scratch {
    fn create(parent: &Path) -> Result<Self, ConvertError> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(io::Error::other)
            .map_err(ConvertError::ScratchCreation)?;
        let path = parent.join(format!("run-{}", hex(&nonce)));
        let created_parent = match std::fs::create_dir(parent) {
            Ok(()) => true,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && parent.is_dir() => false,
            Err(error) => return Err(ConvertError::ScratchCreation(error)),
        };
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        if let Err(error) = builder.create(&path) {
            if created_parent && let Err(cleanup) = std::fs::remove_dir(parent) {
                return Err(ConvertError::ScratchCreationRollback {
                    source: error,
                    cleanup: ScratchCleanupError {
                        path: parent.to_owned(),
                        source: cleanup,
                    },
                });
            }
            return Err(ConvertError::ScratchCreation(error));
        }
        Ok(Self {
            path,
            created_parent,
        })
    }

    fn cleanup(self, parent: &Path) -> Result<(), ScratchCleanupError> {
        std::fs::remove_dir_all(&self.path).map_err(|source| ScratchCleanupError {
            path: self.path,
            source,
        })?;
        if self.created_parent {
            std::fs::remove_dir(parent).map_err(|source| ScratchCleanupError {
                path: parent.to_owned(),
                source,
            })?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Staging,
    Reset,
    Ingestion,
    Publication,
}

impl std::fmt::Display for Phase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let consequence = match self {
            Self::Staging => "staging failed; the existing index was not reset",
            Self::Reset => {
                "reset failed; the old index may have been replaced; rerun rebuild-index offline"
            }
            Self::Ingestion => {
                "ingestion failed after reset; the index is incomplete; rerun rebuild-index offline"
            }
            Self::Publication => {
                "publication failed after reset; publication is unconfirmed; rerun rebuild-index offline"
            }
        };
        f.write_str(consequence)
    }
}

#[cfg(test)]
type Interrupt<'a> = dyn Fn(Phase, &dyn KvStore, &Path) -> io::Result<()> + 'a;

struct RebuildRun<'a> {
    store: &'a dyn KvStore,
    scratch: &'a Path,
    phase: Phase,
    #[cfg(test)]
    interrupt: Option<&'a Interrupt<'a>>,
}

pub(crate) struct RecordRef {
    hash: [u8; 32],
    parent: [u8; 32],
    pub(crate) height: u32,
    position: BlockFilePosition,
}

pub(crate) struct BlockArchive {
    blocks_dir: PathBuf,
    pub(crate) records: HashMap<[u8; 32], RecordRef>,
}

type PrevoutMap = HashMap<([u8; 32], u32), (u64, FactsScript, u32, bool)>;

pub(crate) fn run_rebuild_index(
    datadir: &Path,
    budget_bytes: usize,
) -> Result<RebuildIndexReport, ConvertError> {
    rebuild_index(
        datadir,
        budget_bytes,
        &mut io::stderr(),
        #[cfg(test)]
        None,
    )
}

fn rebuild_index(
    datadir: &Path,
    budget_bytes: usize,
    warnings: &mut dyn io::Write,
    #[cfg(test)] interrupt: Option<&Interrupt<'_>>,
) -> Result<RebuildIndexReport, ConvertError> {
    if !datadir.is_dir() {
        return Err(ConvertError::InvalidOperation(format!(
            "datadir '{}' is not a directory",
            datadir.display()
        )));
    }
    let _lock = bitcoin_rs_storage::data_dir_lock::DataDirLock::acquire(datadir)?;
    read_datadir_epoch(datadir)?;
    let reset_intent = datadir.join(".txindex.reset");
    match std::fs::symlink_metadata(&reset_intent) {
        Ok(_) => return Err(ConvertError::PendingIndexReset(reset_intent)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let txindex_dir = datadir.join("txindex");
    check_symlink_final_component(&txindex_dir)?;
    if !txindex_dir.is_dir() {
        return Err(ConvertError::InvalidOperation(format!(
            "datadir '{}' has no txindex namespace to rebuild",
            datadir.display()
        )));
    }
    let chainstate_dir = datadir.join("chainstate");
    let engine = detect_engine(&txindex_dir, &chainstate_dir, datadir)?;
    let store = open_destination_store(&txindex_dir, engine)?;
    let chainstate_store: Option<Box<dyn KvStore>> =
        if read_optional_dir(&chainstate_dir)?.is_some() {
            Some(open_destination_store(&chainstate_dir, engine)?)
        } else {
            None
        };
    let scratch_dir = datadir.join("txindex_rebuild_scratch");
    check_symlink_final_component(&scratch_dir)?;
    let scratch = Scratch::create(&scratch_dir)?;
    let budget = std::sync::Arc::new(RebuildBudget::new(
        u64::try_from(budget_bytes).unwrap_or(u64::MAX),
    ));
    let mut run = RebuildRun {
        store: store.as_ref(),
        scratch: &scratch.path,
        phase: Phase::Staging,
        #[cfg(test)]
        interrupt,
    };
    let result = run
        .build(datadir, chainstate_store.as_deref(), &budget)
        .map_err(|source| ConvertError::RebuildPhase {
            phase: run.phase,
            source: Box::new(source),
        });
    if let Err(error) = scratch.cleanup(&scratch_dir) {
        let outcome = if result.is_ok() {
            "index published; do not repeat the reset for cleanup"
        } else {
            "rebuild failed"
        };
        if let Err(write_error) = writeln!(
            warnings,
            "rebuild-index: {outcome}; scratch cleanup failed at {error}"
        ) {
            return Err(match result {
                Ok(_) => ConvertError::PublishedCleanupWarning {
                    cleanup: error,
                    warning: write_error,
                },
                Err(source) => ConvertError::RebuildCleanupWarning {
                    source: Box::new(source),
                    cleanup: error,
                    warning: write_error,
                },
            });
        }
    }
    let (reset, blocks) = result?;

    Ok(RebuildIndexReport {
        datadir: datadir.display().to_string(),
        engine: engine.as_str().to_owned(),
        format_version: reset.format_version,
        blocks,
        budget_refusals: budget.refusals(),
        families: reset
            .families
            .into_iter()
            .map(|(cf, rows_removed)| FamilyResetReport {
                family: cf.name().to_owned(),
                rows_removed,
            })
            .collect(),
    })
}

impl RebuildRun<'_> {
    fn enter(&mut self, phase: Phase) -> Result<(), ConvertError> {
        self.phase = phase;
        #[cfg(test)]
        if let Some(interrupt) = self.interrupt {
            interrupt(phase, self.store, self.scratch)?;
        }
        Ok(())
    }

    fn build(
        &mut self,
        datadir: &Path,
        chainstate: Option<&dyn KvStore>,
        budget: &std::sync::Arc<RebuildBudget>,
    ) -> Result<(IndexResetReport, u64), ConvertError> {
        let head = load_durable_head(chainstate)?;
        let floor = match chainstate {
            Some(store) => ExecutedFrontier::reconstruct(store)?.height(),
            None => 0,
        };
        let archive = scan_archive(&datadir.join("blocks"))?;
        let canonical = canonical_chain(&archive, head, floor)?;
        let gen_id = 1u64;
        let builder = BulkSegmentBuilder::new(budget.clone(), None, self.scratch.to_path_buf());
        let from_genesis = canonical
            .first()
            .is_some_and(|hash| archive.records[hash].height == 0);
        let capabilities = IndexCapabilities::TX_AND_SCRIPTS.with_compact_filters(from_genesis);
        let builder = if from_genesis {
            builder
        } else {
            builder.without_filter()
        };
        let mut stream = builder.stream(gen_id);
        let mut blocks = 0u64;
        let mut tx_total = 0usize;
        let mut reader = BlockRecordReader::new(&archive.blocks_dir);
        for hash in canonical {
            let block = committed_block(chainstate, &archive, &hash, &mut reader)?;
            tx_total = tx_total.saturating_add(block.txs.len());
            stream.push_block(&block)?;
            blocks = blocks.saturating_add(1);
        }
        drop(reader);
        drop(archive);
        let (reset, coverage) = self.replace_index((blocks != 0).then_some(&mut stream))?;
        drop(stream);
        self.enter(Phase::Publication)?;
        bitcoin_rs_index::segment::publish_bulk_generation(
            self.store,
            gen_id,
            coverage,
            u32::try_from(tx_total).unwrap_or(u32::MAX),
            capabilities,
        )?;
        Ok((reset, blocks))
    }

    fn replace_index(
        &mut self,
        stream: Option<&mut StreamingSegmentBuilder>,
    ) -> Result<(IndexResetReport, Coverage), ConvertError> {
        let store = self.store;
        let prepared = stream
            .map(|builder| builder.prepare_ingest(store))
            .transpose()?;
        self.enter(Phase::Reset)?;
        let reset = bitcoin_rs_index::reset_offline(store)?;
        self.enter(Phase::Ingestion)?;
        let coverage = match prepared {
            Some(rows) => rows.ingest()?,
            None => Coverage::new(0, 0, [0u8; 32]),
        };
        Ok((reset, coverage))
    }
}

pub(crate) fn detect_engine(
    txindex_dir: &Path,
    chainstate_dir: &Path,
    datadir: &Path,
) -> Result<StorageBackend, ConvertError> {
    if let Some(engine) = bitcoin_rs_storage::detect_engine(txindex_dir)? {
        return Ok(engine);
    }
    if let Some(engine) = bitcoin_rs_storage::detect_engine(chainstate_dir)? {
        return Ok(engine);
    }
    Err(ConvertError::IncompatibleData(format!(
        "cannot detect storage engine for datadir '{}': txindex is empty and chainstate engine is missing or unrecognized",
        datadir.display()
    )))
}

pub(crate) fn read_datadir_epoch(datadir: &Path) -> Result<(), ConvertError> {
    let data = open_data_dir(datadir)?;
    match require_current_schema(&data) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(ConvertError::UnknownEpoch(0)),
        result => result.map_err(ConvertError::Io),
    }
}

fn load_durable_head(store: Option<&dyn KvStore>) -> Result<Option<DurableHead>, ConvertError> {
    let Some(store) = store else {
        return Ok(None);
    };
    let Some(bytes) = store.get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)? else {
        return Ok(None);
    };
    DurableHead::decode(&bytes).map(Some).ok_or_else(|| {
        ConvertError::IncompatibleData("chainstate durable head is unreadable".to_owned())
    })
}

fn read_optional_dir(path: &Path) -> io::Result<Option<std::fs::ReadDir>> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => std::fs::read_dir(path).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(crate) fn scan_archive(blocks_dir: &Path) -> Result<BlockArchive, ConvertError> {
    let mut files = Vec::new();
    if let Some(entries) = read_optional_dir(blocks_dir)? {
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("blk") && name.ends_with(".dat") {
                files.push(entry.path());
            }
        }
        files.sort_unstable();
    }
    let mut records = HashMap::new();
    let mut blocks = BlockRecordReader::new(blocks_dir);
    for path in &files {
        scan_block_file(path, &mut blocks, &mut records)?;
    }
    Ok(BlockArchive {
        blocks_dir: blocks_dir.to_path_buf(),
        records,
    })
}

fn scan_block_file(
    path: &Path,
    blocks: &mut BlockRecordReader,
    records: &mut HashMap<[u8; 32], RecordRef>,
) -> Result<(), ConvertError> {
    let file_name = path.display().to_string();
    let file_no = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| {
            block_file_number(name).filter(|number| name == format!("blk{number:05}.dat"))
        })
        .ok_or_else(|| {
            ConvertError::IncompatibleData(format!("invalid block file name '{file_name}'"))
        })?;
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let mut offset = 0u64;
    let mut index = 0u64;
    while offset < file_len {
        let (record, end) = read_frame(
            &mut reader,
            blocks,
            file_no,
            &file_name,
            index,
            offset,
            file_len,
        )?;
        index_record(records, record)?;
        offset = end;
        index += 1;
    }
    Ok(())
}

fn read_frame(
    reader: &mut BufReader<File>,
    blocks: &mut BlockRecordReader,
    file_no: u32,
    file_name: &str,
    index: u64,
    offset: u64,
    file_len: u64,
) -> Result<(RecordRef, u64), ConvertError> {
    let truncated = || ConvertError::TruncatedBlockRecord {
        file: file_name.to_owned(),
        index,
    };
    if file_len - offset < RECORD_HEADER_LEN_U64 {
        return Err(truncated());
    }
    let mut header = [0u8; RECORD_HEADER_LEN];
    reader.read_exact(&mut header)?;
    if header[..4] != BLOCK_FILE_MAGIC {
        return Err(ConvertError::BadBlockMagic {
            file: file_name.to_owned(),
            index,
        });
    }
    let len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let height = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&header[12..44]);
    let len_usize = usize::try_from(len).map_err(|_| ConvertError::OversizeBlockRecord {
        file: file_name.to_owned(),
        index,
        len,
        max: MAX_BLOCK_RECORD_BYTES_U64,
    })?;
    if len_usize > MAX_BLOCK_RECORD_BYTES {
        return Err(ConvertError::OversizeBlockRecord {
            file: file_name.to_owned(),
            index,
            len,
            max: MAX_BLOCK_RECORD_BYTES_U64,
        });
    }
    if len_usize < BLOCK_HEADER_LEN {
        return Err(ConvertError::UnparseableBlock {
            height,
            hash: hex(&hash),
            reason: "record body is shorter than a block header".to_owned(),
        });
    }
    let stored_len = u32::from_le_bytes([header[44], header[45], header[46], header[47]]);
    let record_end = offset
        .checked_add(RECORD_HEADER_LEN_U64)
        .and_then(|header_end| header_end.checked_add(u64::from(stored_len)))
        .filter(|end| *end <= file_len)
        .ok_or_else(truncated)?;
    let position = BlockFilePosition {
        file_no,
        offset,
        len,
    };
    let body_header: [u8; BLOCK_HEADER_LEN] = blocks
        .read(position, height, hash, Some(80))?
        .and_then(|prefix| prefix.try_into().ok())
        .ok_or_else(truncated)?;
    let computed = double_sha256(&body_header);
    if computed != hash {
        return Err(ConvertError::BlockHashMismatch {
            height,
            recorded: hex(&hash),
            computed: hex(&computed),
        });
    }
    let mut parent = [0u8; 32];
    parent.copy_from_slice(&body_header[4..36]);
    reader.seek_relative(i64::from(stored_len))?;
    Ok((
        RecordRef {
            hash,
            parent,
            height,
            position,
        },
        record_end,
    ))
}

fn index_record(
    records: &mut HashMap<[u8; 32], RecordRef>,
    record: RecordRef,
) -> Result<(), ConvertError> {
    match records.entry(record.hash) {
        Entry::Occupied(existing) => {
            let existing = existing.get();
            if existing.parent != record.parent
                || existing.height != record.height
                || existing.position.len != record.position.len
            {
                return Err(ConvertError::ConflictingBlockRecord {
                    height: record.height,
                    hash: hex(&record.hash),
                });
            }
        }
        Entry::Vacant(slot) => {
            slot.insert(record);
        }
    }
    Ok(())
}

fn canonical_chain(
    archive: &BlockArchive,
    head: Option<DurableHead>,
    floor: u32,
) -> Result<Vec<[u8; 32]>, ConvertError> {
    let Some(head) = head else {
        if archive.records.is_empty() {
            return Ok(Vec::new());
        }
        return Err(ConvertError::MissingDurableHead);
    };
    if floor > head.height {
        return Err(ConvertError::PruneFrontierAboveHead {
            frontier: floor,
            height: head.height,
        });
    }
    if head.height == 0 {
        return Ok(Vec::new());
    }
    let mut chain = Vec::new();
    let mut cursor = head.tip.to_le_bytes();
    let mut height = head.height;
    loop {
        let Some(record) = archive.records.get(&cursor) else {
            return Err(ConvertError::MissingCanonicalBlock {
                height,
                hash: hex(&cursor),
                frontier: floor,
            });
        };
        if record.height != height {
            return Err(ConvertError::BlockHeightMismatch {
                recorded: record.height,
                expected: height,
                hash: hex(&cursor),
            });
        }
        chain.push(cursor);
        if record.parent == ZERO_HASH {
            if height != 0 {
                return Err(ConvertError::CanonicalChainBroken {
                    height,
                    hash: hex(&cursor),
                    reason: "the record claims the zero parent above height zero",
                });
            }
            break;
        }
        if height == 0 {
            return Err(ConvertError::CanonicalChainBroken {
                height,
                hash: hex(&cursor),
                reason: "the record claims a parent below height zero",
            });
        }
        if height == floor {
            break;
        }
        height -= 1;
        cursor = record.parent;
    }
    chain.reverse();
    Ok(chain)
}

fn committed_block(
    store: Option<&dyn KvStore>,
    archive: &BlockArchive,
    hash: &[u8; 32],
    reader: &mut BlockRecordReader,
) -> Result<CommittedBlock, ConvertError> {
    let record = archive.records.get(hash).ok_or_else(|| {
        ConvertError::IncompatibleData(
            "canonical block is absent from the archive index".to_owned(),
        )
    })?;
    let body = record.read_body(reader)?;
    let image = BlockImage::from_raw(Bytes::from(body)).map_err(|error| {
        ConvertError::UnparseableBlock {
            height: record.height,
            hash: hex(hash),
            reason: error.to_string(),
        }
    })?;
    let computed = image.block_hash().0.to_le_bytes();
    if computed != *hash {
        return Err(ConvertError::BlockHashMismatch {
            height: record.height,
            recorded: hex(hash),
            computed: hex(&computed),
        });
    }
    check_image_transaction_commitment(&image).map_err(|source| {
        ConvertError::BlockTransactionCommitment {
            height: record.height,
            hash: hex(hash),
            source,
        }
    })?;
    let mut prevouts = load_undo_prevouts(store, record.height, *hash, &image)?;
    let txs = (0..image.tx_count())
        .map(|index| tx_facts(&image, index, record.height, hash, &mut prevouts))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(CommittedBlock {
        height: record.height,
        hash: *hash,
        parent_hash: image.header().prev_blockhash.0.to_le_bytes(),
        header: image.header_bytes(),
        txs,
    })
}

fn tx_facts(
    image: &BlockImage,
    index: usize,
    height: u32,
    block_hash: &[u8; 32],
    prevouts: &mut PrevoutMap,
) -> Result<TxFacts, ConvertError> {
    let tx = image.tx(index);
    let txid = *tx.txid().as_bytes();
    let coinbase = tx.is_coinbase();
    let inputs = if coinbase {
        Vec::new()
    } else {
        tx_inputs(&tx, height, block_hash, prevouts)?
    };
    let outputs = tx_outputs(&tx, txid, height, coinbase, prevouts)?;
    Ok(TxFacts {
        txid,
        offset: tx.layout().span().start(),
        len: tx.layout().span().len(),
        inputs,
        outputs,
    })
}

fn tx_inputs(
    tx: &bitcoin_rs_consensus::primitives::TransactionView<'_>,
    height: u32,
    block_hash: &[u8; 32],
    prevouts: &PrevoutMap,
) -> Result<Vec<SpentPrevout>, ConvertError> {
    let mut inputs = Vec::with_capacity(tx.input_count());
    for index in 0..tx.input_count() {
        let outpoint = tx.input_outpoint(index);
        let prev_txid = *outpoint.txid.as_bytes();
        let (value, script, coin_height, coinbase) = prevouts
            .get(&(prev_txid, outpoint.vout))
            .cloned()
            .ok_or_else(|| ConvertError::MissingUndoRow {
                height,
                hash: hex(block_hash),
                txid: hex(&prev_txid),
                vout: outpoint.vout,
            })?;
        inputs.push(SpentPrevout {
            txid: prev_txid,
            vout: outpoint.vout,
            value,
            script,
            height: coin_height,
            coinbase,
        });
    }
    Ok(inputs)
}

fn tx_outputs(
    tx: &bitcoin_rs_consensus::primitives::TransactionView<'_>,
    txid: [u8; 32],
    height: u32,
    coinbase: bool,
    prevouts: &mut PrevoutMap,
) -> Result<Vec<CreatedOutput>, ConvertError> {
    let mut outputs = Vec::with_capacity(tx.output_count());
    for index in 0..tx.output_count() {
        let vout = u32::try_from(index).map_err(|_| span_overflow())?;
        let script = FactsScript::copy_from_slice(tx.output_script(index));
        let value = tx.output_value(index).to_sat();
        prevouts.insert((txid, vout), (value, script.clone(), height, coinbase));
        outputs.push(CreatedOutput {
            vout,
            value,
            script,
        });
    }
    Ok(outputs)
}

fn span_overflow() -> ConvertError {
    ConvertError::IncompatibleData("transaction span exceeds u32".to_owned())
}

pub(crate) fn read_record_body(
    archive: &BlockArchive,
    record: &RecordRef,
) -> Result<Vec<u8>, ConvertError> {
    record.read_body(&mut BlockRecordReader::new(&archive.blocks_dir))
}

impl RecordRef {
    fn read_body(&self, reader: &mut BlockRecordReader) -> Result<Vec<u8>, ConvertError> {
        reader
            .read(self.position, self.height, self.hash, None)?
            .ok_or_else(|| {
                ConvertError::IncompatibleData("archive block file is absent".to_owned())
            })
    }
}

fn load_undo_prevouts(
    store: Option<&dyn KvStore>,
    height: u32,
    hash: [u8; 32],
    image: &BlockImage,
) -> Result<PrevoutMap, ConvertError> {
    let mut prevouts = PrevoutMap::new();
    let Some(store) = store else {
        return Ok(prevouts);
    };
    let block_hash = Hash256::from_le_bytes(&hash);
    let Some(bytes) = store.get(ColumnFamily::UndoData, &block_undo_key(height, block_hash))?
    else {
        return Ok(prevouts);
    };
    let inputs = bitcoin_rs_storage::utxo::contract::block_image_input_outpoints(image);
    let batch = decode_undo_record(&bytes, block_hash, &inputs).map_err(|source| {
        ConvertError::UnreadableUndoRow {
            height,
            hash: hex(&hash),
            source,
        }
    })?;
    for add in batch.restores() {
        prevouts.insert(
            (*add.outpoint.txid.as_bytes(), add.outpoint.vout),
            (
                add.txout.value.to_sat(),
                FactsScript::copy_from_slice(&add.txout.script_pubkey),
                add.height,
                add.coinbase,
            ),
        );
    }
    Ok(prevouts)
}

fn double_sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(Sha256::digest(bytes));
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Arc;

    use bitcoin_rs_consensus::primitives::Network;
    use bitcoin_rs_index::{
        IndexCapability, IndexReader as _, IndexWatermarks, IndexWriter, Indexer,
    };
    use bitcoin_rs_storage::checkpoint::CURRENT_SCHEMA_VERSION;
    use bitcoin_rs_storage::{FlatFileBlockStore, KvPair, PersistFault, RocksDbStore};

    #[derive(Debug, thiserror::Error)]
    enum TestError {
        #[error("convert error: {0}")]
        Convert(#[from] ConvertError),
        #[error("io error: {0}")]
        Io(#[from] io::Error),
        #[error("storage error: {0}")]
        Storage(#[from] bitcoin_rs_storage::StorageError),
        #[error("index error: {0}")]
        Index(#[from] bitcoin_rs_index::IndexError),
        #[error("regtest fixture error: {0}")]
        RegtestFixture(#[from] bitcoin_rs_chain::chain::regtest_fixture::RegtestFixtureError),
        #[error("utf-8 error: {0}")]
        Utf8(#[from] std::string::FromUtf8Error),
        #[error("assertion failed: {0}")]
        Assertion(String),
    }

    impl From<&str> for TestError {
        fn from(message: &str) -> Self {
            Self::Assertion(message.to_owned())
        }
    }

    type TestResult<T = ()> = Result<T, TestError>;
    type Rows = Vec<(ColumnFamily, Vec<KvPair>)>;

    fn all_rows(path: &Path) -> Result<Rows, ConvertError> {
        let store = RocksDbStore::open(path)?;
        let mut rows = Vec::new();
        for &family in ColumnFamily::ALL {
            rows.push((
                family,
                store.iter_prefix(family, &[])?.collect::<Result<_, _>>()?,
            ));
        }
        Ok(rows)
    }

    fn generation(path: &Path) -> TestResult<(Rows, IndexWatermarks, [u32; 3])> {
        let rows = all_rows(path)?;
        let store = Arc::new(RocksDbStore::open(path)?);
        let mut writer = IndexWriter::open(store, 1)?;
        let (_, marks) = writer.fenced_watermarks()?;
        let snapshot = writer.snapshot()?;
        let caps = [
            IndexCapability::TxLookup,
            IndexCapability::ScriptHistory,
            IndexCapability::CompactFilters,
        ];
        let mut floors = [0; 3];
        for (floor, cap) in floors.iter_mut().zip(caps) {
            assert!(snapshot.capability_published(cap)?);
            *floor = snapshot.capability_floor(cap)?;
        }
        Ok((rows, marks, floors))
    }

    fn disposable_archive(datadir: &Path) -> TestResult {
        use bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at;

        fs::write(
            datadir.join("CURRENT_SCHEMA"),
            format!("{CURRENT_SCHEMA_VERSION}\n"),
        )?;
        drop(RocksDbStore::open(datadir.join("txindex"))?);
        let genesis = BlockImage::from_local(Network::Regtest.genesis_block());
        let child = BlockImage::from_local(mined_regtest_child_at(genesis.block_hash(), 1)?);
        let files = FlatFileBlockStore::open(datadir)?;
        files.append(
            0,
            genesis.block_hash().0.to_le_bytes(),
            genesis.bytes().as_ref(),
        )?;
        files.append(
            1,
            child.block_hash().0.to_le_bytes(),
            child.bytes().as_ref(),
        )?;
        let head = DurableHead {
            commit_id: 1,
            height: 1,
            tip: child.block_hash().0,
            chain_tx_count: 2,
            body_extent: None,
            undo_extent: None,
        };
        let store = RocksDbStore::open(datadir.join("chainstate"))?;
        let mut batch = store.new_batch();
        batch.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head.encode());
        batch.put(ColumnFamily::Coins, b"retained", b"coin");
        store.write_durable(batch)?;
        Ok(())
    }

    fn remove_last_staged_table(scratch: &Path) -> io::Result<()> {
        let mut tables = Vec::new();
        for entry in fs::read_dir(scratch)? {
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "sst") {
                let serial = path
                    .file_stem()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_prefix("ingest-"))
                    .and_then(|name| name.split_once('-'))
                    .and_then(|(serial, _)| serial.parse::<u64>().ok())
                    .ok_or_else(|| io::Error::other("invalid staged table serial"))?;
                tables.push((serial, path));
            }
        }
        assert!(tables.len() >= 2, "need at least two populated families");
        let (_, last) = tables
            .into_iter()
            .max()
            .ok_or_else(|| io::Error::other("no staged tables"))?;
        fs::remove_file(last)
    }

    fn assert_unpublished(index: &Path, phase: Phase) -> TestResult {
        let store = Arc::new(RocksDbStore::open(index)?);
        assert_eq!(store.get(ColumnFamily::Funding, b"prior")?, None);
        let has_tx = store
            .iter_prefix(ColumnFamily::TxDir, &[])?
            .next()
            .transpose()?
            .is_some();
        assert_eq!(has_tx, phase != Phase::Reset);
        let has_filters = store
            .iter_prefix(ColumnFamily::Filters, &[])?
            .next()
            .transpose()?
            .is_some();
        assert_eq!(has_filters, phase == Phase::Publication);
        assert_eq!(
            Indexer::new(store).watermarks()?,
            IndexWatermarks::default()
        );
        Ok(())
    }

    // IDX-10
    #[test]
    fn interrupted_rebuild_never_syncs_partial_rows_and_reruns_to_clean_generation() -> TestResult {
        let root = tempfile::tempdir()?;
        let datadir = root.path();
        disposable_archive(datadir)?;
        let chain = datadir.join("chainstate");
        let index = datadir.join("txindex");
        let original = all_rows(&chain)?;
        run_rebuild_index(datadir, 1 << 20)?;
        let clean = generation(&index)?;
        assert_eq!(clean.1.tx_lookup.map(|mark| mark.height), Some(1));
        assert_eq!(clean.1.script_history, clean.1.tx_lookup);
        assert_eq!(clean.1.compact_filters, clean.1.tx_lookup);
        assert_eq!(clean.2, [0; 3]);
        assert_eq!(all_rows(&chain)?, original);

        for (phase, fault, label) in [
            (Phase::Reset, Some(PersistFault::FailApply), "reset"),
            (Phase::Reset, Some(PersistFault::FailSync), "reset"),
            (Phase::Ingestion, None, "ingestion"),
            (
                Phase::Publication,
                Some(PersistFault::FailApply),
                "publication",
            ),
            (
                Phase::Publication,
                Some(PersistFault::FailSync),
                "publication",
            ),
        ] {
            let store = RocksDbStore::open(&index)?;
            let mut batch = store.new_batch();
            batch.put(ColumnFamily::Funding, b"prior", b"index");
            store.write_durable(batch)?;
            drop(store);
            let prior = all_rows(&index)?;
            let interrupt = |at: Phase, store: &dyn KvStore, scratch: &Path| {
                if at != phase {
                    return Ok(());
                }
                match fault {
                    Some(fault) => store.arm_persist_fault(fault),
                    None => remove_last_staged_table(scratch)?,
                }
                Ok(())
            };
            let mut warnings = Vec::new();
            let error = rebuild_index(datadir, 1 << 20, &mut warnings, Some(&interrupt))
                .err()
                .ok_or("interruption did not reach the requested operation")?;
            assert!(std::error::Error::source(&error).is_some());
            let error = error.to_string();
            assert!(
                error.contains(label) && error.contains("rebuild-index"),
                "{error}"
            );
            assert!(warnings.is_empty());
            assert!(!datadir.join("txindex_rebuild_scratch").try_exists()?);
            assert_eq!(all_rows(&chain)?, original);
            if phase == Phase::Reset && fault == Some(PersistFault::FailApply) {
                assert_eq!(all_rows(&index)?, prior);
            } else if phase == Phase::Publication && fault == Some(PersistFault::FailSync) {
                assert_eq!(generation(&index)?, clean);
            } else {
                assert_unpublished(&index, phase)?;
            }
            run_rebuild_index(datadir, 1 << 20)?;
            assert_eq!(generation(&index)?, clean);
            assert_eq!(all_rows(&chain)?, original);
        }
        Ok(())
    }

    // IDX-10
    #[test]
    fn failed_cleanup_warning_keeps_the_publication_outcome() -> TestResult {
        for fail_publication in [true, false] {
            let root = tempfile::tempdir()?;
            disposable_archive(root.path())?;
            let interrupt = |phase: Phase, store: &dyn KvStore, run: &Path| {
                if phase == Phase::Publication {
                    fs::remove_dir(run)?;
                    fs::write(run, b"residue")?;
                    if fail_publication {
                        store.arm_persist_fault(PersistFault::FailApply);
                    }
                }
                Ok(())
            };
            let mut sink = &mut [][..];
            let error = rebuild_index(root.path(), 1 << 20, &mut sink, Some(&interrupt))
                .err()
                .ok_or("expected cleanup warning failure")?;
            let source = std::error::Error::source(&error).ok_or("missing failure source")?;
            assert!(source.source().is_some());
            let (cleanup, warning) = match error {
                ConvertError::RebuildCleanupWarning {
                    source,
                    cleanup,
                    warning,
                } if fail_publication => {
                    assert!(matches!(
                        *source,
                        ConvertError::RebuildPhase {
                            phase: Phase::Publication,
                            ..
                        }
                    ));
                    (cleanup, warning)
                }
                ConvertError::PublishedCleanupWarning { cleanup, warning } if !fail_publication => {
                    let (_, marks, _) = generation(&root.path().join("txindex"))?;
                    assert_eq!(marks.tx_lookup.map(|mark| mark.height), Some(1));
                    (cleanup, warning)
                }
                other => return Err(other.into()),
            };
            assert_eq!(warning.kind(), io::ErrorKind::WriteZero);
            assert_eq!(fs::read(cleanup.path)?, b"residue");
        }
        Ok(())
    }

    #[test]
    fn cleanup_residue_is_reported_separately_from_publication() -> TestResult {
        let root = tempfile::tempdir()?;
        disposable_archive(root.path())?;
        let scratch = root.path().join("txindex_rebuild_scratch");
        fs::create_dir(&scratch)?;
        let sentinel = scratch.join("keep");
        fs::write(&sentinel, b"existing")?;
        let mut previous = None;
        for fail_publication in [false, true] {
            let interrupt = |phase: Phase, store: &dyn KvStore, run: &Path| {
                if phase != Phase::Publication {
                    return Ok(());
                }
                fs::remove_dir(run)?;
                fs::write(run, b"residue")?;
                if fail_publication {
                    store.arm_persist_fault(PersistFault::FailApply);
                }
                Ok(())
            };
            let mut warnings = Vec::new();
            let result = rebuild_index(root.path(), 1 << 20, &mut warnings, Some(&interrupt));
            let warnings = String::from_utf8(warnings)?;
            let residue = fs::read_dir(&scratch)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .find(|path| path != &sentinel && Some(path) != previous.as_ref())
                .ok_or("missing reported residue")?;
            assert_eq!(fs::read(&sentinel)?, b"existing");
            assert_eq!(fs::read(&residue)?, b"residue");
            assert!(
                warnings.contains(&residue.display().to_string()),
                "{warnings}"
            );
            assert!(warnings.contains("cleanup"), "{warnings}");
            if fail_publication {
                let error = result
                    .err()
                    .ok_or("expected publication failure")?
                    .to_string();
                assert!(
                    error.contains("publication") && error.contains("rebuild-index"),
                    "{error}"
                );
                assert_eq!(
                    fs::read(previous.as_ref().ok_or("missing previous residue")?)?,
                    b"residue"
                );
            } else {
                assert_eq!(result?.blocks, 2);
                assert!(warnings.contains("published"), "{warnings}");
                let (_, marks, _) = generation(&root.path().join("txindex"))?;
                assert_eq!(marks.tx_lookup.map(|mark| mark.height), Some(1));
            }
            previous = Some(residue);
        }
        Ok(())
    }

    // IDX-05, PRJ-09
    #[test]
    fn failed_script_staging_preserves_the_existing_index() -> Result<(), ConvertError> {
        failed_staging_preserves_index(1 << 20, io::ErrorKind::NotFound, |dir| {
            std::fs::remove_dir(dir)
        })
    }

    // IDX-05, PRJ-09
    #[test]
    fn truncated_transaction_run_preserves_the_existing_index() -> Result<(), ConvertError> {
        for length in [0, 3] {
            failed_staging_preserves_index(0, io::ErrorKind::UnexpectedEof, |dir| {
                let files = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
                assert_eq!(files.len(), 1);
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(files[0].path())?
                    .set_len(length)
            })?;
        }
        Ok(())
    }

    fn failed_staging_preserves_index(
        budget: u64,
        expected: io::ErrorKind,
        fail: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<(), ConvertError> {
        use bitcoin_rs_index::segment::bulk_builder::BulkBuilderError;

        let root = tempfile::tempdir()?;
        let namespace = root.path().join("txindex");
        let store = RocksDbStore::open(&namespace)?;
        let mut batch = store.new_batch();
        batch.put(ColumnFamily::Funding, b"key", b"old");
        store.write_durable(batch)?;

        let scratch = root.path().join("runs");
        std::fs::create_dir(&scratch)?;
        let builder = BulkSegmentBuilder::new(
            std::sync::Arc::new(RebuildBudget::new(budget)),
            None,
            scratch.clone(),
        );
        let mut stream = builder.stream(1);
        stream.push_block(&CommittedBlock {
            height: 0,
            hash: [1; 32],
            parent_hash: ZERO_HASH,
            header: [0; 80],
            txs: vec![TxFacts {
                txid: [2; 32],
                offset: 81,
                len: 90,
                inputs: Vec::new(),
                outputs: vec![CreatedOutput {
                    vout: 0,
                    value: 1,
                    script: FactsScript::copy_from_slice(b"\x51"),
                }],
            }],
        })?;
        fail(&scratch)?;
        assert!(matches!(
            RebuildRun { store: &store, scratch: &scratch, phase: Phase::Staging, interrupt: None }.replace_index(Some(&mut stream)),
            Err(ConvertError::BulkBuild(BulkBuilderError::Io(cause)))
                if cause.kind() == expected
        ));
        drop(store);
        let reopened = RocksDbStore::open(&namespace)?;
        assert_eq!(
            reopened.get(ColumnFamily::Funding, b"key")?.as_deref(),
            Some(b"old".as_slice())
        );
        Ok(())
    }

    // IDX-05
    #[test]
    fn rebuild_index_preserves_existing_rows_when_scratch_creation_fails()
    -> Result<(), ConvertError> {
        let root = tempfile::tempdir()?;
        let datadir = root.path();
        fs::write(
            datadir.join("CURRENT_SCHEMA"),
            format!("{CURRENT_SCHEMA_VERSION}\n"),
        )?;
        let namespace = datadir.join("txindex");
        let store = RocksDbStore::open(&namespace)?;
        let mut batch = store.new_batch();
        batch.put(ColumnFamily::Funding, b"key", b"old");
        store.write_durable(batch)?;
        drop(store);

        let scratch = datadir.join("txindex_rebuild_scratch");
        fs::write(&scratch, b"occupied")?;
        let result = run_rebuild_index(datadir, 1 << 20);
        let cause = result
            .as_ref()
            .err()
            .and_then(std::error::Error::source)
            .and_then(|source| source.downcast_ref::<io::Error>());
        assert_eq!(
            cause.map(io::Error::kind),
            Some(io::ErrorKind::AlreadyExists)
        );
        assert!(
            cause.and_then(io::Error::raw_os_error).is_some(),
            "{result:?}"
        );
        assert_eq!(fs::read(&scratch)?, b"occupied");
        let store = RocksDbStore::open(&namespace)?;
        assert_eq!(
            store.get(ColumnFamily::Funding, b"key")?.as_deref(),
            Some(b"old".as_slice())
        );
        drop(store);

        fs::remove_file(scratch)?;
        let report = run_rebuild_index(datadir, 1 << 20)?;
        assert!(
            report
                .families
                .iter()
                .any(|row| row.family == "funding" && row.rows_removed == 1)
        );
        Ok(())
    }

    // IDX-05
    #[test]
    fn pending_startup_reset_refuses_offline_rebuild_without_mutation() -> Result<(), ConvertError>
    {
        let root = tempfile::tempdir()?;
        std::fs::write(
            root.path().join("CURRENT_SCHEMA"),
            format!("{CURRENT_SCHEMA_VERSION}\n"),
        )?;
        let namespace = root.path().join("txindex");
        std::fs::create_dir(&namespace)?;
        std::fs::write(namespace.join("keep"), b"offline index bytes")?;
        let marker = root.path().join(".txindex.reset");
        for intent in [
            b"bitcoin-rs-derived-index-reset-v1\n".as_slice(),
            b"unknown intent".as_slice(),
        ] {
            std::fs::write(&marker, intent)?;
            assert!(
                matches!(run_rebuild_index(root.path(), 1024 * 1024), Err(ConvertError::PendingIndexReset(ref path)) if path == &marker)
            );
            assert_eq!(std::fs::read(&marker)?, intent);
            assert_eq!(
                std::fs::read(namespace.join("keep"))?,
                b"offline index bytes"
            );
        }
        Ok(())
    }

    // IDX-05
    #[test]
    fn missing_canonical_block_names_its_height_and_the_frontier() {
        let chain: [([u8; 32], [u8; 32], u32); 4] = [
            ([1; 32], ZERO_HASH, 0),
            ([2; 32], [1; 32], 1),
            ([3; 32], [2; 32], 2),
            ([4; 32], [3; 32], 3),
        ];
        let archive_without = |missing: Option<u32>| BlockArchive {
            blocks_dir: PathBuf::new(),
            records: chain
                .iter()
                .filter(|(_, _, height)| Some(*height) != missing)
                .map(|&(hash, parent, height)| {
                    (
                        hash,
                        RecordRef {
                            hash,
                            parent,
                            height,
                            position: BlockFilePosition {
                                file_no: 0,
                                offset: 0,
                                len: 0,
                            },
                        },
                    )
                })
                .collect(),
        };
        let head = DurableHead {
            commit_id: 1,
            height: 3,
            tip: Hash256::from_le_bytes(&chain[3].0),
            chain_tx_count: 4,
            body_extent: None,
            undo_extent: None,
        };
        for (missing, floor) in [(1u32, 0u32), (2, 2), (3, 0)] {
            let refused = canonical_chain(&archive_without(Some(missing)), Some(head), floor);
            let missing_hash = chain
                .iter()
                .find(|(_, _, height)| *height == missing)
                .map(|(hash, _, _)| hex(hash));
            assert!(
                matches!(
                    refused,
                    Err(ConvertError::MissingCanonicalBlock { height, ref hash, frontier })
                        if height == missing && Some(hash) == missing_hash.as_ref() && frontier == floor
                ),
                "block {missing} missing with frontier {floor}: {refused:?}"
            );
            let expected = chain
                .iter()
                .filter(|(_, _, height)| *height >= floor)
                .map(|(hash, _, _)| *hash)
                .collect::<Vec<_>>();
            assert_eq!(
                canonical_chain(&archive_without(None), Some(head), floor).ok(),
                Some(expected)
            );
        }
    }
}
