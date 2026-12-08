use super::artifact::{
    ARTIFACT_VERSION, ArtifactHeader, CANCEL_POLL_RECORDS, HEADER_LEN, IO_BUFFER_BYTES, hash_file,
    write_record,
};
use super::chain::{BodyReader, ChainBase, Located};
use super::manifest::{
    BundleFamily, BundleIdentity, IndexBundleManifestV1, IndexMode, MANIFEST_FILE, TxLookupArtifact,
};
use super::{BundleHost, ExportReport, IndexBundleError, IndexBundleRequest, io_error, sync_dir};
#[cfg(test)]
use crate::TxIndexSnapshot;
use crate::types::{
    HASH_PREFIX_ROW_SIZE, HashPrefixRow, TxPosition, TxPositionValue, positions_are_valid,
};
use crate::{IndexCapability, IndexError, IndexWatermark, IndexWriteFence};
use bitcoin_rs_storage::block_body::BlockBodySource;
use bitcoin_rs_storage::{PrefixScanLimit, StorageError};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use zerocopy::IntoBytes;

const EXPORT_PAGE_ROWS: usize = 1_024;
const EXPORT_PAGE_BYTES: usize = 1 << 20;

fn export_page_limit() -> PrefixScanLimit {
    PrefixScanLimit {
        max_rows: EXPORT_PAGE_ROWS,
        max_bytes: EXPORT_PAGE_BYTES,
    }
}

#[expect(
    clippy::type_complexity,
    reason = "the page emitter signature is the streaming interface; an alias would hide the output contract"
)]
#[cfg(test)]
fn stream_family_pages(
    snapshot: &dyn TxIndexSnapshot,
    limit: PrefixScanLimit,
    cancelled: &dyn Fn() -> bool,
    emit: &mut dyn FnMut(HashPrefixRow, &[u8]) -> Result<(u64, u64), IndexBundleError>,
) -> Result<(u64, u64), IndexBundleError> {
    let mut start_after: Option<Vec<u8>> = None;
    let mut visited = 0_u64;
    let mut totals = (0_u64, 0_u64);
    loop {
        let page = snapshot.tx_lookup_page(start_after.as_deref(), limit)?;
        let mut last_key: Option<Vec<u8>> = None;
        for scan_row in page.rows {
            visited += 1;
            if visited.is_multiple_of(CANCEL_POLL_RECORDS) && cancelled() {
                return Err(IndexBundleError::Cancelled);
            }
            let (records, bytes) = emit(scan_row.row, &scan_row.value)?;
            totals.0 += records;
            totals.1 += bytes;
            last_key = Some(scan_row.row.to_db_row().to_vec());
        }
        if page.complete {
            return Ok(totals);
        }
        let Some(last) = last_key else {
            return Err(IndexError::from(StorageError::InvalidOperation(
                "export page scan returned an empty incomplete page",
            ))
            .into());
        };
        let mut next = last;
        next.push(0);
        start_after = Some(next);
    }
}

type SyncDir = fn(&Path) -> Result<(), IndexBundleError>;

struct Publication {
    dir: PathBuf,
    created: Vec<PathBuf>,
    committed: bool,
    sync: SyncDir,
}

impl Publication {
    fn new(dir: &Path) -> Self {
        Self::with_sync(dir, sync_dir)
    }

    fn with_sync(dir: &Path, sync: SyncDir) -> Self {
        Self {
            dir: dir.to_path_buf(),
            created: Vec::new(),
            committed: false,
            sync,
        }
    }

    fn create_new(&mut self, path: &Path) -> Result<File, IndexBundleError> {
        let file = create_new_file(path)?;
        self.created.push(path.to_path_buf());
        Ok(file)
    }

    fn commit(mut self) -> Result<(), IndexBundleError> {
        (self.sync)(&self.dir)?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        while let Some(path) = self.created.pop() {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    tracing::warn!(
                        path = %path.display(),
                        %error,
                        "cannot remove a file of an unpublished index bundle; leaving older files in place"
                    );
                    return;
                }
            }
            if let Err(error) = (self.sync)(&self.dir) {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "cannot make an unpublished index bundle removal durable; leaving older files in place"
                );
                return;
            }
        }
    }
}

pub(super) fn create_new_file(path: &Path) -> Result<File, IndexBundleError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                IndexBundleError::ExistingBundle(path.to_path_buf())
            } else {
                io_error(path, error)
            }
        })
}

pub(super) fn export(
    host: &BundleHost<'_>,
    request: &IndexBundleRequest,
) -> Result<ExportReport, IndexBundleError> {
    if !host.enabled.contains(IndexCapability::TxLookup) {
        return Err(IndexBundleError::TxLookupDisabled);
    }
    let dir = request.dir.as_path();
    let manifest_path = dir.join(MANIFEST_FILE);
    if manifest_path
        .try_exists()
        .map_err(|error| io_error(&manifest_path, error))?
    {
        return Err(IndexBundleError::ExistingBundle(manifest_path));
    }

    let captured = Captured::take(host)?;
    fs::create_dir_all(dir).map_err(|error| io_error(dir, error))?;
    let artifact_path = dir.join(BundleFamily::TxLookup.file_name());
    let mut publication = Publication::new(dir);
    let file = publication.create_new(&artifact_path)?;
    let identity = captured.identity(request);
    let artifact = captured.write_artifact(host, file, &artifact_path, &identity)?;

    let (after, _) = host.writer.fenced_watermarks()?;
    if after != captured.fence {
        return Err(IndexBundleError::Stale);
    }

    sync_dir(dir)?;
    let mode = if host.enabled.contains(IndexCapability::ScriptHistory) {
        IndexMode::Full
    } else {
        IndexMode::Utxo
    };
    let manifest = IndexBundleManifestV1::for_tx_lookup(&identity, mode, captured.floor, &artifact);
    write_manifest(&mut publication, &manifest_path, &manifest.to_json()?)?;
    publication.commit()?;
    Ok(ExportReport {
        base: IndexWatermark {
            height: captured.chain.height,
            hash: captured.chain.hash,
        },
        records: artifact.records,
        bytes: artifact.bytes,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxLookupEntry {
    pub txid: [u8; 32],
    pub height: u32,
    pub position: TxPosition,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxLookupArtifactSummary {
    pub records: u64,
    pub sha256: [u8; 32],
    pub bytes: u64,
}

const TX_LOOKUP_KEY_LEN: usize = 32 + 4;

/// Stages transaction positions in any order and writes the canonical `TxLookup`
/// artifact, so equal entry sets give equal artifact bytes.
pub struct TxLookupArtifactBuilder {
    staged: BufWriter<File>,
    scratch: PathBuf,
}

impl TxLookupArtifactBuilder {
    pub fn new(scratch: &Path) -> Result<Self, IndexBundleError> {
        let file = tempfile::tempfile_in(scratch).map_err(|error| io_error(scratch, error))?;
        Ok(Self {
            staged: BufWriter::with_capacity(IO_BUFFER_BYTES, file),
            scratch: scratch.to_path_buf(),
        })
    }

    pub fn push(&mut self, entry: &TxLookupEntry) -> Result<(), IndexBundleError> {
        let mut key = [0_u8; TX_LOOKUP_KEY_LEN];
        key[..8].copy_from_slice(&entry.txid[..8]);
        key[8..12].copy_from_slice(&entry.height.to_be_bytes());
        key[12..].copy_from_slice(&entry.txid[8..]);
        write_framed(&mut self.staged, &key, entry.position.as_bytes())
            .map_err(|error| io_error(Path::new("tx-lookup-stage"), error))
    }

    pub fn finish(
        self,
        network: bitcoin_rs_consensus::primitives::Network,
        base: IndexWatermark,
        path: &Path,
    ) -> Result<TxLookupArtifactSummary, IndexBundleError> {
        let failed = |error: io::Error| io_error(path, error);
        let mut staged = self
            .staged
            .into_inner()
            .map_err(|error| io_error(path, error.into_error()))?;
        external_sort(
            &mut staged,
            TX_LOOKUP_KEY_LEN,
            &self.scratch,
            path,
            &|| false,
            SORT_RUN_BYTES,
        )?;
        let file = create_new_file(path)?;
        let mut out = BufWriter::with_capacity(IO_BUFFER_BYTES, file);
        out.write_all(&[0_u8; HEADER_LEN]).map_err(failed)?;
        let mut reader = BufReader::with_capacity(IO_BUFFER_BYTES, &mut staged);
        let mut records = 0_u64;
        let mut payload_bytes = 0_u64;
        let mut pending: Option<([u8; TX_LOOKUP_KEY_LEN], Vec<TxPosition>)> = None;
        let mut flush = |out: &mut BufWriter<File>,
                         key: &[u8; TX_LOOKUP_KEY_LEN],
                         positions: &mut [TxPosition]|
         -> Result<(), IndexBundleError> {
            let mut txid = [0_u8; 32];
            txid[..8].copy_from_slice(&key[..8]);
            txid[8..].copy_from_slice(&key[12..]);
            let height = u32::from_be_bytes([key[8], key[9], key[10], key[11]]);
            positions.sort_unstable();
            let written = write_record(out, &txid, height, positions).map_err(failed)?;
            records = records.saturating_add(1);
            payload_bytes = payload_bytes.saturating_add(written);
            Ok(())
        };
        while let Some((key, payload)) =
            read_framed(&mut reader, TX_LOOKUP_KEY_LEN).map_err(failed)?
        {
            let key: [u8; TX_LOOKUP_KEY_LEN] = key
                .try_into()
                .map_err(|_| failed(io::Error::other("sorted key length changed")))?;
            let position = <TxPosition as zerocopy::FromBytes>::read_from_bytes(&payload)
                .map_err(|_| failed(io::Error::other("sorted position length changed")))?;
            match pending.as_mut() {
                Some((current, positions)) if *current == key => positions.push(position),
                _ => {
                    if let Some((current, mut positions)) = pending.take() {
                        flush(&mut out, &current, &mut positions)?;
                    }
                    pending = Some((key, vec![position]));
                }
            }
        }
        if let Some((current, mut positions)) = pending.take() {
            flush(&mut out, &current, &mut positions)?;
        }
        let mut file = out
            .into_inner()
            .map_err(|error| io_error(path, error.into_error()))?;
        let header = ArtifactHeader {
            family: BundleFamily::TxLookup,
            artifact_version: ARTIFACT_VERSION,
            index_format: crate::index::index_format_version(),
            network_magic: network.magic(),
            base_height: base.height,
            base_hash: base.hash,
            records,
            payload_bytes,
        };
        file.seek(SeekFrom::Start(0)).map_err(failed)?;
        file.write_all(&header.encode()).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        drop(file);
        let (sha256, bytes) = hash_file(path).map_err(failed)?;
        Ok(TxLookupArtifactSummary {
            records,
            sha256,
            bytes,
        })
    }
}

fn write_manifest(
    publication: &mut Publication,
    path: &Path,
    json: &[u8],
) -> Result<(), IndexBundleError> {
    let mut file = publication.create_new(path)?;
    file.write_all(json)
        .and_then(|()| file.sync_all())
        .map_err(|error| io_error(path, error))
}

struct Captured<'a> {
    fence: IndexWriteFence,
    chain: ChainBase,
    chain_tx_count: u64,
    base: IndexWatermark,
    floor: u32,
    bodies: &'a dyn BlockBodySource,
}

impl<'a> Captured<'a> {
    fn take(host: &BundleHost<'a>) -> Result<Self, IndexBundleError> {
        let (fence, watermarks) = host.writer.fenced_watermarks()?;
        let base = watermarks
            .tx_lookup
            .ok_or(IndexBundleError::NotReady("txindex has no watermark"))?;
        let tip = host
            .applied_tip
            .load_full()
            .ok_or(IndexBundleError::NotReady("there is no applied tip"))?;
        if base.height != tip.height || base.hash != tip.hash.to_le_bytes() {
            return Err(IndexBundleError::NotReady(
                "the txindex watermark is not at the applied tip",
            ));
        }
        let chain = ChainBase::capture(host.block_tree, &tip, tip.height, host.cancelled)?;
        if !chain.validated {
            return Err(IndexBundleError::NotReady(
                "the base block is not on the active chain",
            ));
        }
        let chain_tx_count = chain.counted_base().ok_or(IndexBundleError::NotReady(
            "the chain transaction count at the base is not established",
        ))?;
        let bodies = host
            .body_source
            .ok_or(IndexBundleError::NotReady("there is no block body source"))?;
        let floor = {
            let snapshot = host.reader.snapshot()?;
            if snapshot.capability_watermark(IndexCapability::TxLookup)? != Some(base) {
                return Err(IndexBundleError::Stale);
            }
            snapshot.capability_floor(IndexCapability::TxLookup)?
        };
        Ok(Self {
            fence,
            chain,
            chain_tx_count,
            base,
            floor,
            bodies,
        })
    }

    fn identity(&self, request: &IndexBundleRequest) -> BundleIdentity {
        BundleIdentity {
            network: request.network,
            genesis: self.chain.genesis,
            format_version: crate::index::index_format_version(),
            base_height: self.chain.height,
            base_hash: self.chain.hash,
            chainwork: self.chain.chainwork,
            chain_tx_count: self.chain_tx_count,
        }
    }

    fn write_artifact(
        &self,
        host: &BundleHost<'_>,
        file: File,
        path: &Path,
        identity: &BundleIdentity,
    ) -> Result<TxLookupArtifact, IndexBundleError> {
        let write = |error| io_error(path, error);
        let mut out = BufWriter::with_capacity(IO_BUFFER_BYTES, file);
        out.write_all(&[0_u8; HEADER_LEN]).map_err(write)?;
        let mut rows = RowExporter {
            host,
            chain: &self.chain,
            floor: self.floor,
            reader: BodyReader::new(self.bodies),
            located: Vec::new(),
            positions: Vec::new(),
            path,
        };
        let (records, payload_bytes) = rows.stream(self.base, &mut out)?;
        let mut file = out
            .into_inner()
            .map_err(|error| io_error(path, error.into_error()))?;
        let header = ArtifactHeader {
            family: BundleFamily::TxLookup,
            artifact_version: ARTIFACT_VERSION,
            index_format: identity.format_version,
            network_magic: identity.network.magic(),
            base_height: identity.base_height,
            base_hash: identity.base_hash,
            records,
            payload_bytes,
        };
        file.seek(SeekFrom::Start(0)).map_err(write)?;
        file.write_all(&header.encode()).map_err(write)?;
        file.sync_all().map_err(write)?;
        drop(file);
        let (sha256, bytes) = hash_file(path).map_err(write)?;
        Ok(TxLookupArtifact {
            sha256,
            bytes,
            records,
            floor: self.floor,
        })
    }
}

struct RowExporter<'a> {
    host: &'a BundleHost<'a>,
    chain: &'a ChainBase,
    floor: u32,
    reader: BodyReader<'a>,
    located: Vec<([u8; 32], TxPosition)>,
    positions: Vec<TxPosition>,
    path: &'a Path,
}

/// Sort key of one staged row entry: `height` big-endian then `sequence`
/// big-endian, so byte order is numeric order.
const STAGED_SORT_KEY_LEN: usize = 4 + 8;
const RESOLVED_SORT_KEY_LEN: usize = 8;
const STAGED_KEY_LEN: usize = HASH_PREFIX_ROW_SIZE;
const SORT_RUN_BYTES: usize = 4 << 20;
const SORT_MERGE_FAN_IN: usize = 32;

fn write_framed(out: &mut impl Write, key: &[u8], payload: &[u8]) -> io::Result<()> {
    let payload_len = u64::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "payload length exceeds u64"))?;
    out.write_all(key)?;
    out.write_all(&payload_len.to_le_bytes())?;
    out.write_all(payload)
}

fn read_framed(reader: &mut impl Read, key_len: usize) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut key = vec![0_u8; key_len];
    match reader.read_exact(&mut key) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut len = [0_u8; 8];
    reader.read_exact(&mut len)?;
    let len = u64::from_le_bytes(len);
    let len = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "sort record too large"))?;
    let mut payload = vec![0_u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some((key, payload)))
}

fn external_sort(
    file: &mut File,
    key_len: usize,
    spill: &Path,
    path: &Path,
    cancelled: &dyn Fn() -> bool,
    run_bytes: usize,
) -> Result<(), IndexBundleError> {
    let failed = move |error: io::Error| io_error(path, error);
    if cancelled() {
        return Err(IndexBundleError::Cancelled);
    }
    #[cfg(unix)]
    let private = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(spill)
        .map_err(|error| io_error(spill, error))?;
    #[cfg(not(unix))]
    let private = tempfile::tempdir_in(spill).map_err(|error| io_error(spill, error))?;
    let runs_dir = private.path();
    file.seek(SeekFrom::Start(0)).map_err(failed)?;
    let mut runs: Vec<tempfile::TempPath> = Vec::new();
    let mut at_end = false;
    let mut read = 0_u64;
    while !at_end {
        let mut chunk: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut chunk_bytes = 0_usize;
        while chunk_bytes < run_bytes {
            match read_framed(file, key_len).map_err(failed)? {
                None => {
                    at_end = true;
                    break;
                }
                Some((key, payload)) => {
                    read = read.saturating_add(1);
                    if read.is_multiple_of(CANCEL_POLL_RECORDS) && cancelled() {
                        return Err(IndexBundleError::Cancelled);
                    }
                    chunk_bytes = chunk_bytes
                        .saturating_add(key.len())
                        .saturating_add(8)
                        .saturating_add(payload.len());
                    chunk.push((key, payload));
                }
            }
        }
        if chunk.is_empty() {
            break;
        }
        if cancelled() {
            return Err(IndexBundleError::Cancelled);
        }
        chunk.sort_by(|left, right| left.0.cmp(&right.0));
        let mut run =
            tempfile::NamedTempFile::new_in(runs_dir).map_err(|error| io_error(runs_dir, error))?;
        let mut written = 0_u64;
        for (key, payload) in &chunk {
            written = written.saturating_add(1);
            if written.is_multiple_of(CANCEL_POLL_RECORDS) && cancelled() {
                return Err(IndexBundleError::Cancelled);
            }
            write_framed(&mut run, key, payload).map_err(failed)?;
        }
        runs.push(run.into_temp_path());
    }
    while runs.len() > 1 {
        let mut merged: Vec<tempfile::TempPath> =
            Vec::with_capacity(runs.len().div_ceil(SORT_MERGE_FAN_IN));
        for group in runs.chunks(SORT_MERGE_FAN_IN) {
            if cancelled() {
                return Err(IndexBundleError::Cancelled);
            }
            let mut inputs: Vec<File> = Vec::with_capacity(group.len());
            for run in group {
                inputs.push(File::open(run).map_err(failed)?);
            }
            let out = tempfile::NamedTempFile::new_in(runs_dir)
                .map_err(|error| io_error(runs_dir, error))?;
            let (mut out_file, out_path) = out.into_parts();
            merge_runs(&mut inputs, &mut out_file, key_len, path, cancelled)?;
            drop(out_file);
            drop(inputs);
            merged.push(out_path);
        }
        runs = merged;
    }
    file.seek(SeekFrom::Start(0)).map_err(failed)?;
    file.set_len(0).map_err(failed)?;
    if let Some(run) = runs.pop() {
        let mut first = File::open(&run).map_err(failed)?;
        copy_sort_run(&mut first, &mut *file, path, cancelled)?;
    }
    file.seek(SeekFrom::Start(0)).map_err(failed)?;
    Ok(())
}

fn copy_sort_run(
    run: &mut File,
    file: &mut File,
    path: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), IndexBundleError> {
    let failed = move |error: io::Error| io_error(path, error);
    if cancelled() {
        return Err(IndexBundleError::Cancelled);
    }
    let mut buf = vec![0_u8; IO_BUFFER_BYTES];
    loop {
        let n = run.read(&mut buf).map_err(failed)?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n]).map_err(failed)?;
        if cancelled() {
            return Err(IndexBundleError::Cancelled);
        }
    }
    Ok(())
}

fn merge_runs(
    runs: &mut [File],
    out: &mut File,
    key_len: usize,
    path: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), IndexBundleError> {
    let failed = move |error: io::Error| io_error(path, error);
    if cancelled() {
        return Err(IndexBundleError::Cancelled);
    }
    let mut readers: Vec<BufReader<&mut File>> = runs.iter_mut().map(BufReader::new).collect();
    let mut heads: Vec<Option<(Vec<u8>, Vec<u8>)>> = Vec::with_capacity(readers.len());
    for reader in &mut readers {
        heads.push(read_framed(reader, key_len).map_err(failed)?);
    }
    let mut heap: BinaryHeap<Reverse<(Vec<u8>, usize)>> = BinaryHeap::new();
    for (index, head) in heads.iter().enumerate() {
        if let Some((key, _)) = head {
            heap.push(Reverse((key.clone(), index)));
        }
    }
    let mut merged = 0_u64;
    while let Some(Reverse((key, index))) = heap.pop() {
        let Some((_, payload)) = heads[index].take() else {
            return Err(IndexError::from(StorageError::InvalidOperation(
                "sort merge lost its head entry",
            ))
            .into());
        };
        write_framed(out, &key, &payload).map_err(failed)?;
        merged = merged.saturating_add(1);
        if merged.is_multiple_of(CANCEL_POLL_RECORDS) && cancelled() {
            return Err(IndexBundleError::Cancelled);
        }
        if let Some(next) = read_framed(&mut readers[index], key_len).map_err(failed)? {
            heap.push(Reverse((next.0.clone(), index)));
            heads[index] = Some(next);
        }
    }
    Ok(())
}

fn encode_staged(key: &[u8; STAGED_KEY_LEN], value: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(STAGED_KEY_LEN + 8 + value.len());
    payload.extend_from_slice(key);
    let value_len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    payload.extend_from_slice(&value_len.to_le_bytes());
    payload.extend_from_slice(value);
    payload
}

fn decode_staged(payload: &[u8]) -> Option<([u8; STAGED_KEY_LEN], &[u8])> {
    let key: [u8; STAGED_KEY_LEN] = payload.get(..STAGED_KEY_LEN)?.try_into().ok()?;
    let rest = payload.get(STAGED_KEY_LEN..)?;
    let len = u64::from_le_bytes(rest.get(..8)?.try_into().ok()?);
    let len = usize::try_from(len).ok()?;
    let value = rest.get(8..)?;
    if value.len() != len {
        return None;
    }
    Some((key, value))
}

fn encode_resolved(height: u32, located: &[([u8; 32], TxPosition)]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8 + located.len() * (32 + 6));
    payload.extend_from_slice(&height.to_le_bytes());
    let located_len = u64::try_from(located.len()).unwrap_or(u64::MAX);
    payload.extend_from_slice(&located_len.to_le_bytes());
    for (txid, position) in located {
        payload.extend_from_slice(txid);
        payload.extend_from_slice(position.as_bytes());
    }
    payload
}

type ResolvedPairs = Vec<([u8; 32], TxPosition)>;

fn decode_resolved(payload: &[u8]) -> Option<(u32, ResolvedPairs)> {
    if payload.len() < 12 {
        return None;
    }
    let height = u32::from_le_bytes(payload.get(..4)?.try_into().ok()?);
    let count = u64::from_le_bytes(payload.get(4..12)?.try_into().ok()?);
    let count = usize::try_from(count).ok()?;
    let mut rest = payload.get(12..)?;
    if rest.len() != count.checked_mul(32 + 6)? {
        return None;
    }
    let mut located = Vec::with_capacity(count);
    for _ in 0..count {
        let (txid, tail) = rest.split_at(32);
        let (raw, next) = tail.split_at(6);
        let offset = u32::from_le_bytes([raw[0], raw[1], raw[2], 0]);
        let len = u32::from_le_bytes([raw[3], raw[4], raw[5], 0]);
        located.push((txid.try_into().ok()?, TxPosition::new(offset, len)));
        rest = next;
    }
    Some((height, located))
}

impl RowExporter<'_> {
    fn stream(
        &mut self,
        base: IndexWatermark,
        out: &mut impl Write,
    ) -> Result<(u64, u64), IndexBundleError> {
        let cancelled = self.host.cancelled;
        let (mut staged, rows) = self.enumerate(base, cancelled)?;
        if rows == 0 {
            return Ok((0, 0));
        }
        let spill = tempfile::env::temp_dir();
        external_sort(
            &mut staged,
            STAGED_SORT_KEY_LEN,
            &spill,
            self.path,
            cancelled,
            SORT_RUN_BYTES,
        )?;
        let mut resolved = self.resolve(&mut staged, rows, cancelled)?;
        external_sort(
            &mut resolved,
            RESOLVED_SORT_KEY_LEN,
            &spill,
            self.path,
            cancelled,
            SORT_RUN_BYTES,
        )?;
        self.emit(&mut resolved, rows, out, cancelled)
    }

    fn charge_row(value: &[u8], height: u32, total: u64) -> Result<u64, IndexBundleError> {
        let positions = TxPositionValue::decode(value)
            .filter(|found| positions_are_valid(found))
            .ok_or(IndexBundleError::SourceRow {
                height,
                reason: "row carries no valid position list",
            })?;
        let total = total.saturating_add(u64::try_from(positions.len()).unwrap_or(u64::MAX));
        Ok(total)
    }

    fn enumerate(
        &self,
        base: IndexWatermark,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(File, u64), IndexBundleError> {
        let path = self.path;
        let failed = move |error: io::Error| io_error(path, error);
        let limit = export_page_limit();
        let mut start_after: Option<Vec<u8>> = None;
        let mut staged = tempfile::tempfile().map_err(failed)?;
        let mut seq = 0_u64;
        let mut scanned = 0_u64;
        let mut positions_total = 0_u64;
        loop {
            let page = {
                let snapshot = self.host.reader.snapshot()?;
                if snapshot.capability_watermark(IndexCapability::TxLookup)? != Some(base) {
                    return Err(IndexBundleError::Stale);
                }
                if snapshot.capability_floor(IndexCapability::TxLookup)? != self.floor {
                    return Err(IndexBundleError::Stale);
                }
                snapshot.tx_lookup_page(start_after.as_deref(), limit)?
            };
            for row in &page.rows {
                scanned = scanned.saturating_add(1);
                if scanned.is_multiple_of(CANCEL_POLL_RECORDS) && cancelled() {
                    return Err(IndexBundleError::Cancelled);
                }
                positions_total = Self::charge_row(&row.value, row.row.height(), positions_total)?;
                let key = row.row.to_db_row();
                let mut sort_key = [0_u8; STAGED_SORT_KEY_LEN];
                sort_key[..4].copy_from_slice(&row.row.height().to_be_bytes());
                sort_key[4..].copy_from_slice(&seq.to_be_bytes());
                write_framed(&mut staged, &sort_key, &encode_staged(&key, &row.value))
                    .map_err(failed)?;
                seq = seq.saturating_add(1);
            }
            if page.complete {
                break;
            }
            let Some(last) = page.rows.last() else {
                return Err(IndexError::from(StorageError::InvalidOperation(
                    "export page scan returned an empty incomplete page",
                ))
                .into());
            };
            let mut next = last.row.to_db_row().to_vec();
            next.push(0);
            start_after = Some(next);
        }
        staged.seek(SeekFrom::Start(0)).map_err(failed)?;
        Ok((staged, seq))
    }

    fn resolve(
        &mut self,
        staged: &mut File,
        rows: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<File, IndexBundleError> {
        let path = self.path;
        let failed = move |error: io::Error| io_error(path, error);
        let mut resolved = tempfile::tempfile().map_err(failed)?;
        let mut seen = 0_u64;
        let mut visited = 0_u64;
        while seen < rows {
            let Some((sort_key, payload)) =
                read_framed(staged, STAGED_SORT_KEY_LEN).map_err(failed)?
            else {
                return Err(IndexError::from(StorageError::InvalidOperation(
                    "export staging ended before every stored row resolved",
                ))
                .into());
            };
            seen = seen.saturating_add(1);
            let sequence_bytes: [u8; 8] = sort_key
                .get(4..12)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| {
                    IndexError::from(StorageError::InvalidOperation(
                        "export staging carries a malformed sort key",
                    ))
                })?;
            let sequence = u64::from_be_bytes(sequence_bytes);
            let (key, value) = decode_staged(&payload).ok_or_else(|| {
                IndexError::from(StorageError::InvalidOperation(
                    "export staging carries a malformed row",
                ))
            })?;
            let mut prefix = [0_u8; 8];
            prefix.copy_from_slice(&key[..8]);
            let mut encoded = [0_u8; 4];
            encoded.copy_from_slice(&key[8..12]);
            let row = HashPrefixRow {
                prefix,
                height: encoded,
            };
            visited = visited.saturating_add(1);
            if visited.is_multiple_of(CANCEL_POLL_RECORDS) && cancelled() {
                return Err(IndexBundleError::Cancelled);
            }
            self.locate(row, value)?;
            let mut sequence_key = [0_u8; RESOLVED_SORT_KEY_LEN];
            sequence_key.copy_from_slice(&sequence.to_be_bytes());
            write_framed(
                &mut resolved,
                &sequence_key,
                &encode_resolved(row.height(), &self.located),
            )
            .map_err(failed)?;
        }
        if read_framed(staged, STAGED_SORT_KEY_LEN)
            .map_err(failed)?
            .is_some()
        {
            return Err(IndexError::from(StorageError::InvalidOperation(
                "export staging holds more rows than the stored stream",
            ))
            .into());
        }
        resolved.seek(SeekFrom::Start(0)).map_err(failed)?;
        Ok(resolved)
    }

    fn emit(
        &mut self,
        resolved: &mut File,
        rows: u64,
        out: &mut impl Write,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(u64, u64), IndexBundleError> {
        let path = self.path;
        let failed = move |error: io::Error| io_error(path, error);
        let mut totals = (0_u64, 0_u64);
        let mut expected = 0_u64;
        while expected < rows {
            let Some((sort_key, payload)) =
                read_framed(resolved, RESOLVED_SORT_KEY_LEN).map_err(failed)?
            else {
                return Err(IndexError::from(StorageError::InvalidOperation(
                    "export staging ended before every stored row emitted",
                ))
                .into());
            };
            let sequence_bytes: [u8; RESOLVED_SORT_KEY_LEN] =
                sort_key.try_into().map_err(|_| {
                    IndexError::from(StorageError::InvalidOperation(
                        "export staging carries a malformed sort key",
                    ))
                })?;
            let sequence = u64::from_be_bytes(sequence_bytes);
            if sequence != expected {
                let height = decode_resolved(&payload).map_or(u32::MAX, |(height, _)| height);
                return Err(IndexBundleError::SourceRow {
                    height,
                    reason: "resolved rows lost their stored order",
                });
            }
            let (height, located) = decode_resolved(&payload).ok_or_else(|| {
                IndexError::from(StorageError::InvalidOperation(
                    "export staging carries a malformed resolved row",
                ))
            })?;
            let (records, bytes) = self.emit_row(height, &located, out)?;
            totals.0 = totals.0.saturating_add(records);
            totals.1 = totals.1.saturating_add(bytes);
            expected = expected.saturating_add(1);
            if expected.is_multiple_of(CANCEL_POLL_RECORDS) && cancelled() {
                return Err(IndexBundleError::Cancelled);
            }
        }
        if read_framed(resolved, RESOLVED_SORT_KEY_LEN)
            .map_err(failed)?
            .is_some()
        {
            return Err(IndexError::from(StorageError::InvalidOperation(
                "export staging holds more rows than the stored stream",
            ))
            .into());
        }
        Ok(totals)
    }

    fn emit_row(
        &mut self,
        height: u32,
        located: &[([u8; 32], TxPosition)],
        out: &mut impl Write,
    ) -> Result<(u64, u64), IndexBundleError> {
        let (mut records, mut bytes) = (0_u64, 0_u64);
        let mut index = 0;
        while index < located.len() {
            let txid = located[index].0;
            let run = located[index..]
                .iter()
                .take_while(|(candidate, _)| *candidate == txid)
                .count();
            self.positions.clear();
            self.positions.extend(
                located[index..index + run]
                    .iter()
                    .map(|(_, position)| *position),
            );
            bytes += write_record(out, &txid, height, &self.positions)
                .map_err(|error| io_error(self.path, error))?;
            records += 1;
            index += run;
        }
        Ok((records, bytes))
    }

    fn locate(&mut self, row: HashPrefixRow, value: &[u8]) -> Result<(), IndexBundleError> {
        let height = row.height();
        let corrupt = |reason: &'static str| IndexBundleError::SourceRow { height, reason };
        if height < self.floor || height > self.chain.height {
            return Err(corrupt("row lies outside the covered heights"));
        }
        let positions = TxPositionValue::decode(value)
            .filter(|positions| positions_are_valid(positions))
            .ok_or_else(|| corrupt("row carries no valid position list"))?;
        let hash = self
            .chain
            .hash_at(self.host.block_tree, height)
            .ok_or_else(|| corrupt("no active-chain block at the row height"))?;
        self.located.clear();
        for &position in positions {
            let tx = match self.reader.transaction(height, hash, position)? {
                Located::Found(tx) => tx,
                Located::BodyMissing => return Err(IndexBundleError::BodyUnavailable { height }),
                Located::Mismatch => {
                    return Err(corrupt("position is not a top-level transaction span"));
                }
            };
            let txid = tx.txid().0.to_le_bytes();
            if txid[..8] != row.prefix {
                return Err(corrupt("transaction id does not match the row prefix"));
            }
            self.located.push((txid, position));
        }
        self.located.sort_unstable_by(|left, right| {
            left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1))
        });
        Ok(())
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "test fixtures prove their own bounds")]
mod tests {
    use super::*;
    use crate::portable::TestError;
    use crate::types::ScriptHash;
    use crate::{ScriptLiveScan, TxIndexPage, TxIndexScan, TxIndexScanRow};
    use bitcoin_rs_consensus::primitives::{OutPoint, Txid};
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type TestResult = Result<(), TestError>;

    fn entry(prefix: u8, tail: u8, height: u32, offset: u32) -> TxLookupEntry {
        let mut txid = [tail; 32];
        txid[..8].fill(prefix);
        TxLookupEntry {
            txid,
            height,
            position: TxPosition::new(offset, 60),
        }
    }

    // IDX-13
    #[test]
    fn tx_lookup_artifact_orders_records_by_the_documented_key() -> TestResult {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("txlookup-v1.dat");
        let base = IndexWatermark {
            height: 9,
            hash: [0xAB; 32],
        };
        let shuffled = [
            entry(2, 1, 3, 81),
            entry(1, 9, 7, 81),
            entry(1, 2, 7, 141),
            entry(1, 5, 4, 81),
        ];
        let mut builder = TxLookupArtifactBuilder::new(dir.path())?;
        for staged in &shuffled {
            builder.push(staged)?;
        }
        let summary = builder.finish(
            bitcoin_rs_consensus::primitives::Network::Regtest,
            base,
            &path,
        )?;
        let bytes = fs::read(&path)?;
        assert_eq!(summary.records, 4);
        assert_eq!(summary.bytes, u64::try_from(bytes.len()).expect("fits"));
        assert_eq!(&bytes[0..8], b"BRSIXART");
        assert_eq!(bytes[8], 1);
        assert_eq!(&bytes[17..21], &[0xfa, 0xbf, 0xb5, 0xda]);
        assert_eq!(&bytes[21..25], &9_u32.to_be_bytes());
        assert_eq!(&bytes[25..57], &[0xAB; 32]);
        assert_eq!(&bytes[57..65], &4_u64.to_le_bytes());
        let record_len = 32 + 4 + 1 + 6;
        assert_eq!(bytes.len(), HEADER_LEN + 4 * record_len);
        let expected = [
            entry(1, 5, 4, 81),
            entry(1, 2, 7, 141),
            entry(1, 9, 7, 81),
            entry(2, 1, 3, 81),
        ];
        for (index, want) in expected.iter().enumerate() {
            let at = HEADER_LEN + index * record_len;
            let record = &bytes[at..at + record_len];
            assert_eq!(&record[..32], &want.txid);
            assert_eq!(&record[32..36], &want.height.to_be_bytes());
            assert_eq!(record[36], 1);
            assert_eq!(&record[37..], want.position.as_bytes());
        }
        let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&bytes).into();
        assert_eq!(summary.sha256, digest);
        Ok(())
    }

    fn build_tx_lookup(scratch: &Path, entries: &[TxLookupEntry]) -> Result<Vec<u8>, TestError> {
        let out = tempfile::tempdir()?;
        let path = out.path().join("txlookup-v1.dat");
        let mut builder = TxLookupArtifactBuilder::new(scratch)?;
        for staged in entries {
            builder.push(staged)?;
        }
        builder.finish(
            bitcoin_rs_consensus::primitives::Network::Regtest,
            IndexWatermark {
                height: 9,
                hash: [0xAB; 32],
            },
            &path,
        )?;
        Ok(fs::read(&path)?)
    }

    #[test]
    fn tx_lookup_artifact_orders_positions_within_one_record() -> TestResult {
        let dir = tempfile::tempdir()?;
        let first = entry(1, 2, 7, 81);
        let second = entry(1, 2, 7, 141);
        let descending = build_tx_lookup(dir.path(), &[second, first])?;
        let ascending = build_tx_lookup(dir.path(), &[first, second])?;
        assert_eq!(descending, ascending);
        let ordered = [first.position, second.position];
        assert!(positions_are_valid(&ordered));
        assert!(!positions_are_valid(&[second.position, first.position]));
        let count_at = HEADER_LEN + 32 + 4;
        assert_eq!(descending[count_at], 2);
        assert_eq!(&descending[count_at + 1..], ordered.as_bytes());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn tx_lookup_artifact_spills_its_sort_runs_under_scratch() -> TestResult {
        let scratch = tempfile::tempdir()?;
        let out = tempfile::tempdir()?;
        let mut builder = TxLookupArtifactBuilder::new(scratch.path())?;
        builder.push(&entry(1, 2, 7, 81))?;
        let scratch_path = scratch.path().to_path_buf();
        scratch.close()?;
        let result = builder.finish(
            bitcoin_rs_consensus::primitives::Network::Regtest,
            IndexWatermark {
                height: 9,
                hash: [0xAB; 32],
            },
            &out.path().join("txlookup-v1.dat"),
        );
        assert!(
            matches!(&result, Err(IndexBundleError::Io { path, .. }) if *path == scratch_path),
            "{result:?}"
        );
        Ok(())
    }

    thread_local! {
        static SYNC_CALLS: Cell<u32> = const { Cell::new(0) };
    }

    fn calls() -> u32 {
        SYNC_CALLS.with(Cell::get)
    }

    fn injected(dir: &Path) -> IndexBundleError {
        io_error(dir, io::Error::other("injected directory fsync failure"))
    }

    fn fail_first_sync(dir: &Path) -> Result<(), IndexBundleError> {
        let call = calls();
        SYNC_CALLS.with(|count| count.set(call + 1));
        if call == 0 {
            Err(injected(dir))
        } else {
            sync_dir(dir)
        }
    }

    fn fail_every_sync(dir: &Path) -> Result<(), IndexBundleError> {
        SYNC_CALLS.with(|count| count.set(count.get() + 1));
        Err(injected(dir))
    }

    fn stage(publication: &mut Publication, dir: &Path) -> Result<(PathBuf, PathBuf), TestError> {
        let artifact = dir.join(BundleFamily::TxLookup.file_name());
        let mut file = publication.create_new(&artifact)?;
        file.write_all(b"artifact")?;
        file.sync_all()?;
        drop(file);
        let manifest = dir.join(MANIFEST_FILE);
        write_manifest(publication, &manifest, b"{}")?;
        Ok((artifact, manifest))
    }

    #[test]
    fn failed_final_directory_sync_removes_the_manifest_and_its_artifact() -> TestResult {
        let dir = tempfile::tempdir()?;
        let operator = dir.path().join("operator.dat");
        fs::write(&operator, b"keep")?;
        SYNC_CALLS.with(|count| count.set(0));
        let mut publication = Publication::with_sync(dir.path(), fail_first_sync);
        let (artifact, manifest) = stage(&mut publication, dir.path())?;
        assert!(matches!(
            publication.commit(),
            Err(IndexBundleError::Io { .. })
        ));
        assert!(
            !manifest.exists(),
            "a manifest must not survive a failed commit"
        );
        assert!(
            !artifact.exists(),
            "the artifact is removed after the manifest"
        );
        assert_eq!(fs::read(&operator)?, b"keep");
        Ok(())
    }

    #[test]
    fn undurable_manifest_removal_keeps_the_artifact_it_names() -> TestResult {
        let dir = tempfile::tempdir()?;
        SYNC_CALLS.with(|count| count.set(0));
        let mut publication = Publication::with_sync(dir.path(), fail_every_sync);
        let (artifact, manifest) = stage(&mut publication, dir.path())?;
        assert!(publication.commit().is_err());
        assert!(!manifest.exists());
        assert!(
            artifact.exists(),
            "an artifact is never removed before its manifest's removal is durable"
        );
        Ok(())
    }

    #[test]
    fn paged_stream_preserves_row_order_across_small_pages() {
        let fake = PagedFake::new(25);
        let expected: Vec<[u8; 12]> = fake.rows.iter().map(|(row, _)| row.to_db_row()).collect();
        assert!(
            expected.windows(2).all(|pair| pair[0] < pair[1]),
            "fixture keys strictly increase"
        );
        let limit = PrefixScanLimit {
            max_rows: 7,
            max_bytes: usize::MAX,
        };
        let mut seen = Vec::new();
        let (records, bytes) = stream_family_pages(&fake, limit, &|| false, &mut |row, value| {
            seen.push(row.to_db_row());
            let bytes = u64::try_from(value.len()).expect("test row value fits u64");
            Ok((1, bytes))
        })
        .expect("paged stream completes");
        assert_eq!(seen, expected, "pages concatenate in stored-key order");
        assert_eq!(records, 25);
        assert_eq!(bytes, 25);
        assert!(
            fake.pages.load(Ordering::SeqCst) > 1,
            "the small page size forced multiple pages"
        );
    }

    #[test]
    fn paged_stream_stops_at_cancellation() {
        let fake = PagedFake::new(5_000);
        let emitted = Cell::new(0_usize);
        let stop = Cell::new(false);
        let result = stream_family_pages(
            &fake,
            PrefixScanLimit {
                max_rows: 7,
                max_bytes: usize::MAX,
            },
            &|| stop.get(),
            &mut |_, _| {
                emitted.set(emitted.get() + 1);
                if emitted.get() == 100 {
                    stop.set(true);
                }
                Ok((1, 0))
            },
        );
        assert!(
            matches!(result, Err(IndexBundleError::Cancelled)),
            "cancellation aborts the page loop"
        );
        assert!(
            fake.pages.load(Ordering::SeqCst) > 1,
            "cancellation fired after several small pages"
        );
    }

    #[test]
    fn external_sort_aborts_when_cancelled() -> TestResult {
        let mut file = tempfile::tempfile()?;
        let records = 10_000_u64;
        for i in 0..records {
            let key = (records - i).to_be_bytes();
            write_framed(&mut file, &key, b"payload")?;
        }
        file.seek(SeekFrom::Start(0))?;
        let path = Path::new("cancel-sort");
        let polls = AtomicUsize::new(0);
        let cancelled = || polls.fetch_add(1, Ordering::SeqCst) >= 3;
        let result = external_sort(
            &mut file,
            8,
            &tempfile::env::temp_dir(),
            path,
            &cancelled,
            SORT_RUN_BYTES,
        );
        assert!(
            matches!(result, Err(IndexBundleError::Cancelled)),
            "a cancelled sort must abort instead of running to completion"
        );
        Ok(())
    }

    // IDX-13
    #[cfg(target_os = "linux")]
    #[test]
    fn external_sort_bounds_open_spill_files_across_merge_passes() -> TestResult {
        let spill = tempfile::tempdir()?;
        let spill_dir = spill.path().to_path_buf();
        let records = 6_000_u64;
        let mut expected = Vec::new();
        let mut file = tempfile::tempfile()?;
        for index in 0..records {
            let key = (records - index).to_be_bytes().to_vec();
            let payload = index.to_le_bytes().to_vec();
            write_framed(&mut file, &key, &payload)?;
            expected.push((key, payload));
        }
        expected.sort_by(|left, right| left.0.cmp(&right.0));
        file.seek(SeekFrom::Start(0))?;
        let peak = Cell::new(0_usize);
        let observe = || {
            let mut open = 0_usize;
            if let Ok(entries) = fs::read_dir("/proc/self/fd") {
                for entry in entries.flatten() {
                    if fs::read_link(entry.path())
                        .is_ok_and(|target| target.starts_with(&spill_dir))
                    {
                        open += 1;
                    }
                }
            }
            peak.set(peak.get().max(open));
            false
        };
        external_sort(
            &mut file,
            8,
            spill.path(),
            Path::new("bounded-sort"),
            &observe,
            64,
        )?;
        assert!(
            peak.get() <= SORT_MERGE_FAN_IN + 1,
            "a merge pass holds at most one fan-in of runs plus its output, saw {}",
            peak.get()
        );
        file.seek(SeekFrom::Start(0))?;
        let mut sorted = Vec::new();
        while let Some(pair) = read_framed(&mut file, 8)? {
            sorted.push(pair);
        }
        assert_eq!(
            sorted, expected,
            "the bounded merge keeps the standard-library order"
        );
        Ok(())
    }
    // PRJ-09
    #[cfg(unix)]
    #[test]
    fn external_sort_keeps_spill_runs_inside_a_private_dir() -> TestResult {
        use std::os::unix::fs::PermissionsExt as _;
        let spill = tempfile::tempdir()?;
        let mut file = tempfile::tempfile()?;
        let records = 6_000_u64;
        for index in 0..records {
            let key = (records - index).to_be_bytes().to_vec();
            let payload = index.to_le_bytes().to_vec();
            write_framed(&mut file, &key, &payload)?;
        }
        file.seek(SeekFrom::Start(0))?;
        let direct = Cell::new(0_usize);
        let sheltered = Cell::new(0_usize);
        let exposed_mode = Cell::new(false);
        let observe = || {
            if let Ok(entries) = fs::read_dir(spill.path()) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        direct.set(direct.get() + 1);
                    } else if path.is_dir() {
                        sheltered.set(sheltered.get() + 1);
                        let mode = entry
                            .metadata()
                            .map(|metadata| metadata.permissions().mode() & 0o077)
                            .unwrap_or(0o077);
                        if mode != 0 {
                            exposed_mode.set(true);
                        }
                    }
                }
            }
            false
        };
        external_sort(
            &mut file,
            8,
            spill.path(),
            Path::new("private-sort"),
            &observe,
            64,
        )?;
        assert_eq!(
            direct.get(),
            0,
            "spill runs must not sit directly in the caller scratch where a path swap replaces them"
        );
        assert!(
            sheltered.get() > 0,
            "the sort keeps its runs in a child directory of the caller scratch"
        );
        assert!(
            !exposed_mode.get(),
            "the run directory stays closed to group and other users"
        );
        Ok(())
    }

    #[test]
    fn enumeration_charges_positions_before_staging() -> TestResult {
        let valid = TxPositionValue::encode(&[TxPosition::new(0, 1), TxPosition::new(1, 1)]);
        let charged = RowExporter::charge_row(&valid, 7, 0)?;
        assert_eq!(charged, 2, "valid positions charge their exact count");
        assert!(
            matches!(
                RowExporter::charge_row(&[], 7, 0),
                Err(IndexBundleError::SourceRow { .. })
            ),
            "empty values must fail validation before staging"
        );
        let zero_len = TxPositionValue::encode(&[TxPosition::new(0, 0)]);
        assert!(
            matches!(
                RowExporter::charge_row(&zero_len, 7, 0),
                Err(IndexBundleError::SourceRow { .. })
            ),
            "zero-length positions must fail validation before staging"
        );
        Ok(())
    }

    #[test]
    fn paged_stream_accepts_an_empty_family() {
        let fake = PagedFake::new(0);
        let (records, bytes) = stream_family_pages(
            &fake,
            PrefixScanLimit {
                max_rows: 7,
                max_bytes: usize::MAX,
            },
            &|| false,
            &mut |_, _| Ok((1, 0)),
        )
        .expect("an empty family completes");
        assert_eq!((records, bytes), (0, 0));
    }

    #[test]
    fn paged_stream_refuses_a_page_that_makes_no_progress() {
        let fake = PagedFake {
            rows: Vec::new(),
            pages: AtomicUsize::new(0),
            stuck: true,
        };
        let result = stream_family_pages(
            &fake,
            PrefixScanLimit {
                max_rows: 7,
                max_bytes: usize::MAX,
            },
            &|| false,
            &mut |_, _| Ok((1, 0)),
        );
        assert!(
            matches!(result, Err(IndexBundleError::Index(_))),
            "an empty incomplete page is a seam error, not a spin"
        );
    }

    struct PagedFake {
        rows: Vec<(HashPrefixRow, Vec<u8>)>,
        pages: AtomicUsize,
        stuck: bool,
    }

    impl PagedFake {
        fn new(count: usize) -> Self {
            let mut rows = Vec::with_capacity(count);
            for index in 0..count {
                let prefix = u64::try_from(index)
                    .expect("test row count fits u64")
                    .to_be_bytes();
                let height = u32::try_from(index % 3).expect("test height residue fits u32");
                rows.push((HashPrefixRow::new(prefix, height), vec![0xA5]));
            }
            Self {
                rows,
                pages: AtomicUsize::new(0),
                stuck: false,
            }
        }

        fn lookup_error() -> IndexError {
            IndexError::from(StorageError::InvalidOperation(
                "the paged export test never calls row lookups",
            ))
        }
    }

    impl TxIndexSnapshot for PagedFake {
        fn capability_watermark(
            &self,
            _capability: IndexCapability,
        ) -> Result<Option<IndexWatermark>, IndexError> {
            Ok(None)
        }

        fn tx_lookup_page(
            &self,
            start_after: Option<&[u8]>,
            limit: PrefixScanLimit,
        ) -> Result<TxIndexPage, IndexError> {
            self.pages.fetch_add(1, Ordering::SeqCst);
            if self.stuck {
                return Ok(TxIndexPage {
                    rows: Vec::new(),
                    complete: false,
                });
            }
            let mut rows = Vec::new();
            let mut bytes = 0_usize;
            for (row, value) in &self.rows {
                let key = row.to_db_row();
                if start_after.is_some_and(|cursor| key.as_slice() <= cursor) {
                    continue;
                }
                let row_bytes = key.len() + value.len();
                if rows.len() >= limit.max_rows
                    || (!rows.is_empty() && bytes.saturating_add(row_bytes) > limit.max_bytes)
                {
                    return Ok(TxIndexPage {
                        rows,
                        complete: false,
                    });
                }
                bytes = bytes.saturating_add(row_bytes);
                rows.push(TxIndexScanRow {
                    row: *row,
                    value: value.clone(),
                });
            }
            Ok(TxIndexPage {
                rows,
                complete: true,
            })
        }

        fn transaction_rows(
            &self,
            _txid: &Txid,
            _limit: PrefixScanLimit,
        ) -> Result<TxIndexScan, IndexError> {
            Err(Self::lookup_error())
        }

        fn funding_transaction_rows(
            &self,
            _txid: &Txid,
            _limit: PrefixScanLimit,
        ) -> Result<crate::FundingTransactionScan, IndexError> {
            Err(Self::lookup_error())
        }

        fn funding_rows(
            &self,
            _scripthash: ScriptHash,
            _limit: PrefixScanLimit,
        ) -> Result<TxIndexScan, IndexError> {
            Err(Self::lookup_error())
        }

        fn funding_rows_from(
            &self,
            _scripthash: ScriptHash,
            _start_height: u32,
            _limit: PrefixScanLimit,
        ) -> Result<TxIndexScan, IndexError> {
            Err(Self::lookup_error())
        }

        fn spending_rows(
            &self,
            _outpoint: &OutPoint,
            _limit: PrefixScanLimit,
        ) -> Result<TxIndexScan, IndexError> {
            Err(Self::lookup_error())
        }

        fn live_rows(
            &self,
            _scripthash: ScriptHash,
            _limit: PrefixScanLimit,
        ) -> Result<ScriptLiveScan, IndexError> {
            Err(Self::lookup_error())
        }
    }

    #[test]
    fn committed_publication_keeps_both_files_and_never_replaces_an_entry() -> TestResult {
        let dir = tempfile::tempdir()?;
        let mut publication = Publication::new(dir.path());
        let (artifact, manifest) = stage(&mut publication, dir.path())?;
        publication.commit()?;
        assert_eq!(fs::read(&artifact)?, b"artifact");
        assert_eq!(fs::read(&manifest)?, b"{}");

        let mut again = Publication::new(dir.path());
        let refused = again.create_new(&manifest);
        assert!(
            matches!(&refused, Err(IndexBundleError::ExistingBundle(path)) if *path == manifest),
            "create-new must refuse an existing manifest"
        );
        drop(refused);
        drop(again);
        assert_eq!(
            fs::read(&manifest)?,
            b"{}",
            "a refused create leaves the existing entry untouched"
        );
        assert_eq!(fs::read(&artifact)?, b"artifact");
        Ok(())
    }
}
