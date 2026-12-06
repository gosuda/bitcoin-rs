use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use bitcoin_rs_chain::chain::{BlockTree, HeaderValidationMode, accept_headers};
use bitcoin_rs_consensus::primitives::{
    AssumeUtxoData, BlockImage, Hash256, Network, OutPoint, Txid,
};
use bitcoin_rs_consensus::verify_block::{BlockRuleContext, check_image_body_binding};
use bitcoin_rs_index::portable::{
    ManifestArtifactTarget, RESTORE_SPILL_BUDGET_BYTES, SpillBudget, TxLookupArtifactBuilder,
    TxLookupEntry, attach_script_history_artifact, attach_tx_lookup_artifact,
};
use bitcoin_rs_index::types::{ScriptHash, ScriptLiveCoin, ScriptLiveRow};
use bitcoin_rs_index::{IndexWatermark, IndexWriter, MAX_LIVE_SCRIPT_SIZE};
use bitcoin_rs_storage::durable_head::DurableHead;
use bitcoin_rs_storage::utxo::contract::decode_undo_record;
use bitcoin_rs_storage::utxo::core_snapshot::{CoreSnapshotStream, SnapshotError};
use bitcoin_rs_storage::{
    AcceptedPrefix, CoinKey, CoinStore, ColumnFamily, CommitAuthority, FlatFileBlockStore, KvStore,
    RocksDbStore, ScriptAttestation, WindowDelta, block_undo_key,
};
use sha2::Digest as _;

use super::chunk::{ChunkReader, assemble_file, chunk_error, drain, precheck};
use super::error::BootstrapError;
use super::manifest::{
    ATTESTATION_ASSUME_VALID, ATTESTATION_FULL, CAP_SCRIPT_HISTORY, CAP_SCRIPT_LIVE, CAP_TX_LOOKUP,
    CHUNK_BYTES, FORMAT, HEADERS, MAX_MANIFEST_BYTES, Manifest, SCRIPT_HISTORY, TX_LOOKUP, UNDO,
    UTXO, VERSION, hex, parse_display_hash, parse_hex32,
};
use super::trust::{MANIFEST_PINS, TrustSource, compiled_pin, trust_root};
use super::undo_archive::{UndoArchiveHeader, UndoArchiveReader};
use super::{
    Phases, StagingGuard, header_hash, image_positions, publish_staging, staging_dir,
    undo_codec_version,
};
use crate::rebuild::{BlockArchive, read_record_body, scan_archive};

const COIN_INGEST_BATCH: usize = 65_536;
const UNDO_WRITE_BATCH: u32 = 1_024;
const LIVE_STAGE_BATCH: usize = 65_536;
const COIN_CACHE_BYTES: u64 = 64 << 20;

pub(crate) struct ImportRequest<'a> {
    pub(crate) network: Network,
    pub(crate) manifest: &'a Path,
    pub(crate) chunks: &'a Path,
    pub(crate) blocks: &'a [PathBuf],
    pub(crate) to: &'a Path,
    pub(crate) trust: Option<[u8; 32]>,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct ImportReport {
    manifest_sha256: String,
    trust_source: &'static str,
    exporter_attestation: String,
    imported_attestation: &'static str,
    anchor_height: u32,
    anchor_hash: String,
    destination: String,
    indexes: Vec<String>,
    phases_ms: Vec<(String, u128)>,
}

struct Verified {
    manifest: Manifest,
    digest: [u8; 32],
    trust: TrustSource,
    anchor_hash_le: [u8; 32],
}

pub(crate) fn run_snapshot_import(
    request: &ImportRequest<'_>,
) -> Result<ImportReport, BootstrapError> {
    let mut phases = Phases::default();
    let clock = Instant::now();
    let verified = verify_manifest(request)?;
    let manifest = &verified.manifest;
    for artifact in &manifest.artifacts {
        precheck(request.chunks, artifact, manifest.chunk_bytes)?;
    }
    check_destination(request)?;
    phases.record("verify_manifest", clock);

    let (staging, name, parent) = staging_dir(request.to)?;
    let guard = StagingGuard::new(staging.clone());
    assemble(request, &verified, &staging, &mut phases)?;
    let dir = cap_std::fs::Dir::open_ambient_dir(&staging, cap_std::ambient_authority())
        .map_err(BootstrapError::io(&staging))?;
    crate::fs_util::publish_current_schema(
        &dir,
        bitcoin_rs_storage::checkpoint::CURRENT_SCHEMA_VERSION,
    )?;
    drop(dir);
    publish_staging(&parent, &staging, &name)?;
    guard.disarm();
    Ok(ImportReport {
        manifest_sha256: hex(&verified.digest),
        trust_source: verified.trust.as_str(),
        exporter_attestation: manifest.provenance.exporter_attestation.clone(),
        imported_attestation: "unattested",
        anchor_height: manifest.anchor.height,
        anchor_hash: manifest.anchor.hash.clone(),
        destination: request.to.display().to_string(),
        indexes: manifest
            .coverage
            .indexes
            .iter()
            .map(|index| index.capability.clone())
            .collect(),
        phases_ms: phases.into_inner(),
    })
}

fn verify_manifest(request: &ImportRequest<'_>) -> Result<Verified, BootstrapError> {
    let metadata =
        fs::symlink_metadata(request.manifest).map_err(BootstrapError::io(request.manifest))?;
    if !metadata.is_file() || metadata.len() > MAX_MANIFEST_BYTES {
        return Err(BootstrapError::ManifestTooLarge {
            max: MAX_MANIFEST_BYTES,
        });
    }
    let bytes = fs::read(request.manifest).map_err(BootstrapError::io(request.manifest))?;
    let digest: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    if let Some(operator) = request.trust.as_ref()
        && operator != &digest
    {
        return Err(BootstrapError::ManifestDigestMismatch {
            expected: hex(operator),
            actual: hex(&digest),
        });
    }
    let manifest = Manifest::parse_canonical(&bytes)?;
    if manifest.network != request.network.identity_name()
        || manifest.network_magic != hex(&request.network.magic())
    {
        return Err(BootstrapError::NetworkMismatch {
            expected: request.network.identity_name().to_owned(),
            actual: manifest.network.clone(),
        });
    }
    let anchor_hash_le = parse_display_hash("anchor.hash", &manifest.anchor.hash)?;
    let pin = compiled_pin(
        MANIFEST_PINS,
        request.network,
        manifest.anchor.height,
        &anchor_hash_le,
    );
    let trust = trust_root(&digest, request.trust.as_ref(), pin.as_ref())?;
    check_semantics(&manifest, request.network)?;
    Ok(Verified {
        manifest,
        digest,
        trust,
        anchor_hash_le,
    })
}

fn check_semantics(manifest: &Manifest, network: Network) -> Result<(), BootstrapError> {
    let field = |field: &'static str, reason: &str| BootstrapError::ManifestField {
        field,
        reason: reason.to_owned(),
    };
    if manifest.format != FORMAT || manifest.version != VERSION {
        return Err(field("format", "unsupported format or version"));
    }
    if manifest.genesis_hash != network.genesis_block_hash().to_string_be() {
        return Err(BootstrapError::NetworkMismatch {
            expected: network.genesis_block_hash().to_string_be(),
            actual: manifest.genesis_hash.clone(),
        });
    }
    let schema = bitcoin_rs_storage::checkpoint::CURRENT_SCHEMA_VERSION;
    if manifest.storage.schema != schema {
        return Err(BootstrapError::SchemaMismatch {
            expected: schema,
            actual: manifest.storage.schema,
        });
    }
    if manifest.storage.undo_codec != undo_codec_version() {
        return Err(BootstrapError::UndoCodecMismatch {
            expected: undo_codec_version(),
            actual: manifest.storage.undo_codec,
        });
    }
    let index_format = bitcoin_rs_index::index_format_version();
    if manifest.storage.index_format != index_format {
        return Err(BootstrapError::IndexFormatMismatch {
            expected: index_format,
            actual: manifest.storage.index_format,
        });
    }
    let attestation = manifest.provenance.exporter_attestation.as_str();
    if attestation != ATTESTATION_FULL && attestation != ATTESTATION_ASSUME_VALID {
        return Err(BootstrapError::IncompatibleProvenance(
            attestation.to_owned(),
        ));
    }
    if manifest.chunk_bytes != CHUNK_BYTES {
        return Err(field("chunk_bytes", "unsupported chunk size"));
    }
    if manifest.coverage.undo_floor != 1 {
        return Err(BootstrapError::UndoCoverage {
            height: manifest.coverage.undo_floor.min(1),
        });
    }
    let capabilities: Vec<&str> = manifest
        .coverage
        .indexes
        .iter()
        .map(|index| index.capability.as_str())
        .collect();
    let mut expected = vec![HEADERS, UTXO, UNDO];
    match capabilities.as_slice() {
        [] => {}
        [CAP_TX_LOOKUP, CAP_SCRIPT_HISTORY, CAP_SCRIPT_LIVE] => {
            expected.extend([TX_LOOKUP, SCRIPT_HISTORY]);
        }
        _ => {
            return Err(BootstrapError::CoverageArtifactMismatch(format!(
                "unsupported index coverage {capabilities:?}"
            )));
        }
    }
    for index in &manifest.coverage.indexes {
        if index.floor != 0 {
            return Err(BootstrapError::UnsupportedFloor {
                capability: index.capability.clone(),
                floor: index.floor,
            });
        }
    }
    let names: Vec<&str> = manifest
        .artifacts
        .iter()
        .map(|artifact| artifact.name.as_str())
        .collect();
    if names != expected {
        return Err(BootstrapError::CoverageArtifactMismatch(format!(
            "artifacts {names:?} do not match coverage, expected {expected:?}"
        )));
    }
    parse_hex32("anchor.chainwork", &manifest.anchor.chainwork)?;
    parse_display_hash("utxo.hash_serialized_3", &manifest.utxo.hash_serialized_3)?;
    Ok(())
}

fn check_destination(request: &ImportRequest<'_>) -> Result<(), BootstrapError> {
    match fs::symlink_metadata(request.to) {
        Ok(_) => return Err(BootstrapError::DestinationExists(request.to.to_path_buf())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(BootstrapError::io(request.to)(error)),
    }
    let parent = request
        .to
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent)
        .map_err(|_| BootstrapError::DestinationParentMissing(request.to.to_path_buf()))?;
    let destination = parent.join(request.to.file_name().unwrap_or_default());
    let mut inputs = vec![request.chunks.to_path_buf()];
    inputs.extend(request.blocks.iter().cloned());
    for input in inputs {
        let input = fs::canonicalize(&input).map_err(BootstrapError::io(&input))?;
        if input.starts_with(&destination) || destination.starts_with(&input) {
            return Err(BootstrapError::NestedRoots(input));
        }
    }
    Ok(())
}

fn assemble(
    request: &ImportRequest<'_>,
    verified: &Verified,
    staging: &Path,
    phases: &mut Phases,
) -> Result<(), BootstrapError> {
    let manifest = &verified.manifest;
    let network = request.network;
    let anchor_height = manifest.anchor.height;
    let anchor_hash = Hash256::from_le_bytes(&verified.anchor_hash_le);
    let artifact = |name: &str| {
        manifest
            .artifact(name)
            .ok_or_else(|| BootstrapError::CoverageArtifactMismatch(format!("missing {name}")))
    };

    let clock = Instant::now();
    let raw_headers = read_headers(request.chunks, artifact(HEADERS)?, anchor_height)?;
    let headers = check_headers(&raw_headers, network, manifest, &verified.anchor_hash_le)?;
    phases.record("headers", clock);

    let clock = Instant::now();
    let store = Arc::new(RocksDbStore::open(staging.join("chainstate"))?);
    let engine: Arc<dyn KvStore> = store.clone();
    let coins = Arc::new(CoinStore::open(Arc::clone(&engine), COIN_CACHE_BYTES));
    let anchor = AssumeUtxoData {
        height: anchor_height,
        block_hash: anchor_hash,
        hash_serialized: Hash256::from_le_bytes(&parse_display_hash(
            "utxo.hash_serialized_3",
            &manifest.utxo.hash_serialized_3,
        )?),
        chain_tx_count: manifest.anchor.chain_tx_count,
        index_commitments: [None; 4],
    };
    ingest_utxo(request, artifact(UTXO)?, &anchor, &coins, manifest)?;
    phases.record("utxo", clock);

    let clock = Instant::now();
    let covered = !manifest.coverage.indexes.is_empty();
    let scratch = staging.join(".scratch");
    fs::create_dir(&scratch).map_err(BootstrapError::io(&scratch))?;
    let mut tx_lookup = covered
        .then(|| TxLookupArtifactBuilder::new(&scratch))
        .transpose()?;
    let files = FlatFileBlockStore::open(staging)?;
    let body_rows = restore_blocks(
        request,
        artifact(UNDO)?,
        &raw_headers,
        &store,
        &files,
        tx_lookup.as_mut(),
        manifest,
    )?;
    files.sync()?;
    let body_extent = files.append_cursor();
    drop(files);
    phases.record("blocks_and_undo", clock);

    let clock = Instant::now();
    let authority = CommitAuthority::new(Arc::clone(&engine), Arc::clone(&coins));
    authority.commit_prefix(AcceptedPrefix {
        expected_head: None,
        next_head: DurableHead {
            commit_id: 1,
            height: anchor_height,
            tip: anchor_hash,
            chain_tx_count: manifest.anchor.chain_tx_count,
            body_extent: Some(body_extent),
            undo_extent: Some((anchor_height, anchor_hash)),
        },
        undo_rows: Vec::new(),
        body_rows,
        attestation: Some(ScriptAttestation::Unattested),
        coin_delta: WindowDelta::default(),
    })?;
    let staging_dir = cap_std::fs::Dir::open_ambient_dir(staging, cap_std::ambient_authority())
        .map_err(BootstrapError::io(staging))?;
    bitcoin_rs_chain::recovery::publish_snapshot_base_checkpoint(
        &staging_dir,
        staging,
        network,
        &headers,
        &anchor,
        store.as_ref(),
    )
    .map_err(BootstrapError::Checkpoint)?;
    phases.record("durable_head_and_checkpoint", clock);

    if let Some(builder) = tx_lookup {
        let clock = Instant::now();
        attach_indexes(
            request,
            manifest,
            &verified.anchor_hash_le,
            &raw_headers,
            builder,
            staging,
            &scratch,
            &anchor,
        )?;
        phases.record("indexes", clock);
    }
    fs::remove_dir_all(&scratch).map_err(BootstrapError::io(&scratch))?;
    drop(authority);
    drop(coins);
    drop(engine);
    drop(store);
    Ok(())
}

fn read_headers(
    chunks: &Path,
    artifact: &super::manifest::Artifact,
    anchor_height: u32,
) -> Result<Vec<[u8; 80]>, BootstrapError> {
    let expected = (u64::from(anchor_height) + 1) * 80;
    if artifact.bytes != expected {
        return Err(BootstrapError::HeadersLength {
            expected,
            actual: artifact.bytes,
        });
    }
    let mut reader = ChunkReader::open(chunks, artifact)?;
    let mut bytes = Vec::with_capacity(usize::try_from(expected).unwrap_or(0));
    reader
        .read_to_end(&mut bytes)
        .map_err(|error| chunk_error(chunks, error))?;
    Ok(bytes.as_chunks::<80>().0.to_vec())
}

fn check_headers(
    raw: &[[u8; 80]],
    network: Network,
    manifest: &Manifest,
    anchor_hash_le: &[u8; 32],
) -> Result<Vec<bitcoin_rs_consensus::header_rules::BlockHeader>, BootstrapError> {
    let mut headers = Vec::with_capacity(raw.len());
    let mut previous: Option<[u8; 32]> = None;
    for (height, bytes) in (0_u32..).zip(raw) {
        let header: bitcoin_rs_consensus::header_rules::BlockHeader =
            bitcoin_rs_consensus::primitives::deserialize(bytes)
                .map_err(|_| BootstrapError::HeaderDecode { height })?;
        if let Some(previous) = previous
            && bytes[4..36] != previous
        {
            return Err(BootstrapError::AnchorMismatch {
                field: "header linkage",
                expected: hex(&previous),
                found: hex(&bytes[4..36]),
            });
        }
        previous = Some(header_hash(bytes));
        headers.push(header);
    }
    let mut tree = BlockTree::new();
    accept_headers(
        &mut tree,
        &headers,
        network,
        0,
        HeaderValidationMode::HistoricalReplay,
    )
    .map_err(BootstrapError::Headers)?;
    let tip = previous.unwrap_or_default();
    if &tip != anchor_hash_le {
        return Err(BootstrapError::AnchorMismatch {
            field: "hash",
            expected: manifest.anchor.hash.clone(),
            found: super::manifest::display_hash(&tip),
        });
    }
    let node = tree
        .node_by_hash(Hash256::from_le_bytes(&tip))
        .ok_or_else(|| BootstrapError::AnchorMismatch {
            field: "hash",
            expected: manifest.anchor.hash.clone(),
            found: super::manifest::display_hash(&tip),
        })?;
    let chainwork = hex(&node.chainwork.to_be_bytes::<32>());
    if chainwork != manifest.anchor.chainwork {
        return Err(BootstrapError::AnchorMismatch {
            field: "chainwork",
            expected: manifest.anchor.chainwork.clone(),
            found: chainwork,
        });
    }
    Ok(headers)
}

fn ingest_utxo(
    request: &ImportRequest<'_>,
    artifact: &super::manifest::Artifact,
    anchor: &AssumeUtxoData,
    coins: &CoinStore,
    manifest: &Manifest,
) -> Result<(), BootstrapError> {
    let mut reader = ChunkReader::open(request.chunks, artifact)?;
    let stream = CoreSnapshotStream::open_with_anchor(&mut reader, request.network, anchor)
        .map_err(|error| utxo_error(request.chunks, error))?;
    let mut batch: Vec<(CoinKey, bitcoin_rs_storage::Bytes)> =
        Vec::with_capacity(COIN_INGEST_BATCH);
    let streamed = stream
        .stream::<BootstrapError>(|txid, record| {
            batch.push((
                CoinKey(txid.to_le_bytes()),
                bitcoin_rs_storage::Bytes::copy_from_slice(record.bytes()),
            ));
            if batch.len() >= COIN_INGEST_BATCH {
                coins.ingest_sorted(batch.drain(..))?;
            }
            Ok(())
        })
        .map_err(|error| match error {
            BootstrapError::Snapshot(snapshot) => utxo_error(request.chunks, snapshot),
            other => other,
        })?;
    coins.ingest_sorted(batch.drain(..))?;
    drain(&mut reader, request.chunks)?;
    if streamed.coin_stats.utxo_count != manifest.utxo.coins_count {
        return Err(BootstrapError::UtxoCommitmentMismatch {
            field: "coins_count",
            expected: manifest.utxo.coins_count.to_string(),
            found: streamed.coin_stats.utxo_count.to_string(),
        });
    }
    let muhash = streamed.coin_stats.muhash.finalize_hash().to_string_be();
    if muhash != manifest.utxo.muhash {
        return Err(BootstrapError::UtxoCommitmentMismatch {
            field: "muhash",
            expected: manifest.utxo.muhash.clone(),
            found: muhash,
        });
    }
    Ok(())
}

fn utxo_error(chunks: &Path, error: SnapshotError) -> BootstrapError {
    match error {
        SnapshotError::CommitmentMismatch { expected, actual } => {
            BootstrapError::UtxoCommitmentMismatch {
                field: "hash_serialized_3",
                expected: expected.to_string_be(),
                found: actual.to_string_be(),
            }
        }
        SnapshotError::Io(io) => chunk_error(chunks, io),
        other => BootstrapError::Snapshot(other),
    }
}

fn find_block<'a>(
    archives: &'a [BlockArchive],
    hash: &[u8; 32],
) -> Option<(&'a BlockArchive, &'a crate::rebuild::RecordRef)> {
    archives
        .iter()
        .find_map(|archive| archive.records.get(hash).map(|record| (archive, record)))
}

fn restore_blocks(
    request: &ImportRequest<'_>,
    undo: &super::manifest::Artifact,
    raw_headers: &[[u8; 80]],
    store: &Arc<RocksDbStore>,
    files: &FlatFileBlockStore,
    mut tx_lookup: Option<&mut TxLookupArtifactBuilder>,
    manifest: &Manifest,
) -> Result<Vec<(u32, Hash256, bitcoin_rs_storage::BlockFilePosition)>, BootstrapError> {
    let archives = request
        .blocks
        .iter()
        .map(|dir| scan_archive(dir).map_err(BootstrapError::from))
        .collect::<Result<Vec<_>, _>>()?;
    let undo_path = request.chunks.join(UNDO);
    let mut undo_chunks = ChunkReader::open(request.chunks, undo)?;
    let mut undo_reader = UndoArchiveReader::open(
        &mut undo_chunks,
        &undo_path,
        UndoArchiveHeader {
            network_magic: request.network.magic(),
            schema: manifest.storage.schema,
            undo_codec: manifest.storage.undo_codec,
            floor: manifest.coverage.undo_floor,
            anchor_height: manifest.anchor.height,
            anchor_hash_le: parse_display_hash("anchor.hash", &manifest.anchor.hash)?,
        },
    )?;
    let mut body_rows = Vec::with_capacity(raw_headers.len());
    let mut batch = store.new_batch();
    for (height, header) in (0_u32..).zip(raw_headers) {
        let hash_le = header_hash(header);
        let hash = Hash256::from_le_bytes(&hash_le);
        let (archive, record) =
            find_block(&archives, &hash_le).ok_or(BootstrapError::BlockMissing { height })?;
        if record.height != height {
            return Err(BootstrapError::BlockMissing { height });
        }
        let body = read_record_body(archive, record)?;
        let image =
            BlockImage::from_raw(bitcoin_rs_storage::Bytes::from(body)).map_err(|error| {
                BootstrapError::BlockDecode {
                    height,
                    reason: error.to_string(),
                }
            })?;
        if image.header_bytes() != *header {
            return Err(BootstrapError::BlockMissing { height });
        }
        check_image_body_binding(
            &image,
            BlockRuleContext {
                segwit_active: request.network.is_segwit_active(height),
            },
        )
        .map_err(|source| BootstrapError::BlockBinding { height, source })?;
        if let Some(builder) = tx_lookup.as_deref_mut() {
            for (txid, position) in image_positions(&image) {
                builder.push(&TxLookupEntry {
                    txid,
                    height,
                    position,
                })?;
            }
        }
        if height >= 1 {
            let record = undo_reader
                .next_record()?
                .ok_or(BootstrapError::UndoCoverage { height })?;
            if record.hash_le != hash_le {
                return Err(BootstrapError::UndoCoverage { height });
            }
            let restores = decode_undo_record(&record.value, hash)
                .map_err(|source| BootstrapError::UndoDecode { height, source })?
                .restores()
                .len();
            let inputs = prior_block_inputs(&image);
            if restores != inputs {
                return Err(BootstrapError::UndoBlockMismatch {
                    height,
                    restores,
                    inputs,
                });
            }
            batch.put(
                ColumnFamily::UndoData,
                &block_undo_key(height, hash),
                &record.value,
            );
            if height % UNDO_WRITE_BATCH == 0 {
                store.write(std::mem::replace(&mut batch, store.new_batch()))?;
            }
        }
        let position = files.append(height, hash_le, image.bytes())?;
        body_rows.push((height, hash, position));
    }
    if undo_reader.next_record()?.is_some() {
        return Err(BootstrapError::UndoArchive("records follow the anchor"));
    }
    drain(&mut undo_chunks, request.chunks)?;
    store.write(batch)?;
    Ok(body_rows)
}

/// Inputs that spend a coin created before this block; undo restores exactly these.
fn prior_block_inputs(image: &BlockImage) -> usize {
    let mut created = std::collections::HashSet::with_capacity(image.tx_count());
    let mut inputs = 0_usize;
    for index in 0..image.tx_count() {
        let tx = image.tx(index);
        if index > 0 {
            for input in 0..tx.input_count() {
                if !created.contains(tx.input_outpoint(input).txid.as_bytes()) {
                    inputs += 1;
                }
            }
        }
        created.insert(*tx.txid().as_bytes());
    }
    inputs
}

fn attach_indexes(
    request: &ImportRequest<'_>,
    manifest: &Manifest,
    anchor_hash_le: &[u8; 32],
    raw_headers: &[[u8; 80]],
    builder: TxLookupArtifactBuilder,
    staging: &Path,
    scratch: &Path,
    anchor: &AssumeUtxoData,
) -> Result<(), BootstrapError> {
    let base = IndexWatermark {
        height: manifest.anchor.height,
        hash: *anchor_hash_le,
    };
    let shipped = manifest
        .artifact(TX_LOOKUP)
        .ok_or_else(|| BootstrapError::CoverageArtifactMismatch("missing TxLookup".to_owned()))?;
    let mut shipped_reader = ChunkReader::open(request.chunks, shipped)?;
    drain(&mut shipped_reader, request.chunks)?;
    let derived = scratch.join(TX_LOOKUP);
    let summary = builder.finish(request.network, base, &derived)?;
    if hex(&summary.sha256) != shipped.sha256 || summary.bytes != shipped.bytes {
        return Err(BootstrapError::TxLookupLocatorMismatch);
    }
    let store = Arc::new(RocksDbStore::open(staging.join("txindex"))?);
    let writer = parking_lot::RwLock::new(IndexWriter::open(store, 1)?);
    let budget = SpillBudget::new(RESTORE_SPILL_BUDGET_BYTES);
    let target = |path: PathBuf,
                  artifact: &super::manifest::Artifact|
     -> Result<ManifestArtifactTarget, BootstrapError> {
        Ok(ManifestArtifactTarget {
            artifact_path: path,
            base_height: base.height,
            base_hash: base.hash,
            floor: 0,
            network: request.network,
            index_format: manifest.storage.index_format,
            sha256: parse_hex32("artifacts.sha256", &artifact.sha256)?,
            size_bytes: artifact.bytes,
            chain_tx_count: manifest.anchor.chain_tx_count,
        })
    };
    let header_rows: Vec<&[u8; 80]> = raw_headers.iter().collect();
    attach_tx_lookup_artifact(
        &writer,
        &target(derived.clone(), shipped)?,
        &header_rows,
        scratch,
        &budget,
    )?;
    fs::remove_file(&derived).map_err(BootstrapError::io(&derived))?;

    let history = manifest.artifact(SCRIPT_HISTORY).ok_or_else(|| {
        BootstrapError::CoverageArtifactMismatch("missing ScriptHistory".to_owned())
    })?;
    let history_path = scratch.join(SCRIPT_HISTORY);
    assemble_file(request.chunks, history, &history_path)?;
    let block_hashes: Vec<[u8; 32]> = raw_headers.iter().map(header_hash).collect();
    attach_script_history_artifact(
        &writer,
        &target(history_path.clone(), history)?,
        &block_hashes,
        scratch,
        &budget,
    )?;
    fs::remove_file(&history_path).map_err(BootstrapError::io(&history_path))?;

    let writer = writer.into_inner();
    seed_script_live(request, manifest, anchor, &writer)?;
    writer.publish_script_live_seed(base)?;
    Ok(())
}

fn seed_script_live(
    request: &ImportRequest<'_>,
    manifest: &Manifest,
    anchor: &AssumeUtxoData,
    writer: &IndexWriter<RocksDbStore>,
) -> Result<(), BootstrapError> {
    let utxo = manifest
        .artifact(UTXO)
        .ok_or_else(|| BootstrapError::CoverageArtifactMismatch("missing UTXO".to_owned()))?;
    let mut reader = ChunkReader::open(request.chunks, utxo)?;
    let stream = CoreSnapshotStream::open_with_anchor(&mut reader, request.network, anchor)
        .map_err(|error| utxo_error(request.chunks, error))?;
    let mut rows: Vec<Vec<u8>> = Vec::with_capacity(LIVE_STAGE_BATCH);
    stream
        .stream::<BootstrapError>(|txid, record| {
            for output in record.outputs() {
                let script = output.script_pubkey;
                if script.first() == Some(&0x6a) || script.len() > MAX_LIVE_SCRIPT_SIZE {
                    continue;
                }
                let scripthash = ScriptHash::from_script_bytes(script);
                let outpoint = OutPoint {
                    txid: Txid::from(txid),
                    vout: output.vout,
                };
                let row = ScriptLiveRow::new(scripthash, &outpoint);
                let value =
                    ScriptLiveCoin::new(scripthash, output.value, output.height, output.coinbase)
                        .encode_value()
                        .map_err(|_| {
                            BootstrapError::UndoArchive("a live coin value does not encode")
                        })?;
                let mut bytes = row.as_bytes().to_vec();
                bytes.extend_from_slice(&value);
                rows.push(bytes);
            }
            if rows.len() >= LIVE_STAGE_BATCH {
                writer.stage_script_live_rows(&mut rows.drain(..))?;
            }
            Ok(())
        })
        .map_err(|error| match error {
            BootstrapError::Snapshot(snapshot) => utxo_error(request.chunks, snapshot),
            other => other,
        })?;
    writer.stage_script_live_rows(&mut rows.drain(..))?;
    drain(&mut reader, request.chunks)
}
