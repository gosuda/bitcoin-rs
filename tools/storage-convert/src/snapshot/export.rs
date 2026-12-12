use std::fs;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use bitcoin_rs_consensus::primitives::{Hash256, Network};
use bitcoin_rs_index::{IndexCapability, IndexReader as _, IndexWatermark, IndexWriter};
use bitcoin_rs_storage::durable_head::{DURABLE_HEAD_KEY, DurableHead};
use bitcoin_rs_storage::undo::UndoStore as _;
use bitcoin_rs_storage::utxo::core_snapshot::{CoreV2Base, write_core_v2_snapshot};
use bitcoin_rs_storage::{
    ColumnFamily, DurableHeadStore as _, KvDurableHeadStore, KvStore, RocksDbStore,
    ScriptAttestation, StorageBackend, block_undo_key,
};

use super::chunk::{ChunkWriter, split_file};
use super::error::BootstrapError;
use super::manifest::{
    ATTESTATION_ASSUME_VALID, ATTESTATION_FULL, Anchor, Artifact, CAP_SCRIPT_HISTORY,
    CAP_SCRIPT_LIVE, CAP_TX_LOOKUP, CHUNK_BYTES, CHUNKS_DIR, Coverage, FORMAT, HEADERS,
    IndexCoverage, MANIFEST_FILE, Manifest, Provenance, SCRIPT_HISTORY, StorageFormat, UNDO, UTXO,
    UtxoCommitment, VERSION, display_hash, hex,
};
use super::undo_archive::{UndoArchiveHeader, write_record};
use super::{Phases, publish_staging, staging_dir, undo_codec_version};
use crate::rebuild::read_datadir_epoch;

pub(crate) struct ExportRequest<'a> {
    pub(crate) datadir: &'a Path,
    pub(crate) network: Network,
    pub(crate) out: &'a Path,
    pub(crate) utxo_only: bool,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct ArtifactReport {
    name: String,
    bytes: u64,
    chunks: usize,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct ExportReport {
    manifest_sha256: String,
    network: String,
    anchor_height: u32,
    anchor_hash: String,
    artifacts: Vec<ArtifactReport>,
    phases_ms: Vec<(String, u128)>,
}

struct SourceHead {
    head: DurableHead,
    attestation: ScriptAttestation,
}

pub(crate) fn run_snapshot_export(
    request: &ExportRequest<'_>,
) -> Result<ExportReport, BootstrapError> {
    let mut phases = Phases::default();
    if request.out.exists() {
        return Err(BootstrapError::OutputExists(request.out.to_path_buf()));
    }
    let _lock = bitcoin_rs_storage::data_dir_lock::DataDirLock::acquire(request.datadir)?;
    refuse_non_default_rule_profile(request.datadir)?;
    read_datadir_epoch(request.datadir)?;
    if bitcoin_rs_chain::recovery::requires_full_revalidation(request.datadir) {
        return Err(BootstrapError::PendingRecovery(
            "a full revalidation marker is present",
        ));
    }
    if request.datadir.join(".txindex.reset").exists() {
        return Err(BootstrapError::PendingRecovery(
            "a derived index reset intent is present",
        ));
    }
    let chainstate_dir = request.datadir.join("chainstate");
    require_rocksdb(&chainstate_dir)?;
    let store = Arc::new(RocksDbStore::open(&chainstate_dir).map_err(BootstrapError::Storage)?);
    let source = load_source_head(&store)?;
    let head = source.head;
    if head.height == 0 {
        return Err(BootstrapError::GenesisAnchor);
    }
    let anchor_hash = head.tip.to_le_bytes();

    let clock = Instant::now();
    let (headers, chainwork, checkpoint_stats) = {
        let restored = bitcoin_rs_chain::recovery::prepare_initial_state_with_engine(
            request.datadir,
            request.network,
        )?;
        let tip = restored.initial.applied_tip.ok_or_else(|| {
            BootstrapError::CheckpointNotAtHead("no checkpoint is published".to_owned())
        })?;
        if tip.height != head.height
            || tip.hash != head.tip
            || tip.chain_tx_count.to_wire() != head.chain_tx_count
        {
            return Err(BootstrapError::CheckpointNotAtHead(format!(
                "checkpoint tip {} at height {}, durable head {} at height {}",
                tip.hash.to_string_be(),
                tip.height,
                head.tip.to_string_be(),
                head.height
            )));
        }
        let headers = active_headers(&restored.initial.tree, head.tip, head.height)?;
        (headers, tip.chainwork, restored.initial.coin_stats)
    };
    phases.record("checkpoint", clock);

    let undo_floor = bitcoin_rs_storage::pruning::load_executed_frontier(store.as_ref())?
        .map_or(0, |frontier| frontier.height())
        .max(1);
    if bitcoin_rs_storage::pruning::load_pruneheight(store.as_ref())?.is_some() {
        return Err(BootstrapError::PrunedSource);
    }
    let index = if request.utxo_only {
        None
    } else {
        Some(open_index_at_anchor(
            request.datadir,
            head.height,
            anchor_hash,
        )?)
    };

    let (staging, out_name, parent) = staging_dir(request.out)?;
    let guard = super::StagingGuard::new(staging.clone());
    let chunks = staging.join(CHUNKS_DIR);
    fs::create_dir(&chunks).map_err(BootstrapError::io(&chunks))?;
    let mut artifacts = Vec::new();

    let clock = Instant::now();
    let mut writer = ChunkWriter::new(&chunks, HEADERS, CHUNK_BYTES);
    for header in &headers {
        writer
            .write_all(header)
            .map_err(BootstrapError::io(&chunks))?;
    }
    artifacts.push(writer.finish().map_err(BootstrapError::io(&chunks))?);
    phases.record("headers", clock);

    let clock = Instant::now();
    let snapshot = store.snapshot()?;
    let mut writer = ChunkWriter::new(&chunks, UTXO, CHUNK_BYTES);
    let written = write_core_v2_snapshot(
        snapshot.as_ref(),
        &CoreV2Base {
            network: request.network,
            base_hash: head.tip,
            base_height: head.height,
            coins_count: checkpoint_stats.utxo_count,
        },
        &mut writer,
        &|| false,
    )?;
    drop(snapshot);
    artifacts.push(writer.finish().map_err(BootstrapError::io(&chunks))?);
    if let Some(pin) = request.network.assume_utxo_for_height(head.height)
        && pin.block_hash == head.tip
        && pin.hash_serialized != written.txoutset_hash
    {
        return Err(BootstrapError::CorePinMismatch {
            expected: pin.hash_serialized.to_string_be(),
            found: written.txoutset_hash.to_string_be(),
        });
    }
    phases.record("utxo", clock);

    let clock = Instant::now();
    artifacts.push(write_undo(
        &store,
        request.network,
        &chunks,
        &headers,
        undo_floor,
        head,
    )?);
    phases.record("undo", clock);

    let mut indexes = Vec::new();
    if let Some(index) = index {
        let clock = Instant::now();
        let work = staging.join("work");
        fs::create_dir(&work).map_err(BootstrapError::io(&work))?;
        let base = IndexWatermark {
            height: head.height,
            hash: anchor_hash,
        };
        let script_history_path = work.join(SCRIPT_HISTORY);
        let summary = bitcoin_rs_index::portable::write_script_history_artifact(
            &index,
            request.network,
            &script_history_path,
        )?;
        if summary.base != base || summary.floor != 0 {
            return Err(BootstrapError::IndexNotAtAnchor {
                capability: CAP_SCRIPT_HISTORY,
                reason: "the script history artifact is not at the anchor".to_owned(),
            });
        }
        artifacts.push(split_file(
            &script_history_path,
            &chunks,
            SCRIPT_HISTORY,
            CHUNK_BYTES,
        )?);
        fs::remove_dir_all(&work).map_err(BootstrapError::io(&work))?;
        for capability in [CAP_TX_LOOKUP, CAP_SCRIPT_HISTORY, CAP_SCRIPT_LIVE] {
            indexes.push(IndexCoverage {
                capability: capability.to_owned(),
                floor: 0,
            });
        }
        phases.record("indexes", clock);
    }

    let manifest = Manifest {
        format: FORMAT.to_owned(),
        version: VERSION,
        network: request.network.identity_name().to_owned(),
        network_magic: hex(&request.network.magic()),
        genesis_hash: request.network.genesis_block_hash().to_string_be(),
        anchor: Anchor {
            height: head.height,
            hash: head.tip.to_string_be(),
            chainwork: hex(&chainwork.to_be_bytes::<32>()),
            chain_tx_count: head.chain_tx_count,
        },
        storage: StorageFormat {
            schema: bitcoin_rs_storage::checkpoint::CURRENT_SCHEMA_VERSION,
            undo_codec: undo_codec_version(),
            index_format: bitcoin_rs_index::index_format_version(),
        },
        provenance: Provenance {
            exporter_attestation: match source.attestation {
                ScriptAttestation::Full => ATTESTATION_FULL,
                _ => ATTESTATION_ASSUME_VALID,
            }
            .to_owned(),
        },
        utxo: UtxoCommitment {
            coins_count: written.coins,
            hash_serialized_3: written.txoutset_hash.to_string_be(),
            muhash: checkpoint_stats.muhash.finalize_hash().to_string_be(),
        },
        coverage: Coverage {
            undo_floor,
            indexes,
        },
        chunk_bytes: CHUNK_BYTES,
        artifacts: artifacts.clone(),
    };
    let bytes = manifest.to_canonical_bytes()?;
    let manifest_path = staging.join(MANIFEST_FILE);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&manifest_path)
        .map_err(BootstrapError::io(&manifest_path))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(BootstrapError::io(&manifest_path))?;
    drop(file);
    publish_staging(guard, &parent, &out_name)?;
    Ok(ExportReport {
        manifest_sha256: hex(&<sha2::Sha256 as sha2::Digest>::digest(&bytes)),
        network: request.network.identity_name().to_owned(),
        anchor_height: head.height,
        anchor_hash: display_hash(&anchor_hash),
        artifacts: artifacts
            .iter()
            .map(|artifact: &Artifact| ArtifactReport {
                name: artifact.name.clone(),
                bytes: artifact.bytes,
                chunks: artifact.chunks.len(),
            })
            .collect(),
        phases_ms: phases.into_inner(),
    })
}

fn refuse_non_default_rule_profile(datadir: &Path) -> Result<(), BootstrapError> {
    let marker = datadir.join(bitcoin_rs_chain::events::RULE_PROFILE_FILE);
    match fs::symlink_metadata(&marker) {
        Ok(_) => Err(BootstrapError::NonDefaultRuleProfile),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(BootstrapError::io(&marker)(error)),
    }
}

fn load_source_head(store: &Arc<RocksDbStore>) -> Result<SourceHead, BootstrapError> {
    let bytes = store
        .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
        .ok_or(BootstrapError::MissingDurableHead)?;
    let head = DurableHead::decode(&bytes).ok_or(BootstrapError::MissingDurableHead)?;
    if bitcoin_rs_storage::undo::KvUndoStore::new(Arc::clone(store))
        .load_disconnect_marker()?
        .is_some()
    {
        return Err(BootstrapError::PendingRecovery(
            "a disconnect marker is present",
        ));
    }
    let attestation = KvDurableHeadStore::new(Arc::clone(store)).load_attestation(&head)?;
    if attestation < ScriptAttestation::AssumeValid {
        return Err(BootstrapError::ExporterNotValidated(attestation));
    }
    Ok(SourceHead { head, attestation })
}

fn active_headers(
    tree: &bitcoin_rs_chain::chain::BlockTree,
    tip: Hash256,
    height: u32,
) -> Result<Vec<[u8; 80]>, BootstrapError> {
    let missing = || {
        BootstrapError::CheckpointNotAtHead(
            "the head is not in the checkpoint header tree".to_owned(),
        )
    };
    let mut cursor = tree.lookup(tip).ok_or_else(missing)?;
    let mut headers = Vec::with_capacity(usize::try_from(height).unwrap_or(0).saturating_add(1));
    loop {
        let node = tree.node(cursor).map_err(BootstrapError::Headers)?;
        headers.push(node.header.to_bytes());
        match node.parent {
            Some(parent) => cursor = parent,
            None => break,
        }
    }
    headers.reverse();
    if headers.len()
        != usize::try_from(height)
            .unwrap_or(usize::MAX)
            .saturating_add(1)
    {
        return Err(missing());
    }
    Ok(headers)
}

fn open_index_at_anchor(
    datadir: &Path,
    height: u32,
    hash: [u8; 32],
) -> Result<IndexWriter<RocksDbStore>, BootstrapError> {
    let path = datadir.join("txindex");
    if !path.is_dir() {
        return Err(BootstrapError::IndexNotAtAnchor {
            capability: CAP_TX_LOOKUP,
            reason: "the datadir has no txindex namespace".to_owned(),
        });
    }
    require_rocksdb(&path)?;
    let store = Arc::new(RocksDbStore::open(&path)?);
    if let Some(manifest_sha256) = bitcoin_rs_index::snapshot_provenance(store.as_ref())? {
        return Err(BootstrapError::IndexFromSnapshot {
            manifest_sha256: hex(&manifest_sha256),
        });
    }
    let writer = IndexWriter::open(store, 1)?;
    let watermarks = writer.watermarks()?;
    let snapshot = writer.snapshot()?;
    let anchor = IndexWatermark { height, hash };
    for (capability, name, watermark) in [
        (
            IndexCapability::TxLookup,
            CAP_TX_LOOKUP,
            watermarks.tx_lookup,
        ),
        (
            IndexCapability::ScriptHistory,
            CAP_SCRIPT_HISTORY,
            watermarks.script_history,
        ),
        (
            IndexCapability::ScriptLive,
            CAP_SCRIPT_LIVE,
            watermarks.script_live,
        ),
    ] {
        if watermark != Some(anchor) {
            return Err(BootstrapError::IndexNotAtAnchor {
                capability: name,
                reason: format!("watermark is {watermark:?}"),
            });
        }
        if capability != IndexCapability::ScriptLive {
            let floor = snapshot.capability_floor(capability)?;
            if floor != 0 {
                return Err(BootstrapError::IndexNotAtAnchor {
                    capability: name,
                    reason: format!("floor is {floor}"),
                });
            }
        }
    }
    drop(snapshot);
    Ok(writer)
}

fn require_rocksdb(dir: &Path) -> Result<(), BootstrapError> {
    match bitcoin_rs_storage::detect_engine(dir)? {
        Some(StorageBackend::RocksDb) => Ok(()),
        _ => Err(BootstrapError::UnsupportedEngine {
            path: dir.to_path_buf(),
        }),
    }
}

fn write_undo(
    store: &Arc<RocksDbStore>,
    network: Network,
    chunks: &Path,
    headers: &[[u8; 80]],
    floor: u32,
    head: DurableHead,
) -> Result<Artifact, BootstrapError> {
    let header = UndoArchiveHeader {
        network_magic: network.magic(),
        schema: bitcoin_rs_storage::checkpoint::CURRENT_SCHEMA_VERSION,
        undo_codec: undo_codec_version(),
        floor,
        anchor_height: head.height,
        anchor_hash_le: head.tip.to_le_bytes(),
    };
    let mut out = BufWriter::with_capacity(1 << 20, ChunkWriter::new(chunks, UNDO, CHUNK_BYTES));
    out.write_all(&header.encode()?)
        .map_err(BootstrapError::io(chunks))?;
    for height in floor..=head.height {
        let hash_le = headers
            .get(usize::try_from(height).unwrap_or(usize::MAX))
            .map(super::header_hash)
            .ok_or(BootstrapError::UndoCoverage { height })?;
        let value = store
            .get(
                ColumnFamily::UndoData,
                &block_undo_key(height, Hash256::from_le_bytes(&hash_le)),
            )?
            .ok_or(BootstrapError::UndoCoverage { height })?;
        write_record(&mut out, height, &hash_le, &value).map_err(BootstrapError::io(chunks))?;
    }
    out.into_inner()
        .map_err(|error| BootstrapError::io(chunks)(error.into_error()))?
        .finish()
        .map_err(BootstrapError::io(chunks))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_profile_marker_refuses_snapshot_export() -> Result<(), BootstrapError> {
        let temp = tempfile::tempdir().map_err(BootstrapError::io("tempdir"))?;
        assert!(refuse_non_default_rule_profile(temp.path()).is_ok());
        std::fs::write(
            temp.path()
                .join(bitcoin_rs_chain::events::RULE_PROFILE_FILE),
            b"bip360-p2mr-v0.13.0-pqsig\n",
        )
        .map_err(BootstrapError::io("RULE_PROFILE"))?;
        assert!(matches!(
            refuse_non_default_rule_profile(temp.path()),
            Err(BootstrapError::NonDefaultRuleProfile)
        ));

        let datadir = temp.path().join("datadir");
        std::fs::create_dir(&datadir).map_err(BootstrapError::io("datadir"))?;
        std::fs::copy(
            temp.path()
                .join(bitcoin_rs_chain::events::RULE_PROFILE_FILE),
            datadir.join(bitcoin_rs_chain::events::RULE_PROFILE_FILE),
        )
        .map_err(BootstrapError::io("RULE_PROFILE"))?;
        let out = temp.path().join("snapshot-out");
        let request = ExportRequest {
            datadir: &datadir,
            network: Network::Regtest,
            out: &out,
            utxo_only: true,
        };
        assert!(matches!(
            run_snapshot_export(&request),
            Err(BootstrapError::NonDefaultRuleProfile)
        ));
        Ok(())
    }
}
