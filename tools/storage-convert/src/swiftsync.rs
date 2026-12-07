mod aggregate;
mod artifact;
mod blocks;
mod produce;
mod validate;

use std::path::{Path, PathBuf};
use std::time::Instant;

use bitcoin_rs_chain::chain::{BlockTree, HeaderValidationMode, accept_headers};
use bitcoin_rs_consensus::primitives::{AssumeUtxoData, Hash256, Header, Network, deserialize};
use bitcoin_rs_storage::utxo::UtxoRecord;
use bitcoin_rs_storage::utxo::record::OwnedUtxoOut;
use bitcoin_rs_storage::{Bytes, CoinKey, ScriptAttestation};

use crate::snapshot::{
    Assembly, BootstrapError, Phases, StagingGuard, SWIFTSYNC_MANIFEST_PINS, TrustSource,
    check_destination, compiled_pin, publish_staging, staging_dir, trust_root,
};
use aggregate::Salt;
use artifact::{Artifacts, Manifest};
use blocks::BlockFiles;
use validate::{ChainView, Validated};

const MAX_MANIFEST_BYTES: u64 = 1 << 20;
const COIN_INGEST_BATCH: usize = 65_536;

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
    attestation: &'static str,
    anchor_height: u32,
    anchor_hash: String,
    transactions: u64,
    inputs: u64,
    outputs: u64,
    coinbase_duplicates: usize,
    coins: u64,
    total_amount: u64,
    muhash: String,
    hash_serialized_3: String,
    destination: String,
    phases_ms: Vec<(String, u128)>,
}

pub(crate) struct ExportRequest<'a> {
    pub(crate) network: Network,
    pub(crate) blocks: &'a [PathBuf],
    pub(crate) tip: [u8; 32],
    pub(crate) height: u32,
    pub(crate) chunk_blocks: u32,
    pub(crate) out: &'a Path,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct ExportReport {
    manifest_sha256: String,
    blocks: u32,
    chunks: usize,
    coins: u64,
    total_amount: u64,
    muhash: String,
}

pub(crate) fn run_swiftsync_export(
    request: &ExportRequest<'_>,
) -> Result<ExportReport, BootstrapError> {
    supported(request.network)?;
    if std::fs::symlink_metadata(request.out).is_ok() {
        return Err(BootstrapError::OutputExists(request.out.to_path_buf()));
    }
    let files = BlockFiles::read(request.blocks, request.network)?;
    let blocks = request.height.saturating_add(1);
    let bodies = files.chain(request.tip, blocks)?;
    header_chain(&bodies, request.network)?;
    let produced = produce::produce(&bodies, request.network, request.chunk_blocks, request.out)?;
    Ok(ExportReport {
        manifest_sha256: crate::snapshot::hex(&produced.manifest),
        blocks,
        chunks: produced.chunks,
        coins: produced.stats.utxo_count,
        total_amount: produced.stats.total_amount,
        muhash: produced.stats.muhash.finalize_hash().to_string_be(),
    })
}

pub(crate) fn run_swiftsync_import(
    request: &ImportRequest<'_>,
) -> Result<ImportReport, BootstrapError> {
    supported(request.network)?;
    let mut phases = Phases::default();
    let clock = Instant::now();
    let (manifest, digest, trust) = verify_manifest(request)?;
    let mut inputs = vec![request.chunks.to_path_buf()];
    inputs.extend(request.blocks.iter().cloned());
    check_destination(request.to, &inputs)?;
    let tip = manifest.tip;
    let blocks = manifest.blocks;
    let artifacts = Artifacts::load(request.chunks, manifest)?;
    phases.record("verify_artifacts", clock);

    let clock = Instant::now();
    let files = BlockFiles::read(request.blocks, request.network)?;
    let bodies = files.chain(*tip.as_byte_array(), blocks)?;
    let (tree, headers, ids) = header_chain(&bodies, request.network)?;
    if trust == TrustSource::Operator {
        let tip_work = tree
            .node(ids.last().copied().ok_or(BootstrapError::BlockMissing { height: 0 })?)
            .map_err(BootstrapError::Headers)?
            .chainwork
            .to_be_bytes::<32>();
        if tip_work < request.network.minimum_chain_work() {
            return Err(BootstrapError::BelowMinimumChainWork {
                chainwork: crate::snapshot::hex(&tip_work),
            });
        }
    }
    let mtp = ids
        .iter()
        .map(|id| {
            tree.median_time_past_at(*id)
                .ok_or(BootstrapError::BlockMissing { height: 0 })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let chain = ChainView {
        bodies,
        headers: headers
            .iter()
            .map(|header| (*header, Hash256::from(header.compute_hash())))
            .collect(),
        mtp,
    };
    phases.record("blocks_and_headers", clock);

    let clock = Instant::now();
    let validated = validate::validate(&chain, &artifacts, Salt::from_os()?, request.network)?;
    phases.record("validate", clock);

    let (staging, name, parent) = staging_dir(request.to)?;
    let guard = StagingGuard::new(staging.clone());
    let anchor_height = blocks.saturating_sub(1);
    let summary = summary(&validated);
    let hash_serialized_3 = materialize(
        request.network,
        &staging,
        &chain,
        &headers,
        validated,
        tip,
        &mut phases,
    )?;
    let dir = cap_std::fs::Dir::open_ambient_dir(&staging, cap_std::ambient_authority())
        .map_err(BootstrapError::io(&staging))?;
    crate::fs_util::publish_current_schema(
        &dir,
        bitcoin_rs_storage::checkpoint::CURRENT_SCHEMA_VERSION,
    )?;
    drop(dir);
    publish_staging(guard, &parent, &name)?;
    Ok(ImportReport {
        manifest_sha256: crate::snapshot::hex(&digest),
        trust_source: trust.as_str(),
        attestation: "full",
        anchor_height,
        anchor_hash: tip.to_string_be(),
        transactions: summary.transactions,
        inputs: summary.inputs,
        outputs: summary.outputs,
        coinbase_duplicates: summary.coinbase_duplicates,
        coins: summary.coins,
        total_amount: summary.total_amount,
        muhash: summary.muhash,
        hash_serialized_3,
        destination: request.to.display().to_string(),
        phases_ms: phases.into_inner(),
    })
}

const fn supported(network: Network) -> Result<(), BootstrapError> {
    match network {
        Network::Mainnet | Network::Regtest => Ok(()),
        _ => Err(BootstrapError::UnsupportedNetwork {
            network: network.identity_name(),
        }),
    }
}

fn verify_manifest(
    request: &ImportRequest<'_>,
) -> Result<(Manifest, [u8; 32], TrustSource), BootstrapError> {
    let metadata =
        std::fs::symlink_metadata(request.manifest).map_err(BootstrapError::io(request.manifest))?;
    if !metadata.is_file() || metadata.len() > MAX_MANIFEST_BYTES {
        return Err(BootstrapError::ManifestTooLarge {
            max: MAX_MANIFEST_BYTES,
        });
    }
    let bytes = std::fs::read(request.manifest).map_err(BootstrapError::io(request.manifest))?;
    let digest = artifact::digest(&bytes);
    let manifest = Manifest::decode(&bytes, request.manifest)?;
    if manifest.network_magic != request.network.magic() {
        return Err(BootstrapError::NetworkMismatch {
            expected: request.network.identity_name().to_owned(),
            actual: crate::snapshot::hex(&manifest.network_magic),
        });
    }
    let pin = compiled_pin(
        SWIFTSYNC_MANIFEST_PINS,
        request.network,
        manifest.blocks.saturating_sub(1),
        manifest.tip.as_byte_array(),
    );
    let trust = trust_root(&digest, request.trust.as_ref(), pin.as_ref())?;
    Ok((manifest, digest, trust))
}

type HeaderChain = (BlockTree, Vec<Header>, Vec<bitcoin_rs_chain::chain::NodeId>);

fn header_chain(bodies: &[&[u8]], network: Network) -> Result<HeaderChain, BootstrapError> {
    let headers = bodies
        .iter()
        .zip(0_u32..)
        .map(|(body, height)| {
            deserialize::<Header>(&body[..Header::LEN])
                .map_err(|_| BootstrapError::HeaderDecode { height })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut tree = BlockTree::new();
    let accepted = accept_headers(
        &mut tree,
        &headers,
        network,
        0,
        HeaderValidationMode::HistoricalReplay,
    )
    .map_err(BootstrapError::Headers)?;
    Ok((tree, headers, accepted.ids))
}

struct Summary {
    transactions: u64,
    inputs: u64,
    outputs: u64,
    coinbase_duplicates: usize,
    coins: u64,
    total_amount: u64,
    muhash: String,
}

fn summary(validated: &Validated) -> Summary {
    Summary {
        transactions: validated.transactions,
        inputs: validated.inputs,
        outputs: validated.outputs,
        coinbase_duplicates: validated.coinbase_duplicates,
        coins: validated.stats.utxo_count,
        total_amount: validated.stats.total_amount,
        muhash: validated.stats.muhash.finalize_hash().to_string_be(),
    }
}

fn materialize(
    network: Network,
    staging: &Path,
    chain: &ChainView<'_>,
    headers: &[Header],
    validated: Validated,
    tip: Hash256,
    phases: &mut Phases,
) -> Result<String, BootstrapError> {
    let clock = Instant::now();
    let Validated {
        transactions,
        stats,
        mut coins,
        mut undo,
        ..
    } = validated;
    let mut assembly = Assembly::open(staging)?;
    coins.sort_unstable_by(|(left, left_out), (right, right_out)| {
        left.as_bytes()
            .cmp(right.as_bytes())
            .then(left_out.vout.cmp(&right_out.vout))
    });
    let mut batch: Vec<(CoinKey, Bytes)> = Vec::with_capacity(COIN_INGEST_BATCH);
    for group in coins.chunk_by(|(left, _), (right, _)| left == right) {
        let txid = group[0].0;
        let outputs: Vec<OwnedUtxoOut> = group.iter().map(|(_, output)| output.clone()).collect();
        let record = UtxoRecord::from_owned_outputs(Hash256::from(txid), &outputs)
            .map_err(|error| BootstrapError::Coins(Box::new(error)))?;
        batch.push((
            CoinKey(*txid.as_bytes()),
            Bytes::copy_from_slice(record.bytes()),
        ));
        if batch.len() >= COIN_INGEST_BATCH {
            assembly.coins().ingest_sorted(batch.drain(..))?;
        }
    }
    assembly.coins().ingest_sorted(batch.drain(..))?;
    drop(coins);
    phases.record("coins", clock);

    let clock = Instant::now();
    undo.sort_unstable_by_key(|(height, _)| *height);
    let mut undo = undo.into_iter().peekable();
    for (height, (body, (_, hash))) in chain.bodies.iter().zip(&chain.headers).enumerate() {
        let record = undo
            .next_if(|(undo_height, _)| *undo_height == height)
            .map(|(_, record)| record);
        let height = u32::try_from(height).unwrap_or(u32::MAX);
        if height > 0 && record.is_none() {
            return Err(BootstrapError::UndoCoverage { height });
        }
        assembly.append_block(height, *hash.as_byte_array(), body, record.as_deref())?;
    }
    phases.record("blocks_and_undo", clock);

    let clock = Instant::now();
    let anchor_height = u32::try_from(chain.bodies.len().saturating_sub(1)).unwrap_or(u32::MAX);
    let commitment = assembly.coin_commitment(anchor_height)?;
    let validated_muhash = stats.muhash.finalize_hash().to_string_be();
    let written_muhash = commitment.stats.muhash.finalize_hash().to_string_be();
    for (field, expected, found) in [
        (
            "coins_count",
            stats.utxo_count.to_string(),
            commitment.stats.utxo_count.to_string(),
        ),
        (
            "total_amount",
            stats.total_amount.to_string(),
            commitment.stats.total_amount.to_string(),
        ),
        ("muhash", validated_muhash, written_muhash),
    ] {
        if expected != found {
            return Err(BootstrapError::UtxoCommitmentMismatch {
                field,
                expected,
                found,
            });
        }
    }
    let anchor = AssumeUtxoData {
        height: anchor_height,
        block_hash: tip,
        hash_serialized: commitment.hash_serialized,
        chain_tx_count: transactions,
    };
    assembly.commit(
        staging,
        network,
        headers,
        &anchor,
        ScriptAttestation::Full,
    )?;
    phases.record("durable_head_and_checkpoint", clock);
    Ok(anchor.hash_serialized.to_string_be())
}
