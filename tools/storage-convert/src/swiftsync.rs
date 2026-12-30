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
    Assembly, BootstrapError, Phases, SWIFTSYNC_MANIFEST_PINS, StagingGuard, TrustSource,
    check_destination, compiled_pin, publish_staging, staging_dir, trust_root,
};
use aggregate::Salt;
use artifact::{Artifacts, Manifest};
use blocks::{BlockFiles, Body, InputBudget};
use validate::{ChainView, Validated};

const MAX_INPUT_BYTES: usize = 256 << 20;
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
    repeated_transactions: usize,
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
    let budget = InputBudget::new(MAX_INPUT_BYTES);
    let files = BlockFiles::read(request.blocks, request.network, &budget)?;
    let blocks = request.height.saturating_add(1);
    let (chain, _) = chain_view(files.chain(request.tip, blocks)?, request.network)?;
    let produced = produce::produce(
        &chain.bodies,
        request.network,
        request.chunk_blocks,
        request.out,
    )?;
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
    import_with_budget(request, &InputBudget::new(MAX_INPUT_BYTES))
}

fn import_with_budget(
    request: &ImportRequest<'_>,
    budget: &InputBudget,
) -> Result<ImportReport, BootstrapError> {
    supported(request.network)?;
    let mut phases = Phases::default();
    let clock = Instant::now();
    let (manifest, digest, trust) = verify_manifest(request, budget)?;
    let mut inputs = vec![request.chunks.to_path_buf()];
    inputs.extend(request.blocks.iter().cloned());
    check_destination(request.to, &inputs)?;
    let tip = manifest.tip;
    let blocks = manifest.blocks;
    let artifacts = Artifacts::load(request.chunks, manifest, budget)?;
    phases.record("verify_artifacts", clock);

    let clock = Instant::now();
    let files = BlockFiles::read(request.blocks, request.network, budget)?;
    let (chain, tip_work) =
        chain_view(files.chain(*tip.as_byte_array(), blocks)?, request.network)?;
    if trust == TrustSource::Operator && tip_work < request.network.minimum_chain_work() {
        return Err(BootstrapError::BelowMinimumChainWork {
            chainwork: crate::snapshot::hex(&tip_work),
        });
    }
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
        repeated_transactions: summary.repeated_transactions,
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
    budget: &InputBudget,
) -> Result<(Manifest, [u8; 32], TrustSource), BootstrapError> {
    let metadata = std::fs::symlink_metadata(request.manifest)
        .map_err(BootstrapError::io(request.manifest))?;
    if !metadata.is_file() || metadata.len() > MAX_MANIFEST_BYTES {
        return Err(BootstrapError::ManifestTooLarge {
            max: MAX_MANIFEST_BYTES,
        });
    }
    let bytes = budget.read_file(request.manifest, metadata.len())?;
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

fn chain_view(
    bodies: Vec<Body<'_>>,
    network: Network,
) -> Result<(ChainView<'_>, [u8; 32]), BootstrapError> {
    let headers = bodies
        .iter()
        .zip(0_u32..)
        .map(|(body, height)| {
            let body = body.read()?;
            deserialize::<Header>(&body[..Header::LEN])
                .map_err(|_| BootstrapError::HeaderDecode { height })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut tree = BlockTree::new();
    let ids = accept_headers(
        &mut tree,
        &headers,
        network,
        0,
        HeaderValidationMode::HistoricalReplay,
    )
    .map_err(BootstrapError::Headers)?
    .ids;
    let mut mtp = Vec::with_capacity(ids.len());
    let mut tip_work = [0_u8; 32];
    for (id, height) in ids.iter().zip(0_u32..) {
        let node = tree.node(*id).map_err(BootstrapError::Headers)?;
        tip_work = node.chainwork.to_be_bytes::<32>();
        mtp.push(
            tree.median_time_past_at(*id)
                .ok_or(BootstrapError::HeaderDecode { height })?,
        );
    }
    let headers = headers
        .into_iter()
        .map(|header| {
            let hash = Hash256::from(header.compute_hash());
            (header, hash)
        })
        .collect();
    Ok((
        ChainView {
            bodies,
            headers,
            mtp,
        },
        tip_work,
    ))
}

struct Summary {
    transactions: u64,
    inputs: u64,
    outputs: u64,
    repeated_transactions: usize,
    coins: u64,
    total_amount: u64,
    muhash: String,
}

fn summary(validated: &Validated) -> Summary {
    Summary {
        transactions: validated.transactions,
        inputs: validated.inputs,
        outputs: validated.outputs,
        repeated_transactions: validated.repeated_transactions,
        coins: validated.stats.utxo_count,
        total_amount: validated.stats.total_amount,
        muhash: validated.stats.muhash.finalize_hash().to_string_be(),
    }
}

fn materialize(
    network: Network,
    staging: &Path,
    chain: &ChainView<'_>,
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
    let mut undo = undo.into_iter();
    for (height, (body, (_, hash))) in chain.bodies.iter().zip(&chain.headers).enumerate() {
        let record = undo
            .next()
            .filter(|(undo_height, _)| *undo_height == height)
            .map(|(_, record)| record);
        let height = u32::try_from(height).unwrap_or(u32::MAX);
        let record = record.ok_or(BootstrapError::UndoCoverage { height })?;
        assembly.append_block(height, *hash.as_byte_array(), &body.read()?, Some(&record))?;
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
    let headers: Vec<Header> = chain.headers.iter().map(|(header, _)| *header).collect();
    assembly.commit(staging, network, &headers, &anchor, ScriptAttestation::Full)?;
    phases.record("durable_head_and_checkpoint", clock);
    Ok(anchor.hash_serialized.to_string_be())
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "test assertions")]
mod tests {
    use std::fmt::Write as _;

    use bitcoin_rs_chain::chain::ChainError;
    use bitcoin_rs_consensus::primitives::layout::ParsedBlock;
    use bitcoin_rs_consensus::primitives::{self as consensus, OutPoint, Txid};
    use bitcoin_rs_consensus::{BlockFacts, ConsensusError, compute_merkle_root};

    use super::aggregate::Aggregate;
    use super::artifact::{BlockUndo, Chunk, ChunkWriter, HintCoin};
    use super::*;

    fn refs(bodies: &[Vec<u8>]) -> Vec<Body<'_>> {
        bodies.iter().map(|bytes| Body::Fixture(bytes)).collect()
    }

    fn read_artifacts<'a>(
        out: &Path,
        budget: &'a InputBudget,
    ) -> Result<Artifacts<'a>, BootstrapError> {
        let path = out.join(artifact::MANIFEST_FILE);
        let manifest = Manifest::decode(&std::fs::read(&path).expect("manifest reads"), &path)?;
        Artifacts::load(out, manifest, budget)
    }

    fn validate_dir(
        bodies: &[Vec<u8>],
        out: &Path,
        network: Network,
    ) -> Result<Validated, BootstrapError> {
        let budget = InputBudget::new(MAX_INPUT_BYTES);
        let artifacts = read_artifacts(out, &budget)?;
        let (chain, _) = chain_view(refs(bodies), network)?;
        validate::validate(&chain, &artifacts, Salt::new([5; 32]), network)
    }

    fn certify_bodies(
        bodies: &[Vec<u8>],
        network: Network,
        chunk_blocks: u32,
    ) -> Result<Validated, BootstrapError> {
        certify_with(bodies, network, chunk_blocks, |bodies, out| {
            validate_dir(bodies, out, network)
        })
    }

    fn certify_with(
        bodies: &[Vec<u8>],
        network: Network,
        chunk_blocks: u32,
        validate: impl FnOnce(&[Vec<u8>], &Path) -> Result<Validated, BootstrapError>,
    ) -> Result<Validated, BootstrapError> {
        let directory = tempfile::tempdir().expect("temporary directory");
        let out = directory.path().join("artifacts");
        let produced = produce::produce(&refs(bodies), network, chunk_blocks, &out)?;
        let validated = validate(bodies, &out)?;
        assert_eq!(
            produced.stats.muhash.finalize_hash(),
            validated.stats.muhash.finalize_hash(),
            "the producer's coin set is the validator's"
        );
        Ok(validated)
    }

    fn hint_coin(height: u32, coinbase: bool, value: u64) -> HintCoin {
        HintCoin {
            height,
            coinbase,
            txout: consensus::TxOut {
                value: consensus::Amount::from_sat(value),
                script_pubkey: consensus::Script::from_bytes(vec![0x51]),
            },
        }
    }

    fn outpoint(byte: u8, vout: u32) -> OutPoint {
        OutPoint::new(
            Txid::from(consensus::Hash256::from_le_bytes(&[byte; 32])),
            vout,
        )
    }

    #[test]
    fn hint_aggregate_is_zero_only_when_the_spent_multiset_equals_the_created_multiset() {
        let salt = Salt::new([7; 32]);
        let first = salt.element(&outpoint(1, 0), &hint_coin(5, true, 50));
        let second = salt.element(&outpoint(2, 1), &hint_coin(6, false, 20));
        let third = salt.element(&outpoint(3, 0), &hint_coin(7, false, 30));
        let mut balanced = Aggregate::ZERO;
        for created in [&first, &second, &third] {
            balanced.add(created);
        }
        for spent in [&third, &first, &second] {
            balanced.subtract(spent);
        }
        assert!(balanced.is_zero(), "the same multiset in any order cancels");

        let mut double_spend = Aggregate::ZERO;
        for created in [&first, &second, &third] {
            double_spend.add(created);
        }
        for spent in [&first, &first, &second] {
            double_spend.subtract(spent);
        }
        assert!(
            !double_spend.is_zero(),
            "spending one coin twice must not cancel"
        );

        let mut script = hint_coin(5, true, 50);
        script.txout.script_pubkey = consensus::Script::from_bytes(vec![0x00]);
        for (changed, what) in [
            (hint_coin(6, true, 50), "creation height"),
            (hint_coin(5, false, 50), "coinbase flag"),
            (hint_coin(5, true, 51), "value"),
            (script, "carried script"),
        ] {
            let mut edited = Aggregate::ZERO;
            edited.add(&first);
            edited.subtract(&salt.element(&outpoint(1, 0), &changed));
            assert!(!edited.is_zero(), "the {what} is part of the element");
        }
    }

    fn reference_block(height: u32) -> consensus::Block {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../testdata/consensus/blocks/{height}.bin"));
        let bytes = std::fs::read(path).expect("reference block reads");
        consensus::deserialize::<consensus::Block>(&bytes).expect("reference block decodes")
    }

    fn block_rules(height: u32, block: &consensus::Block) -> Result<(), BootstrapError> {
        let bytes = consensus::consensus_bytes(block);
        let parsed = ParsedBlock::parse_exact(&bytes).expect("block layout");
        let facts = BlockFacts::from_parsed(&parsed);
        validate::check_block_rules(
            Network::Mainnet,
            Network::Mainnet.bip34_activation_height(),
            height,
            block,
            &facts,
        )
    }

    fn remerkle(block: &mut consensus::Block) {
        let mut leaves: Vec<[u8; 32]> = block.txids().iter().map(|txid| *txid.as_bytes()).collect();
        let root = compute_merkle_root(&mut leaves).expect("block has transactions");
        block.header.merkle_root = consensus::Hash256::from_le_bytes(&root);
    }

    #[test]
    fn mainnet_blocks_above_bip34_pass_the_block_rules_core_accepted() {
        for height in [
            173_818, 363_731, 481_823, 481_824, 624_455, 709_632, 800_000, 880_000,
        ] {
            let block = reference_block(height);
            block_rules(height, &block).unwrap_or_else(|error| {
                panic!("main-chain block {height} is valid in Core 31.1: {error}")
            });
        }
    }

    #[test]
    fn bip34_reads_the_core_height_push_and_rejects_a_wrong_height() {
        let mut block = reference_block(481_824);
        let script_sig = block.txs[0].inputs[0].script_sig.as_bytes().to_vec();
        assert_eq!(
            script_sig[..4],
            [0x03, 0x20, 0x5a, 0x07],
            "Core CScript() << 481824: a 3-byte little-endian CScriptNum push"
        );
        let mut wrong = script_sig;
        wrong[1] = 0x21;
        block.txs[0].inputs[0].script_sig = consensus::Script::from_bytes(wrong);
        remerkle(&mut block);
        assert!(
            matches!(
                block_rules(481_824, &block),
                Err(BootstrapError::Consensus {
                    height: 481_824,
                    source: ConsensusError::Bip { bip: "BIP34", .. }
                })
            ),
            "Core bad-cb-height"
        );
        let before = reference_block(173_818);
        let mut unchecked = before;
        unchecked.txs[0].inputs[0].script_sig =
            consensus::Script::from_bytes(vec![0x04, 1, 2, 3, 4]);
        remerkle(&mut unchecked);
        assert!(
            block_rules(173_818, &unchecked).is_ok(),
            "below BIP34Height 227931 Core does not read the coinbase height"
        );
    }

    #[test]
    fn a_witness_edit_without_a_new_commitment_is_rejected() {
        let mut block = reference_block(481_824);
        let (index, _) = block
            .txs
            .iter()
            .enumerate()
            .skip(1)
            .find(|(_, tx)| tx.has_witness())
            .expect("the first segwit block has a witness spend");
        let input = block.txs[index]
            .inputs
            .iter_mut()
            .find(|input| !input.witness.is_empty())
            .expect("witness input");
        let mut items: Vec<Vec<u8>> = input.witness.iter().map(<[u8]>::to_vec).collect();
        items[0][4] ^= 1;
        input.witness = consensus::Witness::from_stack(items);
        assert_eq!(
            block.txids(),
            reference_block(481_824).txids(),
            "a witness edit leaves every txid and the merkle root alone"
        );
        assert!(
            matches!(
                block_rules(481_824, &block),
                Err(BootstrapError::Consensus { .. })
            ),
            "Core bad-witness-merkle-match"
        );
    }

    fn mainnet_prefix() -> Vec<Vec<u8>> {
        [0, 1]
            .into_iter()
            .map(|height| consensus::consensus_bytes(&reference_block(height)))
            .collect()
    }

    #[test]
    fn mainnet_blocks_zero_and_one_validate_out_of_order_with_produced_hints() {
        let report =
            certify_bodies(&mainnet_prefix(), Network::Mainnet, 1).expect("the prefix validates");
        assert_eq!(report.transactions, 2);
        assert_eq!(
            report.stats.utxo_count, 1,
            "Core never adds the genesis output, so only the block 1 coinbase is unspent"
        );
        assert_eq!(
            report.stats.total_amount, 5_000_000_000,
            "the height 1 subsidy"
        );
    }

    // RCV-20
    #[test]
    fn a_manifest_without_a_pin_or_operator_value_is_refused() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let bodies = mainnet_prefix();
        let out = directory.path().join("artifacts");
        let produced =
            produce::produce(&refs(&bodies), Network::Mainnet, 1, &out).expect("artifacts produce");
        let manifest = out.join(artifact::MANIFEST_FILE);
        let request = |trust| ImportRequest {
            network: Network::Mainnet,
            manifest: &manifest,
            chunks: &out,
            blocks: &[],
            to: directory.path(),
            trust,
        };
        let budget = InputBudget::new(MAX_INPUT_BYTES);
        assert!(matches!(
            verify_manifest(&request(None), &budget),
            Err(BootstrapError::UntrustedManifest { .. })
        ));
        assert!(matches!(
            verify_manifest(&request(Some([0; 32])), &budget),
            Err(BootstrapError::ManifestDigestMismatch { .. })
        ));
        assert!(matches!(
            verify_manifest(&request(Some(produced.manifest)), &budget),
            Ok((_, _, TrustSource::Operator))
        ));
    }

    // RCV-20
    #[test]
    fn an_operator_digest_on_a_chain_below_the_minimum_chain_work_is_refused() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let bodies = mainnet_prefix();
        let mut framed = Vec::new();
        for body in &bodies {
            framed.extend_from_slice(&Network::Mainnet.magic());
            framed.extend_from_slice(&u32::try_from(body.len()).expect("length").to_le_bytes());
            framed.extend_from_slice(body);
        }
        let blocks = directory.path().join("blocks.dat");
        std::fs::write(&blocks, framed).expect("block file writes");
        let out = directory.path().join("artifacts");
        let produced =
            produce::produce(&refs(&bodies), Network::Mainnet, 1, &out).expect("artifacts produce");
        let to = directory.path().join("node");
        let result = run_swiftsync_import(&ImportRequest {
            network: Network::Mainnet,
            manifest: &out.join(artifact::MANIFEST_FILE),
            chunks: &out,
            blocks: &[blocks],
            to: &to,
            trust: Some(produced.manifest),
        });
        assert!(
            matches!(result, Err(BootstrapError::BelowMinimumChainWork { .. })),
            "chainparams.cpp nMinimumChainWork: an operator digest cannot select two blocks of mainnet work"
        );
        assert!(!to.exists());
    }

    // RCV-20
    #[test]
    fn an_overwrite_record_outside_a_bip30_exception_is_rejected() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let bodies = mainnet_prefix();
        let out = directory.path().join("artifacts");
        produce::produce(&refs(&bodies), Network::Mainnet, 2, &out).expect("artifacts produce");
        let txid = reference_block(1).txids()[0];
        let path = out.join(artifact::chunk_file(0));
        rewrite_chunk(&path, |height, undo| {
            if height == 1 {
                undo.overwritten =
                    vec![(OutPoint::new(txid, 0), hint_coin(0, true, 5_000_000_000))];
            }
        });
        reseal(&out);
        assert!(matches!(
            validate_dir(&bodies, &out, Network::Mainnet),
            Err(BootstrapError::Overwrite { height: 1 })
        ));
    }

    fn rewrite_chunk(path: &Path, mut edit: impl FnMut(u32, &mut BlockUndo)) {
        let bytes = std::fs::read(path).expect("chunk reads");
        let chunk = Chunk::parse(bytes, path).expect("chunk parses");
        let mut writer = ChunkWriter::new(chunk.first_height());
        for local in 0..chunk.blocks() {
            let (start, count) = chunk.outputs(local).expect("block outputs");
            let mut undo = chunk.block_undo(local).expect("block undo");
            let height = chunk.first_height() + u32::try_from(local).expect("local fits");
            edit(height, &mut undo);
            writer.push(count, &undo);
            for index in start..start + u64::from(count) {
                if chunk.is_unspent(index) {
                    writer.set_unspent(index);
                }
            }
        }
        std::fs::write(path, writer.encode().expect("chunk encodes")).expect("chunk writes");
    }

    #[test]
    fn chunk_script_lengths_round_trip_at_the_one_byte_boundary_and_refuse_a_long_form_below_it() {
        let coin = |len: usize| HintCoin {
            height: 7,
            coinbase: false,
            txout: consensus::TxOut {
                value: consensus::Amount::from_sat(1),
                script_pubkey: consensus::Script::from_bytes(vec![0x51; len]),
            },
        };
        let undo = BlockUndo {
            spent: [0, 1, 254, 255, 256, 10_000]
                .into_iter()
                .map(coin)
                .collect(),
            overwritten: Vec::new(),
        };
        let mut writer = ChunkWriter::new(0);
        writer.push(0, &undo);
        let path = Path::new("round-trip.bin");
        let chunk =
            Chunk::parse(writer.encode().expect("chunk encodes"), path).expect("chunk parses");
        assert_eq!(chunk.block_undo(0).expect("undo"), undo);

        let mut record = Vec::new();
        record.extend_from_slice(&1_u32.to_le_bytes());
        record.extend_from_slice(&coin(1).code().to_le_bytes());
        record.extend_from_slice(&1_u64.to_le_bytes());
        record.push(0xff);
        record.extend_from_slice(&1_u32.to_le_bytes());
        record.push(0x51);
        record.extend_from_slice(&0_u32.to_le_bytes());
        let mut empty = ChunkWriter::new(0);
        empty.push(0, &BlockUndo::default());
        let mut bytes = empty.encode().expect("chunk encodes");
        bytes.truncate(bytes.len() - 12);
        bytes.extend_from_slice(&u32::try_from(record.len()).expect("len").to_le_bytes());
        bytes.extend_from_slice(&record);
        let chunk = Chunk::parse(bytes, path).expect("frame parses");
        assert!(
            matches!(
                chunk.block_undo(0),
                Err(BootstrapError::ArtifactFormat { .. })
            ),
            "a long-form length below 255 is not the canonical encoding"
        );
    }

    fn flip_hint(path: &Path, index: u64) {
        let bytes = std::fs::read(path).expect("chunk reads");
        let chunk = Chunk::parse(bytes, path).expect("chunk parses");
        let mut writer = ChunkWriter::new(chunk.first_height());
        for local in 0..chunk.blocks() {
            let (start, count) = chunk.outputs(local).expect("block outputs");
            writer.push(count, &chunk.block_undo(local).expect("block undo"));
            for output in start..start + u64::from(count) {
                if chunk.is_unspent(output) != (output == index) {
                    writer.set_unspent(output);
                }
            }
        }
        std::fs::write(path, writer.encode().expect("chunk encodes")).expect("chunk writes");
    }

    fn reseal(dir: &Path) -> artifact::Digest {
        let path = dir.join(artifact::MANIFEST_FILE);
        let manifest = Manifest::decode(&std::fs::read(&path).expect("manifest reads"), &path)
            .expect("decodes");
        artifact::seal(dir, &manifest).expect("manifest seals")
    }

    const CORE_VERDICTS: &str =
        include_str!("../../../testdata/swiftsync/regtest/core-verdicts.txt");
    const SHORT_VERDICTS: &str =
        include_str!("../../../testdata/swiftsync/regtest/core-verdicts-short.txt");

    fn block_hex(block: &bitcoin::Block) -> String {
        consensus::hex::hex_encode(&bitcoin::consensus::encode::serialize(block))
    }

    fn block_digest(block: &bitcoin::Block) -> String {
        crate::snapshot::hex(&artifact::digest(&bitcoin::consensus::encode::serialize(
            block,
        )))
    }

    #[test]
    #[ignore = "writes the regtest fixture for testdata/swiftsync/regtest/core_verdicts.py"]
    fn export_regtest_fixture_for_the_core_oracle() {
        let out = PathBuf::from(
            std::env::var("SWIFTSYNC_FIXTURE_OUT")
                .expect("SWIFTSYNC_FIXTURE_OUT names a directory"),
        );
        let fixture = regtest::build();
        write_fixture(&out, &fixture.blocks, &fixture.variants);
    }

    #[test]
    #[ignore = "writes the short regtest fixture for testdata/swiftsync/regtest/core_verdicts.py"]
    fn export_short_fixture_for_the_core_oracle() {
        let out = PathBuf::from(
            std::env::var("SWIFTSYNC_FIXTURE_OUT")
                .expect("SWIFTSYNC_FIXTURE_OUT names a directory"),
        );
        let fixture = short::build();
        write_fixture(&out, &fixture.blocks, &fixture.variants);
    }

    fn write_fixture(
        out: &Path,
        chain: &[bitcoin::Block],
        judged: &[(&'static str, u32, bitcoin::Block)],
    ) {
        std::fs::create_dir_all(out).expect("fixture directory");
        let mut blocks = String::new();
        for (height, block) in chain.iter().enumerate().skip(1) {
            writeln!(blocks, "{height} {}", block_hex(block)).expect("string write");
        }
        std::fs::write(out.join("blocks.txt"), blocks).expect("blocks write");
        let mut variants = String::new();
        for (name, height, block) in judged {
            let digest = block_digest(block);
            writeln!(variants, "{name} {height} {digest} {}", block_hex(block))
                .expect("string write");
        }
        std::fs::write(out.join("variants.txt"), variants).expect("variants write");
    }

    struct CoreVerdicts {
        tip: (u32, String),
        utxo: (u64, u64, String),
        mediantime: Vec<(u32, u32)>,
        variants: Vec<(String, u32, String, String)>,
    }

    fn core_verdicts() -> CoreVerdicts {
        parse_verdicts(CORE_VERDICTS)
    }

    fn parse_verdicts(text: &str) -> CoreVerdicts {
        let mut verdicts = CoreVerdicts {
            tip: (0, String::new()),
            utxo: (0, 0, String::new()),
            mediantime: Vec::new(),
            variants: Vec::new(),
        };
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            let fields: Vec<&str> = line.split(' ').collect();
            let number = |index: usize| fields[index].parse::<u64>().expect("number field");
            match fields[0] {
                "tip" => {
                    verdicts.tip = (
                        u32::try_from(number(1)).expect("height"),
                        fields[2].to_owned(),
                    );
                }
                "utxo" => verdicts.utxo = (number(1), number(2), fields[3].to_owned()),
                "mediantime" => verdicts.mediantime.push((
                    u32::try_from(number(1)).expect("height"),
                    u32::try_from(number(2)).expect("time"),
                )),
                "variant" => verdicts.variants.push((
                    fields[1].to_owned(),
                    u32::try_from(number(2)).expect("height"),
                    fields[3].to_owned(),
                    fields[4..].join(" "),
                )),
                other => panic!("unknown verdict line {other}"),
            }
        }
        verdicts
    }

    fn regtest_bodies(blocks: &[bitcoin::Block]) -> Vec<Vec<u8>> {
        blocks
            .iter()
            .map(bitcoin::consensus::encode::serialize)
            .collect()
    }

    fn certify(blocks: &[bitcoin::Block], chunk_blocks: u32) -> Result<Validated, BootstrapError> {
        certify_bodies(&regtest_bodies(blocks), Network::Regtest, chunk_blocks)
    }

    fn regtest_fixture() -> &'static regtest::Fixture {
        static FIXTURE: std::sync::OnceLock<regtest::Fixture> = std::sync::OnceLock::new();
        FIXTURE.get_or_init(regtest::build)
    }

    #[test]
    fn the_regtest_fixture_is_the_chain_core_judged() {
        let fixture = regtest_fixture();
        let verdicts = core_verdicts();
        let tip = fixture.blocks.last().expect("tip");
        assert_eq!(
            (regtest::TIP, tip.block_hash().to_string()),
            verdicts.tip,
            "the generator still builds the chain Core 31.1 accepted"
        );
        let judged: Vec<(String, u32, String)> = verdicts
            .variants
            .iter()
            .map(|(name, height, digest, _)| (name.clone(), *height, digest.clone()))
            .collect();
        let built: Vec<(String, u32, String)> = fixture
            .variants
            .iter()
            .map(|(name, height, block)| ((*name).to_owned(), *height, block_digest(block)))
            .collect();
        assert_eq!(built, judged, "every variant is the block Core judged");
    }

    #[test]
    fn median_time_past_of_the_regtest_chain_equals_core_mediantime() {
        let fixture = regtest_fixture();
        let bodies = regtest_bodies(&fixture.blocks);
        let (chain, _) = chain_view(refs(&bodies), Network::Regtest).expect("headers validate");
        let mtp = chain.mtp;
        let verdicts = core_verdicts();
        assert_eq!(verdicts.mediantime.len(), 12);
        for (height, mediantime) in verdicts.mediantime {
            assert_eq!(
                mtp[usize::try_from(height).expect("height")],
                mediantime,
                "Core getblockheader mediantime at {height}"
            );
        }
    }

    // RCV-20
    #[test]
    fn the_regtest_chain_above_every_activation_certifies_core_muhash() {
        let fixture = regtest_fixture();
        let (txouts, total_amount, muhash) = core_verdicts().utxo;
        let report = certify(&fixture.blocks, 200).expect("the Core-accepted chain validates");
        assert_eq!(report.stats.utxo_count, txouts, "txouts");
        assert_eq!(report.stats.total_amount, total_amount, "total_amount");
        assert_eq!(
            report.stats.muhash.finalize_hash().to_string_be(),
            muhash,
            "Core gettxoutsetinfo muhash"
        );
    }

    fn variant_chain(name: &str) -> (u32, Vec<bitcoin::Block>) {
        let fixture = regtest_fixture();
        let (_, height, block) = fixture
            .variants
            .iter()
            .find(|(candidate, _, _)| *candidate == name)
            .expect("named variant");
        let index = usize::try_from(*height).expect("height");
        let mut blocks = fixture.blocks[..index].to_vec();
        blocks.push(block.clone());
        (*height, blocks)
    }

    fn rule_of(error: &BootstrapError) -> String {
        match error {
            BootstrapError::Headers(ChainError::BadVersion { required, .. }) => {
                format!("version>={required}")
            }
            BootstrapError::Consensus { source, .. } => match source {
                ConsensusError::Bip { bip, .. } => (*bip).to_owned(),
                ConsensusError::Script { .. } => "script".to_owned(),
                ConsensusError::BlockWeight { .. } => "weight".to_owned(),
                ConsensusError::UnexpectedWitness
                | ConsensusError::WitnessNonceSize
                | ConsensusError::WitnessCommitment => "witness".to_owned(),
                other => format!("{other:?}"),
            },
            other => format!("{other:?}"),
        }
    }

    // RCV-20
    #[test]
    fn every_variant_core_rejects_is_rejected_by_the_rule_core_names() {
        let verdicts = core_verdicts();
        assert_eq!(verdicts.variants.len(), 16);
        for (name, height, _, core) in &verdicts.variants {
            let expected = match core.split(' ').next().expect("reason") {
                "bad-cb-height" => "BIP34",
                "bad-version(0x00000001)" => "version>=2",
                "bad-version(0x00000002)" => "version>=3",
                "bad-version(0x00000003)" => "version>=4",
                "bad-txns-nonfinal" if name.starts_with("bip68") => "BIP68",
                "bad-txns-nonfinal" => "BIP113",
                "bad-witness-merkle-match" | "unexpected-witness" => "witness",
                "bad-blk-weight" => "weight",
                reason if reason.contains("script-verify-flag-failed") => "script",
                reason => panic!("{name}: no rule mapped for Core reason {reason}"),
            };
            let (variant_height, blocks) = variant_chain(name);
            assert_eq!(variant_height, *height);
            let error = certify(&blocks, 200)
                .err()
                .unwrap_or_else(|| panic!("{name}: Core says {core}, the validator accepted"));
            assert!(
                matches!(&error, BootstrapError::Consensus { height: at, .. } | BootstrapError::Headers(ChainError::BadVersion { height: at, .. }) if at == height),
                "{name}: rejected at the wrong height: {error}"
            );
            assert_eq!(
                rule_of(&error),
                expected,
                "{name}: Core says {core}; got {error}"
            );
        }
    }

    fn ordinary_replay(bodies: &[Vec<u8>]) -> std::sync::Arc<dyn bitcoin_rs_storage::KvStore> {
        use bitcoin_rs_storage::utxo::UtxoCoin;
        use bitcoin_rs_storage::utxo::contract::{
            BlockChangeInputs, SpentOutputLookup, block_input_outpoints, build_block_changes,
            persist_block_undo, populate_block_changes, resolve_coin_entries,
        };
        use bitcoin_rs_storage::{CoinStore, KvStore, KvUndoStore, MemoryKvStore};
        use std::sync::Arc;

        struct PriorBlockSpends(Vec<UtxoCoin>);
        impl SpentOutputLookup for PriorBlockSpends {
            fn entry(&self, outpoint: &OutPoint) -> Option<&UtxoCoin> {
                self.0.iter().find(|coin| coin.outpoint == *outpoint)
            }
        }

        let store: Arc<dyn KvStore> = Arc::new(MemoryKvStore::new());
        let coins = CoinStore::open(Arc::clone(&store), 1 << 20);
        let undo = KvUndoStore::new(Arc::clone(&store));
        for (height, body) in (0_u32..).zip(bodies) {
            let block = deserialize::<consensus::Block>(body).expect("fixture block");
            let inputs = block_input_outpoints(&block);
            let txids = block.txids();
            let hash = block.block_hash().0;
            let spends = PriorBlockSpends(
                resolve_coin_entries(&coins, &inputs)
                    .expect("ordinary prevouts")
                    .into_iter()
                    .map(|coin| coin.expect("previous block output"))
                    .collect(),
            );
            let (changes, batch, _) = build_block_changes(
                &BlockChangeInputs {
                    block: &consensus::BlockImage::from_local(block),
                    height,
                    txids: &txids,
                    same_block_spent: None,
                    add_capacity: txids.len(),
                    remove_capacity: inputs.len(),
                    max_script_size: bitcoin_rs_consensus::MAX_SCRIPT_SIZE,
                },
                &spends,
            )
            .expect("ordinary changes");
            populate_block_changes(&coins, &changes).expect("ordinary coins");
            persist_block_undo(&undo, height, hash, &batch, &inputs).expect("ordinary undo");
        }
        store
    }

    fn framed_files(dir: &Path, bodies: &[Vec<u8>], per_file: usize) -> Vec<PathBuf> {
        bodies
            .chunks(per_file)
            .enumerate()
            .map(|(index, group)| {
                let path = dir.join(format!("blk-{per_file}-{index}.dat"));
                let mut bytes = Vec::new();
                for body in group {
                    bytes.extend_from_slice(&Network::Regtest.magic());
                    bytes.extend_from_slice(
                        &u32::try_from(body.len()).expect("length").to_le_bytes(),
                    );
                    bytes.extend_from_slice(body);
                }
                std::fs::write(&path, bytes).expect("write frames");
                path
            })
            .collect()
    }

    #[test]
    fn bounded_import_matches_ordinary_coin_and_undo_rows_across_file_layouts() {
        use bitcoin_rs_storage::{ColumnFamily, KvStore, RocksDbStore};

        let directory = tempfile::tempdir().expect("temporary directory");
        let dir = directory.path();
        let bodies = regtest_bodies(&regtest_fixture().blocks[..125]);
        let expected = ordinary_replay(&bodies);
        let out = dir.join("artifacts");
        let produced = produce::produce(&refs(&bodies), Network::Regtest, 16, &out)
            .expect("artifacts produce");
        let manifest = out.join(artifact::MANIFEST_FILE);
        let rows = |store: &dyn KvStore, family| {
            store
                .iter_prefix(family, &[])
                .expect("scan rows")
                .map(|row| {
                    let (key, value) = row.expect("read row");
                    (key.to_vec(), value.to_vec())
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let limit = 4096;
        assert!(bodies.iter().map(Vec::len).sum::<usize>() > limit);
        let overlap = bodies
            .chunks(16)
            .enumerate()
            .map(|(index, group)| {
                let size = out
                    .join(artifact::chunk_file(index))
                    .metadata()
                    .expect("chunk")
                    .len();
                usize::try_from(size).expect("size")
                    + group.iter().map(Vec::len).max().expect("body")
            })
            .max()
            .expect("chunks");
        for per_file in [bodies.len(), 7] {
            let mut paths = framed_files(dir, &bodies, per_file);
            paths.reverse();
            let to = dir.join(format!("node-{per_file}"));
            let request = ImportRequest {
                network: Network::Regtest,
                manifest: &manifest,
                chunks: &out,
                blocks: &paths,
                to: &to,
                trust: Some(produced.manifest),
            };
            let budget = InputBudget::new(limit);
            import_with_budget(&request, &budget).expect("bounded import");
            assert!((overlap..=limit).contains(&budget.peak()));
            assert_eq!(budget.remaining(), limit);
            let store = RocksDbStore::open(to.join("chainstate")).expect("published chainstate");
            for family in [ColumnFamily::Coins, ColumnFamily::UndoData] {
                let ordinary = rows(expected.as_ref(), family);
                assert!(!ordinary.is_empty());
                assert_eq!(
                    rows(&store, family),
                    ordinary,
                    "{family:?}, {per_file} blocks/file"
                );
            }
        }
        let paths = framed_files(dir, &bodies, 8);
        let to = dir.join("rejected");
        let request = ImportRequest {
            network: Network::Regtest,
            manifest: &manifest,
            chunks: &out,
            blocks: &paths,
            to: &to,
            trust: Some(produced.manifest),
        };
        let budget = InputBudget::new(overlap - 1);
        assert!(matches!(
            import_with_budget(&request, &budget),
            Err(BootstrapError::ArtifactFormat { .. })
        ));
        assert!(budget.peak() < overlap);
        assert_eq!(budget.remaining(), overlap - 1);
        assert!(!to.exists());
    }

    #[test]
    fn changed_chunk_and_same_header_body_are_refused_on_reread() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let dir = directory.path();
        let bodies = regtest_bodies(&regtest_fixture().blocks[..2]);
        let paths = framed_files(dir, &bodies, 1);
        let budget = InputBudget::new(4096);
        let files = BlockFiles::read(&paths, Network::Regtest, &budget).expect("index");
        let tip = crate::snapshot::header_hash(bodies[1][..80].try_into().expect("header"));
        let chain = files.chain(tip, 2).expect("link");
        let out = dir.join("artifacts");
        produce::produce(&refs(&bodies), Network::Regtest, 1, &out).expect("artifacts produce");
        let artifacts = read_artifacts(&out, &budget).expect("preflight");
        let chunk = artifacts.chunk(1).expect("verified chunk");
        let available = budget.remaining();
        let file_len = out
            .join(artifact::chunk_file(1))
            .metadata()
            .expect("chunk length")
            .len();
        assert!(available <= 4096 - usize::try_from(file_len).expect("size"));
        let body = chain[1].read().expect("indexed body");
        assert_eq!(&*body, bodies[1].as_slice());
        assert_eq!(budget.remaining(), available - bodies[1].len());
        drop(chunk);
        assert_eq!(budget.remaining(), 4096 - bodies[1].len());
        drop(body);
        assert_eq!(budget.remaining(), 4096);
        let mut changed = std::fs::read(&paths[1]).expect("frame");
        *changed.last_mut().expect("body byte") ^= 1;
        std::fs::write(&paths[1], changed).expect("replace body");
        assert!(matches!(
            chain[1].read(),
            Err(BootstrapError::BlockFrame { .. })
        ));

        for index in 0..2 {
            std::fs::write(out.join(artifact::chunk_file(index)), [0]).expect("damage chunk");
        }
        let (chain, _) = chain_view(refs(&bodies), Network::Regtest).expect("headers");
        assert!(matches!(
            validate::validate(&chain, &artifacts, Salt::new([5; 32]), Network::Regtest),
            Err(BootstrapError::SwiftSyncChunks { chunks }) if chunks == [0, 1]
        ));
        assert_eq!(budget.remaining(), 4096);
    }

    fn regtest_artifacts(chunk_blocks: u32) -> (tempfile::TempDir, Vec<Vec<u8>>, PathBuf) {
        let directory = tempfile::tempdir().expect("temporary directory");
        let bodies = regtest_bodies(&regtest_fixture().blocks);
        let out = directory.path().join("artifacts");
        produce::produce(&refs(&bodies), Network::Regtest, chunk_blocks, &out)
            .expect("artifacts produce");
        (directory, bodies, out)
    }

    // RCV-20
    #[test]
    fn a_bad_chunk_is_named_and_a_refetch_of_it_alone_completes_the_run() {
        let (directory, bodies, out) = regtest_artifacts(200);
        let pristine = directory.path().join("pristine");
        std::fs::create_dir_all(&pristine).expect("pristine dir");
        for index in 0..7 {
            let name = artifact::chunk_file(index);
            std::fs::copy(out.join(&name), pristine.join(&name)).expect("copy chunk");
        }
        rewrite_chunk(&out.join(artifact::chunk_file(6)), |height, undo| {
            if height == 1_260 {
                let coin = undo.spent.last_mut().expect("the der-post spend");
                assert_eq!(
                    coin.height, 300,
                    "a coin created in chunk 1, spent in chunk 6"
                );
                coin.txout.value = consensus::Amount::from_sat(coin.txout.value.to_sat() + 1);
            }
        });
        let chunk_one = out.join(artifact::chunk_file(1));
        let block_300 = Chunk::parse(std::fs::read(&chunk_one).expect("chunk 1"), &chunk_one)
            .expect("chunk 1 parses")
            .outputs(100)
            .expect("block 300 outputs")
            .0;
        flip_hint(&chunk_one, block_300);
        let to = directory.path().join("refused");
        let manifest = out.join(artifact::MANIFEST_FILE);
        let digest = artifact::digest(&std::fs::read(&manifest).expect("manifest"));
        assert!(matches!(
            run_swiftsync_import(&ImportRequest {
                network: Network::Regtest,
                manifest: &manifest,
                chunks: &out,
                blocks: &[],
                to: &to,
                trust: Some(digest),
            }),
            Err(BootstrapError::SwiftSyncChunks { chunks }) if chunks == [1, 6]
        ));
        assert!(!to.exists());
        assert!(matches!(
            validate_dir(&bodies, &out, Network::Regtest),
            Err(BootstrapError::SwiftSyncChunks { ref chunks }) if chunks == &[1, 6]
        ));
        std::fs::copy(
            pristine.join(artifact::chunk_file(6)),
            out.join(artifact::chunk_file(6)),
        )
        .expect("refetch chunk 6");
        assert!(matches!(
            validate_dir(&bodies, &out, Network::Regtest),
            Err(BootstrapError::SwiftSyncChunks { ref chunks }) if chunks == &[1]
        ));
        std::fs::copy(
            pristine.join(artifact::chunk_file(1)),
            out.join(artifact::chunk_file(1)),
        )
        .expect("refetch chunk 1");
        validate_dir(&bodies, &out, Network::Regtest).expect("the refetched artifacts validate");
    }

    fn flip_output(out: &Path, height: u32, offset: u64, unspent: bool) {
        let path = out.join(artifact::chunk_file(1));
        let parsed =
            Chunk::parse(std::fs::read(&path).expect("chunk reads"), &path).expect("parses");
        let local = usize::try_from(height - parsed.first_height()).expect("local block");
        let index = parsed.outputs(local).expect("block outputs").0 + offset;
        assert_eq!(
            parsed.is_unspent(index),
            unspent,
            "hint state before the flip"
        );
        flip_hint(&path, index);
    }

    // RCV-20
    #[test]
    fn a_trusted_manifest_with_wrong_hints_or_undo_fails_the_aggregate() {
        type Edit = fn(&Path);
        let edits: [(&str, Edit); 5] = [
            ("spent hint set unspent", |out| {
                flip_output(out, 300, 5, false);
            }),
            ("unspent hint set spent", |out| {
                flip_output(out, 300, 8, true);
            }),
            ("undo value", |out| {
                rewrite_chunk(&out.join(artifact::chunk_file(6)), |height, undo| {
                    if height == 1_260 {
                        let coin = undo.spent.last_mut().expect("the der-post spend");
                        coin.txout.value =
                            consensus::Amount::from_sat(coin.txout.value.to_sat() + 1);
                    }
                });
            }),
            ("undo height", |out| {
                rewrite_chunk(&out.join(artifact::chunk_file(6)), |height, undo| {
                    if height == 1_260 {
                        undo.spent.last_mut().expect("the der-post spend").height += 1;
                    }
                });
            }),
            ("undo coinbase flag", |out| {
                rewrite_chunk(&out.join(artifact::chunk_file(6)), |height, undo| {
                    if height == 1_260 {
                        undo.spent.last_mut().expect("the der-post spend").coinbase = true;
                    }
                });
            }),
        ];
        for (what, edit) in edits {
            let (_directory, bodies, out) = regtest_artifacts(200);
            edit(&out);
            reseal(&out);
            let result = validate_dir(&bodies, &out, Network::Regtest);
            assert!(
                matches!(result, Err(BootstrapError::AggregateUnbalanced { .. })),
                "{what}: {}",
                result
                    .err()
                    .map_or_else(String::new, |error| error.to_string())
            );
        }
    }

    #[test]
    fn mainnet_script_flags_and_softforks_switch_at_core_heights() {
        use bitcoin_rs_consensus::script::VerifyFlags;
        let hash = consensus::Hash256::from_le_bytes(&[0x11; 32]);
        let flags = |height| {
            validate::script_flags(
                Network::Mainnet,
                height,
                hash,
                validate::softfork_state(Network::Mainnet, height),
            )
        };
        for (height, flag, what) in [
            (
                363_725,
                VerifyFlags::DERSIG,
                "BIP66Height, chainparams.cpp:92",
            ),
            (
                388_381,
                VerifyFlags::CHECKLOCKTIMEVERIFY,
                "BIP65Height, chainparams.cpp:91",
            ),
            (
                419_328,
                VerifyFlags::CHECKSEQUENCEVERIFY,
                "CSVHeight, chainparams.cpp:93",
            ),
            (
                481_824,
                VerifyFlags::NULLDUMMY,
                "SegwitHeight, chainparams.cpp:94",
            ),
        ] {
            assert!(
                !flags(height - 1).contains(flag),
                "{what}: off one block before"
            );
            assert!(flags(height).contains(flag), "{what}: on at the height");
        }
        for (height, csv, segwit) in [
            (419_327, false, false),
            (419_328, true, false),
            (481_823, true, false),
            (481_824, true, true),
        ] {
            let state = validate::softfork_state(Network::Mainnet, height);
            assert_eq!(
                (state.csv_active, state.segwit_active),
                (csv, segwit),
                "{height}"
            );
        }
    }

    fn hash_from_display(hex: &str) -> consensus::Hash256 {
        let mut bytes = consensus::hex::hex_decode(hex).expect("hex hash");
        bytes.reverse();
        consensus::Hash256::from_le_bytes(&bytes.try_into().expect("32 bytes"))
    }

    #[test]
    fn script_flags_follow_core_get_block_script_flags_and_its_two_exceptions() {
        use bitcoin_rs_consensus::script::VerifyFlags;
        let at = |height, hash| {
            validate::script_flags(
                Network::Mainnet,
                height,
                hash,
                validate::softfork_state(Network::Mainnet, height),
            )
        };
        let always = VerifyFlags::P2SH
            .union(VerifyFlags::WITNESS)
            .union(VerifyFlags::TAPROOT);
        let ordinary = consensus::Hash256::from_le_bytes(&[0x11; 32]);
        assert_eq!(
            at(1, ordinary),
            always,
            "validation.cpp:2266: P2SH, WITNESS and TAPROOT on every block"
        );
        assert_eq!(
            at(400_000, ordinary),
            always
                .union(VerifyFlags::DERSIG)
                .union(VerifyFlags::CHECKLOCKTIMEVERIFY)
        );
        let bip16 =
            hash_from_display("00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22");
        assert_eq!(
            at(170_060, bip16),
            VerifyFlags::NONE,
            "chainparams.cpp:85-86: the BIP16 exception has SCRIPT_VERIFY_NONE"
        );
        let taproot =
            hash_from_display("0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad");
        assert_eq!(
            at(692_261, taproot),
            VerifyFlags::P2SH
                .union(VerifyFlags::WITNESS)
                .union(VerifyFlags::DERSIG)
                .union(VerifyFlags::CHECKLOCKTIMEVERIFY)
                .union(VerifyFlags::CHECKSEQUENCEVERIFY)
                .union(VerifyFlags::NULLDUMMY),
            "chainparams.cpp:87-88: the taproot exception keeps P2SH and WITNESS only, then the buried deployments"
        );
    }

    struct OnePrevout(OutPoint, consensus::TxOut);

    impl bitcoin_rs_consensus::UtxoView for OnePrevout {
        fn lookup(&self, outpoint: &OutPoint) -> Option<consensus::TxOut> {
            (*outpoint == self.0).then(|| self.1.clone())
        }
    }

    #[test]
    fn a_witness_program_spent_without_a_witness_below_segwit_height_is_rejected() {
        let prevout = outpoint(9, 0);
        let view = OnePrevout(
            prevout,
            consensus::TxOut {
                value: consensus::Amount::from_sat(10_000),
                script_pubkey: consensus::Script::from_bytes(
                    [vec![0x00, 0x14], vec![2; 20]].concat(),
                ),
            },
        );
        let tx = consensus::Tx {
            version: 1,
            lock_time: consensus::LockTime::ZERO,
            inputs: vec![consensus::TxIn {
                previous_output: prevout,
                script_sig: consensus::Script::from_bytes(Vec::new()),
                sequence: consensus::Sequence::from_consensus(u32::MAX),
                witness: consensus::Witness::default(),
            }],
            outputs: vec![consensus::TxOut {
                value: consensus::Amount::from_sat(9_000),
                script_pubkey: consensus::Script::from_bytes(vec![0x51]),
            }],
        };
        let height = 400_000;
        let flags = validate::script_flags(
            Network::Mainnet,
            height,
            consensus::Hash256::from_le_bytes(&[0x11; 32]),
            validate::softfork_state(Network::Mainnet, height),
        );
        let result = bitcoin_rs_consensus::verify_transaction(
            &tx,
            &view,
            height,
            u32::MAX,
            flags,
            bitcoin_rs_consensus::ValidationEngine::Native,
            None,
        );
        assert!(
            matches!(result, Err(ConsensusError::Script { .. })),
            "interpreter.cpp:1940: WITNESS is on below segwit height, so a P2WPKH spend without its two witness items fails: {result:?}"
        );
    }

    fn validate_pre_bip34_regtest_dir(
        bodies: &[Vec<u8>],
        out: &Path,
    ) -> Result<Validated, BootstrapError> {
        let headers = bodies
            .iter()
            .map(|body| {
                let header =
                    deserialize::<Header>(&body[..Header::LEN]).expect("fixture header decodes");
                (header, Hash256::from(header.compute_hash()))
            })
            .collect();
        let chain = ChainView {
            bodies: refs(bodies),
            headers,
            mtp: (0..bodies.len())
                .map(|height| {
                    regtest::median_time_past(u32::try_from(height).expect("fixture height"))
                })
                .collect(),
        };
        let budget = InputBudget::new(MAX_INPUT_BYTES);
        validate::validate_pre_bip34_regtest(
            &chain,
            &read_artifacts(out, &budget)?,
            Salt::new([5; 32]),
        )
    }

    fn certify_short(
        blocks: &[bitcoin::Block],
        chunk_blocks: u32,
    ) -> Result<Validated, BootstrapError> {
        certify_with(
            &regtest_bodies(blocks),
            Network::Regtest,
            chunk_blocks,
            validate_pre_bip34_regtest_dir,
        )
    }

    fn short_fixture() -> &'static short::Fixture {
        static FIXTURE: std::sync::OnceLock<short::Fixture> = std::sync::OnceLock::new();
        FIXTURE.get_or_init(short::build)
    }

    fn short_variant(name: &str) -> Vec<bitcoin::Block> {
        let fixture = short_fixture();
        let (_, height, block) = fixture
            .variants
            .iter()
            .find(|(candidate, _, _)| *candidate == name)
            .expect("named variant");
        let mut blocks = fixture.blocks[..usize::try_from(*height).expect("height")].to_vec();
        blocks.push(block.clone());
        blocks
    }

    // RCV-20
    #[test]
    fn the_short_chain_is_the_one_core_judged_and_certifies_its_muhash() {
        let fixture = short_fixture();
        let verdicts = parse_verdicts(SHORT_VERDICTS);
        assert_eq!(
            (
                short::TIP,
                fixture.blocks.last().expect("tip").block_hash().to_string()
            ),
            verdicts.tip
        );
        let built: Vec<(String, u32, String)> = fixture
            .variants
            .iter()
            .map(|(name, height, block)| ((*name).to_owned(), *height, block_digest(block)))
            .collect();
        let judged: Vec<(String, u32, String)> = verdicts
            .variants
            .iter()
            .map(|(name, height, digest, _)| (name.clone(), *height, digest.clone()))
            .collect();
        assert_eq!(built, judged);
        assert_eq!(
            fixture.blocks[203].txdata[1].compute_txid(),
            fixture.blocks[101].txdata[1].compute_txid(),
            "Core accepted a chain that repeats T after the first T:0 is spent"
        );
        let (txouts, total_amount, muhash) = verdicts.utxo;
        let report = certify_short(&fixture.blocks, 50).expect("the Core-accepted chain validates");
        assert_eq!(
            (
                report.stats.utxo_count,
                report.stats.total_amount,
                report.stats.muhash.finalize_hash().to_string_be()
            ),
            (txouts, total_amount, muhash),
            "Core gettxoutsetinfo"
        );
    }

    fn set_unspent(out: &Path, chunk_blocks: u32, height: u32, offset: u64) {
        let path = out.join(artifact::chunk_file(
            usize::try_from(height / chunk_blocks).expect("chunk"),
        ));
        let parsed =
            Chunk::parse(std::fs::read(&path).expect("chunk reads"), &path).expect("parses");
        let local = usize::try_from(height - parsed.first_height()).expect("local block");
        let index = parsed.outputs(local).expect("block outputs").0 + offset;
        assert!(
            !parsed.is_unspent(index),
            "the output is hinted spent before the edit"
        );
        flip_hint(&path, index);
    }

    fn crafted_repeat(
        blocks: &[bitcoin::Block],
        repeat: u32,
        edit: impl Fn(&Path, &mut dyn FnMut(u32, &mut BlockUndo)),
    ) -> Result<Validated, BootstrapError> {
        let directory = tempfile::tempdir().expect("temporary directory");
        let bodies = regtest_bodies(blocks);
        let out = directory.path().join("artifacts");
        produce::produce(&refs(&bodies), Network::Regtest, 50, &out).expect("artifacts produce");
        edit(&out, &mut |height, undo| {
            if height == repeat {
                undo.overwritten.clear();
            }
        });
        reseal(&out);
        validate_pre_bip34_regtest_dir(&bodies, &out)
    }

    // RCV-20
    #[test]
    fn a_repeated_non_coinbase_transaction_core_rejects_is_rejected() {
        let verdicts = parse_verdicts(SHORT_VERDICTS);
        let (_, height, _, core) = verdicts
            .variants
            .iter()
            .find(|(name, ..)| name == "bip30-repeated-transaction")
            .expect("judged");
        assert_eq!(core, "bad-txns-BIP30");
        let repeated = short_variant("bip30-repeated-transaction");
        let mut then_spent = repeated.clone();
        then_spent.push(short::spend_of_repeat(
            repeated.last().expect("repeat"),
            height + 1,
        ));
        assert!(
            matches!(certify_short(&repeated, 50), Err(BootstrapError::Overwrite { height: at }) if at == *height),
            "honest artifacts record an overwrite, which only a BIP30 exception may carry"
        );
        let both_unspent = crafted_repeat(&repeated, *height, |out, clear| {
            rewrite_chunk(&out.join(artifact::chunk_file(4)), clear);
            set_unspent(out, 50, 101, 1);
        });
        assert!(
            matches!(&both_unspent, Err(BootstrapError::Bip30 { height: at, .. }) if at == height),
            "both T:0 copies hinted unspent"
        );
        let later_spends_first = crafted_repeat(&then_spent, *height, |out, clear| {
            rewrite_chunk(&out.join(artifact::chunk_file(4)), |at, undo| {
                clear(at, undo);
                if at == height + 1 {
                    undo.spent[0].height = 101;
                }
            });
            set_unspent(out, 50, *height, 1);
        });
        assert!(
            matches!(&later_spends_first, Err(BootstrapError::Bip30 { height: at, .. }) if at == height),
            "U claims the first T:0 and the second stays unspent"
        );
    }

    // RCV-20
    #[test]
    fn a_block_that_spends_an_output_and_repeats_its_transaction_core_rejects_is_rejected() {
        let verdicts = parse_verdicts(SHORT_VERDICTS);
        let (_, height, _, core) = verdicts
            .variants
            .iter()
            .find(|(name, ..)| name == "bip30-spend-and-repeat-in-one-block")
            .expect("judged");
        assert_eq!(core, "bad-txns-BIP30");
        let result = certify_short(&short_variant("bip30-spend-and-repeat-in-one-block"), 50);
        assert!(
            matches!(&result, Err(BootstrapError::Bip30 { height: at, .. }) if at == height),
            "{}",
            result
                .err()
                .map_or_else(String::new, |error| error.to_string())
        );
    }

    // RCV-20
    #[test]
    fn a_repeated_child_of_a_repeated_transaction_core_rejects_is_rejected() {
        let verdicts = parse_verdicts(SHORT_VERDICTS);
        let (_, height, _, core) = verdicts
            .variants
            .iter()
            .find(|(name, ..)| name == "bip30-repeated-child")
            .expect("judged");
        assert_eq!(core, "bad-txns-BIP30");
        let repeated = short_variant("bip30-repeated-child");
        let child = repeated.last().expect("repeat").txdata[1].compute_txid();
        assert_eq!(child, repeated[202].txdata[1].compute_txid(), "U repeats");
        assert!(
            matches!(certify_short(&repeated, 50), Err(BootstrapError::Overwrite { height: at }) if at == *height),
            "honest artifacts record an overwrite, which only a BIP30 exception may carry"
        );
        let first_unspent = crafted_repeat(&repeated, *height, |out, clear| {
            rewrite_chunk(&out.join(artifact::chunk_file(4)), clear);
            set_unspent(out, 50, 202, 1);
        });
        assert!(
            matches!(&first_unspent, Err(BootstrapError::Bip30 { height: at, txid }) if at == height && *txid == child.to_string()),
            "{}",
            first_unspent
                .err()
                .map_or_else(String::new, |error| error.to_string())
        );
    }

    /// Naive reference for the Core coins rule that `check_bip30_and_bip34`
    /// enforces: a repeat fails exactly when an earlier occurrence below the
    /// repeat height keeps a spendable output that no earlier block spends.
    fn oracle_bip30(blocks: &[bitcoin::Block]) -> Option<(u32, String)> {
        struct Occurrence {
            height: u32,
            index: usize,
            txid: bitcoin::Txid,
            inputs: Vec<bitcoin::OutPoint>,
            spendable: Vec<u32>,
        }
        let mut occurrences = Vec::new();
        for (height, block) in blocks.iter().enumerate().skip(1) {
            let height = u32::try_from(height).expect("height fits");
            for (index, tx) in block.txdata.iter().enumerate() {
                let spendable = tx
                    .output
                    .iter()
                    .enumerate()
                    .filter(|(_, txout)| !txout.script_pubkey.is_op_return())
                    .map(|(vout, _)| u32::try_from(vout).expect("vout fits"))
                    .collect();
                occurrences.push(Occurrence {
                    height,
                    index,
                    txid: tx.compute_txid(),
                    inputs: tx
                        .input
                        .iter()
                        .filter(|_| !tx.is_coinbase())
                        .map(|input| input.previous_output)
                        .collect(),
                    spendable,
                });
            }
        }
        for (position, current) in occurrences.iter().enumerate() {
            let mut excused = true;
            let mut seen = false;
            for first in occurrences[..position]
                .iter()
                .filter(|other| other.txid == current.txid && other.height < current.height)
            {
                seen = true;
                for vout in &first.spendable {
                    let spent = occurrences.iter().any(|spend| {
                        let after_first = spend.height > first.height
                            || (spend.height == first.height && spend.index > first.index);
                        after_first
                            && spend.height < current.height
                            && spend
                                .inputs
                                .iter()
                                .any(|out| out.txid == current.txid && out.vout == *vout)
                    });
                    if !spent {
                        excused = false;
                        break;
                    }
                }
                if !excused {
                    break;
                }
            }
            if seen && !excused {
                return Some((current.height, current.txid.to_string()));
            }
        }
        None
    }

    // RCV-20
    #[test]
    fn bip30_repeats_follow_the_core_coins_rule() {
        let verdicts = parse_verdicts(SHORT_VERDICTS);
        let (_, repeat_height, _, core) = verdicts
            .variants
            .iter()
            .find(|(name, ..)| *name == "bip30-repeated-transaction")
            .expect("judged");
        assert_eq!(core, "bad-txns-BIP30");
        let fixture = short_fixture();
        let first = short::repeat_spend();
        let first_txid = first.compute_txid();
        let child = short::child_of(&first);
        let child_txid = child.compute_txid();
        let descendant = short::descendant_repeat_chain(fixture, first.clone(), child.clone());
        let same_block_spend = short::same_block_spend_chain(fixture, first.clone(), child.clone());
        let spend = short::child_of(&first);
        let spent = short::spent_repeat_chain(fixture, first.clone(), spend);
        struct Bip30Row {
            name: &'static str,
            blocks: Vec<bitcoin::Block>,
            expected: Option<(u32, String)>,
            clear_overwrite: Option<u32>,
            marks: Vec<(u32, u64)>,
            duplicates: Option<usize>,
        }
        let rows = vec![
            Bip30Row {
                name: "the fixture chain carries one excused coinbase copy",
                blocks: fixture.blocks.clone(),
                expected: None,
                clear_overwrite: None,
                marks: Vec::new(),
                duplicates: Some(1),
            },
            Bip30Row {
                name: "a repeat with an unspent first copy fails",
                blocks: short_variant("bip30-repeated-transaction"),
                expected: Some((*repeat_height, first_txid.to_string())),
                clear_overwrite: Some(*repeat_height),
                marks: vec![(101, 1)],
                duplicates: None,
            },
            Bip30Row {
                name: "a repeat of a descendant with an unspent first copy fails",
                blocks: descendant,
                expected: Some((203, child_txid.to_string())),
                clear_overwrite: Some(203),
                marks: vec![(103, 1)],
                duplicates: None,
            },
            Bip30Row {
                name: "a spend before the repeat inside its block does not excuse it",
                blocks: same_block_spend,
                expected: Some((202, first_txid.to_string())),
                clear_overwrite: None,
                marks: Vec::new(),
                duplicates: None,
            },
            Bip30Row {
                name: "a repeat whose earlier outputs are all spent validates",
                blocks: spent,
                expected: None,
                clear_overwrite: None,
                marks: Vec::new(),
                duplicates: Some(1),
            },
        ];
        for row in &rows {
            assert_eq!(
                oracle_bip30(&row.blocks),
                row.expected,
                "{}: the naive reference pins the row",
                row.name
            );
            let result = match row.clear_overwrite {
                Some(repeat) => crafted_repeat(&row.blocks, repeat, |out, clear| {
                    rewrite_chunk(&out.join(artifact::chunk_file(4)), clear);
                    for (height, offset) in &row.marks {
                        set_unspent(out, 50, *height, *offset);
                    }
                }),
                None => certify_short(&row.blocks, 50),
            };
            match (&row.expected, &result) {
                (None, Ok(report)) => assert_eq!(
                    report.repeated_transactions,
                    row.duplicates
                        .expect("excused row counts its coinbase copy"),
                    "{}: the excused copy is still detected",
                    row.name
                ),
                (
                    Some((height, txid)),
                    Err(BootstrapError::Bip30 {
                        height: at,
                        txid: id,
                    }),
                ) => {
                    assert_eq!(at, height, "{}: the repeat height", row.name);
                    assert_eq!(id, txid, "{}: the repeat txid", row.name);
                }
                _ => panic!("{}: {result:?} diverges from {:?}", row.name, row.expected),
            }
        }
    }

    // RCV-20
    #[test]
    fn p2sh_sigops_over_the_block_limit_core_rejects_are_rejected() {
        let verdicts = parse_verdicts(SHORT_VERDICTS);
        let (_, height, _, core) = verdicts
            .variants
            .iter()
            .find(|(name, ..)| name == "p2sh-sigops-over-limit")
            .expect("judged");
        assert_eq!(core, "bad-blk-sigops");
        let blocks = short_variant("p2sh-sigops-over-limit");
        let result = certify_short(&blocks, 50);
        assert!(
            matches!(
                &result,
                Err(BootstrapError::Consensus { height: at, source: ConsensusError::SigopsLimit { .. } }) if at == height
            ),
            "{}",
            result
                .err()
                .map_or_else(String::new, |error| error.to_string())
        );
    }

    #[expect(
        unreachable_pub,
        reason = "the fixture module exports to the suite root only"
    )]
    mod regtest {
        use std::collections::HashMap;

        use bitcoin::absolute::LockTime;
        use bitcoin::block::{Header, Version as BlockVersion};
        use bitcoin::blockdata::constants::genesis_block;
        use bitcoin::hashes::Hash;
        use bitcoin::opcodes::all::{
            OP_CHECKSIG, OP_CLTV, OP_CSV, OP_DROP, OP_NOT, OP_PUSHBYTES_0,
        };
        use bitcoin::script::Builder;
        use bitcoin::transaction::Version;
        use bitcoin::{
            Amount, Block, BlockHash, CompactTarget, Network, OutPoint, ScriptBuf, Sequence,
            Target, Transaction, TxIn, TxOut, Witness,
        };

        pub const TIP: u32 = 1_380;
        const BASE_TIME: u32 = 1_700_000_000;
        const BITS: u32 = 0x207f_ffff;
        const FEE: u64 = 1_000;
        const HALVING: u32 = 150;
        const SEQUENCE_FINAL: u32 = 0xffff_ffff;
        const SEQUENCE_LOCKTIME: u32 = 0xffff_fffe;
        const TIME_FLAG: u32 = 1 << 22;
        const PUBKEY: [u8; 33] = [0x02; 33];

        #[derive(Clone, Debug)]
        struct Lock {
            script_pubkey: ScriptBuf,
            script_sig: Vec<u8>,
            witness: Vec<Vec<u8>>,
        }

        #[derive(Clone, Debug)]
        struct Coin {
            outpoint: OutPoint,
            value: u64,
            lock: Lock,
        }

        fn push(bytes: &[u8]) -> Vec<u8> {
            if bytes.is_empty() {
                return vec![OP_PUSHBYTES_0.to_u8()];
            }
            let mut out = vec![u8::try_from(bytes.len()).expect("short push")];
            out.extend_from_slice(bytes);
            out
        }

        fn op_true() -> ScriptBuf {
            ScriptBuf::from_bytes(vec![0x51])
        }

        fn bare(script: ScriptBuf) -> Lock {
            Lock {
                script_pubkey: script,
                script_sig: Vec::new(),
                witness: Vec::new(),
            }
        }

        fn wsh(script: &ScriptBuf) -> Lock {
            Lock {
                script_pubkey: ScriptBuf::new_p2wsh(&script.wscript_hash()),
                script_sig: Vec::new(),
                witness: vec![script.to_bytes()],
            }
        }

        fn sh(script: &ScriptBuf) -> Lock {
            Lock {
                script_pubkey: ScriptBuf::new_p2sh(&script.script_hash()),
                script_sig: push(script.as_bytes()),
                witness: Vec::new(),
            }
        }

        fn csv_script() -> ScriptBuf {
            Builder::new()
                .push_int(1)
                .push_opcode(OP_CSV)
                .push_opcode(OP_DROP)
                .push_int(1)
                .into_script()
        }

        fn cltv_script() -> ScriptBuf {
            Builder::new()
                .push_int(500)
                .push_opcode(OP_CLTV)
                .push_opcode(OP_DROP)
                .push_int(1)
                .into_script()
        }

        fn checksig_not() -> ScriptBuf {
            Builder::new()
                .push_opcode(OP_CHECKSIG)
                .push_opcode(OP_NOT)
                .into_script()
        }

        fn subsidy(height: u32) -> u64 {
            (50 * 100_000_000_u64) >> (height / HALVING).min(63)
        }

        fn block_time(height: u32) -> u32 {
            BASE_TIME + height * 600
        }

        pub fn median_time_past(height: u32) -> u32 {
            let genesis = genesis_block(Network::Regtest).header.time;
            let mut window: Vec<u32> = (height.saturating_sub(10)..=height)
                .map(|h| if h == 0 { genesis } else { block_time(h) })
                .collect();
            window.sort_unstable();
            window[window.len() / 2]
        }

        #[derive(Clone)]
        struct Spend {
            coins: Vec<Coin>,
            outputs: Vec<Lock>,
            version: i32,
            lock_time: u32,
            sequence: u32,
            script_sig: Option<Vec<u8>>,
            witness: Option<Vec<Vec<u8>>>,
        }

        impl Spend {
            fn new(coins: Vec<Coin>, outputs: Vec<Lock>) -> Self {
                Self {
                    coins,
                    outputs,
                    version: 2,
                    lock_time: 0,
                    sequence: SEQUENCE_FINAL,
                    script_sig: None,
                    witness: None,
                }
            }

            fn to(coin: Coin) -> Self {
                Self::new(vec![coin], vec![bare(op_true())])
            }

            fn build(&self, values: &mut HashMap<OutPoint, u64>) -> (Transaction, Vec<Coin>) {
                let total: u64 = self.coins.iter().map(|coin| coin.value).sum();
                let count = u64::try_from(self.outputs.len()).expect("output count");
                let each = (total - FEE) / count;
                let tx = Transaction {
                    version: Version(self.version),
                    lock_time: LockTime::from_consensus(self.lock_time),
                    input: self
                        .coins
                        .iter()
                        .map(|coin| TxIn {
                            previous_output: coin.outpoint,
                            script_sig: ScriptBuf::from_bytes(
                                self.script_sig
                                    .clone()
                                    .unwrap_or_else(|| coin.lock.script_sig.clone()),
                            ),
                            sequence: Sequence(self.sequence),
                            witness: Witness::from_slice(
                                &self
                                    .witness
                                    .clone()
                                    .unwrap_or_else(|| coin.lock.witness.clone()),
                            ),
                        })
                        .collect(),
                    output: self
                        .outputs
                        .iter()
                        .enumerate()
                        .map(|(index, lock)| TxOut {
                            value: Amount::from_sat(if index + 1 == self.outputs.len() {
                                total - FEE - each * (count - 1)
                            } else {
                                each
                            }),
                            script_pubkey: lock.script_pubkey.clone(),
                        })
                        .collect(),
                };
                let txid = tx.compute_txid();
                let created: Vec<Coin> = self
                    .outputs
                    .iter()
                    .zip(&tx.output)
                    .enumerate()
                    .map(|(vout, (lock, txout))| Coin {
                        outpoint: OutPoint::new(txid, u32::try_from(vout).expect("vout")),
                        value: txout.value.to_sat(),
                        lock: lock.clone(),
                    })
                    .collect();
                for coin in &created {
                    values.insert(coin.outpoint, coin.value);
                }
                (tx, created)
            }
        }

        #[derive(Clone)]
        struct Plan {
            height: u32,
            version: i32,
            time: u32,
            coinbase_sig: Vec<u8>,
            txs: Vec<Transaction>,
        }

        fn coinbase_lock(height: u32) -> Lock {
            match height % 3 {
                0 => bare(op_true()),
                1 => wsh(&op_true()),
                _ => sh(&op_true()),
            }
        }

        fn bip34_coinbase_sig(height: u32) -> Vec<u8> {
            let builder = Builder::new().push_int(i64::from(height));
            let builder = if height <= 16 {
                builder.push_int(0)
            } else {
                builder
            };
            builder.into_script().into_bytes()
        }

        fn fees_of(txs: &[Transaction], values: &HashMap<OutPoint, u64>) -> u64 {
            txs.iter()
                .map(|tx| {
                    let input: u64 = tx
                        .input
                        .iter()
                        .map(|input| values[&input.previous_output])
                        .sum();
                    let output: u64 = tx.output.iter().map(|txout| txout.value.to_sat()).sum();
                    input - output
                })
                .sum()
        }

        fn assemble(
            plan: &Plan,
            prev: BlockHash,
            values: &HashMap<OutPoint, u64>,
            commit: bool,
        ) -> Block {
            let witness = plan
                .txs
                .iter()
                .any(|tx| tx.input.iter().any(|input| !input.witness.is_empty()));
            let coinbase = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::from_bytes(plan.coinbase_sig.clone()),
                    sequence: Sequence::MAX,
                    witness: if witness && commit {
                        Witness::from_slice(&[[0_u8; 32]])
                    } else {
                        Witness::new()
                    },
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(subsidy(plan.height) + fees_of(&plan.txs, values)),
                    script_pubkey: coinbase_lock(plan.height).script_pubkey,
                }],
            };
            let mut txdata = vec![coinbase];
            txdata.extend(plan.txs.iter().cloned());
            let mut block = Block {
                header: Header {
                    version: BlockVersion::from_consensus(plan.version),
                    prev_blockhash: prev,
                    merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                    time: plan.time,
                    bits: CompactTarget::from_consensus(BITS),
                    nonce: 0,
                },
                txdata,
            };
            if witness && commit {
                let root = block.witness_root().expect("witness root");
                let commitment = Block::compute_witness_commitment(&root, &[0_u8; 32]);
                let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
                script.extend_from_slice(commitment.as_byte_array());
                block.txdata[0].output.push(TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::from_bytes(script),
                });
            }
            mine(&mut block);
            block
        }

        fn mine(block: &mut Block) {
            block.header.merkle_root = block.compute_merkle_root().expect("merkle root");
            let target = Target::from_compact(CompactTarget::from_consensus(BITS));
            while !target.is_met_by(block.block_hash()) {
                block.header.nonce += 1;
            }
        }

        #[derive(Clone, Default)]
        struct State {
            coinbases: HashMap<u32, Coin>,
            pool_a: HashMap<u32, Coin>,
            pool_b: HashMap<u32, Coin>,
            named: HashMap<&'static str, Coin>,
            values: HashMap<OutPoint, u64>,
        }

        impl State {
            fn take(&mut self, name: &str) -> Coin {
                self.named.remove(name).expect("named coin")
            }
        }

        fn funding(height: u32) -> &'static [&'static str] {
            match height {
                300 => &[
                    "csv-pre",
                    "csv-post",
                    "der-pre",
                    "der-post",
                    "cltv-pre",
                    "cltv-post",
                    "p2sh-false",
                    "witness",
                    "weight",
                    "bip113-pre",
                    "bip113-post",
                ],
                435 => &["lock-height", "lock-time"],
                _ => &[],
            }
        }

        fn funded_lock(name: &str) -> Lock {
            match name {
                "csv-pre" | "csv-post" => bare(csv_script()),
                "der-pre" | "der-post" => bare(checksig_not()),
                "cltv-pre" | "cltv-post" => bare(cltv_script()),
                "p2sh-false" => sh(&ScriptBuf::from_bytes(vec![0x00])),
                "witness" | "weight" => wsh(&op_true()),
                _ => bare(op_true()),
            }
        }

        fn special(height: u32, state: &mut State) -> Option<Spend> {
            let named = |state: &mut State, name| Spend::to(state.take(name));
            let spend = match height {
                400 => Spend {
                    sequence: 1,
                    ..named(state, "csv-pre")
                },
                420 | 450 => Spend {
                    lock_time: median_time_past(height - 1) - 1,
                    sequence: SEQUENCE_LOCKTIME,
                    ..named(
                        state,
                        if height == 420 {
                            "bip113-pre"
                        } else {
                            "bip113-post"
                        },
                    )
                },
                440 => Spend {
                    sequence: TIME_FLAG | 5,
                    ..named(state, "lock-time")
                },
                445 => Spend {
                    sequence: 10,
                    ..named(state, "lock-height")
                },
                460 => Spend {
                    sequence: 1,
                    ..named(state, "csv-post")
                },
                470 => named(state, "witness"),
                1_240 => Spend {
                    script_sig: Some([push(&[]), push(&PUBKEY)].concat()),
                    ..named(state, "der-pre")
                },
                1_260 => Spend {
                    script_sig: Some([push(&[]), push(&PUBKEY)].concat()),
                    ..named(state, "der-post")
                },
                1_340 => Spend {
                    lock_time: 500,
                    sequence: SEQUENCE_LOCKTIME,
                    ..named(state, "cltv-pre")
                },
                1_360 => Spend {
                    lock_time: 500,
                    sequence: SEQUENCE_LOCKTIME,
                    ..named(state, "cltv-post")
                },
                _ => return None,
            };
            Some(spend)
        }

        fn base_txs(height: u32, state: &mut State) -> Vec<Transaction> {
            let mut txs = Vec::new();
            if let Some(coin) = height
                .checked_sub(100)
                .and_then(|old| state.coinbases.remove(&old))
            {
                let names = funding(height);
                if names.is_empty() {
                    let spend = Spend::new(vec![coin], vec![bare(op_true()), wsh(&op_true())]);
                    let (tx, created) = spend.build(&mut state.values);
                    state.pool_a.insert(height, created[0].clone());
                    state.pool_b.insert(height, created[1].clone());
                    txs.push(tx);
                } else {
                    let mut locks: Vec<Lock> = names.iter().map(|name| funded_lock(name)).collect();
                    locks.push(bare(op_true()));
                    let (tx, created) = Spend::new(vec![coin], locks).build(&mut state.values);
                    for (name, coin) in names.iter().zip(created) {
                        state.named.insert(name, coin);
                    }
                    txs.push(tx);
                }
            }
            let a_height = height.wrapping_sub(1);
            let b_height = height.wrapping_sub(2);
            if state.pool_a.contains_key(&a_height) && state.pool_b.contains_key(&b_height) {
                let a = state.pool_a.remove(&a_height).expect("pool a");
                let b = state.pool_b.remove(&b_height).expect("pool b");
                let (tx, _) =
                    Spend::new(vec![a, b], vec![bare(op_true())]).build(&mut state.values);
                txs.push(tx);
            }
            if let Some(spend) = special(height, state) {
                txs.push(spend.build(&mut state.values).0);
            }
            txs
        }

        fn variant(
            plan: &Plan,
            prev: BlockHash,
            values: &HashMap<OutPoint, u64>,
            commit: bool,
        ) -> Block {
            let mut plan = plan.clone();
            plan.time += 1;
            assemble(&plan, prev, values, commit)
        }

        #[expect(clippy::too_many_lines, reason = "one arm per Core-judged variant")]
        fn variants_at(
            plan: &Plan,
            before: &State,
            prev: BlockHash,
            block: &Block,
        ) -> Vec<(&'static str, Block)> {
            let mut state = before.clone();
            let mut values = before.values.clone();
            let with_extra = |spend: Spend, values: &mut HashMap<OutPoint, u64>| {
                let mut plan = plan.clone();
                plan.txs.push(spend.build(values).0);
                plan
            };
            let with_last = |spend: Spend, values: &mut HashMap<OutPoint, u64>| {
                let mut plan = plan.clone();
                *plan.txs.last_mut().expect("special spend") = spend.build(values).0;
                plan
            };
            let mut out = Vec::new();
            let mut add = |name, plan: Plan, values: &HashMap<OutPoint, u64>, commit| {
                out.push((name, variant(&plan, prev, values, commit)));
            };
            match plan.height {
                1 => {
                    let mut missing = plan.clone();
                    missing.coinbase_sig = vec![0, 0];
                    add("bip34-height-missing", missing, &values, true);
                    for (name, version) in [
                        ("version-1-after-bip34", 1),
                        ("version-2-after-bip66", 2),
                        ("version-3-after-bip65", 3),
                    ] {
                        let mut old = plan.clone();
                        old.version = version;
                        add(name, old, &values, true);
                    }
                }
                350 => {
                    let plan = with_extra(Spend::to(state.take("p2sh-false")), &mut values);
                    add("p2sh-redeem-false", plan, &values, true);
                }
                439 => {
                    let spend = Spend {
                        sequence: TIME_FLAG | 5,
                        ..Spend::to(state.take("lock-time"))
                    };
                    let plan = with_extra(spend, &mut values);
                    add("bip68-time-early", plan, &values, true);
                }
                444 => {
                    let spend = Spend {
                        sequence: 10,
                        ..Spend::to(state.take("lock-height"))
                    };
                    let plan = with_extra(spend, &mut values);
                    add("bip68-height-early", plan, &values, true);
                }
                450 => {
                    let spend = Spend {
                        lock_time: median_time_past(449),
                        sequence: SEQUENCE_LOCKTIME,
                        ..Spend::to(state.take("bip113-post"))
                    };
                    let plan = with_last(spend, &mut values);
                    add("bip113-locktime-at-mtp", plan, &values, true);
                }
                460 => {
                    let spend = Spend {
                        version: 1,
                        ..Spend::to(state.take("csv-post"))
                    };
                    let plan = with_last(spend, &mut values);
                    add("csv-opcode-version-one", plan, &values, true);
                }
                470 => {
                    let spend = Spend {
                        witness: Some(vec![vec![0x00]]),
                        ..Spend::to(state.take("witness"))
                    };
                    let mismatched = with_last(spend, &mut values);
                    add("witness-script-mismatch", mismatched, &values, true);
                    add("witness-without-commitment", plan.clone(), &values, false);
                    let mut edited = block.clone();
                    let last = edited.txdata.last_mut().expect("witness spend");
                    last.input[0].witness = Witness::from_slice(&[vec![0x51], vec![0x51]]);
                    edited.header.time += 1;
                    mine(&mut edited);
                    out.push(("witness-edited-after-commitment", edited));
                }
                480 => {
                    let spend = Spend {
                        witness: Some(vec![vec![0_u8; 4_000_000], vec![0x51]]),
                        ..Spend::to(state.take("weight"))
                    };
                    let plan = with_extra(spend, &mut values);
                    add("weight-over-limit", plan, &values, true);
                }
                600 => {
                    let mut wrong = plan.clone();
                    wrong.coinbase_sig = bip34_coinbase_sig(601);
                    add("bip34-height-wrong", wrong, &values, true);
                }
                1_260 => {
                    let spend = Spend {
                        script_sig: Some([push(&[0x01]), push(&PUBKEY)].concat()),
                        ..Spend::to(state.take("der-post"))
                    };
                    let plan = with_last(spend, &mut values);
                    add("dersig-non-der-signature", plan, &values, true);
                }
                1_360 => {
                    let plan = with_last(Spend::to(state.take("cltv-post")), &mut values);
                    add("cltv-unsatisfied", plan, &values, true);
                }
                _ => {}
            }
            out
        }

        pub struct Fixture {
            pub blocks: Vec<Block>,
            pub variants: Vec<(&'static str, u32, Block)>,
        }

        pub fn build() -> Fixture {
            let genesis = genesis_block(Network::Regtest);
            let mut prev = genesis.block_hash();
            let mut blocks = vec![genesis];
            let mut variants = Vec::new();
            let mut state = State::default();
            for height in 1..=TIP {
                let before = state.clone();
                let plan = Plan {
                    height,
                    version: 4,
                    time: block_time(height),
                    coinbase_sig: bip34_coinbase_sig(height),
                    txs: base_txs(height, &mut state),
                };
                let block = assemble(&plan, prev, &state.values, true);
                for (name, edited) in variants_at(&plan, &before, prev, &block) {
                    variants.push((name, height, edited));
                }
                let coinbase = &block.txdata[0];
                let coin = Coin {
                    outpoint: OutPoint::new(coinbase.compute_txid(), 0),
                    value: coinbase.output[0].value.to_sat(),
                    lock: coinbase_lock(height),
                };
                state.values.insert(coin.outpoint, coin.value);
                state.coinbases.insert(height, coin);
                prev = block.block_hash();
                blocks.push(block);
            }
            Fixture { blocks, variants }
        }
    }

    /// A 205-block regtest chain below the BIP34 height, where coinbases can
    /// repeat. Coinbase A is mined at 1 and again at 102; T spends the first A:0
    /// at 101, U spends the first T:0 at 202, and T repeats at 203, spending the
    /// second A:0. Variant `bip30-repeated-transaction` repeats T at 202, while
    /// the first T:0 is unspent. Variant `bip30-repeated-child` repeats U at 204,
    /// spending the second T:0 while the first U:0 is unspent. Variant
    /// `bip30-spend-and-repeat-in-one-block` spends the first T:0 with U and then
    /// repeats T in the same block at 202. F at 110 funds seven P2SH outputs
    /// whose redeem script counts 3,168 sigops; variant `p2sh-sigops-over-limit`
    /// spends four of them in one transaction and three in another at 202. Each
    /// transaction stays under the 80,000 limit (50,688 and 38,016 sigop cost, none
    /// of it legacy); only the block sum, 88,704, is over it.
    #[expect(
        unreachable_pub,
        reason = "the fixture module exports to the suite root only"
    )]
    mod short {
        use bitcoin::absolute::LockTime;
        use bitcoin::block::{Header, Version as BlockVersion};
        use bitcoin::blockdata::constants::genesis_block;
        use bitcoin::hashes::Hash;
        use bitcoin::script::{Builder, PushBytesBuf};
        use bitcoin::transaction::Version;
        use bitcoin::{
            Amount, Block, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, Transaction,
            TxIn, TxOut, Witness,
        };

        pub const TIP: u32 = 204;
        const COIN: u64 = 100_000_000;

        pub struct Fixture {
            pub blocks: Vec<Block>,
            pub variants: Vec<(&'static str, u32, Block)>,
        }

        fn op_true() -> ScriptBuf {
            ScriptBuf::from_bytes(vec![0x51])
        }

        fn coinbase(height: u32) -> Transaction {
            let mut script_sig = vec![0x04];
            script_sig.extend_from_slice(&height.to_le_bytes());
            transaction(
                vec![(OutPoint::null(), script_sig)],
                vec![(subsidy(height), op_true())],
            )
        }

        fn subsidy(height: u32) -> u64 {
            (50 * COIN) >> (height / 150)
        }

        fn transaction(
            inputs: Vec<(OutPoint, Vec<u8>)>,
            outputs: Vec<(u64, ScriptBuf)>,
        ) -> Transaction {
            Transaction {
                version: Version::ONE,
                lock_time: LockTime::ZERO,
                input: inputs
                    .into_iter()
                    .map(|(previous_output, script_sig)| TxIn {
                        previous_output,
                        script_sig: ScriptBuf::from_bytes(script_sig),
                        sequence: Sequence::MAX,
                        witness: Witness::new(),
                    })
                    .collect(),
                output: outputs
                    .into_iter()
                    .map(|(value, script_pubkey)| TxOut {
                        value: Amount::from_sat(value),
                        script_pubkey,
                    })
                    .collect(),
            }
        }

        /// `OP_0 OP_IF (OP_16 OP_CHECKMULTISIG) x 198 OP_ENDIF OP_1`: it runs
        /// to true, has 200 counted opcodes, and `GetSigOpCount(true)` gives 3,168.
        fn sigop_redeem() -> ScriptBuf {
            let mut bytes = vec![0x00, 0x63];
            for _ in 0..198 {
                bytes.extend_from_slice(&[0x60, 0xae]);
            }
            bytes.extend_from_slice(&[0x68, 0x51]);
            ScriptBuf::from_bytes(bytes)
        }

        pub fn mine(prev: &Block, height: u32, txdata: Vec<Transaction>) -> Block {
            let mut block = Block {
                header: Header {
                    version: BlockVersion::ONE,
                    prev_blockhash: prev.block_hash(),
                    merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                    time: 1_700_000_000 + height * 600,
                    bits: CompactTarget::from_consensus(0x207f_ffff),
                    nonce: 0,
                },
                txdata,
            };
            block.header.merkle_root = block.compute_merkle_root().expect("merkle root");
            let target = block.header.target();
            while block.header.validate_pow(target).is_err() {
                block.header.nonce += 1;
            }
            block
        }

        fn child(parent: &Transaction) -> Transaction {
            transaction(
                vec![(OutPoint::new(parent.compute_txid(), 0), Vec::new())],
                vec![(48 * COIN, op_true())],
            )
        }

        /// The block at `height` on `parent` whose U spends T:0.
        pub fn spend_of_repeat(parent: &Block, height: u32) -> Block {
            mine(
                parent,
                height,
                vec![coinbase(height), child(&parent.txdata[1])],
            )
        }

        /// The repeat-spend transaction of the fixture: spends the output of
        /// the block-1 coinbase, which block 102 repeats as its own coinbase.
        pub fn repeat_spend() -> Transaction {
            let repeated = coinbase(1);
            transaction(
                vec![(OutPoint::new(repeated.compute_txid(), 0), Vec::new())],
                vec![(49 * COIN, op_true())],
            )
        }

        /// The child of a transaction: spends its T:0 output.
        pub fn child_of(parent: &Transaction) -> Transaction {
            child(parent)
        }

        /// Chain that repeats a descendant of an excused repeat: block 103
        /// spends into `child`, block 202 re-creates the spent `first`, and
        /// block 203 repeats `child` while its first copy is unspent.
        pub fn descendant_repeat_chain(
            fixture: &Fixture,
            first: Transaction,
            child: Transaction,
        ) -> Vec<Block> {
            let mut descendant = fixture.blocks[..103].to_vec();
            for height in 103..202_u32 {
                let txdata = if height == 103 {
                    vec![coinbase(height), child.clone()]
                } else {
                    fixture.blocks[usize::try_from(height).expect("height")]
                        .txdata
                        .clone()
                };
                descendant.push(mine(descendant.last().expect("parent"), height, txdata));
            }
            descendant.push(mine(
                descendant.last().expect("parent"),
                202,
                vec![coinbase(202), first],
            ));
            descendant.push(mine(
                descendant.last().expect("parent"),
                203,
                vec![coinbase(203), child],
            ));
            descendant
        }

        /// Chain that spends the first copy inside the repeat block: the
        /// fixture prefix below height 202 plus a block at height 202 that
        /// carries the spend and the repeat together.
        pub fn same_block_spend_chain(
            fixture: &Fixture,
            first: Transaction,
            child: Transaction,
        ) -> Vec<Block> {
            let mut chain = fixture.blocks[..202].to_vec();
            chain.push(mine(
                chain.last().expect("parent"),
                202,
                vec![coinbase(202), child, first],
            ));
            chain
        }

        /// Chain whose earlier copies are all spent: block 103 spends the
        /// repeat-spend output, blocks 202 and 203 carry a coinbase only so
        /// neither the block-103 spend nor the tip repeat gains a later copy,
        /// and the tip repeats the repeat-spend excused by the block-103 spend.
        pub fn spent_repeat_chain(
            fixture: &Fixture,
            first: Transaction,
            spend: Transaction,
        ) -> Vec<Block> {
            let mut blocks = fixture.blocks[..103].to_vec();
            for height in 103..=TIP {
                let txdata = if height == 103 {
                    vec![coinbase(height), spend.clone()]
                } else if height == 202 || height == 203 {
                    vec![coinbase(height)]
                } else if height == TIP {
                    vec![coinbase(height), first.clone()]
                } else {
                    fixture.blocks[usize::try_from(height).expect("height")]
                        .txdata
                        .clone()
                };
                blocks.push(mine(blocks.last().expect("parent"), height, txdata));
            }
            blocks
        }

        pub fn build() -> Fixture {
            let repeated = coinbase(1);
            let repeat_spend = transaction(
                vec![(OutPoint::new(repeated.compute_txid(), 0), Vec::new())],
                vec![(49 * COIN, op_true())],
            );
            let repeat_child = child(&repeat_spend);
            let redeem = sigop_redeem();
            let funding = transaction(
                vec![(OutPoint::new(coinbase(10).compute_txid(), 0), Vec::new())],
                std::iter::repeat_n((COIN, ScriptBuf::new_p2sh(&redeem.script_hash())), 7)
                    .chain([(42 * COIN, op_true())])
                    .collect(),
            );
            let push = Builder::new()
                .push_slice(PushBytesBuf::try_from(redeem.to_bytes()).expect("redeem fits a push"))
                .into_script()
                .into_bytes();
            let sigop_spend = |vouts: std::ops::Range<u32>| {
                transaction(
                    vouts
                        .map(|vout| (OutPoint::new(funding.compute_txid(), vout), push.clone()))
                        .collect(),
                    vec![(COIN / 2, op_true())],
                )
            };
            let mut blocks = vec![genesis_block(Network::Regtest)];
            for height in 1..=TIP {
                let mut txdata = vec![if height == 102 {
                    repeated.clone()
                } else {
                    coinbase(height)
                }];
                if height == 101 || height == 203 {
                    txdata.push(repeat_spend.clone());
                }
                if height == 202 {
                    txdata.push(repeat_child.clone());
                }
                if height == 110 {
                    txdata.push(funding.clone());
                }
                let block = mine(blocks.last().expect("parent"), height, txdata);
                blocks.push(block);
            }
            let parent = &blocks[201];
            let variants = vec![
                (
                    "bip30-repeated-transaction",
                    202,
                    mine(parent, 202, vec![coinbase(202), repeat_spend.clone()]),
                ),
                (
                    "p2sh-sigops-over-limit",
                    202,
                    mine(
                        parent,
                        202,
                        vec![coinbase(202), sigop_spend(0..4), sigop_spend(4..7)],
                    ),
                ),
                (
                    "bip30-repeated-child",
                    TIP,
                    mine(&blocks[203], TIP, vec![coinbase(TIP), repeat_child.clone()]),
                ),
                (
                    "bip30-spend-and-repeat-in-one-block",
                    202,
                    mine(parent, 202, vec![coinbase(202), repeat_child, repeat_spend]),
                ),
            ];
            Fixture { blocks, variants }
        }
    }
}
