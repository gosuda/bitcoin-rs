use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin_rs_consensus::primitives::{
    Amount, Block, BlockHash, Network, TxOut, consensus_bytes, deserialize,
    hex::{hex_decode, hex_encode},
};
use serde::Deserialize;
use sonic_rs::{Value, json};
use tempfile::tempdir;
use thiserror::Error;

const BASE: &str = "385901ccbd69dff6bbd00065d01fb8a9e464dede7cfe0372443884f9b1dcf6b9";
const COMMITMENT: &str = "17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a";
const BLOCKS: &str = include_str!("../../../testdata/storage/fixtures/core-v2/blocks200.json");
const VECTORS: &str = include_str!("../../../testdata/exposure-census/bip362-v0.8.0.json");

#[derive(Debug, Error)]
enum TestError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] sonic_rs::Error),
    #[error(transparent)]
    Decode(#[from] bitcoin_rs_consensus::primitives::DecodeError),
    #[error(transparent)]
    Hex(#[from] bitcoin_rs_consensus::primitives::hex::HexError),
    #[error(transparent)]
    Hash(#[from] bitcoin_rs_consensus::primitives::HashError),
    #[error(transparent)]
    Snapshot(#[from] bitcoin_rs_storage::utxo::core_snapshot::SnapshotError),
    #[error(transparent)]
    Utxo(#[from] bitcoin_rs_storage::utxo::UtxoError),
    #[error("pinned vector {0} is missing")]
    MissingVector(&'static str),
    #[error("pinned vector {0} states no expected_p2mr_pre_activation")]
    MissingPreActivationFlag(&'static str),
    #[error("no block template for script {0}")]
    MissingTemplate(usize),
}

#[derive(Deserialize)]
struct Vectors {
    script_vectors: Vec<ScriptVector>,
}

#[derive(Deserialize)]
struct ScriptVector {
    id: String,
    script_pubkey: String,
    evidence: Evidence,
    expected: String,
    expected_p2mr_pre_activation: Option<bool>,
}

#[derive(Deserialize)]
struct Evidence {
    complete: bool,
    bip360_active: bool,
}

fn command(height: &str, hash: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_exposure-census"));
    c.args([
        "--network",
        "regtest",
        "--height",
        height,
        "--block-hash",
        hash,
    ]);
    c
}
fn core() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/storage/fixtures/core-v2/core200.dat")
}
fn report(out: Output) -> Result<Value, TestError> {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(sonic_rs::from_slice(&out.stdout)?)
}
fn refused(out: Output) {
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}
fn archive(file: &mut File, blocks: &[String]) -> std::io::Result<()> {
    writeln!(
        file,
        "{}",
        hex_encode(&consensus_bytes(&Network::Regtest.genesis_block()))
    )?;
    for block in blocks {
        writeln!(file, "{block}")?;
    }
    Ok(())
}
#[test]
fn refuses_an_empty_archive_and_wrong_snapshot_anchor() -> Result<(), TestError> {
    refused(
        command("0", &Network::Regtest.genesis_block_hash().to_string())
            .args(["--blocks", "-"])
            .output()?,
    );
    refused(
        command("199", BASE)
            .arg("--snapshot")
            .arg(core())
            .args(["--snapshot-format", "core-v2"])
            .output()?,
    );
    Ok(())
}

#[test]
fn anchored_header_rejects_replaced_transaction_bytes() -> Result<(), TestError> {
    let network = Network::Regtest;
    let mut block = network.genesis_block();
    block.txs[0].outputs[0].value = Amount::from_sat(1);
    let dir = tempdir()?;
    let path = dir.path().join("corrupt.hex");
    fs::write(&path, hex_encode(&consensus_bytes(&block)))?;
    refused(
        command("0", &network.genesis_block_hash().to_string())
            .arg("--blocks")
            .arg(path)
            .output()?,
    );
    Ok(())
}

#[test]
fn same_block_spends_and_invalid_structural_keys_use_live_outputs() -> Result<(), TestError> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../p2pk-scan/examples/regtest-p2pk.blocks.hex");
    let result = report(
        command(
            "102",
            "a664ce7bb0891215bd89e99ac227001fb4c27c534420aeb9f3739e5c8324198a",
        )
        .arg("--blocks")
        .arg(path)
        .output()?,
    )?;
    assert_eq!(result["total"]["outputs"], 110);
    assert_eq!(
        result["by_level"]["UNDETERMINED"],
        json!({"outputs": 2, "sats": 1500+9000})
    );
    Ok(())
}
#[test]
fn reconciles_every_coin_in_the_core_regtest_snapshot() -> Result<(), TestError> {
    let dir = tempdir()?;
    let path = dir.path().join("blocks.hex");
    let blocks: Vec<String> = sonic_rs::from_str(BLOCKS)?;
    archive(&mut File::create(&path)?, &blocks)?;
    let run = || {
        command("200", BASE)
            .arg("--blocks")
            .arg(&path)
            .arg("--snapshot")
            .arg(core())
            .args(["--snapshot-format", "core-v2"])
            .arg("--scratch-dir")
            .arg(dir.path())
            .output()
    };
    let first = run()?;
    assert_eq!(first.stdout, run()?.stdout);
    let full = report(first)?;
    let expected = json!({"outputs":200, "sats":872500000000_u64});
    assert_eq!(full["schema_version"], "bip362-census.v1");
    assert_eq!(full["total"], expected);
    assert_eq!(full["snapshot"]["hash_serialized_3"], COMMITMENT);
    assert_eq!(full["hash_serialized_3"], COMMITMENT);
    assert_eq!(full["by_level"]["EXPOSED_ON_SPEND"], expected);
    assert_eq!(full["history_complete"], true);
    let partial = report(
        command("200", BASE)
            .arg("--snapshot")
            .arg(core())
            .args(["--snapshot-format", "core-v2"])
            .output()?,
    )?;
    assert_eq!(partial["total"], expected);
    assert_eq!(partial["history_complete"], false);
    assert_eq!(partial["by_level"]["UNDETERMINED"], expected);
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    let genesis = Network::Regtest.genesis_block_hash().to_string();
    refused(command("0", &genesis).arg("--blocks").arg(&path).output()?);
    refused(
        command("200", &genesis)
            .arg("--blocks")
            .arg(&path)
            .output()?,
    );
    Ok(())
}
#[test]
fn native_snapshot_uses_the_independent_state_commitment() -> Result<(), TestError> {
    use bitcoin_rs_storage::utxo::{
        core_snapshot::{SnapshotLimits, read_verified},
        snapshot::write_snapshot_observed,
    };
    let core = read_verified(
        &mut File::open(core())?,
        Network::Regtest,
        SnapshotLimits::default(),
    )?;
    let (set, _) = core.into_state().into_parts();
    let dir = tempdir()?;
    let path = dir.path().join("utxo.v4");
    let hash = bitcoin_rs_consensus::primitives::Hash256::from_str_be(BASE)?;
    write_snapshot_observed(&set, &hash, 200, &mut File::create(&path)?, ())?;
    let run = |commitment: &str| {
        command("200", BASE)
            .arg("--snapshot")
            .arg(&path)
            .args(["--utxo-hash", commitment])
            .output()
    };
    let good = report(run(COMMITMENT)?)?;
    assert_eq!(good["snapshot"]["hash_serialized_3"], COMMITMENT);
    assert_eq!(good["by_level"]["UNDETERMINED"]["outputs"], 200);
    refused(run(BASE)?);
    Ok(())
}

fn chain(scripts: impl IntoIterator<Item = String>) -> Result<(Vec<String>, BlockHash), TestError> {
    let templates: Vec<String> = sonic_rs::from_str(BLOCKS)?;
    let mut blocks = Vec::new();
    let mut parent = BlockHash::from(Network::Regtest.genesis_block_hash());
    for (index, script) in scripts.into_iter().enumerate() {
        let template = templates
            .get(index)
            .ok_or(TestError::MissingTemplate(index))?;
        let mut block: Block = deserialize(&hex_decode(template)?)?;
        block.txs[0].outputs = vec![TxOut {
            value: Amount::from_sat(12_345),
            script_pubkey: hex_decode(&script)?.into(),
        }];
        block.header.prev_blockhash = parent;
        block.header.merkle_root = block.txs[0].txid().0;
        parent = block.block_hash();
        blocks.push(hex_encode(&consensus_bytes(&block)));
    }
    Ok((blocks, parent))
}

fn census(scripts: impl IntoIterator<Item = String>) -> Result<Value, TestError> {
    let (blocks, tip) = chain(scripts)?;
    let dir = tempdir()?;
    let path = dir.path().join("blocks.hex");
    archive(&mut File::create(&path)?, &blocks)?;
    report(
        command(&blocks.len().to_string(), &tip.to_string())
            .arg("--blocks")
            .arg(&path)
            .output()?,
    )
}

#[test]
fn disclosure_before_funding_is_counted_once() -> Result<(), TestError> {
    let key_push = "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let r = census([
        format!("6a{key_push}{key_push}"),
        "0014751e76e8199196d454941c45d1b3a323f1433bd6".to_owned(),
    ])?;
    assert_eq!(r["total"], json!({"outputs":1,"sats":12345}));
    assert_eq!(r["rows"][0]["level"], "EXPOSED_AT_REST");
    assert_eq!(r["rows"][0]["source"], "historical");
    assert_eq!(r["rows"][0]["output_type"], "p2wpkh");
    Ok(())
}

#[test]
fn unspent_p2mr_output_takes_its_pinned_level_and_pre_activation_flag() -> Result<(), TestError> {
    let vectors: Vectors = sonic_rs::from_str(VECTORS)?;
    let vector = vectors
        .script_vectors
        .into_iter()
        .find(|vector| vector.id == "S11")
        .ok_or(TestError::MissingVector("S11"))?;
    let pre_activation = vector
        .expected_p2mr_pre_activation
        .ok_or(TestError::MissingPreActivationFlag("S11"))?;
    assert_eq!(
        (vector.evidence.complete, vector.evidence.bip360_active),
        (true, false),
        "S11 must describe a complete run before BIP 360 activation"
    );
    let r = census([vector.script_pubkey])?;
    assert_eq!(r["total"], json!({"outputs":1,"sats":12345}));
    assert_eq!(r["rows"][0]["output_type"], "p2mr");
    assert_eq!(r["rows"][0]["level"], vector.expected.as_str());
    assert_eq!(r["rows"][0]["p2mr_pre_activation"], pre_activation);
    Ok(())
}
