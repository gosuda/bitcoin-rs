use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin_rs_consensus::compute_merkle_root;
use bitcoin_rs_consensus::primitives::{
    Amount, Block, BlockHash, Network, OutPoint, Tx, TxIn, TxOut, consensus_bytes, deserialize,
    hex::{hex_decode, hex_encode},
};
use bitcoin_rs_consensus::verify_block::BIP360_P2MR_PROFILE_NAME;
use serde::Deserialize;
use sonic_rs::{JsonValueTrait as _, Value, json};
use tempfile::tempdir;
use thiserror::Error;

const BASE: &str = "385901ccbd69dff6bbd00065d01fb8a9e464dede7cfe0372443884f9b1dcf6b9";
const COMMITMENT: &str = "17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a";
const BLOCKS: &str = include_str!("../../../testdata/storage/fixtures/core-v2/blocks200.json");
const VECTORS: &str = include_str!("../../../testdata/exposure-census/bip362-v0.8.1.json");
const P2PK_ARCHIVE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../p2pk-scan/examples/regtest-p2pk.blocks.hex"
);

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
fn refuses_the_experimental_bip360_p2mr_rule_profile() -> Result<(), TestError> {
    let dir = tempdir()?;
    for profile in [BIP360_P2MR_PROFILE_NAME, "unknown"] {
        refused(
            command("200", BASE)
                .args(["--rule-profile", profile])
                .arg("--snapshot")
                .arg(core())
                .args(["--snapshot-format", "core-v2"])
                .arg("--scratch-dir")
                .arg(dir.path())
                .output()?,
        );
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
    }
    let accepted = report(
        command("200", BASE)
            .args(["--rule-profile", "bitcoin"])
            .arg("--snapshot")
            .arg(core())
            .args(["--snapshot-format", "core-v2"])
            .arg("--scratch-dir")
            .arg(dir.path())
            .output()?,
    )?;
    assert_eq!(accepted["total"]["outputs"], 200);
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

fn p2pk_command() -> Command {
    let mut c = command(
        "102",
        "a664ce7bb0891215bd89e99ac227001fb4c27c534420aeb9f3739e5c8324198a",
    );
    c.args(["--blocks", P2PK_ARCHIVE]);
    c
}

fn p2pk_tip() -> Result<Block, TestError> {
    let blocks = fs::read_to_string(P2PK_ARCHIVE)?;
    let tip = blocks
        .lines()
        .next_back()
        .ok_or(TestError::MissingTemplate(102))?;
    Ok(deserialize(&hex_decode(tip)?)?)
}

fn pending_package(tip: &Block) -> (Tx, Tx) {
    let mut parent = tip.txs[1].clone();
    let funding = parent.inputs[0].previous_output.txid;
    let spend = |vout| TxIn {
        previous_output: OutPoint::new(funding, vout),
        ..TxIn::default()
    };
    parent.inputs = [0, 3, 4, 5, 6, 7].into_iter().map(spend).collect();
    let mut child = tip.txs[2].clone();
    child.inputs[0].previous_output = OutPoint::new(parent.txid(), 0);
    child.inputs.push(spend(1));
    (parent, child)
}

fn record(tx: &Tx) -> String {
    format!("{} {}", tx.txid(), hex_encode(&consensus_bytes(tx)))
}

fn observe(path: &Path, age: &str) -> std::io::Result<Output> {
    p2pk_command()
        .args(["--dormant-blocks", age, "--mempool"])
        .arg(path)
        .output()
}

#[test]
fn same_block_spends_and_invalid_structural_keys_use_live_outputs() -> Result<(), TestError> {
    let result = report(p2pk_command().output()?)?;
    assert_eq!(result["total"]["outputs"], 110);
    assert_eq!(
        result["by_level"]["UNDETERMINED"],
        json!({"outputs": 2, "sats": 1500+9000})
    );
    Ok(())
}

#[test]
fn dormant_p2pk_uses_spend_height_without_changing_the_census() -> Result<(), TestError> {
    let dir = tempdir()?;
    let path = dir.path().join("mempool");
    let (parent, child) = pending_package(&p2pk_tip()?);
    let (parent, child) = (record(&parent), record(&child));
    let ordered = format!("{parent}\n{child}\n");
    let reversed = format!("{child}\n{parent}\n");
    let mut confirmed = report(p2pk_command().output()?)?;
    assert!(confirmed.get("dormant_p2pk").is_none());
    for (age, text, tip_count, tip_sats, pending_count, pending_sats) in [
        (1, "", 1, 7_000, 0, 0),
        (1, ordered.as_str(), 1, 7_000, 2, 11_000),
        (1, reversed.as_str(), 1, 7_000, 2, 11_000),
        (2, reversed.as_str(), 0, 0, 2, 11_000),
        (3, ordered.as_str(), 0, 0, 0, 0),
        (u32::MAX, ordered.as_str(), 0, 0, 0, 0),
    ] {
        fs::write(&path, text)?;
        confirmed["dormant_p2pk"] = json!({
            "min_blocks": age,
            "tip": {"outputs": tip_count, "sats": tip_sats},
            "mempool": {"outputs": pending_count, "sats": pending_sats}
        });
        assert_eq!(report(observe(&path, &age.to_string())?)?, confirmed);
    }
    Ok(())
}

fn coinbase_successor(mut block: Block, height: u32) -> Block {
    block.header.prev_blockhash = block.block_hash();
    block.txs.truncate(1);
    block.txs[0].inputs[0].script_sig = height.to_le_bytes().to_vec().into();
    block.header.merkle_root = block.txs[0].txid().0;
    block
}

#[test]
fn replay_rejects_duplicate_txids_and_spends_at_and_before_the_tip() -> Result<(), TestError> {
    let dir = tempdir()?;
    let path = dir.path().join("blocks.hex");
    let pool = dir.path().join("mempool");
    fs::write(&pool, "")?;
    let replay = |height: &str, block: &Block| {
        let mut cmd = command(height, &block.block_hash().to_string());
        cmd.arg("--blocks").arg(&path);
        cmd
    };
    let dormant = |mut cmd: Command| {
        cmd.args(["--dormant-blocks", "1", "--mempool"])
            .arg(&pool)
            .output()
    };

    let archive = fs::read_to_string(P2PK_ARCHIVE)?;
    let (history, raw) = archive
        .trim_end()
        .rsplit_once('\n')
        .ok_or(TestError::MissingTemplate(102))?;
    let tip: Block = deserialize(&hex_decode(raw)?)?;
    let mut sibling = tip.txs[2].clone();
    sibling.outputs[0].value = Amount::from_sat(1);
    let mut distinct = sibling.clone();
    distinct.inputs[0].previous_output.vout = 1;
    let mut external = sibling.clone();
    external.inputs[0].previous_output = tip.txs[1].inputs[0].previous_output;
    for (extra, valid) in [
        (distinct, true),
        (sibling, false),
        (external, false),
        (tip.txs[0].clone(), false),
    ] {
        let mut block = tip.clone();
        block.txs.push(extra);
        let mut leaves = block.txs.iter().map(|tx| *tx.txid().as_bytes()).collect();
        let root = compute_merkle_root(&mut leaves).ok_or(TestError::MissingTemplate(102))?;
        block.header.merkle_root = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&root);
        let mut file = File::create(&path)?;
        writeln!(file, "{history}\n{}", hex_encode(&consensus_bytes(&block)))?;
        let mut anchored = replay("102", &block);
        let ordinary = anchored.output()?;
        let observed = dormant(anchored)?;
        let next = coinbase_successor(block, 103);
        writeln!(file, "{}", hex_encode(&consensus_bytes(&next)))?;
        let historical = dormant(replay("103", &next))?;
        if valid {
            assert_eq!(report(ordinary)?["total"]["outputs"], 110);
            assert_eq!(report(observed)?["total"]["outputs"], 110);
            assert_eq!(report(historical)?["total"]["outputs"], 111);
        } else {
            refused(ordinary);
            refused(observed);
            refused(historical);
        }
    }
    Ok(())
}

#[test]
fn dormant_tip_does_not_accumulate_spends_from_earlier_blocks() -> Result<(), TestError> {
    let dir = tempdir()?;
    let path = dir.path().join("blocks.hex");
    let pool = dir.path().join("mempool");
    fs::write(&pool, "")?;
    let next = coinbase_successor(p2pk_tip()?, 103);
    fs::copy(P2PK_ARCHIVE, &path)?;
    writeln!(
        File::options().append(true).open(&path)?,
        "{}",
        hex_encode(&consensus_bytes(&next))
    )?;
    let result = report(
        command("103", &next.block_hash().to_string())
            .arg("--blocks")
            .arg(path)
            .args(["--dormant-blocks", "1", "--mempool"])
            .arg(pool)
            .output()?,
    )?;
    assert_eq!(result["dormant_p2pk"]["tip"], json!({"outputs":0,"sats":0}));
    Ok(())
}

#[test]
fn dormant_p2pk_requires_replay_a_positive_age_and_a_mempool_file() -> Result<(), TestError> {
    let dir = tempdir()?;
    let path = dir.path().join("mempool");
    fs::write(&path, "")?;
    refused(p2pk_command().args(["--dormant-blocks", "1"]).output()?);
    refused(p2pk_command().arg("--mempool").arg(&path).output()?);
    for age in ["0", "4294967296"] {
        refused(observe(&path, age)?);
    }
    refused(
        command("200", BASE)
            .arg("--snapshot")
            .arg(core())
            .args(["--snapshot-format", "core-v2"])
            .args(["--dormant-blocks", "1", "--mempool"])
            .arg(path)
            .output()?,
    );
    Ok(())
}

#[test]
fn malformed_or_conflicting_mempool_spends_never_emit_a_partial_census() -> Result<(), TestError> {
    let dir = tempdir()?;
    let path = dir.path().join("mempool");
    let tip = p2pk_tip()?;
    let (parent, child) = pending_package(&tip);
    let valid = record(&parent);
    let mut conflict = parent.clone();
    conflict.inputs.truncate(1);
    conflict.outputs.truncate(1);
    let mut duplicate = conflict.clone();
    duplicate.inputs.push(duplicate.inputs[0].clone());
    let mut spent = conflict.clone();
    spent.inputs[0].previous_output.vout = 2;
    let mut bad_index = child.clone();
    bad_index.inputs[0].previous_output.vout = 2;
    let mut sibling = child.clone();
    sibling.inputs.truncate(1);
    for text in [
        format!("{BASE} {}\n", hex_encode(&consensus_bytes(&parent))),
        format!("{valid}\n{BASE} zz\n"),
        format!("{valid}00\n"),
        format!("{valid} extra\n"),
        format!("{valid}\n{valid}\n"),
        format!("{valid}\n{}\n", record(&conflict)),
        format!("{valid}\n{}\n{}\n", record(&child), record(&sibling)),
        format!("{}\n{valid}\n", record(&bad_index)),
        format!("{}\n", record(&duplicate)),
        format!("{}\n", record(&spent)),
        format!("{}\n", record(&child)),
        format!("{}\n", record(&tip.txs[0])),
    ] {
        fs::write(&path, text)?;
        refused(observe(&path, "1")?);
    }
    Ok(())
}

#[test]
fn mempool_caps_apply_to_distinct_transactions_and_total_text_bytes() -> Result<(), TestError> {
    let dir = tempdir()?;
    let path = dir.path().join("mempool");
    let tip = p2pk_tip()?;
    for padding in [0, 1_600] {
        let (mut tx, _) = pending_package(&tip);
        tx.inputs.truncate(1);
        tx.outputs.truncate(1);
        tx.inputs[0].script_sig = vec![0; padding].into();
        let count = 10_000.min(32 * 1024 * 1024 / (record(&tx).len() + 1));
        let mut file = BufWriter::new(File::create(&path)?);
        for _ in 0..count {
            let id = tx.txid();
            writeln!(file, "{id} {}", hex_encode(&consensus_bytes(&tx)))?;
            tx.inputs[0].previous_output = OutPoint::new(id, 0);
        }
        file.flush()?;
        let accepted = report(observe(&path, "1")?)?;
        assert_eq!(
            accepted["dormant_p2pk"]["mempool"],
            json!({"outputs":1,"sats":5000})
        );
        writeln!(file, "{}", record(&tx))?;
        file.flush()?;
        refused(observe(&path, "1")?);
    }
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
    assert_eq!(
        full["draft_revision"],
        "368072350c18c441693c096ec2b9e94089262413"
    );
    assert_eq!(
        full["reference_vectors_revision"],
        "735bb6fc7022ef3f644e7b27fe92083ddb5e60b7"
    );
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
