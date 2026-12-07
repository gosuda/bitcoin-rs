use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use bitcoin::hashes::{Hash as _, sha256};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxOut, Witness};
use bitcoin_rs_e2e::helpers::{
    coinbase_at, funding_output, mine_bare_blocks, op_true_script, p2sh_true_script, raw_spend_to,
    tx_hex,
};
use bitcoin_rs_e2e::node::{bitcoin_rs_binary, bitcoin_rs_storage_convert_binary};
use bitcoin_rs_e2e::{Error, Kind, ProcessNode, Result, SpawnOptions, ValueExt};
use bitcoin_rs_storage::{ColumnFamily, KvStore, RocksDbStore};
use sonic_rs::{JsonValueTrait as _, Value, json};
use tempfile::TempDir;

const ANCHOR: u64 = 200;
const BARE_BLOCKS: u32 = 150;
const REGTEST_MAGIC: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];

fn p2wsh_true_script() -> ScriptBuf {
    ScriptBuf::new_p2wsh(&op_true_script().wscript_hash())
}

fn sink_script() -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([2; 20]))
}

fn spend(inputs: &[(OutPoint, TxOut)], outputs: &[(ScriptBuf, u64)]) -> Transaction {
    let first = &inputs[0];
    let mut tx = raw_spend_to(first.0, &first.1, 0, Sequence::MAX, &sink_script());
    tx.input.clear();
    for (outpoint, prevout) in inputs {
        let mut input =
            raw_spend_to(*outpoint, prevout, 0, Sequence::MAX, &sink_script()).input[0].clone();
        if prevout.script_pubkey == p2sh_true_script() {
            input.script_sig = ScriptBuf::from_bytes(vec![0x01, 0x51]);
        } else if prevout.script_pubkey == p2wsh_true_script() {
            input.witness = Witness::from_slice(&[op_true_script().as_bytes()]);
        }
        tx.input.push(input);
    }
    tx.output = outputs
        .iter()
        .map(|(script, value)| TxOut {
            value: Amount::from_sat(*value),
            script_pubkey: script.clone(),
        })
        .collect();
    tx
}

fn outpoint(tx: &Transaction, vout: u32) -> (OutPoint, TxOut) {
    (
        OutPoint::new(tx.compute_txid(), vout),
        tx.output[usize::try_from(vout).unwrap_or(0)].clone(),
    )
}

fn mine_spending_blocks(node: &mut ProcessNode, first_coinbase: u64, blocks: u64) -> Result<()> {
    let mut carried: Option<(OutPoint, TxOut)> = None;
    for offset in 0..blocks {
        let funding = funding_output(&coinbase_at(node, first_coinbase + offset)?)?;
        let value = funding.1.value.to_sat();
        let split = spend(
            &[funding],
            &[
                (p2wsh_true_script(), value / 4),
                (p2sh_true_script(), value / 4),
                (sink_script(), value / 2 - 1_000),
            ],
        );
        let mut txs = vec![split.clone()];
        if let Some(previous) = carried.take() {
            let value = previous.1.value.to_sat();
            let witness_spend = spend(
                &[previous, outpoint(&split, 1)],
                &[
                    (p2wsh_true_script(), value - 2_000),
                    (sink_script(), split.output[1].value.to_sat()),
                ],
            );
            txs.push(witness_spend.clone());
            carried = Some(outpoint(&witness_spend, 0));
        } else {
            carried = Some(outpoint(&split, 0));
        }
        let hexes: Vec<String> = txs.iter().map(tx_hex).collect();
        let descriptor = format!("raw({:x})", p2sh_true_script());
        node.rpc("generateblock", &json!([descriptor, hexes]))?;
    }
    Ok(())
}

fn path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::Assertion(format!("non-utf8 path {}", path.display())))
}

fn run_convert(args: &[&str]) -> Result<Output> {
    Ok(Command::new(bitcoin_rs_storage_convert_binary()?)
        .args(args)
        .output()?)
}

fn report(output: &Output) -> Result<Value> {
    sonic_rs::from_slice(&output.stdout).map_err(|error| {
        Error::Assertion(format!(
            "tool output is not JSON ({error}): {} / {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    })
}

fn succeeded(output: &Output) -> Result<Value> {
    if !output.status.success() {
        return Err(Error::Assertion(format!(
            "storage-convert failed: {} / {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    report(output)
}

fn refused(output: &Output) -> Result<Value> {
    if output.status.success() {
        return Err(Error::Assertion(
            "storage-convert accepted a refused input".into(),
        ));
    }
    report(output)
}

/// A Core chain of `ANCHOR` blocks with P2SH and P2WSH spends, its blocks in
/// one Core-framed file, and the SwiftSync artifacts of that chain.
struct Fixture {
    core: ProcessNode,
    work: TempDir,
    blocks: PathBuf,
    artifacts: PathBuf,
    digest: String,
}

impl Fixture {
    fn build() -> Result<Self> {
        let mut core = ProcessNode::spawn(Kind::Core)?;
        mine_bare_blocks(&mut core, BARE_BLOCKS)?;
        mine_spending_blocks(&mut core, 1, ANCHOR - u64::from(BARE_BLOCKS))?;
        let work = TempDir::new()?;
        let blocks = work.path().join("blocks.dat");
        let mut framed = Vec::new();
        for height in 0..=ANCHOR {
            let hash = core.rpc("getblockhash", &json!([height]))?;
            let raw = core.rpc("getblock", &json!([hash, 0]))?;
            let bytes = hex_decode(raw.as_str().unwrap_or_default())?;
            framed.extend_from_slice(&REGTEST_MAGIC);
            framed.extend_from_slice(
                &u32::try_from(bytes.len())
                    .map_err(|error| Error::Assertion(error.to_string()))?
                    .to_le_bytes(),
            );
            framed.extend_from_slice(&bytes);
        }
        fs::write(&blocks, framed)?;
        let tip = core.rpc("getblockhash", &json!([ANCHOR]))?;
        let artifacts = work.path().join("artifacts");
        let height = ANCHOR.to_string();
        let exported = succeeded(&run_convert(&[
            "swiftsync-export",
            "--network",
            "regtest",
            "--blocks",
            path_str(&blocks)?,
            "--tip",
            tip.as_str().unwrap_or_default(),
            "--height",
            &height,
            "--chunk-blocks",
            "50",
            "--out",
            path_str(&artifacts)?,
        ])?)?;
        let digest = sha256::Hash::hash(&fs::read(artifacts.join("manifest.bin"))?).to_string();
        assert_eq!(exported.str_field("manifest_sha256")?, digest);
        Ok(Self {
            core,
            work,
            blocks,
            artifacts,
            digest,
        })
    }

    fn import_args(&self, to: &Path) -> Result<Vec<String>> {
        Ok([
            "swiftsync-import",
            "--network",
            "regtest",
            "--manifest",
            path_str(&self.artifacts.join("manifest.bin"))?,
            "--chunks",
            path_str(&self.artifacts)?,
            "--blocks",
            path_str(&self.blocks)?,
            "--to",
            path_str(to)?,
            "--trust-manifest-sha256",
            &self.digest,
        ]
        .map(str::to_owned)
        .to_vec())
    }

    fn import(&self, to: &Path) -> Result<Output> {
        let args = self.import_args(to)?;
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_convert(&refs)
    }

    fn chunk(&self, index: usize) -> PathBuf {
        self.artifacts.join(format!("chunk-{index:05}.bin"))
    }
}

fn hex_decode(text: &str) -> Result<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| Error::Assertion(format!("bad hex at {at}")))
        })
        .collect()
}

fn utxo_info(node: &mut ProcessNode) -> Result<Value> {
    let info = node.rpc("gettxoutsetinfo", &json!(["muhash"]))?;
    let hashed = node.rpc("gettxoutsetinfo", &json!(["hash_serialized_3"]))?;
    Ok(json!({
        "height": info["height"],
        "bestblock": info["bestblock"],
        "txouts": info["txouts"],
        "muhash": info["muhash"],
        "hash_serialized_3": hashed["hash_serialized_3"],
        "total_amount": info["total_amount"],
    }))
}

fn spawn_at(datadir: TempDir, args: &[&str]) -> Result<ProcessNode> {
    ProcessNode::spawn_in_datadir(
        Kind::BitcoinRs,
        &SpawnOptions {
            extra_args: args,
            timeout: Some(Duration::from_secs(180)),
            ..SpawnOptions::default()
        },
        datadir,
    )
}

fn rows(datadir: &Path, family: ColumnFamily) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let store = RocksDbStore::open(datadir.join("chainstate"))
        .map_err(|error| Error::Assertion(error.to_string()))?;
    store
        .iter_prefix(family, &[])
        .map_err(|error| Error::Assertion(error.to_string()))?
        .map(|row| {
            row.map(|(key, value)| (key.to_vec(), value.to_vec()))
                .map_err(|error| Error::Assertion(error.to_string()))
        })
        .collect()
}

fn attestation_level(datadir: &Path) -> Result<u8> {
    let store = RocksDbStore::open(datadir.join("chainstate"))
        .map_err(|error| Error::Assertion(error.to_string()))?;
    let row = store
        .get(
            ColumnFamily::UtxoMeta,
            bitcoin_rs_storage::SCRIPT_ATTESTATION_KEY,
        )
        .map_err(|error| Error::Assertion(error.to_string()))?
        .ok_or_else(|| Error::Assertion("no attestation row".into()))?;
    row.get(8)
        .copied()
        .ok_or_else(|| Error::Assertion("short attestation row".into()))
}

fn wait_tip(node: &mut ProcessNode, tip: &Value) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(120);
    while node.rpc("getbestblockhash", &json!([]))? != *tip {
        if Instant::now() > deadline {
            return Err(Error::Assertion(format!("node did not reach {tip}")));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

fn staging_dirs(parent: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().contains(".staging-") {
            found.push(entry.path());
        }
    }
    Ok(found)
}

// RCV-20, RCV-21
#[test]
fn swiftsync_import_equals_an_ordinary_node_and_catches_up_from_core() -> Result<()> {
    let mut fixture = Fixture::build()?;
    let b_dir = TempDir::new()?;
    let imported = succeeded(&fixture.import(&b_dir.path().join("node"))?)?;
    assert_eq!(imported.str_field("trust_source")?, "operator");
    assert_eq!(imported.str_field("attestation")?, "full");
    assert_eq!(attestation_level(&b_dir.path().join("node"))?, 2);

    let connect = format!("--connect=127.0.0.1:{}", fixture.core.p2p_addr.port());
    let mut a = ProcessNode::spawn_with(
        Kind::BitcoinRs,
        &SpawnOptions {
            extra_args: &[connect.as_str()],
            timeout: Some(Duration::from_secs(180)),
            ..SpawnOptions::default()
        },
    )?;
    a.wait_block_count(ANCHOR, Duration::from_secs(120))?;
    let a_dir = a.stop_keep_datadir()?;
    for family in [ColumnFamily::UndoData, ColumnFamily::Coins] {
        assert_eq!(
            rows(&b_dir.path().join("node"), family)?,
            rows(&a_dir.path().join("node"), family)?,
            "{family:?} rows of the import equal those of a node that synced from Core"
        );
    }

    let mut b = spawn_at(b_dir, &[])?;
    assert_eq!(utxo_info(&mut b)?, utxo_info(&mut fixture.core)?);
    let b_dir = b.stop_keep_datadir()?;

    mine_spending_blocks(&mut fixture.core, ANCHOR - u64::from(BARE_BLOCKS) + 1, 10)?;
    let mut b = spawn_at(b_dir, &[connect.as_str()])?;
    b.wait_block_count(ANCHOR + 10, Duration::from_secs(120))?;
    assert_eq!(utxo_info(&mut b)?, utxo_info(&mut fixture.core)?);

    let fork_point = fixture.core.rpc("getblockhash", &json!([ANCHOR - 1]))?;
    fixture.core.rpc("invalidateblock", &json!([fork_point]))?;
    mine_bare_blocks(&mut fixture.core, 13)?;
    let core_tip = fixture.core.rpc("getbestblockhash", &json!([]))?;
    wait_tip(&mut b, &core_tip)?;
    assert_eq!(utxo_info(&mut b)?, utxo_info(&mut fixture.core)?);

    let b_dir = b.stop_keep_datadir()?;
    let mut b = spawn_at(b_dir, &[connect.as_str()])?;
    assert_eq!(utxo_info(&mut b)?, utxo_info(&mut fixture.core)?);
    b.stop()?;
    drop(fixture.work);
    fixture.core.stop()
}

// RCV-20
#[test]
fn swiftsync_import_names_every_edited_chunk_and_writes_nothing() -> Result<()> {
    let fixture = Fixture::build()?;
    let parent = TempDir::new()?;
    let to = parent.path().join("node");
    let pristine: Vec<Vec<u8>> = [1, 3]
        .into_iter()
        .map(|index| fs::read(fixture.chunk(index)))
        .collect::<std::io::Result<_>>()?;
    for index in [1, 3] {
        let mut bytes = fs::read(fixture.chunk(index))?;
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(fixture.chunk(index), bytes)?;
    }
    let refusal = refused(&fixture.import(&to)?)?;
    assert_eq!(refusal.str_field("error")?, "swiftsync_chunks");
    assert!(
        refusal.str_field("message")?.contains("[1, 3]"),
        "the refusal names chunks 1 and 3: {refusal}"
    );
    assert!(!to.exists());
    assert!(staging_dirs(parent.path())?.is_empty());

    fs::write(fixture.chunk(1), &pristine[0])?;
    let refusal = refused(&fixture.import(&to)?)?;
    assert!(refusal.str_field("message")?.contains("[3]"), "{refusal}");
    fs::write(fixture.chunk(3), &pristine[1])?;
    succeeded(&fixture.import(&to)?)?;

    let other = parent.path().join("other");
    let mut args = fixture.import_args(&other)?;
    let digest = args.len() - 1;
    args[digest] = "00".repeat(32);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let refusal = refused(&run_convert(&refs)?)?;
    assert_eq!(refusal.str_field("error")?, "manifest_digest_mismatch");
    assert!(!other.exists());
    fixture.core.stop()
}

// RCV-21
#[test]
fn a_killed_swiftsync_import_leaves_no_datadir_that_startup_accepts() -> Result<()> {
    let fixture = Fixture::build()?;
    let parent = TempDir::new()?;
    let to = parent.path().join("node");
    let args = fixture.import_args(&to)?;
    let mut child = Command::new(bitcoin_rs_storage_convert_binary()?)
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let staging = loop {
        if let Some(staging) = staging_dirs(parent.path())?
            .into_iter()
            .find(|staging| staging.join("chainstate").exists())
        {
            break staging;
        }
        if Instant::now() > deadline || child.try_wait()?.is_some() {
            return Err(Error::Assertion(
                "the import ended before its assembly opened the staging chainstate".into(),
            ));
        }
    };
    child.kill()?;
    child.wait()?;
    assert!(
        !to.exists(),
        "the kill landed after the publish rename; nothing tested"
    );
    assert!(!staging.join("CURRENT_SCHEMA").exists());
    let mut started = Command::new(bitcoin_rs_binary()?)
        .args(["--network", "regtest", "--data-dir", path_str(&staging)?])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = started.try_wait()? {
            break Some(status);
        }
        if Instant::now() > deadline {
            started.kill()?;
            started.wait()?;
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(
        status.is_some_and(|status| !status.success()),
        "startup refuses the staging directory: {status:?}"
    );
    succeeded(&fixture.import(&to)?)?;
    assert_eq!(attestation_level(&to)?, 2);
    fixture.core.stop()
}
