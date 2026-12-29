use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use bitcoin::hashes::{Hash as _, sha256};
use bitcoin_rs_e2e::helpers::mine_bare_blocks;
use bitcoin_rs_e2e::node::{bitcoin_rs_binary, bitcoin_rs_storage_convert_binary};
use bitcoin_rs_e2e::{Error, Kind, ProcessNode, Result, SpawnOptions, ValueExt};
use bitcoin_rs_storage::{ColumnFamily, KvStore, RocksDbStore};
use sonic_rs::{JsonValueTrait as _, Value, json};
use tempfile::TempDir;

use super::snapshot_bootstrap::{
    attestation_level, leftover_staging, mine_spending_blocks, path_str, refused, report,
    run_convert, spawn_at, succeeded, utxo_info,
};

const ANCHOR: u64 = 200;
const BARE_BLOCKS: u32 = 150;
const REGTEST_MAGIC: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];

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

// RCV-20, RCV-21
#[test]
fn swiftsync_import_equals_an_ordinary_node_and_catches_up_from_core() -> Result<()> {
    bitcoin_rs_binary()?;
    bitcoin_rs_storage_convert_binary()?;
    let mut fixture = Fixture::build()?;
    let b_dir = TempDir::new()?;
    let imported = succeeded(&fixture.import(&b_dir.path().join("node"))?)?;
    assert_eq!(imported.str_field("trust_source")?, "operator");
    assert_eq!(imported.str_field("attestation")?, "full");
    assert_eq!(imported.u64_field("anchor_height")?, ANCHOR);
    assert_eq!(attestation_level(&b_dir.path().join("node"))?, 2);
    let exported = fixture.work.path().join("snapshot");
    succeeded(&run_convert(&[
        "snapshot-export",
        "--datadir",
        path_str(&b_dir.path().join("node"))?,
        "--network",
        "regtest",
        "--out",
        path_str(&exported)?,
        "--utxo-only",
    ])?)?;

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
    let output = fixture.import(&to)?;
    assert_eq!(refused(&output)?, "swiftsync_chunks");
    let message = report(&output)?.str_field("message")?.to_owned();
    assert!(
        message.contains("[1, 3]"),
        "the refusal names chunks 1 and 3: {message}"
    );
    assert!(!to.exists());
    assert!(leftover_staging(parent.path())?.is_empty());

    fs::write(fixture.chunk(1), &pristine[0])?;
    let output = fixture.import(&to)?;
    assert_eq!(refused(&output)?, "swiftsync_chunks");
    let message = report(&output)?.str_field("message")?.to_owned();
    assert!(message.contains("[3]"), "{message}");
    fs::write(fixture.chunk(3), &pristine[1])?;
    succeeded(&fixture.import(&to)?)?;

    let other = parent.path().join("other");
    let mut args = fixture.import_args(&other)?;
    let digest = args.len() - 1;
    args[digest] = "00".repeat(32);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    assert_eq!(refused(&run_convert(&refs)?)?, "manifest_digest_mismatch");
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
        if let Some(staging) = leftover_staging(parent.path())?
            .into_iter()
            .find(|staging| staging.join("chainstate").exists())
        {
            break staging;
        }
        if Instant::now() > deadline || child.try_wait()?.is_some() {
            let _ = child.kill();
            child.wait()?;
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
