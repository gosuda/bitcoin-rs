use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use bitcoin_rs_consensus::primitives::hex::hex_encode;
use bitcoin_rs_e2e::helpers::{mine_bare_blocks, node_stderr, submit_genesis};
use bitcoin_rs_e2e::node::bitcoin_rs_storage_convert_binary;
use bitcoin_rs_e2e::{Error, Kind, ProcessNode, Result, SpawnOptions, ValueExt};
use bitcoin_rs_storage::checkpoint::{
    CHECKPOINT_ROOT, CURRENT_FILE, CURRENT_SCHEMA_FILE, CheckpointManifestV1, CurrentV1,
    MANIFEST_FILE, digest_engine_dir,
};
use bitcoin_rs_storage::durable_head::{
    CANONICAL_HEAD_PAYLOAD_LEN, DURABLE_HEAD_KEY, DURABLE_HEAD_MAGIC, DurableHead, crc32c,
};
use bitcoin_rs_storage::{BufferedWriteBatch, ColumnFamily, KvStore, RocksDbStore};
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use sha2::{Digest, Sha256};
use sonic_rs::json;
use tempfile::TempDir;

const LEGACY_V4_VERSION: u8 = 4;
const LEGACY_V4_STATUS_LEN: usize = 243;
const LEGACY_V4_PAYLOAD_LEN: usize = CANONICAL_HEAD_PAYLOAD_LEN + LEGACY_V4_STATUS_LEN;
const LEGACY_V4_FRAME_LEN: usize = 4 + 1 + 4 + LEGACY_V4_PAYLOAD_LEN;

fn encode_v4_durable_head(head: &DurableHead) -> [u8; LEGACY_V4_FRAME_LEN] {
    let v5 = head.encode();
    let mut payload = [0u8; LEGACY_V4_PAYLOAD_LEN];
    payload[..CANONICAL_HEAD_PAYLOAD_LEN].copy_from_slice(&v5[9..9 + CANONICAL_HEAD_PAYLOAD_LEN]);

    let mut frame = [0u8; LEGACY_V4_FRAME_LEN];
    frame[0..4].copy_from_slice(&DURABLE_HEAD_MAGIC);
    frame[4] = LEGACY_V4_VERSION;
    let checksum = crc32c(&payload);
    frame[5..9].copy_from_slice(&checksum.to_le_bytes());
    frame[9..].copy_from_slice(&payload);
    frame
}

fn storage_assertion(context: &str, error: impl std::fmt::Display) -> Error {
    Error::Assertion(format!("{context}: {error}"))
}

fn rewrite_live_durable_head_to_v4(node_dir: &Path) -> Result<()> {
    let chainstate = node_dir.join("chainstate");
    let store = RocksDbStore::open_with_cache(&chainstate, 0)
        .map_err(|error| storage_assertion("open live chainstate", error))?;
    let raw = store
        .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)
        .map_err(|error| storage_assertion("read live durable head", error))?
        .ok_or_else(|| Error::Assertion("live durable head is missing".into()))?;
    let head = DurableHead::decode(&raw)
        .ok_or_else(|| Error::Assertion("live durable head does not decode".into()))?;
    let mut batch = BufferedWriteBatch::default();
    batch.put(
        ColumnFamily::UtxoMeta,
        DURABLE_HEAD_KEY,
        &encode_v4_durable_head(&head),
    );
    store
        .write_durable(batch)
        .map_err(|error| storage_assertion("write legacy durable head", error))?;
    store
        .flush()
        .map_err(|error| storage_assertion("flush legacy durable head", error))?;
    drop(store);
    Ok(())
}

fn rebind_checkpoint_to_v4(node_dir: &Path) -> Result<()> {
    let checkpoint_root = node_dir.join(CHECKPOINT_ROOT);
    let current_path = checkpoint_root.join(CURRENT_FILE);
    let mut current: CurrentV1 = sonic_rs::from_slice(&fs::read(&current_path)?)?;
    let generation_dir = checkpoint_root.join(&current.directory);
    let engine_path = generation_dir.join("chainstate");

    rewrite_checkpoint_durable_head_to_v4(&engine_path)?;

    let engine_root = Dir::open_ambient_dir(&engine_path, ambient_authority())?;
    let artifact = digest_engine_dir(&engine_root)
        .map_err(|error| storage_assertion("digest checkpoint engine image", error))?;
    drop(engine_root);

    let manifest_path = generation_dir.join(MANIFEST_FILE);
    let mut manifest: CheckpointManifestV1 = sonic_rs::from_slice(&fs::read(&manifest_path)?)?;
    manifest.engine = Some(artifact);
    let manifest_bytes = sonic_rs::to_vec(&manifest)?;
    fs::write(&manifest_path, &manifest_bytes)?;

    current.manifest_sha256 = hex_encode(&Sha256::digest(&manifest_bytes));
    fs::write(&current_path, sonic_rs::to_vec(&current)?)?;
    Ok(())
}

fn rewrite_checkpoint_durable_head_to_v4(engine_path: &Path) -> Result<()> {
    let store = RocksDbStore::open_with_cache(engine_path, 0)
        .map_err(|error| storage_assertion("open checkpoint chainstate", error))?;
    let raw = store
        .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)
        .map_err(|error| storage_assertion("read checkpoint durable head", error))?
        .ok_or_else(|| Error::Assertion("checkpoint durable head is missing".into()))?;
    let head = DurableHead::decode(&raw)
        .ok_or_else(|| Error::Assertion("checkpoint durable head does not decode".into()))?;
    let mut batch = BufferedWriteBatch::default();
    batch.put(
        ColumnFamily::UtxoMeta,
        DURABLE_HEAD_KEY,
        &encode_v4_durable_head(&head),
    );
    store
        .write_durable(batch)
        .map_err(|error| storage_assertion("write checkpoint legacy durable head", error))?;
    let image = engine_path.with_file_name("chainstate-v4-image");
    if image.exists() {
        fs::remove_dir_all(&image)?;
    }
    store
        .checkpoint(&image)
        .map_err(|error| storage_assertion("snapshot checkpoint legacy engine", error))?;
    drop(store);
    fs::remove_dir_all(engine_path)?;
    fs::rename(&image, engine_path)?;
    Ok(())
}

fn prepare_epoch9_source(node_dir: &Path) -> Result<()> {
    rewrite_live_durable_head_to_v4(node_dir)?;
    rebind_checkpoint_to_v4(node_dir)?;
    fs::write(node_dir.join(CURRENT_SCHEMA_FILE), b"9\n")?;
    Ok(())
}

fn wait_for_checkpoint_restore_log(node: &ProcessNode) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if node_stderr(node).contains("restored chainstate checkpoint") {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Error::Assertion(
                "converted node did not report checkpoint restoration".into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

// RCV-09, RCV-10
#[test]
fn converted_epoch9_datadir_restarts_at_checkpoint_tip() -> Result<()> {
    let source_outer = TempDir::new()?;
    let mut source =
        ProcessNode::spawn_in_datadir(Kind::BitcoinRs, &SpawnOptions::default(), source_outer)?;
    submit_genesis(&mut source)?;
    mine_bare_blocks(&mut source, 4)?;

    let before_info = source.rpc("getblockchaininfo", &json!([]))?;
    let before_txout = source.rpc("gettxoutsetinfo", &json!([]))?;
    let source_outer = source.stop_keep_datadir()?;
    let source_node = source_outer.path().join("node");
    prepare_epoch9_source(&source_node)?;

    let converted_outer = TempDir::new()?;
    let converted_node = converted_outer.path().join("node");
    let output = Command::new(bitcoin_rs_storage_convert_binary()?)
        .arg("--from")
        .arg(&source_node)
        .arg("--to")
        .arg(&converted_node)
        .output()?;
    assert!(
        output.status.success(),
        "conversion failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(converted_node.join(CURRENT_SCHEMA_FILE))?, b"1\n");

    let mut converted =
        ProcessNode::spawn_in_datadir(Kind::BitcoinRs, &SpawnOptions::default(), converted_outer)?;
    let after_info = converted.rpc("getblockchaininfo", &json!([]))?;
    assert_eq!(
        after_info.u64_field("blocks")?,
        before_info.u64_field("blocks")?
    );
    assert_eq!(
        after_info.str_field("bestblockhash")?,
        before_info.str_field("bestblockhash")?
    );

    let after_txout = converted.rpc("gettxoutsetinfo", &json!([]))?;
    assert_eq!(
        after_txout.u64_field("txouts")?,
        before_txout.u64_field("txouts")?
    );
    assert_eq!(
        after_txout.str_field("hash_serialized_3")?,
        before_txout.str_field("hash_serialized_3")?
    );
    assert_eq!(
        after_txout.field("total_amount")?,
        before_txout.field("total_amount")?
    );
    wait_for_checkpoint_restore_log(&converted)?;
    converted.stop()
}

// RCV-09
#[test]
fn conversion_refuses_retired_schema_epochs_without_changing_source() -> Result<()> {
    for epoch in 2..=8u32 {
        let datadir = TempDir::new()?;
        let from = datadir.path().join("from");
        let to = datadir.path().join("to");
        fs::create_dir_all(&from)?;
        fs::write(from.join("CURRENT_SCHEMA"), format!("{epoch}\n"))?;

        let output = Command::new(bitcoin_rs_storage_convert_binary()?)
            .arg("--from")
            .arg(&from)
            .arg("--to")
            .arg(&to)
            .output()?;

        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("unknown or unsupported schema epoch: {epoch}")),
            "epoch {epoch} refusal stderr: {stderr}"
        );
        assert_eq!(
            fs::read(from.join("CURRENT_SCHEMA"))?,
            format!("{epoch}\n").into_bytes()
        );
        assert_eq!(fs::read_dir(&from)?.count(), 1);
    }
    Ok(())
}
