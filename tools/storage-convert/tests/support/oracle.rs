use std::fs;
use std::path::Path;

use bitcoin_rs_storage::durable_head::{
    CANONICAL_HEAD_PAYLOAD_LEN, DURABLE_HEAD_MAGIC, DurableHead, crc32c,
};
use bitcoin_rs_storage::{BufferedWriteBatch, ColumnFamily, KvStore, RocksDbStore};

use super::error::{TestError, TestResult};

pub(crate) type KvRow = (Vec<u8>, Vec<u8>);
pub(crate) type FamilyRows = (ColumnFamily, Vec<KvRow>);

pub(crate) const LEGACY_V4_STATUS_LEN: usize = 243;
pub(crate) const LEGACY_V4_FRAME_LEN: usize =
    4 + 1 + 4 + CANONICAL_HEAD_PAYLOAD_LEN + LEGACY_V4_STATUS_LEN;

const SAMPLE_BLOCK_HEIGHT: u32 = 7;
const SAMPLE_BLOCK_HASH: [u8; 32] = [0x11; 32];
const SAMPLE_BLOCK_BODY: &[u8] = b"test_block_data";

pub(crate) fn encode_v4_durable_head(
    head: &DurableHead,
    status_tail: &[u8; LEGACY_V4_STATUS_LEN],
) -> [u8; LEGACY_V4_FRAME_LEN] {
    let v5 = head.encode();
    let mut payload = [0_u8; CANONICAL_HEAD_PAYLOAD_LEN + LEGACY_V4_STATUS_LEN];
    payload[..CANONICAL_HEAD_PAYLOAD_LEN].copy_from_slice(&v5[9..9 + CANONICAL_HEAD_PAYLOAD_LEN]);
    payload[CANONICAL_HEAD_PAYLOAD_LEN..].copy_from_slice(status_tail);

    let mut frame = [0_u8; LEGACY_V4_FRAME_LEN];
    frame[..4].copy_from_slice(&DURABLE_HEAD_MAGIC);
    frame[4] = 4;
    let checksum = crc32c(&payload);
    frame[5..9].copy_from_slice(&checksum.to_le_bytes());
    frame[9..].copy_from_slice(&payload);
    frame
}

pub(crate) fn write_schema_marker(dir: &Path, epoch: u32) -> TestResult<()> {
    fs::create_dir_all(dir)?;
    fs::write(dir.join("CURRENT_SCHEMA"), format!("{epoch}\n"))?;
    Ok(())
}

pub(crate) fn write_rocksdb_namespace(dir: &Path, data: &[FamilyRows]) -> TestResult<()> {
    fs::create_dir_all(dir)?;
    let store = RocksDbStore::open_with_cache(dir, 0)?;
    let mut batch = BufferedWriteBatch::default();
    for (cf, rows) in data {
        for (k, v) in rows {
            batch.put(*cf, k, v);
        }
    }
    store.write_durable(batch)?;
    drop(store);
    Ok(())
}

pub(crate) fn read_store_all_rows(store: &dyn KvStore) -> TestResult<Vec<FamilyRows>> {
    let snapshot = store.snapshot()?;
    let mut result = Vec::new();
    for cf in ColumnFamily::ALL {
        let mut rows = Vec::new();
        for item in snapshot.iter_prefix(*cf, &[])? {
            let (key, val) = item?;
            rows.push((key, val));
        }
        result.push((*cf, rows));
    }
    drop(snapshot);
    Ok(result)
}

pub(crate) fn read_rocksdb_all_rows(dir: &Path) -> TestResult<Vec<FamilyRows>> {
    if !dir.is_dir() {
        return Err(TestError::Assertion(format!(
            "namespace directory '{}' does not exist or is not a directory",
            dir.display()
        )));
    }
    let store = RocksDbStore::open_with_cache(dir, 0)?;
    let rows = read_store_all_rows(&store)?;
    drop(store);
    Ok(rows)
}

pub(crate) fn write_independent_files(dir: &Path) -> TestResult<Vec<(String, Vec<u8>)>> {
    let block_record = bitcoin_rs_storage::encode_block_record(
        SAMPLE_BLOCK_HEIGHT,
        SAMPLE_BLOCK_HASH,
        SAMPLE_BLOCK_BODY,
    )?;
    let files = vec![
        ("blocks/blk00000.dat", block_record),
        ("peers.dat", b"test_peers_binary_data".to_vec()),
        (
            "peers-f9beb4d9.dat",
            b"live-scoped-mainnet-peers-book".to_vec(),
        ),
        (
            "peers-fabfb5da.dat",
            b"live-scoped-regtest-peers-book".to_vec(),
        ),
        (
            "mempool-snapshot.dat",
            b"test_mempool_snapshot_data".to_vec(),
        ),
        (
            "fee-estimator-history.dat",
            b"test_fee_estimator_history_payload".to_vec(),
        ),
        ("RULE_PROFILE", b"bip360-p2mr-v0.13.0-pqsig\n".to_vec()),
    ];

    for (rel_path, content) in &files {
        let full_path = dir.join(rel_path);
        if let Some(parent) = full_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full_path, content)?;
    }

    Ok(files.into_iter().map(|(p, c)| (p.to_string(), c)).collect())
}

pub(crate) fn write_ignored_files(dir: &Path) -> TestResult<()> {
    fs::create_dir_all(dir)?;
    fs::write(dir.join(".lock"), b"lock")?;
    fs::write(dir.join("process-epoch"), b"12345")?;
    fs::write(dir.join(".CURRENT_SCHEMA.tmp"), b"temp")?;
    fs::write(dir.join("peers-backup.dat"), b"operator-backup")?;
    fs::create_dir_all(dir.join("assumeutxo"))?;
    fs::write(dir.join("assumeutxo/coins.dat"), b"retired-archive")?;
    fs::create_dir_all(dir.join("chainstate-journal"))?;
    fs::write(dir.join("chainstate-journal/00001.log"), b"retired-journal")?;
    Ok(())
}

pub(crate) fn assert_block_reads_in_current_format(dest_dir: &Path) -> TestResult<()> {
    let body = bitcoin_rs_storage::read_block_record(
        &dest_dir.join("blocks/blk00000.dat"),
        0,
        u32::try_from(SAMPLE_BLOCK_BODY.len())?,
        SAMPLE_BLOCK_HEIGHT,
        SAMPLE_BLOCK_HASH,
        None,
    )?;
    if body.as_deref() != Some(SAMPLE_BLOCK_BODY) {
        return Err(TestError::Assertion(
            "the target block file does not hold the source block body in the current format"
                .into(),
        ));
    }
    Ok(())
}

pub(crate) fn assert_independent_files_copied_and_ignored_skipped(
    dest_dir: &Path,
    expected_files: &[(String, Vec<u8>)],
) -> TestResult<()> {
    for (rel_path, expected_bytes) in expected_files {
        let dest_file = dest_dir.join(rel_path);
        if !dest_file.is_file() {
            return Err(TestError::Assertion(format!(
                "expected independent file missing in destination: {rel_path}"
            )));
        }
        let actual_bytes = fs::read(&dest_file)?;
        if actual_bytes != *expected_bytes {
            return Err(TestError::Assertion(format!(
                "byte mismatch in copied independent file: {rel_path}"
            )));
        }
    }

    for name in [
        ".lock",
        "process-epoch",
        ".CURRENT_SCHEMA.tmp",
        "peers-backup.dat",
        "assumeutxo",
        "chainstate-journal",
    ] {
        if dest_dir.join(name).exists() {
            return Err(TestError::Assertion(format!(
                "ignored file was erroneously copied to destination: {name}"
            )));
        }
    }

    Ok(())
}
