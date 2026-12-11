use std::fs;
use std::io::Write as _;
use std::path::Path;

use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_storage::durable_head::{BodyExtent, DURABLE_HEAD_KEY, DurableHead};
use bitcoin_rs_storage::pruning::block_body_key;
use bitcoin_rs_storage::{
    BlockFilePosition, ColumnFamily, FlatFileBlockStore, KvStore, RocksDbStore,
};
use tempfile::tempdir;

use super::support::error::{TestError, TestResult};
use super::support::harness::{parse_report, run_converter};
use super::support::oracle::{encode_legacy_block_record, write_schema_marker};

const TORN_TAIL: &[u8] = b"BRSB\xff\xff";

fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[7]
        })
        .collect()
}

fn path_str(path: &Path) -> TestResult<&str> {
    path.to_str()
        .ok_or_else(|| TestError::Assertion("path is not UTF-8".into()))
}

fn decode_position(bytes: &[u8]) -> TestResult<BlockFilePosition> {
    let malformed = || TestError::Assertion("body position is malformed".into());
    Ok(BlockFilePosition {
        file_no: u32::from_le_bytes(bytes[..4].try_into().map_err(|_| malformed())?),
        offset: u64::from_le_bytes(bytes[4..12].try_into().map_err(|_| malformed())?),
        len: u32::from_le_bytes(bytes[12..].try_into().map_err(|_| malformed())?),
    })
}

#[test]
fn epoch6_blocks_are_recoded_and_every_position_follows_its_body() -> TestResult<()> {
    let source = tempdir()?;
    let target = tempdir()?;
    let from = source.path();
    let to = target.path().join("converted");
    write_schema_marker(from, 6)?;

    let bodies: [(u32, u32, Vec<u8>); 4] = [
        (0, 1, vec![0x51; 100_000]),
        (0, 2, b"a small body".to_vec()),
        (0, 3, noise(70_000)),
        (1, 4, vec![0x52; 200_000]),
    ];
    fs::create_dir_all(from.join("blocks"))?;
    let store = RocksDbStore::open_with_cache(from.join("chainstate"), 0)?;
    let mut batch = store.new_batch();
    let mut offsets = [0_u64; 2];
    for (file_no, height, body) in &bodies {
        let hash = [u8::try_from(*height).unwrap_or(0); 32];
        let record = encode_legacy_block_record(*height, hash, body);
        let slot = usize::try_from(*file_no).unwrap_or(0);
        let position = BlockFilePosition {
            file_no: *file_no,
            offset: offsets[slot],
            len: u32::try_from(body.len()).unwrap_or(u32::MAX),
        };
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(from.join(format!("blocks/blk{file_no:05}.dat")))?
            .write_all(&record)?;
        offsets[slot] += u64::try_from(record.len()).unwrap_or(u64::MAX);
        batch.put(
            ColumnFamily::BlockBodies,
            &block_body_key(*height, Hash256::from_le_bytes(&hash)),
            &position.encode(),
        );
    }
    fs::OpenOptions::new()
        .append(true)
        .open(from.join("blocks/blk00001.dat"))?
        .write_all(TORN_TAIL)?;
    let source_head = DurableHead {
        commit_id: 9,
        height: 4,
        tip: Hash256::from_le_bytes(&[4; 32]),
        chain_tx_count: 4,
        body_extent: Some(BodyExtent {
            file_no: 1,
            offset: offsets[1],
        }),
        undo_extent: None,
    };
    batch.put(
        ColumnFamily::UtxoMeta,
        DURABLE_HEAD_KEY,
        &source_head.encode(),
    );
    store.write_durable(batch)?;
    drop(store);

    let report = parse_report(&run_converter(&[
        "--from",
        path_str(from)?,
        "--to",
        path_str(&to)?,
    ])?)?;

    assert_eq!((report.source_epoch, report.target_epoch), (6, 8));
    assert_eq!(fs::read(to.join("CURRENT_SCHEMA"))?, b"8\n");
    assert_eq!(report.recoded_block_files.len(), 2);
    let second = &report.recoded_block_files[1];
    assert_eq!(second.path, "blocks/blk00001.dat");
    assert_eq!(second.records, 1);
    assert_eq!(
        second.unframed_source_bytes,
        u64::try_from(TORN_TAIL.len()).unwrap_or(u64::MAX)
    );
    assert_eq!(
        second.bytes,
        fs::metadata(to.join("blocks/blk00001.dat"))?.len()
    );
    assert!(
        second.bytes * 2 < 200_000,
        "a repetitive body must occupy less than half its length"
    );

    let converted = RocksDbStore::open(to.join("chainstate"))?;
    let head = converted
        .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
        .and_then(|bytes| DurableHead::decode(&bytes))
        .ok_or_else(|| TestError::Assertion("converted head missing or malformed".into()))?;
    let extent = head
        .body_extent
        .ok_or_else(|| TestError::Assertion("converted head has no body extent".into()))?;
    assert_eq!((extent.file_no, extent.offset), (1, second.bytes));
    assert_eq!(
        DurableHead {
            body_extent: source_head.body_extent,
            ..head
        },
        source_head
    );

    let blocks = FlatFileBlockStore::open_with_committed_extent(&to, extent, &converted)?;
    for (_, height, body) in &bodies {
        let hash = [u8::try_from(*height).unwrap_or(0); 32];
        let row = converted
            .get(
                ColumnFamily::BlockBodies,
                &block_body_key(*height, Hash256::from_le_bytes(&hash)),
            )?
            .ok_or_else(|| TestError::Assertion(format!("body row {height} is missing")))?;
        let position = decode_position(&row)?;
        assert_eq!(
            blocks.load(position, *height, hash)?.as_deref(),
            Some(body.as_slice()),
            "height {height} must load its source body through the converted position"
        );
    }
    Ok(())
}

#[test]
fn epoch6_head_extent_inside_a_record_refuses_without_a_marker() -> TestResult<()> {
    let source = tempdir()?;
    let target = tempdir()?;
    let from = source.path();
    let to = target.path().join("converted");
    write_schema_marker(from, 6)?;
    fs::create_dir_all(from.join("blocks"))?;
    fs::write(
        from.join("blocks/blk00000.dat"),
        encode_legacy_block_record(1, [1; 32], b"one body"),
    )?;
    let store = RocksDbStore::open_with_cache(from.join("chainstate"), 0)?;
    let mut batch = store.new_batch();
    batch.put(
        ColumnFamily::UtxoMeta,
        DURABLE_HEAD_KEY,
        &DurableHead {
            commit_id: 1,
            height: 1,
            tip: Hash256::from_le_bytes(&[1; 32]),
            chain_tx_count: 1,
            body_extent: Some(BodyExtent {
                file_no: 0,
                offset: 10,
            }),
            undo_extent: None,
        }
        .encode(),
    );
    store.write_durable(batch)?;
    drop(store);

    let output = run_converter(&["--from", path_str(from)?, "--to", path_str(&to)?])?;

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("is not a record boundary"),
        "the refusal must name the extent"
    );
    assert!(!to.join("CURRENT_SCHEMA").exists());
    Ok(())
}

#[test]
fn epoch6_head_extent_in_an_absent_block_file_refuses_without_a_marker() -> TestResult<()> {
    let source = tempdir()?;
    let target = tempdir()?;
    let from = source.path();
    let to = target.path().join("converted");
    write_schema_marker(from, 6)?;
    fs::create_dir_all(from.join("blocks"))?;
    fs::write(
        from.join("blocks/blk00000.dat"),
        encode_legacy_block_record(1, [1; 32], b"one body"),
    )?;
    let store = RocksDbStore::open_with_cache(from.join("chainstate"), 0)?;
    let mut batch = store.new_batch();
    batch.put(
        ColumnFamily::UtxoMeta,
        DURABLE_HEAD_KEY,
        &DurableHead {
            commit_id: 1,
            height: 1,
            tip: Hash256::from_le_bytes(&[1; 32]),
            chain_tx_count: 1,
            body_extent: Some(BodyExtent {
                file_no: 3,
                offset: 0,
            }),
            undo_extent: None,
        }
        .encode(),
    );
    store.write_durable(batch)?;
    drop(store);

    let output = run_converter(&["--from", path_str(from)?, "--to", path_str(&to)?])?;

    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("3:0 is not a record boundary"),
        "the refusal must name the extent"
    );
    assert!(!to.join("CURRENT_SCHEMA").exists());
    Ok(())
}

struct UnframedSourceFile {
    first_record_len: u64,
    row_after_unframed_bytes: (Vec<u8>, Vec<u8>),
}

fn write_source_with_unframed_bytes(
    from: &Path,
    record_after_unframed_bytes: bool,
) -> TestResult<UnframedSourceFile> {
    write_schema_marker(from, 6)?;
    fs::create_dir_all(from.join("blocks"))?;
    let first = encode_legacy_block_record(1, [1; 32], b"first body");
    let second_body = b"second body";
    let mut file = first.clone();
    file.extend_from_slice(&[0xee; 60]);
    let second_offset = u64::try_from(file.len()).unwrap_or(u64::MAX);
    if record_after_unframed_bytes {
        file.extend_from_slice(&encode_legacy_block_record(2, [2; 32], second_body));
    }
    fs::write(from.join("blocks/blk00000.dat"), file)?;
    let third = encode_legacy_block_record(3, [3; 32], b"third body");
    fs::write(from.join("blocks/blk00001.dat"), &third)?;

    let first_record_len = u64::try_from(first.len()).unwrap_or(u64::MAX);
    let row = |height: u32, file_no: u32, offset: u64, len: usize| {
        (
            block_body_key(
                height,
                Hash256::from_le_bytes(&[u8::try_from(height).unwrap_or(0); 32]),
            )
            .to_vec(),
            BlockFilePosition {
                file_no,
                offset,
                len: u32::try_from(len).unwrap_or(u32::MAX),
            }
            .encode()
            .to_vec(),
        )
    };
    let row_after_unframed_bytes = row(2, 0, second_offset, second_body.len());
    let store = RocksDbStore::open_with_cache(from.join("chainstate"), 0)?;
    let mut batch = store.new_batch();
    for (key, value) in [
        row(1, 0, 0, b"first body".len()),
        row_after_unframed_bytes.clone(),
        row(3, 1, 0, b"third body".len()),
    ] {
        batch.put(ColumnFamily::BlockBodies, &key, &value);
    }
    batch.put(
        ColumnFamily::UtxoMeta,
        DURABLE_HEAD_KEY,
        &DurableHead {
            commit_id: 3,
            height: 3,
            tip: Hash256::from_le_bytes(&[3; 32]),
            chain_tx_count: 3,
            body_extent: Some(BodyExtent {
                file_no: 1,
                offset: u64::try_from(third.len()).unwrap_or(u64::MAX),
            }),
            undo_extent: None,
        }
        .encode(),
    );
    store.write_durable(batch)?;
    Ok(UnframedSourceFile {
        first_record_len,
        row_after_unframed_bytes,
    })
}

#[test]
fn epoch6_body_position_after_an_unframed_record_refuses_without_a_marker() -> TestResult<()> {
    let source = tempdir()?;
    let target = tempdir()?;
    let from = source.path();
    let to = target.path().join("converted");
    let written = write_source_with_unframed_bytes(from, true)?;

    let output = run_converter(&["--from", path_str(from)?, "--to", path_str(&to)?])?;

    assert!(!output.status.success());
    let expected = format!(
        "block file 0 holds the record of a body position at offset {} after an unframed record at offset {}",
        written.first_record_len + 60,
        written.first_record_len
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(&expected),
        "the refusal must name the record that the target does not hold"
    );
    assert!(!to.join("CURRENT_SCHEMA").exists());
    Ok(())
}

#[test]
fn epoch6_body_position_that_names_no_source_record_keeps_its_bytes() -> TestResult<()> {
    let source = tempdir()?;
    let target = tempdir()?;
    let from = source.path();
    let to = target.path().join("converted");
    let written = write_source_with_unframed_bytes(from, false)?;

    let report = parse_report(&run_converter(&[
        "--from",
        path_str(from)?,
        "--to",
        path_str(&to)?,
    ])?)?;

    assert_eq!((report.source_epoch, report.target_epoch), (6, 8));
    assert_eq!(report.recoded_block_files[0].unframed_source_bytes, 60);
    let converted = RocksDbStore::open(to.join("chainstate"))?;
    let (key, value) = written.row_after_unframed_bytes;
    assert_eq!(
        converted.get(ColumnFamily::BlockBodies, &key)?.as_deref(),
        Some(value.as_slice())
    );
    Ok(())
}
