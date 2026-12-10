use std::fs;
use std::path::Path;

use bitcoin_rs_consensus::primitives::{
    Amount, Block, BlockHash, CompactTarget, ConsensusEncode, Hash256, Header, LockTime, OutPoint,
    Script, Sequence, Tx, TxIn, TxOut, Witness,
};
use bitcoin_rs_storage::pruning::{block_body_key, block_undo_key};
use bitcoin_rs_storage::utxo::contract::{UtxoAdd, decode_undo_record};
use bitcoin_rs_storage::{ColumnFamily, FlatFileBlockStore, KvStore, RocksDbStore};
use tempfile::tempdir;

use super::support::error::{TestError, TestResult};
use super::support::harness::{parse_report, run_converter};
use super::support::oracle::{append_legacy_block_record, write_schema_marker};

fn p2pkh(byte: u8) -> Vec<u8> {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend_from_slice(&[byte; 20]);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

fn spent_only_undo_record(hash: Hash256, coins: &[UtxoAdd]) -> Vec<u8> {
    let mut out = vec![2];
    out.extend_from_slice(&hash.to_le_bytes());
    out.extend_from_slice(&u32::try_from(coins.len()).unwrap_or(u32::MAX).to_le_bytes());
    for coin in coins {
        out.extend_from_slice(coin.outpoint.txid.as_bytes());
        out.extend_from_slice(&coin.outpoint.vout.to_le_bytes());
        coin.txout.consensus_encode(&mut out);
        out.push(u8::from(coin.coinbase));
        out.extend_from_slice(&coin.height.to_le_bytes());
    }
    out
}

fn spending_block(prev: [OutPoint; 2]) -> Block {
    let input = |previous_output| TxIn {
        previous_output,
        script_sig: Script::from_bytes(vec![0x51]),
        sequence: Sequence::MAX,
        witness: Witness::default(),
    };
    let output = TxOut {
        value: Amount::from_sat(1),
        script_pubkey: Script::from_bytes(vec![0x51]),
    };
    let mut block = Block {
        header: Header {
            version: 1,
            prev_blockhash: BlockHash(Hash256::default()),
            merkle_root: Hash256::default(),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 7,
        },
        txs: vec![
            Tx {
                version: 1,
                inputs: vec![input(OutPoint::null())],
                outputs: vec![output.clone()],
                lock_time: LockTime::ZERO,
            },
            Tx {
                version: 1,
                inputs: vec![input(prev[0]), input(prev[1])],
                outputs: vec![output],
                lock_time: LockTime::ZERO,
            },
        ],
    };
    let mut merkle_pair = [0_u8; 64];
    merkle_pair[..32].copy_from_slice(block.txs[0].txid().as_bytes());
    merkle_pair[32..].copy_from_slice(block.txs[1].txid().as_bytes());
    block.header.merkle_root =
        bitcoin_rs_consensus::primitives::encode::double_sha256(&merkle_pair);
    block
}

fn path_str(path: &Path) -> TestResult<&str> {
    path.to_str()
        .ok_or_else(|| TestError::Assertion("path is not UTF-8".into()))
}

struct RetiredUndoSource {
    prev: [OutPoint; 2],
    coins: [UtxoAdd; 2],
    with_body: Hash256,
    without_body: Hash256,
}

fn write_retired_undo_source(
    from: &Path,
    source_epoch: u32,
    alter_body: impl FnOnce(&mut Block),
) -> TestResult<RetiredUndoSource> {
    write_schema_marker(from, source_epoch)?;

    let prev = [
        OutPoint::new(Hash256::from_le_bytes(&[0xa1; 32]).into(), 3),
        OutPoint::new(Hash256::from_le_bytes(&[0xb2; 32]).into(), 0),
    ];
    let coins = [
        UtxoAdd::new(
            prev[0],
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: Script::from_bytes(p2pkh(0x11)),
            },
            true,
            11,
        ),
        UtxoAdd::new(
            prev[1],
            TxOut {
                value: Amount::from_sat(7),
                script_pubkey: Script::from_bytes(vec![0x52]),
            },
            false,
            12,
        ),
    ];
    let mut block = spending_block(prev);
    let with_body = Hash256::from(block.block_hash());
    alter_body(&mut block);
    let without_body = Hash256::from_le_bytes(&[0xee; 32]);
    let mut body = Vec::new();
    block.consensus_encode(&mut body);

    let position = if source_epoch == 6 {
        append_legacy_block_record(from, 20, with_body.to_le_bytes(), &body)?
    } else {
        FlatFileBlockStore::open(from)?.append(20, with_body.to_le_bytes(), &body)?
    };
    let store = RocksDbStore::open_with_cache(from.join("chainstate"), 0)?;
    let mut batch = store.new_batch();
    batch.put(
        ColumnFamily::BlockBodies,
        &block_body_key(20, with_body),
        &position.encode(),
    );
    batch.put(
        ColumnFamily::UndoData,
        &block_undo_key(20, with_body),
        &spent_only_undo_record(with_body, &coins),
    );
    batch.put(
        ColumnFamily::UndoData,
        &block_undo_key(21, without_body),
        &spent_only_undo_record(without_body, &coins),
    );
    store.write_durable(batch)?;
    drop(store);
    Ok(RetiredUndoSource {
        prev,
        coins,
        with_body,
        without_body,
    })
}

fn assert_undo_compaction(source_epoch: u32) -> TestResult<()> {
    let source = tempdir()?;
    let target = tempdir()?;
    let from = source.path();
    let to = target.path().join("converted");
    let RetiredUndoSource {
        prev,
        coins,
        with_body,
        without_body,
    } = write_retired_undo_source(from, source_epoch, |_| {})?;

    let report = parse_report(&run_converter(&[
        "--from",
        path_str(from)?,
        "--to",
        path_str(&to)?,
    ])?)?;
    assert_eq!(
        (report.source_epoch, report.target_epoch),
        (source_epoch, 8)
    );
    assert_eq!(fs::read(to.join("CURRENT_SCHEMA"))?, b"8\n");
    if source_epoch == 7 {
        assert_eq!(
            fs::read(to.join("blocks/blk00000.dat"))?,
            fs::read(from.join("blocks/blk00000.dat"))?
        );
        assert!(report.recoded_block_files.is_empty());
    }

    let converted = RocksDbStore::open(to.join("chainstate"))?;
    let compact = converted
        .get(ColumnFamily::UndoData, &block_undo_key(20, with_body))?
        .ok_or_else(|| TestError::Assertion("the undo row with a body is missing".into()))?;
    let header = 1 + 32;
    let input_count_and_bitmap = 1 + 1;
    let p2pkh_coin = 1 + 1 + 20 + 1;
    let raw_script_coin = 1 + 1 + 1 + 1;
    let extra_count = 1;
    assert_eq!(
        compact.len(),
        header + input_count_and_bitmap + p2pkh_coin + raw_script_coin + extra_count,
        "a row with its block body stores no outpoint"
    );
    for outpoint in prev {
        assert!(
            !compact
                .windows(32)
                .any(|window| window == outpoint.txid.as_bytes()),
            "the compact row holds a spent txid"
        );
    }
    let decoded = decode_undo_record(&compact, with_body, &prev)
        .map_err(|error| TestError::Assertion(error.to_string()))?;
    assert_eq!(decoded.restores(), &coins);

    let explicit = converted
        .get(ColumnFamily::UndoData, &block_undo_key(21, without_body))?
        .ok_or_else(|| TestError::Assertion("the undo row without a body is missing".into()))?;
    assert_eq!(explicit[0], 3);
    assert_eq!(
        explicit[33], 0,
        "a row without its block body keeps the explicit form"
    );
    let decoded = decode_undo_record(&explicit, without_body, &prev)
        .map_err(|error| TestError::Assertion(error.to_string()))?;
    assert_eq!(decoded.restores(), &coins);
    Ok(())
}

#[test]
fn epoch6_undo_rows_lose_their_outpoints_when_the_block_body_is_present() -> TestResult<()> {
    assert_undo_compaction(6)
}

#[test]
fn epoch7_undo_migration_keeps_chunked_block_files_and_compacts_rows() -> TestResult<()> {
    assert_undo_compaction(7)
}

#[test]
fn retired_undo_row_with_a_damaged_block_record_refuses_without_a_marker() -> TestResult<()> {
    for source_epoch in [6, 7] {
        let source = tempdir()?;
        let target = tempdir()?;
        let from = source.path();
        let to = target.path().join("converted");
        write_retired_undo_source(from, source_epoch, |_| {})?;

        let block_file = from.join("blocks/blk00000.dat");
        let mut bytes = fs::read(&block_file)?;
        bytes[0] ^= 0xff;
        fs::write(&block_file, &bytes)?;

        let output = run_converter(&["--from", path_str(from)?, "--to", path_str(&to)?])?;
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("missing block or undo data at height 20")
        );
        assert!(!to.join("CURRENT_SCHEMA").exists());
    }
    Ok(())
}

// CMT-06
#[test]
fn retired_undo_compaction_refuses_a_body_not_bound_to_its_row() -> TestResult<()> {
    type BodyAlteration = fn(&mut Block);
    let alterations: [(BodyAlteration, &str); 2] = [
        (|block| block.header.nonce ^= 1, "header hashes to"),
        (
            |block| block.txs[1].outputs[0].value = Amount::from_sat(2),
            "invalid transaction commitment",
        ),
    ];
    for (source_epoch, (alter_body, expected_error)) in [6, 7].into_iter().flat_map(|epoch| {
        alterations
            .into_iter()
            .map(move |alteration| (epoch, alteration))
    }) {
        let source = tempdir()?;
        let target = tempdir()?;
        let from = source.path();
        let to = target.path().join("converted");
        write_retired_undo_source(from, source_epoch, alter_body)?;
        let output = run_converter(&["--from", path_str(from)?, "--to", path_str(&to)?])?;
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected_error),
            "refusal must identify {expected_error}: {stderr}"
        );
        assert!(!to.join("CURRENT_SCHEMA").exists());
    }
    Ok(())
}
