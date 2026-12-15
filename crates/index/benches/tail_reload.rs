use bitcoin_rs_index::segment::tail;
use bitcoin_rs_index::{
    IndexCapabilities, IndexError, IndexWatermark, IndexWriter, PreparedBatch, PreparedBatchLimits,
};
use bitcoin_rs_storage::{
    CommittedBlock, CreatedOutput, FactsScript, KvStore, RocksDbStore, StorageError, TxFacts,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Instant;

const TXS: u32 = 800;

#[derive(Debug, thiserror::Error)]
enum BenchError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Index(#[from] IndexError),
}

fn txid(ordinal: u32) -> [u8; 32] {
    Sha256::digest(ordinal.to_le_bytes()).into()
}

fn output(program: [u8; 32]) -> CreatedOutput {
    let mut script = [0; 34];
    script[1] = 32;
    script[2..].copy_from_slice(&program);
    CreatedOutput {
        vout: 0,
        value: 1,
        script: FactsScript::copy_from_slice(&script),
    }
}

fn populate(
    store: RocksDbStore,
    blocks: u32,
    capabilities: IndexCapabilities,
) -> Result<(), IndexError> {
    let mut writer = IndexWriter::open(Arc::new(store), 1)?;
    let mut batch = PreparedBatch::new(PreparedBatchLimits {
        max_rows: usize::MAX,
        max_bytes: usize::MAX,
    });
    for height in 0..blocks {
        let block = CommittedBlock {
            height,
            hash: txid(height + 1),
            parent_hash: if height == 0 { [0; 32] } else { txid(height) },
            header: [0; 80],
            txs: (0..TXS)
                .map(|i| TxFacts {
                    txid: txid(height * TXS + i),
                    offset: 83 + 250 * i,
                    len: 250,
                    inputs: Vec::new(),
                    outputs: if capabilities == IndexCapabilities::HISTORICAL {
                        vec![output(txid(height * TXS + i))]
                    } else {
                        Vec::new()
                    },
                })
                .collect(),
        };
        let prepared = writer.prepare_block_from_facts(capabilities, block)?;
        assert!(batch.try_push(prepared).is_ok());
    }
    writer.commit_forward(batch)?;
    Ok(())
}

fn measure(blocks: u32, capabilities: IndexCapabilities) -> Result<(), BenchError> {
    let dir = tempfile::tempdir()?;
    populate(RocksDbStore::open(dir.path())?, blocks, capabilities)?;
    let store = Arc::new(RocksDbStore::open(dir.path())?);
    let tip = IndexWatermark {
        height: blocks - 1,
        hash: txid(blocks),
    };
    let history = capabilities == IndexCapabilities::HISTORICAL;
    IndexWriter::open(Arc::clone(&store), 2)?.restore_tail_bounds()?;
    let mut reload_us = Vec::new();
    let mut restore_us = Vec::new();
    for _ in 0..7 {
        let start = Instant::now();
        let state = tail::load(store.snapshot()?.as_ref())?;
        reload_us.push(start.elapsed().as_micros());
        assert_eq!(state.at, Some((tip.height, tip.hash)));
        assert_eq!(u32::try_from(state.tail_blocks()), Ok(blocks));
        assert_eq!(state.next_ordinal, blocks * TXS);
        assert_eq!(u32::try_from(state.txid_to_ordinal.len()), Ok(blocks * TXS));
        let script_count = if history { blocks * TXS } else { 0 };
        assert_eq!(u32::try_from(state.script_id_map.len()), Ok(script_count));
        for ordinal in 0..blocks * TXS {
            let id = txid(ordinal);
            assert_eq!(state.txid_to_ordinal.get(&id), Some(&ordinal));
            if history {
                let hash: [u8; 32] = Sha256::digest(output(id).script).into();
                assert_eq!(state.script_id_map.get(&hash), Some(&ordinal));
            }
        }
        drop(state);
        let mut writer = IndexWriter::open(Arc::clone(&store), 2)?;
        let start = Instant::now();
        writer.restore_tail_bounds()?;
        restore_us.push(start.elapsed().as_micros());
        let watermarks = writer.watermarks()?;
        assert_eq!(watermarks.tx_lookup, Some(tip));
        assert_eq!(watermarks.script_history, history.then_some(tip));
    }
    let case = if history {
        "TxLookup + ScriptHistory"
    } else {
        "TxLookup"
    };
    println!(
        "{case}, {} transactions, reload (us) {reload_us:?}",
        blocks * TXS
    );
    println!("restore_tail_bounds (us) {restore_us:?}");
    Ok(())
}

fn main() -> Result<(), BenchError> {
    measure(64, IndexCapabilities::TX_LOOKUP)?;
    measure(16, IndexCapabilities::HISTORICAL)
}
