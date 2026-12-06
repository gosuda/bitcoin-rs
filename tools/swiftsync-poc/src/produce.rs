use std::collections::HashMap;
use std::path::Path;

use bitcoin_rs_consensus::MAX_SCRIPT_SIZE;
use bitcoin_rs_consensus::primitives::{Block, Hash256, OutPoint, Script, deserialize};
use bitcoin_rs_consensus::script::is_op_return;
use bitcoin_rs_storage::utxo::stats::CoinStats;

use crate::archive::Archive;
use crate::error::Error;
use crate::hint_file::{BlockUndo, HintCoin, Hints, UndoWriter};

#[derive(Debug)]
pub struct ProduceReport {
    pub blocks: usize,
    pub outputs: u64,
    pub unspendable: u64,
    pub spent: u64,
    pub overwritten: u64,
    pub stats: CoinStats,
    pub hints_bytes: u64,
    pub undo_bytes: u64,
}

pub fn is_unspendable(script: &Script) -> bool {
    let bytes = script.as_bytes();
    is_op_return(bytes) || bytes.len() > MAX_SCRIPT_SIZE
}

pub fn decode_block(archive: &Archive, height: usize) -> Result<Block, Error> {
    let bytes = archive
        .block(height)
        .ok_or(Error::MissingBlock { height })?;
    deserialize::<Block>(bytes).map_err(|source| Error::Decode {
        height: block_height(height),
        source,
    })
}

pub fn block_height(height: usize) -> u32 {
    u32::try_from(height).unwrap_or(u32::MAX)
}

pub fn produce(
    archive: &Archive,
    hints_path: &Path,
    undo_path: &Path,
) -> Result<ProduceReport, Error> {
    let mut live: HashMap<OutPoint, (HintCoin, u64)> = HashMap::new();
    let mut counts = Vec::with_capacity(archive.len());
    let mut undo = UndoWriter::default();
    let mut next_index = 0_u64;
    let mut tip = Hash256::from_le_bytes(&[0; 32]);
    let mut unspendable = 0_u64;
    let mut spent = 0_u64;
    let mut overwritten = 0_u64;
    for index in 0..archive.len() {
        let block = decode_block(archive, index)?;
        let height = block_height(index);
        tip = block.block_hash().0;
        let mut block_undo = BlockUndo::default();
        let mut outputs = 0_u32;
        for tx in &block.txs {
            let coinbase = tx.is_coinbase();
            if !coinbase {
                for input in &tx.inputs {
                    let previous = input.previous_output;
                    let (coin, _) =
                        live.remove(&previous)
                            .ok_or_else(|| Error::UnknownPrevout {
                                height,
                                outpoint: format!("{}:{}", { previous.txid }, { previous.vout }),
                            })?;
                    block_undo.spent.push(coin);
                    spent = spent.saturating_add(1);
                }
            }
            let txid = tx.txid();
            for (vout, txout) in tx.outputs.iter().enumerate() {
                let output_index = next_index;
                next_index = next_index.saturating_add(1);
                outputs = outputs.saturating_add(1);
                if height == 0 {
                    continue;
                }
                if is_unspendable(&txout.script_pubkey) {
                    unspendable = unspendable.saturating_add(1);
                    continue;
                }
                let outpoint = OutPoint::new(txid, u32::try_from(vout).unwrap_or(u32::MAX));
                let coin = HintCoin {
                    height,
                    coinbase,
                    txout: txout.clone(),
                };
                if let Some((old, _)) = live.insert(outpoint, (coin, output_index)) {
                    block_undo.overwritten.push((outpoint, old));
                    overwritten = overwritten.saturating_add(1);
                }
            }
        }
        counts.push(outputs);
        undo.push(&block_undo);
    }
    let mut hints = Hints::new(tip, counts);
    let mut stats = CoinStats::new();
    for (outpoint, (coin, output_index)) in &live {
        hints.set_unspent(*output_index);
        stats.insert_utxo(outpoint, &coin.txout, coin.height, coin.coinbase);
    }
    let hints_bytes = hints.write(hints_path)?;
    let undo_bytes = undo.write(undo_path)?;
    Ok(ProduceReport {
        blocks: archive.len(),
        outputs: next_index,
        unspendable,
        spent,
        overwritten,
        stats,
        hints_bytes,
        undo_bytes,
    })
}
