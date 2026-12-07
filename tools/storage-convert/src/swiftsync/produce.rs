use std::collections::HashMap;
use std::path::Path;

use bitcoin_rs_consensus::primitives::{Block, Hash256, Network, OutPoint, deserialize};
use bitcoin_rs_storage::utxo::stats::CoinStats;

use super::artifact::{self, BlockUndo, ChunkWriter, Digest, HintCoin, Manifest};
use super::validate::is_unspendable;
use crate::snapshot::BootstrapError;

pub(crate) struct Produced {
    pub(crate) chunks: usize,
    pub(crate) stats: CoinStats,
    pub(crate) manifest: Digest,
}

/// Replays the chain in height order and writes, for each block, its output
/// count, one hint bit per output (set when the output is unspent at the
/// tip) and the coins it spends or overwrites.
pub(crate) fn produce(
    bodies: &[&[u8]],
    network: Network,
    chunk_blocks: u32,
    out: &Path,
) -> Result<Produced, BootstrapError> {
    let chunk_len = usize::try_from(chunk_blocks.max(1)).unwrap_or(usize::MAX);
    let mut live: HashMap<OutPoint, (HintCoin, usize, u64)> = HashMap::new();
    let mut writers: Vec<ChunkWriter> = Vec::new();
    let mut tip = Hash256::from_le_bytes(&[0; 32]);
    let mut local_index = 0_u64;
    for (index, bytes) in bodies.iter().enumerate() {
        let height = u32::try_from(index).unwrap_or(u32::MAX);
        if index % chunk_len == 0 {
            writers.push(ChunkWriter::new(height));
            local_index = 0;
        }
        let chunk = writers.len() - 1;
        let block = deserialize::<Block>(bytes)
            .map_err(|source| BootstrapError::BlockDecode { height, source })?;
        tip = block.block_hash().0;
        let mut block_undo = BlockUndo::default();
        let mut block_outputs = 0_u32;
        for tx in &block.txs {
            let coinbase = tx.is_coinbase();
            if !coinbase {
                for input in &tx.inputs {
                    let previous = input.previous_output;
                    let (coin, _, _) =
                        live.remove(&previous)
                            .ok_or_else(|| BootstrapError::UnknownPrevout {
                                height,
                                outpoint: format!("{}:{}", { previous.txid }, { previous.vout }),
                            })?;
                    block_undo.spent.push(coin);
                }
            }
            let txid = tx.txid();
            for (vout, txout) in tx.outputs.iter().enumerate() {
                let output_index = local_index;
                local_index = local_index.saturating_add(1);
                block_outputs = block_outputs.saturating_add(1);
                if height == 0 || is_unspendable(&txout.script_pubkey) {
                    continue;
                }
                let outpoint = OutPoint::new(txid, u32::try_from(vout).unwrap_or(u32::MAX));
                let coin = HintCoin {
                    height,
                    coinbase,
                    txout: txout.clone(),
                };
                if let Some((old, _, _)) = live.insert(outpoint, (coin, chunk, output_index)) {
                    block_undo.overwritten.push((outpoint, old));
                }
            }
        }
        writers[chunk].push(block_outputs, &block_undo);
    }
    let mut stats = CoinStats::new();
    for (outpoint, (coin, chunk, output_index)) in &live {
        writers[*chunk].set_unspent(*output_index);
        stats.insert_utxo(outpoint, &coin.txout, coin.height, coin.coinbase);
    }
    std::fs::create_dir(out).map_err(BootstrapError::io(out))?;
    for (index, writer) in writers.iter().enumerate() {
        let path = out.join(artifact::chunk_file(index));
        std::fs::write(&path, writer.encode()).map_err(BootstrapError::io(path))?;
    }
    let manifest = artifact::seal(
        out,
        &Manifest {
            network_magic: network.magic(),
            chunk_blocks: chunk_blocks.max(1),
            blocks: u32::try_from(bodies.len()).unwrap_or(u32::MAX),
            tip,
            chunks: vec![[0; 32]; writers.len()],
        },
    )?;
    Ok(Produced {
        chunks: writers.len(),
        stats,
        manifest,
    })
}
