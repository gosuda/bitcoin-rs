use std::collections::HashMap;
use std::path::Path;

use bitcoin_rs_consensus::MAX_SCRIPT_SIZE;
use bitcoin_rs_consensus::bip68::sequence_lock_is_time_based;
use bitcoin_rs_consensus::primitives::{
    Block, Hash256, Header, Network, OutPoint, SEQUENCE_LOCKTIME_DISABLE_FLAG, Script, deserialize,
};
use bitcoin_rs_consensus::script::is_op_return;
use bitcoin_rs_storage::utxo::stats::CoinStats;

use crate::archive::Archive;
use crate::artifact::{self, BlockUndo, ChunkWriter, Digest, HintCoin, Manifest, Mode};
use crate::error::Error;

#[derive(Debug)]
pub struct ProduceReport {
    pub blocks: usize,
    pub chunks: usize,
    pub outputs: u64,
    pub unspendable: u64,
    pub spent: u64,
    pub overwritten: u64,
    pub lock_times: u64,
    pub stats: CoinStats,
    pub artifact_bytes: u64,
    pub manifest: Digest,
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

pub fn decode_header(archive: &Archive, height: usize) -> Result<Header, Error> {
    let bytes = archive
        .block(height)
        .and_then(|bytes| bytes.get(..Header::LEN))
        .ok_or(Error::MissingBlock { height })?;
    deserialize::<Header>(bytes).map_err(|source| Error::Decode {
        height: block_height(height),
        source,
    })
}

pub fn block_height(height: usize) -> u32 {
    u32::try_from(height).unwrap_or(u32::MAX)
}

/// `result[i]` is Core's `GetMedianTimePast` of block `i`: the median of the
/// times of block `i` and its ten ancestors, or of all of them near genesis.
pub fn median_time_pasts(times: &[u32]) -> Vec<u32> {
    (0..times.len())
        .map(|index| {
            let mut window = times[index.saturating_sub(10)..=index].to_vec();
            window.sort_unstable();
            window[window.len() / 2]
        })
        .collect()
}

/// The BIP68 condition under which an input's lock is time-based and Core
/// reads the median time past of the spent coin's parent block.
pub fn needs_lock_time(network: Network, height: u32, tx_version: u32, sequence: u32) -> bool {
    network.is_csv_active(height)
        && tx_version >= 2
        && sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG == 0
        && sequence_lock_is_time_based(sequence)
}

#[expect(
    clippy::too_many_lines,
    reason = "one in-order replay that fills every chunk reads best as one pass"
)]
pub fn produce(
    archive: &Archive,
    network: Network,
    mode: Mode,
    chunk_blocks: u32,
    out: &Path,
) -> Result<ProduceReport, Error> {
    let chunk_len = usize::try_from(chunk_blocks.max(1)).unwrap_or(usize::MAX);
    let times = (0..archive.len())
        .map(|height| decode_header(archive, height).map(|header| header.time))
        .collect::<Result<Vec<_>, Error>>()?;
    let mtp = median_time_pasts(&times);
    let mut live: HashMap<OutPoint, (HintCoin, usize, u64)> = HashMap::new();
    let mut writers: Vec<ChunkWriter> = Vec::new();
    let mut tip = Hash256::from_le_bytes(&[0; 32]);
    let mut outputs = 0_u64;
    let mut unspendable = 0_u64;
    let mut spent = 0_u64;
    let mut overwritten = 0_u64;
    let mut lock_times = 0_u64;
    let mut local_index = 0_u64;
    for index in 0..archive.len() {
        if index % chunk_len == 0 {
            writers.push(ChunkWriter::new(mode, block_height(index)));
            local_index = 0;
        }
        let chunk = writers.len() - 1;
        let block = decode_block(archive, index)?;
        let height = block_height(index);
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
                            .ok_or_else(|| Error::UnknownPrevout {
                                height,
                                outpoint: format!("{}:{}", { previous.txid }, { previous.vout }),
                            })?;
                    if needs_lock_time(network, height, tx.version, input.sequence.to_consensus()) {
                        let parent = usize::try_from(coin.height.saturating_sub(1)).unwrap_or(0);
                        block_undo.lock_times.push(mtp[parent]);
                        lock_times = lock_times.saturating_add(1);
                    }
                    block_undo.spent.push(coin);
                    spent = spent.saturating_add(1);
                }
            }
            let txid = tx.txid();
            for (vout, txout) in tx.outputs.iter().enumerate() {
                let output_index = local_index;
                local_index = local_index.saturating_add(1);
                block_outputs = block_outputs.saturating_add(1);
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
                if let Some((old, _, _)) = live.insert(outpoint, (coin, chunk, output_index)) {
                    block_undo.overwritten.push((outpoint, old));
                    overwritten = overwritten.saturating_add(1);
                }
            }
        }
        outputs = outputs.saturating_add(u64::from(block_outputs));
        writers[chunk].push(block_outputs, &block_undo);
    }
    let mut stats = CoinStats::new();
    for (outpoint, (coin, chunk, output_index)) in &live {
        writers[*chunk].set_unspent(*output_index);
        stats.insert_utxo(outpoint, &coin.txout, coin.height, coin.coinbase);
    }
    std::fs::create_dir_all(out).map_err(|source| Error::Io {
        path: out.to_path_buf(),
        source,
    })?;
    let mut artifact_bytes = 0_u64;
    for (index, writer) in writers.iter().enumerate() {
        artifact_bytes = artifact_bytes.saturating_add(artifact::write_file(
            &out.join(artifact::chunk_file(index)),
            &writer.encode(),
        )?);
    }
    let manifest = artifact::seal(
        out,
        &Manifest {
            network_magic: network.magic(),
            mode,
            chunk_blocks: chunk_blocks.max(1),
            blocks: block_height(archive.len()),
            tip,
            chunks: vec![[0; 32]; writers.len()],
        },
    )?;
    Ok(ProduceReport {
        blocks: archive.len(),
        chunks: writers.len(),
        outputs,
        unspendable,
        spent,
        overwritten,
        lock_times,
        stats,
        artifact_bytes,
        manifest,
    })
}
