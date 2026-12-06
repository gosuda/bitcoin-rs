use std::collections::HashMap;

use bitcoin_rs_consensus::bip30::is_bip30_exception;
use bitcoin_rs_consensus::header_rules::{ChainWork, pow, validate_pow};
use bitcoin_rs_consensus::primitives::{
    Block, CompactTarget, Hash256, Header, Network, OutPoint, TxOut, Txid, deserialize,
};
use bitcoin_rs_consensus::{
    BlockFacts, BlockRuleContext, SoftforkState, UtxoView, ValidationEngine,
    check_coinbase_maturity, transaction_sigop_cost, verify_block_rules_precomputed,
    verify_coinbase_amount, verify_flags, verify_transaction, verify_transaction_non_script,
};
use bitcoin_rs_storage::utxo::stats::CoinStats;
use rayon::prelude::*;

use crate::aggregate::{Aggregate, Salt};
use crate::archive::Archive;
use crate::error::Error;
use crate::hint_file::{HintCoin, Hints, UndoFile};
use crate::produce::{block_height, decode_block, is_unspendable};

const PRIME_STRIDE: usize = 4_294_967_291;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Forward,
    Stride,
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub scripts: bool,
    pub order: Order,
}

#[derive(Debug)]
pub struct Report {
    pub blocks: usize,
    pub transactions: u64,
    pub inputs: u64,
    pub outputs: u64,
    pub aggregate_added: u64,
    pub aggregate_removed: u64,
    pub coinbase_duplicates: usize,
    pub stats: CoinStats,
}

struct Context<'a> {
    archive: &'a Archive,
    hints: &'a Hints,
    undo: &'a UndoFile,
    headers: Vec<(Header, Hash256)>,
    salt: Salt,
    network: Network,
    options: Options,
}

struct CoinbaseRecord {
    txid: Txid,
    height: u32,
    spendable: Vec<u32>,
}

struct Tally {
    aggregate: Aggregate,
    stats: CoinStats,
    transactions: u64,
    inputs: u64,
    outputs: u64,
    aggregate_added: u64,
    aggregate_removed: u64,
    coinbases: Vec<CoinbaseRecord>,
    coinbase_spends: Vec<(OutPoint, u32, u32)>,
    overwrites: Vec<(OutPoint, u32, u32)>,
}

impl Tally {
    const fn new() -> Self {
        Self {
            aggregate: Aggregate::ZERO,
            stats: CoinStats::new(),
            transactions: 0,
            inputs: 0,
            outputs: 0,
            aggregate_added: 0,
            aggregate_removed: 0,
            coinbases: Vec::new(),
            coinbase_spends: Vec::new(),
            overwrites: Vec::new(),
        }
    }

    fn merge(mut self, other: Self) -> Self {
        self.aggregate.merge(other.aggregate);
        self.stats.muhash.combine(&other.stats.muhash);
        self.stats.total_amount = self
            .stats
            .total_amount
            .saturating_add(other.stats.total_amount);
        self.stats.bogo_size = self.stats.bogo_size.saturating_add(other.stats.bogo_size);
        self.stats.utxo_count = self.stats.utxo_count.saturating_add(other.stats.utxo_count);
        self.transactions = self.transactions.saturating_add(other.transactions);
        self.inputs = self.inputs.saturating_add(other.inputs);
        self.outputs = self.outputs.saturating_add(other.outputs);
        self.aggregate_added = self.aggregate_added.saturating_add(other.aggregate_added);
        self.aggregate_removed = self
            .aggregate_removed
            .saturating_add(other.aggregate_removed);
        self.coinbases.extend(other.coinbases);
        self.coinbase_spends.extend(other.coinbase_spends);
        self.overwrites.extend(other.overwrites);
        self
    }
}

struct TxUndoView<'a> {
    prevouts: &'a [(OutPoint, TxOut)],
}

impl UtxoView for TxUndoView<'_> {
    fn lookup(&self, outpoint: &OutPoint) -> Option<TxOut> {
        self.prevouts
            .iter()
            .find(|(candidate, _)| candidate == outpoint)
            .map(|(_, txout)| txout.clone())
    }
}

pub fn validate(
    archive: &Archive,
    hints: &Hints,
    undo: &UndoFile,
    salt: Salt,
    network: Network,
    options: Options,
) -> Result<Report, Error> {
    let blocks = archive.len();
    if hints.blocks() != blocks || undo.blocks() != blocks {
        return Err(Error::HintShape {
            blocks,
            hinted: hints.blocks(),
            undone: undo.blocks(),
        });
    }
    let top = block_height(blocks.saturating_sub(1));
    if network.is_bip34_active(top) || network.is_csv_active(top) || network.is_segwit_active(top) {
        return Err(Error::Unsupported { height: top });
    }
    let headers = (0..blocks)
        .into_par_iter()
        .map(|height| {
            let bytes = archive
                .block(height)
                .and_then(|bytes| bytes.get(..Header::LEN))
                .ok_or(Error::MissingBlock { height })?;
            let header = deserialize::<Header>(bytes).map_err(|source| Error::Decode {
                height: block_height(height),
                source,
            })?;
            let hash = header.compute_hash().0;
            Ok((header, hash))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if headers.last().map(|(_, hash)| *hash) != Some(hints.tip()) {
        return Err(Error::HintTip);
    }
    let context = Context {
        archive,
        hints,
        undo,
        headers,
        salt,
        network,
        options,
    };
    let order = visit_order(blocks, options.order);
    let tally = order
        .par_iter()
        .try_fold(Tally::new, |mut tally, height| {
            check_block(&context, *height, &mut tally)?;
            Ok::<Tally, Error>(tally)
        })
        .try_reduce(Tally::new, |left, right| Ok(left.merge(right)))?;
    if !tally.aggregate.is_zero() {
        return Err(Error::AggregateUnbalanced {
            added: tally.aggregate_added,
            removed: tally.aggregate_removed,
        });
    }
    let coinbase_duplicates = check_bip30(&context, &tally)?;
    let mut stats = tally.stats;
    stats.height = top;
    stats.tx_count = tally.transactions;
    Ok(Report {
        blocks,
        transactions: tally.transactions,
        inputs: tally.inputs,
        outputs: tally.outputs,
        aggregate_added: tally.aggregate_added,
        aggregate_removed: tally.aggregate_removed,
        coinbase_duplicates,
        stats,
    })
}

fn visit_order(blocks: usize, order: Order) -> Vec<usize> {
    match order {
        Order::Forward => (0..blocks).collect(),
        Order::Stride => (0..blocks)
            .map(|index| index.wrapping_mul(PRIME_STRIDE) % blocks)
            .collect(),
    }
}

fn check_header(context: &Context<'_>, height: usize) -> Result<(), Error> {
    let block = block_height(height);
    let (header, hash) = context.headers[height];
    if height == 0 {
        if hash != context.network.genesis_block_hash() {
            return Err(Error::HeaderLink { height: block });
        }
        return Ok(());
    }
    let (parent, parent_hash) = context.headers[height - 1];
    if header.prev_blockhash.0 != parent_hash {
        return Err(Error::HeaderLink { height: block });
    }
    validate_pow(&header, hash, context.network).map_err(|source| Error::Header {
        height: block,
        source,
    })?;
    let expected = expected_bits(context, height, parent);
    if header.bits != expected {
        return Err(Error::HeaderBits {
            height: block,
            found: header.bits.to_consensus(),
            expected: expected.to_consensus(),
        });
    }
    let first = height.saturating_sub(11);
    let mut times: Vec<u32> = context.headers[first..height]
        .iter()
        .map(|(ancestor, _)| ancestor.time)
        .collect();
    times.sort_unstable();
    if times
        .get(times.len() / 2)
        .is_some_and(|median| header.time <= *median)
    {
        return Err(Error::HeaderTime { height: block });
    }
    Ok(())
}

fn expected_bits(context: &Context<'_>, height: usize, parent: Header) -> CompactTarget {
    let interval = usize::try_from(context.network.retarget_interval()).unwrap_or(usize::MAX);
    if interval == 0 || !height.is_multiple_of(interval) {
        return parent.bits;
    }
    let first_time = context.headers[height - interval].0.time;
    let span = context.network.target_timespan_seconds();
    let actual = parent
        .time
        .saturating_sub(first_time)
        .clamp(span / 4, span.saturating_mul(4));
    let target =
        pow::compact_to_target(parent.bits) * ChainWork::from(actual) / ChainWork::from(span);
    pow::target_to_compact(target.min(context.network.max_target()))
}

#[expect(
    clippy::too_many_lines,
    reason = "one block's checks in consensus order read best as one pass"
)]
fn check_block(context: &Context<'_>, height: usize, tally: &mut Tally) -> Result<(), Error> {
    check_header(context, height)?;
    let block_number = block_height(height);
    let consensus = |source| Error::Consensus {
        height: block_number,
        source,
    };
    let block: Block = decode_block(context.archive, height)?;
    let hash = context.headers[height].1;
    let txids = block.txids();
    let facts = BlockFacts::from_txids(&block.txs, txids.clone());
    verify_block_rules_precomputed(
        &block,
        BlockRuleContext {
            segwit_active: false,
        },
        &facts,
    )
    .map_err(consensus)?;
    let flags = verify_flags(
        context.network,
        block_number,
        hash,
        SoftforkState {
            csv_active: false,
            segwit_active: false,
        },
    );
    let (first_output, output_count) = context
        .hints
        .outputs(height)
        .ok_or(Error::MissingBlock { height })?;
    let block_outputs: usize = block.txs.iter().map(|tx| tx.outputs.len()).sum();
    if usize::try_from(output_count).ok() != Some(block_outputs) {
        return Err(Error::HintCount {
            height: block_number,
            hinted: output_count,
            found: block_outputs,
        });
    }
    let undo = context.undo.block(height)?;
    let block_inputs: usize = block
        .txs
        .iter()
        .filter(|tx| !tx.is_coinbase())
        .map(|tx| tx.inputs.len())
        .sum();
    if undo.spent.len() != block_inputs {
        return Err(Error::UndoLength {
            height: block_number,
            carried: undo.spent.len(),
            resolved: block_inputs,
        });
    }
    tally.transactions = tally
        .transactions
        .saturating_add(u64::try_from(block.txs.len()).unwrap_or(u64::MAX));
    if height == 0 {
        tally.outputs = tally.outputs.saturating_add(u64::from(output_count));
        return Ok(());
    }
    let mut local: Option<HashMap<Txid, usize>> = None;
    let mut spent = undo.spent.iter();
    let mut output_index = first_output;
    let mut fees = 0_u64;
    let mut coinbase_value = 0_u64;
    let mut sigops = 0_u32;
    let mut prevouts: Vec<(OutPoint, TxOut)> = Vec::new();
    for (tx_index, (tx, txid)) in block.txs.iter().zip(&txids).enumerate() {
        let coinbase = tx.is_coinbase();
        prevouts.clear();
        if !coinbase {
            for input in &tx.inputs {
                let outpoint = input.previous_output;
                let coin = spent.next().ok_or(Error::UndoLength {
                    height: block_number,
                    carried: undo.spent.len(),
                    resolved: block_inputs,
                })?;
                if coin.height > block_number {
                    return Err(spend_order(block_number, &outpoint));
                }
                if coin.height == block_number {
                    let positions = local.get_or_insert_with(|| {
                        txids
                            .iter()
                            .enumerate()
                            .map(|(position, id)| (*id, position))
                            .collect()
                    });
                    let creator = outpoint.txid;
                    if positions
                        .get(&creator)
                        .is_none_or(|position| *position >= tx_index)
                    {
                        return Err(spend_order(block_number, &outpoint));
                    }
                }
                check_coinbase_maturity(coin.coinbase, coin.height, block_number)
                    .map_err(consensus)?;
                tally
                    .aggregate
                    .subtract(&context.salt.element(&outpoint, coin));
                tally.aggregate_removed = tally.aggregate_removed.saturating_add(1);
                if coin.coinbase {
                    tally
                        .coinbase_spends
                        .push((outpoint, coin.height, block_number));
                }
                prevouts.push((outpoint, coin.txout.clone()));
            }
            tally.inputs = tally
                .inputs
                .saturating_add(u64::try_from(tx.inputs.len()).unwrap_or(u64::MAX));
        }
        let view = TxUndoView {
            prevouts: &prevouts,
        };
        if context.options.scripts {
            verify_transaction(
                tx,
                &view,
                block_number,
                context.headers[height].0.time,
                flags,
                ValidationEngine::Native,
                None,
            )
        } else {
            verify_transaction_non_script(
                tx,
                &view,
                block_number,
                context.headers[height].0.time,
                flags,
            )
        }
        .map_err(consensus)?;
        sigops = sigops.saturating_add(transaction_sigop_cost(tx, &prevouts, flags));
        let output_value: u64 = tx.outputs.iter().map(|txout| txout.value.to_sat()).sum();
        if coinbase {
            coinbase_value = output_value;
        } else {
            let input_value: u64 = prevouts.iter().map(|(_, txout)| txout.value.to_sat()).sum();
            fees = fees.saturating_add(input_value.saturating_sub(output_value));
        }
        let mut spendable = Vec::new();
        for (vout, txout) in tx.outputs.iter().enumerate() {
            let index = output_index;
            output_index = output_index.saturating_add(1);
            let vout = u32::try_from(vout).unwrap_or(u32::MAX);
            if is_unspendable(&txout.script_pubkey) {
                if context.hints.is_unspent(index) {
                    return Err(Error::HintOnUnspendable {
                        height: block_number,
                        index,
                    });
                }
                continue;
            }
            spendable.push(vout);
            let outpoint = OutPoint::new(*txid, vout);
            if context.hints.is_unspent(index) {
                tally
                    .stats
                    .insert_utxo(&outpoint, txout, block_number, coinbase);
            } else {
                let coin = HintCoin {
                    height: block_number,
                    coinbase,
                    txout: txout.clone(),
                };
                tally.aggregate.add(&context.salt.element(&outpoint, &coin));
                tally.aggregate_added = tally.aggregate_added.saturating_add(1);
            }
        }
        if coinbase {
            tally.coinbases.push(CoinbaseRecord {
                txid: *txid,
                height: block_number,
                spendable,
            });
        }
    }
    tally.outputs = tally.outputs.saturating_add(u64::from(output_count));
    if sigops > bitcoin_rs_consensus::MAX_BLOCK_SIGOPS_COST {
        return Err(consensus(
            bitcoin_rs_consensus::ConsensusError::SigopsLimit {
                cost: sigops,
                max: bitcoin_rs_consensus::MAX_BLOCK_SIGOPS_COST,
            },
        ));
    }
    verify_coinbase_amount(
        coinbase_value,
        fees,
        block_number,
        context.network.subsidy_halving_interval(),
    )
    .map_err(consensus)?;
    if !undo.overwritten.is_empty() {
        let exception = is_bip30_exception(block_number, hash);
        let coinbase_txid = txids.first().copied();
        for (outpoint, coin) in &undo.overwritten {
            if !exception || Some(outpoint.txid) != coinbase_txid || coin.height >= block_number {
                return Err(Error::Overwrite {
                    height: block_number,
                });
            }
            tally
                .aggregate
                .subtract(&context.salt.element(outpoint, coin));
            tally.aggregate_removed = tally.aggregate_removed.saturating_add(1);
            tally
                .overwrites
                .push((*outpoint, coin.height, block_number));
        }
    }
    Ok(())
}

fn spend_order(height: u32, outpoint: &OutPoint) -> Error {
    Error::SpendOrder {
        height,
        outpoint: format!("{}:{}", { outpoint.txid }, { outpoint.vout }),
    }
}

fn check_bip30(context: &Context<'_>, tally: &Tally) -> Result<usize, Error> {
    let mut coinbases: Vec<&CoinbaseRecord> = tally.coinbases.iter().collect();
    coinbases.sort_unstable_by_key(|record| (record.txid, record.height));
    let pairs: Vec<(&CoinbaseRecord, &CoinbaseRecord)> = coinbases
        .windows(2)
        .filter(|pair| pair[0].txid == pair[1].txid)
        .map(|pair| (pair[0], pair[1]))
        .collect();
    if pairs.is_empty() {
        return Ok(0);
    }
    let spends: HashMap<(OutPoint, u32), u32> = tally
        .coinbase_spends
        .iter()
        .map(|(outpoint, created, at)| ((*outpoint, *created), *at))
        .collect();
    let overwrites: HashMap<(OutPoint, u32), u32> = tally
        .overwrites
        .iter()
        .map(|(outpoint, created, at)| ((*outpoint, *created), *at))
        .collect();
    for (earlier, later) in &pairs {
        let later_index = usize::try_from(later.height).unwrap_or(usize::MAX);
        let exception = context
            .headers
            .get(later_index)
            .is_some_and(|(_, hash)| is_bip30_exception(later.height, *hash));
        for vout in &earlier.spendable {
            let key = (OutPoint::new(earlier.txid, *vout), earlier.height);
            let spent_before = spends.get(&key).is_some_and(|at| *at < later.height);
            let overwritten = overwrites.get(&key) == Some(&later.height);
            let allowed = if exception {
                spent_before != overwritten
            } else {
                spent_before && !overwritten
            };
            if !allowed {
                return Err(Error::Bip30 {
                    height: later.height,
                    txid: later.txid.to_string(),
                });
            }
        }
    }
    Ok(pairs.len())
}
