use std::collections::{HashMap, HashSet};

use bitcoin_rs_consensus::bip30::is_bip30_exception;
use bitcoin_rs_consensus::bip34::check_bip34;
use bitcoin_rs_consensus::bip68::{check_sequence_lock, sequence_lock_is_time_based};
use bitcoin_rs_consensus::primitives::layout::{ParsedBlock, ParsedTransaction};
use bitcoin_rs_consensus::primitives::{
    Block, Hash256, Header, Network, OutPoint, SEQUENCE_LOCKTIME_DISABLE_FLAG, Script, Tx, TxIn,
    TxOut, Txid,
};
use bitcoin_rs_consensus::script::{VerifyFlags, is_op_return};
use bitcoin_rs_consensus::verify_block::RuleProfile;
use bitcoin_rs_consensus::{
    BlockFacts, BlockRuleContext, ConsensusError, LocktimeRule, MAX_BLOCK_SIGOPS_COST,
    MAX_SCRIPT_SIZE, SoftforkState, UtxoView, ValidationEngine, check_coinbase_maturity,
    locktime_cutoff, transaction_sigop_cost, verify_block_rules_precomputed,
    verify_coinbase_amount, verify_flags, verify_transaction,
};
use bitcoin_rs_storage::utxo::contract::{
    UndoBatch, UtxoAdd, block_input_outpoints, encode_undo_record,
};
use bitcoin_rs_storage::utxo::record::OwnedUtxoOut;
use bitcoin_rs_storage::utxo::stats::CoinStats;
use rayon::prelude::*;

use super::aggregate::{Aggregate, Salt};
use super::artifact::{Artifacts, HintCoin};
use crate::snapshot::BootstrapError;

const PRIME_STRIDE: u64 = 4_294_967_291;

pub(crate) struct ChainView<'a> {
    pub(crate) bodies: Vec<&'a [u8]>,
    pub(crate) headers: Vec<(Header, Hash256)>,
    pub(crate) mtp: Vec<u32>,
}

impl ChainView<'_> {
    fn ordered_blocks(&self) -> impl Iterator<Item = (u32, Hash256, &[u8])> {
        (0_u32..)
            .zip(self.bodies.iter().zip(&self.headers))
            .skip(1)
            .map(|(height, (&bytes, (_, hash)))| (height, *hash, bytes))
    }
}

#[derive(Debug)]
pub(crate) struct Validated {
    pub(crate) transactions: u64,
    pub(crate) inputs: u64,
    pub(crate) outputs: u64,
    pub(crate) repeated_transactions: usize,
    pub(crate) stats: CoinStats,
    pub(crate) coins: Vec<(Txid, OwnedUtxoOut)>,
    pub(crate) undo: Vec<(usize, Vec<u8>)>,
}

struct Context<'a> {
    chain: &'a ChainView<'a>,
    artifacts: &'a Artifacts,
    salt: Salt,
    network: Network,
    bip34_height: u32,
}

type Overwrites = HashMap<u32, Vec<(OutPoint, HintCoin)>>;

struct Tally {
    residuals: Vec<Aggregate>,
    fold: Option<Box<CoinStats>>,
    stats: CoinStats,
    transactions: u64,
    inputs: u64,
    outputs: u64,
    aggregate_added: u64,
    aggregate_removed: u64,
    overwrites: Overwrites,
    coins: Vec<(Txid, OwnedUtxoOut)>,
    undo: Vec<(usize, Vec<u8>)>,
}

impl Tally {
    fn new<const IBD: bool>(chunks: usize) -> Self {
        Self {
            residuals: vec![Aggregate::ZERO; chunks],
            fold: IBD.then(|| Box::new(CoinStats::new())),
            stats: CoinStats::new(),
            transactions: 0,
            inputs: 0,
            outputs: 0,
            aggregate_added: 0,
            aggregate_removed: 0,
            overwrites: Overwrites::new(),
            coins: Vec::new(),
            undo: Vec::new(),
        }
    }

    fn merge(mut self, other: Self) -> Self {
        for (mine, theirs) in self.residuals.iter_mut().zip(other.residuals) {
            mine.merge(theirs);
        }
        if let (Some(left), Some(right)) = (&mut self.fold, other.fold) {
            left.muhash.combine(&right.muhash);
        }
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
        self.overwrites.extend(other.overwrites);
        self.coins.extend(other.coins);
        self.undo.extend(other.undo);
        self
    }
}

struct TxUndoView<'a> {
    prevouts: HashMap<&'a OutPoint, &'a TxOut>,
}

impl UtxoView for TxUndoView<'_> {
    fn lookup(&self, outpoint: &OutPoint) -> Option<TxOut> {
        self.prevouts.get(outpoint).map(|txout| (*txout).clone())
    }
}

/// Accepts only when the chunk residuals sum to zero.
///
/// Then the undo coins that every rule reads are exactly the outputs that the
/// hints mark spent, and the hinted-unspent outputs are the coin set at the tip.
pub(crate) fn validate(
    chain: &ChainView<'_>,
    artifacts: &Artifacts,
    salt: Salt,
    network: Network,
) -> Result<Validated, BootstrapError> {
    validate_at_bip34_height::<false>(
        chain,
        artifacts,
        salt,
        network,
        network.bip34_activation_height(),
    )
}

#[cfg(any(test, feature = "ibd-research"))]
pub(super) fn fold_for_ibd(
    chain: &ChainView<'_>,
    artifacts: &Artifacts,
    salt: Salt,
    network: Network,
) -> Result<CoinStats, BootstrapError> {
    let validated = validate_at_bip34_height::<true>(
        chain,
        artifacts,
        salt,
        network,
        network.bip34_activation_height(),
    )?;
    Ok(validated.stats)
}

#[cfg(test)]
pub(super) fn validate_pre_bip34_regtest(
    chain: &ChainView<'_>,
    artifacts: &Artifacts,
    salt: Salt,
) -> Result<Validated, BootstrapError> {
    validate_at_bip34_height::<false>(chain, artifacts, salt, Network::Regtest, 500)
}

fn validate_at_bip34_height<const IBD: bool>(
    chain: &ChainView<'_>,
    artifacts: &Artifacts,
    salt: Salt,
    network: Network,
    bip34_height: u32,
) -> Result<Validated, BootstrapError> {
    let blocks = chain.bodies.len();
    let manifest = artifacts.manifest();
    if usize::try_from(manifest.blocks).ok() != Some(blocks)
        || chain.headers.len() != blocks
        || chain.mtp.len() != blocks
    {
        return Err(BootstrapError::HintShape {
            blocks,
            hinted: manifest.blocks,
        });
    }
    let context = Context {
        chain,
        artifacts,
        salt,
        network,
        bip34_height,
    };
    let chunks = artifacts.chunk_count();
    let count = u64::try_from(blocks).unwrap_or(u64::MAX);
    let tally = (0..blocks)
        .into_par_iter()
        .map(|index| {
            usize::try_from(
                u64::try_from(index)
                    .unwrap_or(u64::MAX)
                    .wrapping_mul(PRIME_STRIDE)
                    % count,
            )
            .unwrap_or(usize::MAX)
        })
        .try_fold(
            || Tally::new::<IBD>(chunks),
            |mut tally, height| {
                check_block(&context, height, &mut tally)?;
                Ok::<Tally, BootstrapError>(tally)
            },
        )
        .try_reduce(
            || Tally::new::<IBD>(chunks),
            |left, right| Ok(left.merge(right)),
        )?;
    if let Some(fold) = tally.fold
        && fold.muhash.finalize() != CoinStats::new().muhash.finalize()
    {
        return Err(BootstrapError::FoldMismatch);
    }
    let mut total = Aggregate::ZERO;
    for residual in &tally.residuals {
        total.merge(*residual);
    }
    if !total.is_zero() {
        return Err(BootstrapError::AggregateUnbalanced {
            added: tally.aggregate_added,
            removed: tally.aggregate_removed,
        });
    }
    let repeated_transactions = check_bip30(chain.ordered_blocks(), &tally.overwrites)?;
    let mut stats = tally.stats;
    stats.height = u32::try_from(blocks.saturating_sub(1)).unwrap_or(u32::MAX);
    stats.tx_count = tally.transactions;
    Ok(Validated {
        transactions: tally.transactions,
        inputs: tally.inputs,
        outputs: tally.outputs,
        repeated_transactions,
        stats,
        coins: tally.coins,
        undo: tally.undo,
    })
}

pub(crate) fn is_unspendable(script: &Script) -> bool {
    let bytes = script.as_bytes();
    is_op_return(bytes) || bytes.len() > MAX_SCRIPT_SIZE
}

pub(crate) const fn softfork_state(network: Network, height: u32) -> SoftforkState {
    SoftforkState {
        csv_active: network.is_csv_active(height),
        segwit_active: network.is_segwit_active(height),
    }
}

pub(crate) fn script_flags(
    network: Network,
    height: u32,
    hash: Hash256,
    softforks: SoftforkState,
) -> VerifyFlags {
    verify_flags(network, RuleProfile::BITCOIN, height, hash, softforks)
}

pub(crate) fn check_block_rules(
    network: Network,
    bip34_height: u32,
    height: u32,
    block: &Block,
    facts: &BlockFacts,
) -> Result<(), BootstrapError> {
    let consensus = |source| BootstrapError::Consensus { height, source };
    verify_block_rules_precomputed(
        block,
        BlockRuleContext {
            segwit_active: network.is_segwit_active(height),
        },
        facts,
    )
    .map_err(consensus)?;
    if height >= bip34_height {
        let script_sig = block
            .txs
            .first()
            .and_then(|coinbase| coinbase.inputs.first())
            .map(|input| input.script_sig.as_bytes())
            .ok_or_else(|| consensus(ConsensusError::MissingCoinbase))?;
        check_bip34(height, script_sig).map_err(consensus)?;
    }
    Ok(())
}

struct BlockScope<'a> {
    context: &'a Context<'a>,
    height: u32,
    txids: &'a [Txid],
    softforks: SoftforkState,
    previous_mtp: u32,
    positions: std::cell::OnceCell<HashMap<Txid, usize>>,
}

impl BlockScope<'_> {
    fn consensus(&self, source: ConsensusError) -> BootstrapError {
        BootstrapError::Consensus {
            height: self.height,
            source,
        }
    }

    fn check_spend(
        &self,
        tx: &Tx,
        tx_index: usize,
        input: &TxIn,
        coin: &HintCoin,
    ) -> Result<(), BootstrapError> {
        let outpoint = input.previous_output;
        let created_later = coin.height > self.height
            || (coin.height == self.height
                && self
                    .positions
                    .get_or_init(|| {
                        self.txids
                            .iter()
                            .enumerate()
                            .map(|(position, id)| (*id, position))
                            .collect()
                    })
                    .get(&outpoint.txid)
                    .is_none_or(|position| *position >= tx_index));
        if created_later {
            return Err(BootstrapError::SpendOrder {
                height: self.height,
                outpoint: format!("{}:{}", { outpoint.txid }, { outpoint.vout }),
            });
        }
        check_coinbase_maturity(coin.coinbase, coin.height, self.height)
            .map_err(|source| self.consensus(source))?;
        if !self.softforks.csv_active {
            return Ok(());
        }
        let sequence = input.sequence.to_consensus();
        let timed = tx.version >= 2
            && sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG == 0
            && sequence_lock_is_time_based(sequence);
        let coin_mtp = if timed {
            self.context.chain.mtp[usize::try_from(coin.height.saturating_sub(1)).unwrap_or(0)]
        } else {
            0
        };
        check_sequence_lock(
            tx.version,
            sequence,
            coin.height,
            coin_mtp,
            self.height,
            self.previous_mtp,
        )
        .map_err(|source| self.consensus(source))
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one block's checks in consensus order read best as one pass"
)]
fn check_block(
    context: &Context<'_>,
    height: usize,
    tally: &mut Tally,
) -> Result<(), BootstrapError> {
    let block_number = u32::try_from(height).unwrap_or(u32::MAX);
    let parsed = ParsedBlock::parse_exact(context.chain.bodies[height]).map_err(|source| {
        BootstrapError::BlockDecode {
            height: block_number,
            source,
        }
    })?;
    let facts = BlockFacts::from_parsed(&parsed);
    let block = parsed.materialize();
    check_block_rules(
        context.network,
        context.bip34_height,
        block_number,
        &block,
        &facts,
    )?;
    let (header, hash) = context.chain.headers[height];
    let softforks = softfork_state(context.network, block_number);
    let previous_mtp = height
        .checked_sub(1)
        .map_or(0, |parent| context.chain.mtp[parent]);
    let scope = BlockScope {
        context,
        height: block_number,
        txids: facts.txids(),
        softforks,
        previous_mtp,
        positions: std::cell::OnceCell::new(),
    };
    let flags = script_flags(context.network, block_number, hash, softforks);
    let cutoff = locktime_cutoff(
        LocktimeRule::from_csv_active(softforks.csv_active),
        previous_mtp,
        header.time,
    );
    let missing = BootstrapError::BlockMissing {
        height: block_number,
    };
    let (artifact, local) = context.artifacts.chunk(height).ok_or(missing)?;
    let (first_output, output_count) =
        artifact
            .outputs(local)
            .ok_or(BootstrapError::BlockMissing {
                height: block_number,
            })?;
    let block_outputs: usize = block.txs.iter().map(|tx| tx.outputs.len()).sum();
    if usize::try_from(output_count).ok() != Some(block_outputs) {
        return Err(BootstrapError::HintCount {
            height: block_number,
            hinted: output_count,
            found: block_outputs,
        });
    }
    let undo = artifact.block_undo(local)?;
    let (input_outpoints, block_inputs) = if tally.fold.is_some() {
        let count = block.txs.iter().skip(1).map(|tx| tx.inputs.len()).sum();
        (Vec::new(), count)
    } else {
        let outpoints = block_input_outpoints(&block);
        let count = outpoints.len();
        (outpoints, count)
    };
    let undo_length = BootstrapError::UndoLength {
        height: block_number,
        carried: undo.spent.len(),
        resolved: block_inputs,
    };
    if undo.spent.len() != block_inputs {
        return Err(undo_length);
    }
    tally.transactions = tally
        .transactions
        .saturating_add(u64::try_from(block.txs.len()).unwrap_or(u64::MAX));
    tally.outputs = tally.outputs.saturating_add(u64::from(output_count));
    if height == 0 {
        if tally.fold.is_some() {
            if !undo.overwritten.is_empty()
                || (0..u64::from(output_count))
                    .any(|index| artifact.is_unspent(first_output + index))
            {
                return Err(BootstrapError::GenesisHints);
            }
            return Ok(());
        }
        if !undo.overwritten.is_empty() {
            return Err(BootstrapError::Overwrite { height: 0 });
        }
        let batch = UndoBatch::from_parts(Vec::new(), Vec::new());
        let record = encode_undo_record(&batch, hash, &input_outpoints).map_err(|source| {
            BootstrapError::UndoEncode {
                height: block_number,
                source,
            }
        })?;
        tally.undo.push((height, record));
        return Ok(());
    }
    let residual = &mut tally.residuals[context.artifacts.chunk_index(height)];
    let mut spent = undo.spent.iter();
    let mut restores = Vec::with_capacity(input_outpoints.len());
    let mut output_index = first_output;
    let mut fees = 0_u64;
    let mut coinbase_value = 0_u64;
    let mut sigops = 0_u32;
    let mut prevouts: Vec<(OutPoint, TxOut)> = Vec::new();
    for (tx_index, (tx, txid)) in block.txs.iter().zip(scope.txids).enumerate() {
        let coinbase = tx.is_coinbase();
        prevouts.clear();
        for input in tx.inputs.iter().filter(|_| !coinbase) {
            let coin = spent.next().ok_or(BootstrapError::UndoLength {
                height: block_number,
                carried: undo.spent.len(),
                resolved: block_inputs,
            })?;
            scope.check_spend(tx, tx_index, input, coin)?;
            let outpoint = input.previous_output;
            residual.subtract(&context.salt.element(&outpoint, coin));
            tally.aggregate_removed = tally.aggregate_removed.saturating_add(1);
            if let Some(fold) = &mut tally.fold {
                fold.remove_utxo(&outpoint, &coin.txout, coin.height, coin.coinbase);
            } else if coin.height < block_number {
                restores.push(UtxoAdd::new(
                    outpoint,
                    coin.txout.clone(),
                    coin.coinbase,
                    coin.height,
                ));
            }
            prevouts.push((outpoint, coin.txout.clone()));
        }
        let mut indexed: HashMap<&OutPoint, &TxOut> = HashMap::with_capacity(prevouts.len());
        for (outpoint, txout) in &prevouts {
            indexed.entry(outpoint).or_insert(txout);
        }
        let view = TxUndoView { prevouts: indexed };
        verify_transaction(
            tx,
            &view,
            block_number,
            cutoff,
            flags,
            ValidationEngine::Native,
            None,
        )
        .map_err(|source| scope.consensus(source))?;
        sigops = sigops.saturating_add(transaction_sigop_cost(tx, &prevouts, flags));
        let output_value: u64 = tx.outputs.iter().map(|txout| txout.value.to_sat()).sum();
        if coinbase {
            coinbase_value = output_value;
        } else {
            tally.inputs = tally
                .inputs
                .saturating_add(u64::try_from(tx.inputs.len()).unwrap_or(u64::MAX));
            let input_value: u64 = prevouts.iter().map(|(_, txout)| txout.value.to_sat()).sum();
            fees = fees.saturating_add(input_value.saturating_sub(output_value));
        }
        for (vout, txout) in tx.outputs.iter().enumerate() {
            let index = output_index;
            output_index = output_index.saturating_add(1);
            let vout = u32::try_from(vout).unwrap_or(u32::MAX);
            let unspent = artifact.is_unspent(index);
            if is_unspendable(&txout.script_pubkey) {
                if unspent {
                    return Err(BootstrapError::HintOnUnspendable {
                        height: block_number,
                        index,
                    });
                }
                continue;
            }
            let outpoint = OutPoint::new(*txid, vout);
            if unspent {
                tally
                    .stats
                    .insert_utxo(&outpoint, txout, block_number, coinbase);
                if tally.fold.is_some() {
                    continue;
                }
                tally.coins.push((
                    *txid,
                    OwnedUtxoOut::new(
                        vout,
                        txout.value.to_sat(),
                        txout.script_pubkey.as_bytes().to_vec(),
                        coinbase,
                        block_number,
                    ),
                ));
            } else {
                if let Some(fold) = &mut tally.fold {
                    fold.insert_utxo(&outpoint, txout, block_number, coinbase);
                }
                let coin = HintCoin {
                    height: block_number,
                    coinbase,
                    txout: txout.clone(),
                };
                residual.add(&context.salt.element(&outpoint, &coin));
                tally.aggregate_added = tally.aggregate_added.saturating_add(1);
            }
        }
    }
    if sigops > MAX_BLOCK_SIGOPS_COST {
        return Err(scope.consensus(ConsensusError::SigopsLimit {
            cost: sigops,
            max: MAX_BLOCK_SIGOPS_COST,
        }));
    }
    verify_coinbase_amount(
        coinbase_value,
        fees,
        block_number,
        context.network.subsidy_halving_interval(),
    )
    .map_err(|source| scope.consensus(source))?;
    let coinbase_txid = scope.txids.first().copied();
    let exception = is_bip30_exception(block_number, hash);
    for (outpoint, coin) in &undo.overwritten {
        if !exception || Some(outpoint.txid) != coinbase_txid || coin.height >= block_number {
            return Err(BootstrapError::Overwrite {
                height: block_number,
            });
        }
        if let Some(fold) = &mut tally.fold {
            fold.remove_utxo(outpoint, &coin.txout, coin.height, coin.coinbase);
        }
        residual.subtract(&context.salt.element(outpoint, coin));
        tally.aggregate_removed = tally.aggregate_removed.saturating_add(1);
    }
    if !undo.overwritten.is_empty() {
        tally.overwrites.insert(block_number, undo.overwritten);
    }
    if tally.fold.is_some() {
        return Ok(());
    }
    let record = encode_undo_record(
        &UndoBatch::from_parts(restores, Vec::new()),
        hash,
        &input_outpoints,
    )
    .map_err(|source| BootstrapError::UndoEncode {
        height: block_number,
        source,
    })?;
    tally.undo.push((height, record));
    Ok(())
}

/// BIP30 (`validation.cpp:2406-2479`): a transaction fails when its txid keeps
/// a spendable unspent output from an earlier block. The bodies replay once, in
/// chain order, with one position per block, so forged hints cannot excuse a
/// repeat. The check reads the coins before the repeat block, so a spend inside
/// the repeat block never excuses it. The two exception blocks overwrite
/// instead of failing. A block that repeats a txid inside itself fails as an
/// invalid block. That is the Core rule (`check_bip30_and_bip34` refuses
/// only a txid that still has coins).
fn check_bip30<'a>(
    blocks: impl IntoIterator<Item = (u32, Hash256, &'a [u8])>,
    overwrites: &Overwrites,
) -> Result<usize, BootstrapError> {
    let mut unspent: HashMap<Txid, HashMap<u32, u32>> = HashMap::new();
    let mut seen: HashSet<Txid> = HashSet::new();
    let mut coinbase_duplicates = 0_usize;
    for (height, hash, bytes) in blocks {
        let parsed = ParsedBlock::parse_exact(bytes)
            .map_err(|source| BootstrapError::BlockDecode { height, source })?;
        let transactions = parsed.transactions();
        if !is_bip30_exception(height, hash)
            && let Some(repeated) = transactions
                .iter()
                .find(|tx| unspent.contains_key(&tx.txid()))
        {
            return Err(BootstrapError::Bip30 {
                height,
                txid: repeated.txid().to_string(),
            });
        }
        if let Some(coinbase) = transactions.first()
            && !seen.insert(coinbase.txid())
        {
            coinbase_duplicates = coinbase_duplicates.saturating_add(1);
        }
        let mut records = overwrites
            .get(&height)
            .map_or(&[][..], Vec::as_slice)
            .iter();
        let mut applied = HashSet::with_capacity(transactions.len());
        for tx in transactions {
            if !applied.insert(tx.txid()) {
                return Err(BootstrapError::DuplicateTxid {
                    height,
                    txid: tx.txid().to_string(),
                });
            }
            apply_bip30_transaction(&mut unspent, height, tx, &mut records)?;
        }
        if records.next().is_some() {
            return Err(BootstrapError::Overwrite { height });
        }
    }
    Ok(coinbase_duplicates)
}

fn apply_bip30_transaction(
    unspent: &mut HashMap<Txid, HashMap<u32, u32>>,
    height: u32,
    parsed: &ParsedTransaction<'_>,
    records: &mut std::slice::Iter<'_, (OutPoint, HintCoin)>,
) -> Result<(), BootstrapError> {
    let txid = parsed.txid();
    let tx = parsed.materialize();
    let coinbase = tx.is_coinbase();
    if !coinbase {
        for input in &tx.inputs {
            let previous = input.previous_output;
            let prev_txid = previous.txid;
            let prev_vout = previous.vout;
            let Some(outputs) = unspent.get_mut(&prev_txid) else {
                continue;
            };
            outputs.remove(&prev_vout);
            if outputs.is_empty() {
                unspent.remove(&prev_txid);
            }
        }
    }
    for (vout, txout) in (0_u32..).zip(&tx.outputs) {
        if is_unspendable(&txout.script_pubkey) {
            continue;
        }
        let Some(created) = unspent.entry(txid).or_default().insert(vout, height) else {
            continue;
        };
        if !records.next().is_some_and(|(outpoint, coin)| {
            *outpoint == OutPoint::new(txid, vout)
                && coin.height == created
                && coin.coinbase == coinbase
                && coin.txout == *txout
        }) {
            return Err(BootstrapError::Overwrite { height });
        }
    }
    Ok(())
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "test assertions")]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header as BitcoinHeader, Version as BlockVersion};
    use bitcoin::consensus::encode::serialize;
    use bitcoin::hashes::Hash as _;
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{
        Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
        TxMerkleNode, TxOut, Txid, Witness,
    };

    use bitcoin_rs_consensus::primitives::{self as consensus, Hash256, Header, deserialize};

    use super::{ChainView, HintCoin, Overwrites, check_bip30};
    use crate::snapshot::BootstrapError;

    fn true_script() -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51])
    }

    fn coinbase(height: u32) -> Transaction {
        let mut script_sig = vec![0x04];
        script_sig.extend_from_slice(&height.to_le_bytes());
        Transaction {
            version: TxVersion::ONE,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(script_sig),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: true_script(),
            }],
        }
    }

    fn spend(previous_output: OutPoint, value: u64) -> Transaction {
        Transaction {
            version: TxVersion::ONE,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey: true_script(),
            }],
        }
    }

    fn block(txdata: Vec<Transaction>) -> Block {
        Block {
            header: BitcoinHeader {
                version: BlockVersion::ONE,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata,
        }
    }

    fn headers_of(bodies: &[Vec<u8>]) -> Vec<(Header, Hash256)> {
        bodies
            .iter()
            .map(|body| {
                let header = deserialize::<Header>(&body[..Header::LEN]).expect("header decodes");
                let hash = Hash256::from(header.compute_hash());
                (header, hash)
            })
            .collect()
    }

    fn view_of<'a>(bodies: &'a [Vec<u8>], refs: &mut Vec<&'a [u8]>) -> ChainView<'a> {
        refs.extend(bodies.iter().map(Vec::as_slice));
        ChainView {
            bodies: refs.to_vec(),
            headers: headers_of(bodies),
            mtp: vec![0_u32; bodies.len()],
        }
    }

    // RCV-20
    #[test]
    fn exception_undo_must_remove_each_live_coin_exactly_once_with_its_original_data() {
        let pairs = [
            (
                91_812,
                &include_bytes!("../../../../testdata/consensus/blocks/91812.bin")[..],
                91_842,
                &include_bytes!("../../../../testdata/consensus/blocks/91842.bin")[..],
            ),
            (
                91_722,
                &include_bytes!("../../../../testdata/consensus/blocks/91722.bin")[..],
                91_880,
                &include_bytes!("../../../../testdata/consensus/blocks/91880.bin")[..],
            ),
        ];
        for (created, original, height, repeat) in pairs {
            let first = deserialize::<consensus::Block>(original).expect("original block");
            let second = deserialize::<consensus::Block>(repeat).expect("exception block");
            let blocks = [
                (created, first.block_hash().0, original),
                (height, second.block_hash().0, repeat),
            ];
            let coinbase = &first.txs[0];
            let outpoint = consensus::OutPoint::new(coinbase.txid(), 0);
            let coin = HintCoin {
                height: created,
                coinbase: true,
                txout: coinbase.outputs[0].clone(),
            };
            let valid = (outpoint, coin.clone());
            let records = Overwrites::from([(height, vec![valid.clone()])]);
            assert!(matches!(check_bip30(blocks, &records), Ok(1)));
            let reject = |result| {
                assert!(
                    matches!(result, Err(BootstrapError::Overwrite { height: at }) if at == height),
                    "expected an overwrite mismatch at {height}, got {result:?}"
                );
            };
            reject(check_bip30(blocks, &Overwrites::new()));
            reject(check_bip30([blocks[1]], &records));
            let mut wrong_value = coin.clone();
            wrong_value.txout.value = consensus::Amount::from_sat(1);
            let mut wrong_script = coin.clone();
            wrong_script.txout.script_pubkey = consensus::Script::from_bytes(vec![0x51]);
            for invalid in [
                vec![valid.clone(), valid.clone()],
                vec![(consensus::OutPoint::new(coinbase.txid(), 1), coin.clone())],
                vec![(
                    consensus::OutPoint::new(consensus::Txid::default(), 0),
                    coin.clone(),
                )],
                vec![(
                    outpoint,
                    HintCoin {
                        height: created - 1,
                        ..coin.clone()
                    },
                )],
                vec![(
                    outpoint,
                    HintCoin {
                        coinbase: false,
                        ..coin
                    },
                )],
                vec![(outpoint, wrong_value)],
                vec![(outpoint, wrong_script)],
            ] {
                reject(check_bip30(blocks, &Overwrites::from([(height, invalid)])));
            }
        }
    }

    // RCV-20
    #[test]
    fn a_second_copy_of_a_txid_inside_one_block_fails_the_replay() {
        let first = spend(OutPoint::new(Txid::all_zeros(), 0), 1_000);
        let child = spend(OutPoint::new(first.compute_txid(), 0), 900);
        let other = spend(OutPoint::new(Txid::all_zeros(), 1), 500);
        let prefix = vec![
            block(vec![coinbase(0)]),
            block(vec![coinbase(1), first.clone()]),
            block(vec![coinbase(2), child]),
        ];
        let single = block(vec![coinbase(3), first.clone(), other.clone()]);
        let doubled = block(vec![coinbase(3), first.clone(), other, first]);

        let mut control = prefix.clone();
        control.push(single);
        let control_bodies: Vec<Vec<u8>> = control.iter().map(serialize).collect();
        let mut control_refs = Vec::new();
        let control_chain = view_of(&control_bodies, &mut control_refs);
        assert!(
            matches!(
                check_bip30(control_chain.ordered_blocks(), &Overwrites::new()),
                Ok(0)
            ),
            "one copy of each txid replays clean"
        );

        let mut duplicated = prefix;
        duplicated.push(doubled);
        let duplicated_bodies: Vec<Vec<u8>> = duplicated.iter().map(serialize).collect();
        let mut duplicated_refs = Vec::new();
        let duplicated_chain = view_of(&duplicated_bodies, &mut duplicated_refs);
        let result = check_bip30(duplicated_chain.ordered_blocks(), &Overwrites::new());
        assert!(
            matches!(result, Err(BootstrapError::DuplicateTxid { height: 3, .. })),
            "the second copy of a txid in one block fails closed, got {result:?}"
        );
    }
}
