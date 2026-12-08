use std::collections::{HashMap, HashSet};

use bitcoin_rs_consensus::bip30::is_bip30_exception;
use bitcoin_rs_consensus::bip34::check_bip34;
use bitcoin_rs_consensus::bip68::{check_sequence_lock, sequence_lock_is_time_based};
use bitcoin_rs_consensus::primitives::layout::ParsedBlock;
use bitcoin_rs_consensus::primitives::{
    Block, Hash256, Header, Network, OutPoint, SEQUENCE_LOCKTIME_DISABLE_FLAG, Script, Tx, TxIn,
    TxOut, Txid,
};
use bitcoin_rs_consensus::script::{VerifyFlags, is_op_return};
use bitcoin_rs_consensus::{
    BlockFacts, BlockRuleContext, ConsensusError, LocktimeRule, MAX_BLOCK_SIGOPS_COST,
    MAX_SCRIPT_SIZE, SoftforkState, UtxoView, ValidationEngine, check_coinbase_maturity,
    locktime_cutoff, transaction_sigop_cost, verify_block_rules_precomputed,
    verify_coinbase_amount, verify_flags, verify_transaction,
};
use bitcoin_rs_storage::utxo::contract::{UndoBatch, UtxoAdd, encode_undo_record};
use bitcoin_rs_storage::utxo::record::OwnedUtxoOut;
use bitcoin_rs_storage::utxo::stats::CoinStats;
use rayon::prelude::*;

use super::aggregate::{Aggregate, Salt};
use super::artifact::{Artifacts, HintCoin};
use crate::snapshot::BootstrapError;

const PRIME_STRIDE: u64 = 4_294_967_291;

const TAPROOT_EXCEPTION_MAINNET: Hash256 = Hash256::from_le_bytes(&[
    0xad, 0x95, 0xe3, 0xa1, 0x5e, 0xe5, 0xff, 0xd5, 0x85, 0xc5, 0xe8, 0x1d, 0x44, 0xb5, 0x6a, 0x98,
    0x1e, 0x84, 0x2d, 0x5b, 0xc3, 0x14, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

pub(crate) struct ChainView<'a> {
    pub(crate) bodies: Vec<&'a [u8]>,
    pub(crate) headers: Vec<(Header, Hash256)>,
    pub(crate) mtp: Vec<u32>,
}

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
}

struct TxRecord {
    txid: Txid,
    height: u32,
    spendable: u32,
}

struct SpendRecord {
    txid: Txid,
    created: u32,
    at: u32,
}

struct Tally {
    residuals: Vec<Aggregate>,
    stats: CoinStats,
    transactions: u64,
    inputs: u64,
    outputs: u64,
    aggregate_added: u64,
    aggregate_removed: u64,
    txs: Vec<TxRecord>,
    spends: Vec<SpendRecord>,
    overwrites: Vec<(OutPoint, u32, u32)>,
    coins: Vec<(Txid, OwnedUtxoOut)>,
    undo: Vec<(usize, Vec<u8>)>,
}

impl Tally {
    fn new(chunks: usize) -> Self {
        Self {
            residuals: vec![Aggregate::ZERO; chunks],
            stats: CoinStats::new(),
            transactions: 0,
            inputs: 0,
            outputs: 0,
            aggregate_added: 0,
            aggregate_removed: 0,
            txs: Vec::new(),
            spends: Vec::new(),
            overwrites: Vec::new(),
            coins: Vec::new(),
            undo: Vec::new(),
        }
    }

    fn merge(mut self, other: Self) -> Self {
        for (mine, theirs) in self.residuals.iter_mut().zip(other.residuals) {
            mine.merge(theirs);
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
        self.txs.extend(other.txs);
        self.spends.extend(other.spends);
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
            || Tally::new(chunks),
            |mut tally, height| {
                check_block(&context, height, &mut tally)?;
                Ok::<Tally, BootstrapError>(tally)
            },
        )
        .try_reduce(|| Tally::new(chunks), |left, right| Ok(left.merge(right)))?;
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
    let repeated_transactions = check_bip30(&tally)?;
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

/// Core 31.1 `GetBlockScriptFlags` (`validation.cpp:2254-2292`): P2SH,
/// WITNESS and TAPROOT hold on every block except the two
/// `script_flag_exceptions`; the other flags follow `verify_flags`.
pub(crate) fn script_flags(
    network: Network,
    height: u32,
    hash: Hash256,
    softforks: SoftforkState,
) -> VerifyFlags {
    let by_height = VerifyFlags::DERSIG.bits()
        | VerifyFlags::CHECKLOCKTIMEVERIFY.bits()
        | VerifyFlags::CHECKSEQUENCEVERIFY.bits()
        | VerifyFlags::NULLDUMMY.bits();
    let always = if network.is_bip16_p2sh_exception(hash) {
        VerifyFlags::NONE
    } else if network == Network::Mainnet && hash == TAPROOT_EXCEPTION_MAINNET {
        VerifyFlags::P2SH.union(VerifyFlags::WITNESS)
    } else {
        VerifyFlags::P2SH
            .union(VerifyFlags::WITNESS)
            .union(VerifyFlags::TAPROOT)
    };
    VerifyFlags::from_bits_retain(
        always.bits() | (verify_flags(network, height, hash, softforks).bits() & by_height),
    )
}

pub(crate) fn check_block_rules(
    network: Network,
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
    if network.is_bip34_active(height) {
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
    check_block_rules(context.network, block_number, &block, &facts)?;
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
    let block_inputs: usize = block
        .txs
        .iter()
        .filter(|tx| !tx.is_coinbase())
        .map(|tx| tx.inputs.len())
        .sum();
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
        tally.undo.push((
            height,
            encode_undo_record(&UndoBatch::from_parts(Vec::new(), Vec::new()), hash),
        ));
        return Ok(());
    }
    let residual = &mut tally.residuals[context.artifacts.chunk_index(height)];
    let mut spent = undo.spent.iter();
    let mut restores = Vec::with_capacity(block_inputs);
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
            tally.spends.push(SpendRecord {
                txid: outpoint.txid,
                created: coin.height,
                at: block_number,
            });
            if coin.height < block_number {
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
        let mut spendable = 0_u32;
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
            spendable = spendable.saturating_add(1);
            let outpoint = OutPoint::new(*txid, vout);
            if unspent {
                tally
                    .stats
                    .insert_utxo(&outpoint, txout, block_number, coinbase);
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
                let coin = HintCoin {
                    height: block_number,
                    coinbase,
                    txout: txout.clone(),
                };
                residual.add(&context.salt.element(&outpoint, &coin));
                tally.aggregate_added = tally.aggregate_added.saturating_add(1);
            }
        }
        tally.txs.push(TxRecord {
            txid: *txid,
            height: block_number,
            spendable,
        });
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
        residual.subtract(&context.salt.element(outpoint, coin));
        tally.aggregate_removed = tally.aggregate_removed.saturating_add(1);
        tally
            .overwrites
            .push((*outpoint, coin.height, block_number));
    }
    tally.undo.push((
        height,
        encode_undo_record(&UndoBatch::from_parts(restores, Vec::new()), hash),
    ));
    Ok(())
}

/// BIP30 (`validation.cpp:2406-2479`): a block may repeat a txid only when no
/// output of an earlier copy is unspent at its parent. A copy is checked
/// against the next copy only, because that copy passed against the one before.
/// The zero aggregate makes the spends and overwrites of one copy name distinct
/// spendable outputs of it, and `check_block` admits overwrites only at a BIP30
/// exception. So the copy is gone at the repeat when its spends below the
/// repeat height and its overwrites at the repeat count its spendable outputs.
fn check_bip30(tally: &Tally) -> Result<usize, BootstrapError> {
    let mut txs: Vec<&TxRecord> = tally.txs.iter().collect();
    txs.sort_unstable_by_key(|record| (record.txid, record.height));
    let pairs: Vec<(&TxRecord, &TxRecord)> = txs
        .windows(2)
        .filter(|pair| pair[0].txid == pair[1].txid)
        .map(|pair| (pair[0], pair[1]))
        .collect();
    if pairs.is_empty() {
        return Ok(0);
    }
    let repeated: HashSet<Txid> = pairs.iter().map(|(earlier, _)| earlier.txid).collect();
    let spends: Vec<&SpendRecord> = tally
        .spends
        .iter()
        .filter(|spend| repeated.contains(&spend.txid))
        .collect();
    for (earlier, later) in &pairs {
        let spent_before = spends
            .iter()
            .filter(|spend| {
                spend.txid == earlier.txid
                    && spend.created == earlier.height
                    && spend.at < later.height
            })
            .count();
        let overwritten = tally
            .overwrites
            .iter()
            .filter(|(outpoint, created, at)| {
                outpoint.txid == earlier.txid && *created == earlier.height && *at == later.height
            })
            .count();
        if usize::try_from(earlier.spendable).ok() != Some(spent_before.saturating_add(overwritten))
        {
            return Err(BootstrapError::Bip30 {
                height: later.height,
                txid: later.txid.to_string(),
            });
        }
    }
    Ok(pairs.len())
}
/// The Core side of a repeated non-coinbase transaction: every spendable
/// output of the occurrence at `first` is spent before the repeat at `repeat`.
/// The chain between the two spends is replayed from the archive, so forged
/// hint bits cannot excuse a repeat. Spends after the first occurrence in its
/// own block and spends before the repeat in its own block both precede it.
fn spent_before_repeat(
    context: &Context<'_>,
    spender: Txid,
    first: u32,
    repeat: u32,
) -> Result<bool, Error> {
    let first_block = decode_block(
        context.archive,
        usize::try_from(first).unwrap_or(usize::MAX),
    )?;
    let first_tx = first_block
        .txs
        .iter()
        .find(|tx| !tx.is_coinbase() && tx.txid() == spender);
    let Some(first_tx) = first_tx else {
        return Ok(true);
    };
    let mut outstanding: Vec<OutPoint> = first_tx
        .outputs
        .iter()
        .enumerate()
        .filter(|(_, txout)| !is_unspendable(&txout.script_pubkey))
        .map(|(vout, _)| OutPoint::new(spender, u32::try_from(vout).unwrap_or(u32::MAX)))
        .collect();
    if outstanding.is_empty() {
        return Ok(true);
    }
    let mut past_first = false;
    for height in first..=repeat {
        let block = decode_block(
            context.archive,
            usize::try_from(height).unwrap_or(usize::MAX),
        )?;
        for tx in &block.txs {
            let is_occurrence = !tx.is_coinbase() && tx.txid() == spender;
            if height == first && !past_first {
                past_first = is_occurrence;
                continue;
            }
            if height == repeat && is_occurrence {
                break;
            }
            for input in &tx.inputs {
                outstanding.retain(|outpoint| *outpoint != input.previous_output);
            }
            if outstanding.is_empty() {
                return Ok(true);
            }
        }
    }
    Ok(outstanding.is_empty())
}
