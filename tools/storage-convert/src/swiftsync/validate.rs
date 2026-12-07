use std::collections::HashMap;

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

const PRIME_STRIDE: usize = 4_294_967_291;

const TAPROOT_EXCEPTION_MAINNET: Hash256 = Hash256::from_le_bytes(&[
    0xad, 0x95, 0xe3, 0xa1, 0x5e, 0xe5, 0xff, 0xd5, 0x85, 0xc5, 0xe8, 0x1d, 0x44, 0xb5, 0x6a, 0x98,
    0x1e, 0x84, 0x2d, 0x5b, 0xc3, 0x14, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

/// One header-valid chain from genesis: the body, header, hash and median
/// time past of each height.
pub(crate) struct ChainView<'a> {
    pub(crate) bodies: Vec<&'a [u8]>,
    pub(crate) headers: Vec<(Header, Hash256)>,
    pub(crate) mtp: Vec<u32>,
}

pub(crate) struct Validated {
    pub(crate) transactions: u64,
    pub(crate) inputs: u64,
    pub(crate) outputs: u64,
    pub(crate) coinbase_duplicates: usize,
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

struct CoinbaseRecord {
    txid: Txid,
    height: u32,
    spendable: Vec<u32>,
}

struct CoinbaseSpend {
    outpoint: OutPoint,
    created: u32,
    at: u32,
    spender: Txid,
}

struct Tally {
    residuals: Vec<Aggregate>,
    stats: CoinStats,
    transactions: u64,
    inputs: u64,
    outputs: u64,
    aggregate_added: u64,
    aggregate_removed: u64,
    coinbases: Vec<CoinbaseRecord>,
    coinbase_spends: Vec<CoinbaseSpend>,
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
            coinbases: Vec::new(),
            coinbase_spends: Vec::new(),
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
        self.coinbases.extend(other.coinbases);
        self.coinbase_spends.extend(other.coinbase_spends);
        self.overwrites.extend(other.overwrites);
        self.coins.extend(other.coins);
        self.undo.extend(other.undo);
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
    let tally = (0..blocks)
        .into_par_iter()
        .map(|index| index.wrapping_mul(PRIME_STRIDE) % blocks)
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
    let coinbase_duplicates = check_bip30(&context, &tally)?;
    let mut stats = tally.stats;
    stats.height = u32::try_from(blocks.saturating_sub(1)).unwrap_or(u32::MAX);
    stats.tx_count = tally.transactions;
    Ok(Validated {
        transactions: tally.transactions,
        inputs: tally.inputs,
        outputs: tally.outputs,
        coinbase_duplicates,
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

/// The rules that read only the block and its height: `CheckBlock` and the
/// BIP34, witness-commitment and weight parts of `ContextualCheckBlock`.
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

    /// The per-input rules that read the undo coin: spend order, coinbase
    /// maturity and the BIP68 relative lock.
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
            if coin.coinbase {
                tally.coinbase_spends.push(CoinbaseSpend {
                    outpoint,
                    created: coin.height,
                    at: block_number,
                    spender: *txid,
                });
            }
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
        let view = TxUndoView {
            prevouts: &prevouts,
        };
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
        let mut spendable = Vec::new();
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
            spendable.push(vout);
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
        if coinbase {
            tally.coinbases.push(CoinbaseRecord {
                txid: *txid,
                height: block_number,
                spendable,
            });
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

/// BIP30 (`validation.cpp:2406-2479`). A repeated txid starts at a repeated
/// coinbase: a repeated non-coinbase transaction spends only outpoints that
/// exist twice, and the earliest one spends two copies of one repeated
/// coinbase output. So a repeated (outpoint, spender) pair among coinbase spends
/// is the only way a non-coinbase txid repeats; it is refused. Without it, only
/// coinbase outpoints repeat, and the pair check below is exact for them.
fn check_bip30(context: &Context<'_>, tally: &Tally) -> Result<usize, BootstrapError> {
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
    let mut repeated: Vec<&CoinbaseSpend> = tally
        .coinbase_spends
        .iter()
        .filter(|spend| {
            pairs
                .iter()
                .any(|(earlier, _)| earlier.txid == spend.outpoint.txid)
        })
        .collect();
    repeated.sort_unstable_by_key(|spend| {
        let outpoint = spend.outpoint;
        (outpoint.txid, outpoint.vout, spend.spender, spend.at)
    });
    if let Some(pair) = repeated
        .windows(2)
        .find(|pair| pair[0].outpoint == pair[1].outpoint && pair[0].spender == pair[1].spender)
    {
        return Err(BootstrapError::RepeatedTransaction {
            height: pair[1].at,
            txid: pair[1].spender.to_string(),
        });
    }
    let spends: HashMap<(OutPoint, u32), u32> = repeated
        .iter()
        .map(|spend| ((spend.outpoint, spend.created), spend.at))
        .collect();
    let overwrites: HashMap<(OutPoint, u32), u32> = tally
        .overwrites
        .iter()
        .map(|(outpoint, created, at)| ((*outpoint, *created), *at))
        .collect();
    for (earlier, later) in &pairs {
        let later_index = usize::try_from(later.height).unwrap_or(usize::MAX);
        let exception = context
            .chain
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
                return Err(BootstrapError::Bip30 {
                    height: later.height,
                    txid: later.txid.to_string(),
                });
            }
        }
    }
    Ok(pairs.len())
}
