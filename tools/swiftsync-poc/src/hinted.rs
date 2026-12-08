use std::collections::{HashMap, HashSet};

use bitcoin_rs_consensus::bip30::is_bip30_exception;
use bitcoin_rs_consensus::bip34::check_bip34;
use bitcoin_rs_consensus::bip68::check_sequence_lock;
use bitcoin_rs_consensus::header_rules::{ChainWork, pow, validate_pow};
use bitcoin_rs_consensus::primitives::layout::ParsedBlock;
use bitcoin_rs_consensus::primitives::{
    Block, CompactTarget, Hash256, Header, Network, OutPoint, Tx, TxIn, TxOut, Txid,
};
use bitcoin_rs_consensus::script::VerifyFlags;
use bitcoin_rs_consensus::{
    BlockFacts, BlockRuleContext, ConsensusError, LocktimeRule, MAX_BLOCK_SIGOPS_COST,
    SoftforkState, UtxoView, ValidationEngine, check_coinbase_maturity, locktime_cutoff,
    transaction_sigop_cost, verify_block_rules_precomputed, verify_coinbase_amount, verify_flags,
    verify_transaction, verify_transaction_non_script,
};
use bitcoin_rs_storage::utxo::stats::CoinStats;
use rayon::prelude::*;

use crate::aggregate::{Aggregate, Salt};
use crate::archive::Archive;
use crate::artifact::{Artifacts, HintCoin, Mode};
use crate::error::Error;
use crate::produce::{
    block_height, decode_block, decode_header, is_unspendable, median_time_pasts, needs_lock_time,
};

const PRIME_STRIDE: u64 = 4_294_967_291;

/// Core 31.1 `kernel/chainparams.cpp:87-88`: the mainnet block that keeps
/// P2SH and WITNESS but not TAPROOT.
const TAPROOT_EXCEPTION_MAINNET: Hash256 = Hash256::from_le_bytes(&[
    0xad, 0x95, 0xe3, 0xa1, 0x5e, 0xe5, 0xff, 0xd5, 0x85, 0xc5, 0xe8, 0x1d, 0x44, 0xb5, 0x6a, 0x98,
    0x1e, 0x84, 0x2d, 0x5b, 0xc3, 0x14, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Forward,
    Stride,
}

#[derive(Debug)]
pub struct Report {
    pub mode: Mode,
    pub blocks: usize,
    pub chunks: usize,
    pub transactions: u64,
    pub inputs: u64,
    pub outputs: u64,
    pub aggregate_added: u64,
    pub aggregate_removed: u64,
    pub lock_times: u64,
    pub coinbase_duplicates: usize,
    pub residuals: Vec<Aggregate>,
    pub stats: CoinStats,
}

struct Context<'a> {
    archive: &'a Archive,
    artifacts: &'a Artifacts,
    headers: Vec<(Header, Hash256)>,
    mtp: Vec<u32>,
    salt: Salt,
    network: Network,
}

struct Tally {
    residuals: Vec<Aggregate>,
    stats: CoinStats,
    transactions: u64,
    inputs: u64,
    outputs: u64,
    aggregate_added: u64,
    aggregate_removed: u64,
    lock_times: u64,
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
            lock_times: 0,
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
        self.lock_times = self.lock_times.saturating_add(other.lock_times);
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
/// hints mark spent.
pub fn validate(
    archive: &Archive,
    artifacts: &Artifacts,
    salt: Salt,
    network: Network,
    order: Order,
) -> Result<Report, Error> {
    if !matches!(network, Network::Mainnet | Network::Regtest) {
        return Err(Error::UnsupportedNetwork {
            network: network.identity_name(),
        });
    }
    let blocks = archive.len();
    if artifacts.blocks() != blocks || artifacts.manifest().network_magic != network.magic() {
        return Err(Error::HintShape {
            blocks,
            hinted: artifacts.blocks(),
        });
    }
    let headers = (0..blocks)
        .into_par_iter()
        .map(|height| {
            let header = decode_header(archive, height)?;
            Ok((header, header.compute_hash().0))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if headers.last().map(|(_, hash)| *hash) != Some(artifacts.manifest().tip) {
        return Err(Error::HintTip);
    }
    let times: Vec<u32> = headers.iter().map(|(header, _)| header.time).collect();
    let context = Context {
        archive,
        artifacts,
        mtp: median_time_pasts(&times),
        headers,
        salt,
        network,
    };
    let chunks = artifacts.chunk_count();
    let tally = visit_order(blocks, order)
        .par_iter()
        .try_fold(
            || Tally::new(chunks),
            |mut tally, height| {
                check_block(&context, *height, &mut tally)?;
                Ok::<Tally, Error>(tally)
            },
        )
        .try_reduce(|| Tally::new(chunks), |left, right| Ok(left.merge(right)))?;
    let mut total = Aggregate::ZERO;
    for residual in &tally.residuals {
        total.merge(*residual);
    }
    if !total.is_zero() {
        return Err(Error::AggregateUnbalanced {
            added: tally.aggregate_added,
            removed: tally.aggregate_removed,
        });
    }
    let coinbase_duplicates = check_bip30(context.archive, &context.headers)?;
    let mut stats = tally.stats;
    stats.height = block_height(blocks.saturating_sub(1));
    stats.tx_count = tally.transactions;
    Ok(Report {
        mode: artifacts.mode(),
        blocks,
        chunks,
        transactions: tally.transactions,
        inputs: tally.inputs,
        outputs: tally.outputs,
        aggregate_added: tally.aggregate_added,
        aggregate_removed: tally.aggregate_removed,
        lock_times: tally.lock_times,
        coinbase_duplicates,
        residuals: tally.residuals,
        stats,
    })
}

fn visit_order(blocks: usize, order: Order) -> Vec<usize> {
    match order {
        Order::Forward => (0..blocks).collect(),
        Order::Stride => {
            let count = u64::try_from(blocks).unwrap_or(u64::MAX);
            (0..blocks)
                .map(|index| {
                    u64::try_from(index)
                        .unwrap_or(u64::MAX)
                        .wrapping_mul(PRIME_STRIDE)
                        % count
                })
                .map(|height| usize::try_from(height).unwrap_or(usize::MAX))
                .collect()
        }
    }
}

pub const fn softfork_state(network: Network, height: u32) -> SoftforkState {
    SoftforkState {
        csv_active: network.is_csv_active(height),
        segwit_active: network.is_segwit_active(height),
    }
}

/// Core 31.1 `ContextualCheckBlockHeader`: a block at or above the BIP34,
/// BIP66 or BIP65 height needs version 2, 3 or 4.
pub fn check_version(network: Network, height: u32, version: i32) -> Result<(), Error> {
    for (required, active) in [
        (2, network.is_bip34_active(height)),
        (3, network.is_bip66_active(height)),
        (4, network.is_bip65_active(height)),
    ] {
        if active && version < required {
            return Err(Error::BadVersion {
                height,
                version,
                required,
            });
        }
    }
    Ok(())
}

/// Core 31.1 `GetBlockScriptFlags` (`validation.cpp:2254-2292`).
///
/// P2SH, WITNESS and TAPROOT hold on every block except the two
/// `script_flag_exceptions`; DERSIG, CHECKLOCKTIMEVERIFY, CHECKSEQUENCEVERIFY
/// and NULLDUMMY follow the height as `verify_flags` sets them.
pub fn script_flags(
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
pub fn check_block_rules(
    network: Network,
    height: u32,
    block: &Block,
    facts: &BlockFacts,
) -> Result<(), Error> {
    let consensus = |source| Error::Consensus { height, source };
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
    if header.time <= context.mtp[height - 1] {
        return Err(Error::HeaderTime { height: block });
    }
    check_version(context.network, block, header.version)
}

fn expected_bits(context: &Context<'_>, height: usize, parent: Header) -> CompactTarget {
    let interval = usize::try_from(context.network.retarget_interval()).unwrap_or(usize::MAX);
    if context.network.pow_no_retargeting() || interval == 0 || !height.is_multiple_of(interval) {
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

struct BlockScope<'a> {
    context: &'a Context<'a>,
    height: u32,
    txids: &'a [Txid],
    softforks: SoftforkState,
    previous_mtp: u32,
    positions: std::cell::OnceCell<HashMap<Txid, usize>>,
}

impl BlockScope<'_> {
    fn consensus(&self, source: ConsensusError) -> Error {
        Error::Consensus {
            height: self.height,
            source,
        }
    }

    /// The per-input rules that read the undo coin: spend order, coinbase
    /// maturity and the BIP68 relative lock. Returns whether the input
    /// consumed one carried lock time.
    fn check_spend(
        &self,
        tx: &Tx,
        tx_index: usize,
        input: &TxIn,
        coin: &HintCoin,
    ) -> Result<bool, Error> {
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
            return Err(spend_order(self.height, &outpoint));
        }
        check_coinbase_maturity(coin.coinbase, coin.height, self.height)
            .map_err(|source| self.consensus(source))?;
        if !self.softforks.csv_active {
            return Ok(false);
        }
        let sequence = input.sequence.to_consensus();
        let timed = needs_lock_time(self.context.network, self.height, tx.version, sequence);
        let coin_mtp = if timed {
            self.context.mtp[usize::try_from(coin.height.saturating_sub(1)).unwrap_or(0)]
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
        .map_err(|source| self.consensus(source))?;
        Ok(timed)
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one block's checks in consensus order read best as one pass"
)]
fn check_block(context: &Context<'_>, height: usize, tally: &mut Tally) -> Result<(), Error> {
    check_header(context, height)?;
    let block_number = block_height(height);
    let bytes = context
        .archive
        .block(height)
        .ok_or(Error::MissingBlock { height })?;
    let parsed = ParsedBlock::parse_exact(bytes).map_err(|source| Error::Decode {
        height: block_number,
        source,
    })?;
    let facts = BlockFacts::from_parsed(&parsed);
    let block = parsed.materialize();
    check_block_rules(context.network, block_number, &block, &facts)?;
    let (header, hash) = context.headers[height];
    let softforks = softfork_state(context.network, block_number);
    let previous_mtp = height
        .checked_sub(1)
        .map_or(0, |parent| context.mtp[parent]);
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
    let mode = context.artifacts.mode();
    let (artifact, local) = context
        .artifacts
        .chunk(height)
        .ok_or(Error::MissingBlock { height })?;
    let (first_output, output_count) = artifact
        .outputs(local)
        .ok_or(Error::MissingBlock { height })?;
    let block_outputs: usize = block.txs.iter().map(|tx| tx.outputs.len()).sum();
    if usize::try_from(output_count).ok() != Some(block_outputs) {
        return Err(Error::HintCount {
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
    tally.outputs = tally.outputs.saturating_add(u64::from(output_count));
    if height == 0 {
        return Ok(());
    }
    let residual = &mut tally.residuals[context.artifacts.chunk_index(height)];
    let mut spent = undo.spent.iter();
    let mut output_index = first_output;
    let mut fees = 0_u64;
    let mut coinbase_value = 0_u64;
    let mut sigops = 0_u32;
    let mut prevouts: Vec<(OutPoint, TxOut)> = Vec::new();
    for (tx_index, (tx, txid)) in block.txs.iter().zip(scope.txids).enumerate() {
        let coinbase = tx.is_coinbase();
        prevouts.clear();
        for input in tx.inputs.iter().filter(|_| !coinbase) {
            let coin = spent.next().ok_or(Error::UndoLength {
                height: block_number,
                carried: undo.spent.len(),
                resolved: block_inputs,
            })?;
            if scope.check_spend(tx, tx_index, input, coin)? {
                tally.lock_times = tally.lock_times.saturating_add(1);
            }
            let outpoint = input.previous_output;
            residual.subtract(&context.salt.element(&outpoint, coin));
            tally.aggregate_removed = tally.aggregate_removed.saturating_add(1);
            prevouts.push((outpoint, coin.txout.clone()));
        }
        let mut indexed: HashMap<&OutPoint, &TxOut> = HashMap::with_capacity(prevouts.len());
        for (outpoint, txout) in &prevouts {
            indexed.entry(outpoint).or_insert(txout);
        }
        let view = TxUndoView { prevouts: indexed };
        match mode {
            Mode::Full => verify_transaction(
                tx,
                &view,
                block_number,
                cutoff,
                flags,
                ValidationEngine::Native,
                None,
            ),
            Mode::AssumeValid => {
                verify_transaction_non_script(tx, &view, block_number, cutoff, flags)
            }
        }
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
                    return Err(Error::HintOnUnspendable {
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
            } else {
                let coin = HintCoin {
                    height: block_number,
                    coinbase,
                    txout: mode.carried(txout),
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
            return Err(Error::Overwrite {
                height: block_number,
            });
        }
        residual.subtract(&context.salt.element(outpoint, coin));
        tally.aggregate_removed = tally.aggregate_removed.saturating_add(1);
    }
    Ok(())
}

fn spend_order(height: u32, outpoint: &OutPoint) -> Error {
    Error::SpendOrder {
        height,
        outpoint: format!("{}:{}", { outpoint.txid }, { outpoint.vout }),
    }
}

/// BIP30 (`validation.cpp:2406-2479`): a transaction fails when its txid keeps
/// a spendable unspent output from an earlier block. The archive replays once,
/// in chain order, with one position per block, so forged hints cannot excuse
/// a repeat and each block decodes a single time. The check reads the coins
/// before the repeat block, so a spend inside the repeat block never excuses
/// it. The two exception blocks overwrite instead of failing. A block that
/// repeats a txid inside itself fails as an invalid block.
fn check_bip30(archive: &Archive, headers: &[(Header, Hash256)]) -> Result<usize, Error> {
    let mut unspent: HashMap<Txid, HashMap<u32, u32>> = HashMap::new();
    let mut seen: HashSet<Txid> = HashSet::new();
    let mut coinbase_duplicates = 0_usize;
    for (index, (_, hash)) in headers.iter().enumerate().take(archive.len()) {
        let height = block_height(index);
        let block = decode_block(archive, index)?;
        if height == 0 {
            continue;
        }
        let exception = is_bip30_exception(height, *hash);
        for tx in &block.txs {
            let txid = tx.txid();
            if !exception && unspent.contains_key(&txid) {
                if tx.is_coinbase() {
                    return Err(Error::Bip30 {
                        height,
                        txid: txid.to_string(),
                    });
                }
                return Err(Error::RepeatedTransaction {
                    height,
                    txid: txid.to_string(),
                });
            }
        }
        let mut cleared: HashSet<Txid> = HashSet::new();
        let mut applied: HashSet<Txid> = HashSet::new();
        for tx in &block.txs {
            let txid = tx.txid();
            if !tx.is_coinbase() {
                for input in &tx.inputs {
                    let previous = input.previous_output;
                    let prev_txid = previous.txid;
                    let prev_vout = previous.vout;
                    let empty = if let Some(outputs) = unspent.get_mut(&prev_txid) {
                        outputs.remove(&prev_vout);
                        outputs.is_empty()
                    } else {
                        false
                    };
                    if empty {
                        unspent.remove(&prev_txid);
                    }
                }
            }
            if tx.is_coinbase() && !seen.insert(txid) {
                coinbase_duplicates = coinbase_duplicates.saturating_add(1);
            }
            if !applied.insert(txid) {
                return Err(Error::InvalidBlock {
                    height,
                    check: "duplicate txid",
                });
            }
            if exception && cleared.insert(txid) {
                unspent.remove(&txid);
            }
            for (vout, txout) in tx.outputs.iter().enumerate() {
                if is_unspendable(&txout.script_pubkey) {
                    continue;
                }
                let vout = u32::try_from(vout).unwrap_or(u32::MAX);
                unspent
                    .entry(txid)
                    .or_default()
                    .entry(vout)
                    .and_modify(|count| *count = count.saturating_add(1))
                    .or_insert(1);
            }
        }
    }
    Ok(coinbase_duplicates)
}

#[cfg(test)]
mod tests {
    #![expect(clippy::expect_used, reason = "test setup reads")]

    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header as BitcoinHeader, Version as BlockVersion};
    use bitcoin::consensus::encode::serialize;
    use bitcoin::hashes::Hash as _;
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{
        Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction,
        TxIn, TxMerkleNode, TxOut, Txid, Witness,
    };

    use bitcoin_rs_consensus::primitives::{Hash256, Header, Network};

    use super::check_bip30;
    use crate::archive::Archive;
    use crate::produce::decode_header;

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

    fn archive_of(blocks: &[Block]) -> Archive {
        let dir = tempfile::tempdir().expect("scratch dir");
        let mut bytes = Vec::new();
        for block in blocks {
            let raw = serialize(block);
            bytes.extend_from_slice(&Network::Regtest.magic());
            let len = u32::try_from(raw.len()).expect("block fits");
            bytes.extend_from_slice(&len.to_le_bytes());
            bytes.extend_from_slice(&raw);
        }
        let path = dir.path().join("archive.dat");
        std::fs::write(&path, &bytes).expect("archive writes");
        Archive::read(&path, Network::Regtest).expect("archive reads")
    }

    fn headers_of(archive: &Archive) -> Vec<(Header, Hash256)> {
        (0..archive.len())
            .map(|index| {
                let header = decode_header(archive, index).expect("header decodes");
                (header, header.compute_hash().0)
            })
            .collect()
    }

    #[test]
    fn same_block_duplicate_txid_fails_the_archive_replay() {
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
        let control_archive = archive_of(&control);
        assert!(
            matches!(
                check_bip30(&control_archive, &headers_of(&control_archive)),
                Ok(0)
            ),
            "one copy of each txid replays clean"
        );

        let mut duplicated = prefix;
        duplicated.push(doubled);
        let dup_archive = archive_of(&duplicated);
        let result = check_bip30(&dup_archive, &headers_of(&dup_archive));
        assert!(
            matches!(
                result,
                Err(crate::error::Error::InvalidBlock {
                    height: 3,
                    check: "duplicate txid"
                })
            ),
            "the second copy of a txid in one block is an invalid block, got {result:?}"
        );
    }
}
