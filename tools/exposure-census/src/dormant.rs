use std::io::{BufRead, BufReader, Read};
use std::num::NonZeroU32;
use std::path::Path;

use bitcoin_rs_consensus::primitives::layout::ParsedTransaction;
use bitcoin_rs_consensus::primitives::{Amount, OutPoint, Txid, deserialize, hex};
use bitcoin_rs_consensus::script::opcode;
use bitcoin_rs_consensus::{
    MAX_BLOCK_SERIALIZED_SIZE, MAX_BLOCK_WEIGHT, MAX_SCRIPT_SIZE, UtxoCoin, WITNESS_SCALE_FACTOR,
};
use bitcoin_rs_storage::CoinStore;
use bitcoin_rs_storage::utxo::contract::resolve_coin_entries;
use hashbrown::{HashMap, HashSet};
use serde::Serialize;

use crate::census::{Error, Totals, open_input};
use crate::classify::p2pk;

const MAX_TRANSACTIONS: usize = 10_000;
const MAX_TEXT_BYTES: u64 = 32 << 20;
const MAX_LINE_BYTES: u64 = 64 + 1 + 2 * MAX_BLOCK_SERIALIZED_SIZE + 2;

#[derive(Serialize)]
pub(crate) struct Dormant {
    min_blocks: NonZeroU32,
    tip: Totals,
    mempool: Totals,
}

impl Dormant {
    pub(crate) fn new(min_blocks: NonZeroU32) -> Self {
        Self {
            min_blocks,
            tip: Totals::default(),
            mempool: Totals::default(),
        }
    }

    pub(crate) fn observe_tip(&mut self, height: u32, coin: &UtxoCoin) -> Result<(), Error> {
        count(&mut self.tip, self.min_blocks, height, coin)
    }

    pub(crate) fn observe_mempool(
        &mut self,
        Mempool(pool): Mempool,
        coins: &CoinStore,
        anchor: u32,
    ) -> Result<(), Error> {
        let height = anchor.checked_add(1).ok_or(Error::Overflow)?;
        let mut confirmed = Vec::new();
        for tx in pool.values() {
            confirmed.clear();
            let mut inputs = tx.resolve_parents(&pool, &mut confirmed)?;
            for batch in confirmed.chunks(64) {
                for entry in resolve_coin_entries(coins, batch)? {
                    let coin =
                        entry.ok_or_else(|| Error::Input("missing mempool prevout".into()))?;
                    count(&mut self.mempool, self.min_blocks, height, &coin)?;
                    inputs = add_value(inputs, coin.txout.value.to_sat())?;
                }
            }
            if inputs < tx.total {
                return Err(Error::Input("mempool outputs exceed inputs".into()));
            }
        }
        Ok(())
    }
}

fn spendable(script: &[u8]) -> bool {
    script.first() != Some(&opcode::OP_RETURN) && script.len() <= MAX_SCRIPT_SIZE
}

fn count(
    totals: &mut Totals,
    min_blocks: NonZeroU32,
    height: u32,
    coin: &UtxoCoin,
) -> Result<(), Error> {
    let script = coin.txout.script_pubkey.as_bytes();
    if coin.height > height || coin.txout.value > Amount::MAX_MONEY || !spendable(script) {
        return Err(Error::Input("invalid spent output".into()));
    }
    if height - coin.height >= min_blocks.get() && p2pk(script) == Some(true) {
        totals.add(coin.txout.value.to_sat())?;
    }
    Ok(())
}

fn add_value(sum: u64, value: u64) -> Result<u64, Error> {
    sum.checked_add(value)
        .filter(|&total| total <= Amount::MAX_MONEY.to_sat())
        .ok_or_else(|| Error::Input("mempool amount out of range".into()))
}

struct Pending {
    inputs: Vec<OutPoint>,
    outputs: Vec<Option<u64>>,
    total: u64,
}

impl Pending {
    fn parse(tx: &ParsedTransaction<'_>, spent: &mut HashSet<OutPoint>) -> Result<Self, Error> {
        let identity = tx.identity();
        let weight = u64::from(identity.base_size()) * (WITNESS_SCALE_FACTOR - 1)
            + u64::from(identity.total_size());
        if weight > MAX_BLOCK_WEIGHT || tx.inputs().is_empty() || tx.outputs().is_empty() {
            return Err(Error::Input("invalid mempool transaction size".into()));
        }
        let bytes = |span| {
            tx.span_bytes(span)
                .ok_or_else(|| Error::Input("invalid transaction field".into()))
        };
        let mut inputs = Vec::with_capacity(tx.inputs().len());
        for input in tx.inputs() {
            let prev: OutPoint = deserialize(bytes(input.outpoint())?)?;
            if prev.is_null() || !spent.insert(prev) {
                return Err(Error::Input("null or duplicate mempool spend".into()));
            }
            inputs.push(prev);
        }
        let mut outputs = Vec::with_capacity(tx.outputs().len());
        let mut total = 0;
        for output in tx.outputs() {
            let amount = bytes(output.value())?
                .try_into()
                .map_err(|_| Error::Input("invalid transaction amount".into()))?;
            let value = u64::from_le_bytes(amount);
            total = add_value(total, value)?;
            outputs.push(spendable(bytes(output.script_pubkey())?).then_some(value));
        }
        Ok(Self {
            inputs,
            outputs,
            total,
        })
    }

    fn resolve_parents(
        &self,
        pool: &HashMap<Txid, Self>,
        confirmed: &mut Vec<OutPoint>,
    ) -> Result<u64, Error> {
        let mut value = 0;
        for prev in &self.inputs {
            let Some(parent) = pool.get(&prev.txid) else {
                confirmed.push(*prev);
                continue;
            };
            let amount = usize::try_from(prev.vout)
                .ok()
                .and_then(|index| parent.outputs.get(index))
                .copied()
                .flatten()
                .ok_or_else(|| Error::Input("invalid unconfirmed prevout".into()))?;
            value = add_value(value, amount)?;
        }
        Ok(value)
    }
}

pub(crate) struct Mempool(HashMap<Txid, Pending>);

pub(crate) fn read_mempool(path: &Path) -> Result<Mempool, Error> {
    let mut reader = BufReader::new(open_input(path)?).take(MAX_TEXT_BYTES + 1);
    let mut line = String::new();
    let mut pool = HashMap::new();
    let mut spent = HashSet::new();
    loop {
        line.clear();
        let read = reader
            .by_ref()
            .take(MAX_LINE_BYTES + 1)
            .read_line(&mut line)?;
        if read == 0 {
            return Ok(Mempool(pool));
        }
        if reader.limit() == 0 || pool.len() == MAX_TRANSACTIONS {
            return Err(Error::Input("mempool export exceeds limit".into()));
        }
        let text = line.strip_suffix('\n').unwrap_or(&line);
        let text = text.strip_suffix('\r').unwrap_or(text);
        let (id, raw) = text
            .split_once(' ')
            .ok_or_else(|| Error::Input("expected mempool txid and transaction hex".into()))?;
        let txid: Txid = id.parse()?;
        if u64::try_from(raw.len()).map_err(|_| Error::Overflow)? > 2 * MAX_BLOCK_SERIALIZED_SIZE {
            return Err(Error::Input("oversized mempool transaction".into()));
        }
        let bytes = hex::hex_decode(raw)?;
        let tx = ParsedTransaction::parse_exact(&bytes)?;
        if tx.txid() != txid || pool.contains_key(&txid) {
            return Err(Error::Input("mismatched or duplicate mempool txid".into()));
        }
        pool.insert(txid, Pending::parse(&tx, &mut spent)?);
    }
}
