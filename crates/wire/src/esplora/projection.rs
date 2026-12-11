use core::str::FromStr as _;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bitcoin::hex::DisplayHex;
use bitcoin_rs_chain::chain::softfork_state;
use bitcoin_rs_consensus::primitives::{
    Block, BlockHash, Hash256, Header, OutPoint, Tx, TxOut, Txid, deserialize,
};
use bitcoin_rs_consensus::script::{instructions, is_p2sh, is_p2wsh};
use bitcoin_rs_consensus::{BlockRuleContext, check_block_body_binding};
use bitcoin_rs_index::{ScriptHash, TransactionBlock};
use bitcoin_rs_mempool::ScriptHash as MempoolScriptHash;

use crate::context::{AppliedView, Context, ScriptHistoryRecord, ScriptIndexRecord, TxQueryError};
use crate::convert::{self};
use crate::rest::{Response, bad_request, internal_error, not_found, service_unavailable};

use super::http::query_error;
use super::model::{
    BlockValue, ScriptStats, TransactionInput, TransactionOutput, TransactionStatus,
    TransactionValue, UtxoValue,
};

#[derive(Clone, Copy, Debug)]
pub(super) struct Confirmation {
    pub height: u32,
    pub hash: BlockHash,
    pub time: u32,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum TxSource {
    Confirmed,
    Joined,
}

pub(super) struct Prevouts {
    outputs: Vec<(OutPoint, TxOut)>,
    source: TxSource,
}

impl From<Confirmation> for TransactionStatus {
    fn from(value: Confirmation) -> Self {
        Self {
            confirmed: true,
            block_height: Some(value.height),
            block_hash: Some(value.hash.to_string()),
            block_time: Some(value.time),
        }
    }
}

pub(super) struct ConfirmedActivity {
    pub record: ScriptHistoryRecord,
    pub confirmation: Confirmation,
}

pub(super) struct ScriptActivity {
    pub confirmed: Vec<ConfirmedActivity>,
    pub confirmed_funding: Vec<ScriptIndexRecord>,
    pub confirmed_unspent: Vec<ScriptIndexRecord>,
    pub mempool: Vec<Arc<Tx>>,
}

impl ScriptActivity {
    pub(super) fn chain_stats(&self) -> ScriptStats {
        let funded_txo_count = u64::try_from(self.confirmed_funding.len()).unwrap_or(u64::MAX);
        let funded_txo_sum = self
            .confirmed_funding
            .iter()
            .fold(0_u64, |sum, output| sum.saturating_add(output.value));
        let unspent_count = u64::try_from(self.confirmed_unspent.len()).unwrap_or(u64::MAX);
        let unspent_sum = self
            .confirmed_unspent
            .iter()
            .fold(0_u64, |sum, output| sum.saturating_add(output.value));
        ScriptStats {
            tx_count: u64::try_from(self.confirmed.len()).unwrap_or(u64::MAX),
            funded_txo_count,
            funded_txo_sum,
            spent_txo_count: funded_txo_count.saturating_sub(unspent_count),
            spent_txo_sum: funded_txo_sum.saturating_sub(unspent_sum),
        }
    }

    pub(super) fn mempool_stats(&self, script_hash: ScriptHash) -> ScriptStats {
        let mut stats = ScriptStats {
            tx_count: u64::try_from(self.mempool.len()).unwrap_or(u64::MAX),
            ..ScriptStats::default()
        };
        let mut target_outputs = std::collections::BTreeMap::new();
        for output in &self.confirmed_unspent {
            target_outputs.insert((output.txid, output.vout), output.value);
        }
        for transaction in &self.mempool {
            let txid = transaction.txid();
            for (vout, output) in transaction.outputs.iter().enumerate() {
                if ScriptHash::new(&output.script_pubkey) != script_hash {
                    continue;
                }
                stats.funded_txo_count = stats.funded_txo_count.saturating_add(1);
                stats.funded_txo_sum = stats.funded_txo_sum.saturating_add(output.value.to_sat());
                if let Ok(vout) = u32::try_from(vout) {
                    target_outputs.insert((txid, vout), output.value.to_sat());
                }
            }
        }
        for input in self
            .mempool
            .iter()
            .flat_map(|transaction| &transaction.inputs)
        {
            if let Some(value) =
                target_outputs.remove(&(input.previous_output.txid, input.previous_output.vout))
            {
                stats.spent_txo_count = stats.spent_txo_count.saturating_add(1);
                stats.spent_txo_sum = stats.spent_txo_sum.saturating_add(value);
            }
        }
        stats
    }
}

pub(super) struct Projection<'a> {
    pub(super) ctx: &'a Context,
}

impl<'a> Projection<'a> {
    pub(super) const fn new(ctx: &'a Context) -> Self {
        Self { ctx }
    }

    pub(super) fn required_transaction(
        &self,
        text_id: &str,
    ) -> Result<(Tx, Option<Confirmation>), Response> {
        let txid =
            Txid::from_str(text_id).map_err(|_| bad_request("txid must be 64 hex characters"))?;
        self.transaction(&txid)?
            .map(|(tx, status, _)| (tx, status))
            .ok_or_else(not_found)
    }

    pub(super) fn transaction(
        &self,
        txid: &Txid,
    ) -> Result<Option<(Tx, Option<Confirmation>, TxSource)>, Response> {
        if let Some(transaction) = self.ctx.mempool.gateway.read().transaction_by_txid(txid) {
            return Ok(Some(((*transaction).clone(), None, TxSource::Joined)));
        }
        let index = self
            .ctx
            .indexes
            .esplora_tx_index
            .as_ref()
            .ok_or_else(|| service_unavailable("transaction lookup index is disabled"))?;
        index
            .transaction_block(txid)
            .map_err(query_error)?
            .map(|(transaction, block)| {
                let confirmation = self.confirmation_in_block(block)?;
                Ok((transaction, Some(confirmation), TxSource::Confirmed))
            })
            .transpose()
    }

    pub(super) fn confirmed_transaction(&self, txid: &Txid) -> Result<Tx, Response> {
        self.ctx
            .indexes
            .esplora_tx_index
            .as_ref()
            .ok_or_else(|| service_unavailable("transaction lookup index is disabled"))?
            .transaction(txid)
            .map_err(query_error)?
            .ok_or_else(|| service_unavailable("confirming transaction unavailable"))
    }

    pub(super) fn confirmation(&self, txid: &Txid) -> Result<Option<Confirmation>, Response> {
        if self
            .ctx
            .mempool
            .gateway
            .read()
            .transaction_by_txid(txid)
            .is_some()
        {
            return Ok(None);
        }
        let index = self
            .ctx
            .indexes
            .esplora_tx_index
            .as_ref()
            .ok_or_else(|| service_unavailable("transaction lookup index is disabled"))?;
        index
            .transaction_block(txid)
            .map_err(query_error)?
            .map(|(_, block)| self.confirmation_in_block(block))
            .transpose()
    }

    fn confirmation_in_block(&self, block: TransactionBlock) -> Result<Confirmation, Response> {
        let record = self
            .ctx
            .chain
            .block_by_hash(block.hash)
            .filter(|record| record.height == block.height)
            .ok_or_else(|| service_unavailable("confirming block unavailable"))?;
        Ok(Confirmation {
            height: block.height,
            hash: record.hash,
            time: record.time,
        })
    }

    pub(super) fn confirmation_at_height(&self, height: u32) -> Option<Confirmation> {
        let record = self.ctx.chain.block_by_height(height)?;
        Some(Confirmation {
            height,
            hash: record.hash,
            time: record.time,
        })
    }

    pub(super) fn capture_chain_view(&self) -> AppliedView {
        self.ctx.chain.applied_view()
    }

    pub(super) fn ensure_chain_view(&self, expected: &AppliedView) -> Result<(), Response> {
        if expected.is_same_publication(&self.ctx.chain.applied_view()) {
            Ok(())
        } else {
            Err(query_error(TxQueryError::ExpiredView))
        }
    }

    pub(super) fn status_value(confirmation: Option<Confirmation>) -> TransactionStatus {
        confirmation.map_or_else(TransactionStatus::unconfirmed, TransactionStatus::from)
    }

    pub(super) fn block_parents<'t>(&self, block: &'t [Tx], page: &[Tx]) -> HashMap<Txid, &'t Tx> {
        let mut needed: HashSet<_> = page
            .iter()
            .flat_map(|tx| &tx.inputs)
            .map(|input| input.previous_output)
            .filter(|point| !point.is_null())
            .map(|point| point.txid)
            .collect();
        if needed.is_empty() {
            return HashMap::new();
        }
        let mut available = HashMap::new();
        for tx in block {
            let id = tx.txid();
            if needed.remove(&id) {
                available.insert(id, tx);
                if needed.is_empty() {
                    break;
                }
            }
        }
        if !available.is_empty()
            && self
                .ctx
                .indexes
                .esplora_tx_index
                .as_ref()
                .is_some_and(|index| index.index_info().is_ok_and(|info| info.synced))
        {
            available
        } else {
            HashMap::new()
        }
    }

    pub(super) fn transaction_values<'t>(
        &self,
        transactions: impl IntoIterator<Item = (&'t Tx, Option<Confirmation>)>,
        parents: Option<&HashMap<Txid, &Tx>>,
    ) -> Result<(Vec<TransactionValue>, TxSource), Response> {
        let mut values = Vec::new();
        let source = self.visit_transaction_values(transactions, parents, |value| {
            values.push(value);
            Ok(())
        })?;
        Ok((values, source))
    }

    pub(super) fn visit_transaction_values<'t>(
        &self,
        transactions: impl IntoIterator<Item = (&'t Tx, Option<Confirmation>)>,
        parents: Option<&HashMap<Txid, &Tx>>,
        mut emit: impl FnMut(TransactionValue) -> Result<(), Response>,
    ) -> Result<TxSource, Response> {
        let transactions = transactions
            .into_iter()
            .map(|(tx, status)| (tx, status, tx.txid()))
            .collect::<Vec<_>>();
        let selected;
        let parents = match parents {
            Some(parents) => parents,
            None => {
                selected = transactions.iter().map(|(tx, _, id)| (*id, *tx)).collect();
                &selected
            }
        };
        let prevouts = self.resolve_prevouts(
            transactions.iter().map(|(tx, _, _)| *tx),
            parents,
            super::MAX_BATCH_BYTES,
        )?;
        for (tx, status, id) in transactions {
            emit(self.transaction_value(tx, id, status, &prevouts)?)?;
        }
        Ok(prevouts.source)
    }

    pub(super) fn resolve_prevouts<'t>(
        &self,
        transactions: impl Iterator<Item = &'t Tx> + Clone,
        parents: &HashMap<Txid, &Tx>,
        byte_limit: usize,
    ) -> Result<Prevouts, Response> {
        let outpoints = transactions
            .flat_map(|tx| &tx.inputs)
            .map(|input| input.previous_output)
            .filter(|point| !point.is_null());
        let limit_error =
            || service_unavailable("Esplora previous outputs exceed the memory limit");
        let slot_bytes = size_of::<(OutPoint, TxOut)>();
        let max_slots = byte_limit / slot_bytes;
        let count = outpoints.clone().take(max_slots + 1).count();
        if count > max_slots {
            return Err(limit_error());
        }
        let mut outputs = Vec::with_capacity(count);
        let mut remaining = byte_limit
            .checked_sub(outputs.capacity().saturating_mul(slot_bytes))
            .ok_or_else(limit_error)?;
        outputs.extend(outpoints.map(|point| (point, TxOut::default())));
        outputs.sort_unstable_by_key(|(point, _)| (point.txid, point.vout));
        outputs.dedup_by_key(|(point, _)| *point);
        let mut mempool_used = false;
        for points in outputs.chunk_by_mut(|left, right| left.0.txid == right.0.txid) {
            let txid = points[0].0.txid;
            let mut collect = |tx: &Tx| -> Result<(), Response> {
                for (point, previous) in points.iter_mut() {
                    let output = tx
                        .outputs
                        .get(usize::try_from(point.vout).unwrap_or(usize::MAX))
                        .ok_or_else(|| service_unavailable("previous transaction unavailable"))?;
                    remaining = remaining
                        .checked_sub(output.script_pubkey.len())
                        .ok_or_else(limit_error)?;
                    *previous = output.clone();
                }
                Ok(())
            };
            if let Some(tx) = parents.get(&txid) {
                collect(tx)?;
                continue;
            }
            let mempool = self.ctx.mempool.gateway.read().transaction_by_txid(&txid);
            if let Some(tx) = mempool {
                mempool_used = true;
                collect(&tx)?;
            } else {
                let index =
                    self.ctx.indexes.esplora_tx_index.as_ref().ok_or_else(|| {
                        service_unavailable("transaction lookup index is disabled")
                    })?;
                let tx = index
                    .transaction(&txid)
                    .map_err(query_error)?
                    .ok_or_else(|| service_unavailable("previous transaction unavailable"))?;
                collect(&tx)?;
            }
        }
        Ok(Prevouts {
            outputs,
            source: if mempool_used {
                TxSource::Joined
            } else {
                TxSource::Confirmed
            },
        })
    }

    pub(super) fn transaction_value(
        &self,
        transaction: &Tx,
        txid: Txid,
        confirmation: Option<Confirmation>,
        prevouts: &Prevouts,
    ) -> Result<TransactionValue, Response> {
        let mut input_value = 0_u64;
        let mut inputs = Vec::with_capacity(transaction.inputs.len());
        for input in &transaction.inputs {
            let previous_output = input.previous_output;
            let coinbase = previous_output.is_null();
            let previous = if coinbase {
                None
            } else {
                let output = prevouts
                    .outputs
                    .binary_search_by_key(
                        &(previous_output.txid, previous_output.vout),
                        |(point, _)| (point.txid, point.vout),
                    )
                    .ok()
                    .map(|index| &prevouts.outputs[index].1)
                    .ok_or_else(|| service_unavailable("previous transaction unavailable"))?;
                input_value = input_value.saturating_add(output.value.to_sat());
                Some(output)
            };
            let (redeem, witness_script) = inner_scripts(input, previous);
            inputs.push(TransactionInput {
                txid: previous_output.txid.to_string(),
                vout: previous_output.vout,
                prevout: previous.map(|output| self.transaction_output(output)),
                scriptsig: input.script_sig.to_lower_hex_string(),
                scriptsig_asm: convert::script_asm(&input.script_sig),
                witness: (!input.witness.is_empty()).then(|| {
                    input
                        .witness
                        .iter()
                        .map(DisplayHex::to_lower_hex_string)
                        .collect()
                }),
                is_coinbase: coinbase,
                sequence: input.sequence.to_consensus(),
                inner_redeemscript_asm: redeem.as_deref().map(convert::script_asm),
                inner_witnessscript_asm: witness_script.as_deref().map(convert::script_asm),
            });
        }
        let outputs = transaction
            .outputs
            .iter()
            .map(|output| self.transaction_output(output))
            .collect();
        let output_value = transaction.outputs.iter().fold(0_u64, |sum, output| {
            sum.saturating_add(output.value.to_sat())
        });
        Ok(TransactionValue {
            txid: txid.to_string(),
            version: transaction.version,
            locktime: transaction.lock_time.to_consensus(),
            vin: inputs,
            vout: outputs,
            size: u32::try_from(transaction.total_size()).unwrap_or(u32::MAX),
            weight: transaction.weight(),
            fee: input_value.saturating_sub(output_value),
            status: Self::status_value(confirmation),
        })
    }

    pub(super) fn transaction_output(&self, output: &TxOut) -> TransactionOutput {
        let script = &output.script_pubkey;
        TransactionOutput {
            scriptpubkey: script.to_lower_hex_string(),
            scriptpubkey_asm: convert::script_asm(script),
            scriptpubkey_type: esplora_type_name(convert::classify(script)),
            scriptpubkey_address: convert::script_address(script, self.ctx.chain.chain_network),
            value: output.value.to_sat(),
        }
    }

    pub(super) fn block_value(
        &self,
        record: &bitcoin_rs_index::block_log::BlockRecord,
    ) -> Result<BlockValue, Response> {
        let header = record
            .header_bytes()
            .and_then(|bytes| deserialize::<Header>(bytes).ok())
            .ok_or_else(|| service_unavailable("block header unavailable"))?;
        let bytes = self
            .ctx
            .chain
            .block_body_bytes(record)
            .map_err(|_| internal_error("stored block body could not be read"))?
            .ok_or_else(|| service_unavailable("block body unavailable"))?;
        let block = deserialize::<Block>(&bytes)
            .map_err(|_| internal_error("stored block body is corrupt"))?;
        Ok(BlockValue {
            id: record.hash.to_string(),
            height: record.height,
            version: header.version.cast_unsigned(),
            timestamp: header.time,
            tx_count: u32::try_from(block.txs.len()).unwrap_or(u32::MAX),
            size: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
            weight: block.weight(),
            merkle_root: header.merkle_root.to_string(),
            previousblockhash: (header.prev_blockhash != BlockHash::default())
                .then(|| header.prev_blockhash.to_string()),
            mediantime: self
                .ctx
                .chain
                .median_time_past_for_hash(Hash256::from(record.hash))
                .unwrap_or(header.time),
            nonce: header.nonce,
            bits: header.bits.to_consensus(),
            difficulty: self.ctx.chain.difficulty_for_bits(header.bits),
        })
    }

    pub(super) fn block_from_record(
        &self,
        record: bitcoin_rs_index::block_log::BlockRecord,
    ) -> Result<(bitcoin_rs_index::block_log::BlockRecord, Block), Response> {
        let bytes = self
            .ctx
            .chain
            .block_body_bytes(&record)
            .map_err(|_| internal_error("stored block body could not be read"))?
            .ok_or_else(|| service_unavailable("block body unavailable"))?;
        let block = deserialize::<Block>(&bytes)
            .map_err(|_| internal_error("stored block body is corrupt"))?;
        if block.block_hash() != record.hash {
            return Err(internal_error("stored block body identity mismatch"));
        }
        let segwit_active = {
            let tree = self.ctx.chain.block_tree.read();
            let parent = tree
                .node_by_hash(Hash256::from(record.hash))
                .and_then(|node| node.parent);
            softfork_state(&tree, self.ctx.chain.chain_network, parent, record.height).segwit_active
        };
        check_block_body_binding(&block, BlockRuleContext { segwit_active }).map_err(|_| {
            internal_error("stored block transaction or witness commitment mismatch")
        })?;
        Ok((record, block))
    }

    pub(super) fn required_block_record(
        &self,
        text_hash: &str,
    ) -> Result<bitcoin_rs_index::block_log::BlockRecord, Response> {
        let hash = bitcoin_rs_consensus::primitives::Hash256::from_str(text_hash)
            .map_err(|_| bad_request("block hash must be 64 hex characters"))?;
        self.ctx.chain.block_by_hash(hash).ok_or_else(not_found)
    }

    pub(super) fn script_activity(
        &self,
        script_hash: ScriptHash,
    ) -> Result<ScriptActivity, Response> {
        let index = self
            .ctx
            .indexes
            .script_index
            .as_ref()
            .ok_or_else(|| service_unavailable("script index is disabled"))?;
        let snapshot = index.history_snapshot(script_hash).map_err(query_error)?;
        let mut confirmations = std::collections::HashMap::<u32, Confirmation>::new();
        let mut confirmed = snapshot
            .history
            .into_iter()
            .map(|record| {
                let confirmation = match confirmations.entry(record.height) {
                    std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let confirmation = self
                            .confirmation_at_height(record.height)
                            .ok_or_else(|| service_unavailable("confirming block unavailable"))?;
                        *entry.insert(confirmation)
                    }
                };
                Ok(ConfirmedActivity {
                    record,
                    confirmation,
                })
            })
            .collect::<Result<Vec<_>, Response>>()?;
        confirmed.sort_by(|left, right| {
            right
                .record
                .height
                .cmp(&left.record.height)
                .then_with(|| right.record.txid.cmp(&left.record.txid))
        });

        let confirmed_unspent = index.unspent_outputs(script_hash).map_err(query_error)?;
        let mempool = self.mempool_activity(script_hash, &confirmed_unspent)?;
        Ok(ScriptActivity {
            confirmed,
            confirmed_funding: snapshot.funding,
            confirmed_unspent,
            mempool,
        })
    }

    pub(super) fn confirmed_history_page(
        &self,
        script_hash: ScriptHash,
        cursor: Option<Txid>,
        limit: usize,
    ) -> Result<Vec<ScriptHistoryRecord>, Response> {
        let index = self
            .ctx
            .indexes
            .script_index
            .as_ref()
            .ok_or_else(|| service_unavailable("script index is disabled"))?;
        let page = index
            .confirmed_history_page(script_hash, cursor, limit)
            .map_err(query_error)?;
        if cursor.is_some() && !page.cursor_found {
            return Ok(index
                .confirmed_history_page(script_hash, None, limit)
                .map_err(query_error)?
                .records);
        }
        Ok(page.records)
    }

    pub(super) fn mempool_activity_for(
        &self,
        script_hash: ScriptHash,
    ) -> Result<Vec<Arc<Tx>>, Response> {
        let index = self
            .ctx
            .indexes
            .script_index
            .as_ref()
            .ok_or_else(|| service_unavailable("script index is disabled"))?;
        let confirmed_unspent = index.unspent_outputs(script_hash).map_err(query_error)?;
        self.mempool_activity(script_hash, &confirmed_unspent)
    }

    pub(super) fn script_utxos(&self, script_hash: ScriptHash) -> Result<Vec<UtxoValue>, Response> {
        let mut confirmed = self
            .ctx
            .indexes
            .script_index
            .as_ref()
            .ok_or_else(|| service_unavailable("script index is disabled"))?
            .unspent_outputs(script_hash)
            .map_err(query_error)?;
        let mempool_hash = MempoolScriptHash::from_byte_array(script_hash.to_byte_array());
        let funding = {
            let pool = self.ctx.mempool.gateway.read();
            confirmed
                .retain(|record| !pool.is_outpoint_spent(&OutPoint::new(record.txid, record.vout)));
            pool.entries_funding_script(mempool_hash)
                .map(|entry| {
                    let spent = (0..entry.tx.outputs.len())
                        .filter_map(|position| u32::try_from(position).ok())
                        .map(|vout| pool.is_outpoint_spent(&OutPoint::new(entry.txid, vout)))
                        .collect::<Vec<_>>();
                    (entry.txid, Arc::clone(&entry.tx), spent)
                })
                .collect::<Vec<_>>()
        };
        let mut confirmations: std::collections::HashMap<u32, Confirmation> =
            std::collections::HashMap::new();
        let mut outputs = confirmed
            .into_iter()
            .map(|record| {
                let status = if let Some(confirmation) = confirmations.get(&record.height) {
                    TransactionStatus::from(*confirmation)
                } else {
                    let confirmation = self
                        .confirmation_at_height(record.height)
                        .ok_or_else(|| service_unavailable("funding block unavailable"))?;
                    confirmations.insert(record.height, confirmation);
                    TransactionStatus::from(confirmation)
                };
                Ok(UtxoValue {
                    txid: record.txid.to_string(),
                    vout: record.vout,
                    status,
                    value: record.value,
                })
            })
            .collect::<Result<Vec<_>, Response>>()?;
        for (txid, transaction, spent) in &funding {
            for (position, vout, output) in Self::outputs_paying(transaction, mempool_hash) {
                if spent[position] {
                    continue;
                }
                outputs.push(UtxoValue {
                    txid: txid.to_string(),
                    vout,
                    status: TransactionStatus::unconfirmed(),
                    value: output.value.to_sat(),
                });
            }
        }
        Ok(outputs)
    }

    fn mempool_activity(
        &self,
        script_hash: ScriptHash,
        confirmed_unspent: &[ScriptIndexRecord],
    ) -> Result<Vec<Arc<Tx>>, Response> {
        let mempool_hash = MempoolScriptHash::from_byte_array(script_hash.to_byte_array());
        let (sequence, funders) = {
            let pool = self.ctx.mempool.gateway.read();
            let sequence = pool.sequence_number();
            let funders = pool
                .entries_funding_script(mempool_hash)
                .map(|entry| (entry.txid, entry.time, Arc::clone(&entry.tx)))
                .collect::<Vec<_>>();
            (sequence, funders)
        };
        #[cfg(test)]
        crate::esplora::tests::gate_mempool_activity_for_tests();
        let mut outputs = confirmed_unspent
            .iter()
            .map(|record| (record.txid, record.vout))
            .collect::<std::collections::BTreeSet<_>>();
        for (txid, _time, transaction) in &funders {
            outputs.extend(
                Self::outputs_paying(transaction, mempool_hash).map(|(_, vout, _)| (*txid, vout)),
            );
        }
        let spenders = {
            let pool = self.ctx.mempool.gateway.read();
            let current_sequence = pool.sequence_number();
            if current_sequence != sequence {
                return Err(query_error(TxQueryError::Retry(
                    bitcoin_rs_index::RetryReason::TipMoved {
                        expected_revision: sequence,
                        current_revision: current_sequence,
                    },
                )));
            }
            outputs
                .iter()
                .filter_map(|(txid, vout)| {
                    let Ok(Some(spender)) = pool.outpoint_spender(OutPoint::new(*txid, *vout))
                    else {
                        return None;
                    };
                    Some((
                        (*txid, *vout),
                        (
                            spender.entry.time,
                            spender.entry.txid,
                            Arc::clone(&spender.entry.tx),
                        ),
                    ))
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let mut selected = std::collections::BTreeMap::new();
        for (txid, time, transaction) in &funders {
            selected.insert(*txid, (*time, Arc::clone(transaction)));
        }
        for (txid, vout) in &outputs {
            if let Some((time, spender_txid, transaction)) = spenders.get(&(*txid, *vout)) {
                selected.insert(*spender_txid, (*time, Arc::clone(transaction)));
            }
        }
        let mut entries = selected
            .into_iter()
            .map(|(txid, (time, transaction))| (time, txid, transaction))
            .collect::<Vec<_>>();
        entries.sort_unstable_by(|left, right| {
            right.0.cmp(&left.0).then_with(|| right.1.cmp(&left.1))
        });
        Ok(entries
            .into_iter()
            .map(|(_, _, transaction)| transaction)
            .collect())
    }

    fn outputs_paying(
        transaction: &Tx,
        script: MempoolScriptHash,
    ) -> impl Iterator<Item = (usize, u32, &TxOut)> {
        transaction
            .outputs
            .iter()
            .enumerate()
            .filter_map(move |(position, output)| {
                let vout = u32::try_from(position).ok()?;
                (MempoolScriptHash::from_script(&output.script_pubkey) == script)
                    .then_some((position, vout, output))
            })
    }
}

const fn esplora_type_name(shape: convert::ScriptShape) -> &'static str {
    match shape {
        convert::ScriptShape::Empty => "empty",
        convert::ScriptShape::Nonstandard | convert::ScriptShape::WitnessUnknown => "unknown",
        convert::ScriptShape::Pubkey => "p2pk",
        convert::ScriptShape::PubkeyHash => "p2pkh",
        convert::ScriptShape::ScriptHash => "p2sh",
        convert::ScriptShape::Multisig => "multisig",
        convert::ScriptShape::NullData => "op_return",
        convert::ScriptShape::WitnessV0KeyHash => "v0_p2wpkh",
        convert::ScriptShape::WitnessV0ScriptHash => "v0_p2wsh",
        convert::ScriptShape::WitnessV1Taproot => "v1_p2tr",
        convert::ScriptShape::Anchor => "anchor",
    }
}

fn inner_scripts(
    input: &bitcoin_rs_consensus::primitives::TxIn,
    prevout: Option<&TxOut>,
) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let redeem = prevout
        .filter(|output| is_p2sh(&output.script_pubkey))
        .and_then(|_| instructions(&input.script_sig).last())
        .and_then(Result::ok)
        .and_then(|instruction| match instruction {
            bitcoin_rs_consensus::script::Instruction::PushBytes(bytes) => Some(bytes.to_vec()),
            bitcoin_rs_consensus::script::Instruction::Op(_) => None,
        });
    let is_witness_script = prevout.is_some_and(|output| is_p2wsh(&output.script_pubkey))
        || redeem.as_deref().is_some_and(is_p2wsh);
    let witness_script = is_witness_script
        .then(|| input.witness.last())
        .flatten()
        .map(<[u8]>::to_vec);
    (redeem, witness_script)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convert::fixtures;
    use bitcoin_rs_consensus::primitives::Amount;

    #[test]
    fn esplora_type_name_matches_dialect_for_every_shape() {
        let expected: &[&str] = &[
            "empty",
            "unknown",
            "p2pk",
            "p2pkh",
            "p2sh",
            "multisig",
            "op_return",
            "v0_p2wpkh",
            "v0_p2wsh",
            "v1_p2tr",
            "anchor",
            "unknown",
        ];
        let cases = fixtures::by_shape();
        assert_eq!(cases.len(), expected.len());
        for ((shape, script), name) in cases.iter().zip(expected) {
            assert_eq!(convert::classify(script), *shape, "classify {script:?}");
            assert_eq!(esplora_type_name(*shape), *name);
        }
    }

    fn txout(script: Vec<u8>) -> TxOut {
        TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: script.into(),
        }
    }

    // API-09, WF-02
    #[test]
    fn prevout_budget_includes_duplicate_input_slots_and_referenced_scripts() {
        let parent = Tx {
            outputs: vec![txout(vec![0x51; 8])],
            ..Tx::default()
        };
        let input = bitcoin_rs_consensus::primitives::TxIn {
            previous_output: OutPoint::new(parent.txid(), 0),
            ..Default::default()
        };
        let child = Tx {
            inputs: vec![input; 2],
            ..Tx::default()
        };
        let parents = HashMap::from([(parent.txid(), &parent)]);
        let ctx = Context::new();
        let projection = Projection::new(&ctx);
        let required = 2 * size_of::<(OutPoint, TxOut)>() + 8;
        let resolve = |budget| projection.resolve_prevouts([&child].into_iter(), &parents, budget);
        assert!(matches!(resolve(required - 1), Err(response) if response.status == 503));
        assert!(matches!(resolve(required), Ok(prevouts) if prevouts.outputs.len() == 1));
    }

    #[test]
    fn transaction_output_names_bare_multisig_and_anchor() {
        let ctx = Context::new();
        let projection = Projection::new(&ctx);
        let multi = projection.transaction_output(&txout(fixtures::multisig()));
        assert_eq!(multi.scriptpubkey_type, "multisig");
        let anchored = projection.transaction_output(&txout(fixtures::anchor()));
        assert_eq!(anchored.scriptpubkey_type, "anchor");
        assert_eq!(anchored.scriptpubkey, "51024e73");
        assert_eq!(
            anchored.scriptpubkey_address.as_deref(),
            Some("bc1pfeessrawgf")
        );
    }

    #[test]
    fn transaction_output_renders_address_through_the_shared_seam() {
        let mut script = vec![0x00, 0x14];
        script.extend([
            0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3,
            0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6,
        ]);
        let ctx = Context::new();
        let output = Projection::new(&ctx).transaction_output(&txout(script));
        assert_eq!(output.scriptpubkey_type, "v0_p2wpkh");
        assert_eq!(
            output.scriptpubkey_address.as_deref(),
            Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
        );
    }
}
