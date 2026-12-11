use crate::mining::pool::ledger as pool_ledger;
use crate::mining::pool::ledger::{
    CancelBasis, Hash32, LedgerError, MinerId, PayoutBatch, PayoutPolicy, PayoutReceipt,
    PoolLedgerStore,
};
use bitcoin_rs_chain::quarantine::ClearGuard;
use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _, Value, json};
use std::sync::Arc;

use crate::{context::Context, error::RpcError};

fn ledger(ctx: &Context) -> Result<&dyn PoolLedgerStore, RpcError> {
    ctx.pool
        .operator
        .as_ref()
        .map(|owner| owner.ledger())
        .ok_or(RpcError::MethodDisabled("Pool service is disabled"))
}

fn payout_ledger(ctx: &Context) -> Result<(&dyn PoolLedgerStore, ClearGuard<'_>), RpcError> {
    let ledger = ledger(ctx)?;
    let clear = ctx.chain.consensus_quarantine.clear_guard().ok_or_else(|| {
        RpcError::Internal(
            "consensus quarantine is set; this node refuses payout batch preparation, export, receipts, and cancellation until an operator clears it"
                .to_owned(),
        )
    })?;
    Ok((ledger, clear))
}

fn params(params: &Value, min: usize, max: usize) -> Result<&sonic_rs::Array, RpcError> {
    let values = params.as_array().ok_or(RpcError::InvalidParams(
        "Expected positional parameter array",
    ))?;
    if values.len() < min || values.len() > max {
        return Err(RpcError::InvalidParams(
            "Incorrect number of pool parameters",
        ));
    }
    Ok(values)
}

fn number(value: &Value) -> Result<u64, RpcError> {
    value
        .as_u64()
        .ok_or(RpcError::InvalidParams("Expected unsigned integer"))
}

fn bytes(value: &Value, max: usize) -> Result<Vec<u8>, RpcError> {
    let text = value
        .as_str()
        .ok_or(RpcError::InvalidParams("Expected hexadecimal string"))?;
    if text.len() > max.saturating_mul(2) {
        return Err(RpcError::InvalidParams(
            "Hexadecimal payload length is invalid",
        ));
    }
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(RpcError::InvalidParams(
            "Hexadecimal payload length is invalid",
        ));
    }
    pairs
        .iter()
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            };
            digit(pair[0])
                .zip(digit(pair[1]))
                .map(|(a, b)| a * 16 + b)
                .ok_or(RpcError::InvalidParams("Invalid hexadecimal payload"))
        })
        .collect()
}

fn hash(value: &Value) -> Result<Hash32, RpcError> {
    bytes(value, 32)?
        .try_into()
        .map_err(|_| RpcError::InvalidParams("Expected exactly 32 bytes"))
}

fn failure(error: &LedgerError) -> RpcError {
    match error {
        LedgerError::InvalidInput(_)
        | LedgerError::Receipt(_)
        | LedgerError::Codec(_)
        | LedgerError::UnknownBatch(_)
        | LedgerError::IllegalTransition { .. } => RpcError::InvalidParameter(error.to_string()),
        _ => RpcError::Internal(error.to_string()),
    }
}

fn batch(batch: &PayoutBatch) -> Value {
    json!({"batch_id": bitcoin_rs_consensus::primitives::hex::hex_encode(&batch.id), "sequence": batch.seq,
    "state": match batch.state {
        pool_ledger::BatchState::Prepared => "prepared",
        pool_ledger::BatchState::ExternallySigned => "externally_signed",
        pool_ledger::BatchState::Broadcast => "broadcast",
        pool_ledger::BatchState::Confirmed => "confirmed",
        pool_ledger::BatchState::Cancelled => "cancelled",
        pool_ledger::BatchState::Failed => "failed",
    }, "revision": batch.rev,
    "total_sat": batch.total_sat, "outputs": batch.outputs.iter().map(|output|
        json!({"account": output.account.0, "script_pubkey": bitcoin_rs_consensus::primitives::hex::hex_encode(&output.script_pubkey),
            "amount_sat": output.amount_sat})).collect::<Vec<_>>(),
    "transactions": batch.transactions.iter().map(|tx| bitcoin_rs_consensus::primitives::hex::hex_encode(&tx.txid)).collect::<Vec<_>>(),
    "broadcast_txid": batch.broadcast_txid.map(|id| bitcoin_rs_consensus::primitives::hex::hex_encode(&id)),
    "confirmation": batch.confirmation.map(|value| json!({
        "txid": bitcoin_rs_consensus::primitives::hex::hex_encode(&value.txid),
        "block_hash": bitcoin_rs_consensus::primitives::hex::hex_encode(&value.block_hash), "height": value.height})),
    "closure": batch.closure.map(|value| match value {
        pool_ledger::Closure::Cancelled(basis) => json!({
            "state": "cancelled", "basis": match basis {
                CancelBasis::NeverHandedToSigner => "never_handed_to_signer",
                CancelBasis::SignerRevoked => "signer_revoked",
            }}),
        pool_ledger::Closure::Failed { conflicting_txid } => json!({
            "state": "failed", "conflicting_txid": bitcoin_rs_consensus::primitives::hex::hex_encode(&conflicting_txid)}),
    })})
}

pub(crate) fn registerpoolaccount(ctx: &Arc<Context>, input: &Value) -> Result<Value, RpcError> {
    let ledger = ledger(ctx)?;
    let p = params(input, 2, 2)?;
    let account = MinerId(number(&p[0])?);
    let script = bytes(&p[1], 10_000)?;
    ledger
        .set_payout_script(account, script.clone())
        .map_err(|error| failure(&error))?;
    Ok(
        json!({"account": account.0, "script_pubkey": bitcoin_rs_consensus::primitives::hex::hex_encode(&script)}),
    )
}

pub(crate) fn preparepayoutbatch(ctx: &Arc<Context>, input: &Value) -> Result<Value, RpcError> {
    let (ledger, _clear) = payout_ledger(ctx)?;
    let p = params(input, 3, 3)?;
    let policy = PayoutPolicy {
        min_payout_sat: number(&p[1])?,
        max_outputs: usize::try_from(number(&p[2])?)
            .map_err(|_| RpcError::InvalidParams("Output count out of range"))?,
    };
    let configured = ctx
        .pool
        .operator
        .as_ref()
        .ok_or(RpcError::MethodDisabled("Pool service is disabled"))?
        .payout_policy();
    if policy.min_payout_sat < configured.min_payout_sat
        || policy.max_outputs > configured.max_outputs.min(pool_ledger::MAX_BATCH_OUTPUTS)
    {
        return Err(RpcError::InvalidParameter(
            "Requested payout policy exceeds configured pool limits".to_owned(),
        ));
    }
    let Some(prepared) = ledger
        .prepare_payout_batch(hash(&p[0])?, policy)
        .map_err(|error| failure(&error))?
    else {
        return Ok(Value::new_null());
    };
    let request = ledger
        .request_for(&prepared.id)
        .map_err(|error| failure(&error))?;
    Ok(
        json!({"batch": batch(&prepared), "request": bitcoin_rs_consensus::primitives::hex::hex_encode(&request.encode().map_err(|error| failure(&error))?)}),
    )
}

pub(crate) fn getpayoutrequest(ctx: &Arc<Context>, input: &Value) -> Result<Value, RpcError> {
    let (ledger, _clear) = payout_ledger(ctx)?;
    let p = params(input, 1, 1)?;
    let request = ledger
        .request_for(&hash(&p[0])?)
        .map_err(|error| failure(&error))?;
    Ok(
        json!({"batch_id": bitcoin_rs_consensus::primitives::hex::hex_encode(&request.batch_id),
        "request": bitcoin_rs_consensus::primitives::hex::hex_encode(&request.encode().map_err(|error| failure(&error))?)}),
    )
}

pub(crate) fn recordpayoutreceipt(ctx: &Arc<Context>, input: &Value) -> Result<Value, RpcError> {
    let (ledger, _clear) = payout_ledger(ctx)?;
    let p = params(input, 1, 1)?;
    let receipt = PayoutReceipt::decode(&bytes(&p[0], pool_ledger::MAX_RAW_TX_BYTES + 128)?)
        .map_err(|error| failure(&error))?;
    Ok(batch(
        &ledger
            .record_signed(&receipt)
            .map_err(|error| failure(&error))?,
    ))
}

pub(crate) fn getpayoutbatch(ctx: &Arc<Context>, input: &Value) -> Result<Value, RpcError> {
    let ledger = ledger(ctx)?;
    let p = params(input, 1, 1)?;
    Ok(ledger
        .batch(&hash(&p[0])?)
        .map_err(|error| failure(&error))?
        .as_ref()
        .map_or_else(Value::new_null, batch))
}

pub(crate) fn cancelpayoutbatch(ctx: &Arc<Context>, input: &Value) -> Result<Value, RpcError> {
    let (ledger, _clear) = payout_ledger(ctx)?;
    let p = params(input, 2, 2)?;
    let basis = match p[1].as_str() {
        Some("never_handed_to_signer") => CancelBasis::NeverHandedToSigner,
        Some("signer_revoked") => CancelBasis::SignerRevoked,
        _ => {
            return Err(RpcError::InvalidParams(
                "Cancellation requires never_handed_to_signer or signer_revoked",
            ));
        }
    };
    Ok(batch(
        &ledger
            .cancel_prepared(&hash(&p[0])?, basis)
            .map_err(|error| failure(&error))?,
    ))
}

pub(crate) fn getpoolbalances(ctx: &Arc<Context>, input: &Value) -> Result<Value, RpcError> {
    let ledger = ledger(ctx)?;
    let p = params(input, 1, 1)?;
    let account = MinerId(number(&p[0])?);
    let balance = ledger.balance(account).map_err(|error| failure(&error))?;
    Ok(
        json!({"account": account.0, "available_sat": balance.available_sat,
        "reserved_sat": balance.reserved_sat, "paid_sat": balance.paid_sat,
        "deficit_sat": balance.deficit_sat,
        "script_pubkey": ledger.payout_script(account).map_err(|error| failure(&error))?.map(|script| bitcoin_rs_consensus::primitives::hex::hex_encode(&script))}),
    )
}

pub(crate) fn getpoolrounds(ctx: &Arc<Context>, input: &Value) -> Result<Value, RpcError> {
    let ledger = ledger(ctx)?;
    let p = params(input, 1, 2)?;
    let first = number(&p[0])?;
    let count = p.get(1).map(number).transpose()?.unwrap_or(100);
    if first == 0 || count > 1000 {
        return Err(RpcError::InvalidParams(
            "Round start must be positive and count at most 1000",
        ));
    }
    let mut rounds = Vec::new();
    for offset in 0..count {
        let id = first
            .checked_add(offset)
            .ok_or(RpcError::InvalidParams("Round range overflow"))?;
        let Some(round) = ledger.round(id).map_err(|error| failure(&error))? else {
            break;
        };
        rounds.push(json!({"round": round.id, "block_hash": bitcoin_rs_consensus::primitives::hex::hex_encode(&round.block_hash),
            "height": round.height, "state": match round.state {
                pool_ledger::RoundState::Pending => "pending",
                pool_ledger::RoundState::Immature => "immature",
                pool_ledger::RoundState::Matured => "matured",
                pool_ledger::RoundState::Orphaned => "orphaned",
            },
            "reward_fixed": round.reward_fixed, "gross_sat": round.gross_sat,
            "pool_fee_sat": round.pool_fee_sat, "net_sat": round.net_sat,
            "window_work": round.window_work_total.to_string(), "solving_sequence": round.solving_seq}));
    }
    Ok(json!(rounds))
}

pub(crate) fn getpoolinfo(ctx: &Arc<Context>, input: &Value) -> Result<Value, RpcError> {
    let ledger = ledger(ctx)?;
    params(input, 0, 0)?;
    let audit = ledger.audit_tail(20).map_err(|error| failure(&error))?;
    Ok(json!({"reward_model": "PPLNS", "external_signer": true,
        "window_work": ledger.config().window_work.to_string(),
        "share_count": ledger.share_count().map_err(|error| failure(&error))?,
        "audit_tail": audit.iter().map(|record| json!({"sequence": record.seq,
            "kind": match record.kind {
                pool_ledger::AuditKind::SharesPruned => "shares_pruned",
                pool_ledger::AuditKind::RoundRecorded => "round_recorded",
                pool_ledger::AuditKind::RewardFixed => "reward_fixed",
                pool_ledger::AuditKind::RoundMatured => "round_matured",
                pool_ledger::AuditKind::RoundOrphaned => "round_orphaned",
                pool_ledger::AuditKind::RoundRevived => "round_revived",
                pool_ledger::AuditKind::PayoutScriptSet => "payout_script_set",
                pool_ledger::AuditKind::BatchPrepared => "batch_prepared",
                pool_ledger::AuditKind::BatchSigned => "batch_signed",
                pool_ledger::AuditKind::BatchBroadcast => "batch_broadcast",
                pool_ledger::AuditKind::BatchConfirmed => "batch_confirmed",
                pool_ledger::AuditKind::BatchReverted => "batch_reverted",
                pool_ledger::AuditKind::BatchCancelled => "batch_cancelled",
                pool_ledger::AuditKind::BatchFailed => "batch_failed",
            }, "subject": record.subject,
            "hash": bitcoin_rs_consensus::primitives::hex::hex_encode(&record.hash), "hash2": bitcoin_rs_consensus::primitives::hex::hex_encode(&record.hash2),
            "values": record.values, "chain": bitcoin_rs_consensus::primitives::hex::hex_encode(&record.chain)})).collect::<Vec<_>>() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockState {
        scripts: std::collections::HashMap<u64, Vec<u8>>,
        balances: std::collections::HashMap<u64, pool_ledger::Balance>,
        batches: std::collections::HashMap<Hash32, PayoutBatch>,
        requests: std::collections::HashMap<Hash32, pool_ledger::PayoutRequest>,
        audits: Vec<pool_ledger::AuditRecord>,
    }

    struct Hold {
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    struct CallEnd<'a>(&'a std::sync::atomic::AtomicBool);

    impl Drop for CallEnd<'_> {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct MockLedger {
        config: pool_ledger::PoolConfig,
        state: parking_lot::Mutex<MockState>,
        hold: parking_lot::Mutex<Option<Hold>>,
        call_ended: std::sync::atomic::AtomicBool,
    }

    impl MockLedger {
        fn hold_call(&self) -> Option<CallEnd<'_>> {
            let hold = self.hold.lock().take()?;
            hold.entered.send(()).ok();
            hold.release.recv().ok();
            Some(CallEnd(&self.call_ended))
        }

        fn new(config: pool_ledger::PoolConfig) -> Self {
            let mut state = MockState::default();
            state.audits.push(pool_ledger::AuditRecord {
                seq: 1,
                kind: pool_ledger::AuditKind::BatchPrepared,
                subject: 0,
                hash: [0; 32],
                hash2: [0; 32],
                values: [0; 3],
                chain: [0; 32],
            });
            Self {
                config,
                state: parking_lot::Mutex::new(state),
                hold: parking_lot::Mutex::new(None),
                call_ended: std::sync::atomic::AtomicBool::new(false),
            }
        }
    }

    impl PoolLedgerStore for MockLedger {
        fn config(&self) -> &pool_ledger::PoolConfig {
            &self.config
        }
        fn share_count(&self) -> Result<u64, LedgerError> {
            Ok(0)
        }
        fn balance(&self, account: MinerId) -> Result<pool_ledger::Balance, LedgerError> {
            Ok(*self
                .state
                .lock()
                .balances
                .get(&account.0)
                .unwrap_or(&pool_ledger::Balance::default()))
        }
        fn payout_script(&self, account: MinerId) -> Result<Option<Vec<u8>>, LedgerError> {
            Ok(self.state.lock().scripts.get(&account.0).cloned())
        }
        fn round(&self, _id: u64) -> Result<Option<pool_ledger::Round>, LedgerError> {
            Ok(None)
        }
        fn audit_tail(&self, _limit: usize) -> Result<Vec<pool_ledger::AuditRecord>, LedgerError> {
            Ok(self.state.lock().audits.clone())
        }
        fn set_payout_script(&self, account: MinerId, script: Vec<u8>) -> Result<(), LedgerError> {
            pool_ledger::validate_script(&script)?;
            self.state.lock().scripts.insert(account.0, script);
            Ok(())
        }
        fn prepare_payout_batch(
            &self,
            idempotency_key: Hash32,
            policy: PayoutPolicy,
        ) -> Result<Option<PayoutBatch>, LedgerError> {
            let _end = self.hold_call();
            let mut guard = self.state.lock();
            let state = &mut *guard;
            let mut outputs = Vec::new();
            let mut total_sat = 0u64;
            for (&acc, bal) in state.balances.iter_mut() {
                if bal.available_sat >= policy.min_payout_sat && outputs.len() < policy.max_outputs
                {
                    let amount = bal.available_sat;
                    bal.reserved_sat = bal.reserved_sat.saturating_add(amount);
                    bal.available_sat = 0;
                    total_sat = total_sat.saturating_add(amount);
                    let script_pubkey = state.scripts.get(&acc).cloned().unwrap_or(vec![0x51]);
                    outputs.push(pool_ledger::PayoutOutput {
                        account: MinerId(acc),
                        script_pubkey,
                        amount_sat: amount,
                    });
                }
            }
            if outputs.is_empty() {
                return Ok(None);
            }
            let batch_id = idempotency_key;
            let request = pool_ledger::PayoutRequest {
                batch_id,
                outputs: outputs.clone(),
                total_sat,
                allowed_change_scripts: Vec::new(),
            };
            state.requests.insert(batch_id, request);
            let batch = PayoutBatch {
                id: batch_id,
                seq: 1,
                idempotency_key,
                state: pool_ledger::BatchState::Prepared,
                rev: 1,
                outputs,
                total_sat,
                transactions: Vec::new(),
                broadcast_txid: None,
                confirmation: None,
                closure: None,
            };
            state.batches.insert(batch_id, batch.clone());
            Ok(Some(batch))
        }
        fn request_for(
            &self,
            prepared_id: &Hash32,
        ) -> Result<pool_ledger::PayoutRequest, LedgerError> {
            let _end = self.hold_call();
            self.state
                .lock()
                .requests
                .get(prepared_id)
                .cloned()
                .ok_or(LedgerError::UnknownBatch(*prepared_id))
        }
        fn record_signed(&self, receipt: &PayoutReceipt) -> Result<PayoutBatch, LedgerError> {
            let _end = self.hold_call();
            let mut state = self.state.lock();
            let batch = state
                .batches
                .get_mut(&receipt.batch_id)
                .ok_or(LedgerError::UnknownBatch(receipt.batch_id))?;
            if receipt.txid != pool_ledger::sha256d(&receipt.raw_tx) {
                return Err(LedgerError::Receipt(
                    pool_ledger::ReceiptError::TxidMismatch,
                ));
            }
            if batch.transactions.iter().any(|tx| tx.txid == receipt.txid) {
                return Ok(batch.clone());
            }
            batch.state = pool_ledger::BatchState::ExternallySigned;
            batch.transactions.push(pool_ledger::SignedTx {
                txid: receipt.txid,
                inputs: Vec::new(),
            });
            Ok(batch.clone())
        }
        fn batch(&self, id: &Hash32) -> Result<Option<PayoutBatch>, LedgerError> {
            Ok(self.state.lock().batches.get(id).cloned())
        }
        fn cancel_prepared(
            &self,
            id: &Hash32,
            basis: CancelBasis,
        ) -> Result<PayoutBatch, LedgerError> {
            let _end = self.hold_call();
            let mut guard = self.state.lock();
            let state = &mut *guard;
            let batch = state
                .batches
                .get_mut(id)
                .ok_or(LedgerError::UnknownBatch(*id))?;
            if batch.state != pool_ledger::BatchState::Prepared {
                return Err(LedgerError::IllegalTransition {
                    batch: *id,
                    from: batch.state,
                    action: "cancel",
                });
            }
            batch.state = pool_ledger::BatchState::Cancelled;
            batch.closure = Some(pool_ledger::Closure::Cancelled(basis));
            let outputs = batch.outputs.clone();
            for out in &outputs {
                if let Some(bal) = state.balances.get_mut(&out.account.0) {
                    bal.reserved_sat = bal.reserved_sat.saturating_sub(out.amount_sat);
                    bal.available_sat = bal.available_sat.saturating_add(out.amount_sat);
                }
            }
            state
                .batches
                .get(id)
                .cloned()
                .ok_or(LedgerError::UnknownBatch(*id))
        }
        fn record_found_block(
            &self,
            _found: &pool_ledger::BlockFound,
        ) -> Result<pool_ledger::BlockRecorded, LedgerError> {
            Ok(pool_ledger::BlockRecorded {
                round: pool_ledger::Round {
                    id: 1,
                    block_hash: [4; 32],
                    height: 100,
                    solving_seq: 1,
                    coinbase_txid: [5; 32],
                    claimed_coinbase_value_sat: 10_000,
                    window_work_total: 100,
                    reward_fixed: true,
                    gross_sat: 10_000,
                    pool_fee_sat: 0,
                    net_sat: 10_000,
                    state: pool_ledger::RoundState::Matured,
                },
                share: pool_ledger::ShareReceipt::Credited { seq: 1 },
                newly_recorded: true,
            })
        }
        fn reconcile_rounds(
            &self,
            _chain: &dyn pool_ledger::ChainView,
        ) -> Result<pool_ledger::RoundReconcileReport, LedgerError> {
            self.state.lock().balances.insert(
                7,
                pool_ledger::Balance {
                    available_sat: 10_000,
                    reserved_sat: 0,
                    paid_sat: 0,
                    deficit_sat: 0,
                },
            );
            Ok(pool_ledger::RoundReconcileReport::default())
        }
    }

    struct TestOperator(Arc<dyn PoolLedgerStore>);
    impl crate::context::PoolOperator for TestOperator {
        fn ledger(&self) -> &dyn PoolLedgerStore {
            self.0.as_ref()
        }
        fn payout_policy(&self) -> PayoutPolicy {
            PayoutPolicy {
                min_payout_sat: 546,
                max_outputs: 10,
            }
        }
    }

    #[test]
    fn enabled_handlers_use_the_real_durable_ledger() -> Result<(), crate::test_error::TestError> {
        let ledger = Arc::new(MockLedger::new(pool_ledger::PoolConfig::new(
            100,
            vec![0x51],
        )));
        let context = Arc::new(Context::from_handles(crate::context::ContextHandles {
            pool: crate::context::PoolHandles {
                operator: Some(Arc::new(TestOperator(ledger))),
            },
            ..crate::context::ContextHandles::default()
        }));
        let registered = registerpoolaccount(&context, &json!([7, "51"]))?;
        assert_eq!(registered["script_pubkey"].as_str(), Some("51"));
        let balance = getpoolbalances(&context, &json!([7]))?;
        assert_eq!(balance["available_sat"].as_u64(), Some(0));
        assert_eq!(balance["script_pubkey"].as_str(), Some("51"));
        assert!(registerpoolaccount(&context, &json!([7, "6a"])).is_err());
        assert!(
            preparepayoutbatch(
                &context,
                &json!([
                    bitcoin_rs_consensus::primitives::hex::hex_encode(&[1; 32]),
                    545,
                    10
                ])
            )
            .is_err()
        );
        assert!(
            preparepayoutbatch(
                &context,
                &json!([
                    bitcoin_rs_consensus::primitives::hex::hex_encode(&[1; 32]),
                    546,
                    11
                ])
            )
            .is_err()
        );
        let empty = preparepayoutbatch(
            &context,
            &json!([
                bitcoin_rs_consensus::primitives::hex::hex_encode(&[1; 32]),
                546,
                10
            ]),
        )?;
        assert!(empty.is_null());
        let rounds = getpoolrounds(&context, &json!([1, 10]))?;
        assert_eq!(rounds.as_array().map(sonic_rs::Array::len), Some(0));
        let info = getpoolinfo(&context, &json!([]))?;
        assert_eq!(info["external_signer"].as_bool(), Some(true));
        assert_eq!(
            info["audit_tail"].as_array().map(sonic_rs::Array::len),
            Some(1)
        );
        let unknown = json!([bitcoin_rs_consensus::primitives::hex::hex_encode(&[2; 32])]);
        assert!(getpayoutbatch(&context, &unknown)?.is_null());
        assert!(getpayoutrequest(&context, &unknown).is_err());
        assert!(
            cancelpayoutbatch(
                &context,
                &json!([
                    bitcoin_rs_consensus::primitives::hex::hex_encode(&[2; 32]),
                    "never_handed_to_signer"
                ])
            )
            .is_err()
        );
        let receipt = PayoutReceipt {
            batch_id: [2; 32],
            txid: [3; 32],
            raw_tx: vec![0],
        };
        assert!(
            recordpayoutreceipt(
                &context,
                &json!([bitcoin_rs_consensus::primitives::hex::hex_encode(
                    &receipt.encode()?
                )])
            )
            .is_err()
        );
        assert_eq!(
            getpoolbalances(&context, &json!([7]))?["reserved_sat"].as_u64(),
            Some(0)
        );
        Ok(())
    }

    struct FundedChain;
    impl pool_ledger::ChainView for FundedChain {
        fn tip_height(&self) -> Result<u32, pool_ledger::ChainViewError> {
            Ok(200)
        }
        fn block_location(
            &self,
            hash: &Hash32,
            _: u32,
        ) -> Result<pool_ledger::BlockLocation, pool_ledger::ChainViewError> {
            Ok(if *hash == [4; 32] {
                pool_ledger::BlockLocation::Canonical { height: 100 }
            } else {
                pool_ledger::BlockLocation::Unknown
            })
        }
        fn coinbase_of(
            &self,
            _: &Hash32,
        ) -> Result<Option<pool_ledger::ObservedCoinbase>, pool_ledger::ChainViewError> {
            Ok(Some(pool_ledger::ObservedCoinbase {
                txid: [5; 32],
                outputs: vec![pool_ledger::TxOut {
                    value_sat: 10_000,
                    script_pubkey: vec![0x51],
                }],
            }))
        }
        fn tx_status(
            &self,
            _: &Hash32,
        ) -> Result<pool_ledger::TxStatus, pool_ledger::ChainViewError> {
            Ok(pool_ledger::TxStatus::Unknown)
        }
        fn confirmed_spender(
            &self,
            _: &pool_ledger::OutPoint,
        ) -> Result<Option<pool_ledger::ConfirmedSpend>, pool_ledger::ChainViewError> {
            Ok(None)
        }
    }

    fn legacy_payout_raw_tx() -> Vec<u8> {
        let mut raw = 2i32.to_le_bytes().to_vec();
        raw.push(1);
        raw.extend_from_slice(&[9; 32]);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.push(0);
        raw.extend_from_slice(&0xffff_fffdu32.to_le_bytes());
        raw.push(1);
        raw.extend_from_slice(&10_000u64.to_le_bytes());
        raw.extend_from_slice(&[1, 0x51]);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw
    }

    fn funded_ledger() -> Result<Arc<MockLedger>, crate::test_error::TestError> {
        let ledger = Arc::new(MockLedger::new(pool_ledger::PoolConfig::new(
            100,
            vec![0x51],
        )));
        ledger.record_found_block(&pool_ledger::BlockFound {
            share: pool_ledger::ShareCredit {
                header_hash: [4; 32],
                job: 1,
                account: MinerId(7),
                extranonce: vec![1],
                nonce: 1,
                version: 1,
                ntime: 1_700_000_000,
                work: 100,
            },
            height: 100,
            coinbase_txid: [5; 32],
            claimed_coinbase_value_sat: 10_000,
        })?;
        ledger.reconcile_rounds(&FundedChain)?;
        Ok(ledger)
    }

    // POOL-08
    #[test]
    fn funded_external_payout_round_trip_preserves_reservations_on_rejection()
    -> Result<(), crate::test_error::TestError> {
        let ledger = funded_ledger()?;
        let context = Arc::new(Context::from_handles(crate::context::ContextHandles {
            pool: crate::context::PoolHandles {
                operator: Some(Arc::new(TestOperator(ledger))),
            },
            ..crate::context::ContextHandles::default()
        }));
        registerpoolaccount(&context, &json!([7, "51"]))?;
        assert_eq!(
            getpoolbalances(&context, &json!([7]))?["available_sat"].as_u64(),
            Some(10_000)
        );
        let prepared = preparepayoutbatch(
            &context,
            &json!([
                bitcoin_rs_consensus::primitives::hex::hex_encode(&[8; 32]),
                546,
                10
            ]),
        )?;
        let request_hex = prepared["request"].as_str().ok_or("missing BRPR")?;
        let request = pool_ledger::PayoutRequest::decode(&bytes(&json!(request_hex), 100_000)?)?;
        assert_eq!(request.outputs.len(), 1);
        assert_eq!(request.outputs[0].amount_sat, 10_000);
        let batch_id = bitcoin_rs_consensus::primitives::hex::hex_encode(&request.batch_id);
        assert_eq!(
            getpayoutrequest(&context, &json!([batch_id]))?["request"].as_str(),
            Some(request_hex)
        );
        let reserved = getpoolbalances(&context, &json!([7]))?;
        assert_eq!(reserved["available_sat"].as_u64(), Some(0));
        assert_eq!(reserved["reserved_sat"].as_u64(), Some(10_000));

        let raw = legacy_payout_raw_tx();
        let mut receipt = PayoutReceipt {
            batch_id: request.batch_id,
            txid: [0; 32],
            raw_tx: raw.clone(),
        };
        let before_rejection = getpayoutbatch(&context, &json!([batch_id]))?;
        let rejected = recordpayoutreceipt(
            &context,
            &json!([bitcoin_rs_consensus::primitives::hex::hex_encode(
                &receipt.encode()?
            )]),
        );
        let error = match rejected {
            Err(error) => error,
            Ok(_) => panic!("mismatched txid must be rejected"),
        };
        assert_eq!(error.code(), -8);
        assert_eq!(
            getpayoutbatch(&context, &json!([batch_id]))?,
            before_rejection
        );
        assert_eq!(getpoolbalances(&context, &json!([7]))?, reserved);
        assert_eq!(
            getpayoutbatch(&context, &json!([batch_id]))?["state"].as_str(),
            Some("prepared")
        );
        receipt.txid = pool_ledger::sha256d(&raw);
        let accepted = recordpayoutreceipt(
            &context,
            &json!([bitcoin_rs_consensus::primitives::hex::hex_encode(
                &receipt.encode()?
            )]),
        )?;
        assert_eq!(accepted["state"].as_str(), Some("externally_signed"));
        assert_eq!(getpoolbalances(&context, &json!([7]))?, reserved);
        let refused = cancelpayoutbatch(&context, &json!([batch_id, "signer_revoked"]));
        let error = match refused {
            Err(error) => error,
            Ok(_) => panic!("signed batch must not cancel"),
        };
        assert_eq!(error.code(), -8);
        assert_eq!(getpayoutbatch(&context, &json!([batch_id]))?, accepted);
        assert_eq!(
            getpayoutbatch(&context, &json!([batch_id]))?["state"].as_str(),
            Some("externally_signed")
        );
        assert_eq!(getpoolbalances(&context, &json!([7]))?, reserved);
        assert_eq!(
            recordpayoutreceipt(
                &context,
                &json!([bitcoin_rs_consensus::primitives::hex::hex_encode(
                    &receipt.encode()?
                )])
            )?,
            accepted
        );
        Ok(())
    }

    // API-39, POOL-10
    #[test]
    fn the_payout_flow_is_refused_while_a_consensus_quarantine_is_set()
    -> Result<(), crate::test_error::TestError> {
        use bitcoin_rs_chain::quarantine::ConsensusQuarantine;
        use bitcoin_rs_consensus::primitives::Network;
        use bitcoin_rs_storage::recovery_evidence::ConsensusQuarantineEvidence;

        let quarantine = ConsensusQuarantine::detached(Network::Regtest);
        let context = Arc::new(Context::from_handles(crate::context::ContextHandles {
            chain: crate::context::ChainHandles {
                consensus_quarantine: quarantine.reader(),
                ..crate::context::ChainHandles::default()
            },
            pool: crate::context::PoolHandles {
                operator: Some(Arc::new(TestOperator(funded_ledger()?))),
            },
            ..crate::context::ContextHandles::default()
        }));
        let hex = |label: u8| bitcoin_rs_consensus::primitives::hex::hex_encode(&[label; 32]);
        let refusal =
            |result: Result<Value, RpcError>| -> Result<i64, crate::test_error::TestError> {
                Ok(result.err().ok_or("a refused payout call")?.code())
            };
        let set = |at: u64| {
            quarantine
                .set(
                    ConsensusQuarantineEvidence {
                        source: "operator".to_owned(),
                        reason: "suspected split".to_owned(),
                        block_hash: None,
                        block_height: None,
                        detail: String::new(),
                    },
                    at,
                )
                .map_err(|error| error.to_string())
        };
        registerpoolaccount(&context, &json!([7, "51"]))?;

        set(1)?;
        assert_eq!(
            refusal(preparepayoutbatch(&context, &json!([hex(8), 546, 10])))?,
            RpcError::INTERNAL_ERROR
        );
        let balance = getpoolbalances(&context, &json!([7]))?;
        assert_eq!(
            (
                balance["available_sat"].as_u64(),
                balance["reserved_sat"].as_u64()
            ),
            (Some(10_000), Some(0)),
            "a refused preparation reserves nothing"
        );
        assert!(getpayoutbatch(&context, &json!([hex(8)]))?.is_null());
        getpoolinfo(&context, &json!([]))?;
        getpoolrounds(&context, &json!([1, 10]))?;

        quarantine
            .clear("verified")
            .map_err(|error| error.to_string())?;
        let prepared = preparepayoutbatch(&context, &json!([hex(8), 546, 10]))?;
        let batch_id = prepared["batch"]["batch_id"]
            .as_str()
            .ok_or("the prepared batch id")?
            .to_owned();
        let raw = legacy_payout_raw_tx();
        let receipt = PayoutReceipt {
            batch_id: hash(&json!(batch_id))?,
            txid: pool_ledger::sha256d(&raw),
            raw_tx: raw,
        };
        let receipt_hex = bitcoin_rs_consensus::primitives::hex::hex_encode(&receipt.encode()?);
        let before = getpayoutbatch(&context, &json!([batch_id]))?;

        set(2)?;
        assert_eq!(
            refusal(getpayoutrequest(&context, &json!([batch_id])))?,
            RpcError::INTERNAL_ERROR
        );
        assert_eq!(
            refusal(recordpayoutreceipt(&context, &json!([receipt_hex])))?,
            RpcError::INTERNAL_ERROR
        );
        assert_eq!(
            refusal(cancelpayoutbatch(
                &context,
                &json!([batch_id, "never_handed_to_signer"])
            ))?,
            RpcError::INTERNAL_ERROR
        );
        assert_eq!(
            getpayoutbatch(&context, &json!([batch_id]))?,
            before,
            "a refused call changes no batch"
        );
        assert_eq!(
            getpoolbalances(&context, &json!([7]))?["reserved_sat"].as_u64(),
            Some(10_000)
        );

        quarantine
            .clear("verified")
            .map_err(|error| error.to_string())?;
        assert_eq!(
            recordpayoutreceipt(&context, &json!([receipt_hex]))?["state"].as_str(),
            Some("externally_signed"),
            "the refused receipt is recorded once the quarantine is clear"
        );
        Ok(())
    }

    fn quarantine_evidence() -> bitcoin_rs_storage::recovery_evidence::ConsensusQuarantineEvidence {
        bitcoin_rs_storage::recovery_evidence::ConsensusQuarantineEvidence {
            source: "operator".to_owned(),
            reason: "suspected split".to_owned(),
            block_hash: None,
            block_height: None,
            detail: String::new(),
        }
    }

    fn hex32(label: u8) -> String {
        bitcoin_rs_consensus::primitives::hex::hex_encode(&[label; 32])
    }

    struct PayoutCalls {
        ledger: Arc<MockLedger>,
        quarantine: bitcoin_rs_chain::quarantine::ConsensusQuarantine,
        context: Arc<Context>,
    }

    impl PayoutCalls {
        fn open() -> Result<Self, crate::test_error::TestError> {
            let ledger = funded_ledger()?;
            let quarantine = bitcoin_rs_chain::quarantine::ConsensusQuarantine::detached(
                bitcoin_rs_consensus::primitives::Network::Regtest,
            );
            let operator: Arc<dyn PoolLedgerStore> = Arc::<MockLedger>::clone(&ledger);
            let context = Arc::new(Context::from_handles(crate::context::ContextHandles {
                chain: crate::context::ChainHandles {
                    consensus_quarantine: quarantine.reader(),
                    ..crate::context::ChainHandles::default()
                },
                pool: crate::context::PoolHandles {
                    operator: Some(Arc::new(TestOperator(operator))),
                },
                ..crate::context::ContextHandles::default()
            }));
            registerpoolaccount(&context, &json!([7, "51"]))?;
            Ok(Self {
                ledger,
                quarantine,
                context,
            })
        }

        fn prepared_batch(&self) -> Result<(String, String), crate::test_error::TestError> {
            let prepared = preparepayoutbatch(&self.context, &json!([hex32(8), 546, 10]))?;
            let batch_id = prepared["batch"]["batch_id"]
                .as_str()
                .ok_or("the prepared batch id")?
                .to_owned();
            let raw = legacy_payout_raw_tx();
            let receipt = PayoutReceipt {
                batch_id: hash(&json!(batch_id))?,
                txid: pool_ledger::sha256d(&raw),
                raw_tx: raw,
            };
            let receipt_hex = bitcoin_rs_consensus::primitives::hex::hex_encode(&receipt.encode()?);
            Ok((batch_id, receipt_hex))
        }

        fn set_while_in_progress(
            &self,
            call: impl FnOnce(&Arc<Context>) -> Result<Value, RpcError> + Send,
        ) -> Result<(), crate::test_error::TestError> {
            static SET_WHILE_PARKED_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
            let _parked = SET_WHILE_PARKED_LOCK.lock();
            use std::sync::atomic::Ordering;
            use std::sync::mpsc;
            use std::time::{Duration, Instant};

            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            *self.ledger.hold.lock() = Some(Hold {
                entered: entered_tx,
                release: release_rx,
            });
            let reader = self.quarantine.reader();
            let (called, set, returned_while_parked) = std::thread::scope(|scope| {
                let called = scope.spawn(|| call(&self.context));
                let staged: Result<_, crate::test_error::TestError> = (|| {
                    entered_rx
                        .recv_timeout(Duration::from_secs(10))
                        .map_err(|_| "the payout call never reached the ledger")?;
                    let (blocked_tx, blocked_rx) = crossbeam_channel::unbounded();
                    let (returned_tx, returned_rx) = crossbeam_channel::unbounded();
                    let set = scope.spawn(move || {
                        bitcoin_rs_chain::quarantine::set_gate_blocked_hook_for_test(Some(
                            blocked_tx,
                        ));
                        let outcome = self
                            .quarantine
                            .set(quarantine_evidence(), 1)
                            .map_err(|error| error.to_string());
                        bitcoin_rs_chain::quarantine::set_gate_blocked_hook_for_test(None);
                        let _ = returned_tx.send(());
                        outcome.map(|_| self.ledger.call_ended.load(Ordering::SeqCst))
                    });
                    let deadline = Instant::now() + Duration::from_secs(10);
                    while !reader.is_quarantined() {
                        if Instant::now() >= deadline {
                            bitcoin_rs_chain::quarantine::set_gate_blocked_hook_for_test(None);
                            return Err("the set did not start".into());
                        }
                        std::thread::yield_now();
                    }
                    let returned_while_parked = loop {
                        if returned_rx.try_recv().is_ok() {
                            break true;
                        }
                        if blocked_rx.try_recv().is_ok() {
                            let grace = deadline
                                .saturating_duration_since(Instant::now())
                                .min(Duration::from_millis(100));
                            break returned_rx.recv_timeout(grace).is_ok();
                        }
                        if Instant::now() >= deadline {
                            bitcoin_rs_chain::quarantine::set_gate_blocked_hook_for_test(None);
                            return Err("the set neither blocked nor returned".into());
                        }
                        std::thread::yield_now();
                    };
                    bitcoin_rs_chain::quarantine::set_gate_blocked_hook_for_test(None);
                    Ok((set, returned_while_parked))
                })();
                release_tx.send(()).ok();
                let (set, returned_while_parked) = staged?;
                Ok::<_, crate::test_error::TestError>((
                    called.join().map_err(|_| "the payout call panicked")?,
                    set.join().map_err(|_| "the set panicked")?,
                    returned_while_parked,
                ))
            })?;
            assert!(
                !returned_while_parked,
                "a set answered while a payout call was still in its ledger write"
            );
            called?;
            assert!(
                set?,
                "the set answered before the payout call's ledger write ended"
            );
            Ok(())
        }
    }

    // API-39, POOL-10
    #[test]
    fn a_set_waits_for_a_payout_batch_preparation_in_progress()
    -> Result<(), crate::test_error::TestError> {
        PayoutCalls::open()?.set_while_in_progress(|context| {
            preparepayoutbatch(context, &json!([hex32(8), 546, 10]))
        })
    }

    // API-39, POOL-10
    #[test]
    fn a_set_waits_for_a_payout_request_export_in_progress()
    -> Result<(), crate::test_error::TestError> {
        let calls = PayoutCalls::open()?;
        let (batch_id, _) = calls.prepared_batch()?;
        calls.set_while_in_progress(|context| getpayoutrequest(context, &json!([batch_id])))
    }

    // API-39, POOL-10
    #[test]
    fn a_set_waits_for_a_payout_receipt_in_progress() -> Result<(), crate::test_error::TestError> {
        let calls = PayoutCalls::open()?;
        let (_, receipt_hex) = calls.prepared_batch()?;
        calls.set_while_in_progress(|context| recordpayoutreceipt(context, &json!([receipt_hex])))
    }

    // API-39, POOL-10
    #[test]
    fn a_set_waits_for_a_payout_cancellation_in_progress()
    -> Result<(), crate::test_error::TestError> {
        let calls = PayoutCalls::open()?;
        let (batch_id, _) = calls.prepared_batch()?;
        calls.set_while_in_progress(|context| {
            cancelpayoutbatch(context, &json!([batch_id, "never_handed_to_signer"]))
        })
    }

    #[test]
    fn disabled_pool_never_returns_fabricated_success() {
        let context = Arc::new(Context::new());
        let input = json!([]);
        for handler in [
            registerpoolaccount,
            preparepayoutbatch,
            getpayoutrequest,
            recordpayoutreceipt,
            getpayoutbatch,
            cancelpayoutbatch,
            getpoolbalances,
            getpoolrounds,
            getpoolinfo,
        ] {
            assert!(matches!(
                handler(&context, &input),
                Err(RpcError::MethodDisabled(_))
            ));
        }
    }

    #[test]
    fn hexadecimal_payload_is_strict_and_bounded() {
        assert_eq!(bytes(&json!("00aAfF"), 3).ok(), Some(vec![0, 170, 255]));
        for input in [json!("0"), json!("gg"), json!("0000"), json!(12)] {
            assert!(bytes(&input, 1).is_err());
        }
        assert!(hash(&json!("00")).is_err());
    }

    #[test]
    fn rejects_named_extra_and_negative_parameters() {
        assert!(params(&json!({"account": 1}), 1, 1).is_err());
        assert!(params(&json!([1, 2]), 1, 1).is_err());
        assert!(number(&json!(-1)).is_err());
        assert!(number(&json!(1.5)).is_err());
    }

    // POOL-08
    #[test]
    fn external_receipt_hex_preserves_canonical_brpt_and_rejects_trailing_bytes() {
        let receipt = PayoutReceipt {
            batch_id: [1; 32],
            txid: [2; 32],
            raw_tx: vec![3, 4],
        };
        let Ok(encoded) = receipt.encode() else {
            panic!("bounded receipt must encode");
        };
        assert_eq!(&encoded[..5], b"BRPT\x01");
        let encoded_hex = json!(bitcoin_rs_consensus::primitives::hex::hex_encode(&encoded));
        let Ok(decoded_hex) = bytes(&encoded_hex, pool_ledger::MAX_RAW_TX_BYTES + 128) else {
            panic!("canonical hex must decode");
        };
        assert_eq!(PayoutReceipt::decode(&decoded_hex).ok(), Some(receipt));
        let mut trailing = decoded_hex;
        trailing.push(0);
        assert!(PayoutReceipt::decode(&trailing).is_err());
    }

    #[test]
    fn receipt_uses_the_ledger_codec_not_raw_transaction_hex() {
        assert!(PayoutReceipt::decode(&[1, 0, 0, 0]).is_err());
    }
}
