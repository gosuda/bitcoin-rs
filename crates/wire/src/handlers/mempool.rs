use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;

use bitcoin::hex::DisplayHex as _;
use bitcoin_rs_consensus::latch::LatchReader;
use bitcoin_rs_consensus::primitives::{OutPoint, consensus_bytes};
use bitcoin_rs_mempool::MempoolEntry;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::context::{Context, MempoolSnapshotControl};
use crate::convert::{i64_saturated, sat_to_btc, signed_sat_to_btc, typed_to_sonic};
use crate::error::RpcError;
use crate::handlers::{optional_bool, parse_txid, required_str};
use corepc_types::v31;

fn snapshot_control<'a>(
    ctx: &'a Context,
    params: &Value,
    cancellation: &LatchReader,
) -> Result<&'a dyn MempoolSnapshotControl, RpcError> {
    super::ensure_no_params(params)?;
    if cancellation.is_triggered() {
        return Err(snapshot_error(std::io::ErrorKind::Interrupted.into()));
    }
    ctx.mempool_snapshot_control
        .as_deref()
        .ok_or(RpcError::MethodDisabled("mempool snapshots are disabled"))
}

fn snapshot_error(error: std::io::Error) -> RpcError {
    use std::io::ErrorKind;

    let message = match error.kind() {
        ErrorKind::WouldBlock => "mempool snapshot operation already in progress",
        ErrorKind::Interrupted => "mempool snapshot operation interrupted",
        ErrorKind::TimedOut => "mempool snapshot operation timed out",
        ErrorKind::InvalidData => "invalid mempool snapshot or snapshot limit exceeded",
        _ => "mempool snapshot operation failed",
    };
    RpcError::Misc(message.to_owned())
}

pub(crate) fn savemempool(
    ctx: &Arc<Context>,
    params: &Value,
    cancellation: &LatchReader,
) -> Result<Value, RpcError> {
    snapshot_control(ctx, params, cancellation)?
        .save(cancellation)
        .map_err(snapshot_error)?;
    Ok(sonic_rs::json!({"filename": bitcoin_rs_mempool::snapshot::FILE_NAME}))
}

pub(crate) fn importmempool(
    ctx: &Arc<Context>,
    params: &Value,
    cancellation: &LatchReader,
) -> Result<Value, RpcError> {
    let report = snapshot_control(ctx, params, cancellation)?
        .import(cancellation)
        .map_err(snapshot_error)?
        .ok_or(RpcError::NotFound("mempool snapshot"))?;
    Ok(sonic_rs::json!({
        "candidates": report.candidates,
        "imported": report.imported,
        "skipped": report.skipped,
        "limited": report.limited,
        "timed_out": report.timed_out,
    }))
}

pub(crate) fn getmempoolinfo(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    crate::handlers::ensure_no_params(params)?;
    let pool = ctx.mempool.gateway.read();
    let policy = pool.policy_snapshot();
    let stats = pool.stats();
    let maxmempool = pool.limits.max_total_bytes;
    let live_min_relay_sat_per_kvb = pool.min_relay_fee_sat_per_kvb();
    let mempool_min_fee_sat_per_kvb =
        pool.min_fee_sat_per_kvb(bitcoin_rs_consensus::primitives::unix_time_secs());
    let info = v31::GetMempoolInfo {
        loaded: true,
        size: i64_saturated(stats.txs),
        bytes: i64_saturated(stats.bytes),
        usage: i64_saturated(pool.dynamic_memory_usage()),
        total_fee: sat_to_btc(stats.total_fee),
        max_mempool: i64_saturated(maxmempool),
        mempool_min_fee: sat_to_btc(mempool_min_fee_sat_per_kvb),
        min_relay_tx_fee: sat_to_btc(live_min_relay_sat_per_kvb),
        incremental_relay_fee: sat_to_btc(policy.incremental_relay_fee_sat_per_kvb),
        unbroadcast_count: i64_saturated(
            u64::try_from(
                pool.iter_entries()
                    .filter(|entry| entry.unbroadcast)
                    .count(),
            )
            .unwrap_or(u64::MAX),
        ),
        full_rbf: policy.full_rbf,
        permit_bare_multisig: policy.permit_bare_multisig,
        max_data_carrier_size: policy.max_data_carrier_size(),
        limit_cluster_count: i64::from(policy.cluster_count),
        limit_cluster_size: i64_saturated(policy.cluster_size_vbytes),
        optimal: policy.optimal,
    };
    drop(pool);
    typed_to_sonic(&info)
}

pub(crate) fn getmempoolentry(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    crate::handlers::ensure_at_most_params(params, 1)?;
    let txid = parse_txid(required_str(params, 0, "txid is required")?, "txid")?;
    let response = {
        let pool = ctx.mempool.gateway.read();
        let entry = pool
            .entry_by_txid(&txid)
            .ok_or(RpcError::NotFound("transaction not in mempool"))?;
        v31::GetMempoolEntry(mempool_entry_typed(entry, &pool))
    };
    typed_to_sonic(&response)
}

pub(crate) fn getmempoolcluster(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    if super::params_array(params)?.len() != 1 {
        return Err(RpcError::Misc("getmempoolcluster \"txid\"".to_owned()));
    }
    let txid = parse_txid(required_str(params, 0, "txid is required")?, "txid")?;
    let pool = ctx.mempool.gateway.read();
    let chunks = pool
        .cluster_chunks(&txid)
        .ok_or_else(|| RpcError::InvalidAddressOrKey("Transaction not in mempool".to_owned()))?;
    let mut cluster = v31::GetMempoolCluster {
        cluster_weight: 0,
        tx_count: 0,
        chunks: Vec::with_capacity(chunks.len()),
    };
    for chunk in chunks {
        cluster.cluster_weight += chunk.charged_weight;
        cluster.tx_count += u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        cluster.chunks.push(v31::Chunk {
            chunk_fee: signed_sat_to_btc(chunk.modified_fee),
            chunk_weight: chunk.charged_weight,
            txs: chunk.txids.iter().map(ToString::to_string).collect(),
        });
    }
    drop(pool);
    typed_to_sonic(&cluster)
}

struct SpendingPrevoutQuery<'a> {
    prevouts: Vec<(OutPoint, &'a str)>,
    mempool_only: bool,
    return_spending_tx: bool,
}

fn parse_spending_prevout_query<'a>(
    bound: &'a Value,
    params: &Value,
) -> Result<SpendingPrevoutQuery<'a>, RpcError> {
    let array = super::params_array(bound)?;
    super::ensure_at_most_params(bound, 2)?;
    if params.is_object()
        && params.get("outputs").is_none()
        && params
            .get("args")
            .and_then(JsonContainerTrait::as_array)
            .is_none_or(sonic_rs::Array::is_empty)
    {
        return Err(RpcError::InvalidParams("outputs is required"));
    }
    let outputs = array
        .first()
        .ok_or(RpcError::InvalidParams("outputs is required"))?;
    let options = array.get(1).cloned().unwrap_or_default();
    if !outputs.is_array() && !options.is_null() && !options.is_object() {
        return Err(RpcError::InvalidType(format!(
            "Wrong type passed:\n{{\n    \"Position 1 (outputs)\": \"JSON value of type {} is not of expected type array\",\n    \"Position 2 (options)\": \"JSON value of type {} is not of expected type object\"\n}}",
            super::json_type_name(outputs),
            super::json_type_name(&options),
        )));
    }
    let outputs = outputs
        .as_array()
        .ok_or_else(|| super::wrong_type(1, "outputs", outputs, "array"))?;
    if !options.is_null() && !options.is_object() {
        return Err(super::wrong_type(2, "options", &options, "object"));
    }
    if outputs.is_empty() {
        return Err(RpcError::InvalidParameter(
            "Invalid parameter, outputs are missing".to_owned(),
        ));
    }
    check_prevout_fields(
        &options,
        &[("mempool_only", "bool"), ("return_spending_tx", "bool")],
        true,
    )?;
    let option = |key, default| {
        options.get(key).map_or(Ok(default), |value| {
            value
                .as_bool()
                .ok_or_else(|| super::wrong_type_plain(value, "bool"))
        })
    };
    let mempool_only = option("mempool_only", true)?;
    let return_spending_tx = option("return_spending_tx", false)?;
    let prevouts = outputs
        .iter()
        .map(|output| {
            if !output.is_object() {
                return Err(super::wrong_type_plain(output, "object"));
            }
            check_prevout_fields(output, &[("txid", "string"), ("vout", "number")], false)?;
            let txid_text = output["txid"]
                .as_str()
                .ok_or_else(|| RpcError::InvalidType("Missing txid".to_owned()))?;
            let txid = parse_txid(txid_text, "txid")?;
            let index = output["vout"]
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| RpcError::Misc("JSON integer out of range".to_owned()))?;
            let vout = u32::try_from(index).map_err(|_| {
                RpcError::InvalidParameter("Invalid parameter, vout cannot be negative".to_owned())
            })?;
            Ok((OutPoint::new(txid, vout), txid_text))
        })
        .collect::<Result<Vec<_>, RpcError>>()?;
    Ok(SpendingPrevoutQuery {
        prevouts,
        mempool_only,
        return_spending_tx,
    })
}

pub(crate) fn gettxspendingprevout(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    let bound = spending_prevout_arguments(params)?;
    let query = parse_spending_prevout_query(bound.as_ref(), params)?;
    let spenders = {
        let pool = ctx.mempool.gateway.read();
        query
            .prevouts
            .iter()
            .map(|(outpoint, _)| {
                pool.outpoint_spender(*outpoint)
                    .map(|spender| {
                        spender.map(|spender| (spender.entry.txid, Arc::clone(&spender.entry.tx)))
                    })
                    .map_err(|error| RpcError::Internal(error.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let rows = query
        .prevouts
        .into_iter()
        .zip(spenders)
        .map(|((outpoint, txid), spender)| {
            let vout = outpoint.vout;
            if !query.mempool_only && spender.is_none() {
                return Err(RpcError::Misc(format!(
                    "No spending tx for the outpoint {}:{} in mempool, and txospenderindex is unavailable.",
                    outpoint.txid, vout,
                )));
            }
            Ok(v31::GetTxSpendingPrevoutItem {
                txid: txid.to_owned(),
                vout: outpoint.vout,
                spending_txid: spender.as_ref().map(|(txid, _)| txid.to_string()),
                spending_tx: spender
                    .as_ref()
                    .filter(|_| query.return_spending_tx)
                    .map(|(_, tx)| consensus_bytes(tx.as_ref()).to_lower_hex_string()),
                block_hash: None,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    typed_to_sonic(&v31::GetTxSpendingPrevout(rows))
}

fn check_prevout_fields(
    value: &Value,
    fields: &[(&str, &str)],
    allow_null: bool,
) -> Result<(), RpcError> {
    for &(key, expected) in fields {
        let field = value.get(key);
        if field.is_none_or(JsonValueTrait::is_null) {
            if allow_null {
                continue;
            }
            return Err(RpcError::InvalidType(format!("Missing {key}")));
        }
        if let Some(field) = field {
            let actual = super::json_type_name(field);
            if actual != expected {
                return Err(RpcError::InvalidType(format!(
                    "JSON value of type {actual} for field {key} is not of expected type {expected}",
                )));
            }
        }
    }
    if let Some(object) = value.as_object() {
        for (key, _) in object {
            if !fields.iter().any(|(name, _)| *name == key) {
                return Err(RpcError::InvalidType(format!("Unexpected key {key}")));
            }
        }
    }
    Ok(())
}

fn spending_prevout_arguments(params: &Value) -> Result<Cow<'_, Value>, RpcError> {
    let option_names = ["mempool_only", "return_spending_tx"];
    if !params.is_object() || !option_names.iter().any(|name| params.get(*name).is_some()) {
        return super::bind_named_params(params, &["outputs", "options"]);
    }
    let object = params
        .as_object()
        .ok_or(RpcError::InvalidParams("params must be an object"))?;
    super::ensure_unique_named_params(object)?;
    if params.get("options").is_some() {
        for key in option_names {
            if params.get(key).is_some() {
                return Err(RpcError::InvalidParameter(format!(
                    "Parameter options conflicts with parameter {key}"
                )));
            }
        }
    }
    let mut normalized = sonic_rs::Object::new();
    let mut options = sonic_rs::Object::new();
    for (key, value) in object {
        if option_names.contains(&key) {
            options.insert(key, value.clone());
        } else {
            normalized.insert(key, value.clone());
        }
    }
    normalized.insert("options", Value::from(options));
    let normalized = Value::from(normalized);
    super::bind_named_params(&normalized, &["outputs", "options"])
        .map(|bound| Cow::Owned(bound.into_owned()))
}

pub(crate) fn getrawmempool(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    crate::handlers::ensure_at_most_params(params, 2)?;
    let verbose = optional_bool(params, 0, false)?;
    let include_sequence = optional_bool(params, 1, false)?;
    if verbose && include_sequence {
        return Err(RpcError::InvalidParams(
            "Verbose results cannot contain mempool sequence values.",
        ));
    }
    let pool = ctx.mempool.gateway.read();
    if verbose {
        let response = v31::GetRawMempoolVerbose(mempool_entries_typed(pool.iter_entries(), &pool));
        drop(pool);
        return typed_to_sonic(&response);
    }

    let txids = pool.iter_txids();
    let sequence = pool.sequence_number().wrapping_add(1);
    drop(pool);
    let txids = txids
        .into_iter()
        .map(|txid| txid.to_string())
        .collect::<Vec<_>>();
    if include_sequence {
        return typed_to_sonic(&v31::GetRawMempoolSequence {
            txids,
            mempool_sequence: sequence,
        });
    }
    typed_to_sonic(&v31::GetRawMempool(txids))
}

pub(crate) fn getmempoolancestors(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    crate::handlers::ensure_at_most_params(params, 2)?;
    let txid = parse_txid(required_str(params, 0, "txid is required")?, "txid")?;
    let verbose = optional_bool(params, 1, false)?;
    let txids = {
        let pool = ctx.mempool.gateway.read();
        let Some(id) = pool.entry_id_by_txid(&txid) else {
            return Err(RpcError::NotFound("transaction not in mempool"));
        };
        let related_ids = pool.ancestor_ids_for_entry(id);
        if verbose {
            let response = v31::GetMempoolAncestorsVerbose(mempool_entries_typed(
                related_ids.iter().filter_map(|id| pool.entry(*id)),
                &pool,
            ));
            drop(pool);
            return typed_to_sonic(&response);
        }
        related_ids
            .iter()
            .filter_map(|id| pool.entry(*id))
            .map(|entry| entry.txid)
            .collect::<Vec<_>>()
    };
    let names = txids.into_iter().map(|txid| txid.to_string()).collect();
    typed_to_sonic(&v31::GetMempoolAncestors(names))
}

pub(crate) fn getmempooldescendants(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    crate::handlers::ensure_at_most_params(params, 2)?;
    let txid = parse_txid(required_str(params, 0, "txid is required")?, "txid")?;
    let verbose = optional_bool(params, 1, false)?;
    let txids = {
        let pool = ctx.mempool.gateway.read();
        let Some(id) = pool.entry_id_by_txid(&txid) else {
            return Err(RpcError::NotFound("transaction not in mempool"));
        };
        let related_ids = pool.descendant_ids_for_entry(id);
        if verbose {
            let response = v31::GetMempoolDescendantsVerbose(mempool_entries_typed(
                related_ids.iter().filter_map(|id| pool.entry(*id)),
                &pool,
            ));
            drop(pool);
            return typed_to_sonic(&response);
        }
        related_ids
            .iter()
            .filter_map(|id| pool.entry(*id))
            .map(|entry| entry.txid)
            .collect::<Vec<_>>()
    };
    let names = txids.into_iter().map(|txid| txid.to_string()).collect();
    typed_to_sonic(&v31::GetMempoolDescendants(names))
}

fn mempool_entry_typed(
    entry: &MempoolEntry,
    pool: &bitcoin_rs_mempool::Mempool,
) -> v31::MempoolEntry {
    let mut depends = entry
        .tx
        .inputs
        .iter()
        .map(|input| input.previous_output.txid)
        .filter(|txid| pool.contains_txid(txid))
        .map(|txid| txid.to_string())
        .collect::<Vec<_>>();
    depends.sort();
    depends.dedup();

    let entry_id = pool.entry_id_by_txid(&entry.txid);
    let mut spentby = entry_id
        .map(|id| pool.spender_txids(id))
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    spentby.sort();
    spentby.dedup();
    let (descendant_count, ancestor_count) = entry_id.map_or((1, 1), |id| {
        (
            pool.descendant_count_inclusive(id),
            pool.ancestor_count_inclusive(id),
        )
    });

    let fees = v31::MempoolEntryFees {
        base: sat_to_btc(entry.fee),
        modified: signed_sat_to_btc(entry.modified_fee()),
        ancestor: signed_sat_to_btc(i128::from(entry.ancestor_fee) + entry.ancestor_fee_delta),
        descendant: signed_sat_to_btc(
            i128::from(entry.descendant_fee) + entry.descendant_fee_delta,
        ),
        chunk: sat_to_btc(entry.fee),
    };
    v31::MempoolEntry {
        vsize: i64_saturated(u64::from(entry.vsize)),
        weight: i64_saturated(entry.weight),
        time: i64_saturated(entry.time),
        height: i64::from(entry.height),
        descendant_count: i64::from(descendant_count),
        descendant_size: i64_saturated(entry.descendant_size),
        ancestor_count: i64::from(ancestor_count),
        ancestor_size: i64_saturated(entry.ancestor_size),
        chunk_weight: i64_saturated(entry.weight),
        wtxid: entry.wtxid.to_string(),
        fees,
        depends,
        spent_by: spentby,
        bip125_replaceable: entry.is_replaceable(),
        unbroadcast: entry.unbroadcast,
    }
}

fn mempool_entries_typed<'a>(
    entries: impl Iterator<Item = &'a MempoolEntry>,
    pool: &bitcoin_rs_mempool::Mempool,
) -> BTreeMap<String, v31::MempoolEntry> {
    entries
        .map(|entry| (entry.txid.to_string(), mempool_entry_typed(entry, pool)))
        .collect()
}

#[cfg(test)]
mod mempoolminfee_pressure_tests {
    use std::sync::Arc;

    use super::*;
    use sonic_rs::JsonValueTrait;
    use sonic_rs::json;

    #[test]
    fn mempoolminfee_equals_minrelay_when_pool_below_pressure() {
        let ctx = Arc::new(Context::new());
        let value =
            getmempoolinfo(&ctx, &json!([])).unwrap_or_else(|err| panic!("getmempoolinfo: {err}"));
        let Some(mempool_min) = value.get("mempoolminfee").and_then(JsonValueTrait::as_f64) else {
            panic!("mempoolminfee missing");
        };
        let Some(min_relay) = value.get("minrelaytxfee").and_then(JsonValueTrait::as_f64) else {
            panic!("minrelaytxfee missing");
        };
        assert!((mempool_min - min_relay).abs() < 1e-9);
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use bitcoin_rs_consensus::primitives::{
        Amount, Hash256, LockTime, OutPoint, Script, Sequence, Tx, TxIn, TxOut, Txid, Witness,
    };
    use bitcoin_rs_mempool::MempoolEntry;
    use sonic_rs::{JsonContainerTrait, JsonValueTrait, json};

    use super::*;

    // API-02
    #[test]
    fn snapshot_rpcs_reject_paths_and_options_before_checking_availability() {
        let handler = crate::Handler::new(Arc::new(Context::new()));
        for method in ["savemempool", "importmempool"] {
            for (params, code) in [
                (json!(["../other.dat"]), -1),
                (json!({"args": ["/other.dat"]}), -1),
                (json!({"filename": "other.dat"}), -8),
                (json!({"path": "other.dat"}), -8),
                (json!({"options": {"apply_fee_delta": true}}), -8),
            ] {
                let error = handler
                    .dispatch(method, &params)
                    .expect_err("invalid arguments");
                assert_eq!(error.code(), code, "{method} {params}");
            }
            for params in [json!(null), json!([]), json!({})] {
                assert!(matches!(
                    handler.dispatch(method, &params),
                    Err(RpcError::MethodDisabled(_))
                ));
            }
        }
    }

    #[test]
    fn snapshot_rpcs_guard_mutations_and_report_partial_imports() -> Result<(), RpcError> {
        use bitcoin_rs_mempool::snapshot::ImportReport;
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Default)]
        struct Snapshots(AtomicBool);

        impl MempoolSnapshotControl for Snapshots {
            fn save(&self, _: &LatchReader) -> std::io::Result<()> {
                self.0.store(true, Ordering::SeqCst);
                Ok(())
            }

            fn import(&self, _: &LatchReader) -> std::io::Result<Option<ImportReport>> {
                Ok(self.0.load(Ordering::SeqCst).then_some(ImportReport {
                    candidates: 7,
                    imported: 2,
                    skipped: 5,
                    limited: 1,
                    timed_out: true,
                }))
            }
        }

        let snapshots = Arc::new(Snapshots::default());
        let ctx = Context::new().with_mempool_snapshot_control(snapshots);
        let handler = crate::Handler::new(Arc::new(ctx));
        handler.configure_blocking_admission(1);
        for method in ["savemempool", "importmempool"] {
            assert!(matches!(
                handler.dispatch(method, &json!([])),
                Err(RpcError::Misc(_))
            ));
        }
        handler.configure_blocking_admission(2);
        assert!(matches!(
            handler.dispatch("importmempool", &json!({})),
            Err(RpcError::NotFound(_))
        ));
        assert_eq!(
            handler.dispatch("savemempool", &json!(null))?,
            json!({"filename": "mempool-snapshot.dat"})
        );
        assert_eq!(
            handler.dispatch("importmempool", &json!([]))?,
            json!({
                "candidates": 7,
                "imported": 2,
                "skipped": 5,
                "limited": 1,
                "timed_out": true,
            })
        );
        handler.stop();
        for method in ["savemempool", "importmempool"] {
            assert!(matches!(
                handler.dispatch(method, &json!([])),
                Err(RpcError::Misc(_))
            ));
        }
        Ok(())
    }

    // API-02
    #[test]
    fn stopping_the_handler_interrupts_running_snapshot_rpcs() {
        use std::sync::mpsc;
        use std::time::Duration;

        struct Waiting(mpsc::SyncSender<()>);

        impl MempoolSnapshotControl for Waiting {
            fn save(&self, cancellation: &LatchReader) -> std::io::Result<()> {
                self.0.send(()).expect("signal entry");
                let _ = cancellation.closed().recv_timeout(Duration::from_secs(2));
                if cancellation.is_triggered() {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                Ok(())
            }

            fn import(
                &self,
                cancellation: &LatchReader,
            ) -> std::io::Result<Option<bitcoin_rs_mempool::snapshot::ImportReport>> {
                self.save(cancellation)?;
                Ok(None)
            }
        }

        for method in ["savemempool", "importmempool"] {
            let (entered, started) = mpsc::sync_channel(1);
            let ctx = Context::new().with_mempool_snapshot_control(Arc::new(Waiting(entered)));
            let handler = crate::Handler::new(Arc::new(ctx));
            std::thread::scope(|scope| {
                let request = scope.spawn(|| handler.dispatch(method, &json!([])));
                started
                    .recv_timeout(Duration::from_secs(2))
                    .expect("RPC started");
                handler.stop();
                assert!(matches!(request.join(), Ok(Err(RpcError::Misc(_)))));
            });
        }
    }

    #[test]
    fn snapshot_failures_never_disclose_operator_paths() {
        for kind in [
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::WouldBlock,
        ] {
            let error = snapshot_error(std::io::Error::new(kind, "/private/node/snapshot"));
            assert_eq!(error.code(), -1);
            assert!(!error.to_string().contains("/private/node"));
        }
    }

    #[test]
    fn getmempoolinfo_cluster_limits_follow_the_pool_rather_than_a_constant() {
        let ctx = Arc::new(Context::new());
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            *pool = bitcoin_rs_mempool::Mempool::new(bitcoin_rs_mempool::MempoolLimits {
                cluster_count: 7,
                cluster_size_vbytes: 4_242,
                ..bitcoin_rs_mempool::MempoolLimits::default()
            });
        }

        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("getmempoolinfo", &json!([]))
            .unwrap_or_else(|err| panic!("getmempoolinfo failed: {err}"));

        assert_eq!(
            result
                .get("limitclustercount")
                .and_then(JsonValueTrait::as_i64),
            Some(7),
            "limitclustercount must follow the pool: {result:?}"
        );
        assert_eq!(
            result
                .get("limitclustersize")
                .and_then(JsonValueTrait::as_i64),
            Some(4_242),
            "limitclustersize must follow the pool: {result:?}"
        );
    }

    #[test]
    fn getmempoolinfo_minrelaytxfee_reflects_custom_mempool_floor() {
        let ctx = Arc::new(Context::new());
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            *pool = bitcoin_rs_mempool::Mempool::new(bitcoin_rs_mempool::MempoolLimits {
                min_relay_fee_sat_per_kvb: 5_000,
                ..bitcoin_rs_mempool::MempoolLimits::default()
            });
        }

        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("getmempoolinfo", &json!([]))
            .unwrap_or_else(|err| panic!("getmempoolinfo failed: {err}"));
        let Some(min_relay) = result.get("minrelaytxfee").and_then(JsonValueTrait::as_f64) else {
            panic!("minrelaytxfee missing: {result:?}");
        };
        let Some(mempool_min_fee) = result.get("mempoolminfee").and_then(JsonValueTrait::as_f64)
        else {
            panic!("mempoolminfee missing: {result:?}");
        };

        assert!(
            (min_relay - 0.00005).abs() < 1e-9,
            "expected ~0.00005, got {min_relay}"
        );
        assert!(
            (mempool_min_fee - 0.00005).abs() < 1e-9,
            "expected ~0.00005, got {mempool_min_fee}"
        );
    }

    #[test]
    fn getmempoolinfo_maxmempool_reflects_custom_limit() {
        let ctx = Context::new();
        *ctx.mempool.gateway.pool().write() =
            bitcoin_rs_mempool::Mempool::new(bitcoin_rs_mempool::MempoolLimits {
                max_total_bytes: 50_000_000,
                ..bitcoin_rs_mempool::MempoolLimits::default()
            });
        let ctx = Arc::new(ctx);
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("getmempoolinfo", &json!([]))
            .unwrap_or_else(|err| panic!("getmempoolinfo failed: {err}"));
        let Some(maxmempool) = result.get("maxmempool").and_then(JsonValueTrait::as_u64) else {
            panic!("maxmempool missing: {result:?}");
        };
        assert_eq!(maxmempool, 50_000_000);
    }

    #[test]
    fn getmempoolinfo_omits_mempool_sequence_like_core() {
        let ctx = Arc::new(Context::new());
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("getmempoolinfo", &json!([]))
            .unwrap_or_else(|err| panic!("getmempoolinfo failed: {err}"));
        assert!(
            result.get("mempool_sequence").is_none(),
            "mempool_sequence must stay absent from getmempoolinfo: {result:?}"
        );
    }

    #[test]
    fn getmempoolinfo_policy_fields_project_the_enforced_record() {
        let ctx = Arc::new(Context::new());
        *ctx.mempool.gateway.pool().write() =
            bitcoin_rs_mempool::Mempool::new(bitcoin_rs_mempool::MempoolLimits {
                incremental_relay_fee_sat_per_kvb: 237,
                ..Default::default()
            });
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("getmempoolinfo", &json!([]))
            .unwrap_or_else(|err| panic!("getmempoolinfo failed: {err}"));
        assert_eq!(
            result
                .get("permitbaremultisig")
                .and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        assert_eq!(
            result
                .get("maxdatacarriersize")
                .and_then(JsonValueTrait::as_u64),
            Some(83)
        );
        assert_eq!(
            result
                .get("limitclustercount")
                .and_then(JsonValueTrait::as_i64),
            Some(64)
        );
        assert_eq!(
            result
                .get("limitclustersize")
                .and_then(JsonValueTrait::as_i64),
            Some(101_000)
        );
        assert_eq!(
            result.get("optimal").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        let Some(incremental) = result
            .get("incrementalrelayfee")
            .and_then(JsonValueTrait::as_f64)
        else {
            panic!("incrementalrelayfee missing: {result:?}");
        };
        assert!((incremental - 0.00000237).abs() < 1e-12);
        assert_eq!(
            result.get("fullrbf").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
    }

    #[test]
    fn getmempoolinfo_policy_follows_the_configured_pool_limits() {
        let ctx = Arc::new(Context::new());
        ctx.mempool.gateway.pool().write().limits.cluster_count = 7;
        ctx.mempool
            .gateway
            .pool()
            .write()
            .limits
            .cluster_size_vbytes = 42_000;
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("getmempoolinfo", &json!([]))
            .unwrap_or_else(|err| panic!("getmempoolinfo failed: {err}"));
        assert_eq!(
            result
                .get("limitclustercount")
                .and_then(JsonValueTrait::as_i64),
            Some(7)
        );
        assert_eq!(
            result
                .get("limitclustersize")
                .and_then(JsonValueTrait::as_i64),
            Some(42_000)
        );
        assert_eq!(
            result.get("fullrbf").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
    }

    #[test]
    fn getrawmempool_with_sequence_flag_wraps_response() {
        let ctx = Arc::new(Context::new());
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("getrawmempool", &json!([false, true]))
            .unwrap_or_else(|err| panic!("getrawmempool failed: {err}"));
        let Some(seq) = result
            .get("mempool_sequence")
            .and_then(JsonValueTrait::as_u64)
        else {
            panic!("mempool_sequence missing: {result:?}");
        };
        assert_eq!(seq, 1);
        let Some(txids) = result.get("txids").and_then(JsonContainerTrait::as_array) else {
            panic!("txids missing: {result:?}");
        };
        assert!(txids.is_empty());
    }

    #[test]
    fn getrawmempool_sequence_reports_next_mutation_after_admission() {
        let ctx = Arc::new(Context::new());
        let admitted = tx(9, Vec::new());
        let admitted_txid = admitted.txid().to_string();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            let Ok(_) =
                pool.insert_entry(MempoolEntry::new(Arc::new(admitted), 100, 1_000, 0, 0, 0))
            else {
                panic!("admitted insert failed");
            };
        }

        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("getrawmempool", &json!([false, true]))
            .unwrap_or_else(|err| panic!("getrawmempool failed: {err}"));
        let Some(seq) = result
            .get("mempool_sequence")
            .and_then(JsonValueTrait::as_u64)
        else {
            panic!("mempool_sequence missing: {result:?}");
        };
        assert_eq!(seq, 2);
        assert_eq!(seq, 1_u64.wrapping_add(1));
        let Some(txids) = result.get("txids").and_then(JsonContainerTrait::as_array) else {
            panic!("txids missing: {result:?}");
        };
        assert_eq!(txids.len(), 1);
        assert_eq!(
            txids.first().and_then(|value| value.as_str()),
            Some(admitted_txid.as_str())
        );
    }

    #[test]
    fn getrawmempool_without_sequence_flag_returns_bare_array() {
        let ctx = Arc::new(Context::new());
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("getrawmempool", &json!([]))
            .unwrap_or_else(|err| panic!("getrawmempool failed: {err}"));
        assert!(result.is_array(), "expected bare array: {result:?}");
    }

    #[test]
    fn getrawmempool_verbose_with_sequence_is_rejected() {
        let ctx = Arc::new(Context::new());
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let error = handler
            .dispatch("getrawmempool", &json!([true, true]))
            .expect_err("verbose+sequence must be rejected");
        assert!(matches!(
            error,
            RpcError::InvalidParams(msg) if msg.contains("Verbose results cannot contain mempool sequence values")
        ));
    }

    // API-02
    #[test]
    fn getmempoolcluster_projects_the_same_mining_chunks_from_every_member()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let low = tx(1, vec![OutPoint::new(Txid::default(), 0)]);
        let high = tx(2, vec![OutPoint::new(Txid::default(), 1)]);
        let unrelated = tx(3, vec![OutPoint::new(Txid::default(), 2)]);
        let low_id = low.txid();
        let high_id = high.txid();
        let mut bridge = tx(4, vec![OutPoint::new(low_id, 0), OutPoint::new(high_id, 0)]);
        bridge.inputs[0].witness = Witness::from_stack(vec![vec![1]]);
        let bridge_id = bridge.txid();
        let witness_id = bridge.wtxid();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            for (tx, vsize, fee, sigops) in [
                (low, 100, 1_000, 20),
                (high, 61, 8_000, 0),
                (unrelated, 61, 9_000, 0),
                (bridge, 104, 5_000, 0),
            ] {
                pool.insert_entry(MempoolEntry::new(Arc::new(tx), vsize, fee, 1, 7, sigops))?;
            }
        }

        let query = |params| handler.dispatch("getmempoolcluster", &params);
        let cluster = query(json!([low_id.to_string()]))?;
        assert_eq!(
            cluster,
            query(json!({"txid": high_id.to_string().to_uppercase()}))?
        );
        assert_eq!(cluster, query(json!({"args": [bridge_id.to_string()]}))?);
        assert_eq!(cluster["txcount"], json!(3));
        assert_eq!(cluster["clusterweight"], json!(400 + 244 + 414));
        assert_eq!(
            cluster["chunks"],
            json!([
                {"chunkfee": 0.00008, "chunkweight": 244, "txs": [high_id.to_string()]},
                {"chunkfee": 0.00006, "chunkweight": 814, "txs": [low_id.to_string(), bridge_id.to_string()]}
            ])
        );
        assert_eq!(
            query(json!([witness_id.to_string()]))
                .expect_err("not a txid")
                .code(),
            -5
        );

        ctx.mempool
            .gateway
            .pool()
            .write()
            .prioritise(bridge_id, -5_500)
            .expect("negative fee delta");
        let split = query(json!([bridge_id.to_string()]))?;
        assert_eq!(split["chunks"][0], cluster["chunks"][0]);
        assert_eq!(split["chunks"][1]["txs"], json!([low_id.to_string()]));
        assert_eq!(
            split["chunks"][2],
            json!({"chunkfee": -0.000005, "chunkweight": 414, "txs": [bridge_id.to_string()]})
        );

        ctx.mempool
            .gateway
            .pool()
            .write()
            .remove_for_reorg(&[bridge_id]);
        let single = query(json!([low_id.to_string()]))?;
        assert_eq!(single["txcount"], json!(1));
        assert_eq!(single["clusterweight"], json!(400));
        assert_eq!(
            single["chunks"],
            json!([{"chunkfee": 0.00001, "chunkweight": 400, "txs": [low_id.to_string()]}])
        );
        assert_eq!(
            query(json!([bridge_id.to_string()]))
                .expect_err("removed bridge")
                .code(),
            -5
        );
        Ok(())
    }

    // API-02
    #[test]
    fn getmempoolcluster_checks_names_then_arity_then_txid_before_lookup() {
        let handler = crate::Handler::new(Arc::new(Context::new()));
        for (params, code) in [
            (json!({"args": [false, false], "unknown": 1}), -8),
            (json!({"args": [false], "txid": false}), -8),
            (json!([]), -1),
            (json!([false, false]), -1),
            (json!([null]), -3),
            (json!({"txid": 42}), -3),
            (json!(["ab"]), -8),
            (json!(["z".repeat(64)]), -8),
            (json!(["0".repeat(64)]), -5),
        ] {
            let error = handler
                .dispatch("getmempoolcluster", &params)
                .expect_err("invalid query");
            assert_eq!(error.code(), code, "params: {params}");
        }
    }

    #[test]
    fn getmempooldescendants_walks_real_descendant_graph()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());
        let parent = tx(1, Vec::new());
        let parent_txid = parent.txid();
        let child = tx(2, vec![OutPoint::new(parent_txid, 0)]);
        let child_txid = child.txid().to_string();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            pool.insert_entry(MempoolEntry::new(Arc::new(parent), 100, 1_000, 0, 0, 0))?;
            pool.insert_entry(MempoolEntry::new(Arc::new(child), 100, 1_000, 0, 0, 0))?;
        }

        let result = getmempooldescendants(&ctx, &json!([parent_txid.to_string()]))?;
        let Some(array) = result.as_array() else {
            return Err(crate::test_error::TestError::Missing(
                "expected descendants array",
            ));
        };

        assert_eq!(array.len(), 1);
        assert_eq!(
            array.first().and_then(|value| value.as_str()),
            Some(child_txid.as_str())
        );
        let verbose = getmempooldescendants(&ctx, &json!([parent_txid.to_string(), true]))?;
        let child_entry = getmempoolentry(&ctx, &json!([child_txid]))?;
        assert_eq!(verbose.get(&child_txid), Some(&child_entry));
        let all = getrawmempool(&ctx, &json!([true]))?;
        assert_eq!(all.get(&child_txid), Some(&child_entry));
        assert_eq!(
            child_entry.get("depends"),
            Some(&json!([parent_txid.to_string()]))
        );
        assert_eq!(child_entry.get("ancestorcount"), Some(&json!(2)));
        Ok(())
    }

    #[test]
    fn getmempoolancestors_walks_real_ancestor_graph() -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());
        let parent = tx(3, Vec::new());
        let parent_txid = parent.txid();
        let parent_txid_string = parent_txid.to_string();
        let child = tx(4, vec![OutPoint::new(parent_txid, 0)]);
        let child_txid = child.txid();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            pool.insert_entry(MempoolEntry::new(Arc::new(parent), 100, 1_000, 0, 0, 0))?;
            pool.insert_entry(MempoolEntry::new(Arc::new(child), 100, 1_000, 0, 0, 0))?;
        }

        let result = getmempoolancestors(&ctx, &json!([child_txid.to_string()]))?;
        let Some(array) = result.as_array() else {
            return Err(crate::test_error::TestError::Missing(
                "expected ancestors array",
            ));
        };

        assert_eq!(array.len(), 1);
        assert_eq!(
            array.first().and_then(|value| value.as_str()),
            Some(parent_txid_string.as_str())
        );
        let verbose = getmempoolancestors(&ctx, &json!([child_txid.to_string(), true]))?;
        let parent_entry = getmempoolentry(&ctx, &json!([parent_txid_string]))?;
        assert_eq!(verbose.get(&parent_txid_string), Some(&parent_entry));
        assert_eq!(
            parent_entry.get("spentby"),
            Some(&json!([child_txid.to_string()]))
        );
        assert_eq!(parent_entry.get("descendantcount"), Some(&json!(2)));
        Ok(())
    }

    #[test]
    fn getmempoolentry_emits_depends_when_input_spends_mempool_tx() {
        let ctx = Arc::new(Context::new());
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let parent = Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: Vec::new(),
            outputs: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: vec![0x51].into(),
            }],
        };
        let parent_txid = parent.txid();
        let child = Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: parent_txid,
                    vout: 0,
                },
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: Vec::new(),
        };
        let child_txid = child.txid();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            let parent_entry =
                bitcoin_rs_mempool::MempoolEntry::new(Arc::new(parent), 100, 1_000, 1, 7, 0);
            let Ok(_) = pool.insert_entry(parent_entry) else {
                panic!("parent insert failed");
            };
            let child_entry =
                bitcoin_rs_mempool::MempoolEntry::new(Arc::new(child), 100, 1_000, 1, 7, 0);
            let Ok(_) = pool.insert_entry(child_entry) else {
                panic!("child insert failed");
            };
        }
        let result = handler
            .dispatch("getmempoolentry", &json!([child_txid.to_string()]))
            .unwrap_or_else(|err| panic!("getmempoolentry: {err}"));
        let Some(depends) = result.get("depends").and_then(JsonContainerTrait::as_array) else {
            panic!("depends missing: {result:?}");
        };
        assert_eq!(depends.len(), 1, "expected one depends entry");
    }

    #[test]
    fn getmempoolentry_bip125_replaceable_reflects_input_sequence() {
        let ctx = Arc::new(Context::new());
        let rbf_tx = Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid(Hash256::from_le_bytes(&[0xaa; 32])),
                    vout: 0,
                },
                script_sig: Script::new(),
                sequence: Sequence::from_consensus(0x0000_0001),
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: vec![0x51].into(),
            }],
        };
        let rbf_txid = rbf_tx.txid();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            let Ok(_) =
                pool.insert_entry(MempoolEntry::new(Arc::new(rbf_tx), 100, 10_000, 1, 7, 0))
            else {
                panic!("mempool insert failed");
            };
        }
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("getmempoolentry", &json!([rbf_txid.to_string()]))
            .unwrap_or_else(|err| panic!("getmempoolentry failed: {err}"));
        assert_eq!(
            result
                .get("bip125-replaceable")
                .and_then(JsonValueTrait::as_bool),
            Some(true)
        );
    }

    fn tx(label: u8, previous_outputs: Vec<OutPoint>) -> Tx {
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: previous_outputs
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    script_sig: Script::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            outputs: vec![TxOut {
                value: Amount::from_sat(5_000 + u64::from(label)),
                script_pubkey: vec![label].into(),
            }],
        }
    }
}

#[cfg(test)]
mod usage_wiring_tests {
    use alloc::sync::Arc;

    use bitcoin_rs_consensus::primitives::{
        Amount, Hash256, LockTime, OutPoint, Script, Sequence, Tx, TxIn, TxOut, Txid, Witness,
    };
    use bitcoin_rs_mempool::MempoolEntry;
    use sonic_rs::{JsonValueTrait, json};

    use super::*;

    #[test]
    fn getmempoolinfo_usage_is_the_pools_memory_not_its_vsize_sum() {
        let ctx = Arc::new(Context::new());
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            for tag in 0_u8..4 {
                let tx = Tx {
                    version: 2,
                    lock_time: LockTime::ZERO,
                    inputs: vec![TxIn {
                        previous_output: OutPoint::new(
                            Txid::from(Hash256::from_le_bytes(&[tag; 32])),
                            0,
                        ),
                        script_sig: Script::new(),
                        sequence: Sequence::MAX,
                        witness: Witness::new(),
                    }],
                    outputs: vec![TxOut {
                        value: Amount::from_sat(10_000),
                        script_pubkey: vec![0x51; 128].into(),
                    }],
                };
                let entry = MempoolEntry::new(Arc::new(tx), 100, 10_000, 1, 7, 0);
                let Ok(_id) = pool.insert_entry(entry) else {
                    panic!("fixture insert failed");
                };
            }
        }

        let value =
            getmempoolinfo(&ctx, &json!([])).unwrap_or_else(|err| panic!("getmempoolinfo: {err}"));
        let Some(bytes) = value.get("bytes").and_then(JsonValueTrait::as_u64) else {
            panic!("bytes missing: {value:?}");
        };
        let Some(usage) = value.get("usage").and_then(JsonValueTrait::as_u64) else {
            panic!("usage missing: {value:?}");
        };

        assert!(bytes > 0, "the fixture must hold transactions");
        assert_ne!(
            usage, bytes,
            "`usage` was literally `bytes`; that is the defect"
        );
        assert!(usage > bytes, "{usage} vs {bytes}");
    }
}

#[cfg(test)]
mod spentby_tests {
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use bitcoin_rs_consensus::primitives::{
        Amount, Hash256, LockTime, OutPoint, Script, Sequence, Tx, TxIn, TxOut, Txid, Witness,
    };
    use bitcoin_rs_mempool::MempoolEntry;
    use sonic_rs::json;

    use super::*;

    fn tx_with(inputs: &[OutPoint], outputs: u32, tag: u64) -> Tx {
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: inputs
                .iter()
                .map(|previous_output| TxIn {
                    previous_output: *previous_output,
                    script_sig: Script::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            outputs: (0..outputs)
                .map(|vout| TxOut {
                    value: Amount::from_sat(
                        10_000_u64
                            .saturating_add(u64::from(vout))
                            .saturating_add(tag.saturating_mul(1_000)),
                    ),
                    script_pubkey: vec![0x51].into(),
                })
                .collect(),
        }
    }

    // API-32
    #[test]
    #[expect(
        clippy::expect_used,
        reason = "fixture and RPC failures identify the broken boundary"
    )]
    fn gettxspendingprevout_projects_queries_and_removal_from_the_existing_index() {
        let (ctx, root, _) = graph_ctx();
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let outputs = json!([
            {"txid": root.to_string().to_uppercase(), "vout": 2},
            {"txid": root.to_string(), "vout": 0},
            {"txid": root.to_string(), "vout": 3},
            {"txid": root.to_string().to_uppercase(), "vout": 2},
        ]);
        let answer = handler
            .dispatch("gettxspendingprevout", &json!([outputs]))
            .expect("spending query");
        assert_eq!(
            answer[0], answer[3],
            "duplicate input remains a duplicate row"
        );
        assert_eq!(
            answer[0]["txid"], outputs[0]["txid"],
            "preserve caller spelling"
        );
        assert_eq!(
            answer[2], outputs[2],
            "absent spender omits optional fields"
        );
        let pooled_spender = ctx
            .mempool
            .gateway
            .read()
            .outpoint_spender(OutPoint::new(root, 2))
            .expect("consistent index")
            .expect("child b")
            .entry
            .txid;
        assert_eq!(answer[0]["spendingtxid"], json!(pooled_spender.to_string()));
        ctx.mempool
            .gateway
            .pool()
            .write()
            .remove_for_reorg(&[pooled_spender]);
        let after = handler
            .dispatch("gettxspendingprevout", &json!([outputs]))
            .expect("after removal");
        assert_eq!(after[0], outputs[0]);
        assert_eq!(after[1], answer[1], "other spender remains resident");
        assert_eq!(after[3], outputs[3]);
    }

    // API-32
    #[test]
    #[expect(
        clippy::expect_used,
        reason = "a valid count here would violate the RPC contract"
    )]
    fn gettxspendingprevout_rejects_argument_count_with_local_shape_errors() {
        let handler = crate::Handler::new(Arc::new(Context::new()));
        for (params, expected_code) in [
            (json!([]), RpcError::INVALID_PARAMS),
            (json!({}), RpcError::INVALID_PARAMS),
            (json!([[], {}, false]), -1),
            (json!({"args": [[], {}, false]}), -1),
        ] {
            assert_eq!(
                handler
                    .dispatch("gettxspendingprevout", &params)
                    .expect_err("invalid argument count")
                    .code(),
                expected_code
            );
        }
    }

    fn graph_ctx() -> (Arc<Context>, Txid, Vec<String>) {
        let confirmed = OutPoint::new(Txid(Hash256::from_le_bytes(&[7_u8; 32])), 0);
        let root = tx_with(&[confirmed], 3, 1);
        let root_txid = root.txid();
        let child_a = tx_with(&[OutPoint::new(root_txid, 0)], 1, 2);
        let child_a_txid = child_a.txid();
        let child_b = tx_with(
            &[OutPoint::new(root_txid, 1), OutPoint::new(root_txid, 2)],
            1,
            3,
        );
        let child_b_txid = child_b.txid();
        let child_c = tx_with(&[OutPoint::new(child_a_txid, 0)], 1, 4);
        let loner = tx_with(
            &[OutPoint::new(Txid(Hash256::from_le_bytes(&[9_u8; 32])), 0)],
            1,
            5,
        );

        let root_spenders = if child_a.txid() > child_b.txid() {
            [child_a, child_b]
        } else {
            [child_b, child_a]
        };
        let [first_spender, second_spender] = root_spenders;

        let ctx = Arc::new(Context::new());
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            for tx in [root, first_spender, second_spender, child_c, loner] {
                let entry = MempoolEntry::new(Arc::new(tx), 100, 10_000, 1, 7, 0);
                let Ok(_id) = pool.insert_entry(entry) else {
                    panic!("mempool insert failed while building the fixture");
                };
            }
        }
        let mut expected = [child_a_txid, child_b_txid]
            .map(|txid| txid.to_string())
            .to_vec();
        expected.sort();
        (ctx, root_txid, expected)
    }

    fn rendered_spentby(value: &sonic_rs::Value) -> Vec<String> {
        let Some(array) = value.get("spentby").and_then(|spentby| spentby.as_array()) else {
            panic!("spentby missing from {value}");
        };
        array
            .iter()
            .map(|item| {
                item.as_str()
                    .unwrap_or_else(|| panic!("spentby entry is not a string: {item}"))
                    .to_owned()
            })
            .collect()
    }

    #[test]
    fn getmempoolentry_reports_every_spender_of_the_root() {
        let (ctx, root_txid, expected) = graph_ctx();
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("getmempoolentry", &json!([root_txid.to_string()]))
            .unwrap_or_else(|err| panic!("getmempoolentry failed: {err}"));
        let rendered = sonic_rs::to_string(&result)
            .unwrap_or_else(|err| panic!("re-encoding the response failed: {err}"));
        let rendered: sonic_rs::Value = sonic_rs::from_str(&rendered)
            .unwrap_or_else(|err| panic!("re-parsing the response failed: {err}"));
        assert_eq!(rendered_spentby(&rendered), expected);
    }
}
