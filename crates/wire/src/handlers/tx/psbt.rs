use alloc::sync::Arc;

use bitcoin::consensus::Decodable;
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::{Input, Psbt};
use bitcoin::secp256k1::rand::{Rng, thread_rng};
use bitcoin::{Amount, ScriptBuf, Transaction, TxIn, TxOut, absolute, transaction};
use bitcoin_rs_consensus::primitives as native;
use hashbrown::HashSet;
use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _, Value};

use crate::base64;
use crate::context::Context;
use crate::error::RpcError;
use crate::handlers::{
    ensure_at_most_params, optional_bool, params_array, required_str, wrong_type_plain,
};

pub(crate) mod analysis;
pub(crate) mod decode;
pub(crate) mod update;

fn encode(psbt: &Psbt) -> Value {
    sonic_rs::json!(base64::encode(&psbt.serialize()))
}

fn parse(raw: &str) -> Result<Psbt, RpcError> {
    let invalid = || RpcError::Deserialization("TX decode failed: invalid PSBT".into());
    if raw.len() > crate::server::MAX_BODY_BYTES {
        return Err(invalid());
    }
    let bytes = base64::decode(raw).map_err(|()| invalid())?;
    let mut reader = bytes.as_slice();
    let psbt = Psbt::deserialize_from_reader(&mut reader).map_err(|_| invalid())?;
    if !reader.is_empty() || !consistent_prevouts(&psbt) {
        return Err(invalid());
    }
    Ok(psbt)
}

pub(super) fn consistent_prevouts(psbt: &Psbt) -> bool {
    for (txin, input) in psbt.unsigned_tx.input.iter().zip(&psbt.inputs) {
        if let Some(previous) = &input.non_witness_utxo {
            let outpoint = txin.previous_output;
            let Some(output) = usize::try_from(outpoint.vout)
                .ok()
                .and_then(|index| previous.output.get(index))
            else {
                return false;
            };
            if previous.compute_txid() != outpoint.txid
                || input
                    .witness_utxo
                    .as_ref()
                    .is_some_and(|coin| coin != output)
            {
                return false;
            }
        }
    }
    true
}

pub(super) fn conflicting_split_prevouts(current: &Psbt, incoming: &Psbt) -> bool {
    current
        .unsigned_tx
        .input
        .iter()
        .zip(&current.inputs)
        .zip(&incoming.inputs)
        .any(|((txin, left), right)| {
            let conflicts = |parent: &Input, witness: &Input| {
                parent.non_witness_utxo.is_some()
                    && parent.witness_utxo.is_none()
                    && witness.witness_utxo.as_ref().is_some_and(|coin| {
                        funding_output(parent, txin.previous_output.vout) != Some(coin)
                    })
            };
            conflicts(left, right) || conflicts(right, left)
        })
}

fn psbt_param(params: &Value, max: usize) -> Result<Psbt, RpcError> {
    ensure_at_most_params(params, max)?;
    parse(required_str(params, 0, "psbt is required")?)
}

fn check_input_budget(psbt: &Psbt) -> Result<(), RpcError> {
    if psbt.inputs.len() > 1024 {
        return Err(RpcError::InvalidParameter(
            "PSBT exceeds the 1024 input processing limit".into(),
        ));
    }
    Ok(())
}

fn funding_output(input: &Input, vout: u32) -> Option<&TxOut> {
    input.witness_utxo.as_ref().or_else(|| {
        input
            .non_witness_utxo
            .as_ref()?
            .output
            .get(usize::try_from(vout).ok()?)
    })
}

fn uses_default_sighash(input: &Input, coin: &TxOut) -> bool {
    use bitcoin::sighash::{EcdsaSighashType, TapSighashType};
    let taproot = coin.script_pubkey.is_p2tr();
    let expected = if taproot {
        TapSighashType::Default
    } else {
        TapSighashType::All
    };
    input.sighash_type.is_none_or(|ty| ty == expected.into())
        && input
            .tap_key_sig
            .iter()
            .chain(input.tap_script_sigs.values())
            .all(|sig| sig.sighash_type == expected)
        && (taproot
            || input
                .partial_sigs
                .values()
                .all(|sig| sig.sighash_type == EcdsaSighashType::All))
}

fn add_amount(sum: i64, output: &TxOut) -> Option<i64> {
    let total = sum.checked_add(i64::try_from(output.value.to_sat()).ok()?)?;
    (total <= native::Amount::MAX_MONEY.to_sat().cast_signed()).then_some(total)
}

#[derive(Debug, thiserror::Error)]
enum FeeError {
    #[error("PSBT is not valid. Input {index} has invalid value")]
    InvalidInput { index: usize },
    #[error("PSBT is not valid. Output amount invalid")]
    InvalidOutput,
}

fn fee(psbt: &Psbt) -> Result<Option<i64>, FeeError> {
    let mut total = 0;
    let mut complete = true;
    for (index, (txin, input)) in psbt.unsigned_tx.input.iter().zip(&psbt.inputs).enumerate() {
        let Some(output) = funding_output(input, txin.previous_output.vout) else {
            complete = false;
            continue;
        };
        total = add_amount(total, output).ok_or(FeeError::InvalidInput { index })?;
    }
    if !complete {
        return Ok(None);
    }
    let outputs = psbt
        .unsigned_tx
        .output
        .iter()
        .try_fold(0, add_amount)
        .ok_or(FeeError::InvalidOutput)?;
    Ok(Some(total - outputs))
}

fn unsigned(tx: Transaction) -> Result<Value, RpcError> {
    let psbt = Psbt::from_unsigned_tx(tx).map_err(|_| {
        RpcError::Deserialization("Inputs must not have scriptSigs and scriptWitnesses".into())
    })?;
    Ok(encode(&psbt))
}

fn txout(mut output: native::TxOut) -> TxOut {
    TxOut {
        value: Amount::from_sat(output.value.to_sat()),
        script_pubkey: ScriptBuf::from_bytes(core::mem::take(&mut *output.script_pubkey)),
    }
}

fn create_outputs(outputs: &Value, network: bitcoin::Network) -> Result<Vec<TxOut>, RpcError> {
    let parse_output = |key: &str, value: &Value| {
        let output =
            super::parse_create_tx_output(key, value, network).map_err(|error| match error {
                RpcError::InvalidParams(_) => RpcError::InvalidType("Invalid amount".into()),
                error => error,
            })?;
        if output.value > native::Amount::MAX_MONEY {
            return Err(RpcError::InvalidType("Amount out of range".into()));
        }
        Ok(txout(output))
    };
    let parsed: Vec<TxOut> = if let Some(object) = outputs.as_object() {
        object
            .iter()
            .map(|(key, value)| parse_output(key, value))
            .collect::<Result<_, _>>()?
    } else {
        let array = outputs
            .as_array()
            .ok_or_else(|| wrong_type_plain(outputs, "array or object"))?;
        array
            .iter()
            .map(|entry| {
                let (key, value) = entry
                    .as_object()
                    .filter(|obj| obj.len() == 1)
                    .and_then(|obj| obj.iter().next())
                    .ok_or_else(|| {
                        RpcError::InvalidParameter(
                            "Each output must contain exactly one key".into(),
                        )
                    })?;
                parse_output(key, value)
            })
            .collect::<Result<_, _>>()?
    };
    let mut seen = HashSet::with_capacity(parsed.len());
    for output in &parsed {
        let script = output.script_pubkey.as_bytes();
        let destination = if output.script_pubkey.is_op_return() {
            &script[..1]
        } else {
            script
        };
        if !seen.insert(destination) {
            return Err(RpcError::InvalidParameter(
                "Duplicate output destination".into(),
            ));
        }
    }
    drop(seen);
    Ok(parsed)
}

pub(crate) fn createpsbt(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_at_most_params(params, 5)?;
    let args = params_array(params)?;
    let inputs = args
        .first()
        .ok_or(RpcError::InvalidParams("inputs are required"))?;
    let inputs = inputs
        .as_array()
        .ok_or_else(|| wrong_type_plain(inputs, "array"))?;
    let outputs = args
        .get(1)
        .ok_or(RpcError::InvalidParams("outputs are required"))?;
    let number = |index: usize, default: u32| {
        let Some(value) = args.get(index).filter(|value| !value.is_null()) else {
            return Ok(default);
        };
        if !value.is_number() {
            return Err(wrong_type_plain(value, "number"));
        }
        value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| RpcError::InvalidParameter("Value out of range".into()))
    };
    let locktime = number(2, 0)?;
    let version = number(4, 2)?;
    if !(1..=3).contains(&version) {
        return Err(RpcError::InvalidParameter(
            "Transaction version out of range".into(),
        ));
    }
    let replaceable = optional_bool(params, 3, true)?;
    let inputs =
        super::parse_create_tx_inputs(inputs, super::create_tx_sequence(replaceable, locktime))
            .map_err(|error| match error {
                RpcError::InvalidParams(message) => RpcError::InvalidParameter(message.into()),
                error => error,
            })?;
    if args.get(3).and_then(Value::as_bool) == Some(true)
        && !inputs.is_empty()
        && inputs
            .iter()
            .all(|txin| txin.sequence > native::Sequence::ENABLE_RBF_NO_LOCKTIME)
    {
        return Err(RpcError::InvalidParameter(
            "Sequence numbers contradict replaceable".into(),
        ));
    }
    let input = inputs
        .into_iter()
        .map(|txin| TxIn {
            previous_output: bitcoin::OutPoint::new(
                bitcoin::Txid::from_byte_array(*txin.previous_output.txid.as_bytes()),
                txin.previous_output.vout,
            ),
            sequence: bitcoin::Sequence(txin.sequence.to_consensus()),
            ..TxIn::default()
        })
        .collect();
    unsigned(Transaction {
        version: transaction::Version(version.cast_signed()),
        lock_time: absolute::LockTime::from_consensus(locktime),
        input,
        output: create_outputs(
            outputs,
            crate::convert::bitcoin_network(ctx.chain.chain_network),
        )?,
    })
}

fn legacy_transaction(mut bytes: &[u8]) -> Option<Transaction> {
    let tx = Transaction {
        version: Decodable::consensus_decode(&mut bytes).ok()?,
        input: Decodable::consensus_decode(&mut bytes).ok()?,
        output: Decodable::consensus_decode(&mut bytes).ok()?,
        lock_time: Decodable::consensus_decode(&mut bytes).ok()?,
    };
    bytes.is_empty().then_some(tx)
}

pub(crate) fn converttopsbt(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_at_most_params(params, 3)?;
    let raw = required_str(params, 0, "hexstring is required")?;
    let permit = optional_bool(params, 1, false)?;
    let try_witness = optional_bool(params, 2, true)?;
    let try_legacy = !params_array(params)?
        .get(2)
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let _permit = ctx.tx_decode_admission.reserve([raw])?;
    let invalid = || RpcError::Deserialization("TX decode failed".into());
    let bytes = super::hex_decode(raw).map_err(|_| invalid())?;
    let mut tx = if try_witness {
        bitcoin::consensus::deserialize(&bytes).ok()
    } else {
        None
    }
    .or_else(|| try_legacy.then(|| legacy_transaction(&bytes)).flatten())
    .ok_or_else(invalid)?;
    if permit {
        for input in &mut tx.input {
            input.script_sig = ScriptBuf::new();
            input.witness.clear();
        }
    }
    unsigned(tx)
}

fn shuffle<T, M>(entries: &mut [T], maps: &mut [M]) {
    let mut rng = thread_rng();
    for index in (1..entries.len()).rev() {
        let other = rng.gen_range(0..=index);
        entries.swap(index, other);
        maps.swap(index, other);
    }
}

pub(crate) fn joinpsbts(_ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_at_most_params(params, 1)?;
    let txs = params_array(params)?
        .first()
        .ok_or(RpcError::InvalidParams("txs is required"))?;
    let txs = txs
        .as_array()
        .ok_or_else(|| wrong_type_plain(txs, "array"))?;
    if txs.len() < 2 {
        return Err(RpcError::InvalidParameter(
            "At least two PSBTs are required".into(),
        ));
    }
    let mut seen = HashSet::new();
    let mut joined = Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::ONE,
        lock_time: absolute::LockTime::from_consensus(u32::MAX),
        input: vec![],
        output: vec![],
    })
    .map_err(|error| RpcError::Internal(error.to_string()))?;
    let tx = &mut joined.unsigned_tx;
    for value in txs {
        let psbt = parse(
            value
                .as_str()
                .ok_or_else(|| wrong_type_plain(value, "string"))?,
        )?;
        let source = psbt.unsigned_tx;
        tx.version.0 = tx
            .version
            .0
            .cast_unsigned()
            .max(source.version.0.cast_unsigned())
            .cast_signed();
        tx.lock_time = absolute::LockTime::from_consensus(
            tx.lock_time
                .to_consensus_u32()
                .min(source.lock_time.to_consensus_u32()),
        );
        for (txin, mut input) in source.input.into_iter().zip(psbt.inputs) {
            if !seen.insert(txin.previous_output) {
                return Err(RpcError::InvalidParameter(format!(
                    "Duplicate input {}",
                    txin.previous_output
                )));
            }
            input.partial_sigs.clear();
            input.final_script_sig = None;
            input.final_script_witness = None;
            input.tap_key_sig = None;
            input.tap_script_sigs.clear();
            input
                .unknown
                .retain(|key, _| !matches!(key.type_value, 0x1b | 0x1c));
            joined.inputs.push(input);
            tx.input.push(txin);
        }
        tx.output.extend(source.output);
        joined.outputs.extend(psbt.outputs);
        for (key, value) in psbt.unknown {
            joined.unknown.entry(key).or_insert(value);
        }
        for (key, value) in psbt.proprietary {
            joined.proprietary.entry(key).or_insert(value);
        }
        for (key, value) in psbt.xpub {
            if let Some(existing) = joined.xpub.get(&key)
                && existing != &value
            {
                return Err(RpcError::InvalidParameter(
                    "Conflicting global xpub origins".into(),
                ));
            }
            joined.xpub.insert(key, value);
        }
    }
    shuffle(&mut tx.input, &mut joined.inputs);
    shuffle(&mut tx.output, &mut joined.outputs);
    Ok(encode(&joined))
}

#[cfg(test)]
#[expect(clippy::expect_used)]
pub(crate) mod tests {
    use alloc::sync::Arc;
    use bitcoin::hashes::Hash as _;
    use bitcoin::hex::DisplayHex as _;
    use bitcoin::psbt::{Psbt, raw};
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Witness, absolute, transaction,
    };
    use bitcoin_rs_consensus::primitives as native;
    use bitcoin_rs_storage::utxo::contract::{BlockChanges, UtxoAdd};
    use sonic_rs::{JsonValueTrait as _, Value, json};

    use crate::base64;
    use crate::context::Context;
    use crate::handlers::Handler;

    fn fixture(tag: u8) -> Psbt {
        Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::from_consensus(u32::from(tag)),
            input: vec![TxIn {
                previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([tag; 32]), 0),
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(u64::from(tag)),
                script_pubkey: ScriptBuf::new(),
            }],
        })
        .expect("unsigned transaction")
    }

    fn encoded(psbt: &Psbt) -> String {
        base64::encode(&psbt.serialize())
    }

    pub(crate) fn decoded(value: &Value) -> Psbt {
        Psbt::deserialize(&base64::decode(value.as_str().expect("string")).expect("base64"))
            .expect("BIP174")
    }

    // API-02
    #[test]
    fn creator_binds_named_version_and_preserves_explicit_sequences_and_output_order() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let inputs = json!([{"txid": "12".repeat(32), "vout": 4},
            {"txid": "34".repeat(32), "vout": 5, "sequence": 17}]);
        let result = rpc
            .dispatch(
                "createpsbt",
                &json!({
                    "inputs": inputs, "outputs": [{"data":"01ff"}], "version": 3, "locktime": 9
                }),
            )
            .expect("create");
        let psbt = decoded(&result);
        assert_eq!(psbt.unsigned_tx.version.0, 3);
        assert_eq!(psbt.unsigned_tx.lock_time.to_consensus_u32(), 9);
        assert_eq!(psbt.unsigned_tx.input[0].sequence.0, 0xffff_fffd);
        assert_eq!(psbt.unsigned_tx.input[1].sequence.0, 17);
        assert_eq!(
            psbt.unsigned_tx.output[0].script_pubkey.as_bytes(),
            &[0x6a, 2, 1, 255]
        );
        assert_eq!(psbt.inputs.len(), 2);
        assert_eq!(psbt.outputs.len(), 1);
        let replaceable = |sequence: u32| {
            rpc.dispatch(
                "createpsbt",
                &json!([
                    [{"txid": "12".repeat(32), "vout": 4, "sequence": u32::MAX},
                     {"txid": "34".repeat(32), "vout": 5, "sequence": sequence}],
                    [{"data":"01ff"}], 0, true
                ]),
            )
        };
        assert_eq!(replaceable(u32::MAX).expect_err("all final").code(), -8);
        let mixed = decoded(&replaceable(17).expect("one input signals replacement"));
        assert_eq!(mixed.unsigned_tx.input[0].sequence.0, u32::MAX);
        assert_eq!(mixed.unsigned_tx.input[1].sequence.0, 17);
        for params in [
            json!([[], [{"data":"00"}, {"data":"11"}]]),
            json!([[], {}, 0, null, 4]),
        ] {
            assert_eq!(
                rpc.dispatch("createpsbt", &params)
                    .expect_err("invalid creation")
                    .code(),
                -8
            );
        }
    }

    // API-02
    #[test]
    fn conversion_requires_permission_to_drop_signatures_and_obeys_witness_hint() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let original = fixture(3);
        let mut tx = original.unsigned_tx.clone();
        tx.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
        tx.input[0].witness.push([1, 2]);
        let raw = bitcoin::consensus::serialize(&tx).to_lower_hex_string();
        for args in [json!([raw]), json!([raw, true, false])] {
            assert_eq!(
                rpc.dispatch("converttopsbt", &args)
                    .expect_err("invalid conversion")
                    .code(),
                -22
            );
        }
        let clean = rpc
            .dispatch(
                "converttopsbt",
                &json!({"hexstring":raw, "permitsigdata":true, "iswitness": true}),
            )
            .expect("strip");
        assert_eq!(decoded(&clean), original);
        let no_inputs = "02000000000101000000000000000000000000";
        let zero = rpc
            .dispatch("converttopsbt", &json!([no_inputs, false, false]))
            .expect("legacy zero-input tx");
        assert!(decoded(&zero).inputs.is_empty());
        assert_eq!(decoded(&zero).unsigned_tx.output[0].value.to_sat(), 1);
    }

    // API-02
    #[test]
    fn decode_projects_metadata_and_only_charges_known_coins() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let mut psbt = fixture(10);
        psbt.unknown.insert(
            raw::Key {
                type_value: 0xaa,
                key: vec![0x12],
            },
            vec![0xbb],
        );
        let absent = rpc
            .dispatch("decodepsbt", &json!([encoded(&psbt)]))
            .expect("decode");
        assert!(absent.get("fee").is_none());
        assert_eq!(absent["unknown"]["aa12"].as_str(), Some("bb"));
        assert!(absent["tx"].get("hex").is_none());
        assert_eq!(
            absent["tx"]["vin"][0]["txid"].as_str(),
            Some("0a".repeat(32).as_str())
        );
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(20),
            script_pubkey: ScriptBuf::new(),
        });
        let decoded = rpc
            .dispatch("decodepsbt", &json!({"psbt":encoded(&psbt)}))
            .expect("decode fee");
        assert_eq!(decoded["fee"].as_f64(), Some(0.00000010));
        assert_eq!(
            decoded["inputs"][0]["witness_utxo"]["amount"].as_f64(),
            Some(0.00000020)
        );
        let mut trailing = psbt.serialize();
        trailing.push(0);
        for method in ["decodepsbt", "analyzepsbt", "utxoupdatepsbt"] {
            assert_eq!(
                rpc.dispatch(method, &json!([base64::encode(&trailing)]))
                    .expect_err("trailing byte")
                    .code(),
                -22
            );
        }
    }

    // API-02
    #[test]
    fn decode_matches_the_full_psbt_sighash_value() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let mut psbt = fixture(10);
        for (raw, expected) in [
            (0, "DEFAULT"),
            (1, "ALL"),
            (2, "NONE"),
            (3, "SINGLE"),
            (0x81, "ALL|ANYONECANPAY"),
            (0x82, "NONE|ANYONECANPAY"),
            (0x83, "SINGLE|ANYONECANPAY"),
            (0x101, ""),
        ] {
            psbt.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from_u32(raw));
            let decoded = rpc
                .dispatch("decodepsbt", &json!([encoded(&psbt)]))
                .expect("decode sighash");
            assert_eq!(decoded["inputs"][0]["sighash"].as_str(), Some(expected));
        }
    }

    // API-02
    #[test]
    fn totals_above_the_money_limit_return_to_creator_and_never_quote_a_fee() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let mut tx = fixture(1).unsigned_tx;
        tx.input.push(fixture(2).unsigned_tx.input.remove(0));
        tx.output.push(tx.output[0].clone());
        let mut psbt = Psbt::from_unsigned_tx(tx).expect("unsigned transaction");
        let mut coin = psbt.unsigned_tx.output[0].clone();
        coin.value = Amount::MAX_MONEY;
        psbt.inputs[0].witness_utxo = Some(coin.clone());
        psbt.inputs[1].witness_utxo = Some(psbt.unsigned_tx.output[0].clone());

        let invalid = |psbt: &Psbt, cause: &str| {
            let params = json!([encoded(psbt)]);
            let analysis = rpc.dispatch("analyzepsbt", &params).expect("analysis");
            assert_eq!(analysis["next"].as_str(), Some("creator"));
            assert!(
                analysis["error"]
                    .as_str()
                    .is_some_and(|s| s.contains(cause))
            );
            assert!(analysis.get("fee").is_none());
            let decoded = rpc.dispatch("decodepsbt", &params).expect("decode");
            assert!(decoded.get("fee").is_none());
            assert!(decoded.get("error").is_none());
        };
        invalid(&psbt, "Input 1");
        psbt.inputs[0].witness_utxo = Some(psbt.unsigned_tx.output[0].clone());
        psbt.unsigned_tx.output[1] = coin;
        invalid(&psbt, "Output");
    }

    // API-02
    #[test]
    fn mismatched_prevouts_never_contribute_fees_or_reach_the_finalizer() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let mut previous = fixture(7).unsigned_tx;
        previous.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x6a]);
        let mut psbt = fixture(11);
        let previous_id = previous.compute_txid();
        let coin = previous.output[0].clone();
        psbt.inputs[0].non_witness_utxo = Some(previous);
        for method in ["decodepsbt", "analyzepsbt", "utxoupdatepsbt"] {
            assert_eq!(
                rpc.dispatch(method, &json!([encoded(&psbt)]))
                    .expect_err("wrong transaction")
                    .code(),
                -22
            );
        }
        psbt.unsigned_tx.input[0].previous_output = OutPoint::new(previous_id, 1);
        assert_eq!(
            rpc.dispatch("analyzepsbt", &json!([encoded(&psbt)]))
                .expect_err("missing vout")
                .code(),
            -22
        );
        psbt.unsigned_tx.input[0].previous_output.vout = 0;
        let analysis = rpc
            .dispatch("analyzepsbt", &json!([encoded(&psbt)]))
            .expect("unspendable");
        assert_eq!(analysis["next"].as_str(), Some("creator"));
        assert!(analysis.get("fee").is_none());
        assert!(analysis["error"].is_str());
        let value = rpc
            .dispatch("decodepsbt", &json!([encoded(&psbt)]))
            .expect("matched parent");
        assert_eq!(value["fee"].as_f64(), Some(-0.00000004));
        assert_eq!(
            value["inputs"][0]["non_witness_utxo"]["txid"].as_str(),
            Some(previous_id.to_string().as_str())
        );
        psbt.inputs[0].witness_utxo = Some(coin);
        let matching = json!([encoded(&psbt)]);
        psbt.inputs[0].witness_utxo.as_mut().expect("coin").value = Amount::from_sat(8);
        let conflicting = json!([encoded(&psbt)]);
        for method in ["decodepsbt", "analyzepsbt", "utxoupdatepsbt"] {
            rpc.dispatch(method, &matching).expect("matching coins");
            assert_eq!(
                rpc.dispatch(method, &conflicting)
                    .expect_err("conflicting witness amount")
                    .code(),
                -22
            );
        }
    }

    #[test]
    fn split_prevouts_round_trip_and_conflicting_coins_never_reach_finalization() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let mut parent = fixture(35).unsigned_tx;
        parent.output[0].script_pubkey =
            ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20]));
        let mut full = fixture(10);
        full.unsigned_tx.input[0].previous_output = OutPoint::new(parent.compute_txid(), 0);
        let mut witness = full.clone();
        witness.inputs[0].witness_utxo = Some(parent.output[0].clone());
        full.inputs[0].non_witness_utxo = Some(parent);

        for (first, second) in [(&full, &witness), (&witness, &full)] {
            let mut native = first.clone();
            native.combine(second.clone()).expect("library merge");
            let combined = rpc
                .dispatch("combinepsbt", &json!([[encoded(first), encoded(second)]]))
                .expect("matching split coins");
            assert_eq!(decoded(&combined), native);
            for method in ["decodepsbt", "analyzepsbt"] {
                let result = rpc.dispatch(method, &json!([combined])).expect("reuse");
                assert_eq!(result["fee"].as_f64(), Some(0.00000025));
            }
            let finalized = rpc
                .dispatch("finalizepsbt", &json!([combined, false]))
                .expect("matching unsigned PSBT");
            assert_eq!(finalized["complete"].as_bool(), Some(false));
        }

        witness.inputs[0].witness_utxo.as_mut().expect("coin").value = Amount::from_sat(36);
        for (first, second) in [(&full, &witness), (&witness, &full)] {
            let mut native = first.clone();
            native
                .combine(second.clone())
                .expect("library merge of split fields");
            let input = &native.inputs[0];
            let retained_conflict =
                input.non_witness_utxo.is_some() && input.witness_utxo.is_some();
            let raw = encoded(&native);
            for method in ["decodepsbt", "analyzepsbt"] {
                let result = rpc.dispatch(method, &json!([raw]));
                if retained_conflict {
                    assert_eq!(
                        result.expect_err("contradictory library result").code(),
                        -22
                    );
                } else {
                    result.expect("library normalized the conflicting pair");
                }
            }
            assert_eq!(
                rpc.dispatch("combinepsbt", &json!([[encoded(first), encoded(second)]]))
                    .expect_err("one satoshi conflict")
                    .code(),
                -32_602
            );
        }
        full.inputs[0].witness_utxo = witness.inputs[0].witness_utxo.take();
        let conflicting = encoded(&full);
        assert_eq!(
            rpc.dispatch("combinepsbt", &json!([[conflicting]]))
                .expect_err("already inconsistent")
                .code(),
            -32_602
        );
        assert_eq!(
            rpc.dispatch("finalizepsbt", &json!([conflicting, false]))
                .expect_err("inconsistent finalization input")
                .code(),
            -32_602
        );
    }

    // API-02
    #[test]
    fn analysis_separates_missing_metadata_valid_signatures_and_verified_finals() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let (metadata, signatures) = super::super::finalizepsbt_tests::signed_p2wpkh_psbts();
        let analyze = |psbt: &Value| {
            rpc.dispatch("analyzepsbt", &json!([psbt]))
                .expect("analyze")
        };
        let unknown = analyze(&json!(signatures));
        assert_eq!(unknown["next"].as_str(), Some("updater"));
        assert!(unknown.get("fee").is_none());
        let unsigned = analyze(&json!(metadata));
        assert_eq!(unsigned["inputs"][0]["has_utxo"].as_bool(), Some(true));
        assert_eq!(unsigned["fee"].as_f64(), Some(0.0001));
        assert!(unsigned["inputs"][0]["missing"]["pubkeys"][0].is_str());
        let signed = rpc
            .dispatch("combinepsbt", &json!([[metadata, signatures]]))
            .expect("combine");
        assert_eq!(analyze(&signed)["next"].as_str(), Some("finalizer"));
        let finalized = rpc
            .dispatch("finalizepsbt", &json!([signed, false]))
            .expect("finalize");
        let complete = analyze(&finalized["psbt"]);
        assert_eq!(complete["next"].as_str(), Some("extractor"));
        assert_eq!(complete["inputs"][0]["is_final"].as_bool(), Some(true));
        assert!(complete["estimated_vsize"].as_u64().is_some_and(|v| v > 60));
        let mut broken = decoded(&finalized["psbt"]);
        broken.inputs[0].final_script_witness = Some(Witness::from_slice(&[&[1_u8, 2]]));
        let invalid = analyze(&json!(encoded(&broken)));
        assert_ne!(invalid["next"].as_str(), Some("extractor"));
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).expect("secret");
        let key = bitcoin::PublicKey::new(secret.public_key(&secp));
        let mut parent = fixture(20).unsigned_tx;
        parent.output[0].script_pubkey = ScriptBuf::new_p2pkh(&key.pubkey_hash());
        let mut legacy = fixture(6);
        legacy.unsigned_tx.input[0].previous_output.txid = parent.compute_txid();
        legacy.inputs[0].witness_utxo = Some(parent.output[0].clone());
        legacy.inputs[0].non_witness_utxo = Some(parent);
        let mut cache = bitcoin::sighash::SighashCache::new(&legacy.unsigned_tx);
        let (message, sighash_type) = legacy.sighash_ecdsa(0, &mut cache).expect("legacy sighash");
        legacy.inputs[0].partial_sigs.insert(
            key,
            bitcoin::ecdsa::Signature {
                signature: secp.sign_ecdsa(&message, &secret),
                sighash_type,
            },
        );
        let bound = analyze(&json!(encoded(&legacy)));
        assert_eq!(bound["next"].as_str(), Some("finalizer"));
        legacy.inputs[0].non_witness_utxo = None;
        let unbound = analyze(&json!(encoded(&legacy)));
        assert_eq!(unbound["next"].as_str(), Some("updater"));
        assert_eq!(unbound["inputs"][0]["next"].as_str(), Some("updater"));
        assert!(unbound["inputs"][0].get("missing").is_none());
    }

    // API-02
    #[test]
    fn analysis_requires_the_committed_witness_policy_before_naming_signers() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let witness = ScriptBuf::from_hex(concat!(
            "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad",
            "76a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac"
        ))
        .expect("and_v(v:pk(G),pkh(2G))");
        let program = witness.to_p2wsh();
        let analyze = |psbt: &Psbt| {
            rpc.dispatch("analyzepsbt", &json!([encoded(psbt)]))
                .expect("analyze")
        };
        for wrapped in [false, true] {
            let mut psbt = fixture(6);
            psbt.inputs[0].witness_utxo = Some(TxOut {
                value: Amount::from_sat(20),
                script_pubkey: if wrapped {
                    program.to_p2sh()
                } else {
                    program.clone()
                },
            });
            psbt.inputs[0].redeem_script = wrapped.then(|| program.clone());
            psbt.inputs[0].witness_script = Some(ScriptBuf::new());
            let mismatch = analyze(&psbt);
            assert_eq!(mismatch["next"].as_str(), Some("updater"));
            assert_eq!(
                mismatch["inputs"][0]["missing"]["witnessscript"],
                json!(witness.wscript_hash().to_string())
            );
            psbt.inputs[0].witness_script = Some(witness.clone());
            let unknown = analyze(&psbt);
            assert_eq!(unknown["next"].as_str(), Some("updater"));
            assert_eq!(
                unknown["inputs"][0]["missing"]["pubkeys"],
                json!(["06afd46bcdfd22ef94ac122aa11f241244a37ecc"])
            );
            psbt.inputs[0].bip32_derivation.insert(
                "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
                    .parse()
                    .expect("2G"),
                Default::default(),
            );
            let known = analyze(&psbt);
            assert_eq!(known["next"].as_str(), Some("signer"));
            assert_eq!(known["inputs"][0]["next"].as_str(), Some("signer"));
            assert_eq!(
                known["inputs"][0]["missing"]["signatures"],
                json!([
                    "751e76e8199196d454941c45d1b3a323f1433bd6",
                    "06afd46bcdfd22ef94ac122aa11f241244a37ecc"
                ])
            );
        }
    }

    // API-02
    #[test]
    fn join_rejects_repeated_prevouts_and_moves_maps_with_their_transaction_entries() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let mut first = fixture(9);
        first.unsigned_tx.version = transaction::Version(3);
        first.inputs[0].final_script_sig = Some(ScriptBuf::from_bytes(vec![0x51]));
        let (_, signatures) = super::super::finalizepsbt_tests::signed_p2wpkh_psbts();
        let input = &mut first.inputs[0];
        input.partial_sigs = decoded(&json!(signatures)).inputs.remove(0).partial_sigs;
        let signer = input.partial_sigs.keys().next().expect("signer");
        let tap_sig = bitcoin::taproot::Signature::from_slice(&[1; 64]).expect("tap signature");
        input.tap_key_sig = Some(tap_sig);
        input.tap_script_sigs.insert(
            (
                signer.inner.x_only_public_key().0,
                bitcoin::taproot::TapLeafHash::from_byte_array([2; 32]),
            ),
            tap_sig,
        );
        input.final_script_witness = Some(Witness::from_slice(&[&[1_u8, 2]]));
        for type_value in [0x1b, 0x1c] {
            input.unknown.insert(
                raw::Key {
                    type_value,
                    key: vec![1],
                },
                vec![2],
            );
        }
        let key = raw::Key {
            type_value: 0xdd,
            key: vec![],
        };
        first.inputs[0].unknown.insert(key.clone(), vec![9]);
        first.outputs[0].unknown.insert(key.clone(), vec![9]);
        let mut second = fixture(2);
        second.inputs[0].unknown.insert(key.clone(), vec![2]);
        second.outputs[0].unknown.insert(key.clone(), vec![2]);
        let joined = decoded(
            &rpc.dispatch(
                "joinpsbts",
                &json!({"txs":[encoded(&first),encoded(&second)]}),
            )
            .expect("join"),
        );
        assert_eq!(joined.unsigned_tx.version.0, 3);
        assert_eq!(joined.unsigned_tx.lock_time.to_consensus_u32(), 2);
        assert_eq!((joined.inputs.len(), joined.outputs.len()), (2, 2));
        for (txin, map) in joined.unsigned_tx.input.iter().zip(joined.inputs) {
            assert!(map.final_script_sig.is_none());
            assert!(map.final_script_witness.is_none());
            assert!(map.partial_sigs.is_empty());
            assert!(map.tap_key_sig.is_none());
            assert!(map.tap_script_sigs.is_empty());
            assert_eq!(map.unknown.len(), 1);
            assert_eq!(
                map.unknown[&key],
                [txin.previous_output.txid.to_byte_array()[0]]
            );
        }
        for (txout, map) in joined.unsigned_tx.output.iter().zip(joined.outputs) {
            assert_eq!(u64::from(map.unknown[&key][0]), txout.value.to_sat());
        }
        second.unsigned_tx.input[0].previous_output = first.unsigned_tx.input[0].previous_output;
        second.unsigned_tx.input[0].sequence = bitcoin::Sequence(3);
        assert_eq!(
            rpc.dispatch("joinpsbts", &json!([[encoded(&first), encoded(&second)]]))
                .expect_err("duplicate")
                .code(),
            -8
        );
    }

    #[test]
    fn join_global_maps_follow_argument_order_and_reject_conflicting_origins() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
            .parse::<bitcoin::bip32::Xpub>()
            .expect("public fixture");
        let mut first = fixture(9);
        let mut second = fixture(2);
        for (psbt, tag) in [(&mut first, 9), (&mut second, 2)] {
            psbt.unknown.insert(
                raw::Key {
                    type_value: 0xdd,
                    key: vec![1],
                },
                vec![tag],
            );
            psbt.proprietary.insert(
                raw::ProprietaryKey {
                    prefix: b"fixture".to_vec(),
                    subtype: 1,
                    key: vec![2],
                },
                vec![tag, 3],
            );
            psbt.xpub.insert(
                xpub,
                (xpub.fingerprint(), bitcoin::bip32::DerivationPath::master()),
            );
        }
        let join =
            |a: &Psbt, b: &Psbt| rpc.dispatch("joinpsbts", &json!([[encoded(a), encoded(b)]]));
        for (a, b) in [(&first, &second), (&second, &first)] {
            let joined = decoded(&join(a, b).expect("identical origins"));
            assert_eq!(joined.unknown, a.unknown);
            assert_eq!(joined.proprietary, a.proprietary);
            assert_eq!(joined.xpub, a.xpub);
        }
        second.xpub.get_mut(&xpub).expect("origin").0 = [1, 2, 3, 4].into();
        for (a, b) in [(&first, &second), (&second, &first)] {
            assert_eq!(join(a, b).expect_err("different origins").code(), -8);
        }
    }

    // API-02
    #[test]
    fn expensive_psbt_operations_reject_large_input_sets_before_processing() {
        let rpc = Handler::new(Arc::new(Context::new()));
        let mut tx = fixture(1).unsigned_tx;
        tx.input = (0..1025)
            .map(|vout| {
                let mut input = tx.input[0].clone();
                input.previous_output.vout = vout;
                input
            })
            .collect();
        let params = json!([encoded(&Psbt::from_unsigned_tx(tx).expect("unsigned"))]);
        for method in ["analyzepsbt", "utxoupdatepsbt"] {
            assert_eq!(
                rpc.dispatch(method, &params)
                    .expect_err("processing limit")
                    .code(),
                -8
            );
        }
    }

    // API-02
    #[test]
    fn updater_preserves_the_full_mempool_parent_and_validates_the_output() {
        use bitcoin_rs_mempool::MempoolEntry;

        let ctx = Arc::new(Context::new());
        let rpc = Handler::new(Arc::clone(&ctx));
        let mut parent = super::super::tests::fixture_genesis().txs.remove(0);
        let program = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([3; 20]));
        parent.outputs[0].script_pubkey = native::Script::from_bytes(program.into_bytes());
        let tx: bitcoin::Transaction =
            bitcoin::consensus::deserialize(&native::consensus_bytes(&parent)).expect("parent");
        let vsize = u32::try_from(parent.vsize()).expect("fixture size");
        let entry = MempoolEntry::new(Arc::new(parent), vsize, u64::from(vsize), 0, 0, 0);
        ctx.mempool
            .gateway
            .pool()
            .write()
            .insert_entry(entry)
            .expect("insert");
        let mut psbt = fixture(6);
        psbt.unsigned_tx.input[0].previous_output.txid = tx.compute_txid();
        let updated = rpc
            .dispatch("utxoupdatepsbt", &json!([encoded(&psbt)]))
            .expect("parent lookup");
        let result = decoded(&updated);
        assert_eq!(result.inputs[0].non_witness_utxo.as_ref(), Some(&tx));
        assert_eq!(result.inputs[0].witness_utxo.as_ref(), tx.output.first());
        psbt.unsigned_tx.input[0].previous_output.vout = u32::MAX;
        assert!(
            rpc.dispatch("utxoupdatepsbt", &json!([encoded(&psbt)]))
                .is_err()
        );
    }

    // API-02
    #[test]
    fn updater_uses_live_coins_for_missing_index_bodies_but_propagates_query_failures() {
        use crate::context::{
            DerivedIndexInfo, DerivedIndexQuery, TxQueryError, TxUnavailableCause,
        };

        struct IndexFailure(TxQueryError);

        impl DerivedIndexQuery for IndexFailure {
            fn transaction(&self, _: &native::Txid) -> Result<Option<native::Tx>, TxQueryError> {
                Err(self.0.clone())
            }

            fn outpoint_value(&self, _: &native::OutPoint) -> Result<Option<u64>, TxQueryError> {
                Err(self.0.clone())
            }

            fn index_info(&self) -> Result<DerivedIndexInfo, TxQueryError> {
                Ok(DerivedIndexInfo {
                    synced: true,
                    best_block_height: 1,
                    applied_height: 1,
                    historical_height: 1,
                    verified_height: 1,
                    coverage_height: 1,
                })
            }
        }

        let mut changes = BlockChanges::default();
        let program = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20]));
        changes.add(UtxoAdd::new(
            native::OutPoint::new(native::Txid(native::Hash256::from_le_bytes(&[6; 32])), 0),
            native::TxOut {
                value: native::Amount::from_sat(35),
                script_pubkey: native::Script::from_bytes(program.as_bytes().to_vec()),
            },
            false,
            1,
        ));
        let params = json!([encoded(&fixture(6))]);
        let update = |error| {
            let mut ctx = Context::new();
            ctx.indexes.derived_index = Some(Arc::new(IndexFailure(error)));
            ctx.populate_fixture_coins(&changes).expect("seed");
            Handler::new(Arc::new(ctx)).dispatch("utxoupdatepsbt", &params)
        };
        let result = update(TxQueryError::Unavailable(
            TxUnavailableCause::BlockBodyMissing { height: 1 },
        ))
        .expect("live coin");
        let mut expected = fixture(6);
        expected.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(35),
            script_pubkey: program,
        });
        assert_eq!(decoded(&result), expected);
        for error in [
            TxQueryError::Unavailable(TxUnavailableCause::BodyReadBudgetExhausted),
            TxQueryError::Storage("body read failed".into()),
            TxQueryError::ExpiredView,
        ] {
            assert_eq!(update(error).expect_err("index failure").code(), -32_603);
        }
    }

    // API-02
    #[test]
    fn updater_rejects_sighash_conflicts_and_does_not_promote_legacy_coins() {
        let ctx = Arc::new(Context::new());
        let rpc = Handler::new(Arc::clone(&ctx));
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(
            native::OutPoint::new(native::Txid(native::Hash256::from_le_bytes(&[8; 32])), 0),
            native::TxOut {
                value: native::Amount::from_sat(35),
                script_pubkey: native::Script::from_bytes(vec![0x51]),
            },
            false,
            1,
        ));
        ctx.populate_fixture_coins(&changes).expect("seed");
        let psbt = fixture(8);
        let unchanged = rpc
            .dispatch("utxoupdatepsbt", &json!([encoded(&psbt)]))
            .expect("legacy");
        assert_eq!(decoded(&unchanged), psbt);
        let mut psbt = fixture(9);
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(35),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([1; 20])),
        });
        psbt.inputs[0].sighash_type = Some(bitcoin::sighash::EcdsaSighashType::Single.into());
        assert_eq!(
            rpc.dispatch("utxoupdatepsbt", &json!([encoded(&psbt)]))
                .expect_err("sighash mismatch")
                .code(),
            -22
        );
    }

    // API-02
    #[test]
    fn update_uses_live_witness_coins_and_matching_public_descriptors_only() {
        let ctx = Arc::new(Context::new());
        let rpc = Handler::new(Arc::clone(&ctx));
        let pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let script = ScriptBuf::new_p2wpkh(
            &pubkey
                .parse::<bitcoin::PublicKey>()
                .expect("key")
                .wpubkey_hash()
                .expect("compressed"),
        );
        let mut psbt = fixture(6);
        psbt.unsigned_tx.output[0].script_pubkey = script.clone();
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(
            native::OutPoint::new(native::Txid(native::Hash256::from_le_bytes(&[6; 32])), 0),
            native::TxOut {
                value: native::Amount::from_sat(20),
                script_pubkey: native::Script::from_bytes(script.into_bytes()),
            },
            false,
            1,
        ));
        ctx.populate_fixture_coins(&changes).expect("seed");
        let updated = decoded(
            &rpc.dispatch(
                "utxoupdatepsbt",
                &json!({
                    "psbt":encoded(&psbt), "descriptors":[format!("wpkh([12345678/0]{pubkey})")]
                }),
            )
            .expect("update"),
        );
        assert_eq!(
            updated.inputs[0]
                .witness_utxo
                .as_ref()
                .expect("coin")
                .value
                .to_sat(),
            20
        );
        assert_eq!(updated.inputs[0].bip32_derivation.len(), 1);
        assert_eq!(
            updated.outputs[0].bip32_derivation,
            updated.inputs[0].bip32_derivation
        );
        assert!(updated.inputs[0].partial_sigs.is_empty());
        let next = rpc
            .dispatch("analyzepsbt", &json!([encoded(&updated)]))
            .expect("analysis");
        assert_eq!(next["next"].as_str(), Some("signer"));
        assert_eq!(
            next["inputs"][0]["missing"]["signatures"][0].as_str(),
            Some("751e76e8199196d454941c45d1b3a323f1433bd6")
        );
        let missing = fixture(4);
        assert_eq!(
            decoded(
                &rpc.dispatch("utxoupdatepsbt", &json!([encoded(&missing)]))
                    .expect("unknown coin")
            ),
            missing
        );
        assert_eq!(
            rpc.dispatch("utxoupdatepsbt", &json!([encoded(&psbt), ["invalid"]]))
                .expect_err("bad descriptor")
                .code(),
            -5
        );
    }

    // API-02
    #[test]
    fn updater_counts_multipath_branches_and_derives_the_matching_input_origin() {
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let desc = format!("wpkh({xpub}/<0;1>/*)");
        let root = xpub.parse::<bitcoin::bip32::Xpub>().expect("mainnet xpub");
        let path: bitcoin::bip32::DerivationPath = "m/1/2".parse().expect("path");
        let child = root
            .derive_pub(&bitcoin::secp256k1::Secp256k1::verification_only(), &path)
            .expect("public child");
        let coin = TxOut {
            value: Amount::from_sat(35),
            script_pubkey: ScriptBuf::new_p2wpkh(
                &bitcoin::PublicKey::new(child.public_key)
                    .wpubkey_hash()
                    .expect("compressed"),
            ),
        };
        let rpc = live_coin_handler(&coin);
        let psbt = encoded(&fixture(6));
        let update = |end: u32| {
            rpc.dispatch(
                "utxoupdatepsbt",
                &json!([psbt, [{"desc": desc, "range": [0, end]}]]),
            )
        };
        assert_eq!(update(512).expect_err("1026 scripts").code(), -8);
        let origin = (root.fingerprint(), path);
        for end in [2, 511] {
            let updated = decoded(&update(end).expect("within script limit"));
            assert_eq!(updated.inputs[0].witness_utxo.as_ref(), Some(&coin));
            assert_eq!(
                updated.inputs[0].bip32_derivation[&child.public_key],
                origin
            );
        }
    }

    pub(crate) fn padded_updater_pair(target_bytes: usize, coin: TxOut) -> (String, Psbt) {
        let mut expected = fixture(6);
        expected.inputs[0].witness_utxo = Some(coin);
        let base_len = expected.serialize().len();
        let chunk = |index: usize, len: usize| {
            (
                raw::Key {
                    type_value: 0xaa,
                    key: u32::try_from(index)
                        .expect("chunk index")
                        .to_be_bytes()
                        .to_vec(),
                },
                vec![0x5a; len],
            )
        };
        let mut probe = expected.clone();
        let (key, value) = chunk(0, 4096);
        probe.inputs[0].unknown.insert(key, value);
        let chunk_wire = probe.serialize().len() - base_len;
        assert!(target_bytes > base_len + chunk_wire + 512);
        let deficit = target_bytes - base_len;
        let mut full_chunks = deficit / chunk_wire;
        let mut remainder = deficit % chunk_wire;
        if remainder < 512 {
            full_chunks -= 1;
            remainder += chunk_wire;
        }
        let final_len = remainder - 9;
        assert!((253usize..=65_535usize).contains(&final_len));
        for index in 0..full_chunks {
            let (key, value) = chunk(index, 4096);
            expected.inputs[0].unknown.insert(key, value);
        }
        let (key, _) = chunk(full_chunks, 0);
        expected.inputs[0]
            .unknown
            .insert(key, vec![0xa5; final_len]);
        assert_eq!(expected.serialize().len(), target_bytes);
        let witness_utxo = expected.inputs[0].witness_utxo.take();
        let input_text = encoded(&expected);
        expected.inputs[0].witness_utxo = witness_utxo;
        (input_text, expected)
    }

    pub(crate) fn live_coin_handler(coin: &TxOut) -> Handler {
        let ctx = Arc::new(Context::new());
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(
            native::OutPoint::new(native::Txid(native::Hash256::from_le_bytes(&[6; 32])), 0),
            native::TxOut {
                value: native::Amount::from_sat(coin.value.to_sat()),
                script_pubkey: native::Script::from_bytes(coin.script_pubkey.as_bytes().to_vec()),
            },
            false,
            1,
        ));
        ctx.populate_fixture_coins(&changes).expect("seed");
        Handler::new(ctx)
    }

    // API-02
    #[test]
    fn in_process_updater_reuses_the_full_base64_limit_without_an_http_envelope() {
        let coin = TxOut {
            value: Amount::from_sat(35),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20])),
        };
        let encoded_limit = 16 * 1_024 * 1_024;
        let rpc = live_coin_handler(&coin);
        let (input_text, expected) = padded_updater_pair(encoded_limit / 4 * 3, coin);
        assert!(input_text.len() < encoded_limit);
        let updated = rpc
            .dispatch("utxoupdatepsbt", &json!([input_text]))
            .expect("at limit");
        let text = updated.as_str().expect("string");
        assert_eq!(text.len(), encoded_limit);
        assert_eq!(decoded(&updated), expected);
        let again = rpc
            .dispatch("utxoupdatepsbt", &json!([text]))
            .expect("reuse at limit");
        assert_eq!(again.as_str().expect("string").len(), encoded_limit);
        assert_eq!(decoded(&again), expected);
    }

    // API-02
    #[test]
    fn in_process_updater_rejects_one_quantum_over_the_full_base64_limit() {
        let coin = TxOut {
            value: Amount::from_sat(35),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20])),
        };
        let limit = 16 * 1_024 * 1_024;
        let rpc = live_coin_handler(&coin);
        let (input_text, expected) = padded_updater_pair(limit / 4 * 3 + 1, coin);
        let over_text = encoded(&expected);
        assert_eq!(over_text.len(), limit + 4);
        assert!(over_text.len() > limit);
        assert!(input_text.len() < limit);
        assert_eq!(
            rpc.dispatch("utxoupdatepsbt", &json!([input_text]))
                .expect_err("over limit update")
                .code(),
            -8
        );
    }
}
