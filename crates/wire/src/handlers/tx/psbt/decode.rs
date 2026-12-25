use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::fmt::{Display, Write as _};

use bitcoin::bip32::KeySource;
use bitcoin::hashes::Hash as _;
use bitcoin::hex::DisplayHex as _;
use bitcoin::psbt::{Input, Output, raw};
use bitcoin::taproot::TapLeafHash;
use bitcoin::{ScriptBuf, Transaction, XOnlyPublicKey, secp256k1};
use bitcoin_rs_consensus::primitives::{self as native, Network};
use sonic_rs::{Array, JsonValueMutTrait as _, Value, json};

use super::{fee, psbt_param};
use crate::context::Context;
use crate::error::RpcError;
use crate::tx_render;

pub(crate) fn decodepsbt(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    let psbt = psbt_param(params, 1)?;
    let network = ctx.chain.chain_network;
    let mut result = json!({"psbt_version": psbt.version});
    if let Ok(Some(amount)) = fee(&psbt) {
        let _ = result.insert("fee", tx_render::signed_btc_amount_json(amount));
    }
    let _ = result.insert("tx", transaction_json(psbt.unsigned_tx, network));
    let xpubs: Array = psbt
        .xpub
        .iter()
        .map(|(key, origin)| keypath("xpub", key, origin))
        .collect();
    let _ = result.insert("global_xpubs", Value::from(xpubs));
    let _ = result.insert("unknown", unknown(&psbt.unknown));
    let _ = result.insert("proprietary", proprietary(&psbt.proprietary));
    let inputs: Array = psbt
        .inputs
        .into_iter()
        .map(|input| input_json(input, network))
        .collect();
    let outputs: Array = psbt
        .outputs
        .iter()
        .map(|output| output_json(output, network))
        .collect();
    let _ = result.insert("inputs", Value::from(inputs));
    let _ = result.insert("outputs", Value::from(outputs));
    Ok(result)
}

fn transaction_json(tx: Transaction, network: Network) -> Value {
    let inputs = tx
        .input
        .into_iter()
        .map(|input| {
            let mut witness = if input.witness.is_empty() {
                native::Witness::new()
            } else {
                native::Witness::with_capacity(input.witness.len(), input.witness.size())
            };
            for item in input.witness.iter() {
                witness.push(item);
            }
            native::TxIn {
                previous_output: native::OutPoint::new(
                    native::Txid(native::Hash256::from_le_bytes(
                        input.previous_output.txid.as_byte_array(),
                    )),
                    input.previous_output.vout,
                ),
                script_sig: native::Script::from_bytes(input.script_sig.into_bytes()),
                sequence: native::Sequence::from_consensus(input.sequence.0),
                witness,
            }
        })
        .collect();
    let outputs = tx
        .output
        .into_iter()
        .map(|output| native::TxOut {
            value: native::Amount::from_sat(output.value.to_sat()),
            script_pubkey: native::Script::from_bytes(output.script_pubkey.into_bytes()),
        })
        .collect();
    let tx = native::Tx {
        version: tx.version.0.cast_unsigned(),
        lock_time: native::LockTime::from_consensus(tx.lock_time.to_consensus_u32()),
        inputs,
        outputs,
    };
    let mut value = tx_render::transaction_json(&tx, network, None);
    if let Some(object) = value.as_object_mut() {
        object.remove(&"hex");
    }
    value
}

fn raw_key(key: &raw::Key) -> String {
    format!("{:02x}{:x}", key.type_value, key.key.as_hex())
}

fn unknown(entries: &BTreeMap<raw::Key, Vec<u8>>) -> Value {
    let mut result = json!({});
    for (key, value) in entries {
        let _ = result.insert(&raw_key(key), json!(value.to_lower_hex_string()));
    }
    result
}

fn proprietary(entries: &BTreeMap<raw::ProprietaryKey, Vec<u8>>) -> Value {
    let rows: Array = entries
        .iter()
        .map(|(key, value)| {
            json!({
                "identifier": key.prefix.to_lower_hex_string(),
                "subtype": key.subtype,
                "key": raw_key(&key.to_key()),
                "value": value.to_lower_hex_string(),
            })
        })
        .collect();
    Value::from(rows)
}

fn keypath(kind: &str, key: &impl Display, (fingerprint, path): &KeySource) -> Value {
    let mut text = String::from("m");
    for child in path {
        let _ = write!(text, "/{child:#}");
    }
    let mut row = json!({"master_fingerprint":fingerprint.to_string(), "path":text});
    let _ = row.insert(kind, json!(key.to_string()));
    row
}

fn scripts(
    result: &mut Value,
    network: Network,
    redeem: Option<&ScriptBuf>,
    witness: Option<&ScriptBuf>,
) {
    for (name, script) in [("redeem_script", redeem), ("witness_script", witness)] {
        if let Some(script) = script.filter(|script| !script.is_empty()) {
            let _ = result.insert(
                name,
                tx_render::script_json(script.as_bytes(), network, true, false),
            );
        }
    }
}

fn origins(
    result: &mut Value,
    keys: &BTreeMap<secp256k1::PublicKey, KeySource>,
    tap_keys: &BTreeMap<XOnlyPublicKey, (Vec<TapLeafHash>, KeySource)>,
    internal_key: Option<XOnlyPublicKey>,
) {
    if !keys.is_empty() {
        let rows: Array = keys
            .iter()
            .map(|(key, source)| keypath("pubkey", key, source))
            .collect();
        let _ = result.insert("bip32_derivs", Value::from(rows));
    }
    if !tap_keys.is_empty() {
        let rows: Array = tap_keys
            .iter()
            .map(|(key, (leaves, source))| {
                let mut row = keypath("pubkey", key, source);
                let hashes: Array = leaves.iter().map(|hash| json!(hash.to_string())).collect();
                let _ = row.insert("leaf_hashes", Value::from(hashes));
                row
            })
            .collect();
        let _ = result.insert("taproot_bip32_derivs", Value::from(rows));
    }
    if let Some(key) = internal_key {
        let _ = result.insert("taproot_internal_key", json!(key.to_string()));
    }
}

fn extensions(
    result: &mut Value,
    props: &BTreeMap<raw::ProprietaryKey, Vec<u8>>,
    unknowns: &BTreeMap<raw::Key, Vec<u8>>,
) {
    if !props.is_empty() {
        let _ = result.insert("proprietary", proprietary(props));
    }
    if !unknowns.is_empty() {
        let _ = result.insert("unknown", unknown(unknowns));
    }
}

fn input_json(input: Input, network: Network) -> Value {
    let mut result = json!({});
    scripts(
        &mut result,
        network,
        input.redeem_script.as_ref(),
        input.witness_script.as_ref(),
    );
    origins(
        &mut result,
        &input.bip32_derivation,
        &input.tap_key_origins,
        input.tap_internal_key,
    );
    extensions(&mut result, &input.proprietary, &input.unknown);
    signatures(&mut result, &input);
    taproot(&mut result, &input);
    preimages(
        &mut result,
        "ripemd160_preimages",
        &input.ripemd160_preimages,
    );
    preimages(&mut result, "sha256_preimages", &input.sha256_preimages);
    preimages(&mut result, "hash160_preimages", &input.hash160_preimages);
    preimages(&mut result, "hash256_preimages", &input.hash256_preimages);
    if let Some(tx) = input.non_witness_utxo {
        let _ = result.insert("non_witness_utxo", transaction_json(tx, network));
    }
    if let Some(coin) = input.witness_utxo {
        let mut utxo = json!({});
        let _ = utxo.insert("amount", tx_render::btc_amount_json(coin.value.to_sat()));
        let _ = utxo.insert(
            "scriptPubKey",
            tx_render::script_pub_key_json(coin.script_pubkey.as_bytes(), network),
        );
        let _ = result.insert("witness_utxo", utxo);
    }
    result
}

fn preimages(result: &mut Value, name: &str, map: &BTreeMap<impl bitcoin::hashes::Hash, Vec<u8>>) {
    if map.is_empty() {
        return;
    }
    let mut rows = json!({});
    for (key, preimage) in map {
        let _ = rows.insert(
            &key[..].to_lower_hex_string(),
            json!(preimage.to_lower_hex_string()),
        );
    }
    let _ = result.insert(name, rows);
}

fn signatures(result: &mut Value, input: &Input) {
    if !input.partial_sigs.is_empty() {
        let mut sigs = json!({});
        for (key, sig) in &input.partial_sigs {
            let _ = sigs.insert(
                &key.to_string(),
                json!(sig.serialize().to_lower_hex_string()),
            );
        }
        let _ = result.insert("partial_signatures", sigs);
    }
    if let Some(sighash) = input.sighash_type {
        let name = match sighash.to_u32() {
            0 => "DEFAULT",
            1 => "ALL",
            2 => "NONE",
            3 => "SINGLE",
            0x81 => "ALL|ANYONECANPAY",
            0x82 => "NONE|ANYONECANPAY",
            0x83 => "SINGLE|ANYONECANPAY",
            _ => "",
        };
        let _ = result.insert("sighash", json!(name));
    }
    if let Some(script) = input.final_script_sig.as_ref().filter(|s| !s.is_empty()) {
        let _ = result.insert(
            "final_scriptSig",
            json!({
                "asm":tx_render::script_asm_with_sighash(script.as_bytes()),
                "hex":script.as_bytes().to_lower_hex_string(),
            }),
        );
    }
    if let Some(witness) = input
        .final_script_witness
        .as_ref()
        .filter(|w| !w.is_empty())
    {
        let stack: Array = witness
            .iter()
            .map(|item| json!(item.to_lower_hex_string()))
            .collect();
        let _ = result.insert("final_scriptwitness", Value::from(stack));
    }
}

fn taproot(result: &mut Value, input: &Input) {
    if let Some(root) = input.tap_merkle_root {
        let _ = result.insert("taproot_merkle_root", json!(root.to_string()));
    }
    if let Some(sig) = input.tap_key_sig {
        let _ = result.insert(
            "taproot_key_path_sig",
            json!(sig.serialize().to_lower_hex_string()),
        );
    }
    if !input.tap_script_sigs.is_empty() {
        let sigs: Array = input.tap_script_sigs.iter().map(|((key, leaf), sig)| json!({
            "pubkey":key.to_string(), "leaf_hash":leaf.to_string(), "sig":sig.serialize().to_lower_hex_string(),
        })).collect();
        let _ = result.insert("taproot_script_path_sigs", Value::from(sigs));
    }
    if !input.tap_scripts.is_empty() {
        let mut leaves = BTreeMap::<_, Array>::new();
        for (control, leaf) in &input.tap_scripts {
            leaves
                .entry(leaf)
                .or_default()
                .push(json!(control.serialize().to_lower_hex_string()));
        }
        let rows: Array = leaves.into_iter().map(|((script, version), controls)| {
            let mut row = json!({"script":script.as_bytes().to_lower_hex_string(), "leaf_ver":version.to_consensus()});
            let _ = row.insert("control_blocks", Value::from(controls));
            row
        }).collect();
        let _ = result.insert("taproot_scripts", Value::from(rows));
    }
}

fn output_json(output: &Output, network: Network) -> Value {
    let mut result = json!({});
    scripts(
        &mut result,
        network,
        output.redeem_script.as_ref(),
        output.witness_script.as_ref(),
    );
    origins(
        &mut result,
        &output.bip32_derivation,
        &output.tap_key_origins,
        output.tap_internal_key,
    );
    extensions(&mut result, &output.proprietary, &output.unknown);
    if let Some(tree) = &output.tap_tree {
        let leaves: Array = tree
            .script_leaves()
            .map(|leaf| {
                json!({
                    "depth":leaf.merkle_branch().len(),
                    "leaf_ver":leaf.version().to_consensus(),
                    "script":leaf.script().as_bytes().to_lower_hex_string(),
                })
            })
            .collect();
        let _ = result.insert("taproot_tree", Value::from(leaves));
    }
    result
}
