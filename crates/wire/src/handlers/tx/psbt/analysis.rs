use alloc::sync::Arc;

use bitcoin::hashes::{Hash as _, hash160};
use bitcoin::hex::DisplayHex as _;
use bitcoin::key::TapTweak;
use bitcoin::psbt::{Input, Psbt};
use bitcoin::script::Instruction;
use bitcoin::secp256k1::{Secp256k1, VerifyOnly};
use bitcoin::sighash::Prevouts;
use bitcoin::transaction::{InputWeightPrediction, predict_weight};
use bitcoin::{PublicKey, Script, TxOut, Witness};
use hashbrown::HashMap;
use miniscript::interpreter::Interpreter;
use miniscript::psbt::PsbtExt as _;
use miniscript::{Miniscript, Segwitv0, Terminal};
use sonic_rs::{Array, Value, json};

use super::{fee, funding_output, psbt_param};
use crate::context::Context;
use crate::error::RpcError;
use crate::tx_render::signed_btc_amount_json;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Role {
    Updater,
    Signer,
    Finalizer,
    Extractor,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Updater => "updater",
            Self::Signer => "signer",
            Self::Finalizer => "finalizer",
            Self::Extractor => "extractor",
        }
    }
}

pub(crate) fn analyzepsbt(_ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    let mut psbt = psbt_param(params, 1)?;
    super::check_input_budget(&psbt)?;
    let fee = match fee(&psbt) {
        Ok(value) => value,
        Err(error) => return Ok(json!({"next":"creator", "error":error.to_string()})),
    };
    let secp = Secp256k1::verification_only();
    let verified = verified_inputs(&psbt, &secp);
    let mut next = Role::Extractor;
    let mut rows = Array::with_capacity(psbt.inputs.len());
    let mut estimates = Vec::with_capacity(psbt.inputs.len());
    for (index, is_final) in verified.into_iter().enumerate() {
        let vout = psbt.unsigned_tx.input[index].previous_output.vout;
        let coin = funding_output(&psbt.inputs[index], vout);
        if coin.is_some_and(|coin| {
            coin.script_pubkey.is_op_return()
                || coin.script_pubkey.len() > bitcoin_rs_consensus::script::MAX_SCRIPT_SIZE
        }) {
            return Ok(
                json!({"next":"creator", "error":format!("PSBT is not valid. Input {index} spends unspendable output")}),
            );
        }
        let mut row = json!({"has_utxo":coin.is_some(), "is_final":is_final});
        let role = if is_final {
            Role::Extractor
        } else if !coin.is_some_and(|coin| can_sign(&psbt.inputs[index], coin)) {
            Role::Updater
        } else if can_finalize(&mut psbt, index, &secp) {
            Role::Finalizer
        } else {
            missing(&psbt.inputs[index], vout, &mut row, &secp)
        };
        let _ = row.insert("next", json!(role.name()));
        rows.push(row);
        next = next.min(role);
        if let Some(prediction) = predict_input(&psbt.inputs[index], vout, role) {
            estimates.push(prediction);
        }
    }
    let mut result = json!({"next":next.name()});
    if !rows.is_empty() {
        let _ = result.insert("inputs", Value::from(rows));
    }
    if let Some(amount) = fee {
        let _ = result.insert("fee", signed_btc_amount_json(amount));
        if estimates.len() == psbt.inputs.len() {
            let outputs = psbt
                .unsigned_tx
                .output
                .iter()
                .map(|out| out.script_pubkey.len());
            let size = predict_weight(estimates, outputs).to_vbytes_ceil();
            let rate = (amount * 1000).div_euclid(size.cast_signed());
            let _ = result.insert("estimated_vsize", json!(size));
            let _ = result.insert("estimated_feerate", signed_btc_amount_json(rate));
        }
    }
    Ok(result)
}

fn verified_inputs(psbt: &Psbt, secp: &Secp256k1<VerifyOnly>) -> Vec<bool> {
    let tx = &psbt.unsigned_tx;
    let coins = psbt
        .iter_funding_utxos()
        .collect::<Result<Vec<_>, _>>()
        .ok();
    let empty = Witness::new();
    psbt.inputs
        .iter()
        .enumerate()
        .map(|(index, input)| {
            if input.final_script_sig.is_none() && input.final_script_witness.is_none() {
                return false;
            }
            let txin = &tx.input[index];
            let Some(coin) = funding_output(input, txin.previous_output.vout) else {
                return false;
            };
            let script = input
                .final_script_sig
                .as_deref()
                .unwrap_or_else(|| Script::new());
            let witness = input.final_script_witness.as_ref().unwrap_or(&empty);
            let Ok(interpreter) = Interpreter::from_txdata(
                &coin.script_pubkey,
                script,
                witness,
                txin.sequence,
                tx.lock_time,
            ) else {
                return false;
            };
            let prevouts = match &coins {
                Some(all) => Prevouts::All(all),
                None => Prevouts::One(index, coin),
            };
            interpreter
                .iter(secp, tx, index, &prevouts)
                .all(|item| item.is_ok())
        })
        .collect()
}

fn can_sign(input: &Input, coin: &TxOut) -> bool {
    if !super::uses_default_sighash(input, coin) {
        return false;
    }
    let script = &coin.script_pubkey;
    input.non_witness_utxo.is_some()
        || script.is_witness_program()
        || (script.is_p2sh()
            && input
                .redeem_script
                .as_ref()
                .is_some_and(|redeem| redeem.is_witness_program() && redeem.to_p2sh() == *script))
}

fn can_finalize(psbt: &mut Psbt, index: usize, secp: &Secp256k1<VerifyOnly>) -> bool {
    let input = &psbt.inputs[index];
    if input.final_script_sig.is_some() || input.final_script_witness.is_some() {
        return false;
    }
    if input.partial_sigs.is_empty()
        && input.tap_key_sig.is_none()
        && input.tap_script_sigs.is_empty()
        && input.witness_script.is_none()
        && input.redeem_script.is_none()
        && input.tap_scripts.is_empty()
    {
        return false;
    }
    psbt.finalize_inp_mut(secp, index).is_ok()
}

fn missing(input: &Input, vout: u32, row: &mut Value, secp: &Secp256k1<VerifyOnly>) -> Role {
    let Some(coin) = funding_output(input, vout) else {
        return Role::Updater;
    };
    let mut script = coin.script_pubkey.as_script();
    if script.is_p2sh() {
        let Some(redeem) = input
            .redeem_script
            .as_ref()
            .filter(|redeem| redeem.to_p2sh() == *script)
        else {
            let _ = row.insert(
                "missing",
                json!({"redeemscript":script.as_bytes()[2..22].to_lower_hex_string()}),
            );
            return Role::Updater;
        };
        script = redeem;
    }
    let is_wsh = script.is_p2wsh();
    if is_wsh {
        let Some(witness) = input
            .witness_script
            .as_ref()
            .filter(|witness| witness.to_p2wsh() == *script)
        else {
            let _ = row.insert(
                "missing",
                json!({"witnessscript":script.as_bytes()[2..].to_lower_hex_string()}),
            );
            return Role::Updater;
        };
        script = witness;
    }
    if script.is_p2wpkh() || script.is_p2pkh() {
        let start = if script.is_p2wpkh() { 2 } else { 3 };
        let key_id = &script.as_bytes()[start..start + 20];
        let known = input
            .bip32_derivation
            .keys()
            .any(|key| PublicKey::new(*key).pubkey_hash()[..] == *key_id)
            || input
                .partial_sigs
                .keys()
                .any(|key| key.pubkey_hash()[..] == *key_id);
        if !known {
            let _ = row.insert("missing", json!({"pubkeys":[key_id.to_lower_hex_string()]}));
            return Role::Updater;
        }
        let _ = row.insert(
            "missing",
            json!({"signatures":[key_id.to_lower_hex_string()]}),
        );
        return Role::Signer;
    }
    if script.is_p2tr() {
        if input.tap_key_sig.is_none()
            && let Some(internal_key) = input.tap_internal_key
            && input.tap_key_origins.contains_key(&internal_key)
        {
            let (output_key, _) = internal_key.tap_tweak(secp, input.tap_merkle_root);
            if output_key.serialize() == script.as_bytes()[2..] {
                let key_id = hash160::Hash::hash(&internal_key.serialize()).to_string();
                let _ = row.insert("missing", json!({"signatures":[key_id]}));
                return Role::Signer;
            }
        }
        return Role::Updater;
    }
    let missing = if let Some(key) = script.p2pk_public_key() {
        vec![key.pubkey_hash().to_string()]
    } else if is_wsh && let Ok(policy) = Miniscript::<PublicKey, Segwitv0>::decode_consensus(script)
    {
        missing_witness_signatures(&policy, input, row)
    } else {
        missing_multisig(script, input)
    };
    if missing.is_empty() {
        return Role::Updater;
    }
    let _ = row.insert("missing", json!({"signatures":missing}));
    Role::Signer
}

fn missing_witness_signatures(
    policy: &Miniscript<PublicKey, Segwitv0>,
    input: &Input,
    row: &mut Value,
) -> Vec<String> {
    let mut by_hash = HashMap::new();
    for node in policy.iter() {
        if let Terminal::RawPkH(hash) = node.node {
            by_hash.insert(hash, None);
        }
    }
    if !by_hash.is_empty() {
        let partial = input.partial_sigs.keys().copied();
        let derived = input.bip32_derivation.keys().copied().map(PublicKey::new);
        for key in partial.chain(derived) {
            if let Some(slot) = by_hash.get_mut(&key.pubkey_hash().to_raw_hash()) {
                *slot = Some(key);
            }
        }
    }
    let mut signatures = Vec::new();
    let mut require = |key: &PublicKey| {
        if !input.partial_sigs.contains_key(key) {
            signatures.push(key.pubkey_hash().to_string());
        }
    };
    for node in policy.iter() {
        match &node.node {
            Terminal::PkK(key) | Terminal::PkH(key) => require(key),
            Terminal::Multi(keys) => keys.iter().for_each(&mut require),
            Terminal::RawPkH(hash) => {
                let Some(Some(key)) = by_hash.get(hash) else {
                    let _ = row.insert("missing", json!({"pubkeys":[hash.to_string()]}));
                    return Vec::new();
                };
                require(key);
            }
            _ => {}
        }
    }
    signatures
}

fn missing_multisig(script: &Script, input: &Input) -> Vec<String> {
    let bytes = script.as_bytes();
    let [
        required @ 0x51..=0x60,
        middle @ ..,
        count @ 0x51..=0x60,
        0xae,
    ] = bytes
    else {
        return Vec::new();
    };
    if required > count {
        return Vec::new();
    }
    let mut keys = 0;
    let mut missing = Vec::new();
    for instruction in Script::from_bytes(middle).instructions() {
        let Ok(Instruction::PushBytes(raw)) = instruction else {
            return Vec::new();
        };
        let Ok(key) = PublicKey::from_slice(raw.as_bytes()) else {
            return Vec::new();
        };
        keys += 1;
        if keys > usize::from(*count - 0x50) {
            return Vec::new();
        }
        if !input.partial_sigs.contains_key(&key) {
            missing.push(key.pubkey_hash().to_string());
        }
    }
    if keys != usize::from(*count - 0x50) {
        return Vec::new();
    }
    missing
}

fn predict_input(input: &Input, vout: u32, role: Role) -> Option<InputWeightPrediction> {
    if role >= Role::Finalizer {
        let script_len = input
            .final_script_sig
            .as_ref()
            .map_or(0, |script| script.len());
        let witness = input
            .final_script_witness
            .iter()
            .flat_map(|witness| witness.iter().map(<[u8]>::len));
        return Some(InputWeightPrediction::new(script_len, witness));
    }
    if role != Role::Signer {
        return None;
    }
    let TxOut { script_pubkey, .. } = funding_output(input, vout)?;
    if script_pubkey.is_p2wpkh() {
        Some(InputWeightPrediction::ground_p2wpkh(1))
    } else if script_pubkey.is_p2pkh() && input.non_witness_utxo.is_some() {
        let key_id = &script_pubkey.as_bytes()[3..23];
        let matches = |key: &PublicKey| key.pubkey_hash()[..] == *key_id;
        if input
            .partial_sigs
            .keys()
            .any(|key| !key.compressed && matches(key))
        {
            Some(InputWeightPrediction::from_slice(2 + 65 + 71, &[]))
        } else if input
            .partial_sigs
            .keys()
            .any(|key| key.compressed && matches(key))
            || input
                .bip32_derivation
                .keys()
                .any(|key| matches(&PublicKey::new(*key)))
        {
            Some(InputWeightPrediction::ground_p2pkh_compressed(1))
        } else {
            None
        }
    } else if script_pubkey.is_p2sh()
        && input
            .redeem_script
            .as_ref()
            .is_some_and(|script| script.is_p2wpkh())
    {
        Some(InputWeightPrediction::from_slice(23, &[71, 33]))
    } else {
        None
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use super::*;
    use bitcoin::{Amount, ScriptBuf, Transaction, TxIn, absolute, transaction};
    use sonic_rs::JsonValueTrait as _;

    // API-02
    #[test]
    fn outputs_exceeding_known_inputs_keep_a_signed_fee_in_analysis_and_decode() {
        let mut psbt = Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(10),
                script_pubkey: ScriptBuf::new(),
            }],
        })
        .expect("unsigned transaction");
        let key: bitcoin::secp256k1::PublicKey =
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                .parse()
                .expect("generator");
        psbt.inputs[0]
            .bip32_derivation
            .insert(key, Default::default());
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(9),
            script_pubkey: ScriptBuf::new_p2wpkh(
                &PublicKey::new(key).wpubkey_hash().expect("compressed"),
            ),
        });
        let ctx = Arc::new(Context::new());
        let params = json!([super::super::encode(&psbt)]);
        let decoded = super::super::decode::decodepsbt(&ctx, &params).expect("decode");
        assert_eq!(decoded["fee"].as_f64(), Some(-0.00000001));
        let analysis = analyzepsbt(&ctx, &params).expect("analysis");
        assert_eq!(analysis["next"].as_str(), Some("signer"));
        assert_eq!(analysis["inputs"][0]["next"].as_str(), Some("signer"));
        assert!(analysis.get("error").is_none());
        assert_eq!(analysis["fee"].as_f64(), Some(-0.00000001));
        assert_eq!(analysis["estimated_vsize"].as_u64(), Some(88));
        assert_eq!(analysis["estimated_feerate"].as_f64(), Some(-0.00000012));
    }

    #[test]
    fn unsigned_taproot_keypath_input_is_ready_for_signer() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[9; 32]).expect("secret");
        let keypair = bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret);
        let (internal_key, _) = bitcoin::XOnlyPublicKey::from_keypair(&keypair);
        let leaf_script = bitcoin::script::Builder::new()
            .push_x_only_key(&internal_key)
            .push_opcode(bitcoin::opcodes::all::OP_CHECKSIG)
            .into_script();
        let leaf_hash = bitcoin::taproot::TapLeafHash::from_script(
            &leaf_script,
            bitcoin::taproot::LeafVersion::TapScript,
        );
        let merkle_root = bitcoin::taproot::TapNodeHash::from_byte_array(leaf_hash.to_byte_array());
        let script_pubkey = ScriptBuf::new_p2tr(&secp, internal_key, Some(merkle_root));
        let mut psbt = Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(10),
                script_pubkey: ScriptBuf::new(),
            }],
        })
        .expect("unsigned transaction");
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(9),
            script_pubkey,
        });
        psbt.inputs[0].tap_internal_key = Some(internal_key);
        psbt.inputs[0].tap_merkle_root = Some(merkle_root);
        psbt.inputs[0]
            .tap_key_origins
            .insert(internal_key, (vec![leaf_hash], Default::default()));
        let ctx = Arc::new(Context::new());
        let params = json!([super::super::encode(&psbt)]);
        let analysis = analyzepsbt(&ctx, &params).expect("analysis");
        assert_eq!(analysis["next"].as_str(), Some("signer"));
        assert_eq!(analysis["inputs"][0]["next"].as_str(), Some("signer"));
        assert_eq!(
            analysis["inputs"][0]["missing"]["signatures"],
            json!(["0cec539b5f85ec0b557d337c76f2534c53456af0"])
        );
    }

    #[test]
    fn unfinished_p2pkh_prediction_uses_the_known_key_encoding() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).expect("secret");
        let uncompressed = PublicKey::new_uncompressed(secret.public_key(&secp));
        let mut input = Input::default();
        input.non_witness_utxo = Some(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: Vec::new(),
            output: vec![TxOut {
                value: Amount::from_sat(1),
                script_pubkey: ScriptBuf::new_p2pkh(&uncompressed.pubkey_hash()),
            }],
        });
        input.partial_sigs.insert(
            uncompressed,
            bitcoin::ecdsa::Signature {
                signature: secp
                    .sign_ecdsa(&bitcoin::secp256k1::Message::from_digest([1; 32]), &secret),
                sighash_type: bitcoin::EcdsaSighashType::All,
            },
        );

        let predicted = predict_input(&input, 0, Role::Signer).expect("prediction");
        let compressed = InputWeightPrediction::ground_p2pkh_compressed(1);
        assert_eq!(
            predicted.weight().to_wu() - compressed.weight().to_wu(),
            32 * 4
        );

        input.partial_sigs.clear();
        assert!(predict_input(&input, 0, Role::Signer).is_none());
    }
}
