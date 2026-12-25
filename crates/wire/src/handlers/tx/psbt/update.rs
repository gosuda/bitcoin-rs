use alloc::sync::Arc;

use bitcoin::hashes::Hash as _;
use bitcoin::psbt::{Input, Psbt};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{ScriptBuf, Transaction, TxOut, WitnessVersion};
use bitcoin_rs_consensus::latch::LatchReader;
use bitcoin_rs_consensus::primitives as native;
use bitcoin_rs_storage::utxo::scan::{MAX_SCAN_SCRIPT_BYTES, MAX_SCAN_SCRIPTS};
use hashbrown::HashMap;
use miniscript::descriptor::{DefiniteDescriptorKey, Descriptor, DescriptorPublicKey};
use miniscript::psbt::PsbtExt as _;
use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _, Value};

use super::{funding_output, psbt_param, txout};
use crate::base64;
use crate::context::{Context, TxQueryError, TxUnavailableCause};
use crate::error::RpcError;
use crate::handlers::{params_array, util, wrong_type_plain};

struct DescriptorMatch {
    descriptor: Descriptor<DefiniteDescriptorKey>,
    bytes: usize,
}

type Descriptors = HashMap<ScriptBuf, DescriptorMatch>;

fn check_cancelled(cancellation: &LatchReader) -> Result<(), RpcError> {
    if cancellation.is_triggered() {
        return Err(RpcError::Misc("PSBT update interrupted".into()));
    }
    Ok(())
}

fn descriptors(
    params: &Value,
    network: native::Network,
    cancellation: &LatchReader,
) -> Result<Descriptors, RpcError> {
    let mut result = HashMap::new();
    let Some(value) = params_array(params)?
        .get(1)
        .filter(|value| !value.is_null())
    else {
        return Ok(result);
    };
    let descriptors = value
        .as_array()
        .ok_or_else(|| wrong_type_plain(value, "array"))?;
    let secp = Secp256k1::verification_only();
    let mut expansions = 0usize;
    let mut bytes = 0usize;
    for entry in descriptors {
        check_cancelled(cancellation)?;
        let text = entry
            .as_str()
            .or_else(|| entry.get("desc").and_then(Value::as_str))
            .ok_or_else(|| {
                RpcError::InvalidParameter("Expected descriptor string or desc object".into())
            })?;
        let range = entry
            .get("range")
            .filter(|value| !value.is_null())
            .map(util::parse_derivation_range)
            .transpose()?;
        if text.len() > 16_384 || descriptors.len() > MAX_SCAN_SCRIPTS {
            return Err(descriptor_limit());
        }
        if text.starts_with("raw(") || text.starts_with("addr(") {
            util::scan_descriptor(text, range, network)?;
            continue;
        }
        let parsed = text
            .parse::<Descriptor<DescriptorPublicKey>>()
            .map_err(|_| invalid_descriptor())?;
        let (begin, end) = if parsed.has_wildcard() {
            range.unwrap_or((0, 1000))
        } else {
            (0, 0)
        };
        let count =
            util::descriptor_script_count(&parsed, (begin, end)).ok_or_else(invalid_descriptor)?;
        expansions = expansions.saturating_add(count);
        bytes = bytes.saturating_add(text.len().saturating_mul(count));
        if expansions > MAX_SCAN_SCRIPTS || bytes > MAX_SCAN_SCRIPT_BYTES {
            return Err(descriptor_limit());
        }
        let paths = parsed
            .into_single_descriptors()
            .map_err(|_| invalid_descriptor())?;
        for path in paths {
            let expected = bitcoin::NetworkKind::from(crate::convert::bitcoin_network(network));
            if path.iter_pk().any(|key| matches!(key, DescriptorPublicKey::XPub(xpub) if xpub.xkey.network != expected)) {
                return Err(invalid_descriptor());
            }
            for index in begin..=end {
                check_cancelled(cancellation)?;
                let descriptor = path
                    .at_derivation_index(index)
                    .map_err(|_| invalid_descriptor())?;
                let script = descriptor.derived_descriptor(&secp).script_pubkey();
                result.insert(
                    script,
                    DescriptorMatch {
                        descriptor,
                        bytes: text.len(),
                    },
                );
            }
        }
    }
    Ok(result)
}

fn invalid_descriptor() -> RpcError {
    RpcError::InvalidAddressOrKey("Invalid public descriptor for this network".into())
}

fn descriptor_limit() -> RpcError {
    RpcError::InvalidParameter("PSBT descriptor expansion limit exceeded".into())
}

fn update_limit() -> RpcError {
    RpcError::InvalidParameter("PSBT update exceeds size limit".into())
}

fn charge(remaining: &mut usize, size: usize) -> Result<(), RpcError> {
    *remaining = remaining.checked_sub(size).ok_or_else(update_limit)?;
    Ok(())
}

fn previous_transaction(
    ctx: &Context,
    prevout: &native::OutPoint,
    remaining: &mut usize,
) -> Result<Option<Transaction>, RpcError> {
    let indexed = if let Some(index) = &ctx.indexes.derived_index
        && super::super::txindex_usable(ctx)
    {
        match index.transaction(&prevout.txid) {
            Ok(tx) => tx,
            Err(TxQueryError::Unavailable(TxUnavailableCause::BlockBodyMissing { .. })) => None,
            Err(error) => return Err(error.into()),
        }
    } else {
        None
    };
    let pooled = if indexed.is_none() {
        ctx.mempool
            .gateway
            .read()
            .entry_by_txid(&prevout.txid)
            .map(|entry| Arc::clone(&entry.tx))
    } else {
        None
    };
    let Some(tx) = indexed.as_ref().or(pooled.as_deref()) else {
        return Ok(None);
    };
    charge(remaining, tx.total_size())?;
    if tx.txid() != prevout.txid {
        return Err(RpcError::Internal(
            "Previous transaction identity mismatch".into(),
        ));
    }
    let tx = bitcoin::consensus::deserialize(&native::consensus_bytes(tx))
        .map_err(|_| RpcError::Internal("Invalid previous transaction".into()))?;
    Ok(Some(tx))
}

fn is_witness(coin: &TxOut, input: &Input, descriptors: &Descriptors) -> bool {
    let script = &coin.script_pubkey;
    script.is_witness_program()
        || script.is_p2sh()
            && (input
                .redeem_script
                .as_ref()
                .is_some_and(|redeem| redeem.is_witness_program() && redeem.to_p2sh() == *script)
                || descriptors
                    .get(script)
                    .is_some_and(|item| item.descriptor.desc_type().segwit_version().is_some()))
}

fn add_coin(
    ctx: &Context,
    prevout: bitcoin::OutPoint,
    input: &mut Input,
    descriptors: &Descriptors,
    remaining: &mut usize,
) -> Result<(), RpcError> {
    let outpoint = native::OutPoint::new(
        native::Txid(native::Hash256::from_le_bytes(prevout.txid.as_byte_array())),
        prevout.vout,
    );
    if input.non_witness_utxo.is_none() {
        input.non_witness_utxo = previous_transaction(ctx, &outpoint, remaining)?;
    }
    let coin = if let Some(tx) = &input.non_witness_utxo {
        let coin = usize::try_from(prevout.vout)
            .ok()
            .and_then(|vout| tx.output.get(vout))
            .ok_or_else(|| RpcError::InvalidParameter("Invalid previous output index".into()))?;
        if !is_witness(coin, input, descriptors) && input.witness_utxo.is_none() {
            return Ok(());
        }
        coin.clone()
    } else {
        let Some(live) = ctx
            .chain
            .with_stable_chainstate(|| ctx.chain.utxo.get_entry(&outpoint))?
        else {
            return Ok(());
        };
        let coin = txout(live.txout);
        if !is_witness(&coin, input, descriptors) {
            return Ok(());
        }
        coin
    };
    if let Some(existing) = &input.witness_utxo {
        if existing != &coin {
            return Err(RpcError::InvalidParameter(
                "Conflicting witness UTXO".into(),
            ));
        }
    } else {
        charge(remaining, coin.size())?;
        input.witness_utxo = Some(coin);
    }
    Ok(())
}

fn remove_redundant_transactions(psbt: &mut Psbt) {
    if psbt.inputs.iter().all(|input| {
        input
            .witness_utxo
            .as_ref()
            .and_then(|coin| coin.script_pubkey.witness_version())
            .is_some_and(|v| v != WitnessVersion::V0)
            && input.sighash_type.is_none_or(|ty| ty.to_u32() & 0x80 == 0)
    }) {
        for input in &mut psbt.inputs {
            input.non_witness_utxo = None;
        }
    }
}

fn reusable_psbt_bytes() -> usize {
    (crate::server::MAX_BODY_BYTES - crate::server::JSON_RPC_ENVELOPE_ALLOWANCE_BYTES) / 4 * 3
}

pub(crate) fn utxoupdatepsbt(
    ctx: &Arc<Context>,
    params: &Value,
    cancellation: &LatchReader,
) -> Result<Value, RpcError> {
    let mut psbt = psbt_param(params, 2)?;
    super::check_input_budget(&psbt)?;
    let descriptors = descriptors(params, ctx.chain.chain_network, cancellation)?;
    let mut remaining = crate::server::MAX_BODY_BYTES;
    for index in 0..psbt.inputs.len() {
        check_cancelled(cancellation)?;
        let prevout = psbt.unsigned_tx.input[index].previous_output;
        let input = &mut psbt.inputs[index];
        add_coin(ctx, prevout, input, &descriptors, &mut remaining)?;
        if input.final_script_sig.is_some() || input.final_script_witness.is_some() {
            continue;
        }
        let Some(coin) = funding_output(input, prevout.vout) else {
            continue;
        };
        if !super::uses_default_sighash(input, coin) {
            return Err(RpcError::Deserialization("PSBT sighash mismatch".into()));
        }
        if let Some(item) = descriptors.get(&coin.script_pubkey) {
            charge(&mut remaining, item.bytes)?;
            psbt.update_input_with_descriptor(index, &item.descriptor)
                .map_err(|_| {
                    RpcError::InvalidParameter("Descriptor cannot update this input".into())
                })?;
        }
    }
    for index in 0..psbt.outputs.len() {
        check_cancelled(cancellation)?;
        if let Some(item) = descriptors.get(&psbt.unsigned_tx.output[index].script_pubkey) {
            charge(&mut remaining, item.bytes)?;
            psbt.update_output_with_descriptor(index, &item.descriptor)
                .map_err(|_| {
                    RpcError::InvalidParameter("Descriptor cannot update this output".into())
                })?;
        }
    }
    remove_redundant_transactions(&mut psbt);
    let bytes = psbt.serialize();
    if bytes.len() > reusable_psbt_bytes() {
        return Err(update_limit());
    }
    Ok(sonic_rs::json!(base64::encode(&bytes)))
}
