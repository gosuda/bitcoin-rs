use alloc::sync::Arc;
use core::str::FromStr as _;

use crate::mining::{
    AvailableMiningRule, BlockTemplate, BlockTemplateMode, BlockTemplateRequest,
    BlockTemplateResult, BlockValidationResult, GenerateRequest, GenerateSelection, GenerateTx,
    MiningCapability, MiningControlError, MiningInfo, MiningRule, TemplateMutation,
    witness_commitment_script,
};
use bitcoin::hex::DisplayHex as _;
use bitcoin_rs_consensus::primitives::{BlockImage, Header, Network, Tx, Txid, deserialize};
use bitcoin_rs_mempool::MempoolMiningSnapshot;
use bytes::Bytes;
use compact_str::CompactString;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value, json};

use crate::context::Context;
use crate::convert::{
    self, compact_target_hex, i64_saturated, sat_to_btc, signed_sat_to_i64, typed_to_sonic,
    typed_to_sonic_omitting_nulls,
};
use crate::error::RpcError;
use crate::handlers::util::{generateblock_payout_script, payout_script_from_address};
use crate::handlers::{
    ensure_at_most_params, ensure_no_params, optional_bool, params_array, required_str,
    required_u64,
};
use corepc_types::v31;

const NONCE_RANGE: &str = "00000000ffffffff";

const GBT_REQUIRE_SEGWIT: &str =
    r#"getblocktemplate must be called with the segwit rule set (call with {"rules": ["segwit"]})"#;
const GBT_REQUIRE_SIGNET: &str = r#"getblocktemplate must be called with the signet rule set (call with {"rules": ["segwit", "signet"]})"#;
const PRIORITISE_DUMMY_ERROR: &str =
    "Priority is no longer supported, dummy argument to prioritisetransaction must be 0.";
const PRIORITISE_DUST_ERROR: &str = "Priority is not supported for transactions with dust outputs.";
const GENERATE_INVALID_ADDRESS: &str = "Error: Invalid address";

pub(crate) fn getblocktemplate(
    ctx: &Arc<Context>,
    params: &Value,
    cancel: &bitcoin_rs_consensus::latch::LatchReader,
) -> Result<Value, RpcError> {
    let control = ctx
        .mining
        .mining_control
        .as_ref()
        .ok_or_else(|| RpcError::MethodNotFound("getblocktemplate".to_owned()))?;
    let request = parse_block_template_request(params)?;
    if matches!(request.mode, BlockTemplateMode::Template) {
        ensure_template_ready(ctx)?;
        ensure_client_rules_for_template(ctx.chain.chain_network, &request.rules)?;
    }
    let client_rules = request.rules.clone();
    match control.get_block_template_cancel(request, cancel) {
        Ok(BlockTemplateResult::Template(template)) => {
            ensure_client_supports_mandatory_rules(&template, &client_rules)?;
            render_block_template(&template)
        }
        Ok(BlockTemplateResult::Proposal(result)) => Ok(render_validation_result(result)),
        Err(error) => Err(map_mining_control_error(error)),
    }
}

pub(crate) fn getmininginfo(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let control = ctx
        .mining
        .mining_control
        .as_ref()
        .ok_or_else(|| RpcError::MethodNotFound("getmininginfo".to_owned()))?;
    let info = control.mining_info().map_err(map_mining_control_error)?;
    render_mining_info(&info)
}

pub(crate) fn submitblock(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    let control = ctx
        .mining
        .mining_control
        .as_ref()
        .ok_or_else(|| RpcError::MethodNotFound("submitblock".to_owned()))?;
    ensure_at_most_params(params, 2)?;
    if let Some(dummy) = params_array(params)?.get(1) {
        if !dummy.is_null() && dummy.as_str().is_none() {
            return Err(RpcError::InvalidType("parameter must be string".to_owned()));
        }
    }
    let hex = required_str(params, 0, "block hex is required")?;
    let (payload, _) = decode_submitted_block(hex)?;
    match control.submit_block(payload) {
        Ok(result) => Ok(render_validation_result(result)),
        Err(error) => Err(map_mining_control_error(error)),
    }
}

fn decode_submitted_block(hex: &str) -> Result<(BlockImage, usize), RpcError> {
    let raw = bitcoin_rs_consensus::primitives::hex::hex_decode(hex)
        .map_err(|_| block_decode_failed())?;
    let (payload, consumed) =
        BlockImage::from_prefix(Bytes::from(raw)).map_err(|_| block_decode_failed())?;
    Ok((payload, consumed))
}

fn block_decode_failed() -> RpcError {
    RpcError::Deserialization("Block decode failed".to_owned())
}

const HEADER_BYTES: usize = Header::LEN;

fn decode_block_header(hex: &str) -> Result<Header, RpcError> {
    let bytes = bitcoin_rs_consensus::primitives::hex::hex_decode(hex)
        .map_err(|_| RpcError::Deserialization("Block header decode failed".to_owned()))?;
    let Some(header_bytes) = bytes.get(..HEADER_BYTES) else {
        return Err(RpcError::Deserialization(
            "Block header decode failed".to_owned(),
        ));
    };
    deserialize::<Header>(header_bytes)
        .map_err(|_| RpcError::Deserialization("Block header decode failed".to_owned()))
}

pub(crate) fn submitheader(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    const SUBMIT_HEADER_ARGUMENTS: &[&str] = &["hexdata"];
    let bound = super::bind_named_params(params, SUBMIT_HEADER_ARGUMENTS)?;
    let params = bound.as_ref();
    let control = ctx
        .mining
        .mining_control
        .as_ref()
        .ok_or_else(|| RpcError::MethodNotFound("submitheader".to_owned()))?;
    ensure_at_most_params(params, SUBMIT_HEADER_ARGUMENTS.len())?;
    let hex = required_str(params, 0, "header hex is required")?;
    let header = decode_block_header(hex)?;
    match control.submit_header(header) {
        Ok(()) => Ok(json!(null)),
        Err(error) => Err(map_mining_control_error(error)),
    }
}
const PRIORITISE_TRANSACTION_ARGUMENTS: &[&str] = &["txid", "dummy", "fee_delta"];
pub(crate) fn prioritisetransaction(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    let bound = super::bind_named_params(params, PRIORITISE_TRANSACTION_ARGUMENTS)?;
    let params = bound.as_ref();
    ensure_at_most_params(params, PRIORITISE_TRANSACTION_ARGUMENTS.len())?;
    let array = params_array(params)?;
    let fee_delta = array
        .get(2)
        .and_then(JsonValueTrait::as_i64)
        .ok_or_else(|| RpcError::InvalidType("parameter must be an integer".to_owned()))?;
    let (txid_str, dummy) = (array.first().and_then(JsonValueTrait::as_str), array.get(1));
    let txid_str = txid_str.ok_or(RpcError::InvalidParams("txid is required"))?;
    let txid = super::parse_txid(txid_str, "txid")?;
    if let Some(dummy) = dummy
        && !dummy.is_null()
    {
        let nonzero = dummy
            .as_i64()
            .map(|n| n != 0)
            .or_else(|| dummy.as_u64().map(|n| n != 0))
            .or_else(|| dummy.as_f64().map(|n| n != 0.0))
            .ok_or_else(|| RpcError::InvalidType("dummy must be a number".to_owned()))?;
        if nonzero {
            return Err(RpcError::InvalidParameter(
                PRIORITISE_DUMMY_ERROR.to_owned(),
            ));
        }
    }
    let prioritised = if ctx.chain.chain_network == Network::Regtest {
        ctx.mempool
            .gateway
            .prioritise(txid, fee_delta)
            .map(|()| true)
    } else {
        let dust_relay_fee = ctx
            .mempool
            .gateway
            .read()
            .policy_snapshot()
            .standardness
            .dust_relay_fee;
        ctx.mempool
            .gateway
            .prioritise_if_not_dust(txid, fee_delta, dust_relay_fee)
    };
    if !prioritised.map_err(|_| RpcError::InvalidParams("fee delta would overflow"))? {
        return Err(RpcError::InvalidParameter(PRIORITISE_DUST_ERROR.to_owned()));
    }
    if let Some(control) = ctx.mining.mining_control.as_ref() {
        let fee_delta_sequence = {
            let pool = ctx.mempool.gateway.read();
            let fee_delta_sequence = pool.fee_delta_sequence_number();
            drop(pool);
            fee_delta_sequence
        };
        control.publish_fee_delta_generation(fee_delta_sequence);
    }
    Ok(json!(true))
}

pub(crate) fn generatetoaddress(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    const GENERATE_TO_ADDRESS_ARGUMENTS: &[&str] = &["nblocks", "address", "maxtries"];
    let bound = super::bind_named_params(params, GENERATE_TO_ADDRESS_ARGUMENTS)?;
    let params = bound.as_ref();
    ensure_at_most_params(params, GENERATE_TO_ADDRESS_ARGUMENTS.len())?;
    let control = ctx
        .mining
        .mining_control
        .as_ref()
        .ok_or_else(|| RpcError::MethodNotFound("generatetoaddress".to_owned()))?;
    let nblocks = required_u32(params, 0, "nblocks is required")?;
    let address = required_str(params, 1, "address is required")?;
    let max_tries = optional_u64(params, 2, GenerateRequest::DEFAULT_MAX_TRIES)?;
    let payout = payout_script_from_address(
        address,
        convert::bitcoin_network(ctx.chain.chain_network),
        GENERATE_INVALID_ADDRESS,
    )?;
    let generated = control
        .generate(GenerateRequest {
            payout,
            count: nblocks,
            max_tries,
            selection: GenerateSelection::Mempool,
            submit: true,
        })
        .map_err(map_mining_control_error)?;
    let hashes: Vec<String> = generated
        .iter()
        .map(|block| block.hash.to_string())
        .collect();
    Ok(json!(hashes))
}

pub(crate) fn generateblock(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_at_most_params(params, 3)?;
    let control = ctx
        .mining
        .mining_control
        .as_ref()
        .ok_or_else(|| RpcError::MethodNotFound("generateblock".to_owned()))?;
    let output = required_str(params, 0, "output is required")?;
    let payout =
        generateblock_payout_script(output, convert::bitcoin_network(ctx.chain.chain_network))?;
    let array = params_array(params)?;
    let Some(value) = array.get(1) else {
        return Err(RpcError::InvalidParams("transactions is required"));
    };
    if value.is_null() {
        return Err(RpcError::InvalidParams("transactions must be an array"));
    }
    let Some(entries) = value.as_array() else {
        return Err(RpcError::InvalidType(
            "transactions must be an array".to_owned(),
        ));
    };
    let mut raw_entries = entries
        .iter()
        .filter_map(JsonValueTrait::as_str)
        .filter(|text| Txid::from_str(text).is_err())
        .peekable();
    let _decode = if raw_entries.peek().is_some() {
        Some(ctx.tx_decode_admission.reserve(raw_entries)?)
    } else {
        None
    };
    let transactions = parse_generateblock_transactions(ctx, entries)?;
    let submit = optional_bool(params, 2, true)?;
    let generated = control
        .generate(GenerateRequest {
            payout,
            count: 1,
            max_tries: GenerateRequest::DEFAULT_MAX_TRIES,
            selection: GenerateSelection::Ordered(transactions),
            submit,
        })
        .map_err(map_mining_control_error)?;
    let Some(block) = generated.first() else {
        return Err(RpcError::Internal(
            "generateblock produced no block hash".to_owned(),
        ));
    };
    if submit {
        Ok(json!({ "hash": block.hash.to_string() }))
    } else {
        Ok(json!({
            "hash": block.hash.to_string(),
            "hex": block.hex,
        }))
    }
}

pub(crate) fn getnetworkhashps(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    let control = ctx
        .mining
        .mining_control
        .as_ref()
        .ok_or_else(|| RpcError::MethodNotFound("getnetworkhashps".to_owned()))?;
    let (lookup, height) = parse_network_hash_ps_args(params)?;
    match control.network_hash_ps(lookup, height) {
        Ok(rate) => Ok(json!(rate)),
        Err(MiningControlError::InvalidRequest(message)) => {
            Err(RpcError::InvalidParameter(message.to_string()))
        }
        Err(error) => Err(map_mining_control_error(error)),
    }
}

pub(crate) fn getprioritisedtransactions(
    ctx: &Arc<Context>,
    params: &Value,
) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let mut object = sonic_rs::Object::new();
    for entry in ctx.mempool.gateway.prioritised_transactions() {
        let txid = entry.txid.to_string();
        let mut row = sonic_rs::Object::new();
        row.insert("fee_delta", json!(entry.fee_delta));
        row.insert("in_mempool", json!(entry.in_mempool));
        if let Some(modified_fee) = entry.modified_fee {
            let sats = signed_sat_to_i64(modified_fee);
            row.insert("modified_fee", json!(sats));
        }
        object.insert(&txid, Value::from(row));
    }
    Ok(Value::from(object))
}

fn parse_network_hash_ps_args(params: &Value) -> Result<(i64, i64), RpcError> {
    ensure_at_most_params(params, 2)?;
    let lookup = optional_i64(params, 0, 120)?;
    let height = optional_i64(params, 1, -1)?;
    if lookup < -1 || lookup == 0 {
        return Err(RpcError::InvalidParameter(
            "Invalid nblocks. Must be a positive number or -1.".to_owned(),
        ));
    }
    if height < -1 {
        return Err(RpcError::InvalidParameter(
            "Block does not exist at specified height".to_owned(),
        ));
    }
    Ok((lookup, height))
}

fn optional_i64(params: &Value, index: usize, default: i64) -> Result<i64, RpcError> {
    if params.is_null() {
        return Ok(default);
    }
    let array = params_array(params)?;
    let Some(value) = array.get(index) else {
        return Ok(default);
    };
    if value.is_null() {
        return Ok(default);
    }
    value
        .as_i64()
        .ok_or_else(|| RpcError::InvalidType("parameter must be an integer".to_owned()))
}

fn required_u32(params: &Value, index: usize, name: &'static str) -> Result<u32, RpcError> {
    let value = required_u64(params, index, name)?;
    u32::try_from(value).map_err(|_| RpcError::InvalidParams(name))
}

fn optional_u64(params: &Value, index: usize, default: u64) -> Result<u64, RpcError> {
    if params.is_null() {
        return Ok(default);
    }
    let array = params_array(params)?;
    let Some(value) = array.get(index) else {
        return Ok(default);
    };
    if value.is_null() {
        return Ok(default);
    }
    value
        .as_u64()
        .ok_or_else(|| RpcError::InvalidType("parameter must be an integer".to_owned()))
}

fn parse_generateblock_transactions(
    ctx: &Context,
    entries: &sonic_rs::Array,
) -> Result<Vec<GenerateTx>, RpcError> {
    let mut transactions = Vec::with_capacity(entries.len());
    let mut snapshot: Option<Arc<MempoolMiningSnapshot>> = None;
    for entry in entries {
        let Some(text) = entry.as_str() else {
            return Err(RpcError::InvalidType(
                "transactions must be an array of hex strings".to_owned(),
            ));
        };
        if let Ok(txid) = Txid::from_str(text) {
            let snapshot = snapshot
                .get_or_insert_with(|| ctx.mempool.gateway.read().mining_snapshot())
                .entries
                .iter()
                .find(|entry| entry.txid == txid)
                .cloned();
            let Some(entry) = snapshot else {
                return Err(RpcError::InvalidAddressOrKey(format!(
                    "Transaction {text} not in mempool."
                )));
            };
            transactions.push(GenerateTx::ResolvedMempool(entry));
            continue;
        }
        let bytes = bitcoin_rs_consensus::primitives::hex::hex_decode(text)
            .map_err(|_| generateblock_tx_decode_failed(text))?;
        let tx: Tx = deserialize(&bytes).map_err(|_| generateblock_tx_decode_failed(text))?;
        transactions.push(GenerateTx::Raw(tx));
    }
    Ok(transactions)
}

fn generateblock_tx_decode_failed(text: &str) -> RpcError {
    RpcError::Deserialization(format!(
        "Transaction decode failed for {text}. Make sure the tx has at least one input."
    ))
}

fn parse_block_template_request(params: &Value) -> Result<BlockTemplateRequest, RpcError> {
    ensure_at_most_params(params, 1)?;
    if params.is_null() {
        return Ok(BlockTemplateRequest {
            mode: BlockTemplateMode::Template,
            capabilities: Vec::new(),
            rules: Vec::new(),
            long_poll_id: None,
            coinbase_budget: None,
        });
    }
    let array = params_array(params)?;
    let Some(request) = array.first() else {
        return Ok(BlockTemplateRequest {
            mode: BlockTemplateMode::Template,
            capabilities: Vec::new(),
            rules: Vec::new(),
            long_poll_id: None,
            coinbase_budget: None,
        });
    };
    if request.is_null() {
        return Ok(BlockTemplateRequest {
            mode: BlockTemplateMode::Template,
            capabilities: Vec::new(),
            rules: Vec::new(),
            long_poll_id: None,
            coinbase_budget: None,
        });
    }
    if !request.is_object() {
        return Err(RpcError::InvalidType(
            "template request must be an object".to_owned(),
        ));
    }

    let mode_text = match request.get("mode") {
        None => "template",
        Some(value) if value.is_null() => "template",
        Some(value) => value
            .as_str()
            .ok_or_else(|| RpcError::InvalidParameter("Invalid mode".to_owned()))?,
    };

    if mode_text == "proposal" {
        let data = request
            .get("data")
            .and_then(JsonValueTrait::as_str)
            .ok_or_else(|| {
                RpcError::InvalidType("Missing data String key for proposal".to_owned())
            })?;
        let (payload, _) = decode_submitted_block(data)?;
        return Ok(BlockTemplateRequest {
            mode: BlockTemplateMode::Proposal(payload.into_block()),
            capabilities: Vec::new(),
            rules: Vec::new(),
            long_poll_id: None,
            coinbase_budget: None,
        });
    }
    if mode_text != "template" {
        return Err(RpcError::InvalidParameter("Invalid mode".to_owned()));
    }

    let capabilities = parse_string_list(request.get("capabilities"), "capabilities")?;
    let rules = parse_string_list(request.get("rules"), "rules")?;
    let long_poll_id = match request.get("longpollid") {
        None => None,
        Some(value) if value.is_null() => None,
        Some(value) => {
            let Some(text) = value.as_str() else {
                return Err(RpcError::InvalidType(
                    "longpollid must be a string".to_owned(),
                ));
            };
            Some(CompactString::from(text))
        }
    };

    Ok(BlockTemplateRequest {
        mode: BlockTemplateMode::Template,
        capabilities: capabilities
            .into_iter()
            .map(MiningCapability::new)
            .collect(),
        rules: rules.into_iter().map(MiningRule::new).collect(),
        long_poll_id,
        coinbase_budget: None,
    })
}

fn parse_string_list(
    value: Option<&Value>,
    field: &'static str,
) -> Result<Vec<CompactString>, RpcError> {
    match value {
        None => Ok(Vec::new()),
        Some(value) if value.is_null() => Ok(Vec::new()),
        Some(value) => {
            let Some(array) = value.as_array() else {
                return Err(RpcError::InvalidType(match field {
                    "capabilities" => "capabilities must be an array of strings".to_owned(),
                    "rules" => "rules must be an array of strings".to_owned(),
                    _ => "field must be an array of strings".to_owned(),
                }));
            };
            let mut out = Vec::with_capacity(array.len());
            for entry in array {
                let Some(text) = entry.as_str() else {
                    return Err(RpcError::InvalidType(match field {
                        "capabilities" => "capabilities must be an array of strings".to_owned(),
                        "rules" => "rules must be an array of strings".to_owned(),
                        _ => "field must be an array of strings".to_owned(),
                    }));
                };
                out.push(CompactString::from(text));
            }
            Ok(out)
        }
    }
}

fn client_supports_rule(rules: &[MiningRule], name: &str) -> bool {
    rules.iter().any(|rule| rule.as_str() == name)
}

pub(crate) fn required_gbt_rules(network: Network) -> &'static [&'static str] {
    match network {
        Network::Signet => &["segwit", "signet"],
        _ => &["segwit"],
    }
}

fn ensure_client_rules_for_template(
    network: Network,
    client_rules: &[MiningRule],
) -> Result<(), RpcError> {
    let required = required_gbt_rules(network);
    if required.contains(&"signet") && !client_supports_rule(client_rules, "signet") {
        return Err(RpcError::InvalidParameter(GBT_REQUIRE_SIGNET.to_owned()));
    }
    if required.contains(&"segwit") && !client_supports_rule(client_rules, "segwit") {
        return Err(RpcError::InvalidParameter(GBT_REQUIRE_SEGWIT.to_owned()));
    }
    Ok(())
}

fn ensure_client_supports_mandatory_rules(
    template: &BlockTemplate,
    client_rules: &[MiningRule],
) -> Result<(), RpcError> {
    for rule in &template.rules {
        if mandatory_rule_name(rule.as_str()).is_none() {
            continue;
        }
        if !client_supports_rule(client_rules, rule.as_str()) {
            return Err(RpcError::InvalidParameter(format!(
                "Support for '{}' rule requires explicit client support",
                rule.as_str()
            )));
        }
    }
    Ok(())
}

fn mandatory_rule_name(rule: &str) -> Option<&'static str> {
    match rule {
        "segwit" => Some("!segwit"),
        "signet" => Some("!signet"),
        _ => None,
    }
}

fn ensure_template_ready(ctx: &Context) -> Result<(), RpcError> {
    if ctx.chain.chain_network != Network::Mainnet {
        return Ok(());
    }
    if ctx.network.peer_table.is_empty() {
        return Err(RpcError::ClientNotConnected(
            "bitcoin-rs is not connected!".to_owned(),
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    if ctx
        .chain
        .progress
        .initial_block_download(now, ctx.chain.chain_network)
    {
        return Err(RpcError::ClientInInitialDownload(
            "bitcoin-rs is in initial sync and waiting for blocks...".to_owned(),
        ));
    }
    Ok(())
}

fn render_template_transactions(
    transactions: &[crate::mining::CandidateTransaction],
) -> Vec<v31::BlockTemplateTransaction> {
    transactions
        .iter()
        .map(|tx| v31::BlockTemplateTransaction {
            data: tx.data_hex.clone(),
            txid: tx.txid.to_string(),
            hash: tx.wtxid.to_string(),
            depends: tx.depends.iter().map(|index| i64::from(*index)).collect(),
            fee: i64_saturated(tx.fee),
            sigops: i64::from(tx.sigop_cost),
            weight: tx.weight,
        })
        .collect()
}

fn render_block_template(template: &BlockTemplate) -> Result<Value, RpcError> {
    let candidate = &template.candidate;
    let rules = template
        .rules
        .iter()
        .map(|rule| {
            mandatory_rule_name(rule.as_str())
                .unwrap_or(rule.as_str())
                .to_owned()
        })
        .collect::<Vec<_>>();
    let version_bits_available = template
        .version_bits_available
        .iter()
        .map(|AvailableMiningRule { rule, bit }| (rule.as_str().to_owned(), u32::from(*bit)))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mutable = template
        .mutable
        .iter()
        .map(|mutation| match mutation {
            TemplateMutation::Time => "time",
            TemplateMutation::Transactions => "transactions",
            TemplateMutation::PreviousBlock => "prevblock",
        })
        .map(str::to_owned)
        .collect::<Vec<_>>();
    typed_to_sonic(&v31::GetBlockTemplate {
        version: candidate.version,
        rules,
        version_bits_available,
        capabilities: template
            .capabilities
            .iter()
            .map(|capability| capability.as_str().to_owned())
            .collect(),
        version_bits_required: i64::from(template.version_bits_required),
        previous_block_hash: candidate.previous_block_hash.to_string_be(),
        transactions: render_template_transactions(&candidate.transactions),
        coinbase_aux: { std::collections::BTreeMap::from([("flags".to_owned(), String::new())]) },
        coinbase_value: i64_saturated(candidate.coinbase_value),
        long_poll_id: Some(candidate.template_id.as_str().to_owned()),
        target: compact_target_hex(candidate.bits),
        min_time: candidate.min_time,
        mutable,
        nonce_range: NONCE_RANGE.to_owned(),
        sigop_limit: i64_saturated(candidate.max_sigops),
        size_limit: i64_saturated(candidate.max_size),
        weight_limit: i64_saturated(candidate.max_weight),
        current_time: u64::from(candidate.current_time),
        bits: format!("{:08x}", candidate.bits),
        height: i64::from(candidate.height),
        signet_challenge: None,
        default_witness_commitment: candidate
            .witness_commitment
            .as_ref()
            .map(|commitment| witness_commitment_script(commitment).to_lower_hex_string()),
    })
}

fn render_mining_info(info: &MiningInfo) -> Result<Value, RpcError> {
    let chain = crate::convert::chain_name(info.network);
    let next_bits = format!("{:08x}", info.next_bits);
    let next_target = compact_target_hex(info.next_bits);
    let next_height = u64::from(info.blocks) + 1;
    typed_to_sonic_omitting_nulls(&v31::GetMiningInfo {
        blocks: u64::from(info.blocks),
        current_block_weight: info.last_candidate.map(|candidate| candidate.weight),
        current_block_tx: info
            .last_candidate
            .and_then(|candidate| i64::try_from(candidate.transactions.saturating_sub(1)).ok()),
        bits: format!("{:08x}", info.bits),
        target: compact_target_hex(info.bits),
        difficulty: info.difficulty,
        network_hash_ps: info.network_hashes_per_second,
        pooled_tx: i64_saturated(info.pooled_transactions),
        block_min_tx_fee: sat_to_btc(info.minimum_fee_rate),
        chain: chain.to_owned(),
        signet_challenge: info
            .signet
            .as_ref()
            .map(|signet| signet.challenge.to_lower_hex_string()),
        next: v31::NextBlockInfo {
            height: next_height,
            bits: next_bits,
            difficulty: info.next_difficulty,
            target: next_target,
        },
        warnings: info.warnings.iter().map(ToString::to_string).collect(),
    })
}

fn render_validation_result(result: BlockValidationResult) -> Value {
    match result {
        BlockValidationResult::Accepted => Value::new_null(),
        BlockValidationResult::Duplicate => json!("duplicate"),
        BlockValidationResult::DuplicateInvalid => json!("duplicate-invalid"),
        BlockValidationResult::DuplicateInconclusive => json!("duplicate-inconclusive"),
        BlockValidationResult::Inconclusive => json!("inconclusive"),
        BlockValidationResult::Rejected(reason) => json!(reason.as_str()),
    }
}

fn map_mining_control_error(error: MiningControlError) -> RpcError {
    match error {
        MiningControlError::InvalidRequest(message)
        | MiningControlError::Unavailable(message)
        | MiningControlError::Failed(message) => RpcError::Internal(message.to_string()),
        MiningControlError::Quarantined => RpcError::Internal(error.to_string()),
        MiningControlError::Rejected(message) => RpcError::TxVerifyError(message.to_string()),
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use bitcoin_rs_consensus::primitives::Block;
    use core::sync::atomic::Ordering;

    use crate::mining::{
        AvailableMiningRule, BlockTemplate, BlockTemplateMode, BlockValidationResult, Candidate,
        CandidateTransaction, FakeMiningControl, GenerateSelection, GenerateTx, LastCandidateInfo,
        MiningControl, MiningControlError, MiningInfo, MiningRule, SignetMiningInfo, TemplateId,
        TemplateMutation,
    };
    use bitcoin_rs_consensus::primitives::{
        Amount, BlockHash, CompactTarget, Hash256, Header, LockTime, Network, OutPoint, Script,
        Sequence, Tx, TxIn, TxOut, Txid, Witness, consensus_bytes,
    };

    use crate::handlers::util::{
        GENERATEBLOCK_INVALID_OUTPUT, GENERATEBLOCK_MULTIPATH, GENERATEBLOCK_NEEDS_PRIVATE_KEYS,
        GENERATEBLOCK_RANGED, descriptor_checksum,
    };

    fn getblocktemplate(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
        super::getblocktemplate(
            ctx,
            params,
            &bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        )
    }

    fn sample_candidate() -> Candidate {
        let previous = Hash256::from_le_bytes(&[0x11; 32]);
        Candidate {
            template_id: TemplateId::new(&previous, 9),
            previous_block_hash: previous,
            height: 101,
            version: 0x2000_0000,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            min_time: 1_700_000_001,
            current_time: 1_700_000_010,
            csv_active: true,
            segwit_active: true,
            max_weight: 4_000_000,
            max_size: 4_000_000,
            max_sigops: 80_000,
            mempool_sequence: 9,
            coinbase: Tx {
                version: 2,
                inputs: Vec::new(),
                outputs: Vec::new(),
                lock_time: LockTime::ZERO,
            },
            coinbase_value: 5_000_000_000,
            weight: 1_000,
            transactions: Vec::new(),
            witness_commitment: Some(Hash256::from_le_bytes(&[0xab; 32])),
        }
    }

    fn sample_template() -> BlockTemplate {
        BlockTemplate {
            candidate: Arc::new(sample_candidate()),
            rules: vec![MiningRule::new("segwit"), MiningRule::new("csv")],
            version_bits_available: Vec::new(),
            version_bits_required: 0,
            capabilities: vec![
                MiningCapability::new("proposal"),
                MiningCapability::new("longpoll"),
            ],
            mutable: vec![
                TemplateMutation::Time,
                TemplateMutation::Transactions,
                TemplateMutation::PreviousBlock,
            ],
            submit_old: None,
            signet: None,
        }
    }

    fn sample_mining_info() -> MiningInfo {
        MiningInfo {
            blocks: 12,
            last_candidate: Some(LastCandidateInfo {
                weight: 2_500,
                transactions: 3,
            }),
            bits: CompactTarget::from_consensus(0x207f_ffff),
            difficulty: 1.0,
            network_hashes_per_second: 42.5,
            pooled_transactions: 4,
            network: Network::Regtest,
            next_bits: CompactTarget::from_consensus(0x207f_ffff),
            next_difficulty: 1.0,
            minimum_fee_rate: 1_000,
            signet: None,
            warnings: Vec::new(),
        }
    }

    fn ctx_with_control(control: Arc<dyn MiningControl>) -> Arc<Context> {
        let mut ctx = Context::new();
        ctx.chain.chain_network = Network::Regtest;
        Arc::new(ctx.with_mining_control(control))
    }

    fn ctx_with_control_on_network(
        control: Arc<dyn MiningControl>,
        network: Network,
    ) -> Arc<Context> {
        let mut ctx = Context::new().with_mining_control(control);
        ctx.chain.chain_network = network;
        Arc::new(ctx)
    }

    fn sample_block() -> Block {
        let coinbase = Tx {
            version: 1,
            inputs: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: Script::from_bytes(vec![0x51]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(50 * 100_000_000),
                script_pubkey: Script::new(),
            }],
            lock_time: LockTime::ZERO,
        };
        let merkle_root = coinbase.txid().0;
        Block {
            header: Header {
                version: 1,
                prev_blockhash: BlockHash::default(),
                merkle_root,
                time: 1_296_688_602,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 2,
            },
            txs: vec![coinbase],
        }
    }

    fn register_dummy_peer(ctx: &Context) {
        let (tx, _rx) = crossbeam_channel::bounded::<bitcoin_rs_p2p::QueuedFrame>(1);
        ctx.network.peer_table.register(
            "127.0.0.1:8333"
                .parse::<bitcoin_rs_p2p::PeerRemote>()
                .unwrap_or_else(|error| panic!("dummy peer addr: {error}")),
            bitcoin_rs_p2p::PeerLease::new(tx),
        );
    }

    // API-12
    #[test]
    fn getblocktemplate_rejects_mainnet_without_peers() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = Arc::new(Context::new().with_mining_control(control));
        assert_eq!(ctx.chain.chain_network, Network::Mainnet);
        let error = getblocktemplate(&ctx, &json!([{"rules":["segwit"]}]))
            .expect_err("mainnet without peers must fail");
        assert!(matches!(error, RpcError::ClientNotConnected(_)));
        assert_eq!(error.code(), RpcError::CORE_CLIENT_NOT_CONNECTED);
        assert_eq!(error.to_string(), "bitcoin-rs is not connected!");
    }

    // API-12
    #[test]
    fn getblocktemplate_rejects_mainnet_during_ibd() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = Context::new().with_mining_control(control);
        register_dummy_peer(&ctx);
        let ctx = Arc::new(ctx);
        let error = getblocktemplate(&ctx, &json!([{"rules":["segwit"]}]))
            .expect_err("mainnet IBD must fail");
        assert!(matches!(error, RpcError::ClientInInitialDownload(_)));
        assert_eq!(error.code(), RpcError::CORE_CLIENT_IN_INITIAL_DOWNLOAD);
        assert_eq!(
            error.to_string(),
            "bitcoin-rs is in initial sync and waiting for blocks..."
        );
    }

    #[test]
    fn getblocktemplate_proposal_skips_mainnet_connection_gates() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        *control.proposal.lock() = BlockValidationResult::Accepted;
        let mut ctx = Context::new();
        ctx.mining.mining_control = Some(control);
        let ctx = Arc::new(ctx);
        let genesis = sample_block();
        let hex = consensus_bytes(&genesis).to_lower_hex_string();
        let result = getblocktemplate(
            &ctx,
            &json!([{
                "mode": "proposal",
                "capabilities": ["proposal"],
                "data": hex,
            }]),
        )
        .unwrap_or_else(|err| panic!("proposal on disconnected mainnet failed: {err}"));
        assert!(result.is_null());
    }

    // API-22
    #[test]
    fn getblocktemplate_renders_candidate_and_reuses_control_result() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let first = getblocktemplate(&ctx, &json!([{"rules":["segwit"]}]))
            .unwrap_or_else(|err| panic!("getblocktemplate failed: {err}"));
        let second = getblocktemplate(&ctx, &json!([{"rules":["segwit"]}]))
            .unwrap_or_else(|err| panic!("getblocktemplate failed: {err}"));
        assert_eq!(control.template_calls.load(Ordering::Relaxed), 2);
        assert_eq!(
            first.get("longpollid").and_then(JsonValueTrait::as_str),
            second.get("longpollid").and_then(JsonValueTrait::as_str)
        );
        assert_eq!(
            first.get("longpollid").and_then(JsonValueTrait::as_str),
            Some(sample_candidate().template_id.as_str())
        );
        assert_eq!(
            first.get("height").and_then(JsonValueTrait::as_u64),
            Some(101)
        );
        assert_eq!(
            first.get("coinbasevalue").and_then(JsonValueTrait::as_u64),
            Some(5_000_000_000)
        );
        assert_eq!(
            first
                .get("coinbaseaux")
                .and_then(|aux| aux.get("flags"))
                .and_then(JsonValueTrait::as_str),
            Some("")
        );
        let rules = first
            .get("rules")
            .and_then(JsonContainerTrait::as_array)
            .expect("rules array");
        assert!(rules.iter().any(|rule| rule.as_str() == Some("!segwit")));
        assert!(rules.iter().any(|rule| rule.as_str() == Some("csv")));
        assert!(
            first
                .get("default_witness_commitment")
                .and_then(JsonValueTrait::as_str)
                .is_some_and(|script| script.starts_with("6a24aa21a9ed"))
        );
        assert!(
            control
                .last_request
                .lock()
                .as_ref()
                .is_some_and(|request| matches!(request.mode, BlockTemplateMode::Template))
        );
    }

    #[test]
    fn getblocktemplate_forwards_longpollid() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let longpoll = sample_candidate().template_id.as_str().to_owned();
        getblocktemplate(
            &ctx,
            &json!([{
                "rules": ["segwit"],
                "longpollid": longpoll,
            }]),
        )
        .unwrap_or_else(|err| panic!("longpoll getblocktemplate failed: {err}"));
        let request = control
            .last_request
            .lock()
            .clone()
            .expect("request recorded");
        assert_eq!(
            request.long_poll_id.as_deref(),
            Some(sample_candidate().template_id.as_str())
        );
    }

    // API-14
    #[test]
    fn getblocktemplate_requires_signet_rule_on_signet() {
        let mut template = sample_template();
        template.rules.push(MiningRule::new("signet"));
        let control = FakeMiningControl::with_template(template, sample_mining_info());
        let ctx = ctx_with_control_on_network(control.clone(), Network::Signet);
        let missing_signet = getblocktemplate(&ctx, &json!([{"rules":["segwit"]}]))
            .expect_err("missing signet support must fail");
        assert!(matches!(missing_signet, RpcError::InvalidParameter(_)));
        assert_eq!(missing_signet.code(), RpcError::CORE_INVALID_PARAMETER);
        assert_eq!(
            missing_signet.to_string(),
            r#"getblocktemplate must be called with the signet rule set (call with {"rules": ["segwit", "signet"]})"#
        );
        let missing_both = getblocktemplate(&ctx, &json!([{}]))
            .expect_err("missing both rules on signet must quote signet first");
        assert_eq!(missing_both.code(), RpcError::CORE_INVALID_PARAMETER);
        assert_eq!(control.template_calls.load(Ordering::Relaxed), 0);
        let accepted = getblocktemplate(&ctx, &json!([{"rules":["segwit", "signet"]}]))
            .unwrap_or_else(|err| panic!("signet template failed: {err}"));
        let rules = accepted
            .get("rules")
            .and_then(JsonContainerTrait::as_array)
            .expect("rules array");
        assert!(rules.iter().any(|rule| rule.as_str() == Some("!signet")));
    }

    #[test]
    fn getblocktemplate_rejects_template_mandatory_rule_without_client_support() {
        let mut template = sample_template();
        template.rules.push(MiningRule::new("signet"));
        let control = FakeMiningControl::with_template(template, sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let error = getblocktemplate(&ctx, &json!([{"rules":["segwit"]}]))
            .expect_err("template-listed signet still requires client support");
        assert!(matches!(error, RpcError::InvalidParameter(_)));
        assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER);
        assert_eq!(
            error.to_string(),
            "Support for 'signet' rule requires explicit client support"
        );
        assert_eq!(control.template_calls.load(Ordering::Relaxed), 1);
    }

    // API-14
    #[test]
    fn getblocktemplate_rejects_missing_segwit_rule() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        for params in [
            json!([]),
            json!([{}]),
            json!([{"rules":[]}]),
            json!([{"rules":["csv"]}]),
        ] {
            let error =
                getblocktemplate(&ctx, &params).expect_err("missing segwit support must fail");
            assert!(matches!(error, RpcError::InvalidParameter(_)));
            assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER);
            assert_eq!(
                error.to_string(),
                r#"getblocktemplate must be called with the segwit rule set (call with {"rules": ["segwit"]})"#
            );
        }
        assert_eq!(control.template_calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn getblocktemplate_proposal_skips_client_rule_negotiation() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        *control.proposal.lock() = BlockValidationResult::Accepted;
        let ctx = ctx_with_control_on_network(control.clone(), Network::Signet);
        let genesis = sample_block();
        let hex = consensus_bytes(&genesis).to_lower_hex_string();
        let result = getblocktemplate(
            &ctx,
            &json!([{
                "mode": "proposal",
                "data": hex,
            }]),
        )
        .unwrap_or_else(|err| panic!("proposal without rules failed: {err}"));
        assert!(result.is_null());
        assert!(matches!(
            control
                .last_request
                .lock()
                .as_ref()
                .map(|request| &request.mode),
            Some(BlockTemplateMode::Proposal(_))
        ));
        assert_eq!(control.template_calls.load(Ordering::Relaxed), 1);
    }

    // API-16
    #[test]
    fn getblocktemplate_rejects_invalid_mode() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        for params in [json!([{"mode": "work"}]), json!([{"mode": 1}])] {
            let error = getblocktemplate(&ctx, &params).expect_err("invalid mode must fail");
            assert!(matches!(error, RpcError::InvalidParameter(_)));
            assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER);
        }
        assert_eq!(control.template_calls.load(Ordering::Relaxed), 0);
    }

    // API-16
    #[test]
    fn getblocktemplate_proposal_decode_matches_core() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        *control.proposal.lock() = BlockValidationResult::Accepted;
        let ctx = ctx_with_control(control.clone());
        let missing = getblocktemplate(&ctx, &json!([{"mode": "proposal"}]))
            .expect_err("proposal without data must fail");
        assert!(matches!(missing, RpcError::InvalidType(_)));
        assert_eq!(missing.code(), RpcError::CORE_INVALID_TYPE);
        assert_eq!(missing.to_string(), "Missing data String key for proposal");
        for hex in ["", "00", "zz", "deadbeef"] {
            let error = getblocktemplate(&ctx, &json!([{"mode": "proposal", "data": hex}]))
                .expect_err("undecodable proposal must fail");
            assert!(matches!(error, RpcError::Deserialization(_)));
            assert_eq!(error.code(), RpcError::CORE_DESERIALIZATION_ERROR);
            assert_eq!(error.to_string(), "Block decode failed");
        }
        let genesis = sample_block();
        let mut hex = consensus_bytes(&genesis).to_lower_hex_string();
        hex.push_str("ffff");
        let result = getblocktemplate(
            &ctx,
            &json!([{
                "mode": "proposal",
                "data": hex,
            }]),
        )
        .unwrap_or_else(|err| panic!("proposal trailing bytes must be ignored: {err}"));
        assert!(result.is_null());
        assert_eq!(control.template_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn getblocktemplate_rejects_malformed_rules_and_capabilities() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        let rules_error = getblocktemplate(&ctx, &json!([{"rules":"segwit"}]))
            .expect_err("rules must be an array");
        assert!(matches!(rules_error, RpcError::InvalidType(_)));
        let capabilities_error = getblocktemplate(&ctx, &json!([{"capabilities":[1]}]))
            .expect_err("capabilities entries must be strings");
        assert!(matches!(capabilities_error, RpcError::InvalidType(_)));
    }

    #[test]
    fn submitblock_maps_accepted_rejected_and_duplicate_results() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let genesis = sample_block();
        let hex = consensus_bytes(&genesis).to_lower_hex_string();

        *control.submit.lock() = BlockValidationResult::Accepted;
        assert!(
            submitblock(&ctx, &json!([hex.as_str()]))
                .unwrap_or_else(|err| panic!("submit failed: {err}"))
                .is_null()
        );

        *control.submit.lock() = BlockValidationResult::Duplicate;
        assert_eq!(
            submitblock(&ctx, &json!([hex.as_str()]))
                .unwrap_or_else(|err| panic!("submit failed: {err}"))
                .as_str(),
            Some("duplicate")
        );

        *control.submit.lock() = BlockValidationResult::Rejected(CompactString::from("high-hash"));
        assert_eq!(
            submitblock(&ctx, &json!([hex.as_str()]))
                .unwrap_or_else(|err| panic!("submit failed: {err}"))
                .as_str(),
            Some("high-hash")
        );
    }

    #[test]
    fn mining_methods_without_a_control_answer_method_not_found() {
        type Method = fn(&Arc<Context>, &Value) -> Result<Value, RpcError>;
        let ctx = Arc::new(Context::new());
        let cases: [(&str, Method, Value); 3] = [
            (
                "getblocktemplate",
                getblocktemplate,
                json!([{"rules":["segwit"]}]),
            ),
            ("getmininginfo", getmininginfo, json!([])),
            ("getnetworkhashps", getnetworkhashps, json!([])),
        ];

        for (name, method, params) in cases {
            let error = method(&ctx, &params)
                .err()
                .unwrap_or_else(|| panic!("{name}: missing control must fail"));
            assert!(
                matches!(&error, RpcError::MethodNotFound(method) if method == name),
                "{name}: {error}"
            );
            assert_eq!(error.code(), RpcError::METHOD_NOT_FOUND, "{name}");
        }
    }

    // API-15
    #[test]
    fn submitblock_requires_mining_control_and_rejects_garbage_encoding() {
        let missing = Arc::new(Context::new());
        let error = submitblock(&missing, &json!(["00"]))
            .expect_err("submitblock without control must fail");
        assert!(matches!(&error, RpcError::MethodNotFound(name) if name == "submitblock"));
        assert_eq!(error.code(), RpcError::METHOD_NOT_FOUND);

        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        for hex in ["", "00", "zz", "0", "deadbeef"] {
            let error = submitblock(&ctx, &json!([hex])).expect_err("undecodable block must fail");
            assert!(matches!(error, RpcError::Deserialization(_)));
            assert_eq!(error.code(), RpcError::CORE_DESERIALIZATION_ERROR);
            assert_eq!(error.to_string(), "Block decode failed");
        }
    }

    // API-15
    #[test]
    fn submitblock_ignores_bip22_dummy_and_trailing_bytes() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let genesis = sample_block();
        let mut hex = consensus_bytes(&genesis).to_lower_hex_string();
        hex.push_str("ffff");
        let result = submitblock(&ctx, &json!([hex.as_str(), "ignored"]))
            .unwrap_or_else(|err| panic!("dummy and trailing bytes must be ignored: {err}"));
        assert!(result.is_null());
        assert_eq!(control.submit_calls.load(Ordering::Relaxed), 1);
        let extra = submitblock(&ctx, &json!([hex.as_str(), "ignored", "too-many"]))
            .expect_err("a third submitblock argument must fail");
        assert!(matches!(extra, RpcError::Misc(_)));
        assert_eq!(extra.code(), -1);
    }

    #[test]
    fn submitblock_rejects_non_string_bip22_dummy() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let genesis = sample_block();
        let hex = consensus_bytes(&genesis).to_lower_hex_string();
        for dummy in [json!(123), json!(true), json!([]), json!({})] {
            let error = submitblock(&ctx, &json!([hex.as_str(), dummy]))
                .expect_err("non-string BIP22 dummy must fail");
            assert!(matches!(error, RpcError::InvalidType(_)));
            assert_eq!(error.code(), RpcError::CORE_INVALID_TYPE);
        }
        assert_eq!(control.submit_calls.load(Ordering::Relaxed), 0);

        *control.submit.lock() = BlockValidationResult::Accepted;
        let nulled = submitblock(&ctx, &json!([hex.as_str(), null]))
            .unwrap_or_else(|err| panic!("null dummy must be accepted and ignored: {err}"));
        assert!(nulled.is_null());
        let stringed = submitblock(&ctx, &json!([hex.as_str(), "ignored"]))
            .unwrap_or_else(|err| panic!("string dummy must be accepted and ignored: {err}"));
        assert!(stringed.is_null());
        assert_eq!(control.submit_calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn decode_tx_zero_input_zero_flag_accepted_like_core() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        let empty = Tx {
            version: 1,
            inputs: Vec::new(),
            outputs: Vec::new(),
            lock_time: LockTime::ZERO,
        };
        let block = Block {
            header: sample_block().header,
            txs: vec![empty],
        };
        let hex = consensus_bytes(&block).to_lower_hex_string();
        let result = submitblock(&ctx, &json!([hex.as_str()]))
            .unwrap_or_else(|err| panic!("zero-input zero-flag block must decode: {err}"));
        assert!(result.is_null());
    }

    #[test]
    fn getmininginfo_projects_control_state() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let result = getmininginfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getmininginfo failed: {err}"));
        assert_eq!(
            result.get("blocks").and_then(JsonValueTrait::as_u64),
            Some(12)
        );
        assert_eq!(
            result
                .get("currentblockweight")
                .and_then(JsonValueTrait::as_u64),
            Some(2_500)
        );
        assert_eq!(
            result
                .get("currentblocktx")
                .and_then(JsonValueTrait::as_u64),
            Some(2)
        );
        assert_eq!(
            result.get("pooledtx").and_then(JsonValueTrait::as_u64),
            Some(4)
        );
        assert_eq!(
            result.get("chain").and_then(JsonValueTrait::as_str),
            Some("regtest")
        );
        assert_eq!(control.info_calls.load(Ordering::Relaxed), 1);
    }

    // API-25
    #[test]
    fn getmininginfo_omits_unset_optional_fields() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        {
            let mut info = control.info.lock();
            info.last_candidate = None;
        }
        let ctx = ctx_with_control(control);
        let result = getmininginfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getmininginfo failed: {err}"));
        assert!(result.get("currentblockweight").is_none());
        assert!(result.get("currentblocktx").is_none());
        assert!(result.get("signet_challenge").is_none());
    }

    #[test]
    fn getmininginfo_top_level_target_is_the_tip_not_the_next_block() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        {
            let mut info = control.info.lock();
            info.bits = CompactTarget::from_consensus(0x1d00_ffff);
            info.difficulty = 1.0;
            info.next_bits = CompactTarget::from_consensus(0x1c00_ffff);
        }
        let ctx = ctx_with_control(control);
        let result = getmininginfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getmininginfo failed: {err}"));
        let target = result
            .get("target")
            .and_then(JsonValueTrait::as_str)
            .expect("top-level target");
        let next = result.get("next").expect("next object");
        let next_target = next
            .get("target")
            .and_then(JsonValueTrait::as_str)
            .expect("next target");
        assert_eq!(
            result.get("bits").and_then(JsonValueTrait::as_str),
            Some("1d00ffff")
        );
        assert_eq!(
            target,
            compact_target_hex(CompactTarget::from_consensus(0x1d00_ffff))
        );
        assert_eq!(
            next.get("bits").and_then(JsonValueTrait::as_str),
            Some("1c00ffff")
        );
        assert_eq!(
            next_target,
            compact_target_hex(CompactTarget::from_consensus(0x1c00_ffff))
        );
        assert_ne!(target, next_target);
    }

    #[test]
    fn prioritisetransaction_calls_mempool_prioritise_directly() {
        use bitcoin_rs_mempool::MempoolEntry;

        let ctx = Arc::new(Context::new());
        let tx = Tx {
            version: 2,
            inputs: Vec::new(),
            outputs: Vec::new(),
            lock_time: LockTime::ZERO,
        };
        let txid = tx.txid();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            pool.insert_entry(MempoolEntry::new(Arc::new(tx), 100, 1_000, 1, 7, 0))
                .unwrap_or_else(|err| panic!("insert failed: {err}"));
        }
        let txid_hex = txid.to_string();
        let result = prioritisetransaction(&ctx, &json!([txid_hex.as_str(), 0, 500]))
            .unwrap_or_else(|err| panic!("prioritisetransaction failed: {err}"));
        assert_eq!(result.as_bool(), Some(true));
        let error = prioritisetransaction(&ctx, &json!([txid_hex.as_str(), 0, 500, "unexpected"]))
            .expect_err("extra parameters must fail");
        assert_eq!(error.code(), -1);
        prioritisetransaction(&ctx, &json!({"txid": txid_hex, "fee_delta": 600}))
            .unwrap_or_else(|err| panic!("named fee_delta must be accepted: {err}"));
        prioritisetransaction(&ctx, &json!([txid_hex.as_str(), 0.0, 0]))
            .unwrap_or_else(|err| panic!("zero dummy float must be accepted: {err}"));
        prioritisetransaction(&ctx, &json!([txid_hex.as_str(), null, 0]))
            .unwrap_or_else(|err| panic!("null dummy must be accepted: {err}"));
        let pool = ctx.mempool.gateway.read();
        let entry = pool
            .entry_by_txid(&txid)
            .expect("entry remains after prioritise");
        assert_eq!(entry.fee_delta, 1_100);
        assert_eq!(entry.fee, 1_000);
    }

    // API-23
    #[test]
    fn prioritisetransaction_rejects_nonzero_dummy_like_core() {
        let ctx = Arc::new(Context::new());
        let txid = "11".repeat(32);
        let nonzero_dummy = prioritisetransaction(&ctx, &json!([txid.as_str(), 1, 500]))
            .expect_err("nonzero dummy must fail");
        assert!(matches!(nonzero_dummy, RpcError::InvalidParameter(_)));
        assert_eq!(nonzero_dummy.code(), RpcError::CORE_INVALID_PARAMETER);
        assert_eq!(nonzero_dummy.to_string(), PRIORITISE_DUMMY_ERROR);
    }

    // API-23
    #[test]
    fn prioritisetransaction_requires_fee_delta_as_third_parameter() {
        let ctx = Arc::new(Context::new());
        let txid = "11".repeat(32);
        let two_args = prioritisetransaction(&ctx, &json!([txid.as_str(), 500]))
            .expect_err("two-arg form must not treat dummy as fee_delta");
        assert!(matches!(two_args, RpcError::InvalidType(_)));
        assert_eq!(two_args.code(), RpcError::CORE_INVALID_TYPE);
    }

    // API-02
    #[test]
    fn prioritisetransaction_rejects_unknown_named_parameters_like_core() {
        let ctx = Arc::new(Context::new());
        let txid = "11".repeat(32);
        let unknown = prioritisetransaction(
            &ctx,
            &json!({"txid": txid.as_str(), "dummy": 0, "fee_delta": 500, "extra": 1}),
        )
        .expect_err("unknown named parameter must fail");
        assert!(matches!(unknown, RpcError::InvalidParameter(_)));
        assert_eq!(unknown.code(), RpcError::CORE_INVALID_PARAMETER);
        let too_many_args = prioritisetransaction(
            &ctx,
            &json!({"args": [txid.as_str(), 0, 500, "unexpected"]}),
        )
        .expect_err("too many args must fail");
        assert_eq!(too_many_args.code(), -1);
    }

    fn dust_priority_tx() -> Tx {
        Tx {
            version: 2,
            inputs: Vec::new(),
            outputs: vec![TxOut {
                value: Amount::from_sat(1),
                script_pubkey: Script::from_bytes(vec![0x51]),
            }],
            lock_time: LockTime::ZERO,
        }
    }

    // API-24
    #[test]
    fn prioritisetransaction_rejects_dust_outputs_like_core() {
        use bitcoin_rs_mempool::MempoolEntry;

        let ctx = Arc::new(Context::new());
        assert_eq!(ctx.chain.chain_network, Network::Mainnet);
        let tx = dust_priority_tx();
        let txid = tx.txid();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            pool.insert_entry(MempoolEntry::new(Arc::new(tx), 100, 1_000, 1, 7, 0))
                .unwrap_or_else(|err| panic!("insert failed: {err}"));
        }
        let txid_hex = txid.to_string();
        let error = prioritisetransaction(&ctx, &json!([txid_hex.as_str(), 0, 500]))
            .expect_err("dust mempool tx must not be prioritised");
        assert!(matches!(error, RpcError::InvalidParameter(_)));
        assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER);
        assert_eq!(error.to_string(), PRIORITISE_DUST_ERROR);
    }

    // API-24
    #[test]
    fn prioritisetransaction_allows_dust_overlay_on_regtest() {
        use bitcoin_rs_mempool::MempoolEntry;

        let mut ctx = Context::new();
        ctx.chain.chain_network = Network::Regtest;
        let ctx = Arc::new(ctx);
        let tx = dust_priority_tx();
        let txid = tx.txid();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            pool.insert_entry(MempoolEntry::new(Arc::new(tx), 100, 1_000, 1, 7, 0))
                .unwrap_or_else(|err| panic!("insert failed: {err}"));
        }
        let txid_hex = txid.to_string();
        let result = prioritisetransaction(&ctx, &json!([txid_hex.as_str(), 0, 500]))
            .unwrap_or_else(|err| panic!("regtest may prioritise dust: {err}"));
        assert_eq!(result.as_bool(), Some(true));
    }

    #[test]
    fn prioritisetransaction_allows_absent_txid_overlay() {
        let ctx = Arc::new(Context::new());
        let txid = "11".repeat(32);
        let result = prioritisetransaction(&ctx, &json!([txid.as_str(), 0, 500]))
            .unwrap_or_else(|err| panic!("absent txid overlay must be accepted: {err}"));
        assert_eq!(result.as_bool(), Some(true));
    }

    #[test]
    fn getblocktemplate_includes_selected_transactions() {
        let mut template = sample_template();
        let tx = Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid::default(), 0),
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_stack(vec![vec![0x01, 0x02, 0x03], vec![0x04]]),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: Script::from_bytes(vec![0x51]),
            }],
            lock_time: LockTime::ZERO,
        };
        let txid = tx.txid();
        let wtxid = tx.wtxid();
        let data_hex = consensus_bytes(&tx).to_lower_hex_string();
        let mut candidate = sample_candidate();
        candidate.transactions.push(CandidateTransaction {
            tx: Arc::new(tx.clone()),
            txid,
            wtxid,
            fee: 100,
            sigop_cost: 2,
            weight: 400,
            depends: vec![],
            data_hex: data_hex.clone(),
        });
        template.candidate = Arc::new(candidate);
        let control = FakeMiningControl::with_template(template, sample_mining_info());
        let ctx = ctx_with_control(control);
        let result = getblocktemplate(&ctx, &json!([{"rules":["segwit"]}]))
            .unwrap_or_else(|err| panic!("template with txs failed: {err}"));
        let transactions = result
            .get("transactions")
            .and_then(JsonContainerTrait::as_array)
            .expect("transactions array");
        assert_eq!(transactions.len(), 1);
        let txid_hex = txid.to_string();
        assert_eq!(
            transactions[0].get("txid").and_then(JsonValueTrait::as_str),
            Some(txid_hex.as_str())
        );
        let rendered = transactions[0]
            .get("data")
            .and_then(JsonValueTrait::as_str)
            .expect("template data hex");
        assert_eq!(rendered, data_hex.as_str());
        let raw = <Vec<u8> as bitcoin::hex::FromHex>::from_hex(rendered)
            .unwrap_or_else(|err| panic!("template data must be hex: {err}"));
        let decoded: Tx =
            deserialize(&raw).unwrap_or_else(|err| panic!("template data must decode: {err}"));
        assert_eq!(decoded, tx);
        assert!(!decoded.inputs[0].witness.is_empty());
        assert_eq!(decoded.wtxid(), wtxid);
    }

    #[test]
    fn getblocktemplate_renders_version_bits_and_forced_rules() {
        let mut template = sample_template();
        template.version_bits_available = vec![
            AvailableMiningRule {
                rule: MiningRule::new("taproot"),
                bit: 2,
            },
            AvailableMiningRule {
                rule: MiningRule::new("testdummy"),
                bit: 28,
            },
        ];
        template.version_bits_required = 1 << 2;
        let control = FakeMiningControl::with_template(template, sample_mining_info());
        let ctx = ctx_with_control(control);
        let result = getblocktemplate(&ctx, &json!([{"rules":["segwit"]}]))
            .unwrap_or_else(|err| panic!("version-bits template failed: {err}"));

        let vbavailable = result.get("vbavailable").expect("vbavailable object");
        assert_eq!(
            vbavailable.get("taproot").and_then(JsonValueTrait::as_u64),
            Some(2)
        );
        assert_eq!(
            vbavailable
                .get("testdummy")
                .and_then(JsonValueTrait::as_u64),
            Some(28)
        );
        assert_eq!(
            result.get("vbrequired").and_then(JsonValueTrait::as_u64),
            Some(1 << 2)
        );
        let rules = result
            .get("rules")
            .and_then(JsonContainerTrait::as_array)
            .expect("rules array");
        assert_eq!(rules[0].as_str(), Some("!segwit"));
        assert_eq!(rules[1].as_str(), Some("csv"));
    }

    #[test]
    fn getmininginfo_can_include_signet_challenge() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        {
            let mut info = control.info.lock();
            info.network = Network::Signet;
            info.signet = Some(SignetMiningInfo {
                challenge: vec![0x51],
            });
        }
        let ctx = ctx_with_control(control);
        let result = getmininginfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("signet mininginfo failed: {err}"));
        assert_eq!(
            result.get("chain").and_then(JsonValueTrait::as_str),
            Some("signet")
        );
        assert_eq!(
            result
                .get("signet_challenge")
                .and_then(JsonValueTrait::as_str),
            Some("51")
        );
    }

    #[test]
    fn getmininginfo_reports_testnet4_separately_from_testnet3() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        {
            let mut info = control.info.lock();
            info.network = Network::Testnet4;
        }
        let ctx = ctx_with_control(control);
        let result = getmininginfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("testnet4 mininginfo failed: {err}"));
        assert_eq!(
            result.get("chain").and_then(JsonValueTrait::as_str),
            Some("testnet4")
        );
    }

    #[test]
    fn getnetworkhashps_forwards_defaults_and_caller_window() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let result = getnetworkhashps(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("default getnetworkhashps failed: {err}"));
        assert!((result.as_f64().unwrap_or(0.0) - 42.5).abs() < f64::EPSILON);
        assert_eq!(*control.last_hash_ps.lock(), Some((120, -1)));

        let omitted = getnetworkhashps(&ctx, &Value::new_null())
            .unwrap_or_else(|err| panic!("omitted getnetworkhashps params failed: {err}"));
        assert!((omitted.as_f64().unwrap_or(0.0) - 42.5).abs() < f64::EPSILON);
        assert_eq!(*control.last_hash_ps.lock(), Some((120, -1)));

        getnetworkhashps(&ctx, &json!([60, 10]))
            .unwrap_or_else(|err| panic!("windowed getnetworkhashps failed: {err}"));
        assert_eq!(*control.last_hash_ps.lock(), Some((60, 10)));
    }

    // API-06
    #[test]
    fn getnetworkhashps_rejects_arity_and_core_invalid_windows() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());

        let extra = getnetworkhashps(&ctx, &json!([120, -1, 1]))
            .expect_err("trailing getnetworkhashps arguments must fail");
        assert_eq!(extra.code(), -1);
        assert!(control.last_hash_ps.lock().is_none());

        let nblocks = getnetworkhashps(&ctx, &json!([0])).expect_err("nblocks 0 must fail");
        assert!(matches!(nblocks, RpcError::InvalidParameter(_)));

        let negative_lookup = getnetworkhashps(&ctx, &json!([-2]))
            .expect_err("nblocks other than -1 or positive must fail");
        assert!(matches!(negative_lookup, RpcError::InvalidParameter(_)));

        let height =
            getnetworkhashps(&ctx, &json!([120, -10])).expect_err("height below -1 must fail");
        assert!(matches!(height, RpcError::InvalidParameter(_)));
        assert!(control.last_hash_ps.lock().is_none());
    }
    #[test]
    fn getnetworkhashps_projects_control_invalid_request_as_invalid_parameter() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        *control.fail.lock() = Some(MiningControlError::InvalidRequest(CompactString::from(
            "Block does not exist at specified height",
        )));
        let ctx = ctx_with_control(control);
        let error = getnetworkhashps(&ctx, &json!([120, 99]))
            .expect_err("out-of-range height from control must fail");
        assert!(matches!(error, RpcError::InvalidParameter(_)));
    }

    // API-30, API-39
    #[test]
    fn a_quarantine_refusal_is_an_operational_error() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        *control.fail.lock() = Some(MiningControlError::Quarantined);
        let ctx = ctx_with_control(control);
        let error = generatetoaddress(&ctx, &json!([1, REGTEST_ADDRESS]))
            .expect_err("a quarantined coordinator refuses generation");
        assert!(matches!(error, RpcError::Internal(_)));
        assert_eq!(error.code(), RpcError::INTERNAL_ERROR);
    }

    // API-28
    #[test]
    fn getprioritisedtransactions_projects_the_overlay() {
        use bitcoin_rs_mempool::MempoolEntry;

        let ctx = Arc::new(Context::new());
        let pooled_tx = Tx {
            version: 2,
            inputs: Vec::new(),
            outputs: Vec::new(),
            lock_time: LockTime::ZERO,
        };
        let pooled = pooled_tx.txid();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            pool.insert_entry(MempoolEntry::new(Arc::new(pooled_tx), 100, 1_000, 1, 7, 0))
                .unwrap_or_else(|err| panic!("insert failed: {err}"));
        }
        let absent = Txid::from(Hash256::from_le_bytes(&[0x22; 32]));
        ctx.mempool
            .gateway
            .prioritise(pooled, 500)
            .unwrap_or_else(|err| panic!("pooled overlay: {err}"));
        ctx.mempool
            .gateway
            .prioritise(absent, -25)
            .unwrap_or_else(|err| panic!("absent overlay: {err}"));
        let result = getprioritisedtransactions(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getprioritisedtransactions failed: {err}"));
        let object = result
            .as_object()
            .unwrap_or_else(|| panic!("object result"));
        let pooled_row = object
            .get(&pooled.to_string())
            .unwrap_or_else(|| panic!("pooled overlay is listed"));
        assert_eq!(
            pooled_row.get("fee_delta").and_then(JsonValueTrait::as_i64),
            Some(500)
        );
        assert_eq!(
            pooled_row
                .get("in_mempool")
                .and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        assert_eq!(
            pooled_row
                .get("modified_fee")
                .and_then(JsonValueTrait::as_i64),
            Some(1_500),
            "modified_fee is actual fee plus delta in satoshis"
        );
        let absent_row = object
            .get(&absent.to_string())
            .unwrap_or_else(|| panic!("absent overlay is listed"));
        assert_eq!(
            absent_row.get("fee_delta").and_then(JsonValueTrait::as_i64),
            Some(-25)
        );
        assert_eq!(
            absent_row
                .get("in_mempool")
                .and_then(JsonValueTrait::as_bool),
            Some(false)
        );
        assert!(
            absent_row.get("modified_fee").is_none(),
            "Core omits modified_fee unless the tx is in the mempool"
        );
    }

    const REGTEST_ADDRESS: &str = "bcrt1qjqmxmkpmxt80xz4y3746zgt0q3u3ferr34acd5";

    fn sample_raw_tx() -> Tx {
        Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid::default(), 0),
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: Script::from_bytes(vec![0x51]),
            }],
            lock_time: LockTime::ZERO,
        }
    }

    #[test]
    fn generatetoaddress_projects_solved_hashes() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        let result = generatetoaddress(&ctx, &json!([2, REGTEST_ADDRESS]))
            .unwrap_or_else(|err| panic!("generatetoaddress failed: {err}"));
        let hashes = result
            .as_array()
            .unwrap_or_else(|| panic!("generatetoaddress returns a hash array"));
        let expected_hash = BlockHash::from(Hash256::from_le_bytes(&[0xab; 32])).to_string();
        assert_eq!(
            hashes,
            &[json!(expected_hash.as_str()), json!(expected_hash.as_str())]
        );
    }

    // API-29
    #[test]
    fn generatetoaddress_rejects_script_hex_and_descriptors() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        for payout in ["51", &format!("addr({REGTEST_ADDRESS})")] {
            let error = generatetoaddress(&ctx, &json!([1, payout]))
                .err()
                .unwrap_or_else(|| panic!("`{payout}` must not be an address"));
            assert_eq!(error.code(), RpcError::CORE_NOT_FOUND, "for `{payout}`");
            assert_eq!(
                error.to_string(),
                GENERATE_INVALID_ADDRESS,
                "for `{payout}`"
            );
        }
    }

    #[test]
    fn generateblock_projects_hash_object() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let result = generateblock(&ctx, &json!([REGTEST_ADDRESS, []]))
            .unwrap_or_else(|err| panic!("generateblock failed: {err}"));
        assert!(
            result
                .get("hash")
                .and_then(JsonValueTrait::as_str)
                .is_some()
        );
        assert!(result.get("hex").is_none());
        let request = control
            .last_generate
            .lock()
            .clone()
            .unwrap_or_else(|| panic!("generateblock must call generate"));
        assert_eq!(request.selection, GenerateSelection::Ordered(Vec::new()));
        assert!(request.submit);
    }

    #[test]
    fn generateblock_accepts_addr_descriptor() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let result = generateblock(&ctx, &json!([format!("addr({REGTEST_ADDRESS})"), []]))
            .unwrap_or_else(|err| panic!("addr() descriptor must be accepted: {err}"));
        assert!(
            result
                .get("hash")
                .and_then(JsonValueTrait::as_str)
                .is_some()
        );
        let request = control
            .last_generate
            .lock()
            .clone()
            .unwrap_or_else(|| panic!("generateblock must call generate"));
        assert_eq!(
            request.payout,
            payout_script_from_address(
                REGTEST_ADDRESS,
                bitcoin::Network::Regtest,
                GENERATE_INVALID_ADDRESS,
            )
            .unwrap_or_else(|err| panic!("fixture address must decode: {err}"))
        );
    }

    #[test]
    fn generateblock_without_submit_includes_hex() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let result = generateblock(&ctx, &json!([REGTEST_ADDRESS, [], false]))
            .unwrap_or_else(|err| panic!("generateblock failed: {err}"));
        assert!(
            result
                .get("hash")
                .and_then(JsonValueTrait::as_str)
                .is_some()
        );
        assert_eq!(
            result.get("hex").and_then(JsonValueTrait::as_str),
            Some("00")
        );
        let request = control
            .last_generate
            .lock()
            .clone()
            .unwrap_or_else(|| panic!("generateblock must call generate"));
        assert!(!request.submit);
    }

    fn oversize_raw_tx() -> Tx {
        let mut script = vec![0x76, 0xa9, 0x14];
        script.extend_from_slice(&[0x11_u8; 20]);
        script.push(0x88);
        script.push(0xac);
        let script = Script::from_bytes(script);
        let outputs = (0..117_700_usize)
            .map(|_index| TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: script.clone(),
            })
            .collect::<Vec<_>>();
        Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid(Hash256::from_le_bytes(&[0x5a; 32])), 0),
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs,
            lock_time: LockTime::ZERO,
        }
    }

    // API-27
    #[test]
    fn generateblock_parses_oversize_raw_transactions() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let raw = consensus_bytes(&oversize_raw_tx()).to_lower_hex_string();
        let result = generateblock(&ctx, &json!([REGTEST_ADDRESS, [raw], false]))
            .unwrap_or_else(|err| panic!("Core generateblock has no size gate at parse: {err}"));
        assert!(
            result
                .get("hash")
                .and_then(JsonValueTrait::as_str)
                .is_some()
        );
        let request = control
            .last_generate
            .lock()
            .clone()
            .unwrap_or_else(|| panic!("generateblock must call generate"));
        let GenerateSelection::Ordered(items) = request.selection else {
            panic!("expected ordered selection, got {:?}", request.selection);
        };
        assert_eq!(items.len(), 1, "the raw transaction reaches the template");
        assert!(!request.submit);
    }

    // API-10
    #[test]
    fn generateblock_raw_entries_share_the_decode_budget() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let permits = (0..8)
            .map(|_| {
                ctx.tx_decode_admission
                    .reserve(["00"])
                    .expect("reserve decode")
            })
            .collect::<Vec<_>>();
        let busy = generateblock(&ctx, &json!([REGTEST_ADDRESS, ["00"], false]))
            .err()
            .unwrap_or_else(|| panic!("generateblock must refuse while the budget is held"));
        assert_eq!(busy.code(), -1);
        assert!(
            busy.to_string()
                .contains("raw transaction decode budget exhausted; retry"),
            "{busy}"
        );
        assert!(control.last_generate.lock().is_none());
        drop(permits);
        let resumed = generateblock(&ctx, &json!([REGTEST_ADDRESS, ["zz"], false]))
            .err()
            .unwrap_or_else(|| panic!("generateblock must reach decode after release"));
        assert_ne!(resumed.code(), -1);
    }

    // API-10, API-27
    #[test]
    fn generateblock_without_raw_entries_does_not_use_the_decode_budget() {
        use bitcoin_rs_mempool::MempoolEntry;

        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let pooled = sample_raw_tx();
        let txid = pooled.txid();
        ctx.mempool
            .gateway
            .pool()
            .write()
            .insert_entry(MempoolEntry::new(Arc::new(pooled), 100, 1_000, 1, 7, 0))
            .unwrap_or_else(|err| panic!("insert failed: {err}"));
        let permits = (0..8)
            .map(|_| {
                ctx.tx_decode_admission
                    .reserve(["00"])
                    .expect("reserve decode")
            })
            .collect::<Vec<_>>();

        for entries in [json!([]), json!([txid.to_string().to_uppercase()])] {
            generateblock(&ctx, &json!([REGTEST_ADDRESS, entries, false]))
                .unwrap_or_else(|err| panic!("generation without raw entries failed: {err}"));
        }
        let request = control
            .last_generate
            .lock()
            .clone()
            .unwrap_or_else(|| panic!("generateblock must call generate"));
        let GenerateSelection::Ordered(transactions) = request.selection else {
            panic!("expected ordered selection");
        };
        assert!(matches!(
            transactions.as_slice(),
            [GenerateTx::ResolvedMempool(entry)] if entry.txid == txid
        ));
        let missing = "CD".repeat(32);
        let error = generateblock(&ctx, &json!([REGTEST_ADDRESS, [missing.as_str()]]))
            .expect_err("unknown txid");
        assert_eq!(error.code(), -5);
        let error =
            generateblock(&ctx, &json!([REGTEST_ADDRESS, [false]])).expect_err("non-string entry");
        assert_eq!(error.code(), -3);
        let error = generateblock(&ctx, &json!([REGTEST_ADDRESS, [txid.to_string(), "00"]]))
            .expect_err("mixed raw entry");
        assert_eq!(error.code(), -1);
        drop(permits);
    }

    // API-10, API-27
    #[test]
    fn generateblock_charges_only_raw_transaction_bytes() {
        use bitcoin_rs_mempool::MempoolEntry;

        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let pooled = sample_raw_tx();
        let txid = pooled.txid();
        ctx.mempool
            .gateway
            .pool()
            .write()
            .insert_entry(MempoolEntry::new(Arc::new(pooled), 100, 1_000, 1, 7, 0))
            .unwrap_or_else(|err| panic!("insert failed: {err}"));
        let mut raw = sample_raw_tx();
        raw.lock_time = LockTime::from_consensus(1);
        let wire = consensus_bytes(&raw);
        let held = "00".repeat(8 * 1_024 * 1_024 - wire.len());
        let _permit = ctx
            .tx_decode_admission
            .reserve([held.as_str()])
            .expect("reserve all but raw bytes");

        generateblock(
            &ctx,
            &json!([
                REGTEST_ADDRESS,
                [txid.to_string(), wire.to_lower_hex_string()]
            ]),
        )
        .unwrap_or_else(|err| panic!("only raw bytes consume the budget: {err}"));
        let request = control
            .last_generate
            .lock()
            .clone()
            .unwrap_or_else(|| panic!("generateblock must call generate"));
        let GenerateSelection::Ordered(transactions) = request.selection else {
            panic!("expected ordered selection");
        };
        assert!(matches!(
            transactions.as_slice(),
            [GenerateTx::ResolvedMempool(entry), GenerateTx::Raw(decoded)]
                if entry.txid == txid && *decoded == raw
        ));
    }

    #[test]
    fn generateblock_requires_transactions_array() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        let missing = generateblock(&ctx, &json!([REGTEST_ADDRESS]))
            .err()
            .unwrap_or_else(|| panic!("omitted transactions must fail"));
        assert_eq!(missing.code(), RpcError::INVALID_PARAMS);
        let null = generateblock(&ctx, &json!([REGTEST_ADDRESS, Value::new_null()]))
            .err()
            .unwrap_or_else(|| panic!("null transactions must fail"));
        assert_eq!(null.code(), RpcError::INVALID_PARAMS);
        let hex = generateblock(&ctx, &json!(["51", []]))
            .err()
            .unwrap_or_else(|| panic!("bare script hex must fail"));
        assert_eq!(hex.code(), RpcError::CORE_NOT_FOUND);
        assert_eq!(hex.to_string(), GENERATEBLOCK_INVALID_OUTPUT);
    }

    #[test]
    fn generateblock_keeps_raw_transactions() {
        use bitcoin_rs_mempool::MempoolEntry;

        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let pooled = sample_raw_tx();
        let txid = pooled.txid();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            pool.insert_entry(MempoolEntry::new(Arc::new(pooled), 100, 1_000, 1, 7, 0))
                .unwrap_or_else(|err| panic!("insert failed: {err}"));
        }
        let mut raw = sample_raw_tx();
        raw.lock_time = LockTime::from_consensus(1);
        let raw_hex = consensus_bytes(&raw).to_lower_hex_string();
        generateblock(&ctx, &json!([REGTEST_ADDRESS, [txid.to_string(), raw_hex]]))
            .unwrap_or_else(|err| panic!("generateblock failed: {err}"));
        let request = control
            .last_generate
            .lock()
            .clone()
            .unwrap_or_else(|| panic!("generateblock must call generate"));
        let pooled_entry = ctx
            .mempool
            .gateway
            .read()
            .mining_snapshot()
            .entries
            .iter()
            .find(|entry| entry.txid == txid)
            .cloned()
            .unwrap_or_else(|| panic!("pooled txid must resolve from mining snapshot"));
        assert_eq!(
            request.selection,
            GenerateSelection::Ordered(vec![
                GenerateTx::ResolvedMempool(pooled_entry),
                GenerateTx::Raw(raw)
            ])
        );
    }

    // API-27
    #[test]
    fn generateblock_rejects_unknown_mempool_txid_like_core() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        let missing = "CD".repeat(32);
        let error = generateblock(&ctx, &json!([REGTEST_ADDRESS, [missing.as_str()]]))
            .err()
            .unwrap_or_else(|| panic!("unknown mempool txid must fail at parse"));
        assert_eq!(error.code(), RpcError::CORE_NOT_FOUND);
        assert_eq!(
            error.to_string(),
            format!("Transaction {missing} not in mempool.")
        );
    }

    // API-27
    #[test]
    fn generateblock_rejects_undecodable_raw_tx_like_core() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        for payload in ["00", "zz", "abcd"] {
            let error = generateblock(&ctx, &json!([REGTEST_ADDRESS, [payload]]))
                .err()
                .unwrap_or_else(|| panic!("`{payload}` must fail decode"));
            assert_eq!(
                error.code(),
                RpcError::CORE_DESERIALIZATION_ERROR,
                "for `{payload}`"
            );
            assert_eq!(
                error.to_string(),
                format!(
                    "Transaction decode failed for {payload}. Make sure the tx has at least one input."
                ),
                "for `{payload}`"
            );
        }
    }

    #[test]
    fn generateblock_rejects_trailing_parameters() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        let extra = generateblock(&ctx, &json!([REGTEST_ADDRESS, [], true, "unexpected"]))
            .err()
            .unwrap_or_else(|| panic!("trailing generateblock arguments must fail"));
        assert_eq!(extra.code(), -1);
    }

    // API-29
    #[test]
    fn generateblock_rejects_invalid_supplied_checksums() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        let descriptor = format!("addr({REGTEST_ADDRESS})");
        let checksum = descriptor_checksum(&descriptor)
            .unwrap_or_else(|| panic!("fixture descriptor must have a checksum"));
        generateblock(&ctx, &json!([format!("{descriptor}#{checksum}"), []]))
            .unwrap_or_else(|err| panic!("a matching checksum must be accepted: {err}"));
        for input in [
            format!("{descriptor}#qqqqqqqq"),
            format!("{descriptor}#short"),
            format!("{descriptor}#aaaaaaaa#bbbbbbbb"),
        ] {
            let error = generateblock(&ctx, &json!([input.clone(), []]))
                .err()
                .unwrap_or_else(|| panic!("`{input}` must be refused"));
            assert_eq!(error.code(), RpcError::CORE_NOT_FOUND, "for `{input}`");
            assert_eq!(
                error.to_string(),
                GENERATEBLOCK_INVALID_OUTPUT,
                "for `{input}`"
            );
        }
    }

    // API-30
    #[test]
    fn generateblock_maps_test_block_validity_to_verify_error() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        *control.fail.lock() = Some(MiningControlError::Rejected(CompactString::from(
            "TestBlockValidity failed: bad-txns-inputs-missingorspent",
        )));
        let ctx = ctx_with_control(control);
        let error = generateblock(&ctx, &json!([REGTEST_ADDRESS, []]))
            .expect_err("TestBlockValidity must be Core -25");
        assert_eq!(error.code(), RpcError::CORE_VERIFY_ERROR);
        assert_eq!(
            error.to_string(),
            "TestBlockValidity failed: bad-txns-inputs-missingorspent"
        );
    }

    #[test]
    fn generateblock_rejects_garbage_output_like_core() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        let error = generateblock(&ctx, &json!(["not-an-address", []]))
            .err()
            .unwrap_or_else(|| panic!("garbage output must fail"));
        assert_eq!(error.code(), RpcError::CORE_NOT_FOUND);
        assert_eq!(error.to_string(), GENERATEBLOCK_INVALID_OUTPUT);
    }

    // API-31
    #[test]
    fn generateblock_rejects_multipath_before_ranged_like_core() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());
        let tpub = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
        let wrong_network = generateblock(
            &ctx_with_control_on_network(control, Network::Mainnet),
            &json!([format!("wpkh({tpub}/<0;1>/0)"), []]),
        )
        .err()
        .unwrap_or_else(|| panic!("wrong-network descriptor must fail"));
        assert_eq!(wrong_network.code(), RpcError::CORE_NOT_FOUND);
        assert_eq!(wrong_network.to_string(), GENERATEBLOCK_INVALID_OUTPUT);
        let multipath = generateblock(&ctx, &json!([format!("wpkh({tpub}/<0;1>/0)"), []]))
            .err()
            .unwrap_or_else(|| panic!("multipath descriptor must fail"));
        assert_eq!(multipath.code(), RpcError::CORE_INVALID_PARAMETER);
        assert_eq!(multipath.to_string(), GENERATEBLOCK_MULTIPATH);
        let both = generateblock(&ctx, &json!([format!("wpkh({tpub}/<0;1>/*)"), []]))
            .err()
            .unwrap_or_else(|| panic!("multipath+ranged descriptor must fail as multipath"));
        assert_eq!(both.code(), RpcError::CORE_INVALID_PARAMETER);
        assert_eq!(both.to_string(), GENERATEBLOCK_MULTIPATH);
        let ranged = generateblock(&ctx, &json!([format!("wpkh({tpub}/0/*)"), []]))
            .err()
            .unwrap_or_else(|| panic!("ranged descriptor must fail"));
        assert_eq!(ranged.code(), RpcError::CORE_INVALID_PARAMETER);
        assert_eq!(ranged.to_string(), GENERATEBLOCK_RANGED);
    }

    // API-31
    #[test]
    fn generateblock_rejects_hardened_xpub_like_core() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        let tpub = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
        let error = generateblock(&ctx, &json!([format!("wpkh({tpub}/0h/0)"), []]))
            .err()
            .unwrap_or_else(|| panic!("hardened xpub must fail Expand"));
        assert_eq!(error.code(), RpcError::CORE_NOT_FOUND);
        assert_eq!(error.to_string(), GENERATEBLOCK_NEEDS_PRIVATE_KEYS);
    }

    #[test]
    fn submitheader_maps_armed_control_failure() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        *control.fail.lock() = Some(MiningControlError::Rejected(CompactString::from(
            "bad-prevblk",
        )));
        let ctx = ctx_with_control(control);
        let header = consensus_bytes(&sample_block().header).to_lower_hex_string();
        let error = submitheader(&ctx, &json!([header.as_str()]))
            .expect_err("armed control failure must reject the header");
        assert_eq!(error.code(), RpcError::CORE_VERIFY_ERROR);
    }

    /// Core accepts named params on generatetoaddress
    /// (`RPCHelpMan` "nblocks", "address", "maxtries"; `src/rpc/mining.cpp`), and
    /// the framework's mining plumbing calls exclusively in that form
    /// (TestNode.generate passes nblocks=/address=/maxtries=). The named
    /// object binds to the same positional array the handler parses.
    #[test]
    fn generatetoaddress_binds_named_params_like_core() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control.clone());

        let named = generatetoaddress(&ctx, &json!({"nblocks": 2, "address": REGTEST_ADDRESS}))
            .unwrap_or_else(|err| panic!("named generatetoaddress failed: {err}"));
        let request = control
            .last_generate
            .lock()
            .take()
            .unwrap_or_else(|| panic!("the named call reached the mining coordinator"));
        assert_eq!(request.count, 2);
        let positional = generatetoaddress(&ctx, &json!([2, REGTEST_ADDRESS]))
            .unwrap_or_else(|err| panic!("positional generatetoaddress failed: {err}"));
        assert_eq!(named, positional);

        // Core's args prefix supplies leading positionals; named values may
        // arrive in any object order.
        generatetoaddress(&ctx, &json!({"args": [3, REGTEST_ADDRESS]}))
            .unwrap_or_else(|err| panic!("args-prefixed named call failed: {err}"));
        let request = control
            .last_generate
            .lock()
            .take()
            .unwrap_or_else(|| panic!("the args-prefixed call reached the mining coordinator"));
        assert_eq!(request.count, 3);
        generatetoaddress(
            &ctx,
            &json!({"nblocks": 1, "maxtries": 5, "address": REGTEST_ADDRESS}),
        )
        .unwrap_or_else(|err| panic!("out-of-order named call failed: {err}"));
        let request = control
            .last_generate
            .lock()
            .take()
            .unwrap_or_else(|| panic!("the out-of-order call reached the mining coordinator"));
        assert_eq!((request.count, request.max_tries), (1, 5));

        // Unknown names keep Core's -8 "Unknown named parameter", never a
        // silent ignore.
        let error = generatetoaddress(
            &ctx,
            &json!({"nblocks": 1, "address": REGTEST_ADDRESS, "maxtries": 1, "dummy": 1}),
        )
        .err()
        .unwrap_or_else(|| panic!("an unknown name must be refused"));
        assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER);
        assert_eq!(error.to_string(), "Unknown named parameter dummy");
    }

    /// Core takes `submitheader` with named `hexdata` (`RPCHelpMan` arg name,
    /// `src/rpc/mining.cpp`); the named object binds to the same positional
    /// array the handler parses.
    #[test]
    fn submitheader_binds_the_named_hexdata_argument() {
        let control = FakeMiningControl::with_template(sample_template(), sample_mining_info());
        let ctx = ctx_with_control(control);
        let header = consensus_bytes(&sample_block().header).to_lower_hex_string();

        let named = submitheader(&ctx, &json!({ "hexdata": header.as_str() }))
            .unwrap_or_else(|err| panic!("named submitheader failed: {err}"));
        let positional = submitheader(&ctx, &json!([header.as_str()]))
            .unwrap_or_else(|err| panic!("positional submitheader failed: {err}"));
        assert_eq!(named, positional);

        // Unknown names keep Core's -8 "Unknown named parameter".
        let error = submitheader(&ctx, &json!({"hex": header.as_str()}))
            .err()
            .unwrap_or_else(|| panic!("an unknown name must be refused"));
        assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER);
        assert_eq!(error.to_string(), "Unknown named parameter hex");
    }
}
