use alloc::sync::Arc;
use std::borrow::Cow;
use std::str::FromStr;

use bitcoin::hex::{DisplayHex as _, FromHex as _};
use bitcoin_rs_consensus::primitives::{
    Block, BlockHash, Hash256, Header, TxOut, Txid, consensus_bytes, deserialize,
};

#[cfg(test)]
use bitcoin_rs_consensus::primitives::{
    Amount, CompactTarget, LockTime, Script, Sequence, Witness,
};
use sonic_rs::{JsonValueTrait as _, Value, json};

use crate::context::{AppliedView, Context};
use crate::decimal::parse_ascii_decimal;
use crate::error::RpcError;
use crate::handlers::chain::getblockchaininfo;
use crate::handlers::mempool::{getmempoolinfo, getrawmempool};
use crate::handlers::tx::getrawtransaction;
use crate::render::{BlockChainContext, BlockTxVerbosity};
use crate::tx_render;
use bitcoin_rs_index::block_log::BlockRecord;

const DEFAULT_HEADER_COUNT: u32 = 5;
const MAX_HEADER_COUNT: u32 = 2_000;
const MAX_GETUTXOS_OUTPOINTS: u8 = 15;
pub(crate) const MAX_GETUTXOS_BODY_BYTES: usize = 2_048;
const MEMPOOL_HEIGHT: u32 = 0x7fff_ffff;

const MAX_REST_BLOCK_BODY_BYTES: usize = 4_000_000;

pub const REGISTRATIONS: [&str; 12] = [
    "/rest/tx/",
    "/rest/block/notxdetails/",
    "/rest/block/",
    "/rest/blockpart/",
    "/rest/chaininfo",
    "/rest/mempool/",
    "/rest/headers/",
    "/rest/getutxos",
    "/rest/deploymentinfo/",
    "/rest/deploymentinfo",
    "/rest/blockhashbyheight/",
    "/rest/spenttxouts/",
];

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

struct HeaderRecord {
    hash: Hash256,
    height: u32,
    header: Header,
}

#[must_use]
pub fn route(ctx: &Arc<Context>, path: &str, query: &str, enabled: bool) -> Response {
    if !enabled {
        return not_found();
    }
    if ctx.chain.consensus_quarantine.is_quarantined() {
        return consensus_quarantine_refusal();
    }
    if let Some(suffix) = path.strip_prefix("/rest/tx/") {
        return route_tx(ctx, suffix);
    }
    if let Some(suffix) = path.strip_prefix("/rest/block/notxdetails/") {
        return route_block(ctx, suffix, BlockTxVerbosity::Ids);
    }
    if let Some(suffix) = path.strip_prefix("/rest/blockpart/") {
        return route_block_part(ctx, suffix, query);
    }
    if let Some(suffix) = path.strip_prefix("/rest/block/") {
        return route_block(ctx, suffix, BlockTxVerbosity::Full);
    }
    if chaininfo_suffix(path).is_some() {
        return route_chaininfo(ctx, path);
    }
    if let Some(suffix) = path.strip_prefix("/rest/mempool/") {
        return route_mempool(ctx, suffix, query);
    }
    if let Some(suffix) = path.strip_prefix("/rest/headers/") {
        return route_headers(ctx, suffix, query);
    }
    if let Some(suffix) = getutxos_suffix(path) {
        return route_getutxos(ctx, suffix, &[]);
    }
    if let Some(suffix) = deploymentinfo_suffix(path) {
        return route_deploymentinfo(ctx, suffix);
    }
    if let Some(suffix) = path.strip_prefix("/rest/blockhashbyheight/") {
        return route_blockhash_by_height(ctx, suffix);
    }
    if let Some(suffix) = path.strip_prefix("/rest/spenttxouts/") {
        return route_spent_txouts(ctx, suffix);
    }
    not_found()
}

pub(crate) fn getutxos_suffix(path: &str) -> Option<&str> {
    path.strip_prefix("/rest/getutxos")
        .filter(|suffix| suffix.is_empty() || suffix.starts_with(['/', '.']))
}

pub(crate) fn chaininfo_suffix(path: &str) -> Option<&str> {
    path.strip_prefix("/rest/chaininfo")
        .filter(|suffix| suffix.is_empty() || suffix.starts_with('.'))
}

pub(crate) fn deploymentinfo_suffix(path: &str) -> Option<&str> {
    path.strip_prefix("/rest/deploymentinfo")
        .filter(|suffix| suffix.is_empty() || suffix.starts_with(['/', '.']))
}

#[must_use]
pub fn route_post(ctx: &Arc<Context>, path: &str, body: &[u8], enabled: bool) -> Response {
    if !enabled {
        return not_found();
    }
    if ctx.chain.consensus_quarantine.is_quarantined() {
        return consensus_quarantine_refusal();
    }
    let Some(suffix) = getutxos_suffix(path) else {
        return not_found();
    };
    if body.len() > MAX_GETUTXOS_BODY_BYTES {
        return getutxos_body_too_large();
    }
    route_getutxos(ctx, suffix, body)
}

pub(crate) fn getutxos_body_too_large() -> Response {
    bad_request(format!(
        "getutxos request body exceeds {MAX_GETUTXOS_BODY_BYTES} bytes"
    ))
}

fn route_tx(ctx: &Arc<Context>, suffix: &str) -> Response {
    let (hash_text, format) = split_format(suffix);
    let Ok(txid) = Txid::from_str(hash_text) else {
        return bad_request(format!("Invalid hash: {hash_text}"));
    };
    let Some(format) = format else {
        return format_not_found(available_formats());
    };
    let txid_text = txid.to_string();
    match format {
        "json" => match getrawtransaction(ctx, &json!([txid_text, true])) {
            Ok(value) => text_response("application/json", sonic_bytes(&value)),
            Err(RpcError::NotFound(_)) => not_found_with(format!("{txid_text} not found")),
            Err(error) => json_response(Err(error)),
        },
        "hex" | "bin" => match getrawtransaction(ctx, &json!([txid_text, false])) {
            Ok(value) => {
                let hex = value.as_str().unwrap_or_default();
                if format == "hex" {
                    text_response("text/plain", format!("{hex}\n").into_bytes())
                } else {
                    let bytes = Vec::<u8>::from_hex(hex).unwrap_or_default();
                    binary_response("application/octet-stream", &bytes)
                }
            }
            Err(RpcError::NotFound(_)) => not_found_with(format!("{txid_text} not found")),
            Err(error) => json_response(Err(error)),
        },
        _ => format_not_found(available_formats()),
    }
}

fn route_block(ctx: &Arc<Context>, suffix: &str, verbosity: BlockTxVerbosity) -> Response {
    let (hash_text, format) = split_format(suffix);
    let Ok(hash) = Hash256::from_str(hash_text) else {
        return bad_request(format!("Invalid hash: {hash_text}"));
    };
    let Some(format) = format else {
        return format_not_found(available_formats());
    };
    let Some(record) = ctx.chain.block_by_hash(hash) else {
        return not_found_with(format!("{hash_text} not found"));
    };
    let Some(_render) = ctx.try_acquire_block_render() else {
        return service_unavailable("too many concurrent full-block REST requests");
    };
    let body = match bounded_block_body(ctx, &record) {
        Ok(body) => body,
        Err(response) => return response,
    };
    match format {
        "bin" => binary_response("application/octet-stream", &body),
        "hex" => text_response(
            "text/plain",
            format!("{}\n", body.to_lower_hex_string()).into_bytes(),
        ),
        "json" => {
            let block = match deserialize::<Block>(&body) {
                Ok(block) => block,
                Err(_) => return internal_error("stored block bytes failed decode"),
            };
            let view = ctx.chain.applied_view();
            let context = build_chain_context(ctx, &view, &record, &block.header);
            let value =
                crate::render::block_json(&block, &context, verbosity, ctx.chain.chain_network);
            text_response("application/json", sonic_bytes(&value))
        }
        _ => format_not_found(available_formats()),
    }
}

fn route_block_part(ctx: &Arc<Context>, suffix: &str, query: &str) -> Response {
    let (hash_text, format) = split_format(suffix);
    let Ok(hash) = Hash256::from_str(hash_text) else {
        return bad_request(format!("Invalid hash: {hash_text}"));
    };
    let Some(format) = format else {
        return format_not_found(available_formats());
    };
    let (start, end) = match parse_block_part_bounds(query) {
        Ok(range) => range,
        Err(response) => return response,
    };
    let Some(record) = ctx.chain.block_by_hash(hash) else {
        return not_found_with(format!("{hash_text} not found"));
    };
    let Some(_render) = ctx.try_acquire_block_render() else {
        return service_unavailable("too many concurrent full-block REST requests");
    };
    let body = match bounded_block_body(ctx, &record) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if end > body.len() {
        return bad_request("Offset or size is out of range");
    }
    let part = &body[start..end];
    match format {
        "bin" => binary_response("application/octet-stream", part),
        "hex" => text_response(
            "text/plain",
            format!("{}\n", part.to_lower_hex_string()).into_bytes(),
        ),
        _ => bad_request("JSON output is not supported for this request type"),
    }
}

fn parse_block_part_bounds(query: &str) -> Result<(usize, usize), Response> {
    let parse_value = |key: &str| -> Result<usize, Response> {
        let Some(value) = decoded_query_value(query, key) else {
            return Err(bad_request(
                "Missing or invalid \"offset\" or \"size\" parameter",
            ));
        };
        let Some(parsed) = parse_ascii_decimal::<u64>(&value) else {
            return Err(bad_request(
                "Missing or invalid \"offset\" or \"size\" parameter",
            ));
        };
        usize::try_from(parsed)
            .map_err(|_| bad_request("Missing or invalid \"offset\" or \"size\" parameter"))
    };
    let offset = parse_value("offset")?;
    let size = parse_value("size")?;
    if size == 0 {
        return Err(bad_request("Offset or size is out of range"));
    }
    let Some(end) = offset.checked_add(size) else {
        return Err(bad_request("Offset or size is out of range"));
    };
    Ok((offset, end))
}

fn decoded_query_value<'a>(query: &'a str, key: &str) -> Option<Cow<'a, str>> {
    for pair in query.split('&') {
        if let Some((k, value)) = pair.split_once('=') {
            let decoded_key = percent_decode_once(k);
            if &*decoded_key == key {
                return Some(percent_decode_once(value));
            }
        }
    }
    None
}

fn percent_decode_once(value: &str) -> Cow<'_, str> {
    if !value.as_bytes().contains(&b'%') {
        return Cow::Borrowed(value);
    }
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if let (Some(high), Some(low)) = (
                bytes.get(index + 1).copied().and_then(hex_value),
                bytes.get(index + 2).copied().and_then(hex_value),
            ) {
                decoded.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    match String::from_utf8(decoded) {
        Ok(text) => Cow::Owned(text),
        Err(_) => Cow::Borrowed(value),
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn bounded_block_body(ctx: &Context, record: &BlockRecord) -> Result<Vec<u8>, Response> {
    if record.body_size > MAX_REST_BLOCK_BODY_BYTES {
        return Err(internal_error(
            "stored block exceeds the REST response limit",
        ));
    }
    let body = match ctx.chain.block_body_bytes(record) {
        Ok(Some(body)) => body,
        Ok(None) => {
            return Err(not_found_with(format!(
                "{} not available (pruned data)",
                record.hash
            )));
        }
        Err(error) => {
            log::error!("stored block body read failed for {}: {error}", record.hash);
            return Err(internal_error("stored block body could not be read"));
        }
    };
    if body.len() > MAX_REST_BLOCK_BODY_BYTES {
        return Err(internal_error(
            "stored block exceeds the REST response limit",
        ));
    }
    Ok(body)
}

fn route_chaininfo(ctx: &Arc<Context>, path: &str) -> Response {
    let (_, format) = split_format(path);
    if format != Some("json") {
        return format_not_found("json");
    }
    json_response(getblockchaininfo(ctx, &json!([])))
}

fn route_mempool(ctx: &Arc<Context>, suffix: &str, query: &str) -> Response {
    let (kind, format) = split_format(suffix);
    if kind != "info" && kind != "contents" {
        return bad_request("Invalid URI format. Expected /rest/mempool/<info|contents>.json");
    }
    if format != Some("json") {
        return format_not_found("json");
    }
    match kind {
        "info" => json_response(getmempoolinfo(ctx, &json!([]))),
        "contents" => {
            let verbose = match query_param(query, "verbose") {
                Some(raw) => match raw {
                    "true" => true,
                    "false" => false,
                    _ => {
                        return bad_request(
                            "The \"verbose\" query parameter must be either \"true\" or \"false\".",
                        );
                    }
                },
                None => true,
            };
            let include_sequence = match query_param(query, "mempool_sequence") {
                Some(raw) if raw != "true" && raw != "false" => {
                    return bad_request(
                        "The \"mempool_sequence\" query parameter must be either \"true\" or \"false\".",
                    );
                }
                Some("true") if verbose => {
                    return bad_request(
                        "Verbose results cannot contain mempool sequence values. (hint: set \"verbose=false\")",
                    );
                }
                Some("true") => true,
                _ => false,
            };
            json_response(getrawmempool(ctx, &json!([verbose, include_sequence])))
        }
        _ => unreachable!("mempool resource validated before rendering"),
    }
}

fn route_headers(ctx: &Arc<Context>, suffix: &str, query: &str) -> Response {
    let (hash_text, format) = split_format(suffix);
    let (path_count, hash_text) = match hash_text.split_once('/') {
        Some((count_text, hash_text)) => (Some(count_text), hash_text),
        None => (None, hash_text),
    };
    let count_result = match path_count {
        Some(count_text) => validate_header_count(count_text),
        None => parse_count(query),
    };
    let count = match count_result {
        Ok(count) => count,
        Err(response) => return response,
    };
    let Ok(hash) = Hash256::from_str(hash_text) else {
        return bad_request(format!("Invalid hash: {hash_text}"));
    };
    let Some(format) = format else {
        return not_found_with("output format not found");
    };
    let view = ctx.chain.applied_view();
    release_applied_capture();
    let records = header_records(ctx, &view, hash, count);
    match format {
        "json" => {
            let values = records
                .iter()
                .map(|record| {
                    crate::render::header_json(
                        &record.header,
                        &header_chain_context(ctx, &view, record),
                    )
                })
                .collect::<Vec<_>>();
            text_response("application/json", sonic_bytes(&Value::from(values)))
        }
        "hex" => {
            let body = records
                .iter()
                .map(|record| consensus_bytes(&record.header).to_lower_hex_string())
                .collect::<String>();
            text_response("text/plain", body.into_bytes())
        }
        "bin" => binary_response(
            "application/octet-stream",
            &records.iter().fold(Vec::new(), |mut body, record| {
                body.extend(consensus_bytes(&record.header));
                body
            }),
        ),
        _ => bad_request(format!("Invalid hash: {hash_text}")),
    }
}

#[cfg(test)]
std::thread_local! {
    static AFTER_APPLIED_CAPTURE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

fn release_applied_capture() {
    #[cfg(test)]
    AFTER_APPLIED_CAPTURE.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(test)]
fn arm_capture_hook(hook: impl FnOnce() + 'static) {
    AFTER_APPLIED_CAPTURE.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

fn route_getutxos(ctx: &Arc<Context>, suffix: &str, body: &[u8]) -> Response {
    let (path, format) = split_format(suffix);
    let request = if body.is_empty() {
        parse_getutxos_outpoints(path)
    } else if !path.is_empty() {
        Err(bad_request(
            "Combination of URI scheme inputs and raw post data is not allowed",
        ))
    } else {
        parse_getutxos_body(format, body)
    };
    let (check_mempool, outpoints) = match request {
        Ok(request) => request,
        Err(response) => return response,
    };
    let Some(format) = format else {
        return format_not_found(available_formats());
    };
    let entry_generation = if check_mempool {
        match ctx.mempool.gateway.stable_generation() {
            Some(generation) => Some(generation),
            None => return service_unavailable("chain generation is odd; retry"),
        }
    } else {
        None
    };
    let transition = (!check_mempool).then(|| ctx.chain.chain_transition.lock());
    let pool = check_mempool.then(|| ctx.mempool.gateway.read());
    let view = ctx.chain.applied_view();
    release_applied_capture();

    let mut outs = Vec::with_capacity(outpoints.len());
    let mut hits = Vec::with_capacity(outpoints.len());
    for (txid, vout) in &outpoints {
        let outpoint = bitcoin_rs_consensus::primitives::OutPoint::new(*txid, *vout);
        let mempool_spent = pool
            .as_ref()
            .is_some_and(|pool| pool.is_outpoint_spent(&outpoint));
        let coin = if mempool_spent {
            None
        } else if let Some(entry) = pool.as_ref().and_then(|pool| pool.entry_by_txid(txid)) {
            usize::try_from(*vout)
                .ok()
                .and_then(|index| entry.tx.outputs.get(index))
                .map(|output| (MEMPOOL_HEIGHT, output.clone()))
        } else {
            match ctx.chain.utxo.get_entry(&outpoint) {
                Ok(entry) => entry.map(|entry| (entry.height, entry.txout)),
                Err(error) => return internal_error(format!("coin read failed: {error}")),
            }
        };
        hits.push(coin.is_some());
        if let Some(coin) = coin {
            outs.push(coin);
        }
    }
    drop(pool);
    drop(transition);
    if entry_generation.is_some_and(|entry| ctx.mempool.gateway.stable_generation() != Some(entry))
    {
        return service_unavailable("chain generation is odd; retry");
    }
    getutxos_response(ctx.chain.chain_network, &view, format, &hits, &outs)
}

fn getutxos_response(
    network: bitcoin_rs_consensus::primitives::Network,
    view: &AppliedView,
    format: &str,
    hits: &[bool],
    outs: &[(u32, TxOut)],
) -> Response {
    let active_height = view.height();
    let active_hash = view.hash(network);
    let mut bitmap = vec![0_u8; hits.len().div_ceil(8)];
    for (index, hit) in hits.iter().enumerate() {
        if *hit {
            bitmap[index / 8] |= 1 << (index % 8);
        }
    }

    let bitmap_text = hits
        .iter()
        .map(|hit| if *hit { '1' } else { '0' })
        .collect::<String>();

    match format {
        "json" => {
            let utxos = outs
                .iter()
                .map(|(height, txout)| {
                    json!({
                        "height": height,
                        "value": tx_render::btc_amount_json(txout.value.to_sat()),
                        "scriptPubKey": tx_render::script_pub_key_json(&txout.script_pubkey, network)
                    })
                })
                .collect::<Vec<_>>();
            text_response(
                "application/json",
                sonic_bytes(&json!({
                    "chainHeight": active_height,
                    "chaintipHash": active_hash.to_string_be(),
                    "bitmap": bitmap_text,
                    "utxos": utxos
                })),
            )
        }
        "hex" => text_response(
            "text/plain",
            format!(
                "{}\n",
                serialize_getutxos_bin(active_height, active_hash, &bitmap, outs)
                    .to_lower_hex_string()
            )
            .into_bytes(),
        ),
        "bin" => binary_response(
            "application/octet-stream",
            &serialize_getutxos_bin(active_height, active_hash, &bitmap, outs),
        ),
        _ => format_not_found(available_formats()),
    }
}

fn route_deploymentinfo(ctx: &Arc<Context>, suffix: &str) -> Response {
    let (hash_text, format) = split_format(suffix);
    if format != Some("json") {
        return format_not_found("json");
    }
    let hash = if hash_text.is_empty() {
        let view = ctx.chain.applied_view();
        release_applied_capture();
        view.hash(ctx.chain.chain_network)
    } else {
        let hash_text = hash_text.strip_prefix('/').unwrap_or(hash_text);
        let Ok(hash) = Hash256::from_str(hash_text) else {
            return bad_request(format!("Invalid hash: {hash_text}"));
        };
        hash
    };
    match crate::handlers::deployment::at_hash(ctx, hash) {
        Ok(object) => text_response("application/json", sonic_bytes(&object)),
        Err(RpcError::InvalidAddressOrKey(_)) => bad_request("Block not found"),
        Err(error) => service_unavailable(error.to_string()),
    }
}

fn route_blockhash_by_height(ctx: &Arc<Context>, suffix: &str) -> Response {
    let (height_text, format) = split_format(suffix);
    let Some(height) = parse_ascii_decimal::<u32>(height_text) else {
        return bad_request(format!("Invalid height: {height_text}"));
    };
    let Some(format) = format else {
        return format_not_found(available_formats());
    };
    let Some(hash) = ctx.chain.block_hash_at_height(height) else {
        return not_found_with("Block height out of range");
    };
    match format {
        "bin" => binary_response("application/octet-stream", hash.to_le_bytes().as_slice()),
        "hex" => text_response(
            "text/plain",
            format!("{}\n", hash.to_string_be()).into_bytes(),
        ),
        "json" => text_response(
            "application/json",
            sonic_bytes(&json!({"blockhash": hash.to_string_be()})),
        ),
        _ => format_not_found(available_formats()),
    }
}

fn route_spent_txouts(ctx: &Context, suffix: &str) -> Response {
    use bitcoin_rs_storage::utxo::contract::{
        BlockSpendsError as E, BoundedReadError, HistoryUnavailable,
    };
    let (hash_text, format) = split_format(suffix);
    if hash_text.contains('/') {
        return bad_request("Invalid URI format. Expected /rest/spenttxouts/<hash>.<ext>");
    }
    let Ok(hash) = Hash256::from_str(hash_text) else {
        return bad_request(format!("Invalid hash: {hash_text}"));
    };
    let format = format.unwrap_or("");
    let Some(_render) = ctx.try_acquire_block_render() else {
        return service_unavailable("too many concurrent full-block reads; retry");
    };
    let view = ctx.chain.applied_view();
    let rows = if hash == ctx.chain.chain_network.genesis_block_hash() {
        vec![Vec::new()]
    } else {
        let Some(source) = &ctx.chain.block_undo_source else {
            return if ctx.chain.height_for_hash(hash).is_some() {
                not_found_with(format!("{hash_text} undo not available"))
            } else {
                not_found_with(format!("{hash_text} not found"))
            };
        };
        match source.block_spends(hash, view.hash(ctx.chain.chain_network)) {
            Ok(result) => match result.spent {
                Ok(spent) => spent,
                Err(
                    reason @ (HistoryUnavailable::Reserved { .. } | HistoryUnavailable::Shutdown),
                ) => return service_unavailable(reason.to_string()),
                Err(HistoryUnavailable::Missing | HistoryUnavailable::Pruned { .. }) => {
                    return not_found_with(format!("{hash_text} undo not available"));
                }
            },
            Err(E::UnknownBlock) => return not_found_with(format!("{hash_text} not found")),
            Err(
                error @ (E::Retry
                | E::Closed
                | E::ResourceLimit
                | E::BodyRead(_)
                | E::BoundedRead(
                    BoundedReadError::Unsupported | BoundedReadError::Limit { .. },
                )
                | E::History(
                    HistoryUnavailable::Reserved { .. }
                    | HistoryUnavailable::Missing
                    | HistoryUnavailable::Shutdown,
                )),
            ) => {
                return service_unavailable(error.to_string());
            }
            Err(_) => return not_found_with(format!("{hash_text} undo not available")),
        }
    };
    match format {
        "json" => {
            let rows = rows.iter().map(|coins| coins.iter().map(|coin| json!({
                "value": tx_render::btc_amount_json(coin.txout.value.to_sat()),
                "scriptPubKey": tx_render::script_pub_key_json(&coin.txout.script_pubkey, ctx.chain.chain_network)
            })).collect::<Vec<_>>()).collect::<Vec<_>>();
            let mut body = sonic_bytes(&json!(rows));
            body.push(b'\n');
            text_response("application/json", body)
        }
        "hex" | "bin" => {
            let mut bytes = Vec::new();
            append_compact_size(&mut bytes, rows.len());
            for coins in rows {
                append_compact_size(&mut bytes, coins.len());
                for coin in coins {
                    bytes.extend_from_slice(&consensus_bytes(&coin.txout));
                }
            }
            if format == "hex" {
                text_response(
                    "text/plain",
                    format!("{}\n", bytes.to_lower_hex_string()).into_bytes(),
                )
            } else {
                binary_response("application/octet-stream", &bytes)
            }
        }
        _ => format_not_found(available_formats()),
    }
}

fn header_records(
    ctx: &Context,
    view: &AppliedView,
    hash: Hash256,
    count: u32,
) -> Vec<HeaderRecord> {
    let tree = ctx.chain.block_tree.read();
    if let Some(start_id) = tree.lookup(hash)
        && let Ok(start_node) = tree.node(start_id)
    {
        let start = HeaderRecord {
            hash: start_node.hash,
            height: start_node.height,
            header: start_node.header,
        };
        let Some(tip) = view.tip() else {
            return Vec::new();
        };
        let Ok(tip_node) = tree.node(tip.tip_id) else {
            return Vec::new();
        };
        if tip_node.hash != tip.hash || tip_node.height != tip.height {
            return Vec::new();
        }
        let Some(active_start) = tree.node_at_height_from(tip.tip_id, start.height) else {
            return Vec::new();
        };
        if active_start != start_id {
            return Vec::new();
        }
        let last_height = start
            .height
            .saturating_add(count.saturating_sub(1))
            .min(tip_node.height);
        let Some(last_id) = tree.node_at_height_from(tip.tip_id, last_height) else {
            return Vec::new();
        };
        let mut records = Vec::with_capacity(usize::try_from(count).unwrap_or(usize::MAX));
        let mut cursor = last_id;
        while let Ok(node) = tree.node(cursor) {
            records.push(HeaderRecord {
                hash: node.hash,
                height: node.height,
                header: node.header,
            });
            if cursor == start_id {
                break;
            }
            let Some(parent) = node.parent else {
                break;
            };
            cursor = parent;
        }
        records.reverse();
        return truncate_at_linkage_break(records);
    }

    Vec::new()
}

fn truncate_at_linkage_break(mut records: Vec<HeaderRecord>) -> Vec<HeaderRecord> {
    let Some(break_index) = records
        .windows(2)
        .position(|pair| pair[1].header.prev_blockhash != BlockHash::from(pair[0].hash))
    else {
        return records;
    };
    records.truncate(break_index + 1);
    records
}

fn parse_count(query: &str) -> Result<u32, Response> {
    if query.is_empty() {
        return Ok(DEFAULT_HEADER_COUNT);
    }
    let mut count = None;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let decoded_key = percent_decode_once(key);
        let decoded_value = percent_decode_once(value);
        if &*decoded_key == "count" {
            count = Some(decoded_value);
        }
    }
    let Some(value) = count else {
        return Ok(DEFAULT_HEADER_COUNT);
    };
    validate_header_count(&value)
}

fn validate_header_count(value: &str) -> Result<u32, Response> {
    let Some(parsed) = parse_ascii_decimal::<u64>(value) else {
        return Err(invalid_count(value));
    };
    if !(1..=u64::from(MAX_HEADER_COUNT)).contains(&parsed) {
        return Err(invalid_count(value));
    }
    Ok(u32::try_from(parsed).unwrap_or(MAX_HEADER_COUNT))
}

fn invalid_count(value: &str) -> Response {
    bad_request(format!(
        "Header count is invalid or out of acceptable range (1-2000): {value}"
    ))
}

fn parse_getutxos_body(
    format: Option<&str>,
    body: &[u8],
) -> Result<(bool, Vec<(Txid, u32)>), Response> {
    use bitcoin::consensus::Decodable as _;
    use bitcoin::hashes::Hash as _;

    let decoded;
    let bytes = match format {
        Some("bin") => body,
        Some("hex") => {
            let text = core::str::from_utf8(body).map_err(|_| bad_request("Parse error"))?;
            let mut bytes = Vec::with_capacity(body.len() / 2);
            for part in text.split_ascii_whitespace() {
                bytes.extend(Vec::<u8>::from_hex(part).map_err(|_| bad_request("Parse error"))?);
            }
            decoded = bytes;
            decoded.as_slice()
        }
        Some("json") => return Err(bad_request("JSON request bodies are not supported")),
        _ => return Err(format_not_found(available_formats())),
    };
    let Some((&flag, mut remaining)) = bytes.split_first() else {
        return Err(bad_request("Parse error"));
    };
    let count = bitcoin::VarInt::consensus_decode(&mut remaining)
        .map_err(|_| bad_request("Parse error"))?
        .0;
    if count > u64::from(MAX_GETUTXOS_OUTPOINTS) {
        return Err(bad_request(format!(
            "Error: max outpoints exceeded (max: {MAX_GETUTXOS_OUTPOINTS}, tried: {count})"
        )));
    }
    let mut points = Vec::new();
    for _ in 0..count {
        let point = bitcoin::OutPoint::consensus_decode(&mut remaining)
            .map_err(|_| bad_request("Parse error"))?;
        points.push((
            Txid::from(Hash256::from_le_bytes(point.txid.as_byte_array())),
            point.vout,
        ));
    }
    if !remaining.is_empty() {
        return Err(bad_request("Parse error"));
    }
    Ok((flag != 0, points))
}

fn parse_getutxos_outpoints(path: &str) -> Result<(bool, Vec<(Txid, u32)>), Response> {
    let path = path.strip_prefix('/').unwrap_or(path);
    let mut segments = path.split('/').filter(|segment| !segment.is_empty());
    let check_mempool = segments.clone().next() == Some("checkmempool");
    if check_mempool {
        let _ = segments.next();
    }

    let mut outpoints = Vec::new();
    for segment in segments {
        let Some((txid_text, vout_text)) = segment.split_once('-') else {
            return Err(bad_request("Parse error"));
        };
        let Ok(txid) = Txid::from_str(txid_text) else {
            return Err(bad_request("Parse error"));
        };
        let Some(vout) = parse_ascii_decimal::<u32>(vout_text) else {
            return Err(bad_request("Parse error"));
        };
        outpoints.push((txid, vout));
    }
    if outpoints.is_empty() {
        return Err(bad_request("Error: empty request"));
    }
    if outpoints.len() > usize::from(MAX_GETUTXOS_OUTPOINTS) {
        return Err(bad_request(format!(
            "Error: max outpoints exceeded (max: {MAX_GETUTXOS_OUTPOINTS}, tried: {})",
            outpoints.len()
        )));
    }
    Ok((check_mempool, outpoints))
}

fn serialize_getutxos_bin(
    active_height: u32,
    active_hash: Hash256,
    bitmap: &[u8],
    outs: &[(u32, TxOut)],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&active_height.to_le_bytes());
    body.extend_from_slice(&active_hash.to_le_bytes());
    append_compact_size(&mut body, bitmap.len());
    body.extend_from_slice(bitmap);
    append_compact_size(&mut body, outs.len());
    for (height, txout) in outs {
        body.extend_from_slice(&0_u32.to_le_bytes());
        body.extend_from_slice(&height.to_le_bytes());
        body.extend_from_slice(&consensus_bytes(txout));
    }
    body
}

fn append_compact_size(body: &mut Vec<u8>, len: usize) {
    let Ok(value) = u64::try_from(len) else {
        panic!("compact-size length exceeds u64");
    };
    body.extend_from_slice(bitcoin_rs_consensus::primitives::varint::encode(value).as_slice());
}

fn build_chain_context(
    ctx: &Context,
    view: &AppliedView,
    record: &BlockRecord,
    header: &Header,
) -> BlockChainContext {
    let on_active =
        ctx.chain.active_hash_in_view(view, record.height) == Some(Hash256::from(record.hash));
    let n_tx = u32::try_from(record.tx_count).unwrap_or(u32::MAX);
    BlockChainContext {
        height: record.height,
        confirmations: crate::render::confirmations(view.height(), record.height, on_active),
        mediantime: ctx
            .chain
            .median_time_past_for_hash(Hash256::from(record.hash))
            .unwrap_or(0),
        difficulty: ctx.chain.difficulty_for_bits(header.bits),
        chainwork_hex: ctx
            .chain
            .chain_work_hex_for_hash(Hash256::from(record.hash))
            .unwrap_or_else(|| "00".to_owned()),
        n_tx,
        next_block_hash: if on_active {
            record
                .height
                .checked_add(1)
                .and_then(|next| ctx.chain.active_hash_in_view(view, next))
                .map(BlockHash::from)
        } else {
            None
        },
    }
}

fn header_chain_context(
    ctx: &Context,
    view: &AppliedView,
    record: &HeaderRecord,
) -> BlockChainContext {
    let real = ctx
        .chain
        .block_by_hash(record.hash)
        .unwrap_or_else(|| BlockRecord {
            hash: BlockHash::from(record.hash),
            height: record.height,
            body_size: 0,
            header: None,
            tx_count: 0,
            time: record.header.time,
        });
    build_chain_context(ctx, view, &real, &record.header)
}

fn split_format(suffix: &str) -> (&str, Option<&'static str>) {
    match suffix.rsplit_once('.') {
        Some((base, "json")) => (base, Some("json")),
        Some((base, "hex")) => (base, Some("hex")),
        Some((base, "bin")) => (base, Some("bin")),
        _ => (suffix, None),
    }
}

fn available_formats() -> &'static str {
    ".bin, .hex, .json"
}

fn format_not_found(available: &str) -> Response {
    not_found_with(format!("output format not found (available: {available})"))
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, value)) = pair.split_once('=') {
            if k == key {
                return Some(value);
            }
        }
    }
    None
}

fn sonic_bytes(value: &Value) -> Vec<u8> {
    sonic_rs::to_string(value)
        .unwrap_or_else(|_| "null".to_owned())
        .into_bytes()
}

pub(crate) fn json_ok<T: serde::Serialize>(value: T) -> Response {
    match sonic_rs::to_string(&value) {
        Ok(body) => text_response("application/json", body.into_bytes()),
        Err(_) => internal_error("failed to serialize response"),
    }
}

fn json_response(result: Result<Value, RpcError>) -> Response {
    match result {
        Ok(value) => text_response("application/json", sonic_bytes(&value)),
        Err(error) => match error {
            RpcError::InvalidParams(message) => bad_request(message),
            RpcError::NotFound(message) => not_found_with(message),
            _ => Response {
                status: 500,
                reason: "Internal Server Error",
                content_type: "text/plain",
                body: error.to_string().into_bytes(),
            },
        },
    }
}

pub(crate) fn text_response(content_type: &'static str, body: Vec<u8>) -> Response {
    Response {
        status: 200,
        reason: "OK",
        content_type,
        body,
    }
}

fn binary_response(content_type: &'static str, body: &[u8]) -> Response {
    text_response(content_type, body.to_vec())
}

pub(crate) fn consensus_quarantine_refusal() -> Response {
    Response {
        status: 503,
        reason: "Service Unavailable",
        content_type: "application/json",
        body: br#"{"error":"consensus-quarantine","message":"this node is in consensus quarantine; chain-dependent data is withheld until an operator clears it"}"#.to_vec(),
    }
}

pub(crate) fn service_unavailable(message: impl Into<String>) -> Response {
    Response {
        status: 503,
        reason: "Service Unavailable",
        content_type: "text/plain",
        body: message.into().into_bytes(),
    }
}

pub(crate) fn internal_error(message: impl Into<String>) -> Response {
    Response {
        status: 500,
        reason: "Internal Server Error",
        content_type: "text/plain",
        body: message.into().into_bytes(),
    }
}

pub(crate) fn bad_request(message: impl Into<String>) -> Response {
    Response {
        status: 400,
        reason: "Bad Request",
        content_type: "text/plain",
        body: message.into().into_bytes(),
    }
}

pub(crate) fn not_found() -> Response {
    not_found_with("not found")
}

fn not_found_with(message: impl Into<String>) -> Response {
    Response {
        status: 404,
        reason: "Not Found",
        content_type: "text/plain",
        body: message.into().into_bytes(),
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use super::*;
    use bitcoin_rs_chain::chain::{NodeStatus, TipSnapshot};
    use bitcoin_rs_consensus::primitives::{OutPoint, Tx, TxIn};
    use bitcoin_rs_index::block_log::BlockRecord;
    use bitcoin_rs_mempool::MempoolEntry;
    use sonic_rs::{JsonContainerTrait as _, JsonValueTrait};

    fn publish_active_chain(ctx: &Context, headers: &[Header]) -> Vec<Hash256> {
        let (tip_id, hashes) = {
            let mut tree = ctx.chain.block_tree.write();
            let mut parent = None;
            let mut ids = Vec::with_capacity(headers.len());
            let mut hashes = Vec::with_capacity(headers.len());
            for header in headers {
                let id = tree
                    .insert_node(parent, *header, NodeStatus::Active)
                    .expect("active header");
                hashes.push(Hash256::from_le_bytes(header.compute_hash().as_bytes()));
                ids.push(id);
                parent = Some(id);
            }
            let tip_id = *ids.last().expect("active tip");
            (tip_id, hashes)
        };
        let tree = ctx.chain.block_tree.read();
        let tip_node = tree.node(tip_id).expect("tip node");
        let tip = TipSnapshot {
            tip_id,
            height: tip_node.height,
            chainwork: tip_node.chainwork,
            hash: tip_node.hash,
            chain_tx_count: tip_node.chain_tx_count,
        };
        drop(tree);
        ctx.chain.applied_tip.store(Some(Arc::new(tip.clone())));
        ctx.chain.chain_tip.store(Some(Arc::new(tip)));
        hashes
    }

    // API-03, API-39
    #[test]
    fn consensus_quarantine_withholds_every_rest_read_and_keeps_a_disabled_gateway_absent() {
        fn is_refusal(response: &Response) -> bool {
            response.status == 503
                && sonic_rs::from_slice::<sonic_rs::Value>(&response.body)
                    .ok()
                    .and_then(|body| {
                        body.get("error")
                            .and_then(|error| error.as_str().map(str::to_owned))
                    })
                    .as_deref()
                    == Some("consensus-quarantine")
        }
        let owner = bitcoin_rs_chain::quarantine::ConsensusQuarantine::detached(
            bitcoin_rs_consensus::primitives::Network::Regtest,
        );
        let mut ctx = Context::new();
        ctx.chain.consensus_quarantine = owner.reader();
        let ctx = Arc::new(ctx);
        let reads = |ctx: &Arc<Context>| {
            [
                route(ctx, "/rest/chaininfo.json", "", true),
                route(ctx, "/rest/mempool/info.json", "", true),
                route(ctx, "/rest/blockhashbyheight/0.json", "", true),
                route(
                    ctx,
                    "/rest/getutxos/checkmempool/0000000000000000000000000000000000000000000000000000000000000000-0.json",
                    "",
                    true,
                ),
                route_post(ctx, "/rest/getutxos.json", &[0, 0], true),
            ]
        };
        assert!(reads(&ctx).iter().all(|response| !is_refusal(response)));

        owner
            .set(
                bitcoin_rs_storage::recovery_evidence::ConsensusQuarantineEvidence {
                    source: "operator".to_owned(),
                    reason: "suspected split".to_owned(),
                    block_hash: None,
                    block_height: None,
                    detail: String::new(),
                },
                1,
            )
            .expect("set");
        for response in reads(&ctx) {
            assert!(is_refusal(&response), "status {}", response.status);
        }
        assert_eq!(route(&ctx, "/rest/chaininfo.json", "", false).status, 404);

        owner.clear("verified").expect("clear");
        assert!(!is_refusal(&route(&ctx, "/rest/chaininfo.json", "", true)));
    }

    struct PanicBlockSource;

    impl bitcoin_rs_storage::block_body::BlockBodySource for PanicBlockSource {
        fn block_body(
            &self,
            _height: u32,
            _hash: BlockHash,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::block_body::BlockBodyReadError> {
            panic!("exhausted render budget must not load a block body");
        }
    }

    #[test]
    fn exhausted_block_render_budget_returns_service_unavailable() {
        let mut ctx = Context::new();
        let block = Block {
            header: Header {
                version: 1,
                prev_blockhash: BlockHash::default(),
                merkle_root: Hash256::default(),
                time: 1,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txs: Vec::new(),
        };
        let record = BlockRecord::from_block(0, &block);
        let hash = record.hash.to_string();
        ctx.chain.add_block(record);
        ctx.chain.block_body_source = Some(Arc::new(PanicBlockSource));
        publish_active_chain(&ctx, &[block.header]);
        let _first = ctx.try_acquire_block_render().expect("first permit");
        let _second = ctx.try_acquire_block_render().expect("second permit");
        let ctx = Arc::new(ctx);

        for (path, query) in [
            (format!("/rest/block/{hash}.json"), ""),
            (format!("/rest/blockpart/{hash}.hex"), "offset=0&size=1"),
            (format!("/rest/blockpart/{hash}.json"), "offset=0&size=1"),
        ] {
            let response = route(&ctx, &path, query, true);
            assert_eq!(response.status, 503, "{path}?{query}");
        }
    }

    struct GarbageBlockSource;

    impl bitcoin_rs_storage::block_body::BlockBodySource for GarbageBlockSource {
        fn block_body(
            &self,
            _height: u32,
            _hash: BlockHash,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::block_body::BlockBodyReadError> {
            Ok(Some(vec![0xab; 64]))
        }
    }

    #[test]
    fn corrupt_stored_block_body_is_internal_error_for_json_and_raw_bytes_for_bin() {
        let mut ctx = Context::new();
        let genesis = regtest_genesis();
        ctx.chain.add_block(BlockRecord::from_block(0, &genesis));
        ctx.chain.block_body_source = Some(Arc::new(GarbageBlockSource));
        publish_active_chain(&ctx, &[genesis.header]);
        let ctx = Arc::new(ctx);

        let response = route(
            &ctx,
            &format!("/rest/block/{}.json", genesis.block_hash()),
            "",
            true,
        );
        assert_eq!(response.status, 500);
        let response = route(
            &ctx,
            &format!("/rest/block/{}.bin", genesis.block_hash()),
            "",
            true,
        );
        assert_eq!(response.status, 200);
        assert_eq!(response.body, vec![0xab; 64]);
        let response = route(
            &ctx,
            &format!("/rest/block/{}.hex", genesis.block_hash()),
            "",
            true,
        );
        assert_eq!(response.status, 200);
    }

    struct UnreadableBlockSource;

    impl bitcoin_rs_storage::block_body::BlockBodySource for UnreadableBlockSource {
        fn block_body(
            &self,
            _height: u32,
            _hash: BlockHash,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::block_body::BlockBodyReadError> {
            Err(bitcoin_rs_storage::block_body::BlockBodyReadError::Read(
                "injected storage read failure".to_owned(),
            ))
        }
    }

    struct PrunedBlockSource;

    impl bitcoin_rs_storage::block_body::BlockBodySource for PrunedBlockSource {
        fn block_body(
            &self,
            _height: u32,
            _hash: BlockHash,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::block_body::BlockBodyReadError> {
            Ok(None)
        }
    }

    #[test]
    fn read_failure_is_internal_error_and_only_absent_body_is_not_found() {
        fn check(
            genesis: &Block,
            source: impl bitcoin_rs_storage::block_body::BlockBodySource + 'static,
            expected: u16,
        ) {
            let mut ctx = Context::new();
            ctx.chain.add_block(BlockRecord::from_block(0, genesis));
            ctx.chain.block_body_source = Some(Arc::new(source));
            publish_active_chain(&ctx, &[genesis.header]);
            let ctx = Arc::new(ctx);

            for (path, query) in [
                (format!("/rest/block/{}.json", genesis.block_hash()), ""),
                (format!("/rest/block/{}.hex", genesis.block_hash()), ""),
                (format!("/rest/block/{}.bin", genesis.block_hash()), ""),
                (
                    format!("/rest/blockpart/{}.hex", genesis.block_hash()),
                    "offset=0&size=1",
                ),
                (
                    format!("/rest/blockpart/{}.json", genesis.block_hash()),
                    "offset=0&size=1",
                ),
            ] {
                let response = route(&ctx, &path, query, true);
                assert_eq!(response.status, expected, "{path}?{query}");
            }
        }

        let genesis = regtest_genesis();
        check(&genesis, UnreadableBlockSource, 500);
        check(&genesis, PrunedBlockSource, 404);
    }

    #[test]
    fn mempool_transaction_serves_decodable_hex_and_bin_bodies() {
        let ctx = Context::new();
        let genesis = regtest_genesis();
        let coinbase = genesis.txs.first().expect("genesis coinbase").clone();
        let txid = coinbase.txid();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            let vsize = u32::try_from(coinbase.vsize()).expect("vsize fits u32");
            pool.insert_entry(MempoolEntry::new(
                Arc::new(coinbase.clone()),
                vsize,
                u64::from(vsize),
                0,
                0,
                0,
            ))
            .expect("insert mempool entry");
        }
        let ctx = Arc::new(ctx);

        let response = route(&ctx, &format!("/rest/tx/{txid}.hex"), "", true);
        assert_eq!(response.status, 200);
        assert_eq!(
            response.body,
            format!("{}\n", consensus_bytes(&coinbase).to_lower_hex_string()).into_bytes()
        );
        let response = route(&ctx, &format!("/rest/tx/{txid}.bin"), "", true);
        assert_eq!(response.status, 200);
        assert_eq!(response.body, consensus_bytes(&coinbase));
    }

    #[test]
    fn route_rejects_unknown_formats_and_bad_hashes() {
        let ctx = Arc::new(Context::new());
        let hash = "0000000000000000000000000000000000000000000000000000000000000000";
        let response = route(&ctx, &format!("/rest/headers/{hash}.txt"), "", true);
        assert_eq!(response.status, 400);
        let response = route(&ctx, &format!("/rest/headers/{hash}"), "", true);
        assert_eq!(response.status, 404);
        let response = route(&ctx, "/rest/headers/not-a-hash.json", "", true);
        assert_eq!(response.status, 400);
        let response = route(&ctx, "/rest/headers/not-a-hash", "", true);
        assert_eq!(response.status, 400);
        let response = route(&ctx, "/rest/headers/not-a-hash.json", "count=0", true);
        assert_eq!(response.status, 400);
    }

    #[test]
    fn count_boundaries_and_errors() {
        assert_eq!(parse_count("").expect("default"), 5);
        assert_eq!(parse_count("count=1").expect("lower boundary"), 1);
        assert_eq!(parse_count("count=2000").expect("upper boundary"), 2_000);
        assert_eq!(
            parse_count("count=2001").expect_err("above range").status,
            400
        );
        assert_eq!(parse_count("count=0").expect_err("zero count").status, 400);
        assert_eq!(
            parse_count("count=-1").expect_err("negative count").status,
            400
        );
        assert_eq!(parse_count("count=bad").expect_err("bad count").status, 400);
        assert_eq!(
            parse_count("count=+5")
                .expect_err("leading plus count")
                .status,
            400
        );
        assert_eq!(
            parse_count("count=18446744073709551616")
                .expect_err("overflow count")
                .status,
            400
        );
        assert_eq!(parse_count("limit=5").expect("unknown query"), 5);
        assert_eq!(parse_count("count").expect("bare query key"), 5);
        assert_eq!(parse_count("count=3&foo=1").expect("unknown query"), 3);
        assert_eq!(parse_count("foo=1&count=3").expect("unknown query"), 3);
    }

    #[test]
    fn unknown_hash_returns_empty_success_for_all_formats() {
        let ctx = Arc::new(Context::new());
        let hash = "0000000000000000000000000000000000000000000000000000000000000001";
        for format in ["json", "hex", "bin"] {
            let path = format!("/rest/headers/{hash}.{format}");
            let response = route(&ctx, &path, "count=1", true);
            assert_eq!(response.status, 200, "{format}");
            assert!(
                response.body.is_empty() || response.body == b"[]",
                "{format}"
            );
        }
        let with_unknown_param = route(
            &ctx,
            &format!("/rest/headers/{hash}.json"),
            "count=3&foo=1",
            true,
        );
        let without_count = route(&ctx, &format!("/rest/headers/{hash}.json"), "limit=5", true);
        assert_eq!(with_unknown_param.status, 200);
        assert_eq!(without_count.status, 200);
        assert_eq!(with_unknown_param.body, b"[]");
        assert_eq!(without_count.body, b"[]");
    }

    #[test]
    fn headers_json_returns_ordered_active_chain_headers() {
        let ctx = Arc::new(Context::new());
        let bits: u32 = 0x1d00_ffff;
        let genesis_header = Header {
            version: 1,
            prev_blockhash: BlockHash::default(),
            merkle_root: Hash256::default(),
            time: 1,
            bits: CompactTarget::from_consensus(bits),
            nonce: 1,
        };
        let genesis = Block {
            header: genesis_header,
            txs: Vec::new(),
        };
        let child_header = Header {
            version: 1,
            prev_blockhash: genesis.block_hash(),
            merkle_root: Hash256::default(),
            time: 2,
            bits: CompactTarget::from_consensus(bits),
            nonce: 2,
        };
        let child = Block {
            header: child_header,
            txs: Vec::new(),
        };
        let tip_header = Header {
            version: 1,
            prev_blockhash: child.block_hash(),
            merkle_root: Hash256::default(),
            time: 3,
            bits: CompactTarget::from_consensus(bits),
            nonce: 3,
        };
        let tip = Block {
            header: tip_header,
            txs: Vec::new(),
        };
        ctx.chain.add_block(BlockRecord::from_block(0, &genesis));
        ctx.chain.add_block(BlockRecord::from_block(1, &child));
        ctx.chain.add_block(BlockRecord::from_block(2, &tip));
        publish_active_chain(&ctx, &[genesis.header, child.header, tip.header]);

        let path = format!("/rest/headers/{}.json", child.block_hash());
        let response = route(&ctx, &path, "count=2000", true);
        assert_eq!(response.status, 200);
        let values: Vec<Value> = sonic_rs::from_slice(&response.body).expect("headers JSON");
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].get("height").and_then(Value::as_u64), Some(1));
        assert_eq!(values[1].get("height").and_then(Value::as_u64), Some(2));
        let child_hash = child.block_hash().to_string();
        assert_eq!(
            values[0].get("hash").and_then(Value::as_str),
            Some(child_hash.as_str())
        );
        let bits_text = values[0].get("bits").and_then(Value::as_str).expect("bits");
        assert_eq!(
            u32::from_str_radix(bits_text, 16).expect("bits round-trip"),
            bits
        );
    }

    #[test]
    fn headers_do_not_walk_past_applied_tip() {
        let ctx = Arc::new(Context::new());
        let bits: u32 = 0x1d00_ffff;
        let genesis = Header {
            version: 1,
            prev_blockhash: BlockHash::default(),
            merkle_root: Hash256::default(),
            time: 1,
            bits: CompactTarget::from_consensus(bits),
            nonce: 1,
        };
        let applied = Header {
            version: 1,
            prev_blockhash: genesis.compute_hash(),
            merkle_root: Hash256::default(),
            time: 2,
            bits: CompactTarget::from_consensus(bits),
            nonce: 2,
        };
        let header_tip = Header {
            version: 1,
            prev_blockhash: applied.compute_hash(),
            merkle_root: Hash256::default(),
            time: 3,
            bits: CompactTarget::from_consensus(bits),
            nonce: 3,
        };
        let applied_tip = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis_id = tree
                .insert_node(None, genesis, NodeStatus::Active)
                .expect("genesis header");
            let applied_id = tree
                .insert_node(Some(genesis_id), applied, NodeStatus::Active)
                .expect("applied header");
            let applied_tip = tree.tip().expect("applied tip").as_ref().clone();
            tree.insert_node(Some(applied_id), header_tip, NodeStatus::Active)
                .expect("header tip");
            applied_tip
        };
        ctx.chain.applied_tip.store(Some(Arc::new(applied_tip)));
        let header_tip_hash = Hash256::from(header_tip.compute_hash());

        let response = route(
            &ctx,
            &format!("/rest/headers/{header_tip_hash}.json"),
            "count=2000",
            true,
        );
        let values: Vec<Value> = sonic_rs::from_slice(&response.body).expect("headers JSON");
        assert_eq!(values, Vec::<sonic_rs::Value>::new());
    }

    #[test]
    fn headers_json_returns_genesis_and_remaining_headers() {
        let ctx = Arc::new(Context::new());
        let bits: u32 = 0x1d00_ffff;
        let genesis = Header {
            version: 1,
            prev_blockhash: BlockHash::default(),
            merkle_root: Hash256::default(),
            time: 1,
            bits: CompactTarget::from_consensus(bits),
            nonce: 1,
        };
        let child = Header {
            version: 1,
            prev_blockhash: genesis.compute_hash(),
            merkle_root: Hash256::default(),
            time: 2,
            bits: CompactTarget::from_consensus(bits),
            nonce: 2,
        };
        let tip = Header {
            version: 1,
            prev_blockhash: child.compute_hash(),
            merkle_root: Hash256::default(),
            time: 3,
            bits: CompactTarget::from_consensus(bits),
            nonce: 3,
        };
        publish_active_chain(&ctx, &[genesis, child, tip]);

        let response = route(
            &ctx,
            &format!("/rest/headers/{}.json", genesis.compute_hash()),
            "count=2000",
            true,
        );
        let values: Vec<Value> = sonic_rs::from_slice(&response.body).expect("headers JSON");
        assert_eq!(values.len(), 3);
        assert_eq!(
            values[0].get("previousblockhash").and_then(Value::as_str),
            Some("0000000000000000000000000000000000000000000000000000000000000000")
        );
        assert_eq!(values[0].get("height").and_then(Value::as_u64), Some(0));
        assert_eq!(values[2].get("height").and_then(Value::as_u64), Some(2));
    }

    #[test]
    fn headers_side_branch_returns_empty() {
        let ctx = Arc::new(Context::new());
        let bits: u32 = 0x1d00_ffff;
        let genesis = Header {
            version: 1,
            prev_blockhash: BlockHash::default(),
            merkle_root: Hash256::default(),
            time: 1,
            bits: CompactTarget::from_consensus(bits),
            nonce: 1,
        };
        let active_child = Header {
            version: 1,
            prev_blockhash: genesis.compute_hash(),
            merkle_root: Hash256::default(),
            time: 2,
            bits: CompactTarget::from_consensus(bits),
            nonce: 2,
        };
        let active_tip = Header {
            version: 1,
            prev_blockhash: active_child.compute_hash(),
            merkle_root: Hash256::default(),
            time: 3,
            bits: CompactTarget::from_consensus(bits),
            nonce: 3,
        };
        let side_child = Header {
            version: 1,
            prev_blockhash: genesis.compute_hash(),
            merkle_root: Hash256::default(),
            time: 4,
            bits: CompactTarget::from_consensus(bits),
            nonce: 4,
        };
        let ids = publish_active_chain(&ctx, &[genesis, active_child, active_tip]);
        {
            let mut tree = ctx.chain.block_tree.write();
            let parent = tree.lookup(ids[0]).expect("genesis node");
            tree.insert_node(Some(parent), side_child, NodeStatus::Stale)
                .expect("side branch header");
        }

        let response = route(
            &ctx,
            &format!(
                "/rest/headers/{}.json",
                Hash256::from(side_child.compute_hash())
            ),
            "count=2000",
            true,
        );
        let values: Vec<Value> = sonic_rs::from_slice(&response.body).expect("headers JSON");
        assert_eq!(values, Vec::<sonic_rs::Value>::new());
    }

    #[test]
    fn headers_truncate_when_linkage_breaks() {
        let ctx = Arc::new(Context::new());
        let bits: u32 = 0x1d00_ffff;
        let genesis = Block {
            header: Header {
                version: 1,
                prev_blockhash: BlockHash::default(),
                merkle_root: Hash256::default(),
                time: 1,
                bits: CompactTarget::from_consensus(bits),
                nonce: 1,
            },
            txs: Vec::new(),
        };
        let broken_child = Block {
            header: Header {
                version: 1,
                prev_blockhash: BlockHash::default(),
                merkle_root: Hash256::default(),
                time: 2,
                bits: CompactTarget::from_consensus(bits),
                nonce: 2,
            },
            txs: Vec::new(),
        };
        ctx.chain.add_block(BlockRecord::from_block(0, &genesis));
        ctx.chain
            .add_block(BlockRecord::from_block(1, &broken_child));
        let genesis_id = {
            let mut tree = ctx.chain.block_tree.write();
            tree.insert_node(None, genesis.header, NodeStatus::Active)
                .expect("genesis header")
        };
        let broken_id = {
            let mut tree = ctx.chain.block_tree.write();
            let valid_child = Header {
                prev_blockhash: genesis.block_hash(),
                ..broken_child.header
            };
            tree.insert_node(Some(genesis_id), valid_child, NodeStatus::Active)
                .expect("broken child header")
        };
        ctx.chain
            .block_tree
            .write()
            .node_mut(broken_id)
            .expect("broken child node")
            .header
            .prev_blockhash = BlockHash::default();
        let tree = ctx.chain.block_tree.read();
        let broken_node = tree.node(broken_id).expect("broken tip");
        let tip = TipSnapshot {
            tip_id: broken_id,
            height: broken_node.height,
            chainwork: broken_node.chainwork,
            hash: broken_node.hash,
            chain_tx_count: broken_node.chain_tx_count,
        };
        drop(tree);
        ctx.chain.applied_tip.store(Some(Arc::new(tip.clone())));
        ctx.chain.chain_tip.store(Some(Arc::new(tip)));

        let path = format!("/rest/headers/{}.json", genesis.block_hash());
        let response = route(&ctx, &path, "count=2", true);
        assert_eq!(response.status, 200);
        let values: Vec<Value> = sonic_rs::from_slice(&response.body).expect("headers JSON");
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].get("height").and_then(Value::as_u64), Some(0));
    }

    #[test]
    fn headers_truncate_the_tail_after_a_middle_linkage_break() {
        let ctx = Arc::new(Context::new());
        let bits: u32 = 0x1d00_ffff;
        let genesis = Header {
            version: 1,
            prev_blockhash: BlockHash::default(),
            merkle_root: Hash256::default(),
            time: 1,
            bits: CompactTarget::from_consensus(bits),
            nonce: 1,
        };
        let first = Header {
            version: 1,
            prev_blockhash: genesis.compute_hash(),
            merkle_root: Hash256::default(),
            time: 2,
            bits: CompactTarget::from_consensus(bits),
            nonce: 2,
        };
        let middle = Header {
            version: 1,
            prev_blockhash: first.compute_hash(),
            merkle_root: Hash256::default(),
            time: 3,
            bits: CompactTarget::from_consensus(bits),
            nonce: 3,
        };
        let tail = Header {
            version: 1,
            prev_blockhash: middle.compute_hash(),
            merkle_root: Hash256::default(),
            time: 4,
            bits: CompactTarget::from_consensus(bits),
            nonce: 4,
        };
        let hashes = publish_active_chain(&ctx, &[genesis, first, middle, tail]);
        let middle_id = ctx
            .chain
            .block_tree
            .read()
            .lookup(hashes[2])
            .expect("middle node");
        ctx.chain
            .block_tree
            .write()
            .node_mut(middle_id)
            .expect("middle node")
            .header
            .prev_blockhash = BlockHash::default();

        let response = route(
            &ctx,
            &format!("/rest/headers/{}.json", hashes[0]),
            "count=2000",
            true,
        );
        let values: Vec<Value> = sonic_rs::from_slice(&response.body).expect("headers JSON");
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].get("height").and_then(Value::as_u64), Some(0));
        assert_eq!(values[1].get("height").and_then(Value::as_u64), Some(1));
    }

    fn regtest_genesis() -> Block {
        let coinbase = Tx {
            version: 1,
            inputs: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: vec![0x51].into(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(50 * 100_000_000),
                script_pubkey: Script::new(),
            }],
            lock_time: LockTime::ZERO,
        };
        Block {
            header: Header {
                version: 1,
                prev_blockhash: BlockHash::default(),
                merkle_root: coinbase.txid().0,
                time: 1_296_688_602,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 2,
            },
            txs: vec![coinbase],
        }
    }

    struct StoredBlockSource(Vec<u8>);

    impl bitcoin_rs_storage::block_body::BlockBodySource for StoredBlockSource {
        fn block_body(
            &self,
            _height: u32,
            _hash: BlockHash,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::block_body::BlockBodyReadError> {
            Ok(Some(self.0.clone()))
        }
    }

    fn large_block() -> Block {
        let tx = Tx {
            version: 1,
            inputs: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: vec![0x51].into(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(50 * 100_000_000),
                script_pubkey: vec![0x51; 600].into(),
            }],
            lock_time: LockTime::ZERO,
        };
        Block {
            header: Header {
                version: 1,
                prev_blockhash: BlockHash::default(),
                merkle_root: tx.txid().0,
                time: 1_296_688_602,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 2,
            },
            txs: vec![tx],
        }
    }

    fn blockpart_context() -> (Arc<Context>, String, Vec<u8>) {
        let block = large_block();
        let expected_bytes = consensus_bytes(&block);
        let mut ctx = Context::new();
        ctx.chain.add_block(BlockRecord::from_block(0, &block));
        ctx.chain.block_body_source = Some(Arc::new(StoredBlockSource(expected_bytes.clone())));
        publish_active_chain(&ctx, &[block.header]);
        (
            Arc::new(ctx),
            block.block_hash().to_string(),
            expected_bytes,
        )
    }

    #[test]
    fn blockpart_binary_and_hex_serve_exact_byte_ranges() {
        let (ctx, hash, expected) = blockpart_context();
        assert!(
            expected.len() >= 500,
            "expected bytes must be at least 500 long: {}",
            expected.len()
        );

        for (offset, size) in [(20, 300), (expected.len() - 5, 5), (0, expected.len())] {
            let start = offset;
            let end = offset + size;
            let query = format!("offset={offset}&size={size}");

            let bin_path = format!("/rest/blockpart/{hash}.bin");
            let response = route(&ctx, &bin_path, &query, true);
            assert_eq!(response.status, 200, "{bin_path}?{query}");
            assert_eq!(response.body, expected[start..end], "{bin_path}?{query}");

            let hex_path = format!("/rest/blockpart/{hash}.hex");
            let response = route(&ctx, &hex_path, &query, true);
            assert_eq!(response.status, 200, "{hex_path}?{query}");
            assert_eq!(
                response.body,
                format!("{}\n", expected[start..end].to_lower_hex_string()).into_bytes(),
                "{hex_path}?{query}"
            );
        }

        let bin_path = format!("/rest/blockpart/{hash}.bin");
        let response = route(&ctx, &bin_path, "offset=%32%30&size=%33%30%30", true);
        assert_eq!(response.status, 200, "{bin_path}");
        assert_eq!(response.body, expected[20..320], "{bin_path}");

        let response = route(&ctx, &bin_path, "offset=%2532%2530&size=300", true);
        assert_eq!(response.status, 400, "{bin_path}");

        let block_path = format!("/rest/block/{hash}.bin");
        let response = route(&ctx, &block_path, "offset=20&size=300", true);
        assert_eq!(response.status, 200, "{block_path}");
        assert_eq!(response.body, expected, "{block_path}");
    }

    #[test]
    fn blockpart_rejects_missing_zero_past_eof_overflow_and_json() {
        let (ctx, hash, expected) = blockpart_context();
        let bin_path = format!("/rest/blockpart/{hash}.bin");
        let body_len = expected.len();

        for query in [
            String::new(),
            "offset=20".to_string(),
            "size=300".to_string(),
            "offset=20&size=0".to_string(),
            format!("offset={body_len}&size=1"),
            format!("offset=0&size={}", body_len + 1),
            format!("offset={}&size=1", body_len + 1),
            "offset=-1&size=1".to_string(),
            "offset=+1&size=1".to_string(),
            "offset=18446744073709551615&size=18446744073709551615".to_string(),
            "offset=18446744073709551616&size=1".to_string(),
        ] {
            let response = route(&ctx, &bin_path, &query, true);
            assert_eq!(response.status, 400, "{bin_path}?{query}");
        }

        let json_path = format!("/rest/blockpart/{hash}.json");
        let response = route(&ctx, &json_path, "offset=20&size=300", true);
        assert_eq!(response.status, 400, "{json_path}");
        assert_eq!(
            response.body, b"JSON output is not supported for this request type",
            "{json_path}"
        );

        let response = route(&ctx, &json_path, &format!("offset={body_len}&size=1"), true);
        assert_eq!(response.status, 400, "{json_path}");
        assert_eq!(
            response.body, b"Offset or size is out of range",
            "{json_path}"
        );

        const UNKNOWN_HASH: &str =
            "0000000000000000000000000000000000000000000000000000000000000001";
        for format in ["bin", "hex", "json"] {
            let path = format!("/rest/blockpart/{UNKNOWN_HASH}.{format}");
            let response = route(&ctx, &path, "offset=20&size=300", true);
            assert_eq!(response.status, 404, "{path}");
            assert_eq!(
                response.body,
                format!("{UNKNOWN_HASH} not found").as_bytes(),
                "{path}"
            );
            let missing = route(&ctx, &path, "", true);
            assert_eq!(missing.status, 400, "{path}");
            assert_eq!(
                missing.body, b"Missing or invalid \"offset\" or \"size\" parameter",
                "{path}"
            );
        }
    }

    #[test]
    fn headers_legacy_path_count_matches_query_form_and_wins_over_query() {
        let ctx = Arc::new(Context::new());
        let bits: u32 = 0x1d00_ffff;
        let mut headers = Vec::with_capacity(7);
        let mut prev_blockhash = BlockHash::default();
        for nonce in 1..=7_u32 {
            let header = Header {
                version: 1,
                prev_blockhash,
                merkle_root: Hash256::default(),
                time: 1,
                bits: CompactTarget::from_consensus(bits),
                nonce,
            };
            prev_blockhash = header.compute_hash();
            headers.push(header);
        }
        publish_active_chain(&ctx, &headers);
        let first = headers[0].compute_hash();

        let canonical_path = format!("/rest/headers/{first}.json");
        let response = route(&ctx, &canonical_path, "", true);
        assert_eq!(response.status, 200, "{canonical_path}");
        let values: Vec<Value> = sonic_rs::from_slice(&response.body).expect("headers JSON");
        assert_eq!(values.len(), 5, "{canonical_path}");

        let mut legacy_json_body = None;
        for format in ["json", "hex", "bin"] {
            let legacy_path = format!("/rest/headers/2/{first}.{format}");
            let legacy = route(&ctx, &legacy_path, "", true);
            assert_eq!(legacy.status, 200, "{legacy_path}");
            let canonical_path = format!("/rest/headers/{first}.{format}");
            let canonical = route(&ctx, &canonical_path, "count=2", true);
            assert_eq!(canonical.status, 200, "{canonical_path}?count=2");
            assert_eq!(legacy.body, canonical.body, "{legacy_path}");
            assert_eq!(legacy.content_type, canonical.content_type, "{legacy_path}");
            if format == "json" {
                legacy_json_body = Some(legacy.body.clone());
            }
        }
        let legacy_json_body = legacy_json_body.expect("json legacy body");
        let values: Vec<Value> = sonic_rs::from_slice(&legacy_json_body).expect("headers JSON");
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].get("height").and_then(Value::as_u64), Some(0));
        assert_eq!(values[1].get("height").and_then(Value::as_u64), Some(1));

        for query in ["count=1", "count=abc"] {
            let path = format!("/rest/headers/2/{first}.json");
            let response = route(&ctx, &path, query, true);
            assert_eq!(response.status, 200, "{path}?{query}");
            assert_eq!(response.body, legacy_json_body, "{path}?{query}");
        }

        let response = route(&ctx, &canonical_path, "count=%32", true);
        assert_eq!(response.status, 200, "{canonical_path}?count=%32");
        assert_eq!(
            response.body, legacy_json_body,
            "{canonical_path}?count=%32"
        );

        for (count, query) in [("0", ""), ("2001", ""), ("abc", ""), ("0", "count=2")] {
            let path = format!("/rest/headers/{count}/{first}.json");
            let response = route(&ctx, &path, query, true);
            assert_eq!(response.status, 400, "{path}?{query}");
        }
    }

    #[test]
    fn headers_serve_the_block_header_bytes_verbatim() {
        let ctx = Arc::new(Context::new());
        let genesis = regtest_genesis();
        ctx.chain.add_block(BlockRecord::from_block(0, &genesis));
        let _ = publish_active_chain(&ctx, &[genesis.header]);

        let expected = consensus_bytes(&genesis.header);
        let path = format!("/rest/headers/{}.bin", genesis.block_hash());
        let response = route(&ctx, &path, "count=1", true);
        assert_eq!(response.status, 200);
        assert_eq!(
            response.body, expected,
            "the served header bytes must be the block's own"
        );

        let path = format!("/rest/headers/{}.hex", genesis.block_hash());
        let response = route(&ctx, &path, "count=1", true);
        assert_eq!(response.status, 200);
        assert_eq!(response.body, expected.to_lower_hex_string().into_bytes());
    }

    #[test]
    fn headers_for_a_record_the_tree_does_not_know_serve_nothing() {
        let ctx = Arc::new(Context::new());
        let genesis = regtest_genesis();
        ctx.chain.add_block(BlockRecord::from_block(0, &genesis));

        for (format, expected) in [
            ("json", b"[]".as_slice()),
            ("hex", b"".as_slice()),
            ("bin", b"".as_slice()),
        ] {
            let path = format!("/rest/headers/{}.{format}", genesis.block_hash());
            let response = route(&ctx, &path, "count=1", true);
            assert_eq!(response.status, 200);
            assert_eq!(response.body, expected);
        }
    }

    // API-03
    #[test]
    fn route_status_table() {
        const HASH: &str = "0000000000000000000000000000000000000000000000000000000000000001";
        let ctx = Arc::new(Context::new());
        let cases: Vec<(String, &str, u16)> = vec![
            (format!("/rest/tx/{HASH}.json"), "", 404),
            (format!("/rest/tx/{HASH}.hex"), "", 404),
            (format!("/rest/tx/{HASH}.bin"), "", 404),
            (format!("/rest/tx/{HASH}"), "", 404),
            (format!("/rest/tx/{HASH}.txt"), "", 400),
            ("/rest/tx/not-a-hash.json".into(), "", 400),
            (format!("/rest/block/notxdetails/{HASH}.json"), "", 404),
            (format!("/rest/block/{HASH}.json"), "", 404),
            (format!("/rest/block/{HASH}.hex"), "", 404),
            (format!("/rest/block/{HASH}.bin"), "", 404),
            ("/rest/block/not-a-hash.json".into(), "", 400),
            (format!("/rest/blockpart/{HASH}.bin"), "", 400),
            (format!("/rest/blockpart/{HASH}.hex"), "", 400),
            (format!("/rest/blockpart/{HASH}.json"), "", 400),
            (
                format!("/rest/blockpart/{HASH}.bin"),
                "offset=20&size=300",
                404,
            ),
            ("/rest/chaininfo.json".into(), "", 200),
            ("/rest/chaininfo.bin".into(), "", 404),
            ("/rest/chaininfoXYZ.json".into(), "", 404),
            ("/rest/chaininfo/foo.json".into(), "", 404),
            ("/rest/getutxosXYZ.json".into(), "", 404),
            ("/rest/deploymentinfoXYZ.json".into(), "", 404),
            ("/rest/mempool/info.json".into(), "", 200),
            ("/rest/mempool/contents.json".into(), "", 200),
            ("/rest/mempool/contents.json".into(), "verbose=false", 200),
            ("/rest/mempool/contents.json".into(), "verbose=maybe", 400),
            (
                "/rest/mempool/contents.json".into(),
                "verbose=true&mempool_sequence=true",
                400,
            ),
            (
                "/rest/mempool/contents.json".into(),
                "mempool_sequence=maybe",
                400,
            ),
            ("/rest/mempool/foo.json".into(), "", 400),
            ("/rest/mempool/info.bin".into(), "", 404),
            (format!("/rest/headers/{HASH}.json"), "count=1", 200),
            (format!("/rest/headers/1/{HASH}.json"), "", 200),
            (format!("/rest/headers/0/{HASH}.json"), "", 400),
            (format!("/rest/headers/{HASH}.txt"), "count=1", 400),
            ("/rest/getutxos.json".into(), "", 400),
            ("/rest/getutxos/not-a-txid-0.json".into(), "", 400),
            (format!("/rest/getutxos/{HASH}-0"), "", 404),
            (format!("/rest/getutxos/{HASH}-0.json"), "", 200),
            (format!("/rest/getutxos/{HASH}-+1.json"), "", 400),
            ("/rest/deploymentinfo.json".into(), "", 200),
            ("/rest/deploymentinfo.bin".into(), "", 404),
            ("/rest/deploymentinfo/not-a-hash.json".into(), "", 400),
            (format!("/rest/deploymentinfo/{HASH}.json"), "", 400),
            ("/rest/blockhashbyheight/0.json".into(), "", 200),
            ("/rest/blockhashbyheight/0.hex".into(), "", 200),
            ("/rest/blockhashbyheight/0.bin".into(), "", 200),
            ("/rest/blockhashbyheight/999.json".into(), "", 404),
            ("/rest/blockhashbyheight/999.hex".into(), "", 404),
            ("/rest/blockhashbyheight/999.bin".into(), "", 404),
            ("/rest/blockhashbyheight/abc.json".into(), "", 400),
            ("/rest/blockhashbyheight/0".into(), "", 404),
            ("/rest/blockhashbyheight/0.txt".into(), "", 400),
            ("/rest/blockhashbyheight/-1.json".into(), "", 400),
            ("/rest/blockhashbyheight/+1.json".into(), "", 400),
            ("/rest/blockhashbyheight/4294967296.json".into(), "", 400),
            (format!("/rest/spenttxouts/{HASH}.json"), "", 404),
            ("/rest/spenttxouts/not-a-hash.json".into(), "", 400),
            (format!("/rest/block/notxdetails/{HASH}.hex"), "", 404),
            (format!("/rest/block/notxdetails/{HASH}.txt"), "", 400),
            (format!("/rest/block/{HASH}.txt"), "", 400),
            (format!("/rest/blockpart/{HASH}.txt"), "", 400),
            (format!("/rest/headers/{HASH}.hex"), "count=1", 200),
            (format!("/rest/headers/{HASH}.bin"), "count=1", 200),
            (format!("/rest/headers/{HASH}.json"), "count=0", 400),
            (format!("/rest/headers/{HASH}.json"), "count=2001", 400),
            (format!("/rest/headers/{HASH}.json"), "count=-1", 400),
            (format!("/rest/headers/{HASH}.json"), "count=abc", 400),
            (format!("/rest/headers/{HASH}.json"), "count=+5", 400),
            (format!("/rest/getutxos/{HASH}-0.txt"), "", 400),
            (
                format!("/rest/getutxos/checkmempool/{HASH}-0.json"),
                "",
                200,
            ),
            ("/rest/mempool/info.hex".into(), "", 404),
            ("/rest/mempool/info.txt".into(), "", 400),
            (format!("/rest/spenttxouts/{HASH}.hex"), "", 404),
            (format!("/rest/spenttxouts/{HASH}.bin"), "", 404),
            (format!("/rest/spenttxouts/{HASH}.txt"), "", 400),
            ("/rest/unknown".into(), "", 404),
        ];

        for (path, query, status) in &cases {
            let response = route(&ctx, path, query, true);
            assert_eq!(response.status, *status, "{path}?{query}");
            if *status == 200 {
                let content_type = match path.rsplit_once('.') {
                    Some((_, "json")) => "application/json",
                    Some((_, "hex")) => "text/plain",
                    _ => "application/octet-stream",
                };
                assert_eq!(response.content_type, content_type, "{path}?{query}");
            }
            assert_eq!(
                route(&ctx, path, query, false).status,
                404,
                "disabled REST must 404 for {path}?{query}"
            );
        }
        for prefix in REGISTRATIONS {
            assert!(
                cases.iter().any(|(path, _, _)| path.starts_with(prefix)),
                "no row probes {prefix}"
            );
        }
        let unknown = route(&ctx, "/rest/unknown", "", true);
        assert_eq!(
            String::from_utf8(unknown.body).expect("not-found body"),
            "not found"
        );
    }

    #[test]
    fn chaininfo_json_uses_core_field_names_and_omits_absent_options() {
        let ctx = Arc::new(Context::new());
        let response = route(&ctx, "/rest/chaininfo.json", "", true);
        let value: Value = sonic_rs::from_slice(&response.body).expect("chaininfo JSON");
        for field in ["chain", "blocks", "headers", "bestblockhash"] {
            assert!(value.get(field).is_some(), "{field}: {value:?}");
        }
        for field in [
            "automatic_pruning",
            "prune_target_size",
            "pruneheight",
            "signet_challenge",
        ] {
            assert!(value.get(field).is_none(), "{field}: {value:?}");
        }
    }

    #[test]
    fn getutxos_json_returns_empty_utxos_for_unknown_outpoint() {
        let ctx = Arc::new(Context::new());
        let response = route(
            &ctx,
            "/rest/getutxos/0000000000000000000000000000000000000000000000000000000000000001-0.json",
            "",
            true,
        );
        assert_eq!(response.status, 200);
        let value: Value = sonic_rs::from_slice(&response.body).expect("getutxos JSON");
        assert_eq!(value.get("bitmap").and_then(Value::as_str), Some("0"));
        let utxos = value.get("utxos").expect("utxos field");
        assert!(utxos.as_array().expect("utxos array").is_empty());
    }

    // API-03
    #[test]
    fn getutxos_post_canonical_wire_and_input_boundaries() {
        let ctx = Arc::new(Context::new());
        let mut wire = vec![2, 1, 1];
        wire.resize(38, 0);
        let get = route(&ctx, &GETUTXOS_JSON.replace(".json", ".bin"), "", true);
        for (format, body) in [
            ("bin", wire.clone()),
            ("hex", wire.to_lower_hex_string().into_bytes()),
        ] {
            let post = route_post(&ctx, &format!("/rest/getutxos.{format}"), &body, true);
            assert_eq!(post.status, 200);
            let bytes = if format == "hex" {
                Vec::<u8>::from_hex(core::str::from_utf8(&post.body).expect("hex").trim())
                    .expect("response bytes")
            } else {
                post.body
            };
            assert_eq!(bytes, get.body);
            assert_eq!(
                &bytes[36..],
                &[1, 0, 0],
                "bitmap length, missing bit, zero coins"
            );
        }
        let uri = GETUTXOS_JSON.replace(".json", ".bin");
        assert_eq!(route_post(&ctx, &uri, &[], true).body, get.body);
        assert_eq!(route_post(&ctx, &uri, &[0, 0], true).status, 400);
        assert_eq!(
            route_post(&ctx, "/rest/getutxos.bin", b"0000", true).status,
            400
        );
        assert_eq!(
            route_post(&ctx, "/rest/getutxos.hex", &[0, 0], true).status,
            400
        );
        let mut fifteen = vec![0, 15];
        for _ in 0..15 {
            fifteen.extend_from_slice(&wire[2..]);
        }
        let response = route_post(&ctx, "/rest/getutxos.bin", &fifteen, true);
        assert_eq!(response.status, 200);
        assert_eq!(&response.body[36..], &[2, 0, 0, 0]);
        for flag in [0, 1] {
            let response = route_post(&ctx, "/rest/getutxos.bin", &[flag, 0], true);
            assert_eq!(response.status, 200);
            assert_eq!(&response.body[36..], &[0, 0]);
        }
    }

    #[test]
    fn getutxos_post_rejects_malformed_and_oversized_inputs() {
        let ctx = Arc::new(Context::new());
        let mut wire = vec![1, 1, 1];
        wire.resize(38, 0);
        let malformed: &[&[u8]] = &[
            &[0],
            &[0, 1],
            &[0, 0, 0],
            &[0, 16],
            &[0, 253, 1, 0],
            &[0, 254, 0, 0, 0, 0],
            &[0, 255, 255, 255, 255, 255, 255, 255, 255, 255],
            &wire[..37],
        ];
        for body in malformed {
            assert_eq!(
                route_post(&ctx, "/rest/getutxos.bin", body, true).status,
                400,
                "{body:?}"
            );
        }
        for body in [b"0".as_slice(), b"gg", b"0 0", b"  ", &[255]] {
            assert_eq!(
                route_post(&ctx, "/rest/getutxos.hex", body, true).status,
                400
            );
        }
        for suffix in ["/checkmempool.bin", "/00-0.bin", "/checkmempool.json"] {
            assert_eq!(
                route_post(&ctx, &format!("/rest/getutxos{suffix}"), &[0, 0], true).status,
                400
            );
        }
        assert_eq!(
            route_post(&ctx, "/rest/getutxos.json", b"{}", true).status,
            400
        );
        assert_eq!(
            route_post(&ctx, "/rest/getutxos", &[0, 0], true).status,
            404
        );
        assert_eq!(
            route_post(&ctx, "/rest/getutxos.bin", &[], true).status,
            400
        );
        let mut at_limit = b"00 00".to_vec();
        at_limit.resize(MAX_GETUTXOS_BODY_BYTES, b' ');
        assert_eq!(
            route_post(&ctx, "/rest/getutxos.hex", &at_limit, true).status,
            200
        );
        at_limit.push(b' ');
        assert_eq!(
            route_post(&ctx, "/rest/getutxos.hex", &at_limit, true).status,
            400
        );
        assert_eq!(
            route_post(&ctx, "/rest/getutxos.hex", &at_limit, false).status,
            404
        );
    }

    #[test]
    fn getutxos_post_uses_the_existing_applied_view_and_generation_fence() {
        let ctx = Arc::new(Context::new());
        let a = tip_snapshot(10, 0xaa, 100);
        ctx.chain.applied_tip.store(Some(Arc::clone(&a)));
        let publisher = Arc::clone(&ctx);
        arm_capture_hook(move || {
            publisher
                .chain
                .applied_tip
                .store(Some(tip_snapshot(20, 0xbb, 200)));
        });
        let response = route_post(&ctx, "/rest/getutxos.bin", &[0, 0], true);
        assert_eq!(response.status, 200);
        assert_eq!(&response.body[..4], &10_u32.to_le_bytes());
        assert_eq!(&response.body[4..36], &a.hash.to_le_bytes());
        ctx.mempool.gateway.force_chain_generation(3);
        assert_eq!(
            route_post(&ctx, "/rest/getutxos.bin", &[1, 0], true).status,
            503
        );
        ctx.mempool.gateway.force_chain_generation(4);
        let publisher = Arc::clone(&ctx);
        arm_capture_hook(move || publisher.mempool.gateway.force_chain_generation(6));
        assert_eq!(
            route_post(&ctx, "/rest/getutxos.bin", &[1, 0], true).status,
            503
        );
    }

    #[test]
    fn getutxos_plain_read_waits_for_the_chain_transition() {
        let domain = bitcoin_rs_chain::chain::TransitionDomain::new();
        let authority = domain.authority();
        let ctx = Arc::new(Context::new().with_chain_transition(domain.stable_read()));
        ctx.chain
            .applied_tip
            .store(Some(tip_snapshot(10, 0xaa, 100)));
        let transition = authority.lock();
        let worker = Arc::clone(&ctx);
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (tx, rx) = std::sync::mpsc::channel();
        let join = std::thread::spawn(move || {
            started_tx.send(()).expect("started");
            tx.send(route_post(&worker, "/rest/getutxos.bin", &[0, 0], true))
                .expect("response");
        });
        started_rx.recv().expect("worker started");
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(50))
                .is_err()
        );
        let committed = tip_snapshot(20, 0xbb, 200);
        ctx.chain.applied_tip.store(Some(Arc::clone(&committed)));
        drop(transition);
        let response = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("settled response");
        join.join().expect("worker");
        assert_eq!(&response.body[..4], &20_u32.to_le_bytes());
        assert_eq!(&response.body[4..36], &committed.hash.to_le_bytes());
    }

    fn tip_snapshot(height: u32, byte: u8, count: u64) -> Arc<TipSnapshot> {
        Arc::new(TipSnapshot {
            tip_id: bitcoin_rs_chain::chain::NodeId::new(height),
            height,
            chainwork: bitcoin_rs_consensus::header_rules::ChainWork::from(u128::from(count)),
            hash: Hash256::from_le_bytes(&[byte; 32]),
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::established(count),
        })
    }

    const GETUTXOS_JSON: &str = "/rest/getutxos/\
        0000000000000000000000000000000000000000000000000000000000000001-0.json";

    #[test]
    fn getutxos_reports_one_coherent_tip_pair_under_concurrent_swap() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let ctx = Arc::new(Context::new());
        let a = tip_snapshot(10, 0xaa, 100);
        let b = tip_snapshot(20, 0xbb, 200);
        ctx.chain.applied_tip.store(Some(Arc::clone(&a)));

        let stop = Arc::new(AtomicBool::new(false));
        let (cell, swap_a, swap_b, flag) = (
            ctx.chain.applied_tip.clone(),
            Arc::clone(&a),
            Arc::clone(&b),
            Arc::clone(&stop),
        );
        let swapper = std::thread::spawn(move || {
            let mut flip = false;
            while !flag.load(Ordering::Relaxed) {
                flip = !flip;
                let tip = if flip { &swap_b } else { &swap_a };
                cell.store(Some(Arc::clone(tip)));
            }
        });

        let mut seen_a = false;
        let mut seen_b = false;
        for iteration in 0..100_000 {
            let response = route(&ctx, GETUTXOS_JSON, "", true);
            assert_eq!(response.status, 200);
            let value: Value = sonic_rs::from_slice(&response.body).expect("getutxos JSON");
            let height = u32::try_from(
                value
                    .get("chainHeight")
                    .and_then(Value::as_u64)
                    .expect("chainHeight"),
            )
            .expect("height fits u32");
            let hash = value
                .get("chaintipHash")
                .and_then(Value::as_str)
                .expect("chaintipHash");
            if height == 20 {
                assert_eq!(hash, b.hash.to_string_be(), "a foreign hash rode height 20");
                seen_b = true;
            } else {
                assert_eq!(height, 10, "the route reported an unpublished height");
                assert_eq!(hash, a.hash.to_string_be(), "a foreign hash rode height 10");
                seen_a = true;
            }
            if iteration >= 199 && seen_a && seen_b {
                break;
            }
            std::thread::yield_now();
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().expect("swapper thread panicked");
        assert!(
            seen_a && seen_b,
            "a publication was never observed, so coherence proved nothing"
        );
    }

    #[test]
    fn getutxos_keeps_captured_tip_after_publication() {
        let ctx = Arc::new(Context::new());
        let a = tip_snapshot(10, 0xaa, 100);
        ctx.chain.applied_tip.store(Some(Arc::clone(&a)));

        let publisher = Arc::clone(&ctx);
        arm_capture_hook(move || {
            publisher
                .chain
                .applied_tip
                .store(Some(tip_snapshot(20, 0xbb, 200)));
        });
        let response = route(&ctx, GETUTXOS_JSON, "", true);

        assert_eq!(response.status, 200);
        let value: Value = sonic_rs::from_slice(&response.body).expect("getutxos JSON");
        assert_eq!(
            value.get("chainHeight").and_then(Value::as_u64),
            Some(10),
            "the answer must describe the captured tip"
        );
        assert_eq!(
            value.get("chaintipHash").and_then(Value::as_str),
            Some(a.hash.to_string_be().as_str())
        );
        assert_eq!(
            ctx.chain.applied_tip.load_full().map(|tip| tip.height),
            Some(20),
            "the hook must really have published mid-response"
        );
    }

    #[test]
    fn deploymentinfo_keeps_captured_tip_after_publication() {
        let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
        let ctx = Arc::new(Context::new());
        publish_active_chain(&ctx, &[genesis.header]);
        let applied_height = ctx
            .chain
            .applied_tip
            .load_full()
            .expect("published applied tip")
            .height;

        let arm_rival = |ctx: &Arc<Context>| {
            let publisher = Arc::clone(ctx);
            let height = applied_height + 40;
            arm_capture_hook(move || {
                publisher
                    .chain
                    .applied_tip
                    .store(Some(tip_snapshot(height, 0xee, 9_000)));
            });
        };

        arm_rival(&ctx);
        let response = route(&ctx, "/rest/deploymentinfo.json", "", true);
        let value: Value = sonic_rs::from_slice(&response.body).expect("deploymentinfo JSON");
        assert!(
            value
                .get("deployments")
                .and_then(Value::as_object)
                .is_some_and(|deployments| !deployments.is_empty())
        );
        assert_eq!(
            value.get("height").and_then(Value::as_u64),
            Some(u64::from(applied_height)),
            "deploymentinfo must report the captured height"
        );
        assert_eq!(
            ctx.chain
                .applied_tip
                .load_full()
                .map(|published| published.height),
            Some(applied_height + 40),
            "the hook must really have published mid-response"
        );
    }

    const CHECKMEMPOOL_JSON: &str = "/rest/getutxos/checkmempool/\
        0000000000000000000000000000000000000000000000000000000000000001-0.json";

    #[test]
    fn getutxos_checkmempool_returns_503_on_unstable_generation() {
        let ctx = Arc::new(Context::new());
        ctx.mempool.gateway.force_chain_generation(3);
        let response = route(&ctx, CHECKMEMPOOL_JSON, "", true);
        assert_eq!(response.status, 503);
        assert_eq!(response.reason, "Service Unavailable");
        assert_eq!(response.content_type, "text/plain");
        assert_eq!(response.body, b"chain generation is odd; retry".to_vec());
    }

    #[test]
    fn getutxos_checkmempool_rejects_moved_generation() {
        let ctx = Arc::new(Context::new());
        ctx.mempool.gateway.force_chain_generation(4);
        let mover = Arc::clone(&ctx);
        arm_capture_hook(move || mover.mempool.gateway.force_chain_generation(6));
        let response = route(&ctx, CHECKMEMPOOL_JSON, "", true);
        assert_eq!(response.status, 503);
        assert_eq!(response.body, b"chain generation is odd; retry".to_vec());
    }

    #[test]
    fn plain_tip_routes_ignore_mempool_generation() {
        let ctx = Arc::new(Context::new());
        ctx.mempool.gateway.force_chain_generation(3);
        assert_eq!(route(&ctx, GETUTXOS_JSON, "", true).status, 200);
        assert_eq!(
            route(&ctx, "/rest/deploymentinfo.json", "", true).status,
            200
        );
    }

    // API-02, API-03, SYNC-05
    #[test]
    fn gettxout_and_getutxos_checkmempool_agree_on_a_stable_generation() {
        use bitcoin_rs_consensus::primitives::{Amount, Script, TxOut};
        let ctx = Arc::new(Context::new());
        let txid = bitcoin_rs_consensus::primitives::Txid(Hash256::from_le_bytes(&[0x42; 32]));
        let mut changes = bitcoin_rs_storage::utxo::contract::BlockChanges::default();
        changes.add(bitcoin_rs_storage::utxo::contract::UtxoAdd::new(
            OutPoint::new(txid, 0),
            TxOut {
                value: Amount::from_sat(50),
                script_pubkey: Script::from_bytes(vec![0x51]),
            },
            false,
            0,
        ));
        ctx.populate_fixture_coins(&changes)
            .expect("fund fixture coin");
        let a = tip_snapshot(10, 0xaa, 100);
        ctx.chain.applied_tip.store(Some(Arc::clone(&a)));
        let rpc =
            crate::handlers::tx::gettxout(&ctx, &sonic_rs::json!([txid.to_string(), 0_u64, true]))
                .expect("rpc gettxout");
        assert!(
            !rpc.is_null(),
            "rpc must report the funded coin, got {rpc:?}"
        );
        assert_eq!(rpc.get("confirmations"), Some(&sonic_rs::json!(11)));
        assert_eq!(
            rpc.get("bestblock"),
            Some(&sonic_rs::json!(a.hash.to_string()))
        );
        let rpc_plain =
            crate::handlers::tx::gettxout(&ctx, &sonic_rs::json!([txid.to_string(), 0_u64, false]))
                .expect("rpc plain gettxout");
        assert_eq!(rpc_plain, rpc);
        let response = route(
            &ctx,
            &format!("/rest/getutxos/checkmempool/{txid}-0.json"),
            "",
            true,
        );
        assert_eq!(response.status, 200);
        let value: Value = sonic_rs::from_slice(&response.body).expect("getutxos JSON");
        assert_eq!(value.get("chainHeight").and_then(Value::as_u64), Some(10));
        assert_eq!(
            value.get("chaintipHash").and_then(Value::as_str),
            Some(a.hash.to_string_be().as_str())
        );
        assert_eq!(value.get("bitmap").and_then(Value::as_str), Some("1"));
        let utxos = value
            .get("utxos")
            .and_then(Value::as_array)
            .expect("utxos array");
        assert_eq!(utxos.len(), 1);
        assert_eq!(
            utxos[0].get("value"),
            rpc.get("value"),
            "REST and RPC must agree on the stable coin value"
        );
        let unknown = bitcoin_rs_consensus::primitives::Txid(Hash256::from_le_bytes(&[0x99; 32]));
        let rpc_unknown = crate::handlers::tx::gettxout(
            &ctx,
            &sonic_rs::json!([unknown.to_string(), 0_u64, true]),
        )
        .expect("rpc unknown");
        assert!(rpc_unknown.is_null());
        let response = route(
            &ctx,
            &format!("/rest/getutxos/checkmempool/{unknown}-0.json"),
            "",
            true,
        );
        assert_eq!(response.status, 200);
        let value: Value = sonic_rs::from_slice(&response.body).expect("getutxos JSON");
        assert_eq!(value.get("bitmap").and_then(Value::as_str), Some("0"));
        assert!(
            value
                .get("utxos")
                .and_then(Value::as_array)
                .is_some_and(|coins| coins.is_empty())
        );
    }

    #[test]
    fn spenttxouts_genesis_json_ends_with_core_newline() {
        let ctx = Arc::new(Context::new());
        let hash = ctx.chain.chain_network.genesis_block_hash();
        let response = route(&ctx, &format!("/rest/spenttxouts/{hash}.json"), "", true);
        assert_eq!(response.status, 200);
        assert_eq!(response.content_type, "application/json");
        assert_eq!(response.body, b"[[]]\n");
    }

    #[test]
    fn spenttxouts_unknown_block_is_not_found() {
        let ctx = Arc::new(Context::new());
        let hash = "0000000000000000000000000000000000000000000000000000000000000001";
        for format in ["json", "hex", "bin"] {
            let response = route(
                &ctx,
                &format!("/rest/spenttxouts/{hash}.{format}"),
                "",
                true,
            );
            assert_eq!(response.status, 404, "{format}");
            assert!(
                String::from_utf8(response.body)
                    .expect("body")
                    .contains("not found"),
                "{format}"
            );
        }
    }

    #[test]
    fn mempool_contents_sequence_returns_object_with_txids_and_sequence() {
        let ctx = Arc::new(Context::new());
        let response = route(
            &ctx,
            "/rest/mempool/contents.json",
            "verbose=false&mempool_sequence=true",
            true,
        );
        assert_eq!(response.status, 200);
        let value: Value =
            sonic_rs::from_slice::<Value>(&response.body).expect("mempool contents JSON");
        let txids = value
            .get("txids")
            .expect("txids")
            .as_array()
            .expect("txids array");
        assert!(txids.is_empty());
        assert_eq!(
            value.get("mempool_sequence").and_then(Value::as_u64),
            Some(1)
        );

        let genesis = regtest_genesis();
        let coinbase = genesis.txs.first().expect("genesis coinbase").clone();
        let txid = coinbase.txid();
        {
            let mut pool = ctx.mempool.gateway.pool().write();
            let vsize = u32::try_from(coinbase.vsize()).expect("vsize fits u32");
            pool.insert_entry(MempoolEntry::new(
                Arc::new(coinbase.clone()),
                vsize,
                u64::from(vsize),
                0,
                0,
                0,
            ))
            .expect("insert mempool entry");
        }

        let response = route(
            &ctx,
            "/rest/mempool/contents.json",
            "verbose=false&mempool_sequence=true",
            true,
        );
        assert_eq!(response.status, 200);
        let value: Value =
            sonic_rs::from_slice::<Value>(&response.body).expect("mempool contents JSON");
        let txids = value
            .get("txids")
            .expect("txids")
            .as_array()
            .expect("txids array");
        assert_eq!(txids.len(), 1);
        let txid_text = txid.to_string();
        assert_eq!(
            txids.first().and_then(|entry| entry.as_str()),
            Some(txid_text.as_str())
        );
        assert_eq!(
            value.get("mempool_sequence").and_then(Value::as_u64),
            Some(2)
        );
    }
}
