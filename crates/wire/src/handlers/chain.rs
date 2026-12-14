use alloc::sync::Arc;
use core::cell::OnceCell;
use core::str::FromStr as _;

use bitcoin_rs_chain::chain::NodeStatus;
use bitcoin_rs_consensus::primitives::chain_constants::CORE_REORG_SAFETY_MARGIN;
use bitcoin_rs_consensus::primitives::{
    Block, BlockHash, CompactTarget, ConsensusEncode, Hash256, Header, Network, Tx, TxOut,
    deserialize, u64_to_f64,
};

#[cfg(test)]
use bitcoin_rs_consensus::primitives::{
    Amount, LockTime, Script, Sequence, Witness, consensus_bytes,
};
use corepc_types::v31::{self, ChainTips, ChainTipsStatus};
use sonic_rs::{JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait, Value, json};

#[cfg(test)]
use super::util::scan_descriptor_range;
use super::util::{ScanScript, parse_derivation_range, scan_descriptor};
use bitcoin::hex::DisplayHex as _;

use crate::context::{AppliedView, ChainControlError, Context, TxQueryError, TxUnavailableCause};
use crate::convert::{
    self, compact_target_hex, i32_saturated, i64_saturated, sat_to_btc, typed_to_sonic,
    typed_to_sonic_omitting_nulls,
};
use crate::error::RpcError;
use crate::handlers::{
    ensure_no_params, optional_bool, params_array, required_i64, required_str, required_u64,
};
use bitcoin_rs_index::block_log::{BlockLog, BlockRecord, cumulative_tx_count_through};

pub(crate) fn getblockchaininfo(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let applied = ctx.chain.applied_view();
    let progress = ctx.chain.sync_progress_at(&applied);
    let tip_bits = applied
        .tip()
        .map_or(CompactTarget::from_consensus(0), |tip| {
            ctx.chain
                .block_tree
                .read()
                .node(tip.tip_id)
                .map_or(CompactTarget::from_consensus(0), |node| node.header.bits)
        });
    let chain = crate::convert::chain_name(progress.network);
    let response = v31::GetBlockchainInfo {
        chain: chain.to_owned(),
        blocks: i64::from(progress.blocks),
        headers: i64::from(progress.headers),
        best_block_hash: progress.best_block_hash.to_string_be(),
        bits: format!("{tip_bits:08x}"),
        target: compact_target_hex(tip_bits),
        difficulty: progress.difficulty,
        time: i64_saturated(progress.time),
        median_time: i64_saturated(progress.median_time),
        verification_progress: progress.verification_progress,
        initial_block_download: progress.initial_block_download,
        chain_work: progress.chain_work,
        size_on_disk: progress.size_on_disk,
        pruned: progress.pruned,
        prune_height: progress.prune_height.map(i64::from),
        automatic_pruning: progress.automatic_pruning,
        prune_target_size: progress
            .prune_target_size
            .and_then(|bytes| i64::try_from(bytes).ok()),
        signet_challenge: None,
        warnings: ctx
            .chain
            .rollback_warnings
            .as_ref()
            .map(|source| source.rollback_warnings())
            .unwrap_or_default(),
    };
    let mut response = typed_to_sonic_omitting_nulls(&response)?;
    let closed_for_recovery = ctx.chain.closed_for_recovery.is_triggered();
    if let Some(object) = response.as_object_mut() {
        object.insert("is_closed_for_recovery", json!(closed_for_recovery));
        object.insert("is_apply_halted", json!(closed_for_recovery));
        object.insert(
            "is_consensus_quarantined",
            json!(ctx.chain.consensus_quarantine.is_quarantined()),
        );
    }
    Ok(response)
}

fn snapshot_error(error: crate::context::SnapshotControlError) -> RpcError {
    use crate::context::SnapshotControlError;
    match error {
        SnapshotControlError::File(message) => RpcError::InvalidParameter(message),
        SnapshotControlError::Unavailable(message) | SnapshotControlError::Failed(message) => {
            RpcError::Internal(message)
        }
        SnapshotControlError::Interrupted => RpcError::Misc(error.to_string()),
    }
}

pub(crate) fn dumptxoutset(
    ctx: &Arc<Context>,
    params: &Value,
    cancellation: &bitcoin_rs_consensus::latch::LatchReader,
) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 2)?;
    let path = required_str(params, 0, "path is required")?;
    let snapshot_type = match params_array(params)?.get(1) {
        Some(value) if !value.is_null() => value
            .as_str()
            .ok_or_else(|| super::wrong_type_plain(value, "string"))?,
        _ => "",
    };
    if snapshot_type != "latest" {
        return Err(RpcError::InvalidParameter(format!(
            "Invalid snapshot type \"{snapshot_type}\" specified. Only \"latest\" is supported"
        )));
    }
    let control = ctx
        .chain
        .chain_control
        .as_ref()
        .ok_or_else(|| RpcError::Internal("snapshot control unavailable".to_owned()))?;
    typed_to_sonic(
        &control
            .dump_txoutset(std::path::Path::new(path), cancellation)
            .map_err(snapshot_error)?,
    )
}

pub(crate) fn getchainstates(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    if !params.as_object().is_some_and(sonic_rs::Object::is_empty) {
        ensure_no_params(params)?;
    }
    let control = ctx
        .chain
        .chain_control
        .as_ref()
        .ok_or_else(|| RpcError::Internal("canonical chainstate unavailable".to_owned()))?;
    typed_to_sonic(&control.chainstates().map_err(snapshot_error)?)
}

pub(crate) fn getdifficulty(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let difficulty = {
        let tree = ctx.chain.block_tree.read();
        ctx.chain
            .applied_tip
            .load_full()
            .and_then(|tip| tree.node(tip.tip_id).ok().map(|node| node.header.bits))
            .map_or(0.0, |bits| ctx.chain.difficulty_for_bits(bits))
    };
    typed_to_sonic(&v31::GetDifficulty(difficulty))
}

pub(crate) fn getchaintips(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let tree = ctx.chain.block_tree.read();
    let active_tip = ctx.chain.applied_tip.load_full();
    let active_tip_id = active_tip.as_ref().map(|tip| tip.tip_id);

    let mut tip_ids = tree.leaf_node_ids();
    if let Some(active_id) = active_tip_id {
        if !tip_ids.contains(&active_id) {
            tip_ids.push(active_id);
        }
    }
    let mut tips = Vec::new();
    for leaf_id in tip_ids {
        let is_active = Some(leaf_id) == active_tip_id;
        let Ok(node) = tree.node(leaf_id) else {
            if !is_active {
                continue;
            }
            let Some(tip) = active_tip.as_ref() else {
                continue;
            };
            tips.push(ChainTips {
                height: i64::from(tip.height),
                hash: tip.hash.to_string_be(),
                branch_length: 0,
                status: ChainTipsStatus::Active,
            });
            continue;
        };
        let branchlen = if is_active {
            0
        } else {
            compute_branchlen(&tree, leaf_id, node.height, active_tip_id)
        };
        let forks_below_applied_tip = active_tip
            .as_ref()
            .is_some_and(|tip| node.height.saturating_sub(branchlen) < tip.height);
        let status = match node.status {
            NodeStatus::Invalid => ChainTipsStatus::Invalid,
            _ if is_active => ChainTipsStatus::Active,
            NodeStatus::Stale | NodeStatus::Active | NodeStatus::HeaderValid
                if node.chain_tx_count.get().is_some() && forks_below_applied_tip =>
            {
                ChainTipsStatus::ValidFork
            }
            _ if let Some(source) = &ctx.chain.block_body_source => {
                let mut cursor = Some(leaf_id);
                let mut all_bodies = branchlen != 0;
                for _ in 0..branchlen {
                    let Some(branch_node) = cursor.and_then(|id| tree.node(id).ok()) else {
                        all_bodies = false;
                        break;
                    };
                    if !source
                        .has_block_body(branch_node.height, BlockHash(branch_node.hash))
                        .map_err(|_| {
                            RpcError::Internal("block body index unavailable".to_owned())
                        })?
                    {
                        all_bodies = false;
                        break;
                    }
                    cursor = branch_node.parent;
                }
                if all_bodies {
                    ChainTipsStatus::ValidHeaders
                } else {
                    ChainTipsStatus::HeadersOnly
                }
            }
            _ => ChainTipsStatus::HeadersOnly,
        };
        tips.push(ChainTips {
            height: i64::from(node.height),
            hash: node.hash.to_string_be(),
            branch_length: i64::from(branchlen),
            status,
        });
    }
    tips.sort_by(|a, b| b.height.cmp(&a.height).then_with(|| a.hash.cmp(&b.hash)));
    typed_to_sonic(&v31::GetChainTips(tips))
}

pub(crate) fn getchaintxstats(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    const DEFAULT_WINDOW: u64 = 30 * 24 * 6;
    super::ensure_at_most_params(params, 2)?;

    let array = params_array(params)?;
    let applied = ctx.chain.applied_view();
    let tip_hash = match array.get(1).filter(|value| !value.is_null()) {
        None => applied.hash(ctx.chain.chain_network),
        Some(value) => {
            let hash =
                parse_hash(value.as_str().ok_or_else(|| {
                    RpcError::InvalidType("blockhash must be a string".to_owned())
                })?)?;
            let Some(height) = ctx.chain.height_for_hash(hash) else {
                return Err(RpcError::NotFound("block not found"));
            };
            if ctx.chain.block_hash_at_height_in_view(&applied, height) != Some(hash) {
                return Err(RpcError::InvalidParameter(
                    "Block is not in main chain".to_owned(),
                ));
            }
            hash
        }
    };
    let tip_height = ctx
        .chain
        .height_for_hash(tip_hash)
        .unwrap_or_else(|| applied.height());
    let default_window = DEFAULT_WINDOW.min(u64::from(tip_height.saturating_sub(1)));
    let window_block_count = match array.first().filter(|value| !value.is_null()) {
        None => default_window,
        Some(value) => {
            let nblocks = value
                .as_i64()
                .ok_or_else(|| RpcError::InvalidType("nblocks must be a number".to_owned()))?;
            if nblocks < 0 || (nblocks > 0 && nblocks >= i64::from(tip_height)) {
                return Err(RpcError::InvalidParameter(
                    "Invalid block count: should be between 0 and the block's height - 1"
                        .to_owned(),
                ));
            }
            u64::try_from(nblocks).unwrap_or(0)
        }
    };
    let stats = {
        let tree = ctx.chain.block_tree.read();
        window_stats(ctx, &tree, &applied, tip_hash, window_block_count)?
    };
    let tip_hash_hex = tip_hash.to_string_be();
    let window_open = window_block_count > 0;
    let tx_rate = match (
        stats.window_tx_count,
        window_open && stats.window_interval > 0,
    ) {
        (Some(count), true) => Some(u64_to_f64(count) / u64_to_f64(stats.window_interval)),
        _ => None,
    };
    let mut result = typed_to_sonic_omitting_nulls(&v31::GetChainTxStats {
        time: i64::from(stats.tip_time),
        tx_count: i64_saturated(stats.total_tx_count.unwrap_or(0)),
        window_final_block_hash: tip_hash_hex,
        window_final_block_height: i64::from(tip_height),
        window_block_count: i64_saturated(window_block_count),
        window_tx_count: stats.window_tx_count.map(i64_saturated),
        window_interval: window_open.then(|| i64_saturated(stats.window_interval)),
        tx_rate,
    })?;
    if (!stats.selected || (!stats.is_applied_tip && stats.total_tx_count.is_none()))
        && let Some(object) = result.as_object_mut()
    {
        object.remove(&"txcount");
    }
    Ok(result)
}

struct ChainTxStats {
    selected: bool,
    is_applied_tip: bool,
    total_tx_count: Option<u64>,
    tip_time: u32,
    window_tx_count: Option<u64>,
    window_interval: u64,
}

fn branch_hashes(
    tree: &bitcoin_rs_chain::chain::BlockTree,
    branch_tip: bitcoin_rs_chain::chain::NodeId,
) -> Option<Vec<Hash256>> {
    let floor = tree.node(branch_tip).ok()?.height;
    let width = usize::try_from(floor).ok()?.checked_add(1)?;
    let mut hashes = vec![Hash256::default(); width];
    let mut cursor = Some(branch_tip);
    while let Some(id) = cursor {
        let node = tree.node(id).ok()?;
        if let Ok(index) = usize::try_from(node.height)
            && index < width
        {
            hashes[index] = node.hash;
        }
        cursor = node.parent;
    }
    Some(hashes)
}

fn log_prefix_count(
    log: &BlockLog,
    tree: &bitcoin_rs_chain::chain::BlockTree,
    branch_tip: bitcoin_rs_chain::chain::NodeId,
    branch: &OnceCell<Option<Vec<Hash256>>>,
    height: u32,
) -> Option<u64> {
    let total = cumulative_tx_count_through(log, height)?;
    let branch = branch
        .get_or_init(|| branch_hashes(tree, branch_tip))
        .as_deref()?;
    let records: &[BlockRecord] = log;
    for record in &records[..records.partition_point(|candidate| candidate.height <= height)] {
        let index = usize::try_from(record.height).ok()?;
        if branch.get(index)? != &Hash256::from(record.hash) {
            return None;
        }
    }
    Some(total)
}

fn count_through(
    ctx: &Context,
    tree: &bitcoin_rs_chain::chain::BlockTree,
    applied: &AppliedView,
    node_id: bitcoin_rs_chain::chain::NodeId,
    branch: &OnceCell<Option<Vec<Hash256>>>,
) -> Option<u64> {
    let node = tree.node(node_id).ok()?;
    if let Some(count) = node.chain_tx_count.get() {
        return Some(count);
    }
    if applied.hash(ctx.chain.chain_network) == node.hash
        && let Some(count) = applied.chain_tx_count()
    {
        return Some(count);
    }
    let log = ctx.chain.blocks.read();
    log_prefix_count(&log, tree, node_id, branch, node.height)
}

fn window_tx_count_between(
    ctx: &Context,
    tree: &bitcoin_rs_chain::chain::BlockTree,
    start_id: bitcoin_rs_chain::chain::NodeId,
    end_id: bitcoin_rs_chain::chain::NodeId,
    branch: &OnceCell<Option<Vec<Hash256>>>,
) -> Option<u64> {
    let start = tree.node(start_id).ok()?;
    let end = tree.node(end_id).ok()?;
    if let (Some(end_count), Some(start_count)) =
        (end.chain_tx_count.get(), start.chain_tx_count.get())
    {
        return Some(end_count.saturating_sub(start_count));
    }
    let log = ctx.chain.blocks.read();
    let end_count = log_prefix_count(&log, tree, end_id, branch, end.height)?;
    let start_count = log_prefix_count(&log, tree, end_id, branch, start.height)?;
    Some(end_count.saturating_sub(start_count))
}

fn window_stats(
    ctx: &Context,
    tree: &bitcoin_rs_chain::chain::BlockTree,
    applied: &AppliedView,
    tip_hash: Hash256,
    window_block_count: u64,
) -> Result<ChainTxStats, RpcError> {
    let Some(selected_id) = tree.lookup(tip_hash) else {
        let tip_time = applied
            .tip()
            .and_then(|tip| tree.node(tip.tip_id).ok().map(|node| node.header.time))
            .unwrap_or(0);
        let is_applied_tip = applied.tip().is_some_and(|tip| tip.hash == tip_hash);
        return Ok(ChainTxStats {
            selected: is_applied_tip,
            is_applied_tip,
            total_tx_count: None,
            tip_time,
            window_tx_count: None,
            window_interval: 0,
        });
    };
    let selected = tree
        .node(selected_id)
        .map_err(|error| RpcError::Internal(error.to_string()))?;
    let is_applied_tip = applied.hash(ctx.chain.chain_network) == tip_hash;
    let branch_cache = OnceCell::new();
    let total_tx_count = count_through(ctx, tree, applied, selected_id, &branch_cache);
    let tip_time = selected.header.time;
    if window_block_count == 0 {
        return Ok(ChainTxStats {
            selected: true,
            is_applied_tip,
            total_tx_count,
            tip_time,
            window_tx_count: None,
            window_interval: 0,
        });
    }
    let start_height = selected
        .height
        .saturating_sub(u32::try_from(window_block_count).unwrap_or(u32::MAX));
    let Some(start_id) = tree.node_at_height_from(selected_id, start_height) else {
        return Err(RpcError::Internal(
            "selected chain is missing the window ancestor".to_owned(),
        ));
    };
    let window_tx_count = window_tx_count_between(ctx, tree, start_id, selected_id, &branch_cache);
    let end_mtp = tree.median_time_past_at(selected_id).unwrap_or(0);
    let start_mtp = tree.median_time_past_at(start_id).unwrap_or(0);
    let window_interval = u64::from(end_mtp.saturating_sub(start_mtp));
    Ok(ChainTxStats {
        selected: true,
        is_applied_tip,
        total_tx_count,
        tip_time,
        window_tx_count,
        window_interval,
    })
}

pub(crate) fn getblockcount(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    typed_to_sonic(&v31::GetBlockCount(u64::from(ctx.chain.applied_height())))
}

pub(crate) fn getblockhash(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 1)?;
    let height = required_i64(params, 0, "height is required")?;
    let height = u32::try_from(height)
        .map_err(|_| RpcError::InvalidParameter("Block height out of range".to_owned()))?;
    ctx.chain
        .block_hash_at_height(height)
        .map(|hash| typed_to_sonic(&v31::GetBlockHash(hash.to_string_be())))
        .transpose()?
        .ok_or_else(|| RpcError::InvalidParameter("Block height out of range".to_owned()))
}

pub(crate) fn getbestblockhash(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    typed_to_sonic(&v31::GetBestBlockHash(
        ctx.chain.applied_hash().to_string_be(),
    ))
}

pub(crate) fn getblock(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 2)?;
    let hash = parse_hash(required_str(params, 0, "block hash is required")?)?;
    let verbosity = getblock_verbosity(params)?;
    let _render = if verbosity >= 2 {
        Some(ctx.try_acquire_block_render().ok_or_else(|| {
            RpcError::Misc("too many concurrent full-block reads; retry".to_owned())
        })?)
    } else {
        None
    };
    let record = if verbosity >= 2 && ctx.chain.block_undo_source.is_some() {
        ctx.chain.header_record(hash)
    } else {
        ctx.chain.block_by_hash(hash)
    }
    .ok_or(RpcError::NotFound("block not found"))?;
    if verbosity == 0 {
        let block_payload_hex = match ctx.chain.block_body_hex(&record) {
            Ok(Some(hex)) => hex,
            Ok(None) => {
                return Err(RpcError::Misc(
                    ctx.chain.block_unavailable_reason().to_owned(),
                ));
            }
            Err(error) => {
                log::warn!("block body read failed for {}: {error}", record.hash);
                return Err(RpcError::Misc("Block not found on disk".to_owned()));
            }
        };
        return typed_to_sonic(&v31::GetBlockVerboseZero(block_payload_hex));
    }
    block_verbose_typed(ctx, &record, true, verbosity)
}

pub(crate) fn getblockheader(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 2)?;
    let hash = parse_hash(required_str(params, 0, "block hash is required")?)?;
    let verbose = optional_bool(params, 1, true)?;
    let record = ctx
        .chain
        .block_by_hash(hash)
        .ok_or(RpcError::NotFound("block not found"))?;
    if !verbose {
        let header = decode_header(&record)?;
        return typed_to_sonic(&v31::GetBlockHeader(crate::render::header_hex(&header)));
    }
    block_verbose_typed(ctx, &record, false, 1)
}

fn blockstats_record(ctx: &Context, params: &Value) -> Result<BlockRecord, RpcError> {
    let target = params_array(params)?
        .first()
        .ok_or(RpcError::InvalidParams("hash_or_height is required"))?;
    let record = if let Some(height) = target.as_u64() {
        let height =
            u32::try_from(height).map_err(|_| RpcError::InvalidParams("height exceeds u32"))?;
        ctx.chain.block_by_height(height)
    } else if let Some(hash) = target.as_str() {
        let hash = parse_hash(hash)?;
        let record = ctx.chain.block_by_hash(hash);
        if let Some(record) = &record
            && ctx.chain.block_hash_at_height(record.height) != Some(hash)
        {
            return Err(RpcError::InvalidParams("Block is not in main chain"));
        }
        record
    } else {
        return Err(RpcError::InvalidType(
            "hash_or_height must be string or number".to_owned(),
        ));
    };
    record.ok_or(RpcError::NotFound("block not found"))
}

pub(crate) fn getblockstats(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 2)?;
    let record = blockstats_record(ctx, params)?;

    let (_bytes, block) = decode_block(ctx, &record)?;
    let height = record.height;
    let block_hash = record.hash;
    let subsidy_sat = bitcoin_rs_consensus::block_subsidy(
        height,
        ctx.chain.chain_network.subsidy_halving_interval(),
    );
    let mediantime = ctx
        .chain
        .median_time_past_for_hash(Hash256::from(block_hash))
        .unwrap_or(0);
    let fee_fields = compute_fee_fields(ctx, &block).map_err(crate::error::RpcError::from)?;
    let utxo_size_inc =
        utxo_size_inc_for_block(ctx, &block).map_err(crate::error::RpcError::from)?;
    let stats = aggregate_block_tx_stats(&block.txs);
    let txs = u64::try_from(block.txs.len()).unwrap_or(u64::MAX);
    let utxo_increase = i64::try_from(stats.outs)
        .unwrap_or(i64::MAX)
        .saturating_sub(i64::try_from(stats.ins).unwrap_or(i64::MAX));
    typed_to_sonic(&v31::GetBlockStats {
        average_fee: Some(fee_fields.avgfee),
        average_fee_rate: Some(fee_fields.avgfeerate),
        average_tx_size: Some(i64_saturated(stats.avgtxsize)),
        block_hash: Some(block_hash.to_string()),
        fee_rate_percentiles: Some(fee_fields.feerate_percentiles),
        height: Some(i64::from(height)),
        inputs: Some(i64_saturated(stats.ins)),
        max_fee: Some(fee_fields.maxfee),
        max_fee_rate: Some(fee_fields.maxfeerate),
        max_tx_size: Some(i64_saturated(stats.maxtxsize)),
        median_fee: Some(fee_fields.medianfee),
        median_time: Some(i64_saturated(u64::from(mediantime))),
        median_tx_size: Some(i64_saturated(stats.mediantxsize)),
        minimum_fee: Some(fee_fields.minfee),
        minimum_fee_rate: Some(fee_fields.minfeerate),
        minimum_tx_size: Some(i64_saturated(stats.mintxsize)),
        outputs: Some(i64_saturated(stats.outs)),
        subsidy: Some(subsidy_sat),
        segwit_total_size: Some(i64_saturated(stats.swtotal_size)),
        segwit_total_weight: Some(stats.swtotal_weight),
        segwit_txs: Some(i64_saturated(stats.swtxs)),
        time: Some(i64_saturated(u64::from(record.time))),
        total_out: Some(stats.total_out),
        total_size: Some(i64_saturated(stats.total_size)),
        total_weight: Some(stats.total_weight),
        total_fee: Some(fee_fields.totalfee),
        txs: Some(i64_saturated(txs)),
        utxo_increase: Some(i32_saturated(utxo_increase)),
        utxo_size_increase: Some(i32_saturated(utxo_size_inc)),
        utxo_increase_actual: None,
        utxo_size_increase_actual: None,
    })
}

struct BlockTxAggregate {
    ins: u64,
    outs: u64,
    total_out: u64,
    total_size: u64,
    total_weight: u64,
    swtxs: u64,
    swtotal_size: u64,
    swtotal_weight: u64,
    avgtxsize: u64,
    maxtxsize: u64,
    mintxsize: u64,
    mediantxsize: u64,
}

fn aggregate_block_tx_stats(txs: &[Tx]) -> BlockTxAggregate {
    let mut total_out = 0_u64;
    let mut total_size = 0_u64;
    let mut total_weight = 0_u64;
    let mut ins = 0_u64;
    let mut outs = 0_u64;
    let mut swtxs = 0_u64;
    let mut swtotal_size = 0_u64;
    let mut swtotal_weight = 0_u64;
    let mut tx_sizes = Vec::with_capacity(txs.len().saturating_sub(1));
    for (index, tx) in txs.iter().enumerate() {
        outs = outs.saturating_add(u64::try_from(tx.outputs.len()).unwrap_or(u64::MAX));
        if index == 0 {
            continue;
        }
        ins = ins.saturating_add(u64::try_from(tx.inputs.len()).unwrap_or(u64::MAX));
        for output in &tx.outputs {
            total_out = total_out.saturating_add(output.value.to_sat());
        }
        let tx_size = u64::try_from(tx.total_size()).unwrap_or(u64::MAX);
        let tx_weight = tx.weight();
        tx_sizes.push(tx_size);
        total_size = total_size.saturating_add(tx_size);
        total_weight = total_weight.saturating_add(tx_weight);
        if tx.inputs.iter().any(|input| !input.witness.is_empty()) {
            swtxs = swtxs.saturating_add(1);
            swtotal_size = swtotal_size.saturating_add(tx_size);
            swtotal_weight = swtotal_weight.saturating_add(tx_weight);
        }
    }

    let (avgtxsize, maxtxsize, mintxsize, mediantxsize) = if tx_sizes.is_empty() {
        (0_u64, 0_u64, 0_u64, 0_u64)
    } else {
        let non_coinbase = u64::try_from(tx_sizes.len()).unwrap_or(1);
        let avg = total_size / non_coinbase;
        let max = tx_sizes.iter().copied().max().unwrap_or(0);
        let min = tx_sizes.iter().copied().min().unwrap_or(0);
        let median = truncated_median(&mut tx_sizes);
        (avg, max, min, median)
    };

    BlockTxAggregate {
        ins,
        outs,
        total_out,
        total_size,
        total_weight,
        swtxs,
        swtotal_size,
        swtotal_weight,
        avgtxsize,
        maxtxsize,
        mintxsize,
        mediantxsize,
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
struct FeeFields {
    avgfee: u64,
    avgfeerate: u64,
    feerate_percentiles: [u64; 5],
    maxfee: u64,
    maxfeerate: u64,
    medianfee: u64,
    minfee: u64,
    minfeerate: u64,
    totalfee: u64,
}

fn resolve_per_tx_fees(ctx: &Context, block: &Block) -> Result<Vec<(u64, u64)>, TxQueryError> {
    let Some(derived_index) = ctx.indexes.derived_index.as_ref() else {
        return Err(TxQueryError::Unavailable(TxUnavailableCause::Other(
            "transaction index disabled".into(),
        )));
    };
    let tx_count = block.txs.len().saturating_sub(1);
    let mut fees = Vec::with_capacity(tx_count);
    for tx in block.txs.iter().skip(1) {
        let mut total_in = 0_u64;
        for input in &tx.inputs {
            match derived_index.outpoint_value(&input.previous_output) {
                Ok(Some(value)) => total_in = total_in.saturating_add(value),
                Ok(None) => {
                    return Err(TxQueryError::Unavailable(TxUnavailableCause::Other(
                        "input value missing from complete index".into(),
                    )));
                }
                Err(error) => return Err(error),
            }
        }
        let total_out = tx.outputs.iter().fold(0_u64, |sum, output| {
            sum.saturating_add(output.value.to_sat())
        });
        let Some(fee) = total_in.checked_sub(total_out) else {
            return Err(TxQueryError::Unavailable(TxUnavailableCause::Other(
                "negative fee".into(),
            )));
        };
        fees.push((fee, tx.weight()));
    }
    Ok(fees)
}

fn truncated_median(scores: &mut [u64]) -> u64 {
    if scores.is_empty() {
        return 0;
    }
    scores.sort_unstable();
    let n = scores.len();
    if n == 1 {
        return scores[0];
    }
    if n == 2 {
        return u64::midpoint(scores[0], scores[1]);
    }
    let lo = n / 4;
    let hi = n - lo;
    let slice = &scores[lo..hi];
    let m = slice.len();
    if m % 2 == 1 {
        slice[m / 2]
    } else {
        u64::midpoint(slice[m / 2 - 1], slice[m / 2])
    }
}

fn percentiles_by_weight(scores: &mut [(u64, u64)], total_weight: u64) -> [u64; 5] {
    if total_weight == 0 || scores.is_empty() {
        return [0; 5];
    }
    scores.sort_unstable_by_key(|score| score.0);
    let thresholds = [
        total_weight * 10 / 100,
        total_weight * 25 / 100,
        total_weight * 50 / 100,
        total_weight * 75 / 100,
        total_weight * 90 / 100,
    ];
    let mut result = [0_u64; 5];
    let mut cumulative = 0_u64;
    let mut index = 0;
    let n = scores.len();
    for (i, threshold) in thresholds.iter().enumerate() {
        while cumulative < *threshold && index < n {
            cumulative = cumulative.saturating_add(scores[index].1);
            index += 1;
        }
        result[i] = if cumulative < *threshold {
            scores[n - 1].0
        } else if index == 0 {
            scores[0].0
        } else {
            scores[index - 1].0
        };
    }
    result
}

fn compute_fee_fields(ctx: &Context, block: &Block) -> Result<FeeFields, TxQueryError> {
    if block.txs.len() <= 1 {
        return Ok(FeeFields::default());
    }
    let per_tx = resolve_per_tx_fees(ctx, block)?;
    if per_tx.is_empty() {
        return Ok(FeeFields::default());
    }

    let totalfee = per_tx
        .iter()
        .fold(0_u64, |sum, (fee, _weight)| sum.saturating_add(*fee));
    let total_weight = per_tx
        .iter()
        .fold(0_u64, |sum, (_fee, weight)| sum.saturating_add(*weight));
    let tx_count = u64::try_from(per_tx.len()).unwrap_or(1);
    let avgfee = totalfee / tx_count;
    let avgfeerate = totalfee
        .saturating_mul(4)
        .checked_div(total_weight)
        .unwrap_or(0);

    let mut fees = Vec::with_capacity(per_tx.len());
    let mut rates = Vec::with_capacity(per_tx.len());
    for (fee, weight) in &per_tx {
        fees.push(*fee);
        let rate = (*fee).saturating_mul(4).checked_div(*weight).unwrap_or(0);
        rates.push((rate, *weight));
    }

    let minfee = fees.iter().copied().min().unwrap_or(0);
    let maxfee = fees.iter().copied().max().unwrap_or(0);
    let medianfee = truncated_median(&mut fees);
    let minfeerate = rates.iter().map(|(rate, _weight)| *rate).min().unwrap_or(0);
    let maxfeerate = rates.iter().map(|(rate, _weight)| *rate).max().unwrap_or(0);
    let feerate_percentiles = percentiles_by_weight(&mut rates, total_weight);

    Ok(FeeFields {
        avgfee,
        avgfeerate,
        feerate_percentiles,
        maxfee,
        maxfeerate,
        medianfee,
        minfee,
        minfeerate,
        totalfee,
    })
}

const PER_UTXO_OVERHEAD: u64 = 36 + 4;

fn output_utxo_size(output: &TxOut) -> u64 {
    u64::try_from(output.consensus_size())
        .unwrap_or(u64::MAX)
        .saturating_add(PER_UTXO_OVERHEAD)
}

fn utxo_size_inc_for_block(ctx: &Context, block: &Block) -> Result<i64, TxQueryError> {
    let mut size_inc = 0_i64;
    for tx in &block.txs {
        for output in &tx.outputs {
            let added = i64::try_from(output_utxo_size(output)).unwrap_or(i64::MAX);
            size_inc = size_inc.saturating_add(added);
        }
    }
    if block.txs.len() <= 1 {
        return Ok(size_inc);
    }
    let Some(derived_index) = ctx.indexes.derived_index.as_ref() else {
        return Err(TxQueryError::Unavailable(TxUnavailableCause::Other(
            "transaction index disabled".into(),
        )));
    };
    for tx in block.txs.iter().skip(1) {
        for input in &tx.inputs {
            let Some(prev) = derived_index.transaction(&input.previous_output.txid)? else {
                return Err(TxQueryError::Unavailable(TxUnavailableCause::Other(
                    "input transaction missing from complete index".into(),
                )));
            };
            let Some(output) = prev
                .outputs
                .get(usize::try_from(input.previous_output.vout).unwrap_or(usize::MAX))
            else {
                return Err(TxQueryError::Unavailable(TxUnavailableCause::Other(
                    "input vout missing from complete index".into(),
                )));
            };
            let removed = i64::try_from(output_utxo_size(output)).unwrap_or(i64::MAX);
            size_inc = size_inc.saturating_sub(removed);
        }
    }
    Ok(size_inc)
}

pub(crate) fn pruneblockchain(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 1)?;
    let requested = required_u64(params, 0, "height is required")?;
    let requested_height =
        u32::try_from(requested).map_err(|_| RpcError::InvalidParams("height exceeds u32"))?;
    let Some(prune_service) = ctx.chain.prune_service.as_ref() else {
        return Err(RpcError::MethodDisabled("pruning is disabled"));
    };
    let applied = ctx.chain.applied_height();
    if requested_height > applied {
        return Err(RpcError::InvalidParams(
            "prune height cannot exceed applied tip",
        ));
    }
    let safe_prune_height = applied.saturating_sub(CORE_REORG_SAFETY_MARGIN);
    if requested_height > safe_prune_height {
        return Err(RpcError::InvalidParams(
            "prune height is within reorg safety margin",
        ));
    }
    let result = prune_service
        .prune_to_height(requested_height)
        .map_err(|err| RpcError::Internal(err.to_string()))?;
    typed_to_sonic(&v31::PruneBlockchain(i64::from(result.pruneheight)))
}

/// Core's hidden `syncwithvalidationinterfacequeue` (src/rpc/blockchain.cpp)
/// waits until the validation-interface queue has drained. This node has no
/// asynchronous callback queue between chain validation and the RPC surface:
/// the equivalents of Core's validation-interface consumers (mempool update,
/// block log, ZMQ publication, mining-generation signal) run synchronously
/// inside the committed chain transition itself
/// (`crates/node/src/chain_effects.rs` `on_connect`/`on_disconnect`). The
/// barrier is therefore the chain-transition mutex the transition authority
/// holds for the whole commit including those followers: acquiring a stable
/// read here waits out any in-flight p2p-driven transition before the null
/// reply is written, matching Core's queue-drained boundary. The wait is a
/// blocking request under bounded admission, and lock acquisition honors the
/// cancellation latch: a triggered latch or node shutdown answers -1 instead
/// of parking the connection. Declared deviations: ZMQ delivery to
/// subscribers is queued by the zeromq context's own I/O thread
/// (`zmq.publish_sequence` enqueues with DONTWAIT), and the background
/// derived-index reconcile loop (crates/index/src/runtime.rs) is woken
/// asynchronously — neither is awaited; index-backed reads have their own
/// catch-up fallback rather than relying on this call.
pub(crate) fn syncwithvalidationinterfacequeue(
    ctx: &Arc<Context>,
    params: &Value,
    cancellation: &bitcoin_rs_consensus::latch::LatchReader,
) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let _settled = loop {
        if cancellation.is_triggered() {
            return Err(RpcError::Misc(
                "Sync with validation interface queue interrupted".to_owned(),
            ));
        }
        if let Some(settled) = ctx
            .chain
            .chain_transition
            .try_lock_for(std::time::Duration::from_millis(50))
        {
            break settled;
        }
    };
    Ok(Value::new_null())
}

pub(crate) fn invalidateblock(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 1)?;
    let hash = parse_hash(required_str(params, 0, "block hash is required")?)?;
    let control = ctx
        .chain
        .chain_control
        .as_ref()
        .ok_or(RpcError::MethodDisabled("invalidateblock is unavailable"))?;
    match control.invalidate_block(hash) {
        Ok(()) => Ok(Value::new_null()),
        Err(ChainControlError::UnknownBlock) => Err(RpcError::NotFound("block not found")),
        Err(ChainControlError::Genesis) => Err(RpcError::InvalidParams(
            "cannot invalidate the genesis block",
        )),
        Err(ChainControlError::Interrupted) => {
            Err(RpcError::Misc("Block verification interrupted".to_owned()))
        }
        Err(ChainControlError::Unavailable) => Err(RpcError::Misc(
            "Chainstate is unavailable for verification".to_owned(),
        )),
        Err(ChainControlError::Failed(message)) => Err(RpcError::Internal(message)),
        Err(ChainControlError::InvalidRequest(message)) => Err(RpcError::InvalidParameter(message)),
    }
}

pub(crate) fn reconsiderblock(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 1)?;
    let hash = parse_hash(required_str(params, 0, "block hash is required")?)?;
    let control = ctx
        .chain
        .chain_control
        .as_ref()
        .ok_or(RpcError::MethodDisabled("reconsiderblock is unavailable"))?;
    match control.reconsider_block(hash) {
        Ok(()) => Ok(Value::new_null()),
        Err(ChainControlError::UnknownBlock) => Err(RpcError::NotFound("block not found")),
        Err(ChainControlError::InvalidRequest(message)) => Err(RpcError::InvalidParameter(message)),
        Err(ChainControlError::Failed(message)) => Err(RpcError::Internal(message)),
        Err(_) => Err(RpcError::Internal("could not reconsider block".to_owned())),
    }
}

pub(crate) fn verifychain(
    ctx: &Arc<Context>,
    params: &Value,
    cancellation: &bitcoin_rs_consensus::latch::LatchReader,
) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 2)?;
    let array = params_array(params)?;
    if cancellation.is_triggered() {
        return Err(RpcError::Misc("Block verification interrupted".to_owned()));
    }
    let parameter = |index: usize, name: &str, default: i64| -> Result<i64, RpcError> {
        let Some(value) = array.get(index).filter(|value| !value.is_null()) else {
            return Ok(default);
        };
        if !value.is_number() {
            return Err(super::wrong_type(index + 1, name, value, "number"));
        }
        value
            .as_i64()
            .or_else(|| value.as_u64().map(|_| i64::MAX))
            .ok_or_else(|| RpcError::Misc("JSON integer out of range".to_owned()))
    };
    let checklevel = i32::try_from(parameter(0, "checklevel", 3)?)
        .map_err(|_| RpcError::Misc("JSON integer out of range".to_owned()))?
        .clamp(0, 4);
    let depth = parameter(1, "nblocks", 6)?;
    let nblocks = match i32::try_from(depth) {
        Ok(depth) => u32::try_from(depth).unwrap_or(0),
        Err(_) => return Err(RpcError::Misc("JSON integer out of range".to_owned())),
    };
    let level = u8::try_from(checklevel).unwrap_or(4);
    if ctx.chain.closed_for_recovery.is_triggered() {
        return Err(RpcError::Misc(
            "Chainstate is unavailable for verification".to_owned(),
        ));
    }
    if ctx.chain.applied_tip.load_full().is_none() {
        return typed_to_sonic(&v31::VerifyChain(true));
    }
    let verified = ctx
        .chain
        .chain_control
        .as_ref()
        .map_or(Ok(false), |control| {
            control.verify_chain(level, nblocks, cancellation)
        })
        .map_err(|error| match error {
            ChainControlError::Interrupted => {
                RpcError::Misc("Block verification interrupted".to_owned())
            }
            ChainControlError::Unavailable => {
                RpcError::Misc("Chainstate is unavailable for verification".to_owned())
            }
            ChainControlError::UnknownBlock => RpcError::NotFound("block not found"),
            ChainControlError::Genesis => {
                RpcError::InvalidParams("cannot invalidate the genesis block")
            }
            ChainControlError::Failed(message) => RpcError::Internal(message),
            ChainControlError::InvalidRequest(message) => RpcError::InvalidParameter(message),
        })?;
    typed_to_sonic(&v31::VerifyChain(verified))
}

struct TxOutSetScan {
    stats: bitcoin_rs_storage::utxo::stats::CoinStats,
    txouts: usize,
    transactions: usize,
    set_hash: Option<(&'static str, String)>,
    disk_size: u64,
}

fn parse_txoutsetinfo_params(params: &Value) -> Result<&str, RpcError> {
    super::ensure_at_most_params(params, 3)?;
    let array = if params.is_null() {
        None
    } else {
        Some(params_array(params)?)
    };
    let hash_type = match array.and_then(|values| values.first()) {
        None => "hash_serialized_3",
        Some(value) if value.is_null() => "hash_serialized_3",
        Some(value) => value
            .as_str()
            .ok_or_else(|| RpcError::InvalidType("hash_type must be a string".to_owned()))?,
    };
    let specific_block = match array.and_then(|values| values.get(1)) {
        None => false,
        Some(value) if value.is_null() => false,
        Some(_) => true,
    };
    let _use_index = optional_bool(params, 2, true)?;
    if specific_block {
        return Err(RpcError::InvalidParameter(
            "Querying specific block heights requires coinstatsindex".to_owned(),
        ));
    }
    Ok(hash_type)
}

fn compute_txoutset_hash(
    stable: &bitcoin_rs_storage::utxo::UtxoSetView<'_>,
    stats: &bitcoin_rs_storage::utxo::stats::CoinStats,
    hash_type: &str,
    cancelled: &dyn Fn() -> bool,
) -> Result<Option<(&'static str, String)>, RpcError> {
    match hash_type {
        "hash_serialized_3" => {
            let hash = stable
                .hash_serialized_3_cancellable(cancelled)
                .map_err(txoutset_walk_error)?;
            Ok(Some(("hash_serialized_3", hash.to_string_be())))
        }
        "muhash" => Ok(Some((
            "muhash",
            stats.muhash.finalize_hash().to_string_be(),
        ))),
        "none" => Ok(None),
        _ => Err(RpcError::InvalidParams(
            "hash_type must be one of: hash_serialized_3, muhash, none",
        )),
    }
}

fn txoutset_walk_error(error: bitcoin_rs_storage::utxo::UtxoError) -> RpcError {
    match error {
        bitcoin_rs_storage::utxo::UtxoError::Cancelled => {
            RpcError::Misc("gettxoutsetinfo interrupted".to_owned())
        }
        error => RpcError::Internal(error.to_string()),
    }
}

fn scan_txoutset_view(
    ctx: &Context,
    view: &AppliedView,
    hash_type: &str,
    cancelled: &dyn Fn() -> bool,
) -> Result<TxOutSetScan, RpcError> {
    if cancelled() {
        return Err(RpcError::Misc("gettxoutsetinfo interrupted".to_owned()));
    }
    let want_muhash = hash_type == "muhash";
    ctx.chain
        .utxo
        .with_stable_view(|stable| {
            let stats = bitcoin_rs_storage::utxo::stats::scan_coin_stats_cancellable(
                stable,
                view.height(),
                want_muhash,
                cancelled,
            )
            .map_err(txoutset_walk_error)?;
            let set_hash = compute_txoutset_hash(stable, &stats, hash_type, cancelled)?;
            let disk_size =
                u64::try_from(stable.memory_report().accounted_bytes()).unwrap_or(u64::MAX);
            Ok(TxOutSetScan {
                stats,
                txouts: stable.len(),
                transactions: stable.record_count(),
                set_hash,
                disk_size,
            })
        })
        .map_err(txoutset_walk_error)?
}

fn execute_txoutset_scan(
    ctx: &Context,
    hash_type: &str,
    permit: &bitcoin_rs_storage::utxo::scan::UtxoScanPermit<'_>,
    cancellation: &bitcoin_rs_consensus::latch::LatchReader,
) -> Result<(AppliedView, TxOutSetScan), RpcError> {
    let cancelled = || permit.aborted() || cancellation.is_triggered();
    for _ in 0..4 {
        let view = ctx.chain.applied_view();
        let scanned = scan_txoutset_view(ctx, &view, hash_type, &cancelled)?;
        if ctx.chain.applied_view().tip() == view.tip() {
            return Ok((view, scanned));
        }
    }
    ctx.chain.with_stable_chainstate(|| {
        let view = ctx.chain.applied_view();
        let scanned = scan_txoutset_view(ctx, &view, hash_type, &cancelled)?;
        Ok((view, scanned))
    })
}

fn format_txoutsetinfo_response(
    ctx: &Context,
    view: &AppliedView,
    scan: TxOutSetScan,
) -> Result<Value, RpcError> {
    let applied_height = view.height();
    let best_block = view.hash(ctx.chain.chain_network);
    let (hash_serialized_3, muhash) = scan.set_hash.map_or((None, None), |(name, hash)| {
        if name == "hash_serialized_3" {
            (Some(hash), None)
        } else {
            (None, Some(hash))
        }
    });
    typed_to_sonic_omitting_nulls(&v31::GetTxOutSetInfo {
        height: i64::from(applied_height),
        best_block: best_block.to_string_be(),
        transactions: Some(i64_saturated(scan.transactions)),
        tx_outs: i64_saturated(u64::try_from(scan.txouts).unwrap_or(u64::MAX)),
        bogo_size: i64_saturated(scan.stats.bogo_size),
        hash_serialized_3,
        disk_size: Some(i64_saturated(scan.disk_size)),
        total_amount: sat_to_btc(scan.stats.total_amount),
        muhash,
        total_unspendable_amount: None,
        block_info: None,
    })
}

pub(crate) fn gettxoutsetinfo(
    ctx: &Arc<Context>,
    params: &Value,
    cancellation: &bitcoin_rs_consensus::latch::LatchReader,
) -> Result<Value, RpcError> {
    let hash_type = parse_txoutsetinfo_params(params)?;
    let scan_permit = ctx.chain.utxo.reserve_scan().map_err(|error| match error {
        bitcoin_rs_storage::utxo::scan::UtxoScanError::InProgress => {
            RpcError::InvalidParameter("a UTXO-wide scan is already running".to_owned())
        }
        error => RpcError::Internal(error.to_string()),
    })?;
    let (view, scan) = execute_txoutset_scan(ctx, hash_type, &scan_permit, cancellation)?;
    format_txoutsetinfo_response(ctx, &view, scan)
}

fn block_filter_index_message(error: TxQueryError) -> String {
    match error {
        TxQueryError::Retry(_)
        | TxQueryError::ExpiredView
        | TxQueryError::Unavailable(TxUnavailableCause::CapabilityUnpublished(_)) => {
            "Block filter index is still catching up; retry later".to_owned()
        }
        TxQueryError::Unavailable(cause) => format!("Block filter index unavailable: {cause}"),
        TxQueryError::Storage(reason) => format!("Block filter index unavailable: {reason}"),
    }
}

pub(crate) fn getblockfilter(
    ctx: &Arc<Context>,
    params: &Value,
    cancellation: &bitcoin_rs_consensus::latch::LatchReader,
) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 2)?;
    let hash =
        parse_hash(required_str(params, 0, "block hash is required")?).map_err(
            |error| match error {
                RpcError::InvalidParams(message) => RpcError::InvalidParameter(message.into()),
                error => error,
            },
        )?;
    let args = params_array(params)?;
    if let Some(kind) = args.get(1).filter(|value| !value.is_null()) {
        let kind = kind
            .as_str()
            .ok_or_else(|| RpcError::InvalidType("filtertype must be a string".into()))?;
        if kind != "basic" {
            return Err(RpcError::InvalidAddressOrKey("Unknown filtertype".into()));
        }
    }
    if ctx.chain.block_tree.read().lookup(hash).is_none() {
        return Err(RpcError::NotFound("Block not found"));
    }
    let index = ctx
        .indexes
        .compact_filters
        .as_ref()
        .ok_or_else(|| RpcError::Misc("Index is not enabled for filtertype basic".into()))?;
    let mut result = index.block_filter(hash);
    for delay in [10, 20, 40, 80, 160] {
        if !matches!(
            result,
            Err(
                TxQueryError::Retry(bitcoin_rs_index::RetryReason::PendingCapabilityCoverage(_))
                    | TxQueryError::Unavailable(TxUnavailableCause::CapabilityUnpublished(_))
            )
        ) {
            break;
        }
        crossbeam_channel::select! {
            recv(cancellation.closed()) -> _ => return Err(RpcError::Misc(
                "Block filter query interrupted".to_owned(),
            )),
            default(std::time::Duration::from_millis(delay)) => {}
        }
        result = index.block_filter(hash);
    }
    let filter = result
        .map_err(|error| RpcError::Misc(block_filter_index_message(error)))?
        .ok_or_else(|| {
            RpcError::Misc(
                "Filter not found. This could be because the block was not connected to the active chain."
                    .into(),
            )
        })?;
    Ok(json!({
        "filter": filter.filter.to_lower_hex_string(),
        "header": Hash256::from_le_bytes(&filter.header).to_string_be(),
    }))
}

pub(crate) fn getindexinfo(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 1)?;
    let index_name = if params.is_null() {
        None
    } else if let Some(array) = params.as_array() {
        if array.is_empty() {
            None
        } else {
            Some(required_str(params, 0, "index_name must be a string")?.to_owned())
        }
    } else {
        return Err(RpcError::InvalidParams("params must be null or array"));
    };

    let txindex_entry = ctx
        .indexes
        .derived_index
        .as_ref()
        .filter(|_| index_name.as_deref().is_none_or(|name| name == "txindex"))
        .map(|derived_index| derived_index.index_info())
        .transpose()?;
    let txindex_entry = txindex_entry.map(|info| {
        tracing::debug!(
            applied_height = info.applied_height,
            verified_height = info.verified_height,
            coverage_height = info.coverage_height,
            "txindex three positions"
        );
        v31::GetIndexInfoName {
            synced: info.synced,
            best_block_height: info.best_block_height,
        }
    });
    let mut indexes = alloc::collections::BTreeMap::new();
    if let Some(entry) = txindex_entry {
        indexes.insert("txindex".to_owned(), entry);
    }
    if index_name
        .as_deref()
        .is_none_or(|name| name == "basic block filter index")
        && let Some(entry) = ctx
            .indexes
            .compact_filters
            .as_ref()
            .map(|filters| {
                filters
                    .filter_index_info()
                    .map(|info| v31::GetIndexInfoName {
                        synced: info.synced,
                        best_block_height: info.best_block_height,
                    })
                    .map_err(|error| RpcError::Internal(block_filter_index_message(error)))
            })
            .transpose()?
    {
        indexes.insert("basic block filter index".to_owned(), entry);
    }
    let selected = match index_name {
        None => indexes,
        Some(name) => {
            let mut selected = alloc::collections::BTreeMap::new();
            if let Some(entry) = indexes.remove(&name) {
                selected.insert(name, entry);
            }
            selected
        }
    };
    typed_to_sonic(&v31::GetIndexInfo(selected))
}

pub(crate) fn getcapabilities(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let snapshot = bitcoin_rs_index::txindex_snapshot(ctx.indexes.derived_index_status.as_deref());
    Ok(json!({ "capabilities": snapshot.capabilities }))
}

const MAX_SCAN_DESCRIPTOR_BYTES: usize = 16_384;
const MAX_SCAN_INPUT_BYTES: usize = 1_048_576;
const MAX_SCAN_ANCESTRY_STEPS: usize = 2_000_000;
const MAX_SCAN_RESPONSE_BYTES: usize = 16 * 1_048_576;

pub(crate) fn scantxoutset(
    ctx: &Arc<Context>,
    params: &Value,
    cancellation: &bitcoin_rs_consensus::latch::LatchReader,
) -> Result<Value, RpcError> {
    let (action, objects) = scan_arguments(params)?;
    match action {
        "start" => {
            let permit = ctx
                .chain
                .utxo
                .reserve_scan()
                .map_err(|error| scan_error(&error))?;
            let objects = objects.ok_or_else(|| {
                RpcError::Misc("scanobjects argument is required for the start action".into())
            })?;
            let scripts = parse_scan_scripts(ctx.chain.chain_network, objects, || {
                permit
                    .cancelled(|| cancellation.is_triggered())
                    .map_err(|error| scan_error(&error))
            })?;
            scantxoutset_scan(ctx, &permit, &scripts, cancellation)
        }
        "abort" => Ok(json!(ctx.chain.utxo.abort_scan())),
        "status" => Ok(ctx
            .chain
            .utxo
            .scan_progress()
            .map_or_else(Value::new_null, |progress| json!({"progress": progress}))),
        _ => Err(RpcError::InvalidParameter(format!(
            "Invalid action '{action}'"
        ))),
    }
}

fn scan_arguments(params: &Value) -> Result<(&str, Option<&sonic_rs::Array>), RpcError> {
    let array = params_array(params)?;
    super::ensure_at_most_params(params, 2)?;
    let (action, objects) = (array.first(), array.get(1));
    let action = action
        .ok_or_else(|| RpcError::Misc("scantxoutset \"action\" ( [scanobjects,...] )".into()))?;
    let action = action
        .as_str()
        .ok_or_else(|| super::wrong_type(1, "action", action, "string"))?;
    let objects = objects
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_array()
                .ok_or_else(|| super::wrong_type(2, "scanobjects", value, "array"))
        })
        .transpose()?;
    Ok((action, objects))
}

fn scan_error(error: &bitcoin_rs_storage::utxo::scan::UtxoScanError) -> RpcError {
    match error {
        bitcoin_rs_storage::utxo::scan::UtxoScanError::InProgress => {
            RpcError::ScanInProgress(error.to_string())
        }
        _ => RpcError::Misc(error.to_string()),
    }
}

fn scantxoutset_scan(
    ctx: &Context,
    permit: &bitcoin_rs_storage::utxo::scan::UtxoScanPermit<'_>,
    scan_scripts: &std::collections::BTreeMap<Vec<u8>, String>,
    cancellation: &bitcoin_rs_consensus::latch::LatchReader,
) -> Result<Value, RpcError> {
    let scripts = scan_scripts.keys().cloned().collect();
    let (applied, complete, mut scan) = loop {
        if permit
            .cancelled(|| cancellation.is_triggered())
            .map_err(|error| scan_error(&error))?
        {
            break (
                ctx.chain.applied_view(),
                false,
                bitcoin_rs_storage::utxo::UtxoScan::default(),
            );
        }
        if let Some(transition) = ctx
            .chain
            .chain_transition
            .try_lock_for(std::time::Duration::from_millis(50))
        {
            let snapshot =
                ctx.chain.utxo.scan_coin_snapshot().map_err(|error| {
                    RpcError::Misc(format!("UTXO scan snapshot failed: {error}"))
                })?;
            let applied = ctx.chain.applied_view();
            drop(transition);
            let (complete, scan) = permit
                .scan_snapshot(&*snapshot, &scripts, || cancellation.is_triggered())
                .map_err(|error| scan_error(&error))?;
            break (applied, complete, scan);
        }
    };
    let cancelled = || {
        permit
            .cancelled(|| cancellation.is_triggered())
            .map_err(|error| scan_error(&error))
    };
    let mut complete = complete;
    let hashes = scan_ancestry(ctx, &scan, &applied, cancelled, MAX_SCAN_ANCESTRY_STEPS)?;
    let hashes = if let Some(hashes) = hashes {
        hashes
    } else {
        complete = false;
        scan.unspents.clear();
        std::collections::BTreeMap::new()
    };
    if cancelled()? {
        complete = false;
        scan.unspents.clear();
    }
    scan.unspents.sort_unstable_by_key(|coin| {
        let outpoint = coin.outpoint;
        let txid = outpoint.txid;
        (Hash256::from(txid).to_le_bytes(), outpoint.vout)
    });
    let (unspents, total_amount, projected) =
        scan_unspents(&scan, scan_scripts, &hashes, applied.height(), cancelled)?;
    let mut result = typed_to_sonic(&v31::ScanTxOutSetStart {
        success: complete && projected && !cancelled()?,
        tx_outs: u64::try_from(scan.txouts).unwrap_or(u64::MAX),
        height: u64::from(applied.height()),
        best_block: applied.hash(ctx.chain.chain_network).to_string_be(),
        unspents,
        total_amount: sat_to_btc(total_amount),
    })?;
    if cancelled()?
        && let Some(object) = result.as_object_mut()
    {
        let _ = object.insert("success", json!(false));
    }
    Ok(result)
}

fn scan_ancestry(
    ctx: &Context,
    scan: &bitcoin_rs_storage::utxo::UtxoScan,
    applied: &AppliedView,
    cancelled: impl Fn() -> Result<bool, RpcError>,
    max_steps: usize,
) -> Result<Option<std::collections::BTreeMap<u32, Hash256>>, RpcError> {
    let mut heights = scan
        .unspents
        .iter()
        .map(|coin| coin.height)
        .collect::<std::collections::BTreeSet<_>>();
    let mut hashes = std::collections::BTreeMap::new();
    if heights.remove(&applied.height()) {
        hashes.insert(applied.height(), applied.hash(ctx.chain.chain_network));
    }
    if heights.is_empty() {
        return Ok(Some(hashes));
    }
    let unavailable = || RpcError::Misc("scan block ancestry is unavailable".into());
    let tip = applied.tip().ok_or_else(unavailable)?;
    let tree = loop {
        if cancelled()? {
            return Ok(None);
        }
        if let Some(tree) = ctx
            .chain
            .block_tree
            .try_read_for(std::time::Duration::from_millis(50))
        {
            break tree;
        }
    };
    let mut cursor = tip.tip_id;
    let mut previous_height = None;
    for steps in 0..max_steps {
        if steps.is_multiple_of(256) && cancelled()? {
            return Ok(None);
        }
        let node = tree.node(cursor).map_err(|_| unavailable())?;
        if (steps == 0 && (node.hash != tip.hash || node.height != tip.height))
            || previous_height.is_some_and(|height| node.height >= height)
        {
            return Err(unavailable());
        }
        if heights.remove(&node.height) {
            hashes.insert(node.height, node.hash);
            if heights.is_empty() {
                return Ok(Some(hashes));
            }
        }
        if heights.last().is_some_and(|height| *height > node.height) {
            return Err(unavailable());
        }
        previous_height = Some(node.height);
        cursor = node.parent.ok_or_else(unavailable)?;
    }
    Err(RpcError::Misc(
        "UTXO scan limit exceeded: 2 million ancestry steps".into(),
    ))
}

fn parse_scan_scripts(
    network: Network,
    scanobjects: &sonic_rs::Array,
    cancelled: impl Fn() -> Result<bool, RpcError>,
) -> Result<std::collections::BTreeMap<Vec<u8>, String>, RpcError> {
    if scanobjects.len() > bitcoin_rs_storage::utxo::scan::MAX_SCAN_SCRIPTS {
        return Err(RpcError::InvalidParameter(
            "At most 1024 scan descriptors are supported".into(),
        ));
    }
    let mut descriptors = Vec::with_capacity(scanobjects.len());
    let mut input_bytes = 0usize;
    let mut script_count = 0usize;
    for scanobject in scanobjects {
        if cancelled()? {
            return Ok(std::collections::BTreeMap::new());
        }
        let (descriptor, range) = scanobject_descriptor(scanobject)?;
        let range = range.map(parse_derivation_range).transpose()?;
        input_bytes = input_bytes.saturating_add(descriptor.len());
        if descriptor.len() > MAX_SCAN_DESCRIPTOR_BYTES || input_bytes > MAX_SCAN_INPUT_BYTES {
            return Err(RpcError::InvalidParameter(
                "Scan descriptor byte limit exceeded".into(),
            ));
        }
        let descriptor = scan_descriptor(descriptor, range, network)?;
        script_count = script_count.saturating_add(descriptor.script_count());
        if script_count > bitcoin_rs_storage::utxo::scan::MAX_SCAN_SCRIPTS {
            return Err(RpcError::InvalidParameter(
                "At most 1024 scan script expansions are supported".into(),
            ));
        }
        descriptors.push(descriptor);
    }
    let mut scripts = std::collections::BTreeMap::new();
    let mut script_bytes = 0usize;
    for descriptor in descriptors {
        if cancelled()? {
            break;
        }
        descriptor.expand(
            &cancelled,
            |ScanScript {
                 script_pubkey,
                 desc,
             }| {
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    scripts.entry(script_pubkey)
                {
                    script_bytes += entry.key().len();
                    if script_bytes > bitcoin_rs_storage::utxo::scan::MAX_SCAN_SCRIPT_BYTES {
                        return Err(RpcError::InvalidParameter(
                            "Scan script byte limit exceeded".into(),
                        ));
                    }
                    entry.insert(desc);
                }
                Ok(())
            },
        )?;
    }
    Ok(scripts)
}

fn scanobject_descriptor(scanobject: &Value) -> Result<(&str, Option<&Value>), RpcError> {
    if let Some(descriptor) = scanobject.as_str() {
        return Ok((descriptor, None));
    }
    let object = scanobject.as_object().ok_or_else(|| {
        RpcError::InvalidParameter("Scan object needs to be either a string or an object".into())
    })?;
    let descriptor = object
        .get(&"desc")
        .filter(|value| !value.is_null())
        .ok_or_else(|| {
            RpcError::InvalidParameter("Descriptor needs to be provided in scan object".into())
        })?;
    let descriptor = descriptor
        .as_str()
        .ok_or_else(|| super::wrong_type_plain(descriptor, "string"))?;
    let range = object.get(&"range").filter(|value| !value.is_null());
    Ok((descriptor, range))
}

fn scan_unspents(
    scan: &bitcoin_rs_storage::utxo::UtxoScan,
    descs: &std::collections::BTreeMap<Vec<u8>, String>,
    hashes: &std::collections::BTreeMap<u32, Hash256>,
    applied_height: u32,
    cancelled: impl Fn() -> Result<bool, RpcError>,
) -> Result<(Vec<v31::ScanTxOutSetUnspent>, u64, bool), RpcError> {
    let mut total_amount = 0_u64;
    let mut response_bytes = 0usize;
    let mut unspents = Vec::with_capacity(scan.unspents.len());
    for utxo in &scan.unspents {
        if cancelled()? {
            return Ok((unspents, total_amount, false));
        }
        let desc = descs
            .get(utxo.txout.script_pubkey.as_slice())
            .ok_or_else(|| RpcError::Internal("scan matched an unknown script".into()))?;
        response_bytes += desc.len() + utxo.txout.script_pubkey.len() * 2 + 1024;
        if response_bytes > MAX_SCAN_RESPONSE_BYTES {
            return Err(RpcError::Misc(
                "UTXO scan limit exceeded: 16 MiB response budget".into(),
            ));
        }
        let outpoint = utxo.outpoint;
        let txid = outpoint.txid;
        let block_hash = hashes
            .get(&utxo.height)
            .ok_or_else(|| RpcError::Misc("scan block ancestry is unavailable".into()))?;
        unspents.push(v31::ScanTxOutSetUnspent {
            txid: txid.to_string(),
            vout: outpoint.vout,
            script_pubkey: utxo.txout.script_pubkey.to_lower_hex_string(),
            descriptor: desc.clone(),
            amount: sat_to_btc(utxo.txout.value.to_sat()),
            coinbase: utxo.coinbase,
            height: u64::from(utxo.height),
            block_hash: block_hash.to_string(),
            confirmations: scan_confirmations(applied_height, utxo.height),
        });
        total_amount = total_amount
            .checked_add(utxo.txout.value.to_sat())
            .ok_or_else(|| RpcError::Internal("scan amount overflow".into()))?;
    }
    Ok((unspents, total_amount, !cancelled()?))
}

fn scan_confirmations(applied_height: u32, output_height: u32) -> u64 {
    if output_height > applied_height {
        0
    } else {
        u64::from(applied_height - output_height) + 1
    }
}

fn getblock_verbosity(params: &Value) -> Result<u64, RpcError> {
    let Some(value) = params_array(params)?.get(1) else {
        return Ok(1);
    };
    if value.is_null() {
        return Ok(1);
    }
    if let Some(verbose) = value.as_bool() {
        return Ok(u64::from(verbose));
    }
    if let Some(verbosity) = value.as_i64() {
        let Ok(verbosity) = i32::try_from(verbosity) else {
            return Err(RpcError::Misc("JSON integer out of range".to_owned()));
        };
        return Ok(match verbosity {
            ..=0 => 0,
            1 => 1,
            2 => 2,
            _ => 3,
        });
    }
    if value.is_number() {
        return Err(RpcError::Misc("JSON integer out of range".to_owned()));
    }
    Err(RpcError::InvalidType(
        "verbosity must be number or boolean".to_owned(),
    ))
}

fn parse_hash(value: &str) -> Result<Hash256, RpcError> {
    Hash256::from_str(value).map_err(|_| RpcError::InvalidParams("hash must be 64 hex characters"))
}

pub(super) fn confirmations(ctx: &Context, view: &AppliedView, hash: Hash256, height: u32) -> i64 {
    let Some(tip) = view.tip() else {
        return -1;
    };
    if height > tip.height {
        return -1;
    }
    let active_hash = if height == tip.height {
        Some(tip.hash)
    } else {
        let tree = ctx.chain.block_tree.read();
        tree.node_at_height_from(tip.tip_id, height)
            .and_then(|id| tree.node(id).ok().map(|node| node.hash))
    };
    let on_active = active_hash == Some(hash);
    crate::render::confirmations(view.height(), height, on_active)
}

fn block_verbose_typed(
    ctx: &Context,
    record: &BlockRecord,
    include_block_fields: bool,
    verbosity: u64,
) -> Result<Value, RpcError> {
    let header = decode_header(record)?;
    let hash = Hash256::from(record.hash);
    let view = ctx.chain.applied_view();
    let facts = BlockHeaderRenderFacts {
        confirmations: confirmations(ctx, &view, hash, record.height),
        mediantime: ctx.chain.median_time_past_for_hash(hash).unwrap_or(0),
        chainwork_hex: ctx
            .chain
            .chain_work_hex_for_hash(hash)
            .unwrap_or_else(|| "00".to_owned()),
        next_block_hash: (confirmations(ctx, &view, hash, record.height) > 0)
            .then(|| {
                record
                    .height
                    .checked_add(1)
                    .and_then(|next| ctx.chain.active_hash_in_view(&view, next))
            })
            .flatten()
            .map(BlockHash::from),
    };
    if !include_block_fields {
        return render_block_header_verbose(ctx, record, &header, facts);
    }
    render_block_body_verbose(ctx, record, &header, &view, facts, verbosity)
}

fn render_block_body_verbose(
    ctx: &Context,
    record: &BlockRecord,
    header: &Header,
    view: &AppliedView,
    facts: BlockHeaderRenderFacts,
    verbosity: u64,
) -> Result<Value, RpcError> {
    let (block, spent) = block_with_spends(ctx, record, view, verbosity)?;
    let coinbase_tx = convert::coinbase_transaction_typed(block.txs.first())
        .ok_or_else(|| RpcError::Internal("block has no coinbase transaction".to_owned()))?;
    let coinbase_version = u32::from_le_bytes(coinbase_tx.version.to_le_bytes());
    let mut value = if verbosity < 2 {
        typed_to_sonic(&v31::GetBlockVerboseOne {
            hash: record.hash.to_string(),
            confirmations: facts.confirmations,
            size: i64_saturated(block.total_size()),
            stripped_size: Some(i64_saturated(block.stripped_size())),
            weight: block.weight(),
            coinbase_tx,
            height: i64::from(record.height),
            version: header.version,
            version_hex: format!("{:08x}", u32::from_le_bytes(header.version.to_le_bytes())),
            merkle_root: header.merkle_root.to_string_be(),
            tx: block.txs.iter().map(|tx| tx.txid().to_string()).collect(),
            time: i64::from(header.time),
            median_time: Some(i64_saturated(u64::from(facts.mediantime))),
            nonce: i64::from(header.nonce),
            bits: format!("{:08x}", header.bits),
            target: compact_target_hex(header.bits),
            difficulty: ctx.chain.difficulty_for_bits(header.bits),
            chain_work: facts.chainwork_hex,
            n_tx: i64_saturated(record.tx_count),
            previous_block_hash: Some(header.prev_blockhash.to_string()),
            next_block_hash: facts.next_block_hash.map(|hash| hash.to_string()),
        })?
    } else {
        let base = v31::GetBlockVerboseTwo {
            hash: record.hash.to_string(),
            confirmations: facts.confirmations,
            size: i64_saturated(block.total_size()),
            stripped_size: Some(i64_saturated(block.stripped_size())),
            weight: block.weight(),
            coinbase_tx,
            height: i64::from(record.height),
            version: header.version,
            version_hex: format!("{:08x}", u32::from_le_bytes(header.version.to_le_bytes())),
            merkle_root: header.merkle_root.to_string_be(),
            tx: Vec::new(),
            time: i64::from(header.time),
            median_time: Some(i64_saturated(u64::from(facts.mediantime))),
            nonce: i64::from(header.nonce),
            bits: format!("{:08x}", header.bits),
            target: compact_target_hex(header.bits),
            difficulty: ctx.chain.difficulty_for_bits(header.bits),
            chain_work: facts.chainwork_hex,
            n_tx: i64_saturated(block.txs.len()),
            previous_block_hash: (record.height > 0).then(|| header.prev_blockhash.to_string()),
            next_block_hash: facts.next_block_hash.map(|hash| hash.to_string()),
        };
        render_detailed_block(
            &base,
            &block,
            spent.as_deref(),
            verbosity,
            ctx.chain.chain_network,
        )?
    };
    let coinbase = value
        .as_object_mut()
        .ok_or_else(|| RpcError::Internal("typed block response is not an object".to_owned()))?
        .get_mut(&"coinbase_tx")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| RpcError::Internal("typed block coinbase is not an object".to_owned()))?;
    let _ = coinbase.insert("version", json!(coinbase_version));
    Ok(value)
}

struct BlockHeaderRenderFacts {
    confirmations: i64,
    mediantime: u32,
    chainwork_hex: String,
    next_block_hash: Option<BlockHash>,
}

fn render_block_header_verbose(
    ctx: &Context,
    record: &BlockRecord,
    header: &Header,
    facts: BlockHeaderRenderFacts,
) -> Result<Value, RpcError> {
    typed_to_sonic(&v31::GetBlockHeaderVerbose {
        hash: record.hash.to_string(),
        confirmations: facts.confirmations,
        height: i64::from(record.height),
        version: header.version,
        version_hex: format!("{:08x}", u32::from_le_bytes(header.version.to_le_bytes())),
        merkle_root: header.merkle_root.to_string_be(),
        time: i64::from(header.time),
        median_time: i64_saturated(u64::from(facts.mediantime)),
        nonce: i64::from(header.nonce),
        bits: format!("{:08x}", header.bits),
        target: compact_target_hex(header.bits),
        difficulty: ctx.chain.difficulty_for_bits(header.bits),
        chain_work: facts.chainwork_hex,
        n_tx: u32::try_from(record.tx_count).unwrap_or(u32::MAX),
        previous_block_hash: Some(header.prev_blockhash.to_string()),
        next_block_hash: facts.next_block_hash.map(|hash| hash.to_string()),
    })
}

type SpentCoins = Vec<Vec<bitcoin_rs_storage::utxo::UtxoCoin>>;

pub(super) fn block_with_spends(
    ctx: &Context,
    record: &BlockRecord,
    view: &AppliedView,
    verbosity: u64,
) -> Result<(Block, Option<SpentCoins>), RpcError> {
    if verbosity >= 2
        && let Some(source) = &ctx.chain.block_undo_source
    {
        let result = source
            .block_spends(record.hash.into(), view.hash(ctx.chain.chain_network))
            .map_err(block_spends_error)?;
        let spent = match result.spent {
            Ok(spent) => Some(spent),
            Err(
                bitcoin_rs_storage::utxo::contract::HistoryUnavailable::Missing
                | bitcoin_rs_storage::utxo::contract::HistoryUnavailable::Pruned { .. },
            ) => None,
            Err(reason) => {
                return Err(block_spends_error(
                    bitcoin_rs_storage::utxo::contract::BlockSpendsError::History(reason),
                ));
            }
        };
        if spent
            .as_ref()
            .is_some_and(|rows| rows.len() != result.block.txs.len())
        {
            return Err(RpcError::CoreInternal(
                "block undo transaction count differs".to_owned(),
            ));
        }
        return Ok((result.block, spent));
    }
    let (_, block) = decode_block(ctx, record)?;
    Ok((block, None))
}

fn block_spends_error(error: bitcoin_rs_storage::utxo::contract::BlockSpendsError) -> RpcError {
    use bitcoin_rs_storage::utxo::contract::{
        BlockSpendsError as E, BoundedReadError, HistoryUnavailable,
    };
    match error {
        E::UnknownBlock => RpcError::InvalidAddressOrKey("Block not found".to_owned()),
        E::History(HistoryUnavailable::Pruned { .. }) => RpcError::Misc("Block not available (pruned data)".to_owned()),
        E::History(HistoryUnavailable::Missing)
        | E::BodyRead(BoundedReadError::Storage(_))
        | E::BodyRead(BoundedReadError::CorruptFrame(_)) => RpcError::Misc("Block not found on disk".to_owned()),
        E::Undo(_)
        | E::Corrupt(_)
        | E::BoundedRead(BoundedReadError::Storage(_))
        | E::BoundedRead(BoundedReadError::CorruptFrame(_)) => RpcError::CoreInternal(
            "Undo data expected but can't be read. This could be due to disk corruption or a conflict with a pruning event.".to_owned()),
        other => RpcError::Misc(other.to_string()),
    }
}

pub(super) fn block_with_spends_for_transaction(
    ctx: &Context,
    record: &BlockRecord,
    view: &AppliedView,
) -> Result<(Block, Option<SpentCoins>), RpcError> {
    if let Some(source) = &ctx.chain.block_undo_source {
        let result = source
            .block_spends(record.hash.into(), view.hash(ctx.chain.chain_network))
            .map_err(|error| {
                if matches!(
                    &error,
                    bitcoin_rs_storage::utxo::contract::BlockSpendsError::BodyRead(_)
                ) {
                    log::error!("block body read failed for {}: {error}", record.hash);
                    RpcError::CoreInternal(
                        "Block data expected but can't be read. This could be due to disk corruption or a conflict with a pruning event."
                            .to_owned(),
                    )
                } else {
                    block_spends_error(error)
                }
            })?;
        let spent = match result.spent {
            Ok(spent) => Some(spent),
            Err(
                bitcoin_rs_storage::utxo::contract::HistoryUnavailable::Missing
                | bitcoin_rs_storage::utxo::contract::HistoryUnavailable::Pruned { .. },
            ) => None,
            Err(reason) => {
                return Err(block_spends_error(
                    bitcoin_rs_storage::utxo::contract::BlockSpendsError::History(reason),
                ));
            }
        };
        if spent
            .as_ref()
            .is_some_and(|rows| rows.len() != result.block.txs.len())
        {
            return Err(RpcError::CoreInternal(
                "block undo transaction count differs".to_owned(),
            ));
        }
        return Ok((result.block, spent));
    }
    let (_, block) = decode_block_for_transaction(ctx, record)?;
    Ok((block, None))
}

fn decode_block_for_transaction(
    ctx: &Context,
    record: &BlockRecord,
) -> Result<(Vec<u8>, Block), RpcError> {
    let bytes = match ctx.chain.block_body_bytes(record) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Err(RpcError::Misc(
                ctx.chain.block_unavailable_reason().to_owned(),
            ));
        }
        Err(error) => {
            log::error!("block body read failed for {}: {error}", record.hash);
            return Err(RpcError::CoreInternal(
                "Block data expected but can't be read. This could be due to disk corruption or a conflict with a pruning event."
                    .to_owned(),
            ));
        }
    };
    deserialize(bytes.as_slice())
        .map(|block| (bytes, block))
        .map_err(|error| {
            tracing::warn!(
                block_hash = %record.hash,
                %error,
                "stored block bytes are invalid"
            );
            RpcError::Internal("stored block body is corrupt".to_owned())
        })
}

fn render_detailed_block(
    base: &v31::GetBlockVerboseTwo,
    block: &Block,
    spent: Option<&[Vec<bitcoin_rs_storage::utxo::UtxoCoin>]>,
    verbosity: u64,
    network: Network,
) -> Result<Value, RpcError> {
    let tx = block
        .txs
        .iter()
        .enumerate()
        .map(|(index, tx)| {
            let coins = spent.and_then(|spent| spent.get(index)).map(Vec::as_slice);
            crate::tx_render::transaction_json_with_spends(tx, network, None, coins, verbosity >= 3)
        })
        .collect::<Result<Vec<_>, RpcError>>()?;
    let mut value = typed_to_sonic_omitting_nulls(base)?;
    let _ = value.insert("tx", json!(tx));
    Ok(value)
}

fn decode_header(record: &BlockRecord) -> Result<Header, RpcError> {
    let Some(bytes) = record.header_bytes() else {
        return Err(RpcError::Internal(
            "stored block header is corrupt".to_owned(),
        ));
    };
    deserialize(bytes.as_slice()).map_err(|error| {
        tracing::warn!(
            block_hash = %record.hash,
            %error,
            "stored block header bytes are invalid"
        );
        RpcError::Internal("stored block header is corrupt".to_owned())
    })
}

fn decode_block(ctx: &Context, record: &BlockRecord) -> Result<(Vec<u8>, Block), RpcError> {
    let bytes = match ctx.chain.block_body_bytes(record) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Err(RpcError::Misc(
                ctx.chain.block_unavailable_reason().to_owned(),
            ));
        }
        Err(error) => {
            log::warn!("block body read failed for {}: {error}", record.hash);
            return Err(RpcError::Misc("Block not found on disk".to_owned()));
        }
    };
    deserialize(bytes.as_slice())
        .map(|block| (bytes, block))
        .map_err(|error| {
            tracing::warn!(
                block_hash = %record.hash,
                %error,
                "stored block bytes are invalid"
            );
            RpcError::Internal("stored block body is corrupt".to_owned())
        })
}

#[cfg(test)]
#[expect(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use bitcoin_rs_consensus::primitives::{OutPoint, Tx, TxIn, Txid};

    use super::*;
    use bitcoin_rs_chain::chain::{NodeId, TipSnapshot};
    use bitcoin_rs_consensus::header_rules::ChainWork;
    use bitcoin_rs_consensus::latch::LatchReader;
    use bitcoin_rs_index::block_log::BlockLog;

    struct SingleBlockSource {
        height: u32,
        hash: BlockHash,
        body: Vec<u8>,
        calls: core::sync::atomic::AtomicUsize,
    }

    use crate::context::BlockBodies;

    impl bitcoin_rs_storage::block_body::BlockBodySource for SingleBlockSource {
        fn block_body(
            &self,
            height: u32,
            hash: BlockHash,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::block_body::BlockBodyReadError> {
            self.calls
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            Ok((height == self.height && hash == self.hash).then(|| self.body.clone()))
        }
    }

    fn context_with_tip(
        network: bitcoin_rs_consensus::primitives::Network,
        bits: u32,
        times: &[u32],
    ) -> Arc<Context> {
        let mut context = Context::new();
        context.chain.chain_network = network;
        let ctx = Arc::new(context);
        let (tip_id, tip_hash) = {
            let mut tree = ctx.chain.block_tree.write();
            let mut parent = None;
            let mut previous_hash = BlockHash::default();
            let mut tip_id = NodeId::new(0);
            let mut tip_hash = Hash256::default();
            for (index, time) in times.iter().copied().enumerate() {
                let header = Header {
                    version: 1,
                    prev_blockhash: previous_hash,
                    merkle_root: Hash256::default(),
                    time,
                    bits: CompactTarget::from_consensus(bits),
                    nonce: u32::try_from(index).unwrap_or(u32::MAX),
                };
                previous_hash = header.compute_hash();
                tip_id = tree
                    .insert_node(parent, header, NodeStatus::Active)
                    .unwrap_or(tip_id);
                tip_hash = previous_hash.0;
                parent = Some(tip_id);
            }
            (tip_id, tip_hash)
        };
        let tip = TipSnapshot {
            tip_id,
            height: u32::try_from(times.len().saturating_sub(1)).unwrap_or(u32::MAX),
            chainwork: ChainWork::ZERO,
            hash: tip_hash,
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        };
        ctx.chain.chain_tip.store(Some(Arc::new(tip.clone())));
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));
        ctx
    }

    fn seed_block(ctx: &Arc<Context>, block: &Block, record: BlockRecord) {
        {
            let mut tree = ctx.chain.block_tree.write();
            let _ = tree.insert_node(None, block.header, NodeStatus::Active);
        }
        ctx.chain.add_block(record);
    }

    fn fixture_genesis() -> Block {
        let coinbase = Tx {
            version: 1,
            inputs: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(5_000_000_000),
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
                nonce: 0,
            },
            txs: vec![coinbase],
        }
    }

    fn fixture_block_with_spend() -> Block {
        let mut block = fixture_genesis();
        let Some(coinbase) = block.txs.first() else {
            panic!("fixture genesis lost its coinbase");
        };
        let spend = Tx {
            version: 2,
            inputs: vec![
                TxIn {
                    previous_output: OutPoint::new(coinbase.txid(), 0),
                    script_sig: Script::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                },
                TxIn {
                    previous_output: OutPoint::new(Txid::default(), 7),
                    script_sig: Script::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                },
            ],
            outputs: vec![
                TxOut {
                    value: Amount::from_sat(3_000_000_000),
                    script_pubkey: Script::new(),
                },
                TxOut {
                    value: Amount::from_sat(1_999_000_000),
                    script_pubkey: Script::new(),
                },
            ],
            lock_time: LockTime::ZERO,
        };
        block.txs.push(spend);
        block.header.merkle_root =
            bitcoin_rs_chain::chain::regtest_fixture::merkle_root(&block.txs)
                .expect("merkle root over two transactions");
        block
    }

    #[test]
    fn percentiles_by_weight_matches_core_thresholds() {
        for (scores, total_weight, expected) in [
            (vec![], 0_u64, [0, 0, 0, 0, 0]),
            (vec![(12, 400)], 400, [12, 12, 12, 12, 12]),
            (vec![(20, 100), (5, 100)], 200, [5, 5, 5, 20, 20]),
            (vec![(2, 1), (5, 1)], 100, [5, 5, 5, 5, 5]),
            (vec![(3, 70), (1, 10), (2, 20)], 100, [1, 2, 3, 3, 3]),
        ] {
            let mut scores = scores;
            assert_eq!(
                percentiles_by_weight(&mut scores, total_weight),
                expected,
                "{scores:?} of {total_weight}"
            );
        }
    }

    #[test]
    fn truncated_median_handles_odd_and_even_lengths() {
        let mut odd = vec![7, 1, 3];
        let mut even = vec![1, 4];

        assert_eq!(truncated_median(&mut odd), 3);
        assert_eq!(truncated_median(&mut even), 2);
    }

    #[test]
    fn compute_fee_fields_skips_indexer_for_coinbase_only_blocks() {
        let ctx = Context::new();
        let block = fixture_genesis();

        let fields = compute_fee_fields(&ctx, &block)
            .unwrap_or_else(|err| panic!("coinbase-only fees should not need txindex: {err}"));
        assert_eq!(fields, FeeFields::default());
    }

    #[test]
    fn undo_read_failures_preserve_core_integrity_and_availability_codes() {
        use bitcoin_rs_storage::utxo::contract::{BlockSpendsError, HistoryUnavailable};
        let corruption = block_spends_error(BlockSpendsError::Corrupt("fixture"));
        assert_eq!(corruption.code(), -32603);
        assert_eq!(
            corruption.to_string(),
            "Undo data expected but can't be read. This could be due to disk corruption or a conflict with a pruning event."
        );
        let pruned = block_spends_error(BlockSpendsError::History(HistoryUnavailable::Pruned {
            below: 10,
        }));
        assert_eq!(pruned.code(), -1);
        assert_eq!(pruned.to_string(), "Block not available (pruned data)");
        let missing = block_spends_error(BlockSpendsError::History(HistoryUnavailable::Missing));
        assert_eq!(missing.code(), -1);
        assert_eq!(missing.to_string(), "Block not found on disk");
        assert_eq!(block_spends_error(BlockSpendsError::Retry).code(), -1);
        assert_eq!(
            block_spends_error(BlockSpendsError::BodyRead(
                bitcoin_rs_storage::utxo::contract::BoundedReadError::Unsupported
            ))
            .code(),
            -1
        );
    }

    #[test]
    fn a_cancelled_utxo_walk_reports_interruption() {
        let error = txoutset_walk_error(bitcoin_rs_storage::utxo::UtxoError::Cancelled);

        assert_eq!(error.code(), -1);
        assert_eq!(error.to_string(), "gettxoutsetinfo interrupted");
    }

    #[test]
    fn unknown_hashes_are_not_found_on_every_block_response_form() {
        let ctx = Arc::new(Context::new());
        let hash = Hash256::from_le_bytes(&[0xab_u8; 32]).to_string_be();
        for verbosity in [0, 1, 2] {
            assert!(matches!(
                getblock(&ctx, &json!([hash.as_str(), verbosity])),
                Err(RpcError::NotFound("block not found"))
            ));
        }
        for verbose in [false, true] {
            assert!(matches!(
                getblockheader(&ctx, &json!([hash.as_str(), verbose])),
                Err(RpcError::NotFound("block not found"))
            ));
        }
    }

    #[test]
    fn getblock_populates_real_header_fields_from_stored_record()
    -> Result<(), crate::test_error::TestError> {
        let genesis = fixture_genesis();
        let record = BlockRecord::from_block(0, &genesis);
        let mut ctx = Context::new();
        ctx.chain.block_body_source = Some(Arc::new(SingleBlockSource {
            height: 0,
            hash: record.hash,
            body: consensus_bytes(&genesis),
            calls: core::sync::atomic::AtomicUsize::new(0),
        }));
        let ctx = Arc::new(ctx);
        let block_hash_hex = record.hash.to_string();
        let block_size = u64::try_from(record.body_size)?;
        let tx_count = u64::try_from(record.tx_count)?;
        seed_block(&ctx, &genesis, record);

        let block_json = getblock(&ctx, &json!([block_hash_hex.as_str(), 1]))?;
        let header_json = getblockheader(&ctx, &json!([block_hash_hex.as_str(), true]))?;
        let header = &genesis.header;
        let version_hex_value = u32::from_le_bytes(header.version.to_le_bytes());
        let version_hex = format!("{version_hex_value:08x}");
        let bits = header.bits;
        let bits_hex = format!("{bits:08x}");
        let merkle_root = header.merkle_root.to_string();
        let previous_block_hash = header.prev_blockhash.to_string();
        let expected_txid = genesis
            .txs
            .first()
            .ok_or("genesis block must contain a coinbase transaction")?
            .txid()
            .to_string();

        for value in [&block_json, &header_json] {
            assert_eq!(value.get("hash").as_str(), Some(block_hash_hex.as_str()));
            assert_eq!(value.get("height").as_u64(), Some(0));
            assert_eq!(
                value.get("version").as_u64(),
                Some(u64::from(u32::from_le_bytes(header.version.to_le_bytes())))
            );
            assert_eq!(value.get("versionHex").as_str(), Some(version_hex.as_str()));
            assert_eq!(value.get("merkleroot").as_str(), Some(merkle_root.as_str()));
            assert_eq!(value.get("time").as_u64(), Some(u64::from(header.time)));
            assert_eq!(value.get("nonce").as_u64(), Some(u64::from(header.nonce)));
            assert_eq!(value.get("bits").as_str(), Some(bits_hex.as_str()));
            assert_eq!(
                value.get("previousblockhash").as_str(),
                Some(previous_block_hash.as_str())
            );
            assert_eq!(value.get("nTx").as_u64(), Some(tx_count));
        }

        assert_eq!(block_json.get("size").as_u64(), Some(block_size));
        assert_eq!(block_json.get("strippedsize").as_u64(), Some(block_size));
        assert_eq!(block_json.get("weight").as_u64(), Some(block_size * 4));
        let tx_value = block_json.get("tx");
        let tx = tx_value
            .as_array()
            .ok_or("getblock tx field must be an array")?;
        assert_eq!(tx.len(), 1);
        assert_eq!(
            tx.first().and_then(JsonValueTrait::as_str),
            Some(expected_txid.as_str())
        );

        Ok(())
    }

    #[test]
    fn getblock_reads_metadata_only_record_from_body_source()
    -> Result<(), crate::test_error::TestError> {
        struct SingleBlockSource {
            height: u32,
            hash: BlockHash,
            body: Vec<u8>,
            calls: AtomicUsize,
        }

        impl bitcoin_rs_storage::block_body::BlockBodySource for SingleBlockSource {
            fn block_body(
                &self,
                height: u32,
                hash: BlockHash,
            ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::block_body::BlockBodyReadError>
            {
                self.calls.fetch_add(1, Ordering::Relaxed);
                Ok((height == self.height && hash == self.hash).then(|| self.body.clone()))
            }
        }

        let genesis = fixture_genesis();
        let body = consensus_bytes(&genesis);
        let record = BlockRecord::from_block(0, &genesis);
        let block_hash_hex = record.hash.to_string();
        let source = Arc::new(SingleBlockSource {
            height: 0,
            hash: record.hash,
            body: body.clone(),
            calls: AtomicUsize::new(0),
        });
        let calls = Arc::clone(&source);
        let mut ctx = Context::new();
        ctx.chain.block_body_source = Some(source);
        let ctx = Arc::new(ctx);
        seed_block(&ctx, &genesis, record);

        let expected_hex = body.to_lower_hex_string();
        assert_eq!(
            getblock(&ctx, &json!([block_hash_hex.as_str(), 0]))?.as_str(),
            Some(expected_hex.as_str())
        );
        assert_eq!(calls.calls.load(Ordering::Relaxed), 1);
        let block_json = getblock(&ctx, &json!([block_hash_hex.as_str(), 1]))?;
        assert_eq!(calls.calls.load(Ordering::Relaxed), 2);
        assert_eq!(
            block_json.get("size").as_u64(),
            Some(u64::try_from(body.len())?)
        );
        assert_eq!(
            block_json.get("hash").as_str(),
            Some(block_hash_hex.as_str())
        );
        Ok(())
    }
    #[test]
    fn getblock_reports_corrupt_stored_body() {
        let genesis = fixture_genesis();
        let record = BlockRecord::from_block(0, &genesis);
        let hash = record.hash.to_string();
        let mut ctx = Context::new();
        ctx.chain.block_body_source = Some(Arc::new(SingleBlockSource {
            height: 0,
            hash: record.hash,
            body: vec![0x00],
            calls: core::sync::atomic::AtomicUsize::new(0),
        }));
        let ctx = Arc::new(ctx);
        seed_block(&ctx, &genesis, record);

        assert!(matches!(
            getblock(&ctx, &json!([hash.as_str(), 1])),
            Err(RpcError::Internal(_))
        ));
    }

    #[test]
    fn getblock_reports_unreadable_stored_body_as_misc_not_found() {
        struct UnreadableBodySource;

        impl bitcoin_rs_storage::block_body::BlockBodySource for UnreadableBodySource {
            fn block_body(
                &self,
                _height: u32,
                _hash: BlockHash,
            ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::block_body::BlockBodyReadError>
            {
                Err(bitcoin_rs_storage::block_body::BlockBodyReadError::Read(
                    "injected storage read failure".to_owned(),
                ))
            }
        }

        let genesis = fixture_genesis();
        let record = BlockRecord::from_block(0, &genesis);
        let hash = record.hash.to_string();
        let mut ctx = Context::new();
        ctx.chain.block_body_source = Some(Arc::new(UnreadableBodySource));
        let ctx = Arc::new(ctx);
        seed_block(&ctx, &genesis, record);

        for verbosity in [0, 1] {
            assert!(matches!(
                getblock(&ctx, &json!([hash.as_str(), verbosity])),
                Err(RpcError::Misc(message)) if message == "Block not found on disk"
            ));
        }
    }

    #[test]
    fn getblock_verbosity_2_emits_every_transaction_of_the_stored_body() {
        let block = fixture_block_with_spend();
        let record = BlockRecord::from_block(0, &block);
        let mut ctx = Context::new();
        ctx.chain.block_body_source = Some(Arc::new(SingleBlockSource {
            height: 0,
            hash: record.hash,
            body: consensus_bytes(&block),
            calls: core::sync::atomic::AtomicUsize::new(0),
        }));
        let ctx = Arc::new(ctx);
        seed_block(&ctx, &block, record);
        let block_hash = block.block_hash().0;
        let result = getblock(&ctx, &json!([block_hash.to_string_be(), 2]))
            .unwrap_or_else(|err| panic!("getblock failed: {err}"));
        let Some(tx_array) = result.get("tx").and_then(|value| value.as_array()) else {
            panic!("tx field missing: {result:?}");
        };
        assert_eq!(
            tx_array.len(),
            block.txs.len(),
            "one object per transaction: {result:?}"
        );
        for (object, tx) in tx_array.iter().zip(&block.txs) {
            let bytes = consensus_bytes(tx);
            assert_eq!(
                object.get("hex").and_then(JsonValueTrait::as_str),
                Some(bytes.to_lower_hex_string().as_str()),
                "hex must serialize the transaction itself: {object:?}"
            );
            assert_eq!(
                object.get("vsize").and_then(JsonValueTrait::as_u64),
                u64::try_from(bytes.len()).ok(),
                "a witnessless transaction weighs its serialized size: {object:?}"
            );
            assert_eq!(
                object
                    .get("vin")
                    .and_then(|value| value.as_array())
                    .map(sonic_rs::Array::len),
                Some(tx.inputs.len()),
                "vin must carry every input: {object:?}"
            );
            assert_eq!(
                object
                    .get("vout")
                    .and_then(|value| value.as_array())
                    .map(sonic_rs::Array::len),
                Some(tx.outputs.len()),
                "vout must carry every output: {object:?}"
            );
        }
    }
    struct SpentSource {
        block: Block,
    }

    impl bitcoin_rs_storage::utxo::contract::BlockUndoSource for SpentSource {
        fn block_spends(
            &self,
            _hash: Hash256,
            _expected: Hash256,
        ) -> Result<
            bitcoin_rs_storage::utxo::contract::BlockSpends,
            bitcoin_rs_storage::utxo::contract::BlockSpendsError,
        > {
            let Some(spend) = self.block.txs.get(1) else {
                return Err(bitcoin_rs_storage::utxo::contract::BlockSpendsError::UnknownBlock);
            };
            let spent = spend
                .inputs
                .iter()
                .map(|input| bitcoin_rs_storage::utxo::UtxoCoin {
                    outpoint: input.previous_output,
                    txout: bitcoin_rs_consensus::primitives::TxOut {
                        value: bitcoin_rs_consensus::primitives::Amount::from_sat(5_000_000_000),
                        script_pubkey: bitcoin_rs_consensus::primitives::Script::new(),
                    },
                    coinbase: false,
                    height: 0,
                })
                .collect();
            Ok(bitcoin_rs_storage::utxo::contract::BlockSpends {
                block: self.block.clone(),
                spent: Ok(vec![Vec::new(), spent]),
            })
        }
    }

    #[test]
    fn getblock_clamps_out_of_range_verbosity_like_core() {
        let block = fixture_block_with_spend();
        let record = BlockRecord::from_block(0, &block);
        let mut context = Context::new();
        context.chain.block_body_source = Some(Arc::new(SingleBlockSource {
            height: 0,
            hash: record.hash,
            body: consensus_bytes(&block),
            calls: AtomicUsize::new(0),
        }));
        context.chain.block_undo_source = Some(Arc::new(SpentSource {
            block: block.clone(),
        }));
        let ctx = Arc::new(context);
        seed_block(&ctx, &block, record);
        let block_hash = block.block_hash().0.to_string_be();
        let expected_hex = consensus_bytes(&block).to_lower_hex_string();

        for verbosity in [json!(-1), json!(false)] {
            assert_eq!(
                getblock(&ctx, &json!([block_hash.as_str(), verbosity])).expect("hex render"),
                json!(expected_hex),
                "verbosity {verbosity} renders hex"
            );
        }
        let level_one = getblock(&ctx, &json!([block_hash.as_str(), 1])).expect("level one");
        assert_eq!(
            getblock(&ctx, &json!([block_hash.as_str(), true])).expect("legacy true"),
            level_one
        );
        let level_two = getblock(&ctx, &json!([block_hash.as_str(), 2])).expect("level two");
        assert!(level_two["tx"][1]["vin"][0].get("prevout").is_none());
        let level_three = getblock(&ctx, &json!([block_hash.as_str(), 3])).expect("level three");
        assert!(
            level_three["tx"][1]["vin"][0].get("prevout").is_some(),
            "level three carries prevouts: {level_three:?}"
        );
        for verbosity in [json!(4), json!(99)] {
            assert_eq!(
                getblock(&ctx, &json!([block_hash.as_str(), verbosity]))
                    .expect("clamped level three"),
                level_three,
                "verbosity {verbosity} renders level three"
            );
        }
    }

    #[test]
    fn verbose_block_and_raw_consumers_preserve_unsigned_transaction_versions() {
        let mut block = fixture_block_with_spend();
        block.header.version = -1;
        block.txs[0].version = u32::MAX;
        block.txs[1].version = 1_u32 << 31;
        block.header.merkle_root =
            bitcoin_rs_chain::chain::regtest_fixture::merkle_root(&block.txs)
                .expect("fixture merkle root");
        let record = BlockRecord::from_block(0, &block);
        let mut ctx = Context::new();
        ctx.chain.block_body_source = Some(Arc::new(SingleBlockSource {
            height: 0,
            hash: record.hash,
            body: consensus_bytes(&block),
            calls: AtomicUsize::new(0),
        }));
        let ctx = Arc::new(ctx);
        seed_block(&ctx, &block, record);
        let hash = block.block_hash().to_string();
        let header = getblockheader(&ctx, &json!([hash, true])).expect("header");
        assert_eq!(header["version"].as_i64(), Some(-1));
        assert_eq!(header["versionHex"].as_str(), Some("ffffffff"));
        for verbosity in [1, 2, 3] {
            let value = getblock(&ctx, &json!([hash, verbosity])).expect("verbose block");
            assert_eq!(value["version"].as_i64(), Some(-1));
            assert_eq!(value["versionHex"].as_str(), Some("ffffffff"));
            assert_eq!(
                value["coinbase_tx"]["version"].as_u64(),
                Some(4_294_967_295)
            );
            if verbosity == 1 {
                assert!(value.get("nextblockhash").is_some_and(Value::is_null));
                assert_eq!(
                    value["tx"][0].as_str(),
                    Some(block.txs[0].txid().to_string().as_str())
                );
                continue;
            }
            assert!(value.get("nextblockhash").is_none());
            for (index, expected) in [4_294_967_295, 2_147_483_648].into_iter().enumerate() {
                let object = &value["tx"][index];
                assert_eq!(object["version"].as_u64(), Some(expected));
                assert_eq!(
                    object["hex"].as_str(),
                    Some(
                        consensus_bytes(&block.txs[index])
                            .to_lower_hex_string()
                            .as_str()
                    )
                );
                for field in [
                    "fee",
                    "blockhash",
                    "confirmations",
                    "time",
                    "blocktime",
                    "in_active_chain",
                ] {
                    assert!(
                        object.get(field).is_none(),
                        "block transaction omits {field}"
                    );
                }
                assert!(object["vin"][0].get("prevout").is_none());
                let raw = super::super::tx::getrawtransaction(
                    &ctx,
                    &json!([block.txs[index].txid().to_string(), true, hash]),
                )
                .expect("explicit verbose transaction");
                assert_eq!(raw["version"].as_u64(), Some(expected));
                assert_eq!(raw["confirmations"].as_u64(), Some(0));
                assert_eq!(raw["in_active_chain"].as_bool(), Some(false));
                for field in ["time", "blocktime", "fee"] {
                    assert!(
                        raw.get(field).is_none(),
                        "inactive raw transaction omits {field}"
                    );
                }
            }
        }
    }

    // API-08, API-34
    #[test]
    fn gettxoutsetinfo_holds_one_blocking_slot_and_refuses_a_concurrent_run() {
        let ctx = Arc::new(Context::new());
        let handler = crate::handlers::Handler::new(Arc::clone(&ctx));
        handler.configure_blocking_admission(2);
        let slot = handler
            .reserve_blocking_request()
            .expect("the fixture owns one of two blocking slots");
        let refused = handler.dispatch("gettxoutsetinfo", &json!([]));
        assert!(
            matches!(&refused, Err(RpcError::Misc(message)) if message == "RPC blocking request limit reached"),
            "an exhausted blocking quota must refuse before the UTXO walk: {refused:?}"
        );
        drop(slot);

        let running = ctx
            .chain
            .utxo
            .reserve_scan()
            .expect("the fixture reserves the shared UTXO-wide scan");
        let concurrent = handler.dispatch("gettxoutsetinfo", &json!([]));
        let error = concurrent.expect_err("a second UTXO-wide read must be refused");
        assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER, "{error}");
        assert_eq!(error.to_string(), "a UTXO-wide scan is already running");
        drop(running);

        assert!(
            handler.dispatch("gettxoutsetinfo", &json!([])).is_ok(),
            "the released shared reservation must serve the next call"
        );
    }

    #[test]
    fn gettxoutsetinfo_omits_core_optionals_for_hash_type_none() {
        let ctx = Arc::new(Context::new());
        let result = gettxoutsetinfo(&ctx, &json!(["none"]), &LatchReader::fixture_never())
            .unwrap_or_else(|err| panic!("gettxoutsetinfo failed: {err}"));
        assert!(
            result.get("muhash").is_none(),
            "muhash should be absent for hash_type=none: {result:?}"
        );
        assert!(
            result.get("hash_serialized_3").is_none(),
            "hash_serialized_3 should be absent for hash_type=none: {result:?}"
        );
        assert!(
            result.get("total_unspendable_amount").is_none(),
            "total_unspendable_amount should be absent for hash_type=none: {result:?}"
        );
        assert!(
            result.get("block_info").is_none(),
            "block_info should be absent for hash_type=none: {result:?}"
        );
        assert!(result.get("height").is_some());
    }

    #[test]
    fn gettxoutsetinfo_accepts_production_muhash_triplet() {
        let ctx = Arc::new(Context::new());
        let result = gettxoutsetinfo(
            &ctx,
            &json!(["muhash", null, false]),
            &LatchReader::fixture_never(),
        )
        .unwrap_or_else(|err| panic!("production triplet must be accepted: {err}"));
        assert_eq!(
            result.get("muhash").and_then(JsonValueTrait::as_str),
            Some("dd5ad2a105c2d29495f577245c357409002329b9f4d6182c0af3dc2f462555c8")
        );
        assert!(result.get("height").is_some());
        assert!(result.get("bestblock").is_some());
    }

    #[test]
    fn gettxoutsetinfo_refuses_unsupported_arguments() {
        let ctx = Arc::new(Context::new());
        let unknown_type = gettxoutsetinfo(&ctx, &json!(["sha3"]), &LatchReader::fixture_never())
            .expect_err("an unknown hash type must be refused");
        assert_eq!(unknown_type.code(), RpcError::INVALID_PARAMS);

        let historical_hash = "aa".repeat(32);
        for params in [
            json!(["muhash", 1000, false]),
            json!(["muhash", 1000]),
            json!(["muhash", historical_hash]),
        ] {
            let error = gettxoutsetinfo(&ctx, &params, &LatchReader::fixture_never())
                .expect_err("historical height must be refused");
            assert_eq!(
                error.code(),
                RpcError::CORE_INVALID_PARAMETER,
                "{params:?} -> {error}"
            );
        }
    }

    // API-37
    #[test]
    fn gettxoutsetinfo_rejects_trailing_parameters() {
        let ctx = Arc::new(Context::new());
        let trailing = gettxoutsetinfo(
            &ctx,
            &json!(["muhash", null, false, true]),
            &LatchReader::fixture_never(),
        )
        .expect_err("trailing parameters must be refused");
        assert_eq!(trailing.code(), -1, "{trailing}");
    }

    #[test]
    fn gettxoutsetinfo_pairs_one_height_with_one_hash_across_a_swap() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let ctx = context_with_tip(
            bitcoin_rs_consensus::primitives::Network::Regtest,
            0x207f_ffff,
            &[1_000_000; 6],
        );
        let a = ctx
            .chain
            .applied_tip
            .load_full()
            .expect("fixture publishes an applied tip");
        let b = Arc::new(TipSnapshot {
            tip_id: NodeId::new(u32::MAX),
            height: 7,
            chainwork: ChainWork::ZERO,
            hash: Hash256::from_le_bytes(&[0x0b; 32]),
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        });
        assert_ne!(a.height, b.height, "the fixture tips must differ");
        assert_ne!(a.hash, b.hash, "the fixture tips must differ");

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
            let result = gettxoutsetinfo(&ctx, &json!(null), &LatchReader::fixture_never())
                .unwrap_or_else(|error| panic!("gettxoutsetinfo failed: {error}"));
            let height = result
                .get("height")
                .and_then(Value::as_i64)
                .expect("height");
            let best = result
                .get("bestblock")
                .and_then(Value::as_str)
                .expect("best_block");
            assert!(
                result.get("hash_serialized_3").is_some(),
                "the scan must still run and report its hash"
            );
            if height == 7 {
                assert_eq!(best, b.hash.to_string_be(), "a foreign hash rode height 7");
                seen_b = true;
            } else {
                assert_eq!(height, 5, "the route reported an unpublished height");
                assert_eq!(best, a.hash.to_string_be(), "a foreign hash rode height 5");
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

    struct Fork {
        ctx: Arc<Context>,
        applied: Hash256,
        fork: Hash256,
        header_tip: Hash256,
        applied_header: Header,
        fork_header: Header,
    }

    fn forked_ctx() -> Result<Fork, crate::test_error::TestError> {
        use bitcoin_rs_chain::chain::NodeStatus;

        let ctx = Context::new();
        let header = |prev: BlockHash, nonce: u32, time: u32| Header {
            version: 1,
            prev_blockhash: prev,
            merkle_root: Hash256::default(),
            time,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce,
        };

        let (applied_tip, header_tip, fork_hash, applied_header, fork_header) = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis = header(BlockHash::default(), 0, 1_000_000);
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;

            let applied = header(genesis.compute_hash(), 1, 1_000_900);
            let applied_id = tree.insert_node(Some(genesis_id), applied, NodeStatus::Active)?;
            let applied_tip = tree
                .tip()
                .ok_or_else(|| std::io::Error::other("missing applied tip"))?;
            assert_eq!(applied_tip.tip_id, applied_id);

            let fork = header(genesis.compute_hash(), 2, 1_000_901);
            let fork_id = tree.insert_node(Some(genesis_id), fork, NodeStatus::HeaderValid)?;
            let fork_hash = tree.node(fork_id)?.hash;
            let fork_tip = header(fork.compute_hash(), 3, 1_001_800);
            let _header_tip_id =
                tree.insert_node(Some(fork_id), fork_tip, NodeStatus::HeaderValid)?;
            let header_tip = tree
                .tip()
                .ok_or_else(|| std::io::Error::other("missing header tip"))?;
            (applied_tip, header_tip, fork_hash, applied, fork)
        };

        ctx.chain
            .applied_tip
            .store(Some(Arc::new((*applied_tip).clone())));
        ctx.chain
            .chain_tip
            .store(Some(Arc::new((*header_tip).clone())));
        Ok(Fork {
            ctx: Arc::new(ctx),
            applied: applied_tip.hash,
            fork: fork_hash,
            header_tip: header_tip.hash,
            applied_header,
            fork_header,
        })
    }

    #[test]
    fn confirmations_count_applied_depth_and_answer_minus_one_off_the_chain()
    -> Result<(), crate::test_error::TestError> {
        let Fork {
            ctx,
            applied: applied_hash,
            fork: fork_hash,
            header_tip: header_tip_hash,
            ..
        } = forked_ctx()?;
        let view = ctx.chain.applied_view();

        assert_eq!(confirmations(&ctx, &view, applied_hash, 1), 1);

        assert_ne!(applied_hash, fork_hash, "the fixture branches must differ");
        let unknown = Hash256::from_le_bytes(&[0xab_u8; 32]);
        for (label, hash, height) in [
            ("a branch that lost the reorg", fork_hash, 1),
            ("a header above the applied tip", header_tip_hash, 2),
            ("a hash the tree never saw", unknown, 1),
        ] {
            assert_eq!(
                confirmations(&ctx, &view, hash, height),
                -1,
                "{label} is not in the applied chain at any depth"
            );
        }
        Ok(())
    }

    #[test]
    fn verbose_block_facts_never_straddle_two_applied_publications()
    -> Result<(), crate::test_error::TestError> {
        use std::sync::atomic::{AtomicBool, Ordering};

        use bitcoin_rs_chain::chain::NodeStatus;

        let ctx = Context::new();
        let header = |prev: BlockHash, nonce: u32, time: u32| Header {
            version: 1,
            prev_blockhash: prev,
            merkle_root: Hash256::default(),
            time,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce,
        };
        let genesis = header(BlockHash::default(), 0, 1_000_000);
        let a1 = header(genesis.compute_hash(), 1, 1_000_900);
        let b1 = header(genesis.compute_hash(), 2, 1_000_901);
        let b2 = header(b1.compute_hash(), 3, 1_001_800);
        let (a1_hash, b2_hash) = (a1.compute_hash(), b2.compute_hash());

        let (a_tip, b_tip) = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;
            let a1_id = tree.insert_node(Some(genesis_id), a1, NodeStatus::Active)?;
            let b1_id = tree.insert_node(Some(genesis_id), b1, NodeStatus::HeaderValid)?;
            let b2_id = tree.insert_node(Some(b1_id), b2, NodeStatus::HeaderValid)?;
            (
                Arc::new(TipSnapshot {
                    tip_id: a1_id,
                    height: 1,
                    chainwork: ChainWork::ZERO,
                    hash: a1_hash.0,
                    chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
                }),
                Arc::new(TipSnapshot {
                    tip_id: b2_id,
                    height: 2,
                    chainwork: ChainWork::ZERO,
                    hash: b2_hash.0,
                    chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
                }),
            )
        };
        let mut block = fixture_genesis();
        block.header = a1;
        ctx.chain.add_block(BlockRecord::from_block(1, &block));
        let record = ctx
            .chain
            .block_by_hash(Hash256::from(a1_hash))
            .expect("fixture record resolves through the tree");
        ctx.chain.applied_tip.store(Some(Arc::clone(&a_tip)));

        let stop = Arc::new(AtomicBool::new(false));
        let (cell, swap_a, swap_b, flag) = (
            ctx.chain.applied_tip.clone(),
            a_tip,
            b_tip,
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

        let ctx = Arc::new(ctx);
        let mut seen_a = false;
        let mut seen_b = false;
        for iteration in 0..100_000 {
            let value = block_verbose_typed(&ctx, &record, false, 1)?;
            let confirmations = value
                .get("confirmations")
                .and_then(Value::as_i64)
                .expect("confirmations");
            let next = value.get("nextblockhash");
            seen_a |= confirmations == 1;
            seen_b |= confirmations == -1;
            match confirmations {
                1 => assert!(
                    next.is_none_or(Value::is_null),
                    "under the a1 tip the next applied height is unmined, yet {next:?} appeared"
                ),
                -1 => assert!(
                    next.is_none_or(Value::is_null),
                    "Core omits the successor of a block outside the applied chain"
                ),
                other => panic!("confirmations {other} matches no published branch"),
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
        Ok(())
    }

    #[test]
    fn getblockheader_answers_a_header_only_tree_node() -> Result<(), crate::test_error::TestError>
    {
        let Fork {
            ctx,
            fork,
            fork_header,
            ..
        } = forked_ctx()?;
        let hash = fork.to_string_be();

        let raw = getblockheader(&ctx, &json!([hash.as_str(), false]))?;
        assert_eq!(
            raw.as_str(),
            Some(consensus_bytes(&fork_header).to_lower_hex_string().as_str())
        );

        let verbose = getblockheader(&ctx, &json!([hash.as_str(), true]))?;
        assert_eq!(verbose.get("hash").as_str(), Some(hash.as_str()));
        assert_eq!(verbose.get("confirmations").as_i64(), Some(-1));
        assert_eq!(verbose.get("height").as_u64(), Some(1));
        assert_eq!(
            verbose.get("version").as_i64(),
            Some(i64::from(u32::from_le_bytes(
                fork_header.version.to_le_bytes(),
            )))
        );
        assert_eq!(
            verbose.get("merkleroot").as_str(),
            Some(fork_header.merkle_root.to_string().as_str())
        );
        assert_eq!(
            verbose.get("time").as_u64(),
            Some(u64::from(fork_header.time))
        );
        assert_eq!(
            verbose.get("nonce").as_u64(),
            Some(u64::from(fork_header.nonce))
        );
        assert_eq!(verbose.get("nTx").as_u64(), Some(0));
        Ok(())
    }

    #[test]
    fn getblockstats_rejects_a_stale_block_hash() -> Result<(), crate::test_error::TestError> {
        let Fork {
            ctx,
            fork: fork_hash,
            ..
        } = forked_ctx()?;
        ctx.chain
            .add_block(BlockRecord::synthetic(1, BlockHash::from(fork_hash)));

        let result = getblockstats(&ctx, &json!([fork_hash.to_string_be()]));
        assert!(
            matches!(
                result,
                Err(RpcError::InvalidParams("Block is not in main chain"))
            ),
            "stale hash must not compute fees from the active index, got {result:?}"
        );
        Ok(())
    }

    fn coinbase_only_block(header: Header) -> Block {
        let coinbase = Tx {
            version: 1,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: vec![0x51].into(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(50 * 100_000_000),
                script_pubkey: vec![0x51].into(),
            }],
        };
        Block {
            header,
            txs: vec![coinbase],
        }
    }

    fn record_for(header: Header, with_body: bool) -> BlockRecord {
        if !with_body {
            let hash = header.compute_hash().0;
            return BlockRecord::synthetic(1, BlockHash::from(hash));
        }
        BlockRecord::from_block(1, &coinbase_only_block(header))
    }

    fn assert_reorged_block_reports_negative_confirmations(
        with_body: bool,
    ) -> Result<(), crate::test_error::TestError> {
        let Fork {
            mut ctx,
            applied: applied_hash,
            fork: fork_hash,
            applied_header,
            fork_header,
            ..
        } = forked_ctx()?;
        let applied_record = record_for(applied_header, with_body);
        let fork_record = record_for(fork_header, with_body);
        if with_body {
            let applied_block = coinbase_only_block(applied_header);
            let fork_block = coinbase_only_block(fork_header);
            Arc::get_mut(&mut ctx)
                .expect("unique fork fixture context")
                .chain
                .block_body_source = Some(Arc::new(BlockBodies {
                bodies: vec![
                    (
                        applied_record.height,
                        applied_record.hash,
                        consensus_bytes(&applied_block),
                    ),
                    (
                        fork_record.height,
                        fork_record.hash,
                        consensus_bytes(&fork_block),
                    ),
                ],
            }));
        }
        ctx.chain.add_block(applied_record);
        ctx.chain.add_block(fork_record);

        let handler = crate::Handler::new(Arc::clone(&ctx));
        let confirmations_of =
            |method: &str, hash: Hash256| -> Result<i64, crate::test_error::TestError> {
                let value = handler.dispatch(method, &json!([hash.to_string_be(), true]))?;
                value
                    .get("confirmations")
                    .and_then(JsonValueTrait::as_i64)
                    .ok_or_else(|| {
                        crate::test_error::TestError::from(format!(
                            "confirmations missing or not an integer: {value:?}"
                        ))
                    })
            };

        let methods = if with_body {
            &["getblockheader", "getblock"][..]
        } else {
            &["getblockheader"][..]
        };
        for method in methods {
            assert_eq!(confirmations_of(method, applied_hash)?, 1, "{method}");
            assert_eq!(
                confirmations_of(method, fork_hash)?,
                -1,
                "{method} must carry the -1 through, not clamp it"
            );
        }
        if !with_body {
            for hash in [applied_hash, fork_hash] {
                assert!(matches!(
                    handler.dispatch("getblock", &json!([hash.to_string_be(), true])),
                    Err(RpcError::Misc(reason)) if reason == "Block not available (not fully downloaded)"
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn reorged_block_reports_negative_confirmations_stored_or_pruned()
    -> Result<(), crate::test_error::TestError> {
        for with_body in [true, false] {
            assert_reorged_block_reports_negative_confirmations(with_body)?;
        }
        Ok(())
    }

    #[test]
    fn getblockchaininfo_verificationprogress_follows_the_two_tips() {
        let tip = |height: u32| {
            Arc::new(TipSnapshot {
                tip_id: NodeId::new(0),
                height,
                chainwork: ChainWork::ZERO,
                hash: Hash256::from_le_bytes(&[7_u8; 32]),
                chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
            })
        };
        let cases: [(&str, Option<u32>, Option<u32>, f64); 3] = [
            ("half applied", Some(100), Some(50), 0.5),
            ("no header tip", None, None, 0.0),
            ("applied past headers", Some(50), Some(100), 1.0),
        ];

        for (label, headers, applied, expected) in cases {
            let ctx = Arc::new(Context::new());
            ctx.chain.chain_tip.store(headers.map(tip));
            ctx.chain.applied_tip.store(applied.map(tip));
            let result = getblockchaininfo(&ctx, &json!([]))
                .unwrap_or_else(|err| panic!("getblockchaininfo failed: {err}"));
            let Some(progress) = result
                .get("verificationprogress")
                .and_then(JsonValueTrait::as_f64)
            else {
                panic!("{label}: verificationprogress missing: {result:?}");
            };
            assert!(
                (progress - expected).abs() < 1e-6,
                "{label}: expected {expected}, got {progress}"
            );
        }
    }

    #[test]
    fn getblockchaininfo_names_testnet4_separately_from_testnet3() {
        let mut context = Context::new();
        context.chain.chain_network = bitcoin_rs_consensus::primitives::Network::Testnet4;
        let result = getblockchaininfo(&Arc::new(context), &json!([]))
            .unwrap_or_else(|err| panic!("getblockchaininfo failed: {err}"));

        assert_eq!(
            result.get("chain").and_then(JsonValueTrait::as_str),
            Some("testnet4")
        );
    }

    #[test]
    fn getblockchaininfo_size_on_disk_zero_for_empty_blocks() {
        let ctx = Arc::new(Context::new());
        let result = getblockchaininfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getblockchaininfo failed: {err}"));
        assert_eq!(
            result.get("size_on_disk").and_then(JsonValueTrait::as_u64),
            Some(0)
        );
    }

    #[test]
    fn difficulty_matches_core_for_mainnet_and_regtest_targets() {
        let ctx = Context::new();
        let mainnet = ctx
            .chain
            .difficulty_for_bits(CompactTarget::from_consensus(0x1d00_ffff));
        assert_eq!(mainnet.to_bits(), 1.0_f64.to_bits());
        let regtest = ctx
            .chain
            .difficulty_for_bits(CompactTarget::from_consensus(0x207f_ffff));
        let expected = 4.656_542_373_906_924_7e-10_f64;
        assert_eq!(regtest.to_bits(), expected.to_bits());
    }

    #[test]
    fn getblockchaininfo_reports_tip_time_and_median_time_past() {
        let ctx = context_with_tip(
            bitcoin_rs_consensus::primitives::Network::Regtest,
            0x207f_ffff,
            &[100, 300, 200],
        );
        let result = getblockchaininfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getblockchaininfo failed: {err}"));

        assert_eq!(
            result.get("time").and_then(JsonValueTrait::as_u64),
            Some(200)
        );
        assert_eq!(
            result.get("mediantime").and_then(JsonValueTrait::as_u64),
            Some(200)
        );
        let difficulty = result
            .get("difficulty")
            .and_then(JsonValueTrait::as_f64)
            .unwrap_or_default();
        assert_eq!(
            difficulty.to_bits(),
            4.656_542_373_906_924_7e-10_f64.to_bits()
        );
    }

    #[test]
    fn getblockchaininfo_uses_one_applied_tip_snapshot() {
        use bitcoin_rs_consensus::header_rules::ChainWork;

        let ctx = context_with_tip(
            bitcoin_rs_consensus::primitives::Network::Regtest,
            0x207f_ffff,
            &[100, 300, 200],
        );
        let Some(applied) = ctx.chain.applied_tip.load_full() else {
            panic!("applied tip missing");
        };
        let applied_chainwork = ChainWork::from_be_bytes([1; 32]);
        ctx.chain.applied_tip.store(Some(Arc::new(TipSnapshot {
            chainwork: applied_chainwork,
            ..(*applied).clone()
        })));
        ctx.chain.chain_tip.store(Some(Arc::new(TipSnapshot {
            tip_id: applied.tip_id,
            height: 99,
            chainwork: ChainWork::from_be_bytes([2; 32]),
            hash: Hash256::from_le_bytes(&[9; 32]),
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        })));

        let result = getblockchaininfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getblockchaininfo failed: {err}"));
        let expected_hash = applied.hash.to_string_be();
        let expected_chainwork = "01".repeat(32);
        assert_eq!(
            result.get("blocks").and_then(JsonValueTrait::as_u64),
            Some(2)
        );
        assert_eq!(
            result.get("headers").and_then(JsonValueTrait::as_u64),
            Some(99)
        );
        assert_eq!(
            result.get("bestblockhash").and_then(JsonValueTrait::as_str),
            Some(expected_hash.as_str())
        );
        assert_eq!(
            result.get("chainwork").and_then(JsonValueTrait::as_str),
            Some(expected_chainwork.as_str())
        );
    }

    #[test]
    fn getblockchaininfo_size_on_disk_uses_metadata_body_size() {
        let genesis = fixture_genesis();
        let body = consensus_bytes(&genesis);
        let record = BlockRecord::from_block(0, &genesis);
        let ctx = Arc::new(Context::new());
        ctx.chain.add_block(record);

        let result = getblockchaininfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getblockchaininfo failed: {err}"));

        assert_eq!(
            result.get("size_on_disk").and_then(JsonValueTrait::as_u64),
            Some(u64::try_from(body.len()).unwrap_or(u64::MAX))
        );
    }

    #[test]
    fn getblockchaininfo_size_on_disk_comes_from_the_block_store() {
        struct SizedStore(u64);

        impl bitcoin_rs_storage::block_body::BlockBodySource for SizedStore {
            fn block_body(
                &self,
                _height: u32,
                _hash: BlockHash,
            ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::block_body::BlockBodyReadError>
            {
                Ok(None)
            }
            fn disk_usage(&self) -> Option<u64> {
                Some(self.0)
            }
        }

        let genesis = fixture_genesis();
        let record = BlockRecord::from_block(0, &genesis);
        let record_bytes = u64::try_from(record.body_size).unwrap_or(u64::MAX);
        let store_bytes = record_bytes.saturating_add(4_096);
        let ctx =
            Arc::new(Context::new().with_block_body_source(Arc::new(SizedStore(store_bytes))));
        ctx.chain.add_block(record);

        let result = getblockchaininfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getblockchaininfo failed: {err}"));

        assert_eq!(
            result.get("size_on_disk").and_then(JsonValueTrait::as_u64),
            Some(store_bytes),
            "size_on_disk must come from the store that owns the bytes"
        );
    }

    #[test]
    fn getchaintxstats_emits_core_shape_with_zero_blocks() {
        use alloc::sync::Arc;

        let ctx = Arc::new(Context::new());
        let result = getchaintxstats(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintxstats failed: {err}"));
        assert!(result.get("time").is_some());
        assert!(result.get("window_final_block_height").is_some());
        assert!(result.get("txcount").is_none(), "{result:?}");
    }

    #[test]
    fn getchaintxstats_window_tx_count_includes_in_range_blocks() {
        use alloc::sync::Arc;

        let ctx = Arc::new(Context::new());
        let genesis = fixture_genesis();
        let tip = {
            let mut tree = ctx.chain.block_tree.write();
            let id = tree
                .insert_node(None, genesis.header, NodeStatus::Active)
                .unwrap_or_else(|err| panic!("insert genesis: {err}"));
            tree.restore_chain_tx_count(id, bitcoin_rs_chain::chain::ChainTxCount::established(1))
                .unwrap_or_else(|err| panic!("record genesis: {err}"));
            let node = tree
                .node(id)
                .unwrap_or_else(|err| panic!("genesis node: {err}"));
            TipSnapshot {
                tip_id: id,
                height: node.height,
                chainwork: node.chainwork,
                hash: node.hash,
                chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::established(42),
            }
        };
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));
        let result = getchaintxstats(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintxstats failed: {err}"));
        let Some(txcount) = result.get("txcount").and_then(JsonValueTrait::as_u64) else {
            panic!("txcount missing: {result:?}");
        };
        assert_eq!(txcount, 1);
    }

    #[test]
    fn getchaintxstats_uses_the_applied_tip_count_when_per_node_count_is_unset() {
        use alloc::sync::Arc;

        let ctx = Arc::new(Context::new());
        let genesis = fixture_genesis();
        let tip = {
            let mut tree = ctx.chain.block_tree.write();
            let id = tree
                .insert_node(None, genesis.header, NodeStatus::Active)
                .unwrap_or_else(|err| panic!("insert genesis: {err}"));
            let node = tree
                .node(id)
                .unwrap_or_else(|err| panic!("genesis node: {err}"));
            TipSnapshot {
                tip_id: id,
                height: node.height,
                chainwork: node.chainwork,
                hash: node.hash,
                chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::established(42),
            }
        };
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));
        let result = getchaintxstats(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintxstats failed: {err}"));
        let Some(txcount) = result.get("txcount").and_then(JsonValueTrait::as_u64) else {
            panic!("txcount missing: {result:?}");
        };
        assert_eq!(txcount, 42);
    }

    #[test]
    fn getchaintxstats_time_reflects_tip_block_header_timestamp() {
        let ctx = Arc::new(Context::new());
        let genesis = fixture_genesis();
        let expected_time = genesis.header.time;
        let tip = {
            let mut tree = ctx.chain.block_tree.write();
            let id = tree
                .insert_node(None, genesis.header, NodeStatus::Active)
                .unwrap_or_else(|err| panic!("insert genesis: {err}"));
            let node = tree
                .node(id)
                .unwrap_or_else(|err| panic!("genesis node: {err}"));
            TipSnapshot {
                tip_id: id,
                height: node.height,
                chainwork: node.chainwork,
                hash: node.hash,
                chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::established(42),
            }
        };
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));
        let result = getchaintxstats(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintxstats failed: {err}"));
        let Some(time) = result.get("time").and_then(JsonValueTrait::as_u64) else {
            panic!("time missing: {result:?}");
        };
        assert_eq!(time, u64::from(expected_time));
    }

    fn shaped_log() -> BlockLog {
        const HEIGHTS: [u32; 10] = [0, 1, 2, 3, 3, 4, 5, 6, 7, 8];
        const TIMES: [u32; 10] = [
            1_000, 1_010, 1_020, 1_030, 1_031, 1_040, 1_035, 1_060, 1_070, 1_080,
        ];
        let mut log = BlockLog::new();
        for (index, (height, time)) in HEIGHTS.into_iter().zip(TIMES).enumerate() {
            log.push(BlockRecord {
                hash: BlockHash::from(Hash256::from_le_bytes(
                    &[u8::try_from(index).unwrap_or(0); 32],
                )),
                height,
                body_size: 100 + index * 7,
                header: None,
                tx_count: 1 + index * 3,
                time,
            });
        }
        log
    }

    #[test]
    fn cumulative_tx_count_through_requires_a_genesis_prefix() {
        let log = shaped_log();
        assert_eq!(
            cumulative_tx_count_through(&log, 3),
            Some(1 + 4 + 7 + 10 + 13)
        );
        assert_eq!(cumulative_tx_count_through(&log, 8), Some(145));
        assert_eq!(
            cumulative_tx_count_through(&log, 9),
            None,
            "a height the log has not reached is unknown"
        );

        let mut without_genesis = BlockLog::new();
        for record in log.iter().skip(1).cloned() {
            without_genesis.push(record);
        }
        assert_eq!(
            cumulative_tx_count_through(&without_genesis, 3),
            None,
            "a prefix that does not start at genesis is not a chain total"
        );
    }

    #[test]
    fn block_log_running_sums_track_push_pop_and_clear() {
        let mut log = shaped_log();
        assert_eq!(log.size_on_disk(), 1_315);
        assert_eq!(log.total_tx_count(), 145);
        assert_eq!(log.tx_count_before(4), 1 + 4 + 7 + 10);
        assert_eq!(log.tx_count_before(0), 0);
        assert_eq!(log.tx_count_before(usize::MAX), 145);

        let _popped = log.pop();
        assert_eq!(log.size_on_disk(), 1_315 - 163);
        assert_eq!(log.total_tx_count(), 145 - 28);
        assert_eq!(log.tx_count_before(usize::MAX), 145 - 28);

        log.clear();
        assert_eq!(log.size_on_disk(), 0, "clear must reset the running sums");
        assert_eq!(log.total_tx_count(), 0, "clear must reset the running sums");
    }

    #[test]
    fn block_log_running_sums_saturate_instead_of_wrapping() {
        let max = usize::try_from(u64::MAX).unwrap_or(usize::MAX);
        let record = |body_size: usize, tx_count: usize| BlockRecord {
            hash: BlockHash::from(Hash256::from_le_bytes(&[0_u8; 32])),
            height: 0,
            body_size,
            header: None,
            tx_count,
            time: 0,
        };
        let mut log = BlockLog::new();
        log.push(record(max, max));
        assert_eq!(log.size_on_disk(), u64::MAX);
        assert_eq!(log.total_tx_count(), u64::MAX);
        log.push(record(1, 1));
        assert_eq!(log.size_on_disk(), u64::MAX);
        assert_eq!(log.total_tx_count(), u64::MAX);
    }

    #[test]
    fn getchaintxstats_two_block_window_uses_one_folded_window()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());
        let tip = {
            let mut tree = ctx.chain.block_tree.write();
            let mut parent = None;
            let mut prev = BlockHash::default();
            let mut tip = None;
            let mut cumulative = 0_u64;
            for height in 0_u32..4 {
                let header = Header {
                    version: 1,
                    prev_blockhash: prev,
                    merkle_root: Hash256::default(),
                    time: 1_000_u32.saturating_add(height.saturating_mul(10)),
                    bits: CompactTarget::from_consensus(0x207f_ffff),
                    nonce: height,
                };
                prev = header.compute_hash();
                let id = tree.insert_node(parent, header, NodeStatus::Active)?;
                cumulative = cumulative.saturating_add(u64::from(height.saturating_add(1)));
                tree.restore_chain_tx_count(
                    id,
                    bitcoin_rs_chain::chain::ChainTxCount::established(cumulative),
                )?;
                parent = Some(id);
                let node = tree.node(id)?;
                tip = Some(TipSnapshot {
                    tip_id: id,
                    height: node.height,
                    chainwork: node.chainwork,
                    hash: node.hash,
                    chain_tx_count: node.chain_tx_count,
                });
            }
            tip.ok_or("missing tip")?
        };
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));

        let result = getchaintxstats(&ctx, &json!([2]))
            .unwrap_or_else(|err| panic!("getchaintxstats failed: {err}"));

        assert_eq!(
            result.get("txcount").and_then(JsonValueTrait::as_u64),
            Some(10)
        );
        assert_eq!(
            result
                .get("window_block_count")
                .and_then(JsonValueTrait::as_u64),
            Some(2)
        );
        assert_eq!(
            result
                .get("window_tx_count")
                .and_then(JsonValueTrait::as_u64),
            Some(7)
        );
        assert_eq!(
            result
                .get("window_interval")
                .and_then(JsonValueTrait::as_i64),
            Some(10)
        );
        assert_eq!(
            result.get("time").and_then(JsonValueTrait::as_u64),
            Some(1_030)
        );
        Ok(())
    }

    #[test]
    fn getchaintxstats_rejects_nblocks_equal_to_selected_height()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());
        let tip = {
            let mut tree = ctx.chain.block_tree.write();
            let mut parent = None;
            let mut prev = BlockHash::default();
            let mut tip = None;
            for height in 0_u32..4 {
                let header = Header {
                    version: 1,
                    prev_blockhash: prev,
                    merkle_root: Hash256::default(),
                    time: 1_000_u32.saturating_add(height.saturating_mul(10)),
                    bits: CompactTarget::from_consensus(0x207f_ffff),
                    nonce: height,
                };
                prev = header.compute_hash();
                let id = tree.insert_node(parent, header, NodeStatus::Active)?;
                parent = Some(id);
                let node = tree.node(id)?;
                tip = Some(TipSnapshot {
                    tip_id: id,
                    height: node.height,
                    chainwork: node.chainwork,
                    hash: node.hash,
                    chain_tx_count: node.chain_tx_count,
                });
            }
            tip.ok_or("missing tip")?
        };
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));

        let rejected = getchaintxstats(&ctx, &json!([3]));
        assert!(
            matches!(
                &rejected,
                Err(RpcError::InvalidParameter(message))
                    if message == "Invalid block count: should be between 0 and the block's height - 1"
            ),
            "nblocks equal to height must be rejected, got {rejected:?}"
        );
        getchaintxstats(&ctx, &json!([2]))
            .unwrap_or_else(|err| panic!("height - 1 must remain accepted: {err}"));
        Ok(())
    }

    #[test]
    fn getchaintxstats_tip_time_uses_first_applied_height_record() {
        let ctx = Arc::new(Context::new());
        let tip = {
            let mut tree = ctx.chain.block_tree.write();
            let mut parent = None;
            let mut prev = BlockHash::default();
            let mut tip = None;
            for (height, time) in [(0_u32, 100_u32), (1, 150), (2, 200)] {
                let header = Header {
                    version: 1,
                    prev_blockhash: prev,
                    merkle_root: Hash256::default(),
                    time,
                    bits: CompactTarget::from_consensus(0x207f_ffff),
                    nonce: height,
                };
                prev = header.compute_hash();
                let id = tree
                    .insert_node(parent, header, NodeStatus::Active)
                    .unwrap_or_else(|err| panic!("insert {height}: {err}"));
                tree.restore_chain_tx_count(
                    id,
                    bitcoin_rs_chain::chain::ChainTxCount::established(u64::from(height) + 1),
                )
                .unwrap_or_else(|err| panic!("count {height}: {err}"));
                parent = Some(id);
                let node = tree
                    .node(id)
                    .unwrap_or_else(|err| panic!("node {height}: {err}"));
                tip = Some(TipSnapshot {
                    tip_id: id,
                    height: node.height,
                    chainwork: node.chainwork,
                    hash: node.hash,
                    chain_tx_count: node.chain_tx_count,
                });
            }
            tip.unwrap_or_else(|| panic!("missing tip"))
        };
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));

        let result = getchaintxstats(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintxstats failed: {err}"));

        assert_eq!(
            result.get("time").and_then(JsonValueTrait::as_u64),
            Some(200)
        );
    }

    #[test]
    fn getchaintips_marks_active_from_applied_tip() {
        let ctx = Arc::new(Context::new());
        let genesis = fixture_genesis();
        let applied_hash = genesis.block_hash().0;
        let applied_id = {
            let mut tree = ctx.chain.block_tree.write();
            tree.insert_node(None, genesis.header, NodeStatus::Active)
                .expect("genesis")
        };
        let header_only = Header {
            version: 1,
            prev_blockhash: genesis.header.compute_hash(),
            merkle_root: Hash256::default(),
            time: genesis.header.time.saturating_add(600),
            bits: genesis.header.bits,
            nonce: 7,
        };
        let header_hash = header_only.compute_hash().0;
        let header_id = {
            let mut tree = ctx.chain.block_tree.write();
            tree.insert_node(Some(applied_id), header_only, NodeStatus::HeaderValid)
                .expect("header")
        };
        ctx.chain.applied_tip.store(Some(Arc::new(TipSnapshot {
            tip_id: applied_id,
            height: 0,
            chainwork: ChainWork::ZERO,
            hash: applied_hash,
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        })));
        ctx.chain.chain_tip.store(Some(Arc::new(TipSnapshot {
            tip_id: header_id,
            height: 1,
            chainwork: ChainWork::ZERO,
            hash: header_hash,
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        })));
        let tips = getchaintips(&ctx, &json!([])).unwrap();
        let tips = tips.as_array().expect("array");
        let active = tips
            .iter()
            .find(|tip| tip.get("status").and_then(JsonValueTrait::as_str) == Some("active"))
            .expect("active tip");
        let expected = applied_hash.to_string_be();
        assert_eq!(
            active.get("hash").and_then(JsonValueTrait::as_str),
            Some(expected.as_str())
        );
    }

    /// Core's syncwithvalidationinterfacequeue waits for its asynchronous
    /// validation-interface queue; this node answers after taking the
    /// chain-transition barrier, so an in-flight transition's synchronous
    /// followers have finished when the reply is written and the answer is
    /// Core's null (ZMQ delivery and the derived-index reconcile stay queued —
    /// see the handler's declared deviations).
    #[test]
    fn sync_with_validation_interface_queue_answers_null() {
        let ctx = Arc::new(Context::new());
        let never = || bitcoin_rs_consensus::latch::LatchReader::fixture_never();
        for params in [json!([]), Value::new_null()] {
            let reply = syncwithvalidationinterfacequeue(&ctx, &params, &never())
                .unwrap_or_else(|err| panic!("params {params:?} must answer: {err}"));
            assert!(reply.is_null(), "params {params:?}: {reply:?}");
        }
        let error = syncwithvalidationinterfacequeue(&ctx, &json!([1]), &never())
            .err()
            .unwrap_or_else(|| panic!("an argument must be refused"));
        assert_eq!(error.code(), -1);
        assert_eq!(error.to_string(), "method does not accept parameters");
    }

    /// The call is a real barrier: while the chain-transition mutex is held (an
    /// in-flight commit and its synchronous followers), the reply cannot be
    /// written; once it is free the answer is Core's null. The wait honors the
    /// cancellation latch: a triggered latch answers -1 while the transition is
    /// still held, so a stopping node never parks the connection on the barrier.
    #[test]
    fn sync_with_validation_interface_queue_waits_out_a_held_transition() {
        let ctx = Arc::new(Context::new());
        let held = ctx.chain.chain_transition.lock();
        let worker_ctx = Arc::clone(&ctx);
        let worker = std::thread::spawn(move || {
            syncwithvalidationinterfacequeue(
                &worker_ctx,
                &json!([]),
                &bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            !worker.is_finished(),
            "the reply waits while a chain transition is held"
        );
        drop(held);
        let reply = worker
            .join()
            .unwrap_or_else(|_| panic!("the barrier caller must not panic"));
        assert!(
            matches!(&reply, Ok(reply) if reply.is_null()),
            "the call answers Core's null once the transition settles: {reply:?}"
        );
        let interrupted_ctx = Arc::new(Context::new());
        let _still_held = interrupted_ctx.chain.chain_transition.lock();
        let stopped_latch = bitcoin_rs_consensus::latch::LatchWriter::new();
        stopped_latch.trigger();
        let stopped = stopped_latch.reader();
        let error = syncwithvalidationinterfacequeue(&interrupted_ctx, &json!([]), &stopped)
            .err()
            .unwrap_or_else(|| panic!("a triggered latch must interrupt the barrier wait"));
        assert_eq!(error.code(), -1, "{error}");
        assert_eq!(
            error.to_string(),
            "Sync with validation interface queue interrupted"
        );
    }
}
#[cfg(test)]
mod getdifficulty_tests {
    use super::*;
    use alloc::sync::Arc;

    #[test]
    fn getdifficulty_returns_zero_on_fresh_context() {
        let ctx = Arc::new(Context::new());
        let result = getdifficulty(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getdifficulty failed: {err}"));
        assert_eq!(result.as_f64(), Some(0.0));
    }
}

#[cfg(test)]
mod pruneblockchain_tests {
    use alloc::sync::Arc;

    use bitcoin_rs_chain::chain::{NodeId, TipSnapshot};
    use bitcoin_rs_consensus::header_rules::ChainWork;
    use bitcoin_rs_consensus::primitives::Hash256;

    use super::*;

    struct FakePruneService {
        status: crate::context::PruneStatus,
        result_pruneheight: Option<u32>,
    }

    impl crate::context::PruneService for FakePruneService {
        fn prune_to_height(
            &self,
            requested_height: u32,
        ) -> Result<crate::context::PruneResult, crate::context::PruneServiceError> {
            Ok(crate::context::PruneResult {
                pruneheight: self.result_pruneheight.unwrap_or(requested_height),
            })
        }

        fn status(&self) -> crate::context::PruneStatus {
            self.status
        }
    }

    fn set_applied_tip(ctx: &Context, height: u32) {
        ctx.chain.applied_tip.store(Some(Arc::new(TipSnapshot {
            tip_id: NodeId::new(0),
            height,
            chainwork: ChainWork::ZERO,
            hash: Hash256::default(),
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        })));
    }

    fn pruning_context() -> Arc<Context> {
        {
            let mut ctx = Context::new();
            ctx.chain.prune_service = Some(Arc::new(FakePruneService {
                status: crate::context::PruneStatus {
                    pruned: true,
                    pruneheight: None,
                    ..Default::default()
                },
                result_pruneheight: None,
            }));
            Arc::new(ctx)
        }
    }

    fn fixture_genesis_header() -> Header {
        Header {
            version: 1,
            prev_blockhash: BlockHash::default(),
            merkle_root: Hash256::default(),
            time: 1_296_688_602,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        }
    }

    #[test]
    fn pruneblockchain_answers_the_service_height_and_refuses_unsafe_requests() {
        let ctx = pruning_context();
        set_applied_tip(&ctx, 400);
        let requested = pruneblockchain(&ctx, &json!([100]))
            .unwrap_or_else(|err| panic!("pruneblockchain failed: {err}"));
        assert_eq!(requested.as_u64(), Some(100));

        assert!(matches!(
            pruneblockchain(&ctx, &json!([200])),
            Err(RpcError::InvalidParams(
                "prune height is within reorg safety margin"
            ))
        ));
        assert!(matches!(
            pruneblockchain(&ctx, &json!([401])),
            Err(RpcError::InvalidParams(
                "prune height cannot exceed applied tip"
            ))
        ));

        let mut reporting = Context::new();
        reporting.chain.prune_service = Some(Arc::new(FakePruneService {
            status: crate::context::PruneStatus {
                pruned: true,
                pruneheight: Some(150),
                ..Default::default()
            },
            result_pruneheight: Some(150),
        }));
        let reporting = Arc::new(reporting);
        set_applied_tip(&reporting, 400);
        let served = pruneblockchain(&reporting, &json!([100]))
            .unwrap_or_else(|err| panic!("pruneblockchain failed: {err}"));
        assert_eq!(served.as_u64(), Some(150));

        assert!(matches!(
            pruneblockchain(&Arc::new(Context::new()), &json!([100])),
            Err(RpcError::MethodDisabled("pruning is disabled"))
        ));
    }

    #[test]
    fn getblockchaininfo_reports_pruned_status_and_pruneheight() {
        let mut ctx = Context::new();
        ctx.chain.prune_service = Some(Arc::new(FakePruneService {
            status: crate::context::PruneStatus {
                pruned: true,
                pruneheight: Some(42),
                ..Default::default()
            },
            result_pruneheight: None,
        }));
        let ctx = Arc::new(ctx);

        let result = getblockchaininfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getblockchaininfo failed: {err}"));

        assert_eq!(
            result.get("pruned").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        assert_eq!(
            result.get("pruneheight").and_then(JsonValueTrait::as_u64),
            Some(42)
        );
    }

    fn insert_header_only_genesis(ctx: &Context) -> Hash256 {
        let genesis = fixture_genesis_header();
        let mut tree = ctx.chain.block_tree.write();
        let id = tree
            .insert_node(None, genesis, NodeStatus::Active)
            .unwrap_or_else(|err| panic!("genesis header must insert: {err}"));
        tree.node(id)
            .unwrap_or_else(|err| panic!("inserted header must resolve: {err}"))
            .hash
    }

    // API-02
    #[test]
    fn getblock_answers_core_block_availability_for_a_missing_body() {
        for (ctx, reason) in [
            (
                Arc::new(Context::new()),
                "Block not available (not fully downloaded)",
            ),
            (pruning_context(), "Block not available (pruned data)"),
        ] {
            let hash = insert_header_only_genesis(&ctx);
            for verbosity in [0, 1, 2] {
                assert!(
                    matches!(
                        getblock(&ctx, &json!([hash.to_string_be(), verbosity])),
                        Err(RpcError::Misc(message)) if message == reason
                    ),
                    "pruned {} at verbosity {verbosity} must answer {reason}",
                    ctx.chain.prune_status().pruned
                );
            }
        }
    }

    // API-02
    #[test]
    fn getblockstats_answers_core_block_availability_for_a_missing_body() {
        for (ctx, reason) in [
            (
                Arc::new(Context::new()),
                "Block not available (not fully downloaded)",
            ),
            (pruning_context(), "Block not available (pruned data)"),
        ] {
            let applied_tip = {
                let mut tree = ctx.chain.block_tree.write();
                let genesis = fixture_genesis_header();
                let genesis_id = tree
                    .insert_node(None, genesis, NodeStatus::Active)
                    .unwrap_or_else(|err| panic!("genesis header must insert: {err}"));
                let child = Header {
                    version: 1,
                    prev_blockhash: genesis.compute_hash(),
                    merkle_root: Hash256::default(),
                    time: genesis.time.saturating_add(1),
                    bits: genesis.bits,
                    nonce: genesis.nonce.saturating_add(1),
                };
                let _ = tree
                    .insert_node(Some(genesis_id), child, NodeStatus::Active)
                    .unwrap_or_else(|err| panic!("child header must insert: {err}"));
                tree.tip()
                    .unwrap_or_else(|| panic!("inserted child must publish a tip"))
            };
            ctx.chain
                .applied_tip
                .store(Some(Arc::new((*applied_tip).clone())));

            assert!(
                matches!(getblockstats(&ctx, &json!([1])), Err(RpcError::Misc(message)) if message == reason),
                "pruned {} must answer {reason}",
                ctx.chain.prune_status().pruned
            );
        }
    }
}
#[cfg(test)]
mod getchaintips_tests {
    use alloc::sync::Arc;

    use bitcoin_rs_chain::chain::{NodeId, TipSnapshot};
    use bitcoin_rs_consensus::header_rules::ChainWork;
    use bitcoin_rs_consensus::primitives::Hash256;

    use super::*;

    fn synthetic_header(prev_blockhash: BlockHash, time: u32) -> Header {
        Header {
            version: 1,
            prev_blockhash,
            merkle_root: Hash256::default(),
            time,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        }
    }

    #[test]
    fn getchaintips_returns_empty_on_fresh_context() {
        let ctx = Arc::new(Context::new());
        let result = getchaintips(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintips failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array, got {result:?}");
        };
        assert!(arr.is_empty());
    }

    #[test]
    fn getchaintips_emits_the_applied_tip_as_active() -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());
        let genesis = synthetic_header(BlockHash::default(), 1_000_000);
        let hash = genesis.compute_hash().0;
        let tip_id = {
            let mut tree = ctx.chain.block_tree.write();
            tree.insert_node(None, genesis, NodeStatus::Active)?
        };
        let tip = TipSnapshot {
            tip_id,
            height: 0,
            chainwork: ChainWork::ZERO,
            hash,
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        };
        ctx.chain.chain_tip.store(Some(Arc::new(tip.clone())));
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));
        let result = getchaintips(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintips failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array, got {result:?}");
        };
        assert_eq!(arr.len(), 1);
        let Some(first) = arr.first() else {
            panic!("expected first element");
        };
        let Some(height) = first.get("height").and_then(JsonValueTrait::as_u64) else {
            panic!("height missing");
        };
        assert_eq!(height, 0);
        let Some(status) = first.get("status").and_then(JsonValueTrait::as_str) else {
            panic!("status missing");
        };
        assert_eq!(status, "active");
        Ok(())
    }

    #[test]
    fn getchaintips_serves_snapshot_tip_without_a_tree_row() {
        let ctx = Arc::new(Context::new());
        let hash = Hash256::from_le_bytes(&[42_u8; 32]);
        ctx.chain.applied_tip.store(Some(Arc::new(TipSnapshot {
            tip_id: NodeId::new(0),
            height: 42,
            chainwork: ChainWork::ZERO,
            hash,
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        })));
        let tips = getchaintips(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintips failed: {err}"));
        let Some(list) = tips.as_array() else {
            panic!("expected array, got {tips:?}");
        };
        assert_eq!(list.len(), 1, "the snapshot tip must be listed: {tips:?}");
        let Some(tip) = list.first() else {
            panic!("expected first element");
        };
        assert_eq!(
            tip.get("status").and_then(JsonValueTrait::as_str),
            Some("active"),
            "applied tip must map to Core's active status: {tip:?}"
        );
        assert_eq!(
            tip.get("hash").and_then(JsonValueTrait::as_str),
            Some(hash.to_string_be().as_str())
        );
        assert_eq!(tip.get("height").and_then(JsonValueTrait::as_i64), Some(42));
        assert_eq!(
            tip.get("branchlen").and_then(JsonValueTrait::as_i64),
            Some(0)
        );
    }

    #[test]
    fn getchaintips_emits_two_tips_when_chain_is_forked() -> Result<(), crate::test_error::TestError>
    {
        let ctx = Arc::new(Context::new());
        let (active_tip_id, active_chainwork, active_hash) = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis = synthetic_header(BlockHash::default(), 1_000_000);
            let genesis_hash = genesis.compute_hash();
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;
            let child_b_header = synthetic_header(genesis_hash, 1_000_900);
            let active_tip =
                tree.insert_node(Some(genesis_id), child_b_header, NodeStatus::Active)?;
            let mut child_a = synthetic_header(genesis_hash, 1_000_600);
            child_a.nonce = 1;
            let _header_tip =
                tree.insert_node(Some(genesis_id), child_a, NodeStatus::HeaderValid)?;
            let active_node = tree.node(active_tip)?;
            (active_tip, active_node.chainwork, active_node.hash)
        };
        let tip = TipSnapshot {
            tip_id: active_tip_id,
            height: 1,
            chainwork: active_chainwork,
            hash: active_hash,
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        };
        ctx.chain.chain_tip.store(Some(Arc::new(tip.clone())));
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));

        let result = getchaintips(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintips failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        assert_eq!(arr.len(), 2, "expected two leaves: {arr:?}");
        let active_count = arr
            .iter()
            .filter(|tip| tip.get("status").and_then(JsonValueTrait::as_str) == Some("active"))
            .count();
        let headers_only_count = arr
            .iter()
            .filter(|tip| {
                tip.get("status").and_then(JsonValueTrait::as_str) == Some("headers-only")
            })
            .count();
        assert_eq!(active_count, 1, "expected one active tip: {arr:?}");
        assert_eq!(
            headers_only_count, 1,
            "expected one headers-only tip: {arr:?}"
        );
        Ok(())
    }
    // API-40
    #[test]
    fn getchaintips_reports_a_connected_side_branch_as_valid_fork_and_an_unconnected_one_as_headers_only()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());
        let (tip, connected_hash, header_hash) = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis = synthetic_header(BlockHash::default(), 1_000_000);
            let genesis_hash = genesis.compute_hash();
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;
            tree.record_applied_tx_count(genesis_id, 1)?;
            let active = synthetic_header(genesis_hash, 1_000_900);
            let active_id = tree.insert_node(Some(genesis_id), active, NodeStatus::Active)?;
            tree.record_applied_tx_count(active_id, 1)?;
            let mut connected = synthetic_header(genesis_hash, 1_000_600);
            connected.nonce = 1;
            let connected_id =
                tree.insert_node(Some(genesis_id), connected, NodeStatus::HeaderValid)?;
            tree.record_applied_tx_count(connected_id, 1)?;
            let mut header_only = synthetic_header(genesis_hash, 1_000_300);
            header_only.nonce = 2;
            let header_id =
                tree.insert_node(Some(genesis_id), header_only, NodeStatus::HeaderValid)?;
            let active_node = tree.node(active_id)?;
            (
                TipSnapshot {
                    tip_id: active_id,
                    height: 1,
                    chainwork: active_node.chainwork,
                    hash: active_node.hash,
                    chain_tx_count: active_node.chain_tx_count,
                },
                tree.node(connected_id)?.hash,
                tree.node(header_id)?.hash,
            )
        };
        ctx.chain.chain_tip.store(Some(Arc::new(tip.clone())));
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));

        let result = getchaintips(&ctx, &json!([]))?;
        let status_of = |hash: Hash256| {
            result
                .as_array()
                .and_then(|tips| {
                    tips.iter().find(|entry| {
                        entry.get("hash").and_then(JsonValueTrait::as_str)
                            == Some(hash.to_string_be().as_str())
                    })
                })
                .and_then(|entry| entry.get("status").and_then(JsonValueTrait::as_str))
                .map(str::to_owned)
        };
        assert_eq!(status_of(connected_hash).as_deref(), Some("valid-fork"));
        assert_eq!(status_of(header_hash).as_deref(), Some("headers-only"));
        Ok(())
    }

    // API-40
    #[test]
    fn a_validated_block_staged_above_the_applied_tip_is_headers_only()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());
        let (tip, staged_hash) = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis = synthetic_header(BlockHash::default(), 1_000_000);
            let genesis_hash = genesis.compute_hash();
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;
            tree.record_applied_tx_count(genesis_id, 1)?;
            let applied = synthetic_header(genesis_hash, 1_000_600);
            let applied_hash = applied.compute_hash();
            let applied_id = tree.insert_node(Some(genesis_id), applied, NodeStatus::Active)?;
            tree.record_applied_tx_count(applied_id, 1)?;
            let staged = synthetic_header(applied_hash, 1_001_200);
            let staged_id = tree.insert_node(Some(applied_id), staged, NodeStatus::HeaderValid)?;
            tree.record_applied_tx_count(staged_id, 1)?;
            let applied_node = tree.node(applied_id)?;
            (
                TipSnapshot {
                    tip_id: applied_id,
                    height: 1,
                    chainwork: applied_node.chainwork,
                    hash: applied_node.hash,
                    chain_tx_count: applied_node.chain_tx_count,
                },
                tree.node(staged_id)?.hash,
            )
        };
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));

        let tips = tips_of(&ctx);
        let Some(staged) = tips
            .iter()
            .find(|tip| field(tip, "hash") == staged_hash.to_string_be())
        else {
            panic!("the staged block is a leaf and must be listed: {tips:?}");
        };

        assert_eq!(
            field(staged, "status"),
            "headers-only",
            "a block that extends the applied tip forks nothing"
        );
        Ok(())
    }

    #[test]
    fn getchaintips_emits_branchlen_one_for_non_active_sibling_of_active_tip()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());

        let sibling_height = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis = synthetic_header(BlockHash::default(), 1_000_000);
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;
            let genesis_hash = tree.node(genesis_id)?.hash;
            let mut sibling = synthetic_header(genesis.compute_hash(), 1_000_600);
            sibling.nonce = 9;
            let sibling_id =
                tree.insert_node(Some(genesis_id), sibling, NodeStatus::HeaderValid)?;
            ctx.chain.chain_tip.store(Some(Arc::new(TipSnapshot {
                tip_id: genesis_id,
                height: 0,
                chainwork: ChainWork::ZERO,
                hash: genesis_hash,
                chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
            })));
            tree.node(sibling_id)?.height
        };

        let result = getchaintips(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintips failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        let Some(sibling_entry) = arr
            .iter()
            .find(|entry| entry.get("status").and_then(JsonValueTrait::as_str) != Some("active"))
        else {
            panic!("expected non-active tip: {result:?}");
        };
        let Some(branchlen) = sibling_entry
            .get("branchlen")
            .and_then(JsonValueTrait::as_u64)
        else {
            panic!("branchlen missing: {sibling_entry:?}");
        };

        assert_eq!(
            branchlen, 1,
            "sibling at height 1 should have branchlen 1: {sibling_entry:?}"
        );
        assert_eq!(sibling_height, 1);
        Ok(())
    }

    fn ctx_with_headers_ahead(
        applied_height: u32,
        header_height: u32,
    ) -> Result<
        (
            Arc<Context>,
            bitcoin_rs_chain::chain::NodeId,
            bitcoin_rs_chain::chain::NodeId,
        ),
        crate::test_error::TestError,
    > {
        let ctx = Arc::new(Context::new());
        let mut previous = BlockHash::default();
        let mut parent = None;
        let mut applied = None;
        let mut header_tip = None;
        {
            let mut tree = ctx.chain.block_tree.write();
            for height in 0..=header_height {
                let header = synthetic_header(previous, 1_000_000 + height * 600);
                previous = header.compute_hash();
                let status = if height <= applied_height {
                    NodeStatus::Active
                } else {
                    NodeStatus::HeaderValid
                };
                let id = tree.insert_node(parent, header, status)?;
                parent = Some(id);
                if height == applied_height {
                    applied = Some((id, tree.node(id)?.hash, tree.node(id)?.chainwork));
                }
                header_tip = Some(id);
            }
        }
        let (Some((applied_id, applied_hash, applied_work)), Some(header_id)) =
            (applied, header_tip)
        else {
            panic!("the fixture builds both tips");
        };
        ctx.chain.applied_tip.store(Some(Arc::new(TipSnapshot {
            tip_id: applied_id,
            height: applied_height,
            chainwork: applied_work,
            hash: applied_hash,
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        })));
        Ok((ctx, applied_id, header_id))
    }

    fn tips_of(ctx: &Arc<Context>) -> Vec<sonic_rs::Value> {
        let result = getchaintips(ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintips failed: {err}"));
        let Some(array) = result.as_array() else {
            panic!("expected array, got {result:?}");
        };
        array.iter().cloned().collect()
    }

    fn field<'a>(tip: &'a sonic_rs::Value, key: &str) -> &'a str {
        tip.get(key)
            .and_then(JsonValueTrait::as_str)
            .unwrap_or_else(|| panic!("{key} missing from {tip:?}"))
    }

    #[test]
    fn the_applied_tip_is_reported_even_when_headers_run_ahead()
    -> Result<(), crate::test_error::TestError> {
        let (ctx, _applied, _header) = ctx_with_headers_ahead(3, 6)?;

        let tips = tips_of(&ctx);

        assert_eq!(
            tips.len(),
            2,
            "the header tip and the applied tip: {tips:?}"
        );
        let active: Vec<&sonic_rs::Value> = tips
            .iter()
            .filter(|tip| field(tip, "status") == "active")
            .collect();
        assert_eq!(active.len(), 1, "exactly one active tip: {tips:?}");
        assert_eq!(
            active
                .first()
                .and_then(|tip| tip.get("height"))
                .and_then(JsonValueTrait::as_u64),
            Some(3),
            "the active tip is the applied one, not the header one"
        );
        Ok(())
    }

    #[test]
    fn a_header_tip_ahead_of_the_applied_tip_is_headers_only()
    -> Result<(), crate::test_error::TestError> {
        let (ctx, _applied, _header) = ctx_with_headers_ahead(3, 6)?;

        let tips = tips_of(&ctx);
        let Some(header_tip) = tips
            .iter()
            .find(|tip| tip.get("height").and_then(JsonValueTrait::as_u64) == Some(6))
        else {
            panic!("no tip at the header height: {tips:?}");
        };

        assert_eq!(field(header_tip, "status"), "headers-only");
        assert_eq!(
            header_tip.get("branchlen").and_then(JsonValueTrait::as_u64),
            Some(3),
            "three headers past the applied tip"
        );
        Ok(())
    }

    #[test]
    fn the_active_tip_has_no_branch_length() -> Result<(), crate::test_error::TestError> {
        let (ctx, _applied, _header) = ctx_with_headers_ahead(3, 6)?;
        let tips = tips_of(&ctx);
        let Some(active) = tips.iter().find(|tip| field(tip, "status") == "active") else {
            panic!("no active tip: {tips:?}");
        };
        assert_eq!(
            active.get("branchlen").and_then(JsonValueTrait::as_u64),
            Some(0)
        );
        Ok(())
    }

    // API-40
    #[test]
    fn a_branch_left_behind_by_a_reorg_is_reported_as_a_valid_fork()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());
        let (abandoned_height, new_tip) = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis = synthetic_header(BlockHash::default(), 1_000_000);
            let genesis_hash = genesis.compute_hash();
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;
            tree.record_applied_tx_count(genesis_id, 1)?;

            let a1 = synthetic_header(genesis_hash, 1_000_600);
            let a1_hash = a1.compute_hash();
            let a1_id = tree.insert_node(Some(genesis_id), a1, NodeStatus::Active)?;
            tree.record_applied_tx_count(a1_id, 1)?;
            let a2 = synthetic_header(a1_hash, 1_001_200);
            let a2_id = tree.insert_node(Some(a1_id), a2, NodeStatus::Active)?;
            tree.record_applied_tx_count(a2_id, 1)?;
            let abandoned_height = tree.node(a2_id)?.height;

            let mut b2 = synthetic_header(a1_hash, 1_001_100);
            b2.nonce = 77;
            let b2_id = tree.insert_node(Some(a1_id), b2, NodeStatus::HeaderValid)?;
            let b3 = synthetic_header(b2.compute_hash(), 1_001_700);
            let b3_id = tree.insert_node(Some(b2_id), b3, NodeStatus::Active)?;

            assert_eq!(
                tree.node(a2_id)?.status,
                NodeStatus::Stale,
                "the fixture must actually displace the old tip"
            );
            let node = tree.node(b3_id)?;
            (
                abandoned_height,
                (b3_id, node.height, node.chainwork, node.hash),
            )
        };
        let (tip_id, height, chainwork, hash) = new_tip;
        ctx.chain.applied_tip.store(Some(Arc::new(TipSnapshot {
            tip_id,
            height,
            chainwork,
            hash,
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        })));

        let tips = tips_of(&ctx);
        let Some(abandoned) = tips.iter().find(|tip| {
            tip.get("height").and_then(JsonValueTrait::as_u64) == Some(u64::from(abandoned_height))
        }) else {
            panic!("the abandoned tip is missing: {tips:?}");
        };

        assert_eq!(field(abandoned, "status"), "valid-fork");
        assert_eq!(
            abandoned.get("branchlen").and_then(JsonValueTrait::as_u64),
            Some(1),
            "one block past the fork point"
        );
        Ok(())
    }

    #[test]
    fn an_invalidated_applied_tip_is_not_reported_as_active()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());
        let tip = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis = synthetic_header(BlockHash::default(), 1_000_000);
            let genesis_hash = genesis.compute_hash();
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;
            let child = synthetic_header(genesis_hash, 1_000_600);
            let child_id = tree.insert_node(Some(genesis_id), child, NodeStatus::Active)?;
            let node = tree.node(child_id)?;
            TipSnapshot {
                tip_id: child_id,
                height: node.height,
                chainwork: node.chainwork,
                hash: node.hash,
                chain_tx_count: node.chain_tx_count,
            }
        };
        ctx.chain.applied_tip.store(Some(Arc::new(tip.clone())));

        let before = tips_of(&ctx);
        let Some(active) = before
            .iter()
            .find(|reported| field(reported, "status") == "active")
        else {
            panic!("the applied tip must start out active: {before:?}");
        };
        assert_eq!(
            active.get("height").and_then(JsonValueTrait::as_u64),
            Some(u64::from(tip.height))
        );

        {
            let mut tree = ctx.chain.block_tree.write();
            tree.invalidate_subtree(tip.tip_id)?;
        }

        let after = tips_of(&ctx);
        let Some(reported) = after.iter().find(|reported| {
            reported.get("hash").and_then(JsonValueTrait::as_str)
                == Some(tip.hash.to_string_be().as_str())
        }) else {
            panic!("the invalidated block must still be listed: {after:?}");
        };
        assert_eq!(
            field(reported, "status"),
            "invalid",
            "an invalidated block must not be reported as the active chain"
        );
        assert!(
            !after
                .iter()
                .any(|reported| field(reported, "status") == "active"),
            "nothing is active while the invalidation is in flight: {after:?}"
        );
        Ok(())
    }

    #[test]
    fn tips_are_ordered_by_height_descending() -> Result<(), crate::test_error::TestError> {
        let (ctx, _applied, _header) = ctx_with_headers_ahead(3, 6)?;

        let heights: Vec<u64> = tips_of(&ctx)
            .iter()
            .map(|tip| {
                tip.get("height")
                    .and_then(JsonValueTrait::as_u64)
                    .unwrap_or_default()
            })
            .collect();

        assert_eq!(heights, vec![6, 3], "highest first: {heights:?}");
        Ok(())
    }

    #[test]
    fn getchaintips_marks_unapplied_best_header_as_headers_only()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Arc::new(Context::new());
        let (genesis_id, genesis_chainwork, genesis_hash) = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis = synthetic_header(BlockHash::default(), 1_000_000);
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;
            let genesis_hash = tree.node(genesis_id)?.hash;
            let child = synthetic_header(genesis.compute_hash(), 1_000_900);
            let child_id = tree.insert_node(Some(genesis_id), child, NodeStatus::HeaderValid)?;
            assert_eq!(
                tree.node(child_id)?.status,
                NodeStatus::Active,
                "the heavier header leaf is promoted even before apply"
            );
            let genesis_node = tree.node(genesis_id)?;
            (genesis_id, genesis_node.chainwork, genesis_hash)
        };
        ctx.chain.applied_tip.store(Some(Arc::new(TipSnapshot {
            tip_id: genesis_id,
            height: 0,
            chainwork: genesis_chainwork,
            hash: genesis_hash,
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        })));

        let result = getchaintips(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintips failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        let headers_only_count = arr
            .iter()
            .filter(|tip| {
                tip.get("status").and_then(JsonValueTrait::as_str) == Some("headers-only")
            })
            .count();
        let valid_fork_count = arr
            .iter()
            .filter(|tip| tip.get("status").and_then(JsonValueTrait::as_str) == Some("valid-fork"))
            .count();
        assert_eq!(
            headers_only_count, 1,
            "unapplied best header must be headers-only: {arr:?}"
        );
        assert_eq!(
            valid_fork_count, 0,
            "header-first continuation is not a valid-fork: {arr:?}"
        );
        Ok(())
    }
}

#[cfg(test)]
mod verifychain_tests {
    #![expect(clippy::unwrap_used)]

    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

    use super::*;
    use crate::context::{ChainControl, ChainControlError};
    use crate::handlers::Handler;

    fn tipped() -> Arc<Context> {
        Arc::new(tipped_context())
    }

    fn tipped_context() -> Context {
        let ctx = Context::new();
        let genesis = Network::Regtest.genesis_block();
        ctx.chain
            .block_tree
            .write()
            .insert_node(None, genesis.header, NodeStatus::Active)
            .unwrap();
        ctx.chain
            .applied_tip
            .store(ctx.chain.block_tree.read().tip());
        assert!(
            ctx.chain.applied_tip.load_full().is_some(),
            "the fixture must apply its tip"
        );
        ctx
    }

    #[test]
    fn parameters_follow_core_signed_ranges() {
        let handler = Handler::new(Arc::new(Context::new()));
        for params in [
            json!([]),
            json!([3, 6]),
            json!([0, 6]),
            json!([4, 0]),
            json!([-1, -1]),
            json!([null, null]),
            json!([5, 0]),
            json!([3, 2_147_483_647]),
        ] {
            let result = handler
                .dispatch("verifychain", &params)
                .unwrap_or_else(|err| panic!("verifychain{params:?} failed: {err}"));
            assert_eq!(result.as_bool(), Some(true), "{params:?}");
        }

        for params in [json!(["0"]), json!([0, false])] {
            assert_eq!(
                handler.dispatch("verifychain", &params).unwrap_err().code(),
                -3,
                "{params:?}"
            );
        }
        for params in [
            json!([2_147_483_648_i64]),
            json!([3, 2_147_483_648_i64]),
            json!([9, i64::MIN]),
            json!([0, -2_147_483_649_i64]),
            json!([0, 0.5]),
            json!([3, u64::from(u32::MAX) + 1]),
            json!([3, u64::MAX]),
        ] {
            assert_eq!(
                handler.dispatch("verifychain", &params).unwrap_err().code(),
                -1,
                "{params:?}"
            );
        }
        assert_eq!(
            handler
                .dispatch("verifychain", &json!([0, 0, 0]))
                .unwrap_err()
                .code(),
            -1
        );
    }

    #[test]
    fn cancelled_requests_report_interruption() {
        let handler = Handler::new(tipped());
        assert_eq!(
            handler.dispatch("verifychain", &json!([0, 0])).unwrap(),
            json!(false)
        );
        handler.stop();
        let error = handler.dispatch("verifychain", &json!([0, 0])).unwrap_err();
        assert_eq!(error.code(), -1);
    }

    #[test]
    fn tip_without_control_is_not_verified() {
        let handler = Handler::new(tipped());
        for level in 0..=4 {
            assert_eq!(
                handler.dispatch("verifychain", &json!([level, 6])).unwrap(),
                json!(false),
                "level {level} without a verifier"
            );
        }
    }

    struct StubControl {
        calls: AtomicBool,
        level: AtomicU8,
        nblocks: AtomicU32,
    }

    impl ChainControl for StubControl {
        fn invalidate_block(
            &self,
            _hash: bitcoin_rs_consensus::primitives::Hash256,
        ) -> Result<(), ChainControlError> {
            Err(ChainControlError::UnknownBlock)
        }

        fn dump_txoutset(
            &self,
            _path: &std::path::Path,
            _cancellation: &bitcoin_rs_consensus::latch::LatchReader,
        ) -> Result<crate::context::SnapshotExport, crate::context::SnapshotControlError> {
            Err(crate::context::SnapshotControlError::Unavailable(
                "snapshot export is not attached to this stub".to_owned(),
            ))
        }

        fn verify_chain(
            &self,
            check_level: u8,
            nblocks: u32,
            _cancellation: &bitcoin_rs_consensus::latch::LatchReader,
        ) -> Result<bool, ChainControlError> {
            self.calls.store(true, Ordering::SeqCst);
            self.level.store(check_level, Ordering::SeqCst);
            self.nblocks.store(nblocks, Ordering::SeqCst);
            Ok(true)
        }
    }

    #[test]
    fn empty_window_through_attached_control_is_verified() {
        let control = Arc::new(StubControl {
            calls: AtomicBool::new(false),
            level: AtomicU8::new(u8::MAX),
            nblocks: AtomicU32::new(u32::MAX),
        });
        let handler = Handler::new(Arc::new(
            tipped_context().with_chain_control(control.clone()),
        ));
        assert_eq!(
            handler.dispatch("verifychain", &json!([0, 0])).unwrap(),
            json!(true)
        );
        assert!(
            control.calls.load(Ordering::SeqCst),
            "the applied tip must consult the attached control, not the no-tip shortcut"
        );
    }
}

fn compute_branchlen(
    tree: &bitcoin_rs_chain::chain::BlockTree,
    leaf_id: bitcoin_rs_chain::chain::NodeId,
    leaf_height: u32,
    active_tip_id: Option<bitcoin_rs_chain::chain::NodeId>,
) -> u32 {
    let Some(active_id) = active_tip_id else {
        return leaf_height;
    };

    let mut cursor = leaf_id;
    loop {
        let Ok(node) = tree.node(cursor) else {
            return leaf_height;
        };
        if tree.node_at_height_from(active_id, node.height) == Some(cursor) {
            return leaf_height.saturating_sub(node.height);
        }
        let Some(parent_id) = node.parent else {
            return leaf_height;
        };
        cursor = parent_id;
    }
}
#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod chaintxstats_durability_tests {
    use alloc::sync::Arc;

    use bitcoin_rs_chain::chain::{NodeStatus, TipSnapshot};
    use sonic_rs::{JsonValueTrait, json};

    use super::*;

    pub(super) const TIP_TIME: u32 = 1_700_000_123;

    pub(super) fn insert_counted_chain(
        ctx: &Context,
        times: &[u32],
        counts: &[u64],
    ) -> TipSnapshot {
        assert_eq!(times.len(), counts.len());
        let mut tree = ctx.chain.block_tree.write();
        let mut parent = None;
        let mut prev = BlockHash::default();
        let mut tip = None;
        for (index, (time, count)) in times
            .iter()
            .copied()
            .zip(counts.iter().copied())
            .enumerate()
        {
            let height = u32::try_from(index).unwrap_or(u32::MAX);
            let header = Header {
                version: 1,
                prev_blockhash: prev,
                merkle_root: Hash256::default(),
                time,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: height,
            };
            prev = header.compute_hash();
            let id = tree
                .insert_node(parent, header, NodeStatus::Active)
                .unwrap_or_else(|err| panic!("insert {height}: {err}"));
            tree.restore_chain_tx_count(
                id,
                bitcoin_rs_chain::chain::ChainTxCount::established(count),
            )
            .unwrap_or_else(|err| panic!("count {height}: {err}"));
            parent = Some(id);
            let node = tree
                .node(id)
                .unwrap_or_else(|err| panic!("node {height}: {err}"));
            tip = Some(TipSnapshot {
                tip_id: id,
                height: node.height,
                chainwork: node.chainwork,
                hash: node.hash,
                chain_tx_count: node.chain_tx_count,
            });
        }
        tip.unwrap_or_else(|| panic!("missing tip"))
    }

    fn restarted_ctx(chain_tx_count: Option<u64>) -> Arc<Context> {
        let ctx = Context::new();
        let counts = match chain_tx_count {
            Some(count) => [1_u64, count],
            None => [0, 0],
        };
        let tip = insert_counted_chain(&ctx, &[1_000_000, TIP_TIME], &counts);
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));
        let ctx = Arc::new(ctx);
        assert!(
            ctx.chain.blocks.read().is_empty(),
            "the fixture must leave the record log empty, or it is not a restart"
        );
        ctx
    }

    pub(super) fn insert_uncounted_chain(ctx: &Arc<Context>, blocks: usize) -> Vec<Hash256> {
        let mut parent = None;
        let mut prev = BlockHash::default();
        let mut hashes = Vec::new();
        let mut tip = None;
        for index in 0..blocks {
            let height = u32::try_from(index).unwrap_or(u32::MAX);
            let header = Header {
                version: 1,
                prev_blockhash: prev,
                merkle_root: Hash256::default(),
                time: 1_000_u32.saturating_add(height.saturating_mul(10)),
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: height,
            };
            prev = header.compute_hash();
            let mut tree = ctx.chain.block_tree.write();
            let id = tree
                .insert_node(parent, header, NodeStatus::Active)
                .unwrap_or_else(|err| panic!("insert {height}: {err}"));
            let node = tree
                .node(id)
                .unwrap_or_else(|err| panic!("node {height}: {err}"));
            hashes.push(node.hash);
            tip = Some(TipSnapshot {
                tip_id: id,
                height: node.height,
                chainwork: node.chainwork,
                hash: node.hash,
                chain_tx_count: node.chain_tx_count,
            });
            parent = Some(id);
        }
        ctx.chain.applied_tip.store(Some(Arc::new(
            tip.unwrap_or_else(|| panic!("chain of {blocks} blocks")),
        )));
        hashes
    }

    pub(super) fn stats_of(ctx: &Arc<Context>) -> sonic_rs::Value {
        getchaintxstats(ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getchaintxstats failed: {err}"))
    }

    #[test]
    fn stats_come_from_the_selected_node_not_the_in_process_log() {
        let known = stats_of(&restarted_ctx(Some(1_315_805_869)));
        assert_eq!(
            known.get("txcount").and_then(JsonValueTrait::as_u64),
            Some(1_315_805_869),
            "folding the empty log would have reported zero"
        );
        assert_eq!(
            known.get("time").and_then(JsonValueTrait::as_u64),
            Some(u64::from(TIP_TIME)),
            "the tree knows the tip's timestamp; the log does not have to"
        );

        let unknown = restarted_ctx(None);
        assert_eq!(
            stats_of(&unknown)
                .get("txcount")
                .and_then(JsonValueTrait::as_u64),
            Some(0),
            "it must not invent a count it does not have"
        );
        let Some(tip) = unknown.chain.applied_tip.load_full() else {
            panic!("fixture has no applied tip");
        };
        unknown.chain.add_block(BlockRecord {
            hash: BlockHash::from(tip.hash),
            height: tip.height,
            body_size: 0,
            header: None,
            tx_count: 7,
            time: TIP_TIME,
        });
        assert_eq!(
            stats_of(&unknown)
                .get("txcount")
                .and_then(JsonValueTrait::as_u64),
            Some(0),
            "an unknown node count must not fall back to the in-process log"
        );
    }

    #[test]
    fn historical_selection_uses_the_selected_nodes_count_and_mtp() {
        let ctx = Context::new();
        let tip = insert_counted_chain(
            &ctx,
            &[1_000, 1_600, 2_200, 2_800, 3_400],
            &[1, 4, 9, 16, 25],
        );
        ctx.chain.applied_tip.store(Some(Arc::new(tip.clone())));
        let ctx = Arc::new(ctx);
        let mid_hash = {
            let tree = ctx.chain.block_tree.read();
            let id = tree
                .node_at_height_from(tip.tip_id, 3)
                .unwrap_or_else(|| panic!("missing height 3"));
            tree.node(id)
                .unwrap_or_else(|err| panic!("mid node: {err}"))
                .hash
        };
        let value = getchaintxstats(&ctx, &json!([1, mid_hash.to_string_be()]))
            .unwrap_or_else(|err| panic!("historical getchaintxstats failed: {err}"));
        assert_eq!(
            value.get("txcount").and_then(JsonValueTrait::as_u64),
            Some(16)
        );
        assert_eq!(
            value
                .get("window_tx_count")
                .and_then(JsonValueTrait::as_u64),
            Some(7)
        );
        assert_eq!(
            value
                .get("window_interval")
                .and_then(JsonValueTrait::as_u64),
            Some(600)
        );
        assert_eq!(
            value
                .get("window_final_block_height")
                .and_then(JsonValueTrait::as_u64),
            Some(3)
        );
    }

    #[test]
    fn default_tip_selection_uses_the_applied_node_count() {
        let ctx = Context::new();
        let tip = insert_counted_chain(&ctx, &[1_000, TIP_TIME], &[1, 11]);
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));
        let ctx = Arc::new(ctx);
        assert_eq!(
            stats_of(&ctx)
                .get("txcount")
                .and_then(JsonValueTrait::as_u64),
            Some(11)
        );
    }

    #[test]
    fn historical_stats_survive_an_empty_block_log() {
        let ctx = Context::new();
        let tip = insert_counted_chain(&ctx, &[1_000_000, 1_000_100, TIP_TIME], &[1, 1, 42]);
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));
        let ctx = Arc::new(ctx);
        assert!(ctx.chain.blocks.read().is_empty());
        let hash = ctx.chain.applied_hash().to_string_be();
        let value = getchaintxstats(&ctx, &json!([1, hash.as_str()]))
            .unwrap_or_else(|err| panic!("reopen stats failed: {err}"));
        assert_eq!(
            value.get("txcount").and_then(JsonValueTrait::as_u64),
            Some(42)
        );
        assert_eq!(
            value
                .get("window_tx_count")
                .and_then(JsonValueTrait::as_u64),
            Some(41)
        );
    }

    #[test]
    fn getchaintxstats_rejects_mismatched_log_prefix() {
        let ctx = Arc::new(Context::new());
        let branch = insert_uncounted_chain(&ctx, 3);
        let record = |height: u32, hash: Hash256| BlockRecord {
            hash: BlockHash::from(hash),
            height,
            body_size: 100,
            header: None,
            tx_count: 1,
            time: 1_000_u32.saturating_add(height.saturating_mul(10)),
        };

        for (index, hash) in branch.iter().enumerate() {
            let height = u32::try_from(index).unwrap_or(u32::MAX);
            ctx.chain.add_block(record(height, *hash));
        }
        let matched = getchaintxstats(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("matching-prefix stats failed: {err}"));
        assert_eq!(
            matched.get("txcount").and_then(JsonValueTrait::as_u64),
            Some(3),
            "a matching genesis prefix is a chain total"
        );
        let matched_window = getchaintxstats(&ctx, &json!([1]))
            .unwrap_or_else(|err| panic!("matching-prefix window failed: {err}"));
        assert_eq!(
            matched_window
                .get("window_tx_count")
                .and_then(JsonValueTrait::as_u64),
            Some(1),
            "one log answers both window ends"
        );

        ctx.chain.blocks.write().clear();
        let displaced = Hash256::from_le_bytes(&[0xee_u8; 32]);
        for (index, hash) in branch.iter().enumerate() {
            let height = u32::try_from(index).unwrap_or(u32::MAX);
            let claimed = if height == 1 { displaced } else { *hash };
            ctx.chain.add_block(record(height, claimed));
        }
        let mismatched = getchaintxstats(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("displaced-prefix stats failed: {err}"));
        assert_eq!(
            mismatched.get("txcount").and_then(JsonValueTrait::as_u64),
            Some(0),
            "the applied tip answers an unknown count as zero, never as 3"
        );
        let mismatched_window = getchaintxstats(&ctx, &json!([1]))
            .unwrap_or_else(|err| panic!("displaced-prefix window failed: {err}"));
        assert!(
            mismatched_window.get("window_tx_count").is_none(),
            "a displaced prefix must not name a window: {mismatched_window}"
        );
    }

    fn reorg_fixture(ctx: &Context) -> (Hash256, Hash256, TipSnapshot) {
        let mut tree = ctx.chain.block_tree.write();
        let genesis = Header {
            version: 1,
            prev_blockhash: BlockHash::default(),
            merkle_root: Hash256::default(),
            time: 1_000,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        let genesis_id = tree
            .insert_node(None, genesis, NodeStatus::Active)
            .unwrap_or_else(|err| panic!("genesis: {err}"));
        tree.restore_chain_tx_count(
            genesis_id,
            bitcoin_rs_chain::chain::ChainTxCount::established(1),
        )
        .unwrap_or_else(|err| panic!("genesis count: {err}"));
        let lost = Header {
            version: 1,
            prev_blockhash: genesis.compute_hash(),
            merkle_root: Hash256::default(),
            time: 1_100,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 1,
        };
        let lost_id = tree
            .insert_node(Some(genesis_id), lost, NodeStatus::HeaderValid)
            .unwrap_or_else(|err| panic!("lost: {err}"));
        tree.restore_chain_tx_count(
            lost_id,
            bitcoin_rs_chain::chain::ChainTxCount::established(3),
        )
        .unwrap_or_else(|err| panic!("lost count: {err}"));
        let won = Header {
            version: 1,
            prev_blockhash: genesis.compute_hash(),
            merkle_root: Hash256::default(),
            time: 1_200,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 2,
        };
        let won_id = tree
            .insert_node(Some(genesis_id), won, NodeStatus::Active)
            .unwrap_or_else(|err| panic!("won: {err}"));
        tree.restore_chain_tx_count(
            won_id,
            bitcoin_rs_chain::chain::ChainTxCount::established(8),
        )
        .unwrap_or_else(|err| panic!("won count: {err}"));
        let child = Header {
            version: 1,
            prev_blockhash: won.compute_hash(),
            merkle_root: Hash256::default(),
            time: 1_300,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 3,
        };
        let child_id = tree
            .insert_node(Some(won_id), child, NodeStatus::Active)
            .unwrap_or_else(|err| panic!("child: {err}"));
        tree.restore_chain_tx_count(
            child_id,
            bitcoin_rs_chain::chain::ChainTxCount::established(15),
        )
        .unwrap_or_else(|err| panic!("child count: {err}"));
        let lost_hash = tree
            .node(lost_id)
            .unwrap_or_else(|err| panic!("lost node: {err}"))
            .hash;
        let child_node = tree
            .node(child_id)
            .unwrap_or_else(|err| panic!("child node: {err}"));
        (
            tree.node(genesis_id)
                .unwrap_or_else(|err| panic!("genesis node: {err}"))
                .hash,
            lost_hash,
            TipSnapshot {
                tip_id: child_id,
                height: child_node.height,
                chainwork: child_node.chainwork,
                hash: child_node.hash,
                chain_tx_count: child_node.chain_tx_count,
            },
        )
    }

    #[test]
    fn reorg_selects_the_winning_branch_counts() {
        let ctx = Context::new();
        let (genesis_hash, lost_hash, won) = reorg_fixture(&ctx);
        ctx.chain.applied_tip.store(Some(Arc::new(won.clone())));
        let ctx = Arc::new(ctx);
        let _ = genesis_hash;
        assert_eq!(
            stats_of(&ctx)
                .get("txcount")
                .and_then(JsonValueTrait::as_u64),
            Some(15),
            "default selection must follow the applied branch"
        );
        let err = getchaintxstats(&ctx, &json!([1, lost_hash.to_string_be()])).unwrap_err();
        assert!(matches!(
            err,
            RpcError::InvalidParameter(message) if message == "Block is not in main chain"
        ));
        let value = getchaintxstats(&ctx, &json!([1, won.hash.to_string_be()]))
            .unwrap_or_else(|err| panic!("winning branch stats failed: {err}"));
        assert_eq!(
            value.get("txcount").and_then(JsonValueTrait::as_u64),
            Some(15)
        );
        assert_eq!(
            value
                .get("window_tx_count")
                .and_then(JsonValueTrait::as_u64),
            Some(7)
        );
    }
}

#[cfg(test)]
mod chaintxstats_window_tests {
    use alloc::sync::Arc;

    use bitcoin_rs_chain::chain::NodeStatus;
    use sonic_rs::{JsonValueTrait, json};

    use super::*;

    const REGTEST_BITS: u32 = 0x207f_ffff;

    const TIMES: [u32; 13] = [
        1_000_000, 1_000_600, 1_001_200, 1_000_900, 1_002_400, 1_003_000, 1_002_100, 1_004_200,
        1_004_800, 1_005_400, 1_006_000, 1_005_100, 1_007_200,
    ];

    fn median_time_past(times: &[u32], height: usize) -> u32 {
        let start = height.saturating_sub(10);
        let mut window = times[start..=height].to_vec();
        window.sort_unstable();
        window[window.len() / 2]
    }

    fn header(previous: BlockHash, time: u32, nonce: u32) -> Header {
        Header {
            version: 1,
            prev_blockhash: previous,
            merkle_root: Hash256::default(),
            time,
            bits: CompactTarget::from_consensus(REGTEST_BITS),
            nonce,
        }
    }

    fn chain_ctx(times: &[u32]) -> Arc<Context> {
        chain_ctx_with_counter(times, None)
    }

    fn chain_ctx_with_counter(times: &[u32], chain_tx_count: Option<u64>) -> Arc<Context> {
        let ctx = Arc::new(Context::new());
        let mut previous = BlockHash::default();
        let mut parent = None;
        let mut tip = None;
        for (index, &time) in times.iter().enumerate() {
            let height = u32::try_from(index).unwrap_or(u32::MAX);
            let candidate = header(previous, time, height);
            previous = candidate.compute_hash();
            let hash = previous;
            let id = {
                let mut tree = ctx.chain.block_tree.write();
                tree.insert_node(parent, candidate, NodeStatus::Active)
                    .unwrap_or_else(|err| panic!("insert_node failed: {err}"))
            };
            parent = Some(id);
            tip = Some((id, hash, height));
            ctx.chain.add_block(BlockRecord {
                hash,
                height,
                body_size: 0,
                header: None,
                tx_count: usize::try_from(height).unwrap_or(0) + 1,
                time,
            });
        }
        let Some((tip_id, hash, height)) = tip else {
            panic!("a chain fixture needs at least one block");
        };
        ctx.chain
            .applied_tip
            .store(Some(Arc::new(bitcoin_rs_chain::chain::TipSnapshot {
                tip_id,
                height,
                chainwork: bitcoin_rs_consensus::header_rules::ChainWork::ZERO,
                hash: hash.into(),
                chain_tx_count: chain_tx_count.map_or(
                    bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
                    bitcoin_rs_chain::chain::ChainTxCount::established,
                ),
            })));
        ctx
    }

    fn stats(ctx: &Arc<Context>, params: &sonic_rs::Value) -> sonic_rs::Value {
        getchaintxstats(ctx, params).unwrap_or_else(|err| panic!("getchaintxstats failed: {err}"))
    }

    fn field(value: &sonic_rs::Value, key: &str) -> Option<i64> {
        value.get(key).and_then(JsonValueTrait::as_i64)
    }

    #[test]
    fn window_interval_is_the_difference_of_two_median_times() {
        let ctx = chain_ctx(&TIMES);
        let blocks = 4_i64;
        let final_height = TIMES.len() - 1;
        let past_height = final_height - usize::try_from(blocks).unwrap_or(0);

        let expected = i64::from(median_time_past(&TIMES, final_height))
            - i64::from(median_time_past(&TIMES, past_height));
        let raw = i64::from(TIMES[final_height]) - i64::from(TIMES[past_height]);
        assert_ne!(
            expected, raw,
            "the fixture must separate the two definitions, or it proves nothing"
        );

        assert_eq!(
            field(&stats(&ctx, &json!([blocks])), "window_interval"),
            Some(expected)
        );
    }

    #[test]
    fn txrate_is_the_window_count_over_the_median_time_interval() {
        let ctx = chain_ctx(&TIMES);
        let blocks = 4_usize;
        let final_height = TIMES.len() - 1;
        let past_height = final_height - blocks;

        let count: i64 = (past_height + 1..=final_height)
            .map(|height| i64::try_from(height).unwrap_or(0) + 1)
            .sum();
        let interval = i64::from(median_time_past(&TIMES, final_height))
            - i64::from(median_time_past(&TIMES, past_height));

        let result = stats(&ctx, &json!([blocks]));
        assert_eq!(field(&result, "window_tx_count"), Some(count));
        let Some(txrate) = result.get("txrate").and_then(JsonValueTrait::as_f64) else {
            panic!("txrate missing: {result:?}");
        };
        let expected =
            bitcoin_rs_consensus::primitives::u64_to_f64(u64::try_from(count).unwrap_or(0))
                / bitcoin_rs_consensus::primitives::u64_to_f64(
                    u64::try_from(interval).unwrap_or(0),
                );
        assert!(
            (txrate - expected).abs() < f64::EPSILON,
            "got {txrate}, expected {expected}"
        );
    }

    #[test]
    fn txrate_keeps_counts_above_u32_max() {
        const PAST: u64 = 3;
        const END: u64 = 4_294_967_395;
        let ctx = Context::new();
        let tip = super::chaintxstats_durability_tests::insert_counted_chain(
            &ctx,
            &[1_000, 2_000, 3_000, 4_000],
            &[1, 2, PAST, END],
        );
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));
        let ctx = Arc::new(ctx);
        assert!(
            END > u64::from(u32::MAX),
            "END must sit above the old 32-bit cap"
        );

        let result = stats(&ctx, &json!([1]));
        let count = END - PAST;
        assert_eq!(
            result
                .get("window_tx_count")
                .and_then(JsonValueTrait::as_u64),
            Some(count)
        );
        let Some(interval) = result
            .get("window_interval")
            .and_then(JsonValueTrait::as_u64)
        else {
            panic!("window_interval missing: {result:?}");
        };
        let Some(txrate) = result.get("txrate").and_then(JsonValueTrait::as_f64) else {
            panic!("txrate missing: {result:?}");
        };
        let expected = bitcoin_rs_consensus::primitives::u64_to_f64(count)
            / bitcoin_rs_consensus::primitives::u64_to_f64(interval);
        let capped = f64::from(u32::MAX) / bitcoin_rs_consensus::primitives::u64_to_f64(interval);
        assert_ne!(
            expected.to_bits(),
            capped.to_bits(),
            "the fixture must sit above the old 32-bit cap"
        );
        assert!(
            (txrate - expected).abs() < f64::EPSILON,
            "got {txrate}, expected {expected}"
        );
    }

    #[test]
    fn a_zero_block_window_reports_no_window_fields() {
        let result = stats(&chain_ctx(&TIMES), &json!([0]));
        assert_eq!(field(&result, "window_block_count"), Some(0));
        assert!(result.get("window_interval").is_none(), "{result:?}");
        assert!(result.get("window_tx_count").is_none(), "{result:?}");
        assert!(result.get("txrate").is_none(), "{result:?}");
    }

    #[test]
    fn txrate_is_omitted_when_the_window_does_not_advance() {
        let flat = [1_500_000_u32; 12];
        let result = stats(&chain_ctx(&flat), &json!([3]));
        assert_eq!(field(&result, "window_interval"), Some(0));
        assert!(result.get("window_tx_count").is_some(), "{result:?}");
        assert!(result.get("txrate").is_none(), "{result:?}");
    }

    #[test]
    fn a_block_count_past_the_chain_is_refused() {
        let ctx = chain_ctx(&TIMES);
        let height = i64::try_from(TIMES.len()).unwrap_or(0) - 1;
        for requested in [height, height + 1, 10_000] {
            let error = getchaintxstats(&ctx, &json!([requested]))
                .err()
                .unwrap_or_else(|| panic!("a {requested}-block window must be refused"));
            assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER, "{error:?}");
        }
        assert!(getchaintxstats(&ctx, &json!([height - 1])).is_ok());
    }

    #[test]
    fn a_negative_block_count_is_refused() {
        let error = getchaintxstats(&chain_ctx(&TIMES), &json!([-1]))
            .err()
            .unwrap_or_else(|| panic!("a negative window must be refused"));
        assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER);
    }

    #[test]
    fn the_default_window_is_clamped_to_the_chain() {
        let result = stats(&chain_ctx(&TIMES), &json!([]));
        let height = i64::try_from(TIMES.len()).unwrap_or(0) - 1;
        assert_eq!(field(&result, "window_block_count"), Some(height - 1));
    }

    #[test]
    fn a_blockhash_selects_the_block_the_window_ends_at() {
        let ctx = chain_ctx(&TIMES);
        let chosen_height = 8_usize;
        let hash = {
            let tree = ctx.chain.block_tree.read();
            let Some(node) = tree.active_node_at_height(u32::try_from(chosen_height).unwrap_or(0))
            else {
                panic!("the fixture has a block at that height");
            };
            node.hash
        };

        let result = stats(&ctx, &json!([2, hash.to_string_be()]));

        assert_eq!(
            field(&result, "window_final_block_height"),
            Some(i64::try_from(chosen_height).unwrap_or(0))
        );
        assert_eq!(
            result
                .get("window_final_block_hash")
                .and_then(JsonValueTrait::as_str),
            Some(hash.to_string_be().as_str())
        );
        assert_eq!(
            field(&result, "time"),
            Some(i64::from(TIMES[chosen_height]))
        );
        let expected = i64::from(median_time_past(&TIMES, chosen_height))
            - i64::from(median_time_past(&TIMES, chosen_height - 2));
        assert_eq!(field(&result, "window_interval"), Some(expected));
        let expected_txcount = (1..=i64::try_from(chosen_height).unwrap_or(0) + 1).sum::<i64>();
        assert_eq!(
            field(&result, "txcount"),
            Some(expected_txcount),
            "a historical block on the applied chain has a knowable count: {result:?}"
        );
        assert_ne!(
            field(&result, "txcount"),
            field(&stats(&ctx, &json!([2])), "txcount"),
            "reporting the tip's total against another block would pass the check above \
             only by coincidence; these must differ"
        );
    }

    #[test]
    fn a_header_only_block_above_the_applied_tip_is_refused() {
        let ctx = chain_ctx(&TIMES);
        let Some(tip) = ctx.chain.applied_tip.load_full() else {
            panic!("the fixture has an applied tip");
        };
        let ahead = {
            let mut tree = ctx.chain.block_tree.write();
            let Ok(tip_node) = tree.node(tip.tip_id) else {
                panic!("the applied tip must be in the tree");
            };
            let candidate = header(tip_node.header.compute_hash(), 1_008_000, 99);
            let hash = Hash256::from_le_bytes(candidate.compute_hash().as_bytes());
            let _id = tree
                .insert_node(Some(tip.tip_id), candidate, NodeStatus::Active)
                .unwrap_or_else(|err| panic!("insert_node failed: {err}"));
            hash
        };

        let error = getchaintxstats(&ctx, &json!([2, ahead.to_string_be()]))
            .err()
            .unwrap_or_else(|| panic!("a header-only block must be refused"));
        assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER);
    }

    #[test]
    fn a_log_that_does_not_reach_genesis_reports_no_count() {
        let ctx = chain_ctx(&TIMES);
        {
            let mut blocks = ctx.chain.blocks.write();
            let kept: Vec<BlockRecord> = blocks.iter().skip(1).cloned().collect();
            blocks.clear();
            for record in kept {
                blocks.push(record);
            }
        }
        let chosen = TIMES.len() - 5;
        let hash = {
            let tree = ctx.chain.block_tree.read();
            let Some(node) = tree.active_node_at_height(u32::try_from(chosen).unwrap_or(0)) else {
                panic!("the fixture has a block at that height");
            };
            node.hash
        };
        let result = stats(&ctx, &json!([2, hash.to_string_be()]));
        assert!(result.get("txcount").is_none(), "{result:?}");
    }

    #[test]
    fn the_durable_counter_does_not_answer_for_a_historical_block() {
        const TIP_TOTAL: u64 = 999_999;

        let ctx = chain_ctx_with_counter(&TIMES, Some(TIP_TOTAL));
        let chosen = TIMES.len() - 5;
        let hash = {
            let tree = ctx.chain.block_tree.read();
            let Some(node) = tree.active_node_at_height(u32::try_from(chosen).unwrap_or(0)) else {
                panic!("the fixture has a block at that height");
            };
            node.hash
        };

        assert_eq!(
            field(&stats(&ctx, &json!([2])), "txcount"),
            Some(i64::try_from(TIP_TOTAL).unwrap_or(0)),
            "the applied tip is exactly what the durable counter is for"
        );

        let historical = i64::try_from(chosen).unwrap_or(0);
        assert_eq!(
            field(&stats(&ctx, &json!([2, hash.to_string_be()])), "txcount"),
            Some((historical + 1) * (historical + 2) / 2),
            "a historical block is counted through the log, not handed the tip's total"
        );
    }

    #[test]
    fn a_durable_tip_total_does_not_block_a_complete_log_window() {
        const TIP_TOTAL: u64 = 999_999;
        let ctx = chain_ctx_with_counter(&TIMES, Some(TIP_TOTAL));
        let blocks = 4_i64;
        let final_height = TIMES.len() - 1;
        let past_height = final_height - usize::try_from(blocks).unwrap_or(0);
        let expected: i64 = (past_height + 1..=final_height)
            .map(|height| i64::try_from(height).unwrap_or(0) + 1)
            .sum();
        let mixed = i64::try_from(TIP_TOTAL).unwrap_or(0)
            - (0..=past_height)
                .map(|height| i64::try_from(height).unwrap_or(0) + 1)
                .sum::<i64>();
        assert_ne!(
            expected, mixed,
            "the fixture must separate the two sources, or it proves nothing"
        );

        let result = stats(&ctx, &json!([blocks]));
        assert_eq!(
            field(&result, "txcount"),
            Some(i64::try_from(TIP_TOTAL).unwrap_or(0)),
            "the applied tip still answers from the durable counter"
        );
        assert_eq!(
            field(&result, "window_tx_count"),
            Some(expected),
            "the window must come from the log, not durable_tip - log_start: {result:?}"
        );
    }

    #[test]
    fn an_unknown_blockhash_is_not_found() {
        let unknown = Hash256::from_le_bytes(&[0x5c; 32]).to_string_be();
        let error = getchaintxstats(&chain_ctx(&TIMES), &json!([2, unknown]))
            .err()
            .unwrap_or_else(|| panic!("an unknown block must be refused"));
        assert_eq!(error.code(), RpcError::CORE_NOT_FOUND);
    }

    #[test]
    fn a_blockhash_off_the_active_chain_is_refused() {
        let ctx = chain_ctx(&TIMES);
        let stale = {
            let mut tree = ctx.chain.block_tree.write();
            let Some(parent) = tree.active_node_at_height(3).map(|node| node.hash) else {
                panic!("the fixture has a block at height 3");
            };
            let Some(parent_id) = tree.lookup(parent) else {
                panic!("a node the tree returned must be findable");
            };
            let sibling = header(
                BlockHash::from(Hash256::from_le_bytes(&parent.to_le_bytes())),
                1_002_000,
                9_999,
            );
            let hash = Hash256::from_le_bytes(sibling.compute_hash().as_bytes());
            let _id = tree
                .insert_node(Some(parent_id), sibling, NodeStatus::Stale)
                .unwrap_or_else(|err| panic!("insert_node failed: {err}"));
            hash
        };

        let error = getchaintxstats(&ctx, &json!([2, stale.to_string_be()]))
            .err()
            .unwrap_or_else(|| panic!("a stale block must be refused"));
        assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER);
    }

    #[test]
    fn window_tx_count_is_omitted_when_the_log_does_not_cover_the_window() {
        let ctx = chain_ctx(&TIMES);
        ctx.chain.blocks.write().clear();

        let result = stats(&ctx, &json!([4]));

        assert!(result.get("window_interval").is_some(), "{result:?}");
        assert!(result.get("window_tx_count").is_none(), "{result:?}");
        assert!(result.get("txrate").is_none(), "{result:?}");
    }
}

#[cfg(test)]
mod verification_progress_wiring_tests {
    use alloc::sync::Arc;

    use bitcoin_rs_chain::chain::{NodeStatus, TipSnapshot};
    use bitcoin_rs_consensus::header_rules::ChainWork;
    use bitcoin_rs_consensus::primitives::Hash256;
    use sonic_rs::{JsonValueTrait, json};

    use super::*;

    fn half_applied_ctx(chain_tx_count: Option<u64>) -> Arc<Context> {
        let ctx = Context::new();
        let header = Header {
            version: 1,
            prev_blockhash: BlockHash::default(),
            merkle_root: Hash256::default(),
            time: 1_000,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        };
        let id = {
            let mut tree = ctx.chain.block_tree.write();
            let id = tree
                .insert_node(None, header, NodeStatus::Active)
                .unwrap_or_else(|err| panic!("insert: {err}"));
            if let Some(count) = chain_tx_count {
                tree.restore_chain_tx_count(
                    id,
                    bitcoin_rs_chain::chain::ChainTxCount::established(count),
                )
                .unwrap_or_else(|err| panic!("restore: {err}"));
            }
            id
        };
        let applied_chain_tx_count = chain_tx_count.map_or(
            bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
            bitcoin_rs_chain::chain::ChainTxCount::established,
        );
        let hash = header.compute_hash().0;
        ctx.chain.chain_tip.store(Some(Arc::new(TipSnapshot {
            tip_id: id,
            height: 100,
            chainwork: ChainWork::ZERO,
            hash,
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        })));
        ctx.chain.applied_tip.store(Some(Arc::new(TipSnapshot {
            tip_id: id,
            height: 50,
            chainwork: ChainWork::ZERO,
            hash,
            chain_tx_count: applied_chain_tx_count,
        })));
        Arc::new(ctx)
    }

    fn progress_of(ctx: &Arc<Context>) -> f64 {
        let result = getblockchaininfo(ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getblockchaininfo failed: {err}"));
        let Some(progress) = result
            .get("verificationprogress")
            .and_then(JsonValueTrait::as_f64)
        else {
            panic!("verificationprogress missing: {result:?}");
        };
        progress
    }

    #[test]
    fn a_known_count_is_answered_with_cores_estimate_not_the_height_ratio() {
        let progress = progress_of(&half_applied_ctx(Some(5_000)));
        assert!(
            progress < 0.001,
            "expected Core's transaction-count estimate, got {progress}"
        );
    }

    #[test]
    fn an_unknown_count_keeps_the_height_ratio_rather_than_reporting_zero() {
        let progress = progress_of(&half_applied_ctx(None));
        assert!(
            (progress - 0.5).abs() < 1e-9,
            "expected the height ratio, got {progress}"
        );
    }
}

#[cfg(test)]
mod scantxoutset_tests {
    fn scantxoutset(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
        super::scantxoutset(
            ctx,
            params,
            &bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        )
    }

    use alloc::sync::Arc;

    use bitcoin_rs_chain::chain::{NodeId, TipSnapshot};
    use bitcoin_rs_consensus::header_rules::ChainWork;
    use bitcoin_rs_consensus::primitives::{Hash256, OutPoint, TxOut, Txid};
    use bitcoin_rs_storage::utxo::contract::{BlockChanges, UtxoAdd};

    use super::*;

    type TestResult<T = ()> = std::result::Result<T, crate::test_error::TestError>;

    fn test_txid(seed: u64) -> Hash256 {
        let mut bytes = [0_u8; 32];
        bytes[..8].copy_from_slice(&seed.to_le_bytes());
        bytes[8..16].copy_from_slice(&seed.rotate_left(7).to_le_bytes());
        bytes[16..24].copy_from_slice(&seed.wrapping_mul(17).to_le_bytes());
        bytes[24..32].copy_from_slice(&seed.wrapping_add(99).to_le_bytes());
        Hash256::from_le_bytes(&bytes)
    }

    fn burn_p2pkh_script() -> Vec<u8> {
        let mut script = vec![0x76, 0xa9, 0x14];
        script.extend_from_slice(&[0_u8; 20]);
        script.extend_from_slice(&[0x88, 0xac]);
        script
    }

    fn commit_test_utxo(
        ctx: &Context,
        outpoint: OutPoint,
        txout: TxOut,
        coinbase: bool,
        height: u32,
    ) {
        let mut changes = BlockChanges::default();
        changes.add(UtxoAdd::new(outpoint, txout, coinbase, height));
        ctx.populate_fixture_coins(&changes)
            .unwrap_or_else(|err| panic!("commit utxo failed: {err}"));
    }

    #[test]
    fn scantxoutset_addr_returns_matching_unspents() {
        let ctx = Arc::new(Context::new());
        let address = "1111111111111111111114oLvT2";
        let script = burn_p2pkh_script();
        let txout = TxOut {
            value: Amount::from_sat(12_345),
            script_pubkey: script.clone().into(),
        };
        let outpoint = OutPoint::new(Txid::from(test_txid(11)), 0);
        commit_test_utxo(&ctx, outpoint, txout, true, 0);
        commit_test_utxo(
            &ctx,
            OutPoint::new(Txid::from(test_txid(12)), 0),
            TxOut {
                value: Amount::from_sat(9_999),
                script_pubkey: vec![0x51].into(),
            },
            false,
            0,
        );

        let result = scantxoutset(&ctx, &json!(["start", [format!("addr({address})")]]))
            .unwrap_or_else(|err| panic!("scantxoutset failed: {err}"));
        let Some(unspents) = result.get("unspents").and_then(Value::as_array) else {
            panic!("unspents missing: {result:?}");
        };

        assert_eq!(result.get("txouts").and_then(Value::as_u64), Some(2));
        assert_eq!(
            result.get("total_amount").and_then(Value::as_f64),
            Some(0.000_123_45)
        );
        assert_eq!(unspents.len(), 1);
        let first = &unspents[0];
        let expected_txid = {
            let txid = outpoint.txid;
            txid.to_string()
        };
        assert_eq!(
            first.get("txid").and_then(Value::as_str),
            Some(expected_txid.as_str())
        );
        assert_eq!(first.get("vout").and_then(Value::as_u64), Some(0));
        assert_eq!(
            first.get("scriptPubKey").and_then(Value::as_str),
            Some(script.to_lower_hex_string().as_str())
        );
        assert_eq!(
            first.get("amount").and_then(Value::as_f64),
            Some(0.000_123_45)
        );
        assert_eq!(first.get("coinbase").and_then(Value::as_bool), Some(true));
        assert_eq!(first.get("height").and_then(Value::as_u64), Some(0));
        assert_eq!(first.get("confirmations").and_then(Value::as_u64), Some(1));
        let Some(desc) = first.get("desc").and_then(Value::as_str) else {
            panic!("desc missing: {first:?}");
        };
        assert!(desc.starts_with("addr(1111111111111111111114oLvT2)#"));
    }

    #[test]
    fn scantxoutset_waits_for_one_consistent_utxo_and_tip_transition() {
        let transition = bitcoin_rs_chain::chain::TransitionDomain::new().stable_read();
        let context = Context::new().with_chain_transition(transition.clone());
        let old_tip = TipSnapshot {
            tip_id: NodeId::new(0),
            height: 0,
            chainwork: ChainWork::ZERO,
            hash: test_txid(100),
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        };
        context.chain.applied_tip.store(Some(Arc::new(old_tip)));
        let ctx = Arc::new(context);
        let address = "1111111111111111111114oLvT2";
        let script = burn_p2pkh_script();
        commit_test_utxo(
            &ctx,
            OutPoint::new(Txid::from(test_txid(101)), 0),
            TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: script.clone().into(),
            },
            false,
            1,
        );

        let transition_guard = transition.lock();
        let (started_tx, started_rx) = crossbeam_channel::bounded(1);
        let scan_ctx = Arc::clone(&ctx);
        let scanner = std::thread::spawn(move || {
            started_tx
                .send(())
                .unwrap_or_else(|err| panic!("started signal failed: {err}"));
            scantxoutset(&scan_ctx, &json!(["start", [format!("addr({address})")]]))
        });
        started_rx
            .recv()
            .unwrap_or_else(|err| panic!("started receive failed: {err}"));

        commit_test_utxo(
            &ctx,
            OutPoint::new(Txid::from(test_txid(102)), 0),
            TxOut {
                value: Amount::from_sat(20_000),
                script_pubkey: script.into(),
            },
            false,
            1,
        );
        let new_tip = TipSnapshot {
            tip_id: NodeId::new(1),
            height: 1,
            chainwork: ChainWork::from(1_u64),
            hash: test_txid(103),
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        };
        ctx.chain.applied_tip.store(Some(Arc::new(new_tip.clone())));
        drop(transition_guard);

        let result = scanner
            .join()
            .unwrap_or_else(|_| panic!("scanner thread panicked"))
            .unwrap_or_else(|err| panic!("scantxoutset failed: {err}"));
        assert_eq!(result.get("txouts").and_then(Value::as_u64), Some(2));
        assert_eq!(result.get("height").and_then(Value::as_u64), Some(1));
        assert_eq!(
            result.get("bestblock").and_then(Value::as_str),
            Some(new_tip.hash.to_string_be().as_str())
        );
        let unspents = result
            .get("unspents")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("unspents missing: {result:?}"));
        assert_eq!(unspents.len(), 2);
        assert!(unspents.iter().all(|entry| {
            entry.get("height").and_then(Value::as_u64) == Some(1)
                && entry.get("confirmations").and_then(Value::as_u64) == Some(1)
        }));
    }

    #[test]
    fn scantxoutset_accepts_object_form_addr_descriptor() {
        let ctx = Arc::new(Context::new());
        let address = "1111111111111111111114oLvT2";
        let script = burn_p2pkh_script();
        let txout = TxOut {
            value: Amount::from_sat(12_345),
            script_pubkey: script.into(),
        };
        let outpoint = OutPoint::new(Txid::from(test_txid(13)), 0);
        commit_test_utxo(&ctx, outpoint, txout, true, 0);

        let result = scantxoutset(
            &ctx,
            &json!(["start", [{"desc": format!("addr({address})"), "range": [0, 1]}]]),
        )
        .unwrap_or_else(|err| panic!("scantxoutset failed: {err}"));
        let Some(unspents) = result.get("unspents").and_then(Value::as_array) else {
            panic!("unspents missing: {result:?}");
        };

        assert_eq!(result.get("txouts").and_then(Value::as_u64), Some(1));
        assert_eq!(unspents.len(), 1);
        let first = &unspents[0];
        let expected_txid = {
            let txid = outpoint.txid;
            txid.to_string()
        };
        assert_eq!(
            first.get("txid").and_then(Value::as_str),
            Some(expected_txid.as_str())
        );
    }

    #[test]
    fn scantxoutset_refuses_malformed_requests() {
        let ctx = Arc::new(Context::new());
        let cases: &[(&str, Value, &str)] = &[
            (
                "missing scanobjects",
                json!(["start"]),
                "scanobjects argument is required",
            ),
            (
                "non-array scanobjects",
                json!(["start", "addr(1111111111111111111114oLvT2)"]),
                "is not of expected type array",
            ),
            (
                "object without desc",
                json!(["start", [{"range": 0}]]),
                "Descriptor needs to be provided",
            ),
            (
                "inverted range",
                json!(["start", [{"desc": "addr(1111111111111111111114oLvT2)", "range": [2, 1]}]]),
                "must not have begin after end",
            ),
            (
                "unsupported descriptor in object form",
                json!(["start", [{"desc": "wsh(pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798))"}]]),
                "Supported scan descriptors",
            ),
            (
                "unsupported descriptor",
                json!([
                    "start",
                    ["pk(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)"]
                ]),
                "Supported scan descriptors",
            ),
        ];

        for (name, params, message) in cases {
            match scantxoutset(&ctx, params) {
                Ok(value) => panic!("{name} succeeded: {value:?}"),
                Err(err) => assert!(
                    err.to_string().contains(message),
                    "{name}: wanted {message:?}, got {err}"
                ),
            }
        }

        let descriptor = "addr(1111111111111111111114oLvT2)";
        let computed = crate::handlers::util::descriptor_checksum(descriptor)
            .unwrap_or_else(|| panic!("{descriptor} must have a checksum"));
        let Err(error) = scantxoutset(&ctx, &json!(["start", [format!("{descriptor}#badbadba")]]))
        else {
            panic!("a wrong checksum must be refused");
        };
        assert_eq!(
            error.to_string(),
            format!("Provided checksum 'badbadba' does not match computed checksum '{computed}'")
        );

        let Err(error) = scantxoutset(
            &ctx,
            &json!([
                "start",
                ["addr(tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx)"]
            ]),
        ) else {
            panic!("another network's address must be refused");
        };
        assert_eq!(error.to_string(), "Address is not valid");
    }

    #[test]
    fn scantxoutset_empty_and_named_start_match_genesis() {
        let ctx = Arc::new(Context::new());
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("scantxoutset", &json!({"action":"start", "scanobjects":[]}))
            .unwrap_or_else(|error| panic!("empty scan: {error}"));
        assert_eq!(result["success"].as_bool(), Some(true));
        assert_eq!(
            result["bestblock"].as_str(),
            Some(
                ctx.chain
                    .chain_network
                    .genesis_block_hash()
                    .to_string()
                    .as_str()
            )
        );
        assert_eq!(result["txouts"].as_u64(), Some(0));
        assert!(
            result["unspents"]
                .as_array()
                .unwrap_or_else(|| panic!("expected array"))
                .is_empty()
        );
    }

    // API-35
    #[test]
    fn scantxoutset_status_abort_release_and_failure_cleanup() {
        let ctx = Arc::new(Context::new());
        let permit = ctx
            .chain
            .utxo
            .reserve_scan()
            .unwrap_or_else(|error| panic!("reserve: {error}"));
        assert_eq!(
            scantxoutset(&ctx, &json!(["status"]))
                .unwrap_or_else(|error| panic!("status: {error}"))["progress"]
                .as_u64(),
            Some(0)
        );
        assert_eq!(
            scantxoutset(&ctx, &json!(["start", []]))
                .err()
                .unwrap_or_else(|| panic!("reserved"))
                .code(),
            -8
        );
        assert_eq!(
            scantxoutset(&ctx, &json!(["abort"]))
                .unwrap_or_else(|error| panic!("abort: {error}"))
                .as_bool(),
            Some(true)
        );
        let result = scantxoutset_scan(
            &ctx,
            &permit,
            &std::collections::BTreeMap::new(),
            &bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        )
        .unwrap_or_else(|error| panic!("cancel result: {error}"));
        assert_eq!(result["success"].as_bool(), Some(false));
        drop(permit);
        assert!(
            scantxoutset(&ctx, &json!(["status"]))
                .unwrap_or_else(|error| panic!("idle: {error}"))
                .is_null()
        );
        assert!(scantxoutset(&ctx, &json!(["start", ["invalid"]])).is_err());
        assert!(
            scantxoutset(&ctx, &json!(["status"]))
                .unwrap_or_else(|error| panic!("idle after error: {error}"))
                .is_null()
        );
    }

    #[test]
    fn scan_can_abort_while_waiting_for_chain_transition() {
        let transition = bitcoin_rs_chain::chain::TransitionDomain::new().stable_read();
        let ctx = Arc::new(Context::new().with_chain_transition(transition.clone()));
        let held = transition.lock();
        let worker_ctx = Arc::clone(&ctx);
        let (sent, received) = crossbeam_channel::bounded(1);
        let worker = std::thread::spawn(move || {
            let result = scantxoutset(&worker_ctx, &json!(["start", []]));
            sent.send(result)
                .unwrap_or_else(|error| panic!("send scan result: {error}"));
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while ctx.chain.utxo.scan_progress().is_none() {
            assert!(std::time::Instant::now() < deadline, "scan never reserved");
            std::thread::yield_now();
        }
        assert!(ctx.chain.utxo.abort_scan());
        let result = received
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap_or_else(|error| panic!("abort blocked behind transition: {error}"))
            .unwrap_or_else(|error| panic!("cancel response: {error}"));
        assert_eq!(result["success"].as_bool(), Some(false));
        assert_eq!(result["txouts"].as_u64(), Some(0));
        drop(held);
        worker.join().unwrap_or_else(|_| panic!("worker panicked"));
        assert_eq!(ctx.chain.utxo.scan_progress(), None);
    }

    #[test]
    fn scan_projection_uses_retained_branch_after_tip_changes() {
        let ctx = Context::new();
        let tip = TipSnapshot {
            tip_id: NodeId::new(0),
            height: 3,
            chainwork: ChainWork::ZERO,
            hash: test_txid(300),
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        };
        ctx.chain.applied_tip.store(Some(Arc::new(tip.clone())));
        let applied = ctx.chain.applied_view();
        let script = burn_p2pkh_script();
        let scan = bitcoin_rs_storage::utxo::UtxoScan {
            txouts: 1,
            unspents: vec![bitcoin_rs_storage::utxo::UtxoCoin {
                outpoint: OutPoint::new(test_txid(301).into(), 0),
                txout: TxOut {
                    value: Amount::from_sat(7),
                    script_pubkey: script.clone().into(),
                },
                coinbase: false,
                height: 3,
            }],
        };
        let mut changed = tip.clone();
        changed.hash = test_txid(302);
        ctx.chain.applied_tip.store(Some(Arc::new(changed)));
        let descs = std::collections::BTreeMap::from([(script, "original descriptor".into())]);
        let hashes = scan_ancestry(&ctx, &scan, &applied, || Ok(false), 1)
            .unwrap_or_else(|error| panic!("ancestry: {error}"))
            .unwrap_or_else(|| panic!("unexpected cancellation"));
        let (unspents, _, _) =
            scan_unspents(&scan, &descs, &hashes, applied.height(), || Ok(false))
                .unwrap_or_else(|error| panic!("retained view: {error}"));
        assert_eq!(unspents[0].block_hash, tip.hash.to_string());
    }

    fn stale_branch_fixture() -> TestResult<(
        Context,
        AppliedView,
        bitcoin_rs_storage::utxo::UtxoScan,
        Hash256,
    )> {
        let ctx = Context::new();
        let (old, new, expected) = {
            let mut tree = ctx.chain.block_tree.write();
            let genesis = Header {
                version: 1,
                prev_blockhash: BlockHash::default(),
                merkle_root: Hash256::default(),
                time: 1_000_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            };
            let genesis_id = tree.insert_node(None, genesis, NodeStatus::Active)?;
            let mut parent = genesis_id;
            let mut expected = Hash256::default();
            for height in 1..=300 {
                let header = Header {
                    prev_blockhash: BlockHash::from(tree.node(parent)?.hash),
                    time: 1_000_000 + height,
                    nonce: height,
                    ..genesis
                };
                parent = tree.insert_node(Some(parent), header, NodeStatus::Active)?;
                if height == 1 {
                    expected = tree.node(parent)?.hash;
                }
            }
            let old = tree.tip().ok_or("missing old tip")?;
            parent = genesis_id;
            for height in 1..=301 {
                let header = Header {
                    prev_blockhash: BlockHash::from(tree.node(parent)?.hash),
                    time: 1_000_000 + height,
                    nonce: 1000 + height,
                    ..genesis
                };
                parent = tree.insert_node(Some(parent), header, NodeStatus::Active)?;
            }
            let new = tree.tip().ok_or("missing new tip")?;
            (old, new, expected)
        };
        ctx.chain.applied_tip.store(Some(old));
        let applied = ctx.chain.applied_view();
        ctx.chain.applied_tip.store(Some(new));
        let scan = bitcoin_rs_storage::utxo::UtxoScan {
            txouts: 100,
            unspents: (0..100)
                .map(|index| bitcoin_rs_storage::utxo::UtxoCoin {
                    outpoint: OutPoint::new(test_txid(index).into(), 0),
                    txout: TxOut {
                        value: Amount::from_sat(7),
                        script_pubkey: vec![0x51].into(),
                    },
                    height: 1,
                    coinbase: false,
                })
                .collect(),
        };
        Ok((ctx, applied, scan, expected))
    }

    #[test]
    fn scan_stale_ancestry_walk_is_shared_bounded_and_cancellable() -> TestResult {
        let (ctx, applied, scan, expected) = stale_branch_fixture()?;
        let checks = std::cell::Cell::new(0);
        let hashes = scan_ancestry(
            &ctx,
            &scan,
            &applied,
            || {
                checks.set(checks.get() + 1);
                Ok(false)
            },
            301,
        )?
        .ok_or("unexpected abort")?;
        assert_eq!(
            hashes.len(),
            1,
            "only requested distinct heights are retained"
        );
        assert_eq!(hashes.get(&1), Some(&expected));
        assert!(
            checks.get() < 10,
            "duplicates must not repeat the ancestry walk"
        );
        assert!(matches!(
            scan_ancestry(&ctx, &scan, &applied, || Ok(false), 100),
            Err(RpcError::Misc(_))
        ));
        checks.set(0);
        assert!(
            scan_ancestry(
                &ctx,
                &scan,
                &applied,
                || {
                    checks.set(checks.get() + 1);
                    Ok(checks.get() == 3)
                },
                301
            )?
            .is_none(),
            "abort during an old-branch walk"
        );
        checks.set(0);
        assert!(
            scan_ancestry(
                &ctx,
                &scan,
                &applied,
                || {
                    checks.set(checks.get() + 1);
                    if checks.get() == 3 {
                        Err(RpcError::Misc("deadline reached".into()))
                    } else {
                        Ok(false)
                    }
                },
                301
            )
            .is_err(),
            "deadline errors must survive ancestry projection"
        );
        let held = ctx.chain.block_tree.write();
        checks.set(0);
        assert!(
            scan_ancestry(
                &ctx,
                &scan,
                &applied,
                || {
                    checks.set(checks.get() + 1);
                    Ok(checks.get() == 2)
                },
                301
            )?
            .is_none(),
            "abort while waiting for the tree writer"
        );
        drop(held);
        Ok(())
    }

    #[test]
    fn scan_projection_abort_totals_only_the_completed_prefix() -> TestResult {
        let (ctx, applied, scan, expected) = stale_branch_fixture()?;
        let hashes = std::collections::BTreeMap::from([(1, expected)]);
        let descs = std::collections::BTreeMap::from([(vec![0x51], "raw(51)#8lvh9jxk".into())]);
        let checks = std::cell::Cell::new(0);
        let (unspents, amount, complete) =
            scan_unspents(&scan, &descs, &hashes, applied.height(), || {
                checks.set(checks.get() + 1);
                Ok(checks.get() == 2)
            })?;
        assert!(!complete);
        assert_eq!(unspents.len(), 1);
        assert_eq!(amount, 7);
        assert_eq!(unspents[0].block_hash, expected.to_string());
        assert_ne!(
            ctx.chain.applied_hash(),
            applied.hash(ctx.chain.chain_network)
        );
        Ok(())
    }

    #[test]
    fn scan_descriptor_limits_and_public_fixed_forms() {
        let ctx = Arc::new(Context::new());
        let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        for desc in [
            "raw(51)".to_string(),
            format!("pkh({key})"),
            format!("wpkh({key})"),
            format!("sh(wpkh({key}))"),
            format!("tr({key})"),
        ] {
            assert!(scantxoutset(&ctx, &json!(["start", [desc]])).is_ok());
        }
        for range in [
            json!(-1),
            json!([-1, 1]),
            json!([2, 1]),
            json!(2_147_483_648u64),
            json!([0, 1_000_000]),
        ] {
            assert_eq!(
                scantxoutset(&ctx, &json!(["start", [{"desc":"raw(51)","range":range}]]))
                    .err()
                    .unwrap_or_else(|| panic!("range refused"))
                    .code(),
                -8
            );
        }
        let descriptors = vec!["raw(51)"; bitcoin_rs_storage::utxo::scan::MAX_SCAN_SCRIPTS + 1];
        assert_eq!(
            scantxoutset(&ctx, &json!(["start", descriptors]))
                .err()
                .unwrap_or_else(|| panic!("count bound"))
                .code(),
            -8
        );
        let secret = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
        assert_eq!(
            scantxoutset(&ctx, &json!(["start", [format!("wpkh({secret}/0)")]]))
                .err()
                .unwrap_or_else(|| panic!("private descriptor refused"))
                .code(),
            -5
        );
        let repeated = vec![format!("raw({})", "51".repeat(550)); 1024];
        assert_eq!(
            scantxoutset(&ctx, &json!(["start", repeated]))
                .err()
                .unwrap_or_else(|| panic!("aggregate bytes bounded before scan"))
                .code(),
            -8
        );
        let oversized = format!("raw({})", "51".repeat(MAX_SCAN_DESCRIPTOR_BYTES));
        assert_eq!(
            scantxoutset(&ctx, &json!(["start", [oversized]]))
                .err()
                .unwrap_or_else(|| panic!("byte bound"))
                .code(),
            -8
        );
    }

    const SCAN_XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

    #[test]
    fn scan_expansion_budget_counts_ranges_paths_and_duplicates() -> TestResult {
        let ctx = Arc::new(Context::new());
        let single = format!("wpkh({SCAN_XPUB}/0/*)");
        let multi = format!("wpkh({SCAN_XPUB}/<0;1>/*)");
        for objects in [
            json!([{"desc":single,"range":1024}]),
            json!([{"desc":multi,"range":512}]),
            json!([multi]),
            json!([{"desc":single,"range":512},{"desc":single,"range":512}]),
            json!([{"desc":format!("wpkh({SCAN_XPUB}/*h)"),"range":1023},"raw(51)"]),
        ] {
            let error = scantxoutset(&ctx, &json!(["start", objects]))
                .err()
                .ok_or("oversized scan succeeded")?;
            assert_eq!(error.code(), -8);
            assert_eq!(ctx.chain.utxo.scan_progress(), None);
        }
        for objects in [
            json!([{"desc":single,"range":1023}]),
            json!([{"desc":multi,"range":511}]),
            json!([single]),
            json!([{"desc":format!("wpkh({SCAN_XPUB}/<0;1>/7)"),"range":999_999}]),
        ] {
            let result = scantxoutset(&ctx, &json!(["start", objects]))?;
            assert_eq!(result["success"].as_bool(), Some(true));
            assert_eq!(ctx.chain.utxo.scan_progress(), None);
        }
        Ok(())
    }

    #[test]
    fn scan_ranged_keys_preserve_refusals_and_release_reservation() -> TestResult {
        let ctx = Arc::new(Context::new());
        let tpub = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
        let secret = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
        for desc in [
            format!("wpkh({SCAN_XPUB}/0h/*)"),
            format!("wpkh({SCAN_XPUB}/<0;1h>/*)"),
            format!("wpkh({SCAN_XPUB}/*h)"),
            format!("wpkh({SCAN_XPUB}/<0;1>/*h)"),
            format!("wpkh({SCAN_XPUB}/<0;0>/*)"),
            format!("wpkh({tpub}/0/*)"),
            format!("wpkh({secret}/<0;1>/*)"),
            format!("wpkh({SCAN_XPUB}/0/*)#badbadba"),
            "addr(foo*)".into(),
        ] {
            let error = scantxoutset(&ctx, &json!(["start", [{"desc":desc,"range":[0,1]}]]))
                .err()
                .ok_or_else(|| format!("invalid descriptor succeeded: {desc}"))?;
            assert_eq!(error.code(), -5, "{desc}: {error}");
            assert_eq!(ctx.chain.utxo.scan_progress(), None);
            assert_eq!(
                scantxoutset(&ctx, &json!(["start", []]))?["success"].as_bool(),
                Some(true)
            );
        }
        Ok(())
    }

    #[test]
    fn scan_expansion_observes_abort_shutdown_and_deadline() -> TestResult {
        use std::cell::Cell;

        let ctx = Arc::new(Context::new());
        for cause in ["abort", "shutdown", "deadline"] {
            let permit = ctx.chain.utxo.reserve_scan()?;
            let cancellation_writer = bitcoin_rs_consensus::latch::LatchWriter::new();
            let cancellation = cancellation_writer.reader();
            let descriptor = scan_descriptor(
                &format!("wpkh({SCAN_XPUB}/<0;1>/*)"),
                Some((0, 9)),
                ctx.chain.chain_network,
            )?;
            let emitted = Cell::new(0);
            let result = descriptor.expand(
                &|| {
                    if emitted.get() >= 2 {
                        if cause == "deadline" {
                            return Err(scan_error(
                                &bitcoin_rs_storage::utxo::scan::UtxoScanError::Limit("60 seconds"),
                            ));
                        }
                        if cause == "shutdown" {
                            cancellation_writer.trigger();
                        } else {
                            ctx.chain.utxo.abort_scan();
                        }
                    }
                    permit
                        .cancelled(|| cancellation.is_triggered())
                        .map_err(|error| scan_error(&error))
                },
                |_| {
                    emitted.set(emitted.get() + 1);
                    Ok(())
                },
            );
            assert!(emitted.get() > 0 && emitted.get() < 20);
            if cause == "deadline" {
                assert!(result.is_err(), "deadline ignored");
            } else {
                result?;
                let response = scantxoutset_scan(
                    &ctx,
                    &permit,
                    &std::collections::BTreeMap::new(),
                    &cancellation,
                )?;
                assert_eq!(response["success"].as_bool(), Some(false));
                assert_eq!(response["txouts"].as_u64(), Some(0));
            }
            drop(permit);
            assert_eq!(ctx.chain.utxo.scan_progress(), None);
            assert_eq!(
                scantxoutset(&ctx, &json!(["start", []]))?["success"].as_bool(),
                Some(true)
            );
        }
        Ok(())
    }

    #[test]
    fn scantxoutset_abort_returns_false() {
        let ctx = Arc::new(Context::new());
        let result = scantxoutset(&ctx, &json!(["abort"]))
            .unwrap_or_else(|err| panic!("scantxoutset abort failed: {err}"));
        assert_eq!(result.as_bool(), Some(false));
    }

    #[test]
    fn ranged_descriptor_matches_fixed_descriptors() {
        let ctx = Arc::new(Context::new());
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let ranged_desc = format!("wpkh({xpub}/0/*)");
        let fixed_0 = format!("wpkh({xpub}/0/0)");
        let fixed_1 = format!("wpkh({xpub}/0/1)");
        let fixed_2 = format!("wpkh({xpub}/0/2)");

        let scripts =
            scan_descriptor_range(&ranged_desc, Network::Mainnet, Some((0, 2)), || Ok(false))
                .unwrap_or_else(|err| panic!("derive ranged scripts: {err}"));
        assert_eq!(scripts.len(), 3);

        let single = scan_descriptor_range(&fixed_0, Network::Mainnet, None, || Ok(false))
            .unwrap_or_else(|err| panic!("scan_descriptor fixed form: {err}"))
            .pop()
            .unwrap_or_else(|| panic!("scan_descriptor fixed form produced no script"));
        assert_eq!(single.script_pubkey, scripts[0].script_pubkey);
        assert_eq!(single.desc, scripts[0].desc);

        for (i, s) in scripts.iter().enumerate() {
            let idx_u64 = u64::try_from(i).unwrap_or(0);
            let idx_u32 = u32::try_from(i).unwrap_or(0);
            let outpoint = OutPoint::new(Txid::from(test_txid(50 + idx_u64)), idx_u32);
            let txout = TxOut {
                value: Amount::from_sat(10_000 * (idx_u64 + 1)),
                script_pubkey: s.script_pubkey.clone().into(),
            };
            commit_test_utxo(&ctx, outpoint, txout, false, 0);
        }

        let ranged_result = scantxoutset(
            &ctx,
            &json!(["start", [{"desc": ranged_desc, "range": [0, 2]}]]),
        )
        .unwrap_or_else(|err| panic!("ranged scan failed: {err}"));

        let fixed_result = scantxoutset(&ctx, &json!(["start", [fixed_0, fixed_1, fixed_2]]))
            .unwrap_or_else(|err| panic!("fixed scan failed: {err}"));

        assert_eq!(ranged_result["txouts"], fixed_result["txouts"]);
        assert_eq!(ranged_result["total_amount"], fixed_result["total_amount"]);
        assert_eq!(ranged_result["unspents"], fixed_result["unspents"]);

        let unspents = ranged_result["unspents"]
            .as_array()
            .unwrap_or_else(|| panic!("unspents missing: {ranged_result:?}"));
        assert_eq!(unspents.len(), 3);
        for entry in unspents {
            assert!(entry.get("txid").is_some());
            assert!(entry.get("vout").is_some());
            assert!(entry.get("amount").is_some());
            assert!(entry.get("desc").is_some());
        }
    }

    #[test]
    fn multipath_expansion_uses_index_major_branch_inner_order() {
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let desc = format!("wpkh({xpub}/<0;1>/*)");
        let scripts = scan_descriptor_range(&desc, Network::Mainnet, Some((0, 2)), || Ok(false))
            .unwrap_or_else(|err| panic!("scan_descriptor_range failed: {err}"));
        assert_eq!(scripts.len(), 6);
        let descs: Vec<&str> = scripts.iter().map(|s| s.desc.as_str()).collect();
        assert!(
            descs[0].contains("/0/0]"),
            "expected /0/0, got {}",
            descs[0]
        );
        assert!(
            descs[1].contains("/1/0]"),
            "expected /1/0, got {}",
            descs[1]
        );
        assert!(
            descs[2].contains("/0/1]"),
            "expected /0/1, got {}",
            descs[2]
        );
        assert!(
            descs[3].contains("/1/1]"),
            "expected /1/1, got {}",
            descs[3]
        );
        assert!(
            descs[4].contains("/0/2]"),
            "expected /0/2, got {}",
            descs[4]
        );
        assert!(
            descs[5].contains("/1/2]"),
            "expected /1/2, got {}",
            descs[5]
        );
    }

    // API-35
    #[test]
    fn ranged_descriptor_budget_bounds_and_omitted_multipath_default() {
        let ctx = Arc::new(Context::new());
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

        let ok = scantxoutset(
            &ctx,
            &json!(["start", [{"desc": format!("wpkh({xpub}/0/*)"), "range": [0, 1023]}]]),
        );
        assert!(ok.is_ok(), "range [0, 1023] must succeed: {ok:?}");

        let err_1024 = scantxoutset(
            &ctx,
            &json!(["start", [{"desc": format!("wpkh({xpub}/0/*)"), "range": [0, 1024]}]]),
        )
        .err()
        .unwrap_or_else(|| panic!("range [0, 1024] must fail"));
        assert_eq!(err_1024.code(), -8);

        let err_multipath =
            scantxoutset(&ctx, &json!(["start", [format!("wpkh({xpub}/<0;1>/*)")]]))
                .err()
                .unwrap_or_else(|| panic!("omitted multipath default must fail on 2002 scripts"));
        assert_eq!(err_multipath.code(), -8);
    }

    #[test]
    fn cancellation_during_ranged_scan_releases_reservation() {
        let ctx = Arc::new(Context::new());
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let stop = bitcoin_rs_consensus::latch::LatchWriter::new();
        stop.trigger();
        let cancel_reader = stop.reader();

        let result = super::scantxoutset(
            &ctx,
            &json!(["start", [{"desc": format!("wpkh({xpub}/0/*)"), "range": [0, 10]}]]),
            &cancel_reader,
        )
        .unwrap_or_else(|err| panic!("cancelled scan returned error: {err}"));
        assert_eq!(result["success"].as_bool(), Some(false));
        assert_eq!(ctx.chain.utxo.scan_progress(), None);
    }

    struct OracleCoin {
        seed: u64,
        script: Vec<u8>,
        value_sat: u64,
        coinbase: bool,
    }

    fn commit_oracle_coins(ctx: &Arc<Context>, coins: &[OracleCoin]) {
        for coin in coins {
            let txout = TxOut {
                value: Amount::from_sat(coin.value_sat),
                script_pubkey: coin.script.clone().into(),
            };
            commit_test_utxo(
                ctx,
                OutPoint::new(Txid::from(test_txid(coin.seed)), 0),
                txout,
                coin.coinbase,
                0,
            );
        }
    }
    fn oracle_btc(sat: u64) -> f64 {
        let sat = match u32::try_from(sat) {
            Ok(sat) => sat,
            Err(error) => panic!("oracle sats fit u32: {error}"),
        };
        f64::from(sat) / 100_000_000_f64
    }

    type ExpectedUnspent<'a> = ([u8; 32], u32, u64, bool, &'a Vec<u8>);

    #[test]
    fn scan_streams_engine_coins_without_resident_image() {
        let ctx = Arc::new(Context::new());
        let script_a = burn_p2pkh_script();
        let script_b = vec![0x51];
        let script_c = vec![0x6a];
        let coins = [
            OracleCoin {
                seed: 11,
                script: script_a.clone(),
                value_sat: 12_345,
                coinbase: true,
            },
            OracleCoin {
                seed: 12,
                script: script_b.clone(),
                value_sat: 9_999,
                coinbase: false,
            },
            OracleCoin {
                seed: 13,
                script: script_a.clone(),
                value_sat: 50_000,
                coinbase: false,
            },
            OracleCoin {
                seed: 14,
                script: script_b.clone(),
                value_sat: 7_000,
                coinbase: true,
            },
            OracleCoin {
                seed: 15,
                script: script_a.clone(),
                value_sat: 123_456,
                coinbase: false,
            },
            OracleCoin {
                seed: 16,
                script: script_c.clone(),
                value_sat: 1_000_000,
                coinbase: false,
            },
        ];
        commit_oracle_coins(&ctx, &coins);

        let genesis = ctx
            .chain
            .applied_view()
            .hash(ctx.chain.chain_network)
            .to_string_be();
        let result = scantxoutset(
            &ctx,
            &json!(["start", ["addr(1111111111111111111114oLvT2)", "raw(51)"]]),
        )
        .unwrap_or_else(|err| panic!("scantxoutset failed: {err}"));

        assert_eq!(result["success"].as_bool(), Some(true));
        assert_eq!(result["height"].as_u64(), Some(0));
        assert_eq!(result["bestblock"].as_str(), Some(genesis.as_str()));
        assert_eq!(result["txouts"].as_u64(), Some(6));
        assert_eq!(result["total_amount"].as_f64(), Some(oracle_btc(202_800)));

        let scanned_scripts: std::collections::BTreeSet<Vec<u8>> =
            [script_a.clone(), script_b.clone()].into_iter().collect();
        let mut expected: Vec<ExpectedUnspent<'_>> = coins
            .iter()
            .filter(|coin| scanned_scripts.contains(&coin.script))
            .map(|coin| {
                let txid = Hash256::from(Txid::from(test_txid(coin.seed)));
                (
                    txid.to_le_bytes(),
                    0,
                    coin.value_sat,
                    coin.coinbase,
                    &coin.script,
                )
            })
            .collect();
        expected.sort();
        let unspents = result["unspents"].as_array().unwrap_or_else(|| {
            panic!("unspents missing: {result:?}");
        });
        assert_eq!(unspents.len(), expected.len(), "unspents: {result:?}");
        for (row, (key, vout, value_sat, coinbase, script)) in unspents.iter().zip(&expected) {
            let txid = Txid::from(Hash256::from_le_bytes(key));
            assert_eq!(row["txid"].as_str(), Some(txid.to_string().as_str()));
            assert_eq!(row["vout"].as_u64(), Some(u64::from(*vout)));
            assert_eq!(row["amount"].as_f64(), Some(oracle_btc(*value_sat)));
            assert_eq!(row["coinbase"].as_bool(), Some(*coinbase));
            assert_eq!(row["height"].as_u64(), Some(0));
            assert_eq!(row["confirmations"].as_u64(), Some(1));
            assert_eq!(row["blockhash"].as_str(), Some(genesis.as_str()));
            assert_eq!(
                row["scriptPubKey"].as_str(),
                Some(script.to_lower_hex_string().as_str())
            );
        }

        assert!(
            ctx.chain.utxo.fixture_set().all_records().is_empty(),
            "scantxoutset must not rebuild the resident coin image",
        );
        let view = ctx
            .chain
            .utxo
            .lock_stable_view()
            .unwrap_or_else(|error| panic!("committed view: {error}"));
        assert_eq!(view.len(), coins.len());
        for coin in &coins {
            let outpoint = OutPoint::new(Txid::from(test_txid(coin.seed)), 0);
            let actual = view
                .get_entry(&outpoint)
                .unwrap_or_else(|| panic!("committed coin missing: {outpoint:?}"));
            assert_eq!(actual.txout.value.to_sat(), coin.value_sat);
            assert_eq!(
                actual.txout.script_pubkey.as_slice(),
                coin.script.as_slice()
            );
            assert_eq!(actual.coinbase, coin.coinbase);
        }
    }

    #[test]
    fn scan_snapshot_ignores_commit_landing_mid_scan() {
        let ctx = Arc::new(Context::new());
        let coin_count = 2_000_u64;
        let scripts_per_txid = 200_u64;
        let coins: Vec<OracleCoin> = (0..coin_count)
            .map(|seed| {
                let script_index = match u8::try_from(seed % scripts_per_txid) {
                    Ok(script_index) => script_index,
                    Err(error) => panic!("script index fits u8: {error}"),
                };
                OracleCoin {
                    seed,
                    script: vec![0x51, 0x00, script_index],
                    value_sat: 1_000 + seed,
                    coinbase: false,
                }
            })
            .collect();
        commit_oracle_coins(&ctx, &coins);
        let scanned_script = coins[0].script.clone();
        let scanned_descriptor = format!("raw({})", scanned_script.to_lower_hex_string());

        let walk_gate = ctx.chain.utxo.arm_scan_walk_gate();
        let (committed_tx, committed_rx) = crossbeam_channel::bounded::<()>(1);
        let commit_ctx = Arc::clone(&ctx);
        let commit_gate = std::sync::Arc::clone(&walk_gate);
        let committer = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !commit_gate.parked() {
                if std::time::Instant::now() > deadline {
                    panic!("scan never reached the gated mid-walk point");
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            let mut changes = BlockChanges::default();
            changes.add(UtxoAdd::new(
                OutPoint::new(Txid::from(test_txid(999_999)), 0),
                TxOut {
                    value: Amount::from_sat(777),
                    script_pubkey: scanned_script.into(),
                },
                false,
                0,
            ));
            commit_ctx
                .populate_fixture_coins(&changes)
                .unwrap_or_else(|err| panic!("mid-scan commit failed: {err}"));
            if !commit_gate.open() {
                panic!("scan walk gate timed out before the mid-scan commit");
            }
            committed_tx
                .send(())
                .unwrap_or_else(|err| panic!("commit signal failed: {err}"));
        });

        let result = scantxoutset(&ctx, &json!(["start", [scanned_descriptor]]))
            .unwrap_or_else(|err| panic!("scantxoutset failed: {err}"));
        committer
            .join()
            .unwrap_or_else(|error| std::panic::panic_any(error));
        committed_rx
            .recv()
            .unwrap_or_else(|err| panic!("commit signal lost: {err}"));

        let late_txid = Txid::from(test_txid(999_999)).to_string();
        assert_eq!(result["success"].as_bool(), Some(true), "{result:?}");
        assert_eq!(result["txouts"].as_u64(), Some(2_000), "{result:?}");
        let unspents = result["unspents"].as_array().unwrap_or_else(|| {
            panic!("unspents missing: {result:?}");
        });
        assert_eq!(unspents.len(), 10);
        assert!(
            unspents
                .iter()
                .all(|row| row["txid"].as_str() != Some(late_txid.as_str())),
            "mid-scan commit must not appear in the snapshot scan: {result:?}",
        );
        let expected_total: u64 = (0..coin_count)
            .filter(|seed| seed % scripts_per_txid == 0)
            .map(|seed| 1_000 + seed)
            .sum();
        assert_eq!(
            result["total_amount"].as_f64(),
            Some(oracle_btc(expected_total)),
        );
        assert!(
            ctx.chain.utxo.fixture_set().all_records().is_empty(),
            "scantxoutset must not rebuild the resident coin image",
        );
        let view = ctx
            .chain
            .utxo
            .lock_stable_view()
            .unwrap_or_else(|error| panic!("post-commit view: {error}"));
        assert_eq!(view.len(), 2_001);
        let late_outpoint = OutPoint::new(Txid::from(test_txid(999_999)), 0);
        assert_eq!(
            view.get_entry(&late_outpoint)
                .map(|coin| coin.txout.value.to_sat()),
            Some(777),
        );
    }
}

#[cfg(test)]
mod dumptxoutset_tests {
    use alloc::sync::Arc;
    use std::path::PathBuf;
    use std::sync::{Mutex, PoisonError};

    use bitcoin_rs_consensus::primitives::Hash256;
    use sonic_rs::{JsonValueTrait as _, json};

    use crate::context::{
        ChainControl, ChainControlError, Context, SnapshotControlError, SnapshotExport,
    };
    use crate::handlers::Handler;

    struct Exporter {
        seen: Mutex<Option<PathBuf>>,
        failure: Option<fn() -> SnapshotControlError>,
    }

    impl Exporter {
        fn handler(failure: Option<fn() -> SnapshotControlError>) -> (Arc<Self>, Handler) {
            let exporter = Arc::new(Self {
                seen: Mutex::new(None),
                failure,
            });
            let ctx = Context::new().with_chain_control(exporter.clone());
            (exporter, Handler::new(Arc::new(ctx)))
        }

        fn seen(&self) -> Option<PathBuf> {
            self.seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl ChainControl for Exporter {
        fn dump_txoutset(
            &self,
            path: &std::path::Path,
            cancellation: &bitcoin_rs_consensus::latch::LatchReader,
        ) -> Result<SnapshotExport, SnapshotControlError> {
            *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(path.to_path_buf());
            if cancellation.is_triggered() {
                return Err(SnapshotControlError::Interrupted);
            }
            if let Some(failure) = self.failure {
                return Err(failure());
            }
            Ok(SnapshotExport {
                coins_written: 3,
                base_hash: Hash256::from_le_bytes(&[1; 32]).to_string_be(),
                base_height: 7,
                path: "/data/out.dat".to_owned(),
                txoutset_hash: Hash256::from_le_bytes(&[2; 32]).to_string_be(),
                nchaintx: 9,
            })
        }

        fn invalidate_block(&self, _hash: Hash256) -> Result<(), ChainControlError> {
            Err(ChainControlError::UnknownBlock)
        }

        fn verify_chain(
            &self,
            _check_level: u8,
            _nblocks: u32,
            _cancellation: &bitcoin_rs_consensus::latch::LatchReader,
        ) -> Result<bool, ChainControlError> {
            Ok(false)
        }
    }

    // API-33
    #[test]
    fn positional_and_named_arguments_delegate_and_report_the_core_fields() {
        for params in [
            json!(["out.dat", "latest"]),
            json!({"path": "out.dat", "type": "latest"}),
        ] {
            let (exporter, handler) = Exporter::handler(None);
            let result = handler
                .dispatch("dumptxoutset", &params)
                .unwrap_or_else(|error| panic!("{params}: {error}"));
            assert_eq!(exporter.seen(), Some(PathBuf::from("out.dat")), "{params}");
            assert_eq!(result["coins_written"].as_u64(), Some(3));
            assert_eq!(
                result["base_hash"].as_str(),
                Some(Hash256::from_le_bytes(&[1; 32]).to_string_be().as_str())
            );
            assert_eq!(result["base_height"].as_u64(), Some(7));
            assert_eq!(result["path"].as_str(), Some("/data/out.dat"));
            assert_eq!(
                result["txoutset_hash"].as_str(),
                Some(Hash256::from_le_bytes(&[2; 32]).to_string_be().as_str())
            );
            assert_eq!(result["nchaintx"].as_u64(), Some(9));
        }
    }

    // API-33
    #[test]
    fn only_the_latest_type_is_served_and_refusals_never_reach_the_control() {
        for params in [
            json!(["out.dat"]),
            json!(["out.dat", null]),
            json!(["out.dat", ""]),
            json!(["out.dat", "rollback"]),
            json!(["out.dat", "Latest"]),
            json!({"path": "out.dat"}),
        ] {
            let (exporter, handler) = Exporter::handler(None);
            let error = handler
                .dispatch("dumptxoutset", &params)
                .err()
                .unwrap_or_else(|| panic!("{params} must be refused"));
            assert_eq!(error.code(), -8, "{params}: {error}");
            assert_eq!(exporter.seen(), None, "{params}");
        }
        for (params, code) in [
            (json!([]), -32602),
            (json!([5, "latest"]), -3),
            (json!(["out.dat", 5]), -3),
            (json!(["out.dat", "latest", {}]), -1),
            (
                json!({"path": "out.dat", "type": "latest", "rollback": 1}),
                -8,
            ),
        ] {
            let (exporter, handler) = Exporter::handler(None);
            let error = handler
                .dispatch("dumptxoutset", &params)
                .err()
                .unwrap_or_else(|| panic!("{params} must be refused"));
            assert_eq!(error.code(), code, "{params}: {error}");
            assert_eq!(exporter.seen(), None, "{params}");
        }
    }

    #[test]
    fn control_errors_keep_their_transport_codes_and_a_stopped_handler_interrupts() {
        let params = json!(["out.dat", "latest"]);
        let cases: [(fn() -> SnapshotControlError, i64); 4] = [
            (|| SnapshotControlError::File("exists".to_owned()), -8),
            (
                || SnapshotControlError::Unavailable("busy".to_owned()),
                -32603,
            ),
            (|| SnapshotControlError::Failed("disk".to_owned()), -32603),
            (|| SnapshotControlError::Interrupted, -1),
        ];
        for (failure, code) in cases {
            let (_exporter, handler) = Exporter::handler(Some(failure));
            let error = handler
                .dispatch("dumptxoutset", &params)
                .err()
                .unwrap_or_else(|| panic!("the control failure must surface"));
            assert_eq!(error.code(), code, "{error}");
        }

        let (exporter, handler) = Exporter::handler(None);
        handler.stop();
        let error = handler
            .dispatch("dumptxoutset", &params)
            .err()
            .unwrap_or_else(|| panic!("a stopped handler must interrupt the export"));
        assert_eq!(error.code(), -1, "{error}");
        assert_eq!(exporter.seen(), Some(PathBuf::from("out.dat")));
    }

    #[test]
    fn missing_chain_control_is_an_internal_error() {
        let handler = Handler::new(Arc::new(Context::new()));
        let error = handler
            .dispatch("dumptxoutset", &json!(["out.dat", "latest"]))
            .err()
            .unwrap_or_else(|| panic!("no control must refuse the export"));
        assert_eq!(error.code(), -32603, "{error}");
    }
}
