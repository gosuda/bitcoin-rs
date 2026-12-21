use alloc::sync::Arc;
use core::str::FromStr as _;
use std::time::Duration;

use bitcoin::hex::DisplayHex as _;
use bitcoin_rs_chain::chain::TipSnapshot;
use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_index::{IndexWatermark, TweakIndexError, silent_payments::BlockTweaks};
use sonic_rs::{JsonValueTrait as _, Value, json};

use crate::context::{AppliedView, Context};
use crate::error::RpcError;

const MAX_SELECTION_HOPS: usize = 4_096;

fn unavailable(message: &str) -> RpcError {
    RpcError::Misc(format!("Silent payments unavailable: {message}"))
}

pub(crate) fn getblocktweaks(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    let index = ctx.tweak_index.as_ref().ok_or(RpcError::MethodDisabled(
        "getblocktweaks is disabled; enable --silent-payments",
    ))?;
    super::ensure_at_most_params(params, 1)?;
    let params = super::params_array(params)?;
    let selector = params
        .first()
        .ok_or(RpcError::InvalidParams("block height or hash is required"))?;
    let view = ctx.chain.applied_view();
    let tip = view.tip().ok_or_else(|| unavailable("no applied tip"))?;
    if ctx.chain.progress.initial_block_download(
        bitcoin_rs_consensus::primitives::unix_time_secs(),
        ctx.chain.chain_network,
    ) {
        return Err(RpcError::ClientInInitialDownload(
            "getblocktweaks is unavailable during initial block download".to_owned(),
        ));
    }
    let (height, hash) = select_block(ctx, &view, selector)?;
    let expected = IndexWatermark {
        height,
        hash: hash.to_le_bytes(),
    };
    let anchor = IndexWatermark {
        height: tip.height,
        hash: tip.hash.to_le_bytes(),
    };
    let taproot_active = ctx.chain.chain_network.is_taproot_active(height);
    let material = index
        .block_tweaks(expected, anchor, taproot_active)
        .map_err(read_error)?;
    if Hash256::from(material.hash) != hash {
        return Err(RpcError::Internal(
            "Silent payment index row differs from selection".to_owned(),
        ));
    }
    let result = render(&material, height, tip, taproot_active);
    let _stable = ctx
        .chain
        .chain_transition
        .try_lock_for(Duration::ZERO)
        .ok_or_else(|| unavailable("chain transition in progress; retry"))?;
    if ctx.chain.closed_for_recovery.is_triggered() {
        return Err(unavailable("closed for recovery"));
    }
    if !view.is_same_publication(&ctx.chain.applied_view()) {
        return Err(unavailable(
            "applied chain changed during index read; retry",
        ));
    }
    Ok(result)
}

fn select_block(
    ctx: &Context,
    view: &AppliedView,
    block: &Value,
) -> Result<(u32, Hash256), RpcError> {
    let tip = view.tip().ok_or_else(|| unavailable("no applied tip"))?;
    let tree = ctx.chain.block_tree.read();
    let (height, expected_hash) = if let Some(text) = block.as_str() {
        let hash = Hash256::from_str(text).map_err(|_| {
            RpcError::InvalidParameter("block must be a 64-character hexadecimal hash".to_owned())
        })?;
        let height = tree
            .height_of_hash(hash)
            .ok_or(RpcError::NotFound("Block not found"))?;
        (height, Some(hash))
    } else {
        let height = block
            .as_u64()
            .and_then(|height| u32::try_from(height).ok())
            .ok_or(RpcError::InvalidParams(
                "block must be a nonnegative u32 height or hash string",
            ))?;
        (height, None)
    };
    if height > view.height() {
        return Err(RpcError::InvalidParameter(
            "block height exceeds the applied tip".to_owned(),
        ));
    }
    let mut remaining = MAX_SELECTION_HOPS;
    let id = tree
        .node_at_height_from_bounded(tip.tip_id, height, &mut remaining)
        .map_err(|_| unavailable("applied ancestry selection exceeds its hop budget"))?
        .ok_or_else(|| unavailable("applied ancestry is incomplete"))?;
    let hash = tree
        .node(id)
        .map_err(|_| unavailable("applied ancestor is absent"))?
        .hash;
    if expected_hash.is_some_and(|expected| expected != hash) {
        return Err(RpcError::InvalidParameter(
            "block is not on the applied chain".to_owned(),
        ));
    }
    Ok((height, hash))
}

fn read_error(error: TweakIndexError) -> RpcError {
    match error {
        TweakIndexError::NotReady { .. } => unavailable("index not at the applied tip; retry"),
        TweakIndexError::BudgetExhausted => unavailable("query budget exhausted; retry"),
        error => {
            log::warn!("silent payment index read failed: {error}");
            RpcError::Internal("Unable to read silent payment index".to_owned())
        }
    }
}

fn render(material: &BlockTweaks, height: u32, tip: &TipSnapshot, active: bool) -> Value {
    let transactions = material
        .transactions
        .iter()
        .map(|tx| {
            let outputs = tx
                .outputs
                .iter()
                .map(|output| {
                    json!({
                        "vout": output.vout,
                        "output_key": output.output_key.to_lower_hex_string(),
                    })
                })
                .collect::<Vec<_>>();
            json!({
                "txid": tx.txid.to_string(),
                "tweak": tx.tweak.to_lower_hex_string(),
                "outputs": outputs,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "height": height,
        "hash": material.hash.to_string(),
        "tip_height": tip.height,
        "tip_hash": tip.hash.to_string_be(),
        "taproot_active": active,
        "transactions": transactions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin_rs_chain::chain::{NodeStatus, TipSnapshot};
    use bitcoin_rs_consensus::primitives::{Block, Network, OutPoint, Tx, Txid};
    use bitcoin_rs_index::{DerivedIndexInfo, DerivedIndexQuery, TxQueryError};
    use bitcoin_rs_storage::utxo::contract::{BlockSpends, BlockSpendsError, BlockUndoSource};

    type Result<T = (), E = crate::test_error::TestError> = std::result::Result<T, E>;

    struct Query<F>(F);

    impl<F> DerivedIndexQuery for Query<F>
    where
        F: Fn(IndexWatermark, IndexWatermark, bool) -> Result<BlockTweaks, TweakIndexError>
            + Send
            + Sync,
    {
        fn block_tweaks(
            &self,
            expected: IndexWatermark,
            tip: IndexWatermark,
            taproot_active: bool,
        ) -> Result<BlockTweaks, TweakIndexError> {
            (self.0)(expected, tip, taproot_active)
        }

        fn transaction(&self, _: &Txid) -> Result<Option<Tx>, TxQueryError> {
            panic!("tweak queries must not require txindex")
        }

        fn outpoint_value(&self, _: &OutPoint) -> Result<Option<u64>, TxQueryError> {
            panic!("tweak queries must not look up prevouts")
        }

        fn index_info(&self) -> Result<DerivedIndexInfo, TxQueryError> {
            panic!("txindex readiness does not establish tweak coverage")
        }
    }

    fn fixture() -> Result<(Context, Block)> {
        let mut ctx = Context::new();
        ctx.chain.chain_network = Network::Regtest;
        let mut block = Network::Regtest.genesis_block();
        block.header.time = u32::try_from(bitcoin_rs_consensus::primitives::unix_time_secs())?;
        let tip = {
            let mut tree = ctx.chain.block_tree.write();
            let id = tree.insert_node(None, block.header, NodeStatus::Active)?;
            let node = tree.node(id)?;
            TipSnapshot {
                tip_id: id,
                height: node.height,
                chainwork: node.chainwork,
                hash: node.hash,
                chain_tx_count: node.chain_tx_count,
            }
        };
        ctx.chain.applied_tip.store(Some(Arc::new(tip)));
        let hash = block.block_hash();
        let anchor = IndexWatermark {
            height: 0,
            hash: Hash256::from(hash).to_le_bytes(),
        };
        ctx.tweak_index = Some(Arc::new(Query(move |expected, tip, active: bool| {
            assert_eq!(expected, anchor);
            assert_eq!(tip, anchor);
            assert!(active);
            Ok(BlockTweaks {
                hash,
                transactions: Vec::new(),
            })
        })));
        Ok((ctx, block))
    }

    #[test]
    fn absent_or_forked_index_never_falls_back_to_retained_inputs() -> Result {
        struct Retained(Block);

        impl BlockUndoSource for Retained {
            fn block_spends(
                &self,
                _: Hash256,
                _: Hash256,
            ) -> Result<BlockSpends, BlockSpendsError> {
                Ok(BlockSpends {
                    block: self.0.clone(),
                    spent: Ok(vec![vec![]]),
                })
            }
        }

        for actual in [
            None,
            Some(IndexWatermark {
                height: 0,
                hash: [0; 32],
            }),
        ] {
            let (mut ctx, block) = fixture()?;
            ctx.chain.block_undo_source = Some(Arc::new(Retained(block)));
            ctx.tweak_index = Some(Arc::new(Query(move |_, tip, _| {
                Err(TweakIndexError::NotReady {
                    expected: tip,
                    actual,
                })
            })));
            let error = getblocktweaks(&Arc::new(ctx), &json!([0]))
                .err()
                .ok_or("unavailable index")?;
            assert_eq!(error.code(), -1);
        }
        Ok(())
    }

    // API-02
    #[test]
    fn moved_tip_and_recovery_after_index_read_refuse_publication() -> Result {
        enum Change {
            Move,
            MoveAndReturn,
            Recover,
        }

        for change in [Change::Move, Change::MoveAndReturn, Change::Recover] {
            let (mut ctx, block) = fixture()?;
            let applied = ctx.chain.applied_tip.clone();
            let original = applied.load_full().ok_or("tip")?;
            let closed = bitcoin_rs_consensus::latch::LatchWriter::new();
            ctx.chain.closed_for_recovery = closed.reader();
            ctx.tweak_index = Some(Arc::new(Query(move |_, _, _| {
                if matches!(change, Change::Recover) {
                    closed.trigger();
                } else {
                    let mut changed = original.as_ref().clone();
                    changed.hash = Hash256::default();
                    applied.store(Some(Arc::new(changed)));
                    if matches!(change, Change::MoveAndReturn) {
                        applied.store(Some(Arc::new(original.as_ref().clone())));
                    }
                }
                Ok(BlockTweaks {
                    hash: block.block_hash(),
                    transactions: Vec::new(),
                })
            })));
            let error = getblocktweaks(&Arc::new(ctx), &json!([0]))
                .err()
                .ok_or("must refuse")?;
            assert_eq!(error.code(), -1);
        }
        Ok(())
    }

    // API-02
    #[test]
    fn query_budget_refusal_is_retryable_and_distinct_from_tip_lag() -> Result {
        let (mut ctx, _) = fixture()?;
        ctx.tweak_index = Some(Arc::new(Query(|_, _, _| {
            Err(TweakIndexError::BudgetExhausted)
        })));
        let error = getblocktweaks(&Arc::new(ctx), &json!([0]))
            .err()
            .ok_or("exhausted budget")?;
        let lag = read_error(TweakIndexError::NotReady {
            expected: IndexWatermark {
                height: 0,
                hash: [0; 32],
            },
            actual: None,
        });
        assert_eq!(error.code(), -1);
        assert_ne!(error.to_string(), lag.to_string());
        Ok(())
    }

    #[test]
    fn wrong_row_identity_corruption_and_storage_failure_are_not_empty_success() -> Result {
        for fault in 0..3 {
            let (mut ctx, mut block) = fixture()?;
            block.header.nonce ^= 1;
            ctx.tweak_index = Some(Arc::new(Query(move |_, _, _| match fault {
                0 => Ok(BlockTweaks {
                    hash: block.block_hash(),
                    transactions: Vec::new(),
                }),
                1 => Err(TweakIndexError::Corrupt { height: 0 }),
                _ => Err(TweakIndexError::Read(
                    std::io::Error::other("private/path: disk read failed").into(),
                )),
            })));
            let error = getblocktweaks(&Arc::new(ctx), &json!([0]))
                .err()
                .ok_or("invalid row")?;
            assert_eq!(error.code(), RpcError::INTERNAL_ERROR);
            assert!(!error.to_string().contains("private/path"));
        }
        Ok(())
    }

    #[test]
    fn index_reads_need_no_body_permit_but_cannot_publish_during_transition() -> Result {
        let (ctx, _) = fixture()?;
        let domain = bitcoin_rs_chain::chain::TransitionDomain::new();
        let authority = domain.authority();
        let ctx = Arc::new(ctx.with_chain_transition(domain.stable_read()));
        let first = ctx.try_acquire_block_render().ok_or("permit")?;
        let second = ctx.try_acquire_block_render().ok_or("permit")?;
        let reader = ctx.chain.chain_transition.lock();
        let row = getblocktweaks(&ctx, &json!([0]))?;
        assert_eq!(row["transactions"], json!([]));
        drop((reader, first, second));
        let held = authority.lock();
        let error = getblocktweaks(&ctx, &json!([0]))
            .err()
            .ok_or("must refuse")?;
        assert_eq!(error.code(), -1);
        drop(held);
        Ok(())
    }

    #[test]
    fn ibd_and_missing_applied_tip_are_not_empty_success() -> Result {
        let (mut ctx, _) = fixture()?;
        ctx.chain.chain_network = Network::Mainnet;
        let ctx = Arc::new(ctx);
        assert!(matches!(
            getblocktweaks(&ctx, &json!([0])),
            Err(RpcError::ClientInInitialDownload(_))
        ));
        ctx.chain.applied_tip.store(None);
        let error = getblocktweaks(&ctx, &json!([0]))
            .err()
            .ok_or("missing tip")?;
        assert_eq!(error.code(), -1);
        Ok(())
    }
}
