use std::sync::Arc;

use bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at_time;
use bitcoin_rs_consensus::primitives::BlockImage;
use bitcoin_rs_wire::context::Context;
use bitcoin_rs_wire::handlers::Handler;
use sonic_rs::JsonContainerTrait as _;
use sonic_rs::JsonValueTrait as _;

use super::{NodeState, TestError, isolated_config};

// API-40
#[test]
fn getchaintips_distinguishes_a_stored_unvalidated_fork_from_a_branch_with_a_body_gap()
-> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let state = NodeState::open(isolated_config(dir.path()), None)?;
    let genesis = crate::Network::Regtest.genesis_block();
    let time = genesis.header.time;
    let hash = genesis.block_hash();
    let applied = mined_regtest_child_at_time(hash, time + 1, 1)?;
    let b1 = mined_regtest_child_at_time(hash, time + 20, 1)?;
    let b2 = mined_regtest_child_at_time(b1.block_hash(), time + 21, 2)?;
    state.apply_block(&BlockImage::from_local(genesis))?;
    state.apply_block(&BlockImage::from_local(applied))?;
    let chain = state.chainstate();
    chain
        .admit_headers(&[b1.header, b2.header])
        .map_err(|error| TestError::message(error.to_string()))?;
    let b1 = BlockImage::from_local(b1);
    let b2 = BlockImage::from_local(b2);
    let body_store = chain
        .block_body_store()
        .ok_or_else(|| TestError::message("missing body store"))?;
    body_store.persist_block_body(2, b2.block_hash().0, b2.bytes())?;

    let mut context = Context::default();
    context.chain.block_tree = chain.block_tree_reader();
    context.chain.applied_tip = chain.applied_tip_reader();
    context.chain.block_body_source = Some(state.block_body_source()?);
    let handler = Handler::new(Arc::new(context));
    let b2_hash = b2.block_hash().to_string();
    let status = || -> Result<String, TestError> {
        let value = handler
            .dispatch("getchaintips", &sonic_rs::json!([]))
            .map_err(|error| TestError::message(error.to_string()))?;
        value
            .as_array()
            .and_then(|tips| {
                tips.iter().find(|tip| {
                    tip.get("hash").and_then(sonic_rs::JsonValueTrait::as_str)
                        == Some(b2_hash.as_str())
                })
            })
            .and_then(|tip| tip.get("status"))
            .and_then(sonic_rs::JsonValueTrait::as_str)
            .map(str::to_owned)
            .ok_or_else(|| TestError::message("missing fork tip status"))
    };
    assert_eq!(status()?, "headers-only");
    body_store.persist_block_body(1, b1.block_hash().0, b1.bytes())?;
    assert_eq!(status()?, "valid-headers");
    Ok(())
}
