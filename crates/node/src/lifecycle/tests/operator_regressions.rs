use std::sync::Arc;

use bitcoin_rs_chain::chain::{
    NodeStatus,
    regtest_fixture::{mined_regtest_child_at, mined_regtest_child_at_time},
};
use bitcoin_rs_consensus::primitives::BlockImage;
use bitcoin_rs_wire::context::{ChainControl, Context};
use bitcoin_rs_wire::handlers::Handler;

use super::{NodeState, RpcChainControl, TestError, isolated_config};

#[test]
fn reconsiderblock_knows_invalidated_descendants_after_a_post_rollback_checkpoint()
-> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let config = isolated_config(dir.path());
    let state = NodeState::open(config.clone(), None)?;
    let genesis = BlockImage::from_local(crate::Network::Regtest.genesis_block());
    let a1 = BlockImage::from_local(mined_regtest_child_at(genesis.block_hash(), 1)?);
    let a2 = BlockImage::from_local(mined_regtest_child_at(a1.block_hash(), 2)?);
    let a3 = BlockImage::from_local(mined_regtest_child_at(a2.block_hash(), 3)?);
    for block in [&genesis, &a1, &a2, &a3] {
        state.apply_block(block)?;
    }
    let control = RpcChainControl {
        handles: state.chainstate(),
        followers: state.chain_followers(),
        sync: state.sync(),
        snapshots: Arc::clone(&state.snapshots),
    };
    control
        .invalidate_block(a2.block_hash().0)
        .map_err(|error| TestError::message(error.to_string()))?;
    drop(control);
    state.publish_checkpoint()?;
    drop(state);
    let state = NodeState::open(config, None)?;
    let reader = state.chainstate().block_tree_reader();
    {
        let tree = reader.read();
        for hash in [a2.block_hash().0, a3.block_hash().0] {
            assert_eq!(
                tree.node_by_hash(hash).map(|node| node.status),
                Some(NodeStatus::Invalid)
            );
        }
    }
    let control = RpcChainControl {
        handles: state.chainstate(),
        followers: state.chain_followers(),
        sync: state.sync(),
        snapshots: Arc::clone(&state.snapshots),
    };
    let mut context = Context::default();
    context.chain.chain_control = Some(Arc::new(control));
    let handler = Handler::new(Arc::new(context));
    handler
        .dispatch(
            "reconsiderblock",
            &sonic_rs::json!([a3.block_hash().to_string()]),
        )
        .map_err(|error| TestError::message(error.to_string()))?;
    assert_eq!(
        state
            .chainstate()
            .applied_tip_snapshot()
            .map(|tip| tip.hash),
        Some(a3.block_hash().0)
    );
    Ok(())
}

#[test]
fn reconsiderblock_records_the_demoted_active_tip_in_block_sync() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let state = NodeState::open(isolated_config(dir.path()), None)?;
    let genesis = BlockImage::from_local(crate::Network::Regtest.genesis_block());
    let time = genesis.header().time;
    let a1 = BlockImage::from_local(mined_regtest_child_at_time(
        genesis.block_hash(),
        time + 1,
        1,
    )?);
    let a2 = BlockImage::from_local(mined_regtest_child_at_time(a1.block_hash(), time + 2, 2)?);
    let a3 = BlockImage::from_local(mined_regtest_child_at_time(a2.block_hash(), time + 3, 3)?);
    for block in [&genesis, &a1, &a2, &a3] {
        state.apply_block(block)?;
    }
    let control = RpcChainControl {
        handles: state.chainstate(),
        followers: state.chain_followers(),
        sync: state.sync(),
        snapshots: Arc::clone(&state.snapshots),
    };
    control
        .invalidate_block(a1.block_hash().0)
        .map_err(|error| TestError::message(error.to_string()))?;
    let b1 = BlockImage::from_local(mined_regtest_child_at_time(
        genesis.block_hash(),
        time + 20,
        1,
    )?);
    let b2 = BlockImage::from_local(mined_regtest_child_at_time(b1.block_hash(), time + 21, 2)?);
    for block in [&b1, &b2] {
        state.apply_block(block)?;
    }
    assert_eq!(
        state
            .chainstate()
            .applied_tip_snapshot()
            .map(|tip| tip.hash),
        Some(b2.block_hash().0)
    );
    control
        .reconsider_block(a1.block_hash().0)
        .map_err(|error| TestError::message(error.to_string()))?;
    assert_eq!(
        state
            .chainstate()
            .applied_tip_snapshot()
            .map(|tip| tip.hash),
        Some(a3.block_hash().0)
    );
    assert!(
        state
            .sync()
            .stale_tips()
            .pending_for(
                bitcoin_rs_p2p::PeerSource::for_test(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    18333,
                ))),
                |_| true,
            )
            .contains(&b2.block_hash().0)
    );
    Ok(())
}
