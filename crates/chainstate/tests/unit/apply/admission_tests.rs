use arc_swap::ArcSwapOption;
use bitcoin_rs_chain::{BlockTree, NodeStatus, compact_is_met_by};
use bitcoin_rs_primitives::{BlockHash, CompactTarget, Hash256, Header, Network};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use super::ApplyAdmission;
use super::Chainstate;
use crate::ApplyError;

#[test]
fn shutdown_closes_admission_and_waits_for_in_flight_apply() {
    let admission = Arc::new(ApplyAdmission::new());
    let Ok(in_flight) = admission.enter() else {
        panic!("initial apply must be admitted");
    };
    let closing = Arc::clone(&admission);
    let (tx, rx) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        let _exclusive = closing.close();
        assert!(tx.send(()).is_ok());
    });

    assert!(rx.recv_timeout(Duration::from_millis(20)).is_err());
    drop(in_flight);
    assert!(rx.recv_timeout(Duration::from_secs(1)).is_ok());
    assert!(thread.join().is_ok());
    assert!(matches!(admission.enter(), Err(ApplyError::Shutdown)));
}

/// The recovery-closed read is the queryable form of the fatal-failure
/// state: it flips exactly when `fail_closed_for_recovery` closes
/// admission, and it is its own operational fact — never an initial-block-
/// download answer, and independent of any chain height.
#[test]
fn is_closed_for_recovery_tracks_the_fatal_close() {
    let chainstate = Chainstate::new(
        bitcoin_rs_primitives::Network::Regtest,
        Arc::new(ArcSwapOption::empty()),
        Arc::new(ArcSwapOption::empty()),
        Arc::new(parking_lot::RwLock::new(bitcoin_rs_chain::BlockTree::new())),
        Arc::new(bitcoin_rs_utxo::UtxoSet::new()),
        Arc::new(bitcoin_rs_utxo::stats::CoinStatsListener::new(
            bitcoin_rs_utxo::stats::CoinStats::default(),
        )),
        Arc::new(crate::events::ChainEventPublisher::detached(0)),
    );
    assert!(
        !chainstate.is_closed_for_recovery(),
        "a fresh chainstate is open for mutation"
    );
    chainstate.fail_closed_for_recovery();
    assert!(
        chainstate.is_closed_for_recovery(),
        "failing closed must surface as the queryable recovery-closed fact"
    );
    assert!(
        matches!(chainstate.lock_transition(), Err(ApplyError::Shutdown)),
        "the same closure still refuses every later transition"
    );
}

/// Mines a regtest header whose proof of work meets its declared target.
/// The `branch` salt feeds the merkle root, so same-height headers minted
/// from one parent stay distinct and a sibling branch really is a fork.
fn pow_valid_header(prev_blockhash: BlockHash, height: u32, branch: u64) -> Header {
    let mut merkle = [0_u8; 32];
    merkle[..core::mem::size_of::<u64>()].copy_from_slice(&branch.to_le_bytes());
    let mut header = Header {
        version: 1,
        prev_blockhash,
        merkle_root: Hash256::from_le_bytes(&merkle),
        time: 1_296_688_602_u32.saturating_add(height),
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    while !compact_is_met_by(header.bits, header.compute_hash().0) {
        let Some(next_nonce) = header.nonce.checked_add(1) else {
            panic!("the regtest test nonce space is not exhausted");
        };
        header.nonce = next_nonce;
    }
    header
}

/// A batch rejected mid-way has already inserted its validated prefix, and
/// that prefix can move the header tip to a heavier branch that does not
/// contain the pinned assume-valid anchor. The gate must be re-evaluated over
/// that same tree write: a stale `trusted` would let `AssumeValid` application
/// skip script verification on a chain never verified to contain the anchor.
/// The prefix also moves the shared `chain_tip` cell as it is inserted, so
/// header readers never stay behind an admitted batch.
#[test]
fn rejected_batch_refreshes_the_assume_valid_gate_over_its_prefix() {
    let mut tree = BlockTree::new();
    let genesis = Network::Regtest.genesis_block();
    let Ok(_genesis_id) = tree.insert_node(None, genesis.header, NodeStatus::HeaderValid) else {
        panic!("regtest genesis is always insertable");
    };
    let chain_tip = tree.tip_handle();
    let mut chainstate = Chainstate::new(
        Network::Regtest,
        Arc::clone(&chain_tip),
        Arc::new(ArcSwapOption::empty()),
        Arc::new(parking_lot::RwLock::new(tree)),
        Arc::new(bitcoin_rs_utxo::UtxoSet::new()),
        Arc::new(bitcoin_rs_utxo::stats::CoinStatsListener::new(
            bitcoin_rs_utxo::stats::CoinStats::default(),
        )),
        Arc::new(crate::events::ChainEventPublisher::detached(0)),
    );

    // The anchor branch: two headers, so the anchor sits at height 2. The
    // accepted admission itself must leave the gate trusted over it.
    let a1 = pow_valid_header(genesis.block_hash(), 1, 1);
    let a2 = pow_valid_header(a1.compute_hash(), 2, 1);
    let anchor = Hash256::from(a2.compute_hash());
    chainstate.assume_valid_gate = Arc::new(crate::AssumeValidGate::with_anchor(Some((2, anchor))));
    let anchor_branch = chainstate.admit_headers(&[a1, a2]);
    assert!(
        matches!(
            anchor_branch,
            bitcoin_rs_chain::HeaderAdmission::Accepted { accepted: 2, .. }
        ),
        "the anchor branch must be admitted in full"
    );
    assert!(
        chainstate.assume_valid_gate.trusted(),
        "the active chain contains the pinned anchor, so the gate must trust it"
    );

    // The fork: three headers from genesis, so it only outweighs the anchor
    // branch on its third header, and a fourth header below its parent
    // median-time-past rejects the batch after the fork already became the
    // tree's best tip.
    let b1 = pow_valid_header(genesis.block_hash(), 1, 2);
    let b2 = pow_valid_header(b1.compute_hash(), 2, 2);
    let b3 = pow_valid_header(b2.compute_hash(), 3, 2);
    let mut below_median = pow_valid_header(b3.compute_hash(), 4, 2);
    below_median.time = 0;
    let fork = chainstate.admit_headers(&[b1, b2, b3, below_median]);
    assert!(
        matches!(fork, bitcoin_rs_chain::HeaderAdmission::Rejected(_)),
        "the header below median-time-past must reject the batch"
    );
    assert!(
        !chainstate.assume_valid_gate.trusted(),
        "the admitted prefix moved the tip to a branch without the anchor, \
         so the gate must stop trusting script skips"
    );
    assert!(
        chain_tip.load_full().is_some_and(|tip| tip.height == 3),
        "admission publishes the tree tip through the shared cell, so \
         readers observe the admitted prefix immediately"
    );
}
