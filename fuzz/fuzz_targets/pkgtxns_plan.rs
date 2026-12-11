#![no_main]

use bitcoin_rs_consensus::primitives::{Tx, TxIn, TxOut};
use bitcoin_rs_node::p2p::plan_package_charge;
use bitcoin_rs_p2p::packages::PkgTxns;
use bitcoin_rs_p2p::wire::MAX_MESSAGE_PAYLOAD;
use libfuzzer_sys::fuzz_target;

fn scanned_heap(txs: &[Tx]) -> u64 {
    let mut heap = 0_u64;
    for tx in txs {
        for input in &tx.inputs {
            heap = heap
                .saturating_add(input.script_sig.as_bytes().len() as u64)
                .saturating_add(
                    (input.witness.len() as u64)
                        .saturating_mul(core::mem::size_of::<Vec<u8>>() as u64),
                );
            for item in input.witness.iter() {
                heap = heap.saturating_add(item.len() as u64);
            }
        }
        for output in &tx.outputs {
            heap = heap.saturating_add(output.script_pubkey.as_bytes().len() as u64);
        }
        heap = heap
            .saturating_add(core::mem::size_of::<Tx>() as u64)
            .saturating_add(
                (tx.inputs.len() as u64).saturating_mul(core::mem::size_of::<TxIn>() as u64),
            )
            .saturating_add(
                (tx.outputs.len() as u64).saturating_mul(core::mem::size_of::<TxOut>() as u64),
            );
    }
    heap
}

fuzz_target!(|data: &[u8]| {
    let first = plan_package_charge(data);
    assert_eq!(
        first,
        plan_package_charge(data),
        "the package plan must be deterministic"
    );
    let Ok(plan) = first else {
        return;
    };
    if data.len() > MAX_MESSAGE_PAYLOAD {
        return;
    }
    let decoded = PkgTxns::decode(data).expect("a planned package must pass typed decoding");
    assert_eq!(
        plan.wtxids().len(),
        decoded.txs.len(),
        "the plan must cover every decoded transaction"
    );
    let wtxids: Vec<_> = decoded.txs.iter().map(Tx::wtxid).collect();
    assert_eq!(
        plan.wtxids(),
        wtxids.as_slice(),
        "plan wtxids must match typed decoding"
    );
    let weight = decoded
        .txs
        .iter()
        .map(Tx::weight)
        .fold(0_u64, u64::saturating_add);
    assert_eq!(
        plan.weight(),
        weight,
        "plan weight must match typed decoding"
    );
    assert_eq!(
        plan.decoded_bytes(),
        scanned_heap(&decoded.txs),
        "plan heap must match decoded scripts and slots"
    );
    assert_eq!(
        plan.subject(),
        *wtxids.last().expect("a planned package is non-empty"),
        "the plan subject must be the last wtxid"
    );
});
