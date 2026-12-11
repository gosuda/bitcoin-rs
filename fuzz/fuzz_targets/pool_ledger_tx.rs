#![no_main]

use bitcoin_rs_consensus::primitives::{Tx, deserialize};
use bitcoin_rs_wire::mining::pool::ledger::parse_transaction;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(parsed) = parse_transaction(data) else {
        return;
    };
    let decoded: Tx = deserialize(data).expect("ledger acceptance must imply consensus acceptance");
    assert_eq!(
        parsed.txid,
        *decoded.txid().as_bytes(),
        "ledger txid must match consensus"
    );
    assert_eq!(
        parsed.version, decoded.version as i32,
        "ledger version must match consensus"
    );
    assert_eq!(
        parsed.lock_time,
        decoded.lock_time.to_consensus(),
        "ledger lock time must match consensus"
    );
    assert_eq!(
        parsed.has_witness,
        decoded.has_witness(),
        "ledger witness flag must match consensus"
    );
    assert_eq!(
        parsed.inputs.len(),
        decoded.inputs.len(),
        "ledger input count must match consensus"
    );
    for (left, right) in parsed.inputs.iter().zip(decoded.inputs.iter()) {
        assert_eq!(
            left.txid,
            *right.previous_output.txid.as_bytes(),
            "ledger input txid must match consensus"
        );
        let consensus_vout = right.previous_output.vout;
        assert_eq!(
            left.vout, consensus_vout,
            "ledger input vout must match consensus"
        );
    }
    assert_eq!(
        parsed.outputs.len(),
        decoded.outputs.len(),
        "ledger output count must match consensus"
    );
    for (left, right) in parsed.outputs.iter().zip(decoded.outputs.iter()) {
        assert_eq!(
            left.value_sat,
            right.value.to_sat(),
            "ledger output value must match consensus"
        );
        assert_eq!(
            left.script_pubkey.as_slice(),
            right.script_pubkey.as_bytes(),
            "ledger output script must match consensus"
        );
    }
});
