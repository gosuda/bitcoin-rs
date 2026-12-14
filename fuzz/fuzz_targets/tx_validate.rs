#![no_main]

use std::sync::Arc;

use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hashes::{Hash as _, sha256};
use bitcoin_rs_consensus::primitives::{
    Amount, Hash256, LockTime, OutPoint, Script, Sequence, Tx, TxIn, TxOut, Txid, Witness,
    deserialize as native_deserialize,
};
use bitcoin_rs_consensus::script::VerifyFlags;
use bitcoin_rs_consensus::{
    UtxoView, ValidationEngine, verify_transaction, verify_transaction_non_script,
};
use bitcoin_rs_mempool::{StandardnessPolicy, is_standard_spend, is_standard_tx};
use libfuzzer_sys::fuzz_target;

const HEIGHT: u32 = 800_001;
const LOCKTIME_CUTOFF: u32 = 1_700_000_000;

struct SpendingView<'a> {
    prevouts: &'a [(OutPoint, TxOut)],
}

impl UtxoView for SpendingView<'_> {
    fn lookup(&self, outpoint: &OutPoint) -> Option<TxOut> {
        self.prevouts
            .iter()
            .find(|(prev, _)| prev == outpoint)
            .map(|(_, output)| output.clone())
    }
}

fn synthetic_prevout() -> OutPoint {
    OutPoint::new(Txid(Hash256::from_le_bytes(&[0x11; 32])), 0)
}

fn op_true_prevout() -> TxOut {
    TxOut {
        value: Amount::from_sat(50_000_000),
        script_pubkey: vec![0x51].into(),
    }
}

fn cycled(seed: &[u8], len: usize) -> Vec<u8> {
    if seed.is_empty() {
        return vec![0; len];
    }
    (0..len).map(|index| seed[index % seed.len()]).collect()
}

fn witness_aware_prevout(input: &TxIn) -> TxOut {
    let items: Vec<&[u8]> = input.witness.iter().collect();
    let stack = items.as_slice();
    let script_pubkey = match stack {
        [item] => [vec![0x51, 0x20], cycled(item, 32)].concat(),
        [_, second] => [vec![0x00, 0x14], cycled(second, 20)].concat(),
        [.., script] => {
            let mut program = vec![0x00, 0x20];
            program.extend_from_slice(sha256::Hash::hash(script).as_byte_array());
            program
        }
        [] => return op_true_prevout(),
    };
    TxOut {
        value: Amount::from_sat(50_000_000),
        script_pubkey: Script::from_bytes(script_pubkey),
    }
}

fn p2mr_prevouts(tx: &Tx) -> Vec<(OutPoint, TxOut)> {
    tx.inputs
        .iter()
        .map(|input| {
            let seed = input.witness.last().unwrap_or_default();
            let script_pubkey = [vec![0x52, 0x20], cycled(seed, 32)].concat();
            let output = TxOut {
                value: Amount::from_sat(50_000_000),
                script_pubkey: Script::from_bytes(script_pubkey),
            };
            (input.previous_output, output)
        })
        .collect()
}

fn resolve_prevouts(tx: &Tx) -> Vec<(OutPoint, TxOut)> {
    tx.inputs
        .iter()
        .map(|input| (input.previous_output, witness_aware_prevout(input)))
        .collect()
}

fn validate_native(tx: Tx) {
    let tx = Arc::new(tx);
    let prevouts = resolve_prevouts(&tx);
    let view = SpendingView {
        prevouts: &prevouts,
    };
    let ns1 =
        verify_transaction_non_script(&tx, &view, HEIGHT, LOCKTIME_CUTOFF, VerifyFlags::STANDARD);
    let ns2 =
        verify_transaction_non_script(&tx, &view, HEIGHT, LOCKTIME_CUTOFF, VerifyFlags::STANDARD);
    assert_eq!(
        format!("{ns1:?}"),
        format!("{ns2:?}"),
        "verify_transaction_non_script determinism"
    );
    let v1 = verify_transaction(
        &tx,
        &view,
        HEIGHT.saturating_add(1),
        LOCKTIME_CUTOFF,
        VerifyFlags::STANDARD,
        ValidationEngine::Native,
        None,
    );
    let v2 = verify_transaction(
        &tx,
        &view,
        HEIGHT.saturating_add(1),
        LOCKTIME_CUTOFF,
        VerifyFlags::STANDARD,
        ValidationEngine::Native,
        None,
    );
    assert_eq!(
        format!("{v1:?}"),
        format!("{v2:?}"),
        "verify_transaction determinism"
    );
    let p2mr_rules = VerifyFlags::STANDARD
        .union(VerifyFlags::P2MR)
        .union(VerifyFlags::P2MR_PQSIG);
    for flags in [VerifyFlags::STANDARD, p2mr_rules] {
        let s1 = is_standard_tx(&tx, &StandardnessPolicy::default(), flags);
        let s2 = is_standard_tx(&tx, &StandardnessPolicy::default(), flags);
        assert_eq!(
            format!("{s1:?}"),
            format!("{s2:?}"),
            "is_standard_tx determinism"
        );
    }
    let p2mr_prevouts = p2mr_prevouts(&tx);
    for (prevouts, rules, label) in [
        (&prevouts, VerifyFlags::STANDARD, "standard prevouts"),
        (&p2mr_prevouts, p2mr_rules, "p2mr prevouts"),
    ] {
        let p1 = is_standard_spend(&tx, prevouts, rules);
        let p2 = is_standard_spend(&tx, prevouts, rules);
        assert_eq!(
            format!("{p1:?}"),
            format!("{p2:?}"),
            "is_standard_spend determinism: {label}"
        );
    }
}

fn validate_tx(data: &[u8]) {
    if let Ok(parsed) = deserialize::<bitcoin::Transaction>(data) {
        let encoded = serialize(&parsed);
        let Ok(tx) = native_deserialize::<Tx>(&encoded) else {
            return;
        };
        let consensus = bitcoin_rs_consensus::primitives::consensus_bytes(&tx);
        assert_eq!(
            consensus, encoded,
            "native decode must re-encode to the rust-bitcoin serialization"
        );
        let re_decoded = native_deserialize::<Tx>(&consensus)
            .expect("native re-decode must succeed on consensus_bytes");
        assert_eq!(re_decoded, tx, "round-trip tx equality");
        let re_consensus = bitcoin_rs_consensus::primitives::consensus_bytes(&re_decoded);
        assert_eq!(re_consensus, consensus, "canonical tx bytes idempotent");
        validate_native(tx);
        return;
    }
    let Ok(witness) = deserialize::<bitcoin::Witness>(data) else {
        return;
    };
    let stack: Vec<Vec<u8>> = witness.iter().map(|element| element.to_vec()).collect();
    let tx = Tx {
        version: 2,
        inputs: vec![TxIn {
            previous_output: synthetic_prevout(),
            script_sig: Script::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_stack(stack),
        }],
        outputs: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: Script::from_bytes([vec![0x00, 0x14], vec![0x22; 20]].concat()),
        }],
        lock_time: LockTime::ZERO,
    };
    let consensus = bitcoin_rs_consensus::primitives::consensus_bytes(&tx);
    let re_decoded = native_deserialize::<Tx>(&consensus).expect("synthetic tx deserialize");
    assert_eq!(re_decoded, tx, "round-trip synthetic tx equality");
    validate_native(tx);
}

fuzz_target!(|data: &[u8]| {
    validate_tx(data);
});
