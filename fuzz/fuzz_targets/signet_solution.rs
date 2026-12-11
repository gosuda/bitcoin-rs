#![no_main]

use bitcoin_rs_consensus::primitives::{
    Amount, Block, BlockImage, Header, LockTime, OutPoint, Script, Sequence, Tx, TxIn, TxOut,
    Witness,
};
use bitcoin_rs_consensus::script::push_data;
use bitcoin_rs_consensus::signet::check_signet_block_solution;
use libfuzzer_sys::fuzz_target;

const SIGNET_HEADER: [u8; 4] = [0xec, 0xc7, 0xda, 0xa2];
const SOLUTION_LIMIT: usize = 8_192;

fn coinbase_with_script(script: Vec<u8>) -> Tx {
    Tx {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Script::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        outputs: vec![TxOut {
            value: Amount::from_sat(0),
            script_pubkey: Script::from_bytes(script),
        }],
        lock_time: LockTime::ZERO,
    }
}

fuzz_target!(|data: &[u8]| {
    let middle = data.len() / 2;
    let (challenge, solution) = data.split_at(middle);
    let solution = &solution[..solution.len().min(SOLUTION_LIMIT)];
    let mut section = SIGNET_HEADER.to_vec();
    section.extend_from_slice(solution);
    let mut witness_section = vec![0xaa, 0x21, 0xa9, 0xed];
    witness_section.extend([0xff; 32]);
    let mut script = vec![0x6a];
    script.extend(push_data(&witness_section));
    script.extend(push_data(&section));
    let block = Block {
        header: Header::default(),
        txs: vec![coinbase_with_script(script)],
    };
    let _ = check_signet_block_solution(&BlockImage::from_local(block), challenge);
});
