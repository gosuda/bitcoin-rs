#![forbid(unsafe_op_in_unsafe_fn)]

mod checker;
mod eval;
mod interpreter;
mod pq;
#[expect(clippy::module_inception, reason = "absorbed script crate submodule")]
mod script;
mod signature_cache;
pub mod sigops;
mod stack;
mod taproot;

pub(crate) const MIN_PARALLEL_PQ_CHECKS: usize = 4;

pub use checker::check_signature_encoding;
pub use eval::{MAX_SCRIPT_SIZE, is_op_success, p2mr_pq_signature_opcodes};
pub use interpreter::{
    Interpreter, PreparedTransaction, PrevoutError, ScriptErrCode, ScriptError, VerifyFlags,
    validate_prevouts, validate_prevouts_view,
};
pub use pq::MAX_PQ_SCRIPT_ELEMENT_SIZE;
pub(crate) use pq::Verifiers;
pub(crate) use script::minimal_push;
pub use script::{
    EarlyEndOfScript, Instruction, Instructions, has_valid_ops, instructions, is_multisig,
    is_op_return, is_p2a, is_p2pk, is_p2pkh, is_p2sh, is_p2tr, is_p2wpkh, is_p2wsh, is_push_only,
    is_witness_program, minimal_non_dust, multisig_key_count, opcode, push_data, push_int,
    witness_program,
};
pub use signature_cache::SignatureCache;
pub use sigops::{count_segwit, count_segwit_last, count_tx_legacy, count_tx_legacy_view};
