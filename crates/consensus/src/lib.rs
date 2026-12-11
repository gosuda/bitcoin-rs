#![doc = include_str!("../README.md")]
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod primitives;
pub mod script;
pub use script::MAX_SCRIPT_SIZE;
/// Maximum distance a BIP94 candidate timestamp may fall below its parent
/// block's timestamp at a difficulty-adjustment boundary (`MAX_TIMEWARP`, Core
pub const MAX_TIMEWARP: u32 = 600;

pub mod bip30;
pub mod bip34;
pub mod bip68;
pub mod bip9;
mod block_view;
mod engine;
pub mod kernel;
pub mod latch;
pub mod script_cache;
mod sha256d64;
pub mod signet;
mod sigops;
#[cfg(any(test, feature = "test-seam"))]
pub mod test_gate;
#[cfg(test)]
pub(crate) mod test_error {
    #[derive(Debug, thiserror::Error)]
    pub(crate) enum TestError {
        #[error("consensus error: {0}")]
        Consensus(#[from] crate::ConsensusError),
        #[error("decode error: {0}")]
        Decode(#[from] crate::primitives::DecodeError),
        #[error("try-from-int error: {0}")]
        TryFromInt(#[from] core::num::TryFromIntError),
        #[error("parse-int error: {0}")]
        ParseInt(#[from] std::num::ParseIntError),
        #[error("missing expected value: {0}")]
        Missing(&'static str),
    }

    impl From<&'static str> for TestError {
        fn from(msg: &'static str) -> Self {
            Self::Missing(msg)
        }
    }
}
pub mod trace;
pub mod verify_block;
pub mod verify_tx;

pub use bip9::{
    CSV_DEPLOYMENT_ID, DeploymentContext, DeploymentParams, DeploymentState, SEGWIT_DEPLOYMENT_ID,
    SoftforkState, compute_state, deployment_params,
};
pub const MEDIAN_TIME_PAST_WINDOW: usize = 11;

/// The timestamp a block's locktime cutoff is measured against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocktimeRule {
    /// BIP113 active: the cutoff is the previous median time past.
    MedianTimePast,
    /// BIP113 inactive: the cutoff is the candidate block time.
    CandidateTime,
}

impl LocktimeRule {
    #[must_use]
    pub const fn from_csv_active(csv_active: bool) -> Self {
        if csv_active {
            Self::MedianTimePast
        } else {
            Self::CandidateTime
        }
    }
}

#[must_use]
pub const fn locktime_cutoff(
    rule: LocktimeRule,
    prev_median_time_past: u32,
    candidate_time: u32,
) -> u32 {
    match rule {
        LocktimeRule::MedianTimePast => prev_median_time_past,
        LocktimeRule::CandidateTime => candidate_time,
    }
}

#[cfg(test)]
mod bip113_tests {
    use super::{LocktimeRule, locktime_cutoff};

    #[test]
    fn locktime_cutoff_rule_switches_on_csv_activation() {
        assert_eq!(locktime_cutoff(LocktimeRule::MedianTimePast, 500, 999), 500);
        assert_eq!(locktime_cutoff(LocktimeRule::CandidateTime, 500, 999), 999);
    }
}

pub use block_view::{BlockFacts, BlockView, BlockViewSource, OrderWtxids};
pub use engine::ValidationEngine;
pub use script_cache::{
    SCRIPT_EXECUTION_CACHE_ENTRIES, ScriptExecutionCache, WindowCacheDecisions, WindowCacheTakes,
};
pub use signet::check_signet_block_solution;
pub use sigops::{transaction_sigop_cost, transaction_sigop_cost_view};
pub use verify_block::{
    BlockRuleContext, MAX_BLOCK_SERIALIZED_SIZE, MAX_BLOCK_WEIGHT, WITNESS_SCALE_FACTOR,
    block_image_witness_commitment_matches, block_image_witness_commitment_matches_root,
    check_block_body_binding, check_image_body_binding, compute_merkle_root,
    is_sixty_four_byte_mutation, verify_block_image_rules, verify_block_rules,
    verify_block_rules_precomputed, verify_flags, verify_merkle_root_with_txids,
};
pub use verify_tx::{
    ScriptStageTimings, check_coinbase_maturity, is_final_tx, is_final_tx_view,
    verify_block_input_scripts, verify_coinbase_script_sig_size, verify_transaction,
    verify_transaction_non_script,
};

use crate::primitives::{OutPoint, TxOut};
use thiserror::Error;

pub trait UtxoView {
    fn lookup(&self, outpoint: &OutPoint) -> Option<TxOut>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptEngine {
    Kernel,
    Native,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("transaction has no inputs")]
    EmptyInputs,
    #[error("transaction has no outputs")]
    EmptyOutputs,
    #[error("coinbase scriptSig length {len} outside allowed range 2..=100 bytes")]
    CoinbaseScriptSigSize { len: usize },
    #[error("non-coinbase transaction input {input_index} spends a null outpoint")]
    NullPrevout { input_index: usize },
    #[error("transaction contains duplicate input {input_index}")]
    DuplicateInput { input_index: usize },
    #[error("missing prevout for input {input_index}")]
    MissingPrevout { input_index: usize },
    #[error("transaction output value exceeds max money")]
    OutputValueOverflow,
    #[error("transaction spends {input_value} sats but creates {output_value} sats")]
    InputsLessThanOutputs { input_value: u64, output_value: u64 },
    #[error("script verification failed at input {input_index}: {reason}")]
    Script {
        input_index: usize,
        reason: String,
        engine: ScriptEngine,
    },
    #[error("sigop cost {cost} exceeds max {max}")]
    SigopsLimit { cost: u32, max: u32 },
    #[error("block has no transactions")]
    EmptyBlock,
    #[error("block first transaction is not coinbase")]
    MissingCoinbase,
    #[error("block without a coinbase contains a 64-byte transaction")]
    SixtyFourByteMutation,
    #[error("block transaction {tx_index} is coinbase outside position 0")]
    ExtraCoinbase { tx_index: usize },
    #[error("block merkle tree contains a duplicate transaction mutation")]
    MerkleMutation,
    #[error("block merkle root mismatch")]
    MerkleRoot,
    #[error("coinbase pays {paid} sats but only {allowed} sats are available")]
    CoinbaseAmount { paid: u64, allowed: u64 },
    #[error("block value total overflows the satoshi range")]
    BlockValueOverflow,
    #[error("coinbase witness reserved nonce is missing or the wrong size")]
    WitnessNonceSize,
    #[error("unexpected witness data")]
    UnexpectedWitness,
    #[error("block witness commitment mismatch")]
    WitnessCommitment,
    #[error("block weight {weight} exceeds max {max}")]
    BlockWeight { weight: u64, max: u64 },
    #[error("stripped block size {size} exceeds max {max}")]
    BlockBaseSize { size: u64, max: u64 },
    #[error("signet block solution is invalid")]
    SignetSolution,
    #[error("{bip}: {reason}")]
    Bip { bip: &'static str, reason: String },
    #[error("block prevout matrix has {actual} rows for {expected} transactions")]
    PrevoutMatrixSize { expected: usize, actual: usize },
    #[error("transaction has {input_count} inputs but {prevout_count} prevouts")]
    PrevoutCount {
        input_count: usize,
        prevout_count: usize,
    },
    #[error("prevout does not match transaction input {input_index}")]
    PrevoutMismatch { input_index: usize },
    #[error("unsupported validation engine: {engine}")]
    UnsupportedEngine { engine: ValidationEngine },
    #[error("kernel validation failed: {0}")]
    Kernel(String),
    #[error("consensus encoding failed: {0}")]
    Encoding(String),
}

/// Coinbase subsidy at `height`, in satoshis.
#[must_use]
pub const fn block_subsidy(height: u32, halving_interval: u32) -> u64 {
    const INITIAL_SUBSIDY_SATS: u64 = 50 * 100_000_000;

    if halving_interval == 0 {
        return INITIAL_SUBSIDY_SATS;
    }
    let halvings = height / halving_interval;
    if halvings >= 64 {
        return 0;
    }
    INITIAL_SUBSIDY_SATS >> halvings
}

pub const fn verify_coinbase_amount(
    coinbase_out: u64,
    fees: u64,
    height: u32,
    halving_interval: u32,
) -> Result<(), ConsensusError> {
    let Some(allowed) = block_subsidy(height, halving_interval).checked_add(fees) else {
        return Err(ConsensusError::BlockValueOverflow);
    };
    if coinbase_out > allowed {
        return Err(ConsensusError::CoinbaseAmount {
            paid: coinbase_out,
            allowed,
        });
    }
    Ok(())
}

pub const MAX_BLOCK_SIGOPS_COST: u32 = 80_000;
pub mod header_rules;
pub mod undo;
pub use undo::{
    BlockSpends, BlockSpendsError, BlockUndoSource, BoundedReadError, HistoryUnavailable,
    UndoReadError, UtxoCoin,
};
