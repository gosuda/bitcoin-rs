use std::io;
use std::path::PathBuf;

use bitcoin_rs_consensus::ConsensusError;
use bitcoin_rs_consensus::header_rules::HeaderRuleError;
use bitcoin_rs_consensus::primitives::DecodeError;
use bitcoin_rs_storage::utxo::UtxoError;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("chain file line {line}: {reason}")]
    ChainFormat { line: usize, reason: String },
    #[error("hints file line {line}: {reason}")]
    HintsFormat { line: usize, reason: String },
    #[error("checkpoint file line {line}: {reason}")]
    CheckpointFormat { line: usize, reason: String },
    #[error("block {height} rejected by the {check} check")]
    InvalidBlock { height: u32, check: &'static str },
    #[error("transaction {txid} in block {height} pays out more value than its inputs")]
    ValueImbalance { height: u32, txid: String },
    #[error("block {height} spends {outpoint} which no earlier block created")]
    UnknownPrevout { height: u32, outpoint: String },
    #[error("block {height} has no transactions")]
    EmptyBlock { height: u32 },
    #[error("block {height} carries {carried} undo entries but {resolved} inputs resolve")]
    UndoLength {
        height: u32,
        carried: usize,
        resolved: usize,
    },
    #[error("block {height} undo entry {index} names {found} but the coin is {expected}")]
    UndoMismatch {
        height: u32,
        index: usize,
        found: String,
        expected: String,
    },
    #[error("flag {flag} value `{value}` is not usable")]
    FlagValue { flag: &'static str, value: String },
    #[error("hint file repeats outpoint {outpoint}")]
    HintDuplicate { outpoint: String },
    #[error("hints name height {hint} but the fold covers through height {folded}")]
    HintHeight { hint: u32, folded: u32 },
    #[error(
        "aggregate is not the MuHash identity: folded through height {folded} with {hints} hinted coins, leaving muhash {muhash}, {utxo_count} coins and {total_amount} satoshis"
    )]
    AggregateNotZero {
        folded: u32,
        hints: u64,
        muhash: String,
        utxo_count: u64,
        total_amount: u64,
    },
    #[error(
        "hinted set differs from the reconstructed final set: {missing} missing, {extra} extra, {mismatched} mismatched"
    )]
    HintSetMismatch {
        missing: u64,
        extra: u64,
        mismatched: u64,
    },
    #[error("checkpoint names tip {expected} but the chain holds {found} at height {height}")]
    CheckpointMismatch {
        height: u32,
        expected: String,
        found: String,
    },
    #[error("checkpoint resume point {folded} blocks is past the chain length {length}")]
    CheckpointBeyondChain { folded: u32, length: usize },
    #[error("block {height} links to {parent} while the folded tip is {tip}")]
    ReorgDetected {
        height: u32,
        parent: String,
        tip: String,
    },
    #[error("fold expects block height {expected} next, got {found}")]
    ChainGap { expected: u32, found: u32 },
    #[error("rewind target {target} is above the folded height {folded}")]
    RewindForward { target: u32, folded: u32 },
    #[error("rewind source block {height} is not the block that was folded at that height")]
    RewindSourceMismatch { height: u32 },
    #[error("block {height} decoded by bitcoin-rs differs from the wire bytes: {source}")]
    Decode {
        height: u32,
        #[source]
        source: DecodeError,
    },
    #[error(
        "bitcoin-rs decode of block {height} carries {mine} txids, the wire block carries {wire}"
    )]
    TxidCount {
        height: u32,
        mine: usize,
        wire: usize,
    },
    #[error("bitcoin-rs txid {mine} for block {height} differs from the wire txid {wire}")]
    TxidMismatch {
        height: u32,
        mine: String,
        wire: String,
    },
    #[error("coinstats listener muhash {listener} differs from the set scan muhash {scan}")]
    StatsDivergence { listener: String, scan: String },
    #[error("archive frame at byte {offset} is not a Core block frame")]
    ArchiveFrame { offset: usize },
    #[error("archive has no block {height}")]
    MissingBlock { height: usize },
    #[error("{path}: {reason}")]
    FileFormat { path: PathBuf, reason: String },
    #[error("archive holds {blocks} blocks, the manifest covers {hinted} or names another network")]
    HintShape { blocks: usize, hinted: usize },
    #[error("hints name a tip that is not the archive tip")]
    HintTip,
    #[error(
        "network {network} has difficulty or block-solution rules this validator does not check"
    )]
    UnsupportedNetwork { network: &'static str },
    #[error("manifest digest {digest} is not pinned")]
    ManifestNotPinned { digest: String },
    #[error("chunks {chunks:?} are missing or differ from the pinned manifest; refetch them")]
    ChunkArtifacts { chunks: Vec<usize> },
    #[error(
        "chunk starting at height {first_height} marks unspent output {index} beyond its {outputs} outputs"
    )]
    UnspentBeyondChunk {
        first_height: u32,
        index: u64,
        outputs: u64,
    },
    #[error("block {height} version {version} is below {required}, required at this height")]
    BadVersion {
        height: u32,
        version: i32,
        required: i32,
    },
    #[error("block {height} does not link to the previous header")]
    HeaderLink { height: u32 },
    #[error("block {height} header: {source}")]
    Header {
        height: u32,
        #[source]
        source: HeaderRuleError,
    },
    #[error("block {height} bits {found:#010x}, expected {expected:#010x}")]
    HeaderBits {
        height: u32,
        found: u32,
        expected: u32,
    },
    #[error("block {height} time is not above the median time past")]
    HeaderTime { height: u32 },
    #[error("block {height}: {source}")]
    Consensus {
        height: u32,
        #[source]
        source: ConsensusError,
    },
    #[error("block {height} has {found} outputs but the hints count {hinted}")]
    HintCount {
        height: u32,
        hinted: u32,
        found: usize,
    },
    #[error("block {height} output {index} is unspendable but hinted unspent")]
    HintOnUnspendable { height: u32, index: u64 },
    #[error("block {height} spends {outpoint} before the block that creates it")]
    SpendOrder { height: u32, outpoint: String },
    #[error("block {height} carries an overwrite record outside a BIP30 exception")]
    Overwrite { height: u32 },
    #[error(
        "BIP30: block {height} repeats coinbase txid {txid} while an earlier output is unspent"
    )]
    Bip30 { height: u32, txid: String },
    #[error(
        "BIP30: block {height} repeats non-coinbase transaction {txid}; the validator follows BIP30 through repeated coinbases only and refuses the chain (Core 31.1 accepts it only if every output of the earlier copy was spent before the repeat)"
    )]
    RepeatedTransaction { height: u32, txid: String },
    #[error(
        "aggregate is not zero after {added} additions and {removed} removals; every chunk matches the pinned manifest, so the manifest is wrong and a refetch cannot fix it"
    )]
    AggregateUnbalanced { added: u64, removed: u64 },
    #[error("utxo: {0}")]
    Utxo(#[from] UtxoError),
    #[error("simulated crash after folding {folded} blocks")]
    SimulatedCrash { folded: u32 },
    #[error("unknown argument {argument}")]
    UnknownArgument { argument: String },
    #[error("missing required flag {flag}")]
    MissingFlag { flag: String },
    #[error(
        "usage: swiftsync-poc gen --out <dir> | sync --chain <file> --hints <file> [--checkpoint <file>] [--simulate-crash-after <blocks>] | verify --chain <file> --hints <file> [--snapshot <file>] | reconstruct --chain <file> [--snapshot <file>] | hints-from-archive --archive <file> --out <dir> --mode full|assumevalid | validate-archive --archive <file> --artifacts <dir> [--order forward|stride]"
    )]
    Usage,
}
