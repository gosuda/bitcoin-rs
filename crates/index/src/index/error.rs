use super::capability::IndexWatermark;
use bitcoin_rs_storage::StorageError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IndexError {
    #[error("interrupted full index reset requires namespace recreation")]
    FullResetRequired,
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("invalid serialized block: {0:?}")]
    BlockParse(bitcoin_rs_consensus::primitives::DecodeError),
    #[error("a watermark anchor cannot cover ScriptLive or an empty capability set")]
    AnchorUnsupportedSelection,
    #[error("invalid block header length {len}")]
    InvalidHeaderLength { len: usize },
    #[error("transaction byte range is not addressable at block offset {offset}")]
    UnaddressablePosition { offset: u64 },
    #[error("invalid TxIndex watermark encoding")]
    InvalidWatermark,
    #[error("invalid TxIndex prefix row length {len}")]
    InvalidPrefixRowLength { len: usize },
    #[error("invalid ScriptLive row value length {len}")]
    InvalidLiveRowValue { len: usize },
    #[error(transparent)]
    LiveValue(#[from] crate::types::ScriptLiveValueError),
    #[error(
        "unsupported TxIndex format version {version}; run bitcoin-rs-storage-convert rebuild-index to rebuild"
    )]
    UnsupportedTxIndexFormatVersion { version: u32 },
    #[error(
        "block body identity mismatch at height {height}: expected {expected:?}, found {actual:?}"
    )]
    BlockIdentityMismatch {
        height: u32,
        expected: [u8; 32],
        actual: [u8; 32],
    },
    #[error("block transaction commitment is invalid at height {height}: {source}")]
    BlockTransactionCommitment {
        height: u32,
        #[source]
        source: bitcoin_rs_consensus::ConsensusError,
    },
    #[error("TxIndex watermark block identity row is missing at height {height} ({hash:?})")]
    MissingWatermarkIdentity { height: u32, hash: [u8; 32] },
    #[error("disconnected rollback identity is missing at height {height}")]
    MissingRollbackIdentity { height: u32 },
    #[error("rollback fence is missing its first disconnected height")]
    MissingRollbackBoundary,
    #[error("prepared TxIndex mutation size overflow")]
    MutationSizeOverflow,
    #[error("prepared TxIndex transition is not contiguous with {watermark:?}")]
    NonContiguousPrepared { watermark: Option<IndexWatermark> },
    #[error("TxIndex watermark mismatch: expected {expected:?}, found {actual:?}")]
    WatermarkMismatch {
        expected: Option<IndexWatermark>,
        actual: Option<IndexWatermark>,
    },
    #[error("ScriptLive and CompactFilters preparation requires a spent-coin script source")]
    MissingSpentScripts,
    #[error("no spent-coin script for outpoint {txid:02x?}:{vout} in block at height {height}")]
    MissingSpentCoin {
        txid: [u8; 32],
        vout: u32,
        height: u32,
    },
    #[error("ScriptLive is already seeded; reset the capability first")]
    LiveAlreadySeeded,
    #[error("ScriptHistory already holds rows; attach needs an empty family")]
    ScriptHistoryPopulated,
    #[error("CompactFilters already holds rows; attach needs an empty family")]
    CompactFiltersPopulated,
    #[error("CompactFilters attach wrote {actual} rows, the artifact has {expected}")]
    CompactFiltersIncomplete { expected: u64, actual: u64 },
    #[error("a ScriptLive snapshot seed session is already active")]
    SeedAlreadyActive,
    #[error("ScriptLive snapshot seed queue operation failed")]
    SeedBacklogStalled,
    #[error("ScriptLive snapshot seed channel closed before publication")]
    SeedChannelClosed,
    #[error(
        "TxIndex tables are present without a versioned watermark; run bitcoin-rs-storage-convert rebuild-index to rebuild"
    )]
    LegacyCursorlessIndex,
    #[error("invalid TxIndex capability reset marker")]
    InvalidResetMarker,
    #[error("capability reset in progress; discard prepared state and re-derive")]
    ResetInProgress,
    #[error("capability reset version exhausted")]
    ResetVersionOverflow,
    #[error("one script-history height exceeds the read limit")]
    HistoryGroupExceedsLimit,
    #[error("capability reset scan returned an empty incomplete result")]
    ResetScanIncomplete,
    #[error("invalid TxIndex ordinary-state revision encoding")]
    InvalidStateRevision,
    #[error("TxIndex ordinary-state revision exhausted")]
    StateRevisionOverflow,
    #[error("TxIndex state changed; discard derived state and re-derive")]
    StaleIndexState,
    #[error("segment fault injected at {stage} stage")]
    InjectedFault { stage: &'static str },
    #[error("segment seal marker is corrupt")]
    InvalidSealMarker,
    #[error("tail undo log at height {height} is corrupt")]
    CorruptTailLog { height: u32 },
    #[error(
        "cannot seal generation {gen_id}: undecodable tail posting for tail script {script_id}"
    )]
    CorruptTailPosting { gen_id: u64, script_id: u32 },
    #[error("sealing a tail segment needs a scratch directory under the node datadir")]
    SealScratchUnset,
    #[error(
        "consumer cursor of {len} bytes exceeds the reserved width of {} bytes",
        crate::reconcile::CURSOR_BYTE_LEN
    )]
    CursorLength { len: usize },
    #[error("operation cancelled")]
    Cancelled,
}
