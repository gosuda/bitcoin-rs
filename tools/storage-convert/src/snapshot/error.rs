use std::path::PathBuf;

use bitcoin_rs_consensus::ConsensusError;

#[derive(Debug, thiserror::Error)]
pub(crate) enum BootstrapError {
    #[error("the OS entropy source failed: {0}")]
    Entropy(String),
    #[error("I/O failed at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Convert(#[from] crate::error::ConvertError),
    #[error("storage failed: {0}")]
    Storage(#[from] bitcoin_rs_storage::StorageError),
    #[error("datadir lock failed: {0}")]
    Lock(#[from] bitcoin_rs_storage::data_dir_lock::DataDirLockError),
    #[error("--network {0} is not a known network")]
    UnknownNetwork(String),
    #[error("output directory {0} already exists")]
    OutputExists(PathBuf),
    #[error("destination {0} already exists; the import never writes an existing destination")]
    DestinationExists(PathBuf),
    #[error("the parent directory of the destination {0} does not exist")]
    DestinationParentMissing(PathBuf),
    #[error("input {0} is nested in, or holds, another import root")]
    NestedRoots(PathBuf),
    #[error("manifest is larger than {max} bytes or is not a regular file")]
    ManifestTooLarge { max: u64 },
    #[error("manifest encoding failed: {0}")]
    ManifestEncode(#[source] sonic_rs::Error),
    #[error("report encoding failed: {0}")]
    ReportEncode(#[source] sonic_rs::Error),
    #[error("manifest is not a valid state snapshot manifest: {0}")]
    ManifestInvalid(#[source] sonic_rs::Error),
    #[error("manifest bytes are not the canonical encoding of the manifest")]
    NonCanonicalManifest,
    #[error("manifest field {field} is invalid: {reason}")]
    ManifestField { field: &'static str, reason: String },
    #[error(
        "no trusted digest for manifest sha256 {digest}: pass --trust-manifest-sha256 with a value from a channel you trust"
    )]
    UntrustedManifest { digest: String },
    #[error("manifest sha256 {actual} does not match the trusted value {expected}")]
    ManifestDigestMismatch { expected: String, actual: String },
    #[error("the compiled manifest pin {pin} and --trust-manifest-sha256 {operator} differ")]
    TrustConflict { pin: String, operator: String },
    #[error("manifest network {actual} does not match --network {expected}")]
    NetworkMismatch { expected: String, actual: String },
    #[error("manifest storage schema {actual} does not match this tool ({expected})")]
    SchemaMismatch { expected: u32, actual: u32 },
    #[error("manifest undo codec {actual} does not match this tool ({expected})")]
    UndoCodecMismatch { expected: u32, actual: u32 },
    #[error("manifest index format {actual} does not match this tool ({expected})")]
    IndexFormatMismatch { expected: u32, actual: u32 },
    #[error("exporter attestation {0} is not a validated provenance")]
    IncompatibleProvenance(String),
    #[error("manifest coverage and artifacts disagree: {0}")]
    CoverageArtifactMismatch(String),
    #[error("index capability {capability} has floor {floor}; only floor 0 is supported")]
    UnsupportedFloor { capability: String, floor: u32 },
    #[error("chunk {index} of {artifact} is missing")]
    ChunkMissing { artifact: String, index: usize },
    #[error("chunk {index} of {artifact} has {actual} bytes, expected {expected}")]
    ChunkLength {
        artifact: String,
        index: usize,
        expected: u64,
        actual: u64,
    },
    #[error("chunk {index} of {artifact} does not match its manifest sha256")]
    ChunkDigestMismatch { artifact: String, index: usize },
    #[error("artifact {0} does not match its manifest sha256 or length")]
    ArtifactDigestMismatch(String),
    #[error("headers artifact has {actual} bytes, expected {expected}")]
    HeadersLength { expected: u64, actual: u64 },
    #[error("headers do not form a valid chain: {0}")]
    Headers(#[source] bitcoin_rs_chain::chain::ChainError),
    #[error("headers decode failed at height {height}")]
    HeaderDecode { height: u32 },
    #[error("anchor {field} does not match: expected {expected}, found {found}")]
    AnchorMismatch {
        field: &'static str,
        expected: String,
        found: String,
    },
    #[error("UTXO artifact failed: {0}")]
    Snapshot(#[from] bitcoin_rs_storage::utxo::core_snapshot::SnapshotError),
    #[error("engine coins do not decode: {0}")]
    Coins(#[source] Box<bitcoin_rs_storage::utxo::UtxoError>),
    #[error("UTXO {field} does not match the manifest: expected {expected}, found {found}")]
    UtxoCommitmentMismatch {
        field: &'static str,
        expected: String,
        found: String,
    },
    #[error("no block body at height {height} matches the header chain")]
    BlockMissing { height: u32 },
    #[error("block at height {height} does not decode: {source}")]
    BlockDecode {
        height: u32,
        #[source]
        source: bitcoin_rs_consensus::primitives::DecodeError,
    },
    #[error("block at height {height} fails its body binding: {source}")]
    BlockBinding {
        height: u32,
        #[source]
        source: ConsensusError,
    },
    #[error("undo coverage is incomplete at height {height}")]
    UndoCoverage { height: u32 },
    #[error("undo record at height {height} restores {restores} coins for {inputs} spent inputs")]
    UndoBlockMismatch {
        height: u32,
        restores: usize,
        inputs: usize,
    },
    #[error("undo record at height {height} is unreadable: {source}")]
    UndoDecode {
        height: u32,
        #[source]
        source: bitcoin_rs_storage::utxo::contract::UndoCodecError,
    },
    #[error("undo record at height {height} could not be encoded: {source}")]
    UndoEncode {
        height: u32,
        #[source]
        source: bitcoin_rs_storage::utxo::contract::UndoCodecError,
    },
    #[error("undo archive is invalid: {0}")]
    UndoArchive(&'static str),
    #[error("a live coin value does not encode: {0}")]
    LiveCoinEncode(#[source] bitcoin_rs_index::ScriptLiveValueError),
    #[error("index artifact failed: {0}")]
    IndexBundle(#[from] bitcoin_rs_index::portable::IndexBundleError),
    #[error("index failed: {0}")]
    Index(#[from] bitcoin_rs_index::IndexError),
    #[error("durable head commit failed: {0}")]
    Commit(#[from] bitcoin_rs_storage::CommitError),
    #[error("checkpoint publication failed: {0}")]
    Checkpoint(#[source] bitcoin_rs_chain::recovery::ConvertedCheckpointError),
    #[error("checkpoint load failed: {0}")]
    Recovery(#[from] bitcoin_rs_chain::recovery::RecoveryError),
    #[error("the source datadir has no durable head")]
    MissingDurableHead,
    #[error("the source head is {0:?}; only a Full or AssumeValid head can be exported")]
    ExporterNotValidated(bitcoin_rs_storage::ScriptAttestation),
    #[error("the source head is at height 0; a snapshot needs undo data from height 1")]
    GenesisAnchor,
    #[error(
        "the current checkpoint is not at the durable head ({0}); start the node and stop it cleanly, then export again"
    )]
    CheckpointNotAtHead(String),
    #[error("index capability {capability} is not complete at the anchor: {reason}")]
    IndexNotAtAnchor {
        capability: &'static str,
        reason: String,
    },
    #[error(
        "the source datadir has a RULE_PROFILE marker; snapshot export supports only the default bitcoin rule profile"
    )]
    NonDefaultRuleProfile,
    #[error("the source datadir has pending recovery state: {0}")]
    PendingRecovery(&'static str),
    #[error("the source datadir is pruned; a snapshot needs every block body and undo record")]
    PrunedSource,
    #[error("{path} is not a RocksDB store; the export reads RocksDB datadirs only")]
    UnsupportedEngine { path: PathBuf },
    #[error(
        "the index rows came from the trusted snapshot with manifest sha256 {manifest_sha256}; run rebuild-index, or export with --utxo-only"
    )]
    IndexFromSnapshot { manifest_sha256: String },
    #[error("block file {path} has no valid Core block frame at byte {offset}")]
    BlockFrame { path: PathBuf, offset: usize },
    #[error("{path}: {reason}")]
    ArtifactFormat { path: PathBuf, reason: String },
    #[error("SwiftSync chunks {chunks:?} are missing or differ from the manifest; refetch them")]
    SwiftSyncChunks { chunks: Vec<usize> },
    #[error("network {network} has block rules that the SwiftSync validator does not check")]
    UnsupportedNetwork { network: &'static str },
    #[error(
        "the block files hold {blocks} blocks to the manifest tip, the manifest covers {hinted}"
    )]
    HintShape { blocks: usize, hinted: u32 },
    #[error(
        "the header chain to the manifest tip has chainwork {chainwork}, below the network minimum; only a compiled pin admits it"
    )]
    BelowMinimumChainWork { chainwork: String },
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
    #[error("block {height} overwrite records do not match the BIP30 removals")]
    Overwrite { height: u32 },
    #[error("BIP30: block {height} repeats txid {txid} while an earlier output is unspent")]
    Bip30 { height: u32, txid: String },
    #[error("block {height} repeats txid {txid} inside one block")]
    DuplicateTxid { height: u32, txid: String },
    #[error(
        "chunk starting at height {first_height} marks unspent output {index} beyond its {outputs} outputs"
    )]
    UnspentBeyondChunk {
        first_height: u32,
        index: u64,
        outputs: u64,
    },
    #[error(
        "SwiftSync aggregate is not zero after {added} additions and {removed} removals; every chunk matches the trusted manifest, so a refetch cannot fix it"
    )]
    AggregateUnbalanced { added: u64, removed: u64 },
    #[error("SwiftSync hints at height 0 mark a genesis output live or carry an overwrite")]
    GenesisHints,
    #[error(
        "SwiftSync created coins minus spends, overwrites and hinted live coins did not fold to the MuHash identity"
    )]
    FoldMismatch,
    #[error("block {height} carries {carried} undo coins but has {resolved} inputs")]
    UndoLength {
        height: u32,
        carried: usize,
        resolved: usize,
    },
    #[error("block {height} spends {outpoint}, which no earlier block created")]
    UnknownPrevout { height: u32, outpoint: String },
    #[error("UTXO artifact hash {found} does not match the compiled Core pin {expected}")]
    CorePinMismatch { expected: String, found: String },
}

impl BootstrapError {
    pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(std::io::Error) -> Self {
        let path = path.into();
        move |source| Self::Io { path, source }
    }

    pub(crate) const fn kind(&self) -> &'static str {
        match self {
            Self::Entropy(_) => "entropy",
            Self::Io { .. } => "io",
            Self::Convert(_) => "convert",
            Self::Storage(_) => "storage",
            Self::Lock(_) => "datadir_lock",
            Self::UnknownNetwork(_) => "unknown_network",
            Self::OutputExists(_) => "output_exists",
            Self::DestinationExists(_) => "destination_exists",
            Self::DestinationParentMissing(_) => "destination_parent_missing",
            Self::NestedRoots(_) => "nested_roots",
            Self::ManifestTooLarge { .. } => "manifest_too_large",
            Self::ManifestEncode(_) => "manifest_encode",
            Self::ReportEncode(_) => "report_encode",
            Self::ManifestInvalid(_) => "manifest_invalid",
            Self::NonCanonicalManifest => "non_canonical_manifest",
            Self::ManifestField { .. } => "manifest_field",
            Self::UntrustedManifest { .. } => "untrusted_manifest",
            Self::ManifestDigestMismatch { .. } => "manifest_digest_mismatch",
            Self::TrustConflict { .. } => "trust_conflict",
            Self::NetworkMismatch { .. } => "network_mismatch",
            Self::SchemaMismatch { .. } => "schema_mismatch",
            Self::UndoCodecMismatch { .. } => "undo_codec_mismatch",
            Self::IndexFormatMismatch { .. } => "index_format_mismatch",
            Self::IncompatibleProvenance(_) => "incompatible_provenance",
            Self::CoverageArtifactMismatch(_) => "coverage_artifact_mismatch",
            Self::UnsupportedFloor { .. } => "unsupported_floor",
            Self::ChunkMissing { .. } => "chunk_missing",
            Self::ChunkLength { .. } => "chunk_length",
            Self::ChunkDigestMismatch { .. } => "chunk_digest_mismatch",
            Self::ArtifactDigestMismatch(_) => "artifact_digest_mismatch",
            Self::HeadersLength { .. } => "headers_length",
            Self::Headers(_) => "headers_invalid",
            Self::HeaderDecode { .. } => "header_decode",
            Self::AnchorMismatch { .. } => "anchor_mismatch",
            Self::Snapshot(_) => "utxo_artifact",
            Self::Coins(_) => "coins",
            Self::UtxoCommitmentMismatch { .. } => "utxo_commitment_mismatch",
            Self::BlockMissing { .. } => "block_missing",
            Self::BlockDecode { .. } => "block_decode",
            Self::BlockBinding { source, .. } => match source {
                ConsensusError::MerkleRoot
                | ConsensusError::MerkleMutation
                | ConsensusError::SixtyFourByteMutation => "block_merkle_mismatch",
                _ => "block_witness_mismatch",
            },
            Self::UndoCoverage { .. } => "undo_coverage",
            Self::UndoBlockMismatch { .. } => "undo_block_mismatch",
            Self::UndoDecode { .. } => "undo_decode",
            Self::UndoEncode { .. } => "undo_encode",
            Self::UndoArchive(_) => "undo_archive",
            Self::LiveCoinEncode(_) => "live_coin_encode",
            Self::IndexBundle(_) => "index_artifact",
            Self::Index(_) => "index",
            Self::Commit(_) => "commit",
            Self::Checkpoint(_) => "checkpoint_publish",
            Self::Recovery(_) => "checkpoint_load",
            Self::MissingDurableHead => "missing_durable_head",
            Self::ExporterNotValidated(_) => "exporter_not_validated",
            Self::GenesisAnchor => "genesis_anchor",
            Self::CheckpointNotAtHead(_) => "checkpoint_not_at_head",
            Self::IndexNotAtAnchor { .. } => "index_not_at_anchor",
            Self::NonDefaultRuleProfile => "non_default_rule_profile",
            Self::PendingRecovery(_) => "pending_recovery",
            Self::PrunedSource => "pruned_source",
            Self::UnsupportedEngine { .. } => "unsupported_engine",
            Self::IndexFromSnapshot { .. } => "index_from_snapshot",
            Self::CorePinMismatch { .. } => "core_pin_mismatch",
            Self::BlockFrame { .. } => "block_frame",
            Self::ArtifactFormat { .. } => "artifact_format",
            Self::SwiftSyncChunks { .. } => "swiftsync_chunks",
            Self::UnsupportedNetwork { .. } => "unsupported_network",
            Self::HintShape { .. } => "hint_shape",
            Self::BelowMinimumChainWork { .. } => "below_minimum_chain_work",
            Self::Consensus { .. } => "consensus",
            Self::HintCount { .. } => "hint_count",
            Self::HintOnUnspendable { .. } => "hint_on_unspendable",
            Self::SpendOrder { .. } => "spend_order",
            Self::Overwrite { .. } => "overwrite",
            Self::Bip30 { .. } => "bip30",
            Self::DuplicateTxid { .. } => "duplicate_txid",
            Self::UnspentBeyondChunk { .. } => "unspent_beyond_chunk",
            Self::AggregateUnbalanced { .. } => "aggregate_unbalanced",
            Self::GenesisHints => "genesis_hints",
            Self::FoldMismatch => "fold_mismatch",
            Self::UndoLength { .. } => "undo_length",
            Self::UnknownPrevout { .. } => "unknown_prevout",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_merkle_tree_binding_failure_reports_the_merkle_kind() {
        for source in [
            ConsensusError::MerkleRoot,
            ConsensusError::MerkleMutation,
            ConsensusError::SixtyFourByteMutation,
        ] {
            let error = BootstrapError::BlockBinding { height: 1, source };
            assert_eq!(error.kind(), "block_merkle_mismatch");
        }
        let witness = BootstrapError::BlockBinding {
            height: 1,
            source: ConsensusError::WitnessCommitment,
        };
        assert_eq!(witness.kind(), "block_witness_mismatch");
    }
}
