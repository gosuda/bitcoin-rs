use bitcoin_rs_storage::StorageBackend;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

use crate::error::ConvertError;

#[derive(Parser, Debug)]
#[command(
    name = "bitcoin-rs-storage-convert",
    about = "Offline datadir storage migration and format conversion tool",
    subcommand_negates_reqs = true
)]
pub(crate) struct CliArgs {
    #[command(subcommand)]
    pub(crate) command: Option<Command>,

    /// Path to the source datadir.
    #[arg(long = "from", value_name = "DIR")]
    pub(crate) from: Option<PathBuf>,

    /// Path to the destination datadir.
    #[arg(long = "to", value_name = "DIR")]
    pub(crate) to: Option<PathBuf>,
    /// Target storage engine (rocksdb, surrealkv, mdbx).
    #[arg(long = "to-engine", value_name = "ENGINE", default_value = "rocksdb")]
    pub(crate) to_engine: String,

    /// Path to the source pool datadir (optional, requires --pool-to).
    #[arg(long = "pool-from", value_name = "DIR")]
    pub(crate) pool_from: Option<PathBuf>,

    /// Path to the destination pool datadir (optional, requires --pool-from).
    #[arg(long = "pool-to", value_name = "DIR")]
    pub(crate) pool_to: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Command {
    #[cfg(any(test, feature = "ibd-research"))]
    #[command(
        about = "Research only: replay Core-framed IBD blocks in memory, optionally using SwiftSync hints"
    )]
    SwiftsyncIbd(crate::swiftsync::ibd::Request),
    /// Rebuild the derived-index projection from the retained block archive
    /// and its undo rows, then publish one sealed generation.
    RebuildIndex {
        /// Datadir whose `txindex` namespace is rebuilt in place.
        #[arg(long = "datadir", value_name = "DIR")]
        datadir: PathBuf,

        /// Builder memory budget in MiB; the builder spills sorted runs beyond it.
        #[arg(long = "budget-mb", value_name = "MIB", default_value_t = 64)]
        budget_mb: u64,
    },
    /// Export a trusted state snapshot of a stopped datadir at its durable head.
    SnapshotExport {
        /// Stopped RocksDB source datadir. The export holds its lock and writes no rows, block
        /// files or checkpoints to it.
        #[arg(long = "datadir", value_name = "DIR")]
        datadir: PathBuf,

        /// Network of the source datadir: mainnet, testnet (or testnet3), testnet4, signet or
        /// regtest.
        #[arg(long = "network", value_name = "NAME")]
        network: String,

        /// New output directory for manifest.json and chunks/.
        #[arg(long = "out", value_name = "DIR")]
        out: PathBuf,

        /// Export only headers, UTXO and undo; no index artifacts.
        #[arg(long = "utxo-only")]
        utxo_only: bool,
    },
    /// Verify a trusted state snapshot and assemble a new datadir from it.
    SnapshotImport {
        /// Network that the snapshot must be for: mainnet, testnet (or testnet3), testnet4,
        /// signet or regtest.
        #[arg(long = "network", value_name = "NAME")]
        network: String,

        /// The snapshot manifest.json.
        #[arg(long = "manifest", value_name = "FILE")]
        manifest: PathBuf,

        /// Directory that holds the artifact chunks.
        #[arg(long = "chunks", value_name = "DIR")]
        chunks: PathBuf,

        /// A bitcoin-rs blocks/ directory with the bodies from genesis to the anchor; repeatable.
        #[arg(long = "blocks", value_name = "DIR", required = true)]
        blocks: Vec<PathBuf>,

        /// New destination datadir. It must not exist.
        #[arg(long = "to", value_name = "DIR")]
        to: PathBuf,

        /// SHA-256 of manifest.json from a channel that the operator trusts.
        #[arg(long = "trust-manifest-sha256", value_name = "HEX")]
        trust_manifest_sha256: Option<String>,
    },
    /// Validate blocks from genesis to a SwiftSync manifest tip with its hint and undo chunks,
    /// then assemble a new fully validated datadir at that tip.
    SwiftsyncImport {
        /// Network of the blocks: mainnet or regtest.
        #[arg(long = "network", value_name = "NAME")]
        network: String,

        /// The SwiftSync manifest.bin.
        #[arg(long = "manifest", value_name = "FILE")]
        manifest: PathBuf,

        /// Directory that holds the SwiftSync chunks.
        #[arg(long = "chunks", value_name = "DIR")]
        chunks: PathBuf,

        /// A Core-framed block file (an unobfuscated blk*.dat or a block archive); repeatable.
        #[arg(long = "blocks", value_name = "FILE", required = true)]
        blocks: Vec<PathBuf>,

        /// New destination datadir. It must not exist.
        #[arg(long = "to", value_name = "DIR")]
        to: PathBuf,

        /// SHA-256 of manifest.bin from a channel that the operator trusts.
        #[arg(long = "trust-manifest-sha256", value_name = "HEX")]
        trust_manifest_sha256: Option<String>,
    },
    /// Write SwiftSync hint and undo chunks and their manifest for the chain from genesis to a
    /// tip.
    SwiftsyncExport {
        /// Network of the blocks: mainnet or regtest.
        #[arg(long = "network", value_name = "NAME")]
        network: String,

        /// A Core-framed block file (an unobfuscated blk*.dat or a block archive); repeatable.
        #[arg(long = "blocks", value_name = "FILE", required = true)]
        blocks: Vec<PathBuf>,

        /// Hash of the tip block.
        #[arg(long = "tip", value_name = "HASH")]
        tip: String,

        /// Height of the tip block.
        #[arg(long = "height", value_name = "HEIGHT")]
        height: u32,

        /// Blocks in each chunk.
        #[arg(long = "chunk-blocks", value_name = "COUNT", value_parser = clap::value_parser!(u32).range(1..))]
        chunk_blocks: u32,

        /// New output directory for manifest.bin and the chunks.
        #[arg(long = "out", value_name = "DIR")]
        out: PathBuf,
    },
}

impl CliArgs {
    /// The convert-mode roots; errors when `--from` or `--to` is absent.
    pub(crate) fn convert_roots(&self) -> Result<(&PathBuf, &PathBuf), ConvertError> {
        let Some(from) = self.from.as_ref() else {
            return Err(ConvertError::InvalidOperation(
                "--from is required for datadir conversion".into(),
            ));
        };
        let Some(to) = self.to.as_ref() else {
            return Err(ConvertError::InvalidOperation(
                "--to is required for datadir conversion".into(),
            ));
        };
        Ok((from, to))
    }
}

impl CliArgs {
    pub(crate) fn target_backend(&self) -> Result<StorageBackend, ConvertError> {
        let backend = match self.to_engine.trim().to_ascii_lowercase().as_str() {
            "rocksdb" => StorageBackend::RocksDb,
            "surrealkv" => StorageBackend::SurrealKv,
            "mdbx" => StorageBackend::Mdbx,
            _ => {
                return Err(ConvertError::InvalidOperation(format!(
                    "unsupported target storage engine '{}'; accepts rocksdb, surrealkv, or mdbx",
                    self.to_engine
                )));
            }
        };

        match backend {
            StorageBackend::RocksDb => Ok(backend),
            StorageBackend::SurrealKv => {
                #[cfg(feature = "surrealkv")]
                {
                    Ok(backend)
                }
                #[cfg(not(feature = "surrealkv"))]
                {
                    Err(ConvertError::EngineNotCompiled {
                        engine: "surrealkv".to_string(),
                        feature: "surrealkv",
                    })
                }
            }
            StorageBackend::Mdbx => {
                #[cfg(feature = "mdbx")]
                {
                    Ok(backend)
                }
                #[cfg(not(feature = "mdbx"))]
                {
                    Err(ConvertError::EngineNotCompiled {
                        engine: "mdbx".to_string(),
                        feature: "mdbx",
                    })
                }
            }
        }
    }

    pub(crate) fn validate(&self) -> Result<(), ConvertError> {
        self.target_backend()?;

        match (&self.pool_from, &self.pool_to) {
            (Some(_), None) => {
                return Err(ConvertError::InvalidOperation(
                    "--pool-from was provided without --pool-to; pool datadirs must be paired"
                        .into(),
                ));
            }
            (None, Some(_)) => {
                return Err(ConvertError::InvalidOperation(
                    "--pool-to was provided without --pool-from; pool datadirs must be paired"
                        .into(),
                ));
            }
            _ => {}
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn export_args(chunk_blocks: &'static str) -> Vec<&'static str> {
        vec![
            "bitcoin-rs-storage-convert",
            "swiftsync-export",
            "--network",
            "regtest",
            "--blocks",
            "blocks.dat",
            "--tip",
            "00",
            "--height",
            "1",
            "--chunk-blocks",
            chunk_blocks,
            "--out",
            "out",
        ]
    }

    #[test]
    fn swiftsync_export_refuses_zero_chunk_blocks() {
        assert!(CliArgs::try_parse_from(export_args("0")).is_err());
        assert!(CliArgs::try_parse_from(export_args("1")).is_ok());
    }
}
