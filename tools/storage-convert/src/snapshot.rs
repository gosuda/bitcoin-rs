mod chunk;
mod error;
mod export;
mod import;
mod manifest;
mod trust;
mod undo_archive;

use std::path::{Path, PathBuf};
use std::time::Instant;

use bitcoin_rs_consensus::primitives::{BlockImage, Network};
use bitcoin_rs_index::types::TxPosition;

pub(crate) use error::BootstrapError;
pub(crate) use export::{ExportRequest, run_snapshot_export};
pub(crate) use import::{ImportRequest, run_snapshot_import};

pub(crate) fn parse_network(name: &str) -> Result<Network, BootstrapError> {
    [
        Network::Mainnet,
        Network::Testnet3,
        Network::Testnet4,
        Network::Signet,
        Network::Regtest,
    ]
    .into_iter()
    .find(|network| network.identity_name() == name)
    .ok_or_else(|| BootstrapError::UnknownNetwork(name.to_owned()))
}

pub(crate) fn parse_trust_value(text: &str) -> Result<[u8; 32], BootstrapError> {
    manifest::parse_hex32("--trust-manifest-sha256", &text.to_ascii_lowercase())
}

pub(crate) fn undo_codec_version() -> u32 {
    u32::from(bitcoin_rs_storage::utxo::UNDO_FORMAT_VERSION)
}

#[derive(Default)]
pub(crate) struct Phases(Vec<(String, u128)>);

impl Phases {
    pub(crate) fn record(&mut self, phase: &str, started: Instant) {
        self.0
            .push((phase.to_owned(), started.elapsed().as_millis()));
    }

    pub(crate) fn into_inner(self) -> Vec<(String, u128)> {
        self.0
    }
}

pub(crate) fn header_hash(header: &[u8; 80]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(sha2::Sha256::digest(header)).into()
}

pub(crate) fn block_positions(
    height: u32,
    body: Vec<u8>,
) -> Result<Vec<([u8; 32], TxPosition)>, BootstrapError> {
    let image = BlockImage::from_raw(bytes::Bytes::from(body)).map_err(|error| {
        BootstrapError::BlockDecode {
            height,
            reason: error.to_string(),
        }
    })?;
    Ok(image_positions(&image))
}

pub(crate) fn image_positions(image: &BlockImage) -> Vec<([u8; 32], TxPosition)> {
    (0..image.tx_count())
        .map(|index| {
            let tx = image.tx(index);
            let span = tx.layout().span();
            (
                *tx.txid().as_bytes(),
                TxPosition::new(span.start(), span.len()),
            )
        })
        .collect()
}

/// A hidden sibling of `target` for staged writes, so a rename publishes it whole.
pub(crate) fn staging_dir(target: &Path) -> Result<(PathBuf, String, PathBuf), BootstrapError> {
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| BootstrapError::DestinationParentMissing(target.to_path_buf()))?
        .to_owned();
    let parent = target
        .parent()
        .map(|parent| {
            if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            }
        })
        .filter(|parent| parent.is_dir())
        .ok_or_else(|| BootstrapError::DestinationParentMissing(target.to_path_buf()))?
        .to_path_buf();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let staging = parent.join(format!(".{name}.staging-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&staging).map_err(BootstrapError::io(&staging))?;
    Ok((staging, name, parent))
}

pub(crate) fn publish_staging(
    parent: &Path,
    staging: &Path,
    name: &str,
) -> Result<(), BootstrapError> {
    sync_dir(staging)?;
    let dir = cap_std::fs::Dir::open_ambient_dir(parent, cap_std::ambient_authority())
        .map_err(BootstrapError::io(parent))?;
    let staged_name = staging
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| BootstrapError::DestinationParentMissing(staging.to_path_buf()))?;
    bitcoin_rs_storage::checkpoint::fs::rename_noreplace(&dir, staged_name, name).map_err(
        |error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                BootstrapError::DestinationExists(parent.join(name))
            } else {
                BootstrapError::io(parent.join(name))(error)
            }
        },
    )?;
    sync_dir(parent)
}

pub(crate) fn sync_dir(path: &Path) -> Result<(), BootstrapError> {
    std::fs::File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(BootstrapError::io(path))
}

pub(crate) struct StagingGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    pub(crate) fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed
            && let Err(error) = std::fs::remove_dir_all(&self.path)
        {
            log::warn!(
                "cannot remove the unpublished staging directory {}: {error}",
                self.path.display()
            );
        }
    }
}
