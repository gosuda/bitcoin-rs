mod assembly;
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

pub(crate) use assembly::Assembly;
pub(crate) use error::BootstrapError;
pub(crate) use export::{ExportRequest, run_snapshot_export};
pub(crate) use import::{ImportRequest, run_snapshot_import};
pub(crate) use manifest::{hex, parse_display_hash};
pub(crate) use trust::{SWIFTSYNC_MANIFEST_PINS, TrustSource, compiled_pin, trust_root};

pub(crate) fn parse_network(name: &str) -> Result<Network, BootstrapError> {
    match name {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" | "testnet3" => Ok(Network::Testnet3),
        "testnet4" => Ok(Network::Testnet4),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        other => Err(BootstrapError::UnknownNetwork(other.to_owned())),
    }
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

pub(crate) fn check_destination(to: &Path, inputs: &[PathBuf]) -> Result<(), BootstrapError> {
    match std::fs::symlink_metadata(to) {
        Ok(_) => return Err(BootstrapError::DestinationExists(to.to_path_buf())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(BootstrapError::io(to)(error)),
    }
    let parent = to
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = std::fs::canonicalize(parent)
        .map_err(|_| BootstrapError::DestinationParentMissing(to.to_path_buf()))?;
    let destination = parent.join(to.file_name().unwrap_or_default());
    for input in inputs {
        let input = std::fs::canonicalize(input).map_err(BootstrapError::io(input))?;
        if input.starts_with(&destination) || destination.starts_with(&input) {
            return Err(BootstrapError::NestedRoots(input));
        }
    }
    Ok(())
}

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
    guard: StagingGuard,
    parent: &Path,
    name: &str,
) -> Result<(), BootstrapError> {
    publish_staging_with_sync(guard, parent, name, sync_dir)
}

fn publish_staging_with_sync(
    guard: StagingGuard,
    parent: &Path,
    name: &str,
    sync: impl Fn(&Path) -> Result<(), BootstrapError>,
) -> Result<(), BootstrapError> {
    let staging = guard.path.as_path();
    sync_tree(staging, &sync)?;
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
    guard.disarm();
    sync(parent)
}

fn sync_tree(
    staging: &Path,
    sync: impl Fn(&Path) -> Result<(), BootstrapError>,
) -> Result<(), BootstrapError> {
    sync_tree_inner(staging, &sync)
}

fn sync_tree_inner(
    dir: &Path,
    sync: &impl Fn(&Path) -> Result<(), BootstrapError>,
) -> Result<(), BootstrapError> {
    let mut children = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(BootstrapError::io(dir))? {
        let entry = entry.map_err(BootstrapError::io(dir))?;
        if entry.file_type().map_err(BootstrapError::io(dir))?.is_dir() {
            children.push(entry.path());
        }
    }
    children.sort();
    for child in children {
        sync_tree_inner(&child, sync)?;
    }
    sync(dir)
}
fn sync_dir(path: &Path) -> Result<(), BootstrapError> {
    cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority())
        .and_then(|dir| crate::fs_util::sync_dir(&dir))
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

    fn disarm(mut self) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn staged_tree(
        parent: &Path,
    ) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf, PathBuf), BootstrapError> {
        let staging = parent.join(".out.staging-1-1");
        std::fs::create_dir(&staging).map_err(BootstrapError::io(&staging))?;
        let chunks = staging.join("chunks");
        std::fs::create_dir(&chunks).map_err(BootstrapError::io(&chunks))?;
        let chunk_file = chunks.join("utxo.dat.0000");
        std::fs::write(&chunk_file, b"chunk").map_err(BootstrapError::io(&chunk_file))?;
        let checkpoints = staging.join("chainstate-checkpoints");
        std::fs::create_dir(&checkpoints).map_err(BootstrapError::io(&checkpoints))?;
        let generation = checkpoints.join("gen-00000000000000000001");
        std::fs::create_dir(&generation).map_err(BootstrapError::io(&generation))?;
        let image = generation.join("chainstate");
        std::fs::create_dir(&image).map_err(BootstrapError::io(&image))?;
        let manifest = staging.join("manifest.json");
        std::fs::write(&manifest, b"{}").map_err(BootstrapError::io(&manifest))?;
        Ok((staging, chunks, checkpoints, generation, image))
    }

    // RCV-18
    #[test]
    fn publishing_syncs_the_staging_tree_before_the_rename() -> Result<(), BootstrapError> {
        let parent = tempfile::tempdir().map_err(BootstrapError::io("tempdir"))?;
        let (staging, chunks, checkpoints, generation, image) = staged_tree(parent.path())?;
        let synced = RefCell::new(Vec::new());
        publish_staging_with_sync(
            StagingGuard::new(staging.clone()),
            parent.path(),
            "out",
            |path| {
                synced.borrow_mut().push(path.to_path_buf());
                Ok(())
            },
        )?;
        assert_eq!(
            synced.borrow().as_slice(),
            &[
                image,
                generation,
                checkpoints,
                chunks,
                staging,
                parent.path().to_path_buf()
            ],
            "every staged directory syncs depth-first, children before parents, then the destination parent"
        );
        assert!(
            parent.path().join("out").is_dir(),
            "the rename still publishes the synced tree"
        );
        Ok(())
    }

    // RCV-18
    #[test]
    fn a_child_directory_sync_failure_stops_the_publish_before_the_rename()
    -> Result<(), BootstrapError> {
        let parent = tempfile::tempdir().map_err(BootstrapError::io("tempdir"))?;
        let (staging, chunks, ..) = staged_tree(parent.path())?;
        let result =
            publish_staging_with_sync(StagingGuard::new(staging), parent.path(), "out", |path| {
                if path == chunks.as_path() {
                    Err(BootstrapError::io(path)(std::io::Error::other(
                        "injected chunks sync failure",
                    )))
                } else {
                    Ok(())
                }
            });
        assert!(
            matches!(&result, Err(BootstrapError::Io { path, .. }) if *path == chunks),
            "a chunks sync failure must reach the caller, got {result:?}"
        );
        assert!(
            !parent.path().join("out").exists(),
            "no rename follows a failed tree sync"
        );
        Ok(())
    }
}
