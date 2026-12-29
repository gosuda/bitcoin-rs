#[cfg(any(test, feature = "test-seam"))]
use super::CheckpointFailpoint;
use super::format::{
    generation_name, valid_current_temp_name, valid_generation_name, valid_staging_name,
};
use super::fs::{CheckpointRoot, create_file, remove_known_dir, sync_dir};
use super::load::read_current;
use super::{
    CURRENT_FILE, CURRENT_FORMAT, CURRENT_VERSION, CheckpointError, CheckpointManifestV1,
    CurrentV1, EngineArtifactV1, GenerationPaths, HashingWriter, MANIFEST_FILE,
};
use cap_std::fs::Dir;
use sha2::{Digest, Sha256};
use std::io::Write;

#[cfg(any(test, feature = "test-seam"))]
fn injected_io(
    configured: Option<CheckpointFailpoint>,
    boundary: CheckpointFailpoint,
) -> std::io::Result<()> {
    if configured == Some(boundary) {
        return Err(std::io::Error::from_raw_os_error(28));
    }
    Ok(())
}

pub struct ArtifactDigest {
    pub bytes: u64,
    pub sha256: [u8; 32],
}
pub struct CheckpointStage {
    pub(crate) root: CheckpointRoot,
    pub(crate) staging: Dir,
    pub(crate) generation: u64,
    pub(crate) paths: GenerationPaths,
    retention: super::CheckpointRetention,
    #[cfg(any(test, feature = "test-seam"))]
    pub(crate) failpoint: Option<CheckpointFailpoint>,
}
impl CheckpointStage {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn write_artifact<T, E: From<CheckpointError>>(
        &self,
        name: &str,
        write: impl FnOnce(&mut dyn std::io::Write) -> Result<T, E>,
    ) -> Result<(T, ArtifactDigest), E> {
        self.write_artifact_inner(
            name,
            #[cfg(any(test, feature = "test-seam"))]
            None,
            write,
        )
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn write_artifact_with_failpoints<T, E: From<CheckpointError>>(
        &self,
        name: &str,
        write_failpoint: CheckpointFailpoint,
        sync_failpoint: CheckpointFailpoint,
        write: impl FnOnce(&mut dyn std::io::Write) -> Result<T, E>,
    ) -> Result<(T, ArtifactDigest), E> {
        self.write_artifact_inner(name, Some((write_failpoint, sync_failpoint)), write)
    }

    fn write_artifact_inner<T, E: From<CheckpointError>>(
        &self,
        name: &str,
        #[cfg(any(test, feature = "test-seam"))] failpoints: Option<(
            CheckpointFailpoint,
            CheckpointFailpoint,
        )>,
        write: impl FnOnce(&mut dyn std::io::Write) -> Result<T, E>,
    ) -> Result<(T, ArtifactDigest), E> {
        let mut file =
            create_file(&self.staging, name).map_err(|e| E::from(CheckpointError::from(e)))?;
        #[cfg(any(test, feature = "test-seam"))]
        let mut writer = HashingWriter::new(
            &mut file,
            self.failpoint,
            failpoints.map(|(write_failpoint, _)| write_failpoint),
        );
        #[cfg(not(any(test, feature = "test-seam")))]
        let mut writer = HashingWriter::new(&mut file);
        let value = write(&mut writer)?;
        let (bytes, sha256) = writer
            .finish()
            .map_err(|e| E::from(CheckpointError::from(e)))?;
        #[cfg(any(test, feature = "test-seam"))]
        if let Some((_, sync_failpoint)) = failpoints {
            injected_io(self.failpoint, sync_failpoint)
                .map_err(|e| E::from(CheckpointError::from(e)))?;
        }
        file.sync_all()
            .map_err(|e| E::from(CheckpointError::from(e)))?;
        Ok((value, ArtifactDigest { bytes, sha256 }))
    }
    pub fn checkpoint_store(
        &self,
        data_dir: &std::path::Path,
        root_name: &str,
        store: &dyn crate::KvStore,
    ) -> Result<(), CheckpointError> {
        let dest = data_dir
            .join(root_name)
            .join(&self.paths.staging)
            .join(crate::checkpoint::fs::STAGED_STORE_DIR);
        store.checkpoint(&dest)?;
        Ok(())
    }
    pub fn staged_engine_digest(&self) -> Result<EngineArtifactV1, CheckpointError> {
        let dir = self
            .staging
            .open_dir(crate::checkpoint::fs::STAGED_STORE_DIR)?;
        super::digest::digest_engine_dir(&dir)
    }
}
pub fn begin_publication(data_dir: &Dir) -> Result<CheckpointStage, CheckpointError> {
    begin_publication_at(
        data_dir,
        super::CHECKPOINT_ROOT,
        super::CheckpointRetention::Replace,
    )
}

pub fn begin_publication_at(
    data_dir: &Dir,
    root_name: &str,
    retention: super::CheckpointRetention,
) -> Result<CheckpointStage, CheckpointError> {
    begin_publication_inner(
        data_dir,
        root_name,
        retention,
        #[cfg(any(test, feature = "test-seam"))]
        None,
    )
}

#[cfg(any(test, feature = "test-seam"))]
pub fn begin_publication_with_failpoint(
    data_dir: &Dir,
    failpoint: Option<CheckpointFailpoint>,
) -> Result<CheckpointStage, CheckpointError> {
    begin_publication_at_with_failpoint(
        data_dir,
        super::CHECKPOINT_ROOT,
        super::CheckpointRetention::Replace,
        failpoint,
    )
}

#[cfg(any(test, feature = "test-seam"))]
pub fn begin_publication_at_with_failpoint(
    data_dir: &Dir,
    root_name: &str,
    retention: super::CheckpointRetention,
    failpoint: Option<CheckpointFailpoint>,
) -> Result<CheckpointStage, CheckpointError> {
    begin_publication_inner(data_dir, root_name, retention, failpoint)
}

fn begin_publication_inner(
    data_dir: &Dir,
    root_name: &str,
    retention: super::CheckpointRetention,
    #[cfg(any(test, feature = "test-seam"))] failpoint: Option<CheckpointFailpoint>,
) -> Result<CheckpointStage, CheckpointError> {
    let root = CheckpointRoot::open_or_create(data_dir, root_name)?;
    let current_generation = match read_current(&root)? {
        Some(current) => current.generation,
        None => 0,
    };
    let (generation, paths, staging) = allocate_generation(&root, current_generation)?;
    Ok(CheckpointStage {
        root,
        staging,
        generation,
        paths,
        retention,
        #[cfg(any(test, feature = "test-seam"))]
        failpoint,
    })
}

pub fn commit_publication(
    stage: CheckpointStage,
    manifest: &CheckpointManifestV1,
) -> Result<super::CheckpointReference, CheckpointError> {
    #[cfg(any(test, feature = "test-seam"))]
    let failpoint = stage.failpoint;
    let CheckpointStage {
        root,
        staging,
        generation,
        paths,
        retention,
        ..
    } = stage;
    if manifest.generation != generation {
        return Err(CheckpointError::Invalid(format!(
            "manifest generation {} does not match staged generation {generation}",
            manifest.generation
        )));
    }
    let manifest_bytes = sonic_rs::to_vec(manifest)?;
    let mut mf = create_file(&staging, MANIFEST_FILE)?;
    #[cfg(any(test, feature = "test-seam"))]
    injected_io(failpoint, CheckpointFailpoint::ManifestWrite)?;
    mf.write_all(&manifest_bytes)?;
    mf.flush()?;
    #[cfg(any(test, feature = "test-seam"))]
    injected_io(failpoint, CheckpointFailpoint::ManifestSync)?;
    mf.sync_all()?;
    #[cfg(any(test, feature = "test-seam"))]
    injected_io(failpoint, CheckpointFailpoint::StageSync)?;
    sync_dir(&staging)?;
    drop(mf);
    drop(staging);
    #[cfg(any(test, feature = "test-seam"))]
    injected_io(failpoint, CheckpointFailpoint::GenerationRename)?;
    #[cfg(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "redox",
        windows
    ))]
    {
        super::fs::rename_noreplace(root.dir(), &paths.staging, &paths.final_dir)?;
    }
    #[cfg(any(test, feature = "test-seam"))]
    injected_io(failpoint, CheckpointFailpoint::GenerationRootSync)?;
    root.sync()?;
    let reference = super::CheckpointReference {
        generation,
        manifest_sha256: Sha256::digest(&manifest_bytes).into(),
    };
    let current = CurrentV1 {
        format: CURRENT_FORMAT.to_owned(),
        version: CURRENT_VERSION,
        generation,
        directory: paths.directory.clone(),
        manifest_sha256: bitcoin_rs_consensus::primitives::hex::hex_encode(
            &reference.manifest_sha256,
        ),
    };
    let current_bytes = sonic_rs::to_vec(&current)?;
    let mut cf = root.create_file(&paths.current_temp)?;
    #[cfg(any(test, feature = "test-seam"))]
    injected_io(failpoint, CheckpointFailpoint::CurrentTempWrite)?;
    cf.write_all(&current_bytes)?;
    cf.flush()?;
    #[cfg(any(test, feature = "test-seam"))]
    injected_io(failpoint, CheckpointFailpoint::CurrentTempSync)?;
    cf.sync_all()?;
    #[cfg(any(test, feature = "test-seam"))]
    injected_io(failpoint, CheckpointFailpoint::CurrentRename)?;
    root.rename(&paths.current_temp, CURRENT_FILE)?;
    #[cfg(any(test, feature = "test-seam"))]
    injected_io(failpoint, CheckpointFailpoint::CurrentRootSync)?;
    root.sync()?;
    if matches!(retention, super::CheckpointRetention::Replace) {
        cleanup_after_publication(&root, Some(&paths.directory));
    }
    Ok(reference)
}
pub fn retire_checkpoint_generations_at(
    data_dir: &Dir,
    root_name: &str,
    generation: u64,
) -> Result<(), CheckpointError> {
    if let Some(root) = CheckpointRoot::open_existing(data_dir, root_name)? {
        cleanup_after_publication(&root, Some(&generation_name(generation)));
    }
    Ok(())
}

pub fn clear_checkpoint_generations_at(
    data_dir: &Dir,
    root_name: &str,
) -> Result<(), CheckpointError> {
    if let Some(root) = CheckpointRoot::open_existing(data_dir, root_name)? {
        cleanup_after_publication(&root, None);
    }
    Ok(())
}

fn allocate_generation(
    root: &CheckpointRoot,
    current_generation: u64,
) -> Result<(u64, GenerationPaths, Dir), CheckpointError> {
    let mut generation = current_generation.checked_add(1).ok_or_else(|| {
        CheckpointError::Invalid("checkpoint generation exhausted u64".to_owned())
    })?;
    loop {
        let paths = generation_paths(generation);
        #[cfg(any(
            target_vendor = "apple",
            target_os = "linux",
            target_os = "android",
            target_os = "redox",
            windows
        ))]
        if root.entry_exists(&paths.final_dir)? || root.entry_exists(&paths.current_temp)? {
            generation = generation.checked_add(1).ok_or_else(|| {
                CheckpointError::Invalid("checkpoint generation exhausted u64".to_owned())
            })?;
            continue;
        }
        #[cfg(any(
            target_vendor = "apple",
            target_os = "linux",
            target_os = "android",
            target_os = "redox",
            windows
        ))]
        let name = &paths.staging;
        #[cfg(not(any(
            target_vendor = "apple",
            target_os = "linux",
            target_os = "android",
            target_os = "redox",
            windows
        )))]
        let name = &paths.final_dir;
        match root.create_dir(name) {
            Ok(dir) => return Ok((generation, paths, dir)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                generation = generation.checked_add(1).ok_or_else(|| {
                    CheckpointError::Invalid("checkpoint generation exhausted u64".to_owned())
                })?;
            }
            Err(e) => return Err(e.into()),
        }
    }
}
fn generation_paths(generation: u64) -> GenerationPaths {
    let directory = generation_name(generation);
    GenerationPaths {
        #[cfg(any(
            target_vendor = "apple",
            target_os = "linux",
            target_os = "android",
            target_os = "redox",
            windows
        ))]
        staging: format!(".{directory}.tmp"),
        final_dir: directory.clone(),
        current_temp: format!(".CURRENT-{generation:020}.tmp"),
        directory,
    }
}
fn cleanup_after_publication(root: &CheckpointRoot, current: Option<&str>) {
    let entries = match root.entries() {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(%error, "failed to enumerate checkpoint cleanup entries");
            return;
        }
    };
    let mut attempted = false;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                tracing::warn!(%error, "failed to inspect checkpoint cleanup entry");
                continue;
            }
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) => {
                tracing::warn!(%error, entry = name, "failed to classify checkpoint cleanup entry");
                continue;
            }
        };
        let result = if file_type.is_dir()
            && Some(name) != current
            && (valid_generation_name(name) || valid_staging_name(name))
        {
            attempted = true;
            remove_known_dir(root, name)
        } else if file_type.is_file()
            && (valid_current_temp_name(name) || (current.is_none() && name == super::CURRENT_FILE))
        {
            attempted = true;
            root.remove_file(name)
        } else {
            continue;
        };
        if let Err(error) = result {
            tracing::warn!(%error, entry = name, "failed to remove checkpoint cleanup entry");
        }
    }
    if attempted {
        if let Err(error) = root.sync() {
            tracing::warn!(%error, "failed to sync checkpoint directory after cleanup");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        CHECKPOINT_ROOT, COINSTATS_CODEC, COINSTATS_FILE, COINSTATS_MAGIC, COINSTATS_PAYLOAD_LEN,
        COINSTATS_VERSION, CURRENT_FILE, CheckpointError, CheckpointManifestV1,
        CheckpointRetention, CheckpointTipV1, CoinStatsArtifactV1, CurrentV1, HEADER_CODEC,
        HEADERS_FILE, HeadersArtifactV1, MANIFEST_FORMAT, MANIFEST_VERSION, UTXO_CODEC,
        UTXO_VERSION, UtxoArtifactV1, format::generation_name, fs::STAGED_STORE_DIR, network_name,
    };
    use crate::test_support::TestResult;
    use crate::{ColumnFamily, KvStore as _, RocksDbStore};
    use bitcoin_rs_consensus::primitives::hex::hex_encode;
    use std::path::Path;
    use tempfile::tempdir;

    fn publish_fixture(
        data_dir: &cap_std::fs::Dir,
        data_path: &Path,
        store: &RocksDbStore,
    ) -> Result<super::super::CheckpointReference, CheckpointError> {
        let stage =
            super::begin_publication_at(data_dir, CHECKPOINT_ROOT, CheckpointRetention::Replace)?;
        let coinstats = {
            let coinstats_len = 820_usize;
            let mut bytes = Vec::with_capacity(coinstats_len);
            bytes.extend_from_slice(&COINSTATS_MAGIC);
            bytes.extend_from_slice(&COINSTATS_VERSION.to_le_bytes());
            bytes.extend_from_slice(&COINSTATS_PAYLOAD_LEN.to_le_bytes());
            bytes.resize(coinstats_len, 0);
            bytes
        };
        let ((), headers_digest) = stage.write_artifact(HEADERS_FILE, |writer| {
            writer.write_all(b"headers")?;
            Ok::<_, CheckpointError>(())
        })?;
        let ((), utxo_digest) = stage.write_artifact("utxo-snapshot.dat", |writer| {
            writer.write_all(b"utxo")?;
            Ok::<_, CheckpointError>(())
        })?;
        let ((), coinstats_digest) = stage.write_artifact(COINSTATS_FILE, |writer| {
            writer.write_all(&coinstats)?;
            Ok::<_, CheckpointError>(())
        })?;
        stage.checkpoint_store(data_path, CHECKPOINT_ROOT, store)?;
        let engine = stage.staged_engine_digest()?;
        let network = bitcoin_rs_consensus::primitives::Network::Regtest;
        let manifest = CheckpointManifestV1 {
            format: MANIFEST_FORMAT.to_owned(),
            version: MANIFEST_VERSION,
            generation: stage.generation(),
            network: network_name(network).to_owned(),
            network_magic: hex_encode(&network.magic()),
            genesis_hash: network.genesis_block_hash().to_string_be(),
            applied_tip: CheckpointTipV1 {
                height: 0,
                hash: "00".repeat(32),
                chainwork: "00".repeat(32),
                chain_tx_count: 0,
            },
            best_header_tip: CheckpointTipV1 {
                height: 0,
                hash: "00".repeat(32),
                chainwork: "00".repeat(32),
                chain_tx_count: 0,
            },
            headers: HeadersArtifactV1 {
                file: HEADERS_FILE.to_owned(),
                codec: HEADER_CODEC.to_owned(),
                version: 1,
                bytes: headers_digest.bytes,
                sha256: hex_encode(&headers_digest.sha256),
                header_count: 0,
                best_chain_sha256: "00".repeat(32),
                applied_chain_sha256: "00".repeat(32),
            },
            utxo: Some(UtxoArtifactV1 {
                file: "utxo-snapshot.dat".to_owned(),
                codec: UTXO_CODEC.to_owned(),
                version: UTXO_VERSION,
                bytes: utxo_digest.bytes,
                sha256: hex_encode(&utxo_digest.sha256),
                record_count: 0,
                output_count: 0,
                muhash_trailer_sha256: "00".repeat(32),
            }),
            coinstats: CoinStatsArtifactV1 {
                file: COINSTATS_FILE.to_owned(),
                codec: COINSTATS_CODEC.to_owned(),
                version: COINSTATS_VERSION,
                bytes: coinstats_digest.bytes,
                sha256: hex_encode(&coinstats_digest.sha256),
                height: 0,
                total_amount: 0,
                bogo_size: 0,
                tx_count: 0,
                utxo_count: 0,
                muhash: "00".repeat(32),
            },
            engine: Some(engine),
        };
        super::commit_publication(stage, &manifest)
    }

    fn current_generation(data_path: &Path) -> TestResult<u64> {
        let current: CurrentV1 = sonic_rs::from_slice(&std::fs::read(
            data_path.join(CHECKPOINT_ROOT).join(CURRENT_FILE),
        )?)?;
        Ok(current.generation)
    }

    // RCV-10
    #[test]
    fn image_directory_sync_failure_preserves_published_current() -> TestResult {
        let dir = tempdir()?;
        let data_path = dir.path();
        let data = cap_std::fs::Dir::open_ambient_dir(data_path, cap_std::ambient_authority())?;
        let store = RocksDbStore::open(data_path.join("db"))?;
        let mut batch = store.new_batch();
        batch.put(ColumnFamily::Coins, b"image-sync-key", b"committed");
        store.write(batch)?;
        let first = publish_fixture(&data, data_path, &store)?;
        assert_eq!(current_generation(data_path)?, first.generation);
        let stage =
            super::begin_publication_at(&data, CHECKPOINT_ROOT, CheckpointRetention::Replace)?;
        store.arm_persist_fault(crate::PersistFault::FailSync);
        assert!(matches!(
            stage.checkpoint_store(data_path, CHECKPOINT_ROOT, &store),
            Err(CheckpointError::Storage(crate::StorageError::Io(_)))
        ));
        drop(stage);
        assert_eq!(current_generation(data_path)?, first.generation);
        let published = publish_fixture(&data, data_path, &store)?;
        assert_eq!(current_generation(data_path)?, published.generation);
        let image = data_path
            .join(CHECKPOINT_ROOT)
            .join(generation_name(published.generation))
            .join(STAGED_STORE_DIR);
        let reopened = RocksDbStore::open(&image)?;
        assert_eq!(
            reopened.get(ColumnFamily::Coins, b"image-sync-key")?,
            Some(b"committed".to_vec())
        );
        Ok(())
    }
}
