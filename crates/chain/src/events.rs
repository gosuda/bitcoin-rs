use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_consensus::verify_block::{BIP360_P2MR_PROFILE_NAME, RuleProfile};
use parking_lot::RwLock;
use std::io;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const PROCESS_EPOCH_FILE: &str = "process-epoch";

const PROCESS_EPOCH_LOCK_FILE: &str = ".process-epoch.lock";

const PROCESS_EPOCH_TEMP: &str = ".process-epoch.tmp";

const PROCESS_EPOCH_MAX_BYTES: u64 = 32;

pub const RULE_PROFILE_FILE: &str = "RULE_PROFILE";

const RULE_PROFILE_TEMP: &str = ".RULE_PROFILE.tmp";

const RULE_PROFILE_MAX_BYTES: u64 = 64;

#[derive(Debug, thiserror::Error)]
pub enum DataDirError {
    #[error("read {PROCESS_EPOCH_FILE}")]
    ReadProcessEpoch {
        #[source]
        source: io::Error,
    },
    #[error("{PROCESS_EPOCH_FILE} is not valid UTF-8")]
    ProcessEpochNotUtf8 {
        #[source]
        source: core::str::Utf8Error,
    },
    #[error("{PROCESS_EPOCH_FILE} is corrupt; refusing to start rather than reuse epochs")]
    ProcessEpochCorrupt {
        #[source]
        source: core::num::ParseIntError,
    },
    #[error("open process epoch lock {PROCESS_EPOCH_LOCK_FILE}")]
    OpenLock {
        #[source]
        source: io::Error,
    },
    #[error("process epoch lock {PROCESS_EPOCH_LOCK_FILE} is not a regular file")]
    LockNotRegularFile,
    #[error("inspect process epoch lock {PROCESS_EPOCH_LOCK_FILE}")]
    InspectLock {
        #[source]
        source: io::Error,
    },
    #[error("lock process epoch file {PROCESS_EPOCH_LOCK_FILE}")]
    LockFile {
        #[source]
        source: io::Error,
    },
    #[error("process epoch counter exhausted")]
    EpochExhausted,
    #[error("remove stale {PROCESS_EPOCH_TEMP}")]
    RemoveStaleTemp {
        #[source]
        source: io::Error,
    },
    #[error("create {PROCESS_EPOCH_TEMP}")]
    CreateTemp {
        #[source]
        source: io::Error,
    },
    #[error("write {PROCESS_EPOCH_TEMP}")]
    WriteTemp {
        #[source]
        source: io::Error,
    },
    #[error("sync {PROCESS_EPOCH_TEMP}")]
    SyncTemp {
        #[source]
        source: io::Error,
    },
    #[error("publish {PROCESS_EPOCH_FILE}")]
    PublishEpoch {
        #[source]
        source: io::Error,
    },
    #[error("sync data dir after allocating the process epoch")]
    SyncDataDir {
        #[source]
        source: io::Error,
    },
    #[error("open data_dir {path}")]
    OpenDataDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("validate CURRENT_SCHEMA for datadir {path}")]
    ValidateSchema {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "datadir {path} records rule profile {recorded}, but the node is configured with rule profile {configured}; use a separate new datadir for each rule profile"
    )]
    RuleProfileMismatch {
        path: PathBuf,
        recorded: &'static str,
        configured: &'static str,
    },
    #[error("datadir {path} has an unrecognized {RULE_PROFILE_FILE} marker")]
    RuleProfileUnrecognized { path: PathBuf },
    #[error("read {RULE_PROFILE_FILE} in datadir {path}")]
    ReadRuleProfile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("record {RULE_PROFILE_FILE} in datadir {path}")]
    RecordRuleProfile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainSnapshot {
    pub epoch: u64,
    pub sequence: u64,
    pub tip_hash: Hash256,
    pub tip_height: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HintKind {
    Connected,
    Disconnected,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ChainEventHint {
    pub kind: HintKind,
    pub height: u32,
    pub hash: Hash256,
    pub epoch: u64,
    pub sequence: u64,
}

pub struct ChainEventPublisher {
    epoch: u64,
    sequence: AtomicU64,
    snapshot: RwLock<ChainSnapshot>,
}

#[cfg(test)]
thread_local! {
    static RECORD_PAUSE: std::cell::RefCell<
        Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
    > = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn pause_next_record(entered: std::sync::mpsc::Sender<()>, release: std::sync::mpsc::Receiver<()>) {
    RECORD_PAUSE.with(|cell| {
        *cell.borrow_mut() = Some((entered, release));
    });
}

impl ChainEventPublisher {
    pub fn new(initial: ChainSnapshot) -> Self {
        Self {
            epoch: initial.epoch,
            sequence: AtomicU64::new(initial.sequence),
            snapshot: RwLock::new(initial),
        }
    }

    #[must_use]
    pub fn detached(epoch: u64) -> Self {
        Self::new(ChainSnapshot {
            epoch,
            sequence: 0,
            tip_hash: Hash256::from_le_bytes(&[0; 32]),
            tip_height: 0,
        })
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    #[must_use]
    pub fn snapshot(&self) -> ChainSnapshot {
        *self.snapshot.read()
    }

    pub fn record(&self, kind: HintKind, height: u32, hash: Hash256) -> ChainEventHint {
        let mut snapshot = self.snapshot.write();
        #[cfg(test)]
        if let Some((entered, release)) = RECORD_PAUSE.with(|cell| cell.take()) {
            let _ = entered.send(());
            let _ = release.recv();
        }
        let sequence = self.sequence.fetch_add(1, Ordering::SeqCst) + 1;
        *snapshot = ChainSnapshot {
            epoch: self.epoch,
            sequence,
            tip_hash: hash,
            tip_height: height,
        };
        ChainEventHint {
            kind,
            height,
            hash,
            epoch: self.epoch,
            sequence,
        }
    }
}

fn load_process_epoch(dir: &cap_std::fs::Dir) -> Result<u64, DataDirError> {
    let bytes = match bitcoin_rs_storage::checkpoint::fs::read_file(
        dir,
        PROCESS_EPOCH_FILE,
        PROCESS_EPOCH_MAX_BYTES,
    ) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(source) => return Err(DataDirError::ReadProcessEpoch { source }),
    };
    let text = core::str::from_utf8(&bytes)
        .map_err(|source| DataDirError::ProcessEpochNotUtf8 { source })?;
    text.trim()
        .parse::<u64>()
        .map_err(|source| DataDirError::ProcessEpochCorrupt { source })
}

pub fn allocate_process_epoch(dir: &cap_std::fs::Dir) -> Result<u64, DataDirError> {
    use cap_fs_ext::FollowSymlinks;
    use cap_fs_ext::OpenOptionsFollowExt as _;
    use cap_fs_ext::OpenOptionsSyncExt as _;

    let mut lock_options = cap_std::fs::OpenOptions::new();
    lock_options
        .read(true)
        .write(true)
        .create(true)
        .follow(FollowSymlinks::No)
        .nonblock(true);
    let lock = {
        let mut retries = 0;
        loop {
            match dir.open_with(PROCESS_EPOCH_LOCK_FILE, &lock_options) {
                Ok(lock) => break lock,
                Err(error) if error.kind() == io::ErrorKind::NotFound && retries < 2 => {
                    retries += 1;
                }
                Err(source) => return Err(DataDirError::OpenLock { source }),
            }
        }
    };
    let lock_metadata = lock
        .metadata()
        .map_err(|source| DataDirError::InspectLock { source })?;
    if !lock_metadata.is_file() {
        return Err(DataDirError::LockNotRegularFile);
    }
    let lock = lock.into_std();
    lock.lock()
        .map_err(|source| DataDirError::LockFile { source })?;

    let epoch = load_process_epoch(dir)?
        .checked_add(1)
        .ok_or(DataDirError::EpochExhausted)?;
    let bytes = format!("{epoch}\n").into_bytes();
    match dir.remove_file(PROCESS_EPOCH_TEMP) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => return Err(DataDirError::RemoveStaleTemp { source }),
    }

    let allocation = (|| -> Result<(), DataDirError> {
        let mut file = bitcoin_rs_storage::checkpoint::fs::create_file(dir, PROCESS_EPOCH_TEMP)
            .map_err(|source| DataDirError::CreateTemp { source })?;
        file.write_all(&bytes)
            .map_err(|source| DataDirError::WriteTemp { source })?;
        file.sync_all()
            .map_err(|source| DataDirError::SyncTemp { source })?;
        drop(file);
        dir.rename(PROCESS_EPOCH_TEMP, dir, PROCESS_EPOCH_FILE)
            .map_err(|source| DataDirError::PublishEpoch { source })?;
        bitcoin_rs_storage::checkpoint::fs::sync_dir(dir)
            .map_err(|source| DataDirError::SyncDataDir { source })
    })();
    if allocation.is_err() {
        let _stale_temp_reclaimed_by_the_next_allocation = dir.remove_file(PROCESS_EPOCH_TEMP);
    }
    allocation?;

    drop(lock);
    Ok(epoch)
}

/// The caller must hold the exclusive data directory lock for `path` during this call.
pub fn initialize_data_dir(
    path: &std::path::Path,
    rule_profile: RuleProfile,
) -> Result<u64, DataDirError> {
    let dir = bitcoin_rs_storage::checkpoint::fs::open_data_dir(path).map_err(|source| {
        DataDirError::OpenDataDir {
            path: path.to_path_buf(),
            source,
        }
    })?;
    let validate_schema = |source| DataDirError::ValidateSchema {
        path: path.to_path_buf(),
        source,
    };
    let fresh = !dir
        .try_exists(bitcoin_rs_storage::checkpoint::fs::CURRENT_SCHEMA_FILE)
        .map_err(validate_schema)?;
    bitcoin_rs_storage::checkpoint::fs::ensure_current_schema(&dir).map_err(validate_schema)?;
    bind_rule_profile(&dir, path, rule_profile, fresh)?;
    allocate_process_epoch(&dir)
}

fn bind_rule_profile(
    dir: &cap_std::fs::Dir,
    path: &std::path::Path,
    configured: RuleProfile,
    fresh: bool,
) -> Result<(), DataDirError> {
    let recorded = match bitcoin_rs_storage::checkpoint::fs::read_file(
        dir,
        RULE_PROFILE_FILE,
        RULE_PROFILE_MAX_BYTES,
    ) {
        Ok(bytes) if bytes == rule_profile_marker(BIP360_P2MR_PROFILE_NAME) => {
            BIP360_P2MR_PROFILE_NAME
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => RuleProfile::BITCOIN.name(),
        Err(source) if source.kind() != io::ErrorKind::InvalidData => {
            return Err(DataDirError::ReadRuleProfile {
                path: path.to_path_buf(),
                source,
            });
        }
        Ok(_) | Err(_) => {
            return Err(DataDirError::RuleProfileUnrecognized {
                path: path.to_path_buf(),
            });
        }
    };
    if recorded == configured.name() {
        return Ok(());
    }
    if fresh && recorded == RuleProfile::BITCOIN.name() {
        return record_rule_profile(dir, configured).map_err(|source| {
            DataDirError::RecordRuleProfile {
                path: path.to_path_buf(),
                source,
            }
        });
    }
    Err(DataDirError::RuleProfileMismatch {
        path: path.to_path_buf(),
        recorded,
        configured: configured.name(),
    })
}

fn rule_profile_marker(name: &str) -> Vec<u8> {
    let mut bytes = name.as_bytes().to_vec();
    bytes.push(b'\n');
    bytes
}

fn record_rule_profile(dir: &cap_std::fs::Dir, profile: RuleProfile) -> io::Result<()> {
    let mut file = bitcoin_rs_storage::checkpoint::fs::create_file(dir, RULE_PROFILE_TEMP)?;
    file.write_all(&rule_profile_marker(profile.name()))?;
    file.sync_all()?;
    drop(file);
    dir.rename(RULE_PROFILE_TEMP, dir, RULE_PROFILE_FILE)?;
    bitcoin_rs_storage::checkpoint::fs::sync_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{TestError, TestResult};

    fn bip360_p2mr() -> TestResult<RuleProfile> {
        RuleProfile::bip360_p2mr(bitcoin_rs_consensus::primitives::Network::Regtest)
            .map_err(|_| TestError::Missing("regtest accepts the bip360-p2mr-pqsig profile"))
    }

    fn assert_mismatch(
        outcome: Result<u64, DataDirError>,
        expected_recorded: RuleProfile,
        expected_configured: RuleProfile,
    ) {
        match outcome {
            Err(DataDirError::RuleProfileMismatch {
                recorded,
                configured,
                ..
            }) => {
                assert_eq!(recorded, expected_recorded.name());
                assert_eq!(configured, expected_configured.name());
            }
            other => panic!("a rule profile mismatch must refuse the datadir, got {other:?}"),
        }
    }

    // RCV-09, RCV-11
    #[test]
    fn an_experiment_datadir_reopens_only_under_the_experiment() -> TestResult {
        let experiment = bip360_p2mr()?;
        let dir = tempfile::tempdir()?;
        initialize_data_dir(dir.path(), experiment)?;
        initialize_data_dir(dir.path(), experiment)?;
        assert_mismatch(
            initialize_data_dir(dir.path(), RuleProfile::BITCOIN),
            experiment,
            RuleProfile::BITCOIN,
        );
        initialize_data_dir(dir.path(), experiment)?;
        Ok(())
    }

    // RCV-09, RCV-11
    #[test]
    fn an_existing_bitcoin_datadir_never_gains_the_experiment() -> TestResult {
        let experiment = bip360_p2mr()?;
        let dir = tempfile::tempdir()?;
        initialize_data_dir(dir.path(), RuleProfile::BITCOIN)?;
        assert_mismatch(
            initialize_data_dir(dir.path(), experiment),
            RuleProfile::BITCOIN,
            experiment,
        );
        assert!(!dir.path().join(RULE_PROFILE_FILE).exists());
        initialize_data_dir(dir.path(), RuleProfile::BITCOIN)?;
        Ok(())
    }

    // RCV-09, RCV-11
    #[test]
    fn an_unrecognized_rule_profile_marker_refuses_every_profile() -> TestResult {
        let experiment = bip360_p2mr()?;
        let p2mr_without_pq_signatures: &[u8] = b"bip360-p2mr\n";
        for marker in [p2mr_without_pq_signatures, b"bip360-p2mr-v2\n"] {
            let dir = tempfile::tempdir()?;
            initialize_data_dir(dir.path(), experiment)?;
            std::fs::write(dir.path().join(RULE_PROFILE_FILE), marker)?;
            for profile in [experiment, RuleProfile::BITCOIN] {
                assert!(
                    matches!(
                        initialize_data_dir(dir.path(), profile),
                        Err(DataDirError::RuleProfileUnrecognized { .. })
                    ),
                    "{} under {profile}",
                    String::from_utf8_lossy(marker).trim_end()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn resumed_snapshot_continues_sequence() {
        let publisher = ChainEventPublisher::new(ChainSnapshot {
            epoch: 7,
            sequence: 41,
            tip_hash: Hash256::from_le_bytes(&[1; 32]),
            tip_height: 10,
        });

        let event = publisher.record(HintKind::Connected, 11, Hash256::from_le_bytes(&[2; 32]));
        assert_eq!(event.epoch, 7);
        assert_eq!(event.sequence, 42);
        assert_eq!(publisher.snapshot().sequence, 42);
    }

    // EVT-01
    #[expect(clippy::expect_used)]
    #[test]
    fn concurrent_records_allocate_sequences_in_write_order() {
        let publisher = ChainEventPublisher::detached(7);
        let hash_a = Hash256::from_le_bytes(&[1; 32]);
        let hash_b = Hash256::from_le_bytes(&[2; 32]);
        let initial = publisher.snapshot();
        assert_eq!(initial.sequence, 0);

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        struct ReleaseOnDrop(Option<std::sync::mpsc::Sender<()>>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }
        std::thread::scope(|scope| {
            let _release_on_panic = ReleaseOnDrop(Some(release_tx.clone()));
            scope.spawn(|| {
                pause_next_record(entered_tx, release_rx);
                let _ = publisher.record(HintKind::Connected, 10, hash_a);
            });
            entered_rx
                .recv()
                .expect("A must pause inside record holding the publish lock");
            assert!(
                publisher.snapshot.try_read().is_none(),
                "A holds the publish write lock while paused inside record"
            );
            assert_eq!(
                publisher.sequence.load(Ordering::SeqCst),
                0,
                "sequence allocation waits for the lock"
            );
            let second = scope.spawn(|| publisher.record(HintKind::Connected, 11, hash_b).sequence);
            let _ = release_tx.send(());
            let middle = publisher.snapshot();
            assert!(
                middle.sequence == 1 || middle.sequence == 2,
                "an intermediate read must observe a published record"
            );
            if middle.sequence == 1 {
                assert_eq!(middle.tip_hash, hash_a);
                assert_eq!(middle.tip_height, 10);
            } else {
                assert_eq!(middle.tip_hash, hash_b);
                assert_eq!(middle.tip_height, 11);
            }
            let seq_b = second.join().expect("B must publish after A releases");
            assert_eq!(seq_b, 2);
        });
        let final_ = publisher.snapshot();
        assert_eq!(final_.sequence, 2);
        assert_eq!(final_.tip_hash, hash_b);
        assert_eq!(final_.tip_height, 11);
        assert!(final_.sequence > initial.sequence);
    }
}
