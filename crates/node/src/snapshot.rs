use std::ffi::OsStr;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin_rs_chain::{ApplyError, Chainstate};
use bitcoin_rs_consensus::latch::LatchReader;
use bitcoin_rs_consensus::primitives::{Hash256, Network, unix_time_secs};
use bitcoin_rs_storage::KvSnapshot;
use bitcoin_rs_storage::checkpoint::fs::{HAS_ATOMIC_NOREPLACE_RENAME, rename_noreplace};
use bitcoin_rs_storage::checkpoint::{create_file, open_data_dir, sync_dir};
use bitcoin_rs_storage::utxo::core_snapshot::{
    CoreV2Base, CoreV2WriteReport, SnapshotError, write_core_v2_snapshot,
};
use bitcoin_rs_storage::utxo::{UtxoError, UtxoReader};
use bitcoin_rs_wire::context::{
    ChainstateInfo, ChainstatesInfo, SnapshotControlError, SnapshotExport,
};
use parking_lot::Mutex;

const EXPORT_BUFFER_BYTES: usize = 64 * 1024;

static EXPORT_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn staged_temp_name(name: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let counter = EXPORT_TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    format!(
        "{name}.{pid}.{nanos:x}-{counter:x}.incomplete",
        pid = std::process::id()
    )
}

pub(crate) struct SnapshotControl {
    chainstate: Arc<Chainstate>,
    stable: bitcoin_rs_chain::chain::StableRead,
    data_dir: PathBuf,
    network: Network,
    export: Mutex<()>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SnapshotExportError {
    #[error("another snapshot export is in progress")]
    ExportInProgress,
    #[error("Snapshot export interrupted")]
    Interrupted,
    #[error("snapshot output path needs a final UTF-8 file name")]
    OutputName,
    #[error("could not prepare snapshot output: {0}")]
    Output(std::io::Error),
    #[error(
        "{0} already exists. If you are sure this is what you want, move it out of the way first"
    )]
    Exists(String),
    #[error("this platform has no atomic no-replace rename, so a snapshot cannot be published")]
    NoAtomicPublish,
    #[error("chain is not accepting a snapshot export: {0}")]
    Admission(#[from] ApplyError),
    #[error("no applied tip to export")]
    NoAppliedTip,
    #[error("the applied tip has no established chain transaction count")]
    ChainTxCountUnknown,
    #[error("could not encode snapshot: {0}")]
    Codec(#[from] SnapshotError),
    #[error("could not read snapshot coins: {0}")]
    Utxo(#[from] UtxoError),
    #[error("could not write snapshot: {0}")]
    Write(std::io::Error),
    #[error("snapshot file holds {actual} bytes but the encoder wrote {expected}")]
    Length { expected: u64, actual: u64 },
    #[error("snapshot was published but its directory entry could not be made durable: {0}")]
    DirectorySync(std::io::Error),
}

impl From<SnapshotExportError> for SnapshotControlError {
    fn from(error: SnapshotExportError) -> Self {
        match error {
            SnapshotExportError::Interrupted
            | SnapshotExportError::Codec(SnapshotError::Interrupted) => Self::Interrupted,
            SnapshotExportError::OutputName
            | SnapshotExportError::Output(_)
            | SnapshotExportError::Exists(_) => Self::File(error.to_string()),
            SnapshotExportError::ExportInProgress
            | SnapshotExportError::NoAtomicPublish
            | SnapshotExportError::Admission(_)
            | SnapshotExportError::NoAppliedTip
            | SnapshotExportError::ChainTxCountUnknown => Self::Unavailable(error.to_string()),
            SnapshotExportError::Codec(_)
            | SnapshotExportError::Utxo(_)
            | SnapshotExportError::Write(_)
            | SnapshotExportError::Length { .. }
            | SnapshotExportError::DirectorySync(_) => Self::Failed(error.to_string()),
        }
    }
}

struct ExportTarget {
    dir: cap_std::fs::Dir,
    name: String,
    temp: String,
    path: PathBuf,
}

struct StagedFile<'a> {
    dir: &'a cap_std::fs::Dir,
    name: String,
    published: bool,
}

impl<'a> StagedFile<'a> {
    fn create(
        dir: &'a cap_std::fs::Dir,
        name: String,
    ) -> std::io::Result<(Self, cap_std::fs::File)> {
        let file = create_file(dir, &name)?;
        Ok((
            Self {
                dir,
                name,
                published: false,
            },
            file,
        ))
    }

    fn published(mut self) {
        self.published = true;
    }
}

impl Drop for StagedFile<'_> {
    fn drop(&mut self) {
        if !self.published
            && let Err(error) = self.dir.remove_file(&self.name)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(file = &self.name, %error, "could not remove unpublished snapshot export");
        }
    }
}

struct Encoded {
    report: CoreV2WriteReport,
    base_hash: Hash256,
    base_height: u32,
    nchaintx: u64,
}

struct PinnedView<'a> {
    coins: Box<dyn KvSnapshot + 'a>,
    base: CoreV2Base,
    nchaintx: u64,
}

impl SnapshotControl {
    pub(crate) fn new(
        chainstate: Arc<Chainstate>,
        stable: bitcoin_rs_chain::chain::StableRead,
        data_dir: PathBuf,
        network: Network,
    ) -> Self {
        Self {
            chainstate,
            stable,
            data_dir,
            network,
            export: Mutex::new(()),
        }
    }

    pub(crate) fn chainstates(&self) -> ChainstatesInfo {
        let applied = self.chainstate.applied_tip_snapshot();
        let progress = self.chainstate.chain_progress_reader().progress_at(
            applied.as_deref(),
            self.network,
            unix_time_secs(),
        );
        ChainstatesInfo {
            headers: progress.headers,
            chainstates: vec![ChainstateInfo {
                blocks: applied.as_ref().map_or(0, |tip| tip.height),
                bestblockhash: applied
                    .as_ref()
                    .map_or_else(|| self.network.genesis_block_hash(), |tip| tip.hash)
                    .to_string_be(),
                verificationprogress: applied
                    .as_ref()
                    .and_then(|tip| tip.chain_tx_count.get())
                    .map(|_| progress.verification_progress),
                validated: true,
            }],
        }
    }

    pub(crate) fn export(
        &self,
        output: &Path,
        cancellation: &LatchReader,
    ) -> Result<SnapshotExport, SnapshotExportError> {
        let shutdown = self.chainstate.shutdown_reader();
        self.export_until(output, &|| {
            cancellation.is_triggered() || shutdown.is_triggered()
        })
    }

    fn export_until(
        &self,
        output: &Path,
        stop: &dyn Fn() -> bool,
    ) -> Result<SnapshotExport, SnapshotExportError> {
        if !HAS_ATOMIC_NOREPLACE_RENAME {
            return Err(SnapshotExportError::NoAtomicPublish);
        }
        let _permit = self
            .export
            .try_lock()
            .ok_or(SnapshotExportError::ExportInProgress)?;
        let mut target = self.resolve_output(output)?;
        if stop() {
            return Err(SnapshotExportError::Interrupted);
        }
        let (staged, file) = {
            let mut attempts = 0_u32;
            let mut temp = target.temp.clone();
            loop {
                match StagedFile::create(&target.dir, temp.clone()) {
                    Ok(staged) => break staged,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::AlreadyExists && attempts < 32 =>
                    {
                        attempts += 1;
                        temp = staged_temp_name(&target.name);
                    }
                    Err(error) => return Err(SnapshotExportError::Output(error)),
                }
            }
        };
        target.temp = staged.name.clone();
        let mut sink = BufWriter::with_capacity(EXPORT_BUFFER_BYTES, file);
        let encoded = self.encode_at_applied_tip(&mut sink, stop)?;
        sink.flush().map_err(SnapshotExportError::Write)?;
        let file = sink
            .into_inner()
            .map_err(|error| SnapshotExportError::Write(error.into_error()))?;
        file.sync_all().map_err(SnapshotExportError::Write)?;
        let actual = file.metadata().map_err(SnapshotExportError::Write)?.len();
        if actual != encoded.report.bytes {
            return Err(SnapshotExportError::Length {
                expected: encoded.report.bytes,
                actual,
            });
        }
        drop(file);
        if stop() {
            return Err(SnapshotExportError::Interrupted);
        }
        match rename_noreplace(&target.dir, &target.temp, &target.name) {
            Ok(()) => staged.published(),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(SnapshotExportError::Exists(
                    target.path.to_string_lossy().into_owned(),
                ));
            }
            Err(error) => return Err(SnapshotExportError::Write(error)),
        }
        sync_dir(&target.dir).map_err(SnapshotExportError::DirectorySync)?;
        Ok(SnapshotExport {
            coins_written: encoded.report.coins,
            base_hash: encoded.base_hash.to_string_be(),
            base_height: encoded.base_height,
            path: target.path.to_string_lossy().into_owned(),
            txoutset_hash: encoded.report.txoutset_hash.to_string_be(),
            nchaintx: encoded.nchaintx,
        })
    }

    fn resolve_output(&self, output: &Path) -> Result<ExportTarget, SnapshotExportError> {
        let joined = if output.is_absolute() {
            output.to_path_buf()
        } else {
            self.data_dir.join(output)
        };
        let name = joined
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or(SnapshotExportError::OutputName)?
            .to_owned();
        let parent = joined
            .parent()
            .ok_or(SnapshotExportError::OutputName)?
            .canonicalize()
            .map_err(SnapshotExportError::Output)?;
        let dir = open_data_dir(&parent).map_err(SnapshotExportError::Output)?;
        let path = parent.join(&name);
        match dir.symlink_metadata(&name) {
            Ok(_) => {
                return Err(SnapshotExportError::Exists(
                    path.to_string_lossy().into_owned(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(SnapshotExportError::Output(error)),
        }
        Ok(ExportTarget {
            temp: staged_temp_name(&name),
            dir,
            name,
            path,
        })
    }

    fn encode_at_applied_tip<W: Write>(
        &self,
        sink: &mut W,
        stop: &dyn Fn() -> bool,
    ) -> Result<Encoded, SnapshotExportError> {
        let utxo = self.chainstate.utxo_reader();
        let transition = self.stable.lock();
        let permitted = quanta::Instant::now();
        let pinned = self.pin_applied_view(&utxo);
        drop(transition);
        let held_us = permitted.elapsed().as_micros();
        match &pinned {
            Ok(view) => tracing::info!(
                held_us,
                coins = view.base.coins_count,
                base_height = view.base.base_height,
                "snapshot export released the chain transition"
            ),
            Err(error) => tracing::warn!(
                held_us,
                %error,
                "snapshot export released the chain transition without a snapshot"
            ),
        }
        let pinned = pinned?;
        let report = write_core_v2_snapshot(pinned.coins.as_ref(), &pinned.base, sink, stop)?;
        Ok(Encoded {
            report,
            base_hash: pinned.base.base_hash,
            base_height: pinned.base.base_height,
            nchaintx: pinned.nchaintx,
        })
    }

    fn pin_applied_view<'a>(
        &self,
        utxo: &'a UtxoReader,
    ) -> Result<PinnedView<'a>, SnapshotExportError> {
        if self.chainstate.is_closed_for_recovery() {
            return Err(ApplyError::Shutdown.into());
        }
        let snapshot = self.chainstate.snapshot();
        let tip = snapshot.applied.ok_or(SnapshotExportError::NoAppliedTip)?;
        let nchaintx = snapshot
            .chain_tx_count
            .get()
            .ok_or(SnapshotExportError::ChainTxCountUnknown)?;
        let coins = utxo.scan_coin_snapshot().map_err(UtxoError::from)?;
        Ok(PinnedView {
            coins,
            base: CoreV2Base {
                network: self.network,
                base_hash: tip.hash,
                base_height: tip.height,
                coins_count: self.chainstate.coin_stats_handle().snapshot().utxo_count,
            },
            nchaintx,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestError;

    use bitcoin_rs_consensus::primitives::{Block, BlockImage, deserialize};

    impl From<SnapshotExportError> for TestError {
        fn from(error: SnapshotExportError) -> Self {
            Self::SnapshotExport(error.into())
        }
    }

    fn applied_fixture(dir: &Path) -> Result<crate::state::NodeState, TestError> {
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = dir.join("node");
        config.p2p.listen.clear();
        let state = crate::state::NodeState::open(config, None)?;
        state.apply_block(&BlockImage::from_local(Network::Regtest.genesis_block()))?;
        let blocks: Vec<String> = sonic_rs::from_str(include_str!(
            "../../../testdata/storage/fixtures/core-v2/blocks200.json"
        ))?;
        for hex in blocks {
            let block: bitcoin::Block = bitcoin::consensus::encode::deserialize_hex(&hex)?;
            let block: Block = deserialize(&bitcoin::consensus::serialize(&block))?;
            state.apply_block(&BlockImage::from_local(block))?;
        }
        Ok(state)
    }

    // API-33
    #[test]
    fn reports_canonical_tip_when_apply_admission_is_closed() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let state = applied_fixture(dir.path())?;
        let chain = state.chainstate();
        chain.fail_closed_for_recovery();
        assert!(matches!(
            chain.prune_at_applied_tip(|_| ()),
            Err(ApplyError::Shutdown)
        ));
        assert!(matches!(
            state
                .snapshots
                .export_until(&dir.path().join("closed.dat"), &|| false),
            Err(SnapshotExportError::Admission(ApplyError::Shutdown))
        ));

        let report = state.snapshots.chainstates();
        assert_eq!(report.headers, 200);
        assert_eq!(report.chainstates.len(), 1);
        let tip = &report.chainstates[0];
        assert_eq!(tip.blocks, 200);
        assert_eq!(
            tip.bestblockhash,
            "385901ccbd69dff6bbd00065d01fb8a9e464dede7cfe0372443884f9b1dcf6b9"
        );
        assert!(tip.validated);
        Ok(())
    }

    fn entry_names(dir: &Path) -> Result<Vec<String>, TestError> {
        let mut names = std::fs::read_dir(dir)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>, std::io::Error>>()?;
        names.sort();
        Ok(names)
    }

    #[test]
    fn export_reproduces_the_core_snapshot_and_never_replaces_an_entry() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let state = applied_fixture(dir.path())?;
        let core_bytes = include_bytes!("../../../testdata/storage/fixtures/core-v2/core200.dat");
        let never = LatchReader::fixture_never();
        let out = dir.path().join("out");
        std::fs::create_dir(&out)?;
        let output = out.join("export.dat");

        let exported = state.snapshots.export(&output, &never)?;
        assert_eq!(std::fs::read(&output)?, core_bytes);
        assert_eq!(exported.coins_written, 200);
        assert_eq!(exported.base_height, 200);
        assert_eq!(
            exported.base_hash,
            "385901ccbd69dff6bbd00065d01fb8a9e464dede7cfe0372443884f9b1dcf6b9"
        );
        assert_eq!(
            exported.txoutset_hash,
            "17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a"
        );
        assert_eq!(exported.nchaintx, 201);
        assert_eq!(
            exported.path,
            output.canonicalize()?.to_string_lossy().into_owned()
        );
        assert_eq!(entry_names(&out)?, ["export.dat"]);

        assert!(matches!(
            state.snapshots.export(&output, &never),
            Err(SnapshotExportError::Exists(_))
        ));
        let operator = out.join("operator.dat");
        std::fs::write(&operator, b"operator")?;
        assert!(matches!(
            state.snapshots.export(&operator, &never),
            Err(SnapshotExportError::Exists(_))
        ));
        assert_eq!(std::fs::read(&operator)?, b"operator");
        assert_eq!(std::fs::read(&output)?, core_bytes);
        assert_eq!(entry_names(&out)?, ["export.dat", "operator.dat"]);

        let relative = state.snapshots.export(Path::new("relative.dat"), &never)?;
        assert_eq!(
            std::fs::read(dir.path().join("node/relative.dat"))?,
            core_bytes
        );
        assert_eq!(
            relative.path,
            dir.path()
                .join("node/relative.dat")
                .canonicalize()?
                .to_string_lossy()
        );
        Ok(())
    }

    // API-33, RCV-19
    #[test]
    fn export_never_publishes_a_snapshot_with_a_mismatched_coin_count() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let state = applied_fixture(dir.path())?;
        let out = dir.path().join("out");
        std::fs::create_dir(&out)?;
        let output = out.join("counts.dat");
        let listener = state.chainstate().coin_stats_handle();
        let mut stats = listener.snapshot();
        for count in [199, 201] {
            stats.utxo_count = count;
            listener.reset(stats.clone());
            assert!(matches!(
                state.snapshots.export_until(&output, &|| false),
                Err(SnapshotExportError::Codec(
                    SnapshotError::DeclaredCoinCountMismatch { declared, actual: 200 }
                )) if declared == count
            ));
            assert_eq!(entry_names(&out)?, Vec::<String>::new());
        }
        Ok(())
    }

    // API-33, SYNC-03, SYNC-05
    #[test]
    fn export_keeps_the_captured_coins_and_tip_during_a_commit() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let state = applied_fixture(dir.path())?;
        let chain = state.chainstate();
        let base = chain
            .applied_tip_snapshot()
            .ok_or(TestError::Missing("applied tip"))?;
        let base_time = chain
            .block_tree_reader()
            .read()
            .node(base.tip_id)
            .map_err(|_| TestError::Missing("applied tip header"))?
            .header
            .time;
        let block = bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at_time(
            base.hash.into(),
            base_time + 1,
            base.height + 1,
        )?;
        let next_hash = Hash256::from(block.block_hash());
        let next = BlockImage::from_local(block);
        let commit = std::cell::OnceCell::new();
        let mut output = Vec::new();
        let encoded = state.snapshots.encode_at_applied_tip(&mut output, &|| {
            commit
                .get_or_init(|| {
                    if state.stable_read().try_lock().is_none() {
                        return Err(TestError::ExpectationFailed("encoder held the transition"));
                    }
                    std::thread::scope(|scope| scope.spawn(|| state.apply_block(&next)).join())
                        .map_err(|_| TestError::ThreadPanicked)?
                        .map_err(TestError::from)
                })
                .is_err()
        });
        let advanced = commit.into_inner().ok_or(TestError::Missing("commit"))??;
        assert_eq!((advanced.height, advanced.hash), (201, next_hash));
        assert_eq!(chain.coin_stats_handle().snapshot().utxo_count, 201);
        let encoded = encoded?;
        assert_eq!(
            output,
            include_bytes!("../../../testdata/storage/fixtures/core-v2/core200.dat").as_slice()
        );
        assert_eq!((encoded.base_height, encoded.base_hash), (200, base.hash));
        assert_eq!(encoded.nchaintx, 201);
        assert_eq!(encoded.report.coins, 200);
        assert_eq!(
            encoded.report.txoutset_hash.to_string_be(),
            "17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a"
        );
        Ok(())
    }

    // API-33
    #[test]
    fn interrupted_export_publishes_nothing_and_removes_its_staged_file() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let state = applied_fixture(dir.path())?;
        let out = dir.path().join("out");
        std::fs::create_dir(&out)?;
        let output = out.join("interrupted.dat");

        let cancelled = {
            let trigger = bitcoin_rs_consensus::latch::LatchWriter::new();
            trigger.trigger();
            trigger.reader()
        };
        assert!(matches!(
            state.snapshots.export(&output, &cancelled),
            Err(SnapshotExportError::Interrupted)
        ));
        assert_eq!(entry_names(&out)?, Vec::<String>::new());

        let polls = std::cell::Cell::new(0_u32);
        let stop = || {
            polls.set(polls.get() + 1);
            if polls.get() == 1 {
                return false;
            }
            assert!(matches!(
                state
                    .snapshots
                    .export_until(&out.join("overlap.dat"), &|| false),
                Err(SnapshotExportError::ExportInProgress)
            ));
            true
        };
        let error = state
            .snapshots
            .export_until(&output, &stop)
            .err()
            .ok_or(TestError::UnexpectedSuccess("interrupted export succeeded"))?;
        assert!(matches!(
            error,
            SnapshotExportError::Codec(SnapshotError::Interrupted)
        ));
        assert!(matches!(
            SnapshotControlError::from(error),
            SnapshotControlError::Interrupted
        ));
        assert_eq!(entry_names(&out)?, Vec::<String>::new());
        polls.set(0);
        let expire_before_publish = || {
            polls.set(polls.get() + 1);
            polls.get() > 2
        };
        assert!(matches!(
            state
                .snapshots
                .export_until(&output, &expire_before_publish),
            Err(SnapshotExportError::Interrupted)
        ));
        assert_eq!(entry_names(&out)?, Vec::<String>::new());

        state
            .snapshots
            .export(&output, &LatchReader::fixture_never())?;
        assert_eq!(entry_names(&out)?, ["interrupted.dat"]);

        state.chainstate().request_shutdown();
        assert!(matches!(
            state
                .snapshots
                .export(&out.join("shutdown.dat"), &LatchReader::fixture_never()),
            Err(SnapshotExportError::Interrupted)
        ));
        assert_eq!(entry_names(&out)?, ["interrupted.dat"]);
        Ok(())
    }

    #[test]
    fn stale_same_pid_temp_does_not_block_a_new_export() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let state = applied_fixture(dir.path())?;
        let out = dir.path().join("out");
        std::fs::create_dir(&out)?;
        let stale = out.join(format!("export.dat.{}.incomplete", std::process::id()));
        std::fs::write(&stale, b"stale")?;
        let output = out.join("export.dat");

        let exported = state
            .snapshots
            .export(&output, &LatchReader::fixture_never())?;
        assert_eq!(
            exported.path,
            output.canonicalize()?.to_string_lossy().into_owned()
        );
        assert_eq!(std::fs::read(&stale)?, b"stale");
        assert!(output.is_file());
        let names = entry_names(&out)?;
        assert!(names.contains(&"export.dat".to_string()));
        assert!(
            names.contains(
                &stale
                    .file_name()
                    .ok_or(TestError::Missing("stale file name"))?
                    .to_string_lossy()
                    .into_owned()
            )
        );
        assert_eq!(
            names
                .iter()
                .filter(|name| name.ends_with(".incomplete"))
                .count(),
            1,
            "the new export publishes without leaving its own staged file"
        );
        Ok(())
    }

    #[test]
    fn concurrent_export_is_refused_while_the_permit_is_held() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let state = applied_fixture(dir.path())?;
        let output = dir.path().join("busy.dat");
        {
            let _permit = state.snapshots.export.lock();
            let error = state
                .snapshots
                .export(&output, &LatchReader::fixture_never())
                .err()
                .ok_or(TestError::UnexpectedSuccess("held permit allowed export"))?;
            assert!(matches!(error, SnapshotExportError::ExportInProgress));
            assert!(matches!(
                SnapshotControlError::from(error),
                SnapshotControlError::Unavailable(_)
            ));
        }
        assert!(!output.exists());
        Ok(())
    }
}
