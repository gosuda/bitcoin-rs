use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bitcoin_rs_chain::Chainstate;
use bitcoin_rs_consensus::latch::LatchReader;
use bitcoin_rs_consensus::primitives::{Network, unix_time_secs};
use bitcoin_rs_mempool::{MempoolGateway, snapshot};
use bitcoin_rs_wire::context::{ChainAdmissionView, MempoolSnapshotControl};
use parking_lot::{Mutex, MutexGuard};

use crate::state::NodeState;

pub(super) const SAVE_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct MempoolSnapshots {
    active: Mutex<()>,
    shutdown: LatchReader,
    chainstate: Arc<Chainstate>,
    gateway: Arc<MempoolGateway>,
    data_dir: PathBuf,
    network: Network,
    max_bytes: u64,
    import_timeout: Duration,
}

impl MempoolSnapshots {
    pub(super) fn new(state: &NodeState) -> Self {
        let config = state.config();
        Self {
            active: Mutex::new(()),
            shutdown: state.shutdown_reader(),
            chainstate: state.chainstate(),
            gateway: state.mempool_gateway(),
            data_dir: config.data_dir.clone(),
            network: config.network,
            max_bytes: config.mempool_snapshot_max_bytes,
            import_timeout: Duration::from_secs(config.mempool_snapshot_restore_timeout_secs),
        }
    }

    fn stopping(&self, cancellation: &LatchReader) -> bool {
        cancellation.is_triggered()
            || self.shutdown.is_triggered()
            || self.chainstate.is_closed_for_recovery()
    }

    fn begin(&self, cancellation: &LatchReader) -> io::Result<MutexGuard<'_, ()>> {
        let permit = self.active.try_lock().ok_or(io::ErrorKind::WouldBlock)?;
        if self.stopping(cancellation) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(permit)
    }

    pub(super) fn drain(&self, deadline: Instant) -> bool {
        self.active.try_lock_until(deadline).is_some()
    }
}

impl MempoolSnapshotControl for MempoolSnapshots {
    fn save(&self, cancellation: &LatchReader) -> io::Result<()> {
        let _permit = self.begin(cancellation)?;
        snapshot::save_cancellable(
            &self.data_dir,
            &self.gateway,
            snapshot::SaveOptions {
                network: self.network,
                max_bytes: self.max_bytes,
                deadline: Instant::now() + SAVE_TIMEOUT,
                cancelled: &|| self.stopping(cancellation),
            },
        )
    }

    fn import(&self, cancellation: &LatchReader) -> io::Result<Option<snapshot::ImportReport>> {
        let _permit = self.begin(cancellation)?;
        let deadline = Instant::now()
            .checked_add(self.import_timeout)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let chain = ChainAdmissionView::new(
            self.chainstate.utxo_reader(),
            self.chainstate.applied_tip_reader(),
            self.chainstate.block_tree_reader(),
            self.network,
            self.chainstate.rule_profile(),
        );
        snapshot::import(
            &self.data_dir,
            &self.gateway,
            &chain,
            snapshot::ImportOptions {
                network: self.network,
                now: unix_time_secs(),
                max_bytes: self.max_bytes,
                deadline,
                cancelled: &|| self.stopping(cancellation),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NodeConfig;
    use crate::test_support::TestError;
    use bitcoin_rs_consensus::latch::LatchWriter;

    // API-02
    #[test]
    fn cancelling_a_blocked_save_releases_the_permit_without_stopping_the_node()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut config = NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = dir.path().to_owned();
        let state = NodeState::open(config, None)?;
        let snapshots = MempoolSnapshots::new(&state);
        let stop = LatchWriter::new();
        let cancellation = stop.reader();
        let pool = state.mempool();
        let writer = pool.write();
        let (finished, result) = std::sync::mpsc::sync_channel(1);
        let bound = Duration::from_secs(2);
        std::thread::scope(|scope| -> Result<(), TestError> {
            scope.spawn(|| {
                let _ = finished.send(snapshots.save(&cancellation));
            });
            let deadline = Instant::now() + bound;
            while !snapshots.active.is_locked() {
                if Instant::now() >= deadline {
                    return Err(TestError::Timeout("snapshot never started"));
                }
                std::thread::yield_now();
            }
            stop.trigger();
            let outcome = result.recv_timeout(bound);
            drop(writer);
            assert!(matches!(outcome?, Err(error) if error.kind() == io::ErrorKind::Interrupted));
            Ok(())
        })?;
        assert!(!state.shutdown_reader().is_triggered());
        let live = dir.path().join(snapshot::FILE_NAME);
        assert!(!live.exists());
        snapshots.save(&LatchReader::fixture_never())?;
        assert!(live.is_file());
        Ok(())
    }
}
