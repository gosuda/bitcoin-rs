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

    fn stopping(&self) -> bool {
        self.shutdown.is_triggered() || self.chainstate.is_closed_for_recovery()
    }

    fn begin(&self) -> io::Result<MutexGuard<'_, ()>> {
        let permit = self.active.try_lock().ok_or(io::ErrorKind::WouldBlock)?;
        if self.stopping() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(permit)
    }

    pub(super) fn drain(&self, deadline: Instant) -> bool {
        self.active.try_lock_until(deadline).is_some()
    }
}

impl MempoolSnapshotControl for MempoolSnapshots {
    fn save(&self) -> io::Result<()> {
        let _permit = self.begin()?;
        let prepared = snapshot::prepare(
            &self.data_dir,
            &self.gateway,
            self.network,
            self.max_bytes,
            Instant::now() + SAVE_TIMEOUT,
        )?;
        if self.stopping() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        prepared.publish()
    }

    fn import(&self) -> io::Result<Option<snapshot::ImportReport>> {
        let _permit = self.begin()?;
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
                cancelled: &|| self.stopping(),
            },
        )
    }
}
