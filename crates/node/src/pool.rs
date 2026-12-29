use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(feature = "pool-sv2")]
use bitcoin_rs_consensus::primitives::hex::hex_nibble;
use bitcoin_rs_storage::KvStore;
use bitcoin_rs_wire::mining::pool::ledger as pool_ledger;
use bitcoin_rs_wire::mining::pool::stratum::sv1::{
    AccountResolver, AuthDenied, ConnectionLimiter, DifficultyPolicy, Password, Server,
    ServerConfig, ServerDeps,
};
#[cfg(feature = "pool-sv2")]
use bitcoin_rs_wire::mining::pool::stratum::sv2::AuthorityKeypair;
use bitcoin_rs_wire::mining::pool::{
    ExtranonceLayout, JobBookConfig, PoolCore, RefreshError, WorkerIdentity,
};
use bitcoin_rs_wire::mining::{CoinbaseBudget, MiningControl, MiningControlError};

use crate::run::RunError;

#[cfg(feature = "pool-sv2")]
pub(crate) mod authority;
pub mod ledger;
#[cfg(feature = "pool-sv2")]
mod sv2;

#[cfg(test)]
type WorkerRefresh = Box<dyn Fn(Instant, &bitcoin_rs_wire::mining::pool::Installed) + Send + Sync>;

pub(crate) struct PoolService {
    config: crate::config::PoolConfig,
    accounting: Option<Arc<PoolAccounting>>,
    core: Arc<PoolCore>,
    #[cfg(feature = "pool-sv2")]
    control: Arc<dyn MiningControl>,
    generation: Arc<crate::mining::MiningGenerationSignal>,
    cancel: bitcoin_rs_consensus::latch::LatchWriter,
    worker: Option<JoinHandle<()>>,
    #[cfg(test)]
    worker_refresh: Option<WorkerRefresh>,
    abandoned: Arc<AtomicBool>,
    v1_listener: Option<std::net::TcpListener>,
    v1: Option<Server>,
    #[cfg(feature = "pool-sv2")]
    v2: Option<sv2::Sv2Service>,
}

struct PoolAccounting {
    host: Arc<ledger::LedgerHost>,
    chain: ledger::NodeChainView,
}

#[derive(Debug)]
struct PendingCounts {
    block_records: usize,
    ledger_writes: usize,
}

struct ShutdownFailure {
    first: RunError,
    secondary: Vec<RunError>,
    pending: Option<PendingCounts>,
}

impl ShutdownFailure {
    fn new(first: RunError) -> Self {
        Self {
            first,
            secondary: Vec::new(),
            pending: None,
        }
    }
}

struct SoloWorkers;

impl AccountResolver for SoloWorkers {
    fn resolve(&self, login: &str, _password: &Password) -> Result<WorkerIdentity, AuthDenied> {
        let (account, worker) = login.split_once('.').unwrap_or((login, "default"));
        for label in [account, worker] {
            if label.is_empty()
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            {
                return Err(AuthDenied);
            }
        }
        Ok(WorkerIdentity {
            account: account.to_owned(),
            worker: worker.to_owned(),
        })
    }
}

struct LedgerComposer {
    config: pool_ledger::PoolConfig,
}
impl crate::storage_backend::StoreConsumer for LedgerComposer {
    type Output = (ledger::store::Ledger, u32);
    type Error = RunError;
    fn consume<S: KvStore>(self, store: Arc<S>) -> Result<Self::Output, Self::Error> {
        let store: Arc<dyn KvStore> = store;
        let ledger = match ledger::store::Ledger::create(Arc::clone(&store), self.config.clone()) {
            Ok(ledger) => ledger,
            Err(pool_ledger::LedgerError::PathExists) => {
                ledger::store::Ledger::open(Arc::clone(&store), self.config)?
            }
            Err(error) => return Err(error.into()),
        };
        let epoch = ledger.allocate_run_epoch()?;
        Ok((ledger, epoch))
    }
}

struct ComposedCore {
    book: JobBookConfig,
    outbox_items: usize,
    outbox_bytes: usize,
}

const MAX_RETAINED_JOBS: usize = 64;
const SESSION_SLOTS_PER_CONNECTION: usize = 2;
const MAX_SHARES_PER_JOB: usize = 65_536;
const MAX_OUTBOX_RECORDS: usize = 1024;
const MAX_OUTBOX_BYTES: usize = 8 * 1024 * 1024;

fn composed_core_config(max_connections: u32) -> Result<ComposedCore, RunError> {
    let sessions = usize::try_from(max_connections)?
        .checked_mul(SESSION_SLOTS_PER_CONNECTION)
        .ok_or(RunError::PoolSessionBoundOverflow)?;
    Ok(ComposedCore {
        book: JobBookConfig {
            budget: CoinbaseBudget {
                additional_size: 0,
                additional_sigops: 0,
            },
            extranonce: ExtranonceLayout::new(4, 4),
            coinbase_tag: b"/btcrs/".to_vec(),
            version_mask: bitcoin_rs_wire::mining::pool::BIP320_VERSION_MASK,
            ntime_forward_secs: bitcoin_rs_wire::mining::pool::MAX_NTIME_FORWARD_SECS,
            max_jobs: MAX_RETAINED_JOBS,
            max_sessions: sessions,
            max_shares_per_job: MAX_SHARES_PER_JOB,
        },
        outbox_items: MAX_OUTBOX_RECORDS,
        outbox_bytes: MAX_OUTBOX_BYTES,
    })
}

fn attach_worker(
    generation: &crate::mining::MiningGenerationSignal,
    cancel: &bitcoin_rs_consensus::latch::LatchReader,
) -> bitcoin_rs_consensus::latch::HookGuard {
    let current = Arc::new(std::thread::current());
    generation.attach_pool_worker(&current);
    cancel.on_cancel(move || current.unpark())
}

impl PoolAccounting {
    fn open(
        state: &crate::state::NodeState,
        config: &crate::config::PoolConfig,
    ) -> Result<Self, RunError> {
        std::fs::create_dir_all(&config.datadir)
            .map_err(|source| RunError::PoolDataDirCreate { source })?;
        let guard = crate::state::lock_pool_directory(&config.datadir)?;
        let accounting = config.ledger_config();
        let (ledger, epoch) = crate::storage_backend::open_generic(
            "pool",
            state.config().storage.backend,
            &config.datadir.join("ledger"),
            crate::storage_backend::EngineCache::default(),
            &guard,
            LedgerComposer { config: accounting },
        )?;
        let host = Arc::new(ledger::LedgerHost::new(
            Arc::new(ledger),
            epoch,
            pool_ledger::PayoutPolicy {
                min_payout_sat: config.min_payout_sat,
                max_outputs: usize::try_from(config.max_payout_outputs)?,
            },
        ));
        let chain = ledger::NodeChainView::new(
            state.chainstate(),
            state.stable_read(),
            state.mempool_reader(),
            state.derived_index_query(),
            state.script_index_query(),
        )?;
        Ok(Self { host, chain })
    }
}

impl PoolService {
    pub(crate) fn prepare(
        state: &crate::state::NodeState,
        control: &Arc<dyn MiningControl>,
    ) -> Result<Option<Self>, RunError> {
        let Some(config) = state.config().pool.as_ref() else {
            return Ok(None);
        };
        let composed = composed_core_config(config.max_connections)?;
        let (core, accounting) = if config.solo {
            let core = PoolCore::solo(
                composed.book,
                Arc::clone(control),
                config.reward_script.clone(),
            )?;
            (core, None)
        } else {
            let accounting = Arc::new(PoolAccounting::open(state, config)?);
            let core = PoolCore::new(composed.book, Arc::clone(control), accounting.host.clone())?
                .with_ledger_retry(1, Duration::ZERO)
                .with_outbox(composed.outbox_items, composed.outbox_bytes);
            (core, Some(accounting))
        };
        Ok(Some(Self {
            config: config.clone(),
            accounting,
            core: Arc::new(core),
            #[cfg(feature = "pool-sv2")]
            control: Arc::clone(control),
            generation: state.mining_generation_signal(),
            cancel: bitcoin_rs_consensus::latch::LatchWriter::new(),
            worker: None,
            #[cfg(test)]
            worker_refresh: None,
            abandoned: Arc::new(AtomicBool::new(false)),
            v1_listener: None,
            v1: None,
            #[cfg(feature = "pool-sv2")]
            v2: None,
        }))
    }

    pub(crate) fn handles(&self) -> bitcoin_rs_wire::context::PoolHandles {
        let Some(accounting) = &self.accounting else {
            return bitcoin_rs_wire::context::PoolHandles::default();
        };
        bitcoin_rs_wire::context::PoolHandles {
            operator: Some(accounting.host.clone()),
        }
    }

    fn accounts(&self) -> Arc<dyn AccountResolver> {
        match &self.accounting {
            Some(accounting) => accounting.host.clone(),
            None => Arc::new(SoloWorkers),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_install_worker(&mut self, worker: JoinHandle<()>) {
        self.worker = Some(worker);
    }

    #[cfg(test)]
    pub(crate) fn test_install_v1_listener(&mut self, listener: std::net::TcpListener) {
        self.v1_listener = Some(listener);
    }

    #[cfg(test)]
    pub(crate) fn cancel_reader(&self) -> bitcoin_rs_consensus::latch::LatchReader {
        self.cancel.reader()
    }

    pub(crate) fn start(&mut self) -> Result<(), RunError> {
        let mut refused_by_quarantine = false;
        match self.core.refresh(None, Vec::new()) {
            Ok(_) => {}
            Err(RefreshError::Template(MiningControlError::Quarantined)) => {
                refused_by_quarantine = true;
                log::warn!(
                    "pool listeners start with no job because a consensus quarantine is set"
                );
            }
            Err(source) => return Err(RunError::PoolInitialTemplate { source }),
        }
        let limiter = Arc::new(ConnectionLimiter::new(
            usize::try_from(self.config.max_connections)?,
            usize::try_from(self.config.max_connections_per_ip)?,
        )?);
        if let Some(bind) = self.config.v1_bind {
            let text = &self.config.share_difficulty;
            let difficulty_debug = match DifficultyPolicy::adaptive(text) {
                Ok(policy) => policy,
                Err(error) => {
                    return Err(RunError::PoolDifficulty {
                        difficulty_debug: format!("{error:?}"),
                    });
                }
            };
            let mut config = ServerConfig::new(difficulty_debug);
            config.max_connections = usize::try_from(self.config.max_connections)?;
            config.max_connections_per_ip = usize::try_from(self.config.max_connections_per_ip)?;
            let server_deps = ServerDeps {
                pool: Arc::clone(&self.core),
                accounts: self.accounts(),
                observer: None,
            };
            self.v1 = Some(match self.v1_listener.take() {
                Some(listener) => Server::bind_with_limiter_on_listener(
                    listener,
                    config,
                    server_deps,
                    Arc::clone(&limiter),
                )?,
                None => Server::bind_with_limiter(bind, config, server_deps, Arc::clone(&limiter))?,
            });
        }
        #[cfg(feature = "pool-sv2")]
        if let Some(accounting) = &self.accounting
            && self.config.sv2_bind.is_some()
        {
            self.v2 = Some(sv2::start(
                &self.config,
                Arc::clone(&self.core),
                Arc::clone(&accounting.host),
                Arc::clone(&self.control),
                self.cancel.reader(),
                Arc::clone(&limiter),
            )?);
        }
        let abandoned = Arc::clone(&self.abandoned);
        let core = Arc::clone(&self.core);
        let accounting = self.accounting.clone();
        let generation = Arc::clone(&self.generation);
        let cancel = self.cancel.reader();
        #[cfg(test)]
        let worker_refresh = self.worker_refresh.take();
        self.worker = Some(
            std::thread::Builder::new()
                .name("pool-reconcile".into())
                .spawn(move || {
                    let _guard = attach_worker(&generation, &cancel);
                    while !cancel.is_triggered() && !abandoned.load(Ordering::Acquire) {
                        match core.refresh(None, Vec::new()) {
                            Ok(_refreshed) => {
                                #[cfg(test)]
                                if let Some(observe) = &worker_refresh {
                                    observe(Instant::now(), &_refreshed.installed);
                                }
                                if std::mem::take(&mut refused_by_quarantine) {
                                    log::info!("pool template refresh resumed after the consensus quarantine cleared");
                                }
                            }
                            Err(RefreshError::Template(MiningControlError::Quarantined)) => {
                                if !std::mem::replace(&mut refused_by_quarantine, true) {
                                    log::warn!("pool template refresh refused while a consensus quarantine is set");
                                }
                            }
                            Err(error) => {
                                core.invalidate_active();
                                log::warn!("pool template refresh unavailable: {error}");
                            }
                        }
                        if let Some(accounting) = &accounting
                            && let Err(error) = accounting.host.reconcile(&accounting.chain, &|| abandoned.load(Ordering::Acquire))
                        {
                            tracing::error!(%error, "pool chain reconciliation failed");
                        }
                        if abandoned.load(Ordering::Acquire) {
                            break;
                        }
                        core.drain_outbox_until(&|| abandoned.load(Ordering::Acquire));
                        std::thread::park_timeout(crate::mining::MiningGenerationSignal::POOL_REFRESH_INTERVAL);
                    }
                    if let Some(accounting) = &accounting && !abandoned.load(Ordering::Acquire) {
                        core.drain_outbox_until(&|| abandoned.load(Ordering::Acquire));
                        while !abandoned.load(Ordering::Acquire) && matches!(accounting.host.drain_one_block_record(), Ok(true)) {}
                    }
                })?,
        );
        Ok(())
    }

    pub(crate) fn request_shutdown(&self) {
        self.cancel.trigger();
        if let Some(server) = self.v1.as_ref() {
            server.cancel_writer().trigger();
        }
        #[cfg(feature = "pool-sv2")]
        if let Some(server) = self.v2.as_ref() {
            server.stop();
        }
        if let Some(worker) = self.worker.as_ref() {
            worker.thread().unpark();
        }
    }

    pub(crate) fn abandon(&mut self) {
        self.request_shutdown();
        self.abandoned.store(true, Ordering::Release);
        if let Some(server) = self.v1.as_mut() {
            server.abandon();
        }
        #[cfg(feature = "pool-sv2")]
        if let Some(server) = self.v2.as_mut() {
            server.abandon();
        }
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            drop(worker);
        }
    }

    pub(crate) fn terminate_on_producer_timeout(&mut self) {
        self.abandon();
    }

    pub(crate) fn shutdown(&mut self, deadline: Instant) -> Result<(), RunError> {
        let Some(failure) = self.stop_and_drain(deadline) else {
            return Ok(());
        };
        log::error!(
            "pool shutdown failed: first={:?}, secondary={:?}, pending={:?}",
            failure.first,
            failure.secondary,
            failure.pending
        );
        Err(failure.first)
    }

    fn stop_and_drain(&mut self, deadline: Instant) -> Option<ShutdownFailure> {
        if self.abandoned.load(Ordering::Acquire) {
            return Some(ShutdownFailure::new(RunError::PoolShutdownDeadlineExceeded));
        }
        self.request_shutdown();
        let mut failure: Option<ShutdownFailure> = None;
        let mut note_failure = |error: RunError| match &mut failure {
            Some(report) => report.secondary.push(error),
            None => failure = Some(ShutdownFailure::new(error)),
        };
        if let Some(server) = self.v1.as_mut() {
            match server.shutdown_until(deadline) {
                Ok(report) => {
                    if report.sessions_panicked != 0 {
                        note_failure(RunError::PoolSv1SessionPanicked);
                    }
                    self.v1.take();
                }
                Err(error) => {
                    server.abandon();
                    self.abandoned.store(true, Ordering::Release);
                    note_failure(error.into());
                }
            }
        }
        #[cfg(feature = "pool-sv2")]
        if let Some(server) = self.v2.as_mut() {
            match server.stop_join(deadline) {
                Ok(()) => {
                    self.v2.take();
                }
                Err(error) => {
                    server.abandon();
                    self.abandoned.store(true, Ordering::Release);
                    note_failure(error);
                }
            }
        }
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            while !worker.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if worker.is_finished() {
                if worker.join().is_err() {
                    note_failure(RunError::PoolReconciliationPanicked);
                }
            } else {
                self.abandoned.store(true, Ordering::Release);
                if let Some(server) = self.v1.as_mut() {
                    server.abandon();
                }
                #[cfg(feature = "pool-sv2")]
                if let Some(server) = self.v2.as_mut() {
                    server.abandon();
                }
                drop(worker);
                note_failure(RunError::PoolShutdownDeadlineExceeded);
            }
        }
        if let Some(accounting) = &self.accounting
            && !self.abandoned.load(Ordering::Acquire)
        {
            if Instant::now() < deadline {
                self.core.drain_outbox_until(&|| {
                    self.abandoned.load(Ordering::Acquire) || Instant::now() >= deadline
                });
            }
            while Instant::now() < deadline {
                match accounting.host.drain_one_block_record() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error) => {
                        note_failure(error.into());
                        break;
                    }
                }
            }
            let pending = PendingCounts {
                block_records: accounting.host.pending_block_records(),
                ledger_writes: self.core.pending_ledger_writes(),
            };
            if pending.block_records != 0 {
                note_failure(RunError::PoolUnrecordedFoundBlocks);
            }
            if pending.ledger_writes != 0 {
                note_failure(RunError::PoolUnrecordedAccountingWork);
            }
            if let Some(report) = &mut failure {
                report.pending = Some(pending);
            }
        }
        failure
    }
}

impl Drop for PoolService {
    fn drop(&mut self) {
        if self.abandoned.load(Ordering::Acquire) {
            let _ = self.v1.as_mut().map(|server| server.abandon());
            #[cfg(feature = "pool-sv2")]
            let _ = self.v2.as_mut().map(|server| server.abandon());
            let _ = self.worker.take().map(|worker| {
                worker.thread().unpark();
            });
            return;
        }
        let _ = self.shutdown(Instant::now() + Duration::from_secs(10));
        if let Some(server) = self.v1.as_mut() {
            server.abandon();
        }
        #[cfg(feature = "pool-sv2")]
        if let Some(server) = self.v2.as_mut() {
            server.abandon();
        }
        let _ = self.worker.take().map(|worker| {
            worker.thread().unpark();
        });
    }
}

#[cfg(test)]
mod tests {
    use std::{path::Path, sync::Arc};

    use bitcoin_rs_consensus::primitives::{Block, BlockHash, Hash256, Header, Txid};
    use bitcoin_rs_storage::{
        BufferedWriteBatch, ColumnFamily, KvIter, KvSnapshot, KvStore, PersistFault, PrefixScan,
        PrefixScanLimit, StorageError, WriteCondition,
    };
    use bitcoin_rs_wire::context::PoolOperator;
    use bitcoin_rs_wire::mining::pool::ledger as pool_ledger;
    use bitcoin_rs_wire::mining::pool::ledger::{
        Balance, MinerId, PayoutPolicy, PoolConfig, RoundState, ShareCredit, ShareReceipt,
    };
    use bitcoin_rs_wire::mining::pool::stratum::sv1::{AccountResolver, Password};
    use bitcoin_rs_wire::mining::pool::{
        AcceptedShare, BlockReceipt, FoundBlock, JobId, LedgerUnavailable, RecordOutcome,
        SessionId, ShareClass, ShareLedger, ShareTarget, WorkerIdentity,
    };
    use bitcoin_rs_wire::mining::{BlockValidationResult, MiningControlError};

    use super::ledger::{Ledger, LedgerHost};
    use crate::run::RunError;
    use crate::test_support::TestError;

    type OpenStore = fn(&Path) -> Result<Arc<dyn KvStore>, bitcoin_rs_storage::StorageError>;
    type TestResult = Result<(), TestError>;
    const EPOCH: u32 = 17;

    fn config() -> PoolConfig {
        PoolConfig::new(1_000, vec![0x51])
    }

    fn payout_policy() -> PayoutPolicy {
        PayoutPolicy {
            min_payout_sat: 1_000,
            max_outputs: 10,
        }
    }

    fn registered_host(open: OpenStore, path: &Path, epoch: u32) -> Result<LedgerHost, TestError> {
        let ledger = Arc::new(Ledger::create(open(path)?, config())?);
        ledger.set_payout_script(MinerId(42), &[0x51])?;
        Ok(LedgerHost::new(ledger, epoch, payout_policy()))
    }

    fn worker() -> WorkerIdentity {
        WorkerIdentity {
            account: "42".to_owned(),
            worker: "rig".to_owned(),
        }
    }

    fn share() -> Result<AcceptedShare, TestError> {
        let header = Header {
            version: 4,
            nonce: 0x1234_5678,
            time: 1_700_000_000,
            ..Header::default()
        };
        let target = ShareTarget::from_le_bytes([0xff; 32])?;
        Ok(AcceptedShare {
            session: SessionId::new(9),
            job: JobId::new(0x0102_0304),
            hash: header.compute_hash(),
            header,
            height: 101,
            previous_block_hash: BlockHash::from(Hash256::from_le_bytes(&[3; 32])),
            extranonce: vec![0, 1, 0x80, 0xff, 7],
            target,
            work: target.work(),
            class: ShareClass::Share,
        })
    }

    fn expected_credit(share: &AcceptedShare, epoch: u32) -> ShareCredit {
        ShareCredit {
            header_hash: Hash256::from(share.hash).to_le_bytes(),
            job: (u64::from(epoch) << 32) | u64::from(share.job.get()),
            account: MinerId(42),
            extranonce: share.extranonce.clone(),
            nonce: share.header.nonce,
            version: share.header.version,
            ntime: share.header.time,
            work: 1,
        }
    }

    fn found_block() -> Result<FoundBlock, TestError> {
        let mut share = share()?;
        share.class = ShareClass::Block;
        Ok(FoundBlock {
            block: Block {
                header: share.header,
                txs: Vec::new(),
            },
            raw: Vec::new(),
            coinbase_txid: Txid::from(Hash256::from_le_bytes(&[5; 32])),
            coinbase_value: 5_000_000_000,
            share,
        })
    }

    fn registered_account_gating(open: OpenStore) -> TestResult {
        let directory = tempfile::tempdir()?;
        let host = registered_host(open, directory.path(), EPOCH)?;
        let password = Password::new("not-an-account-registration-secret");
        for login in ["43", "43.rig", "address.rig", "", "42."] {
            assert!(host.resolve(login, &password).is_err(), "{login:?}");
        }
        assert_eq!(
            host.resolve("42.rig", &password)
                .unwrap_or_else(|_| panic!("registered login 42.rig refused")),
            worker()
        );
        assert_eq!(
            host.resolve("42", &password)
                .unwrap_or_else(|_| panic!("registered bare login refused"))
                .worker,
            "default"
        );
        let unregistered = WorkerIdentity {
            account: "43".to_owned(),
            worker: "rig".to_owned(),
        };
        assert!(host.record_share(&unregistered, &share()?).is_err());
        assert_eq!(host.ledger().share_count()?, 0);
        host.ledger().set_payout_script(MinerId(43), vec![0x51])?;
        assert!(host.resolve("43.rig", &password).is_ok());
        Ok(())
    }

    fn exact_share_survives_reopen(open: OpenStore) -> TestResult {
        let directory = tempfile::tempdir()?;
        let share = share()?;
        {
            let host = registered_host(open, directory.path(), EPOCH)?;
            assert_eq!(
                host.record_share(&worker(), &share)
                    .unwrap_or_else(|_| panic!("first share record unavailable")),
                RecordOutcome::Recorded
            );
            assert_eq!(
                host.record_share(&worker(), &share)
                    .unwrap_or_else(|_| panic!("replay share record unavailable")),
                RecordOutcome::AlreadyRecorded
            );
        }
        let ledger = Ledger::open(open(directory.path())?, config())?;
        let credit = expected_credit(&share, EPOCH);
        assert_eq!(ledger.share_count()?, 1);
        assert_eq!(ledger.current_window()?, vec![(MinerId(42), 1)]);
        let (seq, work) = ledger
            .share_by_hash(&credit.header_hash)?
            .ok_or(TestError::Missing("recorded share after reopen"))?;
        assert_eq!(work, credit.work);
        assert_eq!(
            ledger.record_share(&credit)?,
            ShareReceipt::Duplicate { seq }
        );
        assert_eq!(ledger.payout_script(MinerId(42))?, Some(vec![0x51]));
        Ok(())
    }

    fn restart_epoch_separates_reused_wire_job(open: OpenStore) -> TestResult {
        let directory = tempfile::tempdir()?;
        let first = share()?;
        let first_epoch;
        {
            let ledger = Arc::new(Ledger::create(open(directory.path())?, config())?);
            ledger.set_payout_script(MinerId(42), &[0x51])?;
            first_epoch = ledger.allocate_run_epoch()?;
            let host = LedgerHost::new(ledger, first_epoch, payout_policy());
            host.record_share(&worker(), &first)?;
        }
        let ledger = Arc::new(Ledger::open(open(directory.path())?, config())?);
        let second_epoch = ledger.allocate_run_epoch()?;
        assert!(second_epoch > first_epoch);
        let host = LedgerHost::new(Arc::clone(&ledger), second_epoch, payout_policy());
        let mut second = first.clone();
        second.header.time += 1;
        second.hash = second.header.compute_hash();
        assert_eq!(
            host.record_share(&worker(), &second)
                .unwrap_or_else(|_| panic!("second-epoch share record unavailable")),
            RecordOutcome::Recorded
        );
        assert_eq!(ledger.share_count()?, 2);
        assert_eq!(ledger.current_window()?, vec![(MinerId(42), 2)]);
        for (share, epoch) in [(&first, first_epoch), (&second, second_epoch)] {
            assert!(matches!(
                ledger.record_share(&expected_credit(share, epoch))?,
                ShareReceipt::Duplicate { .. }
            ));
        }
        Ok(())
    }

    fn failed_block_receipt_stays_pending(open: OpenStore) -> TestResult {
        let directory = tempfile::tempdir()?;
        let found = found_block()?;
        {
            let host = registered_host(open, directory.path(), EPOCH)?;
            let receipt = Err(MiningControlError::Rejected("invalid candidate".into()));
            host.record_block(&worker(), &found, &receipt)?;
            assert_eq!(host.ledger().share_count()?, 1);
        }
        let ledger = Ledger::open(open(directory.path())?, config())?;
        let hash = Hash256::from(found.share.hash).to_le_bytes();
        assert_eq!(
            ledger
                .round_for_block(&hash)?
                .ok_or(TestError::Missing("failed submission round"))?
                .state,
            RoundState::Pending
        );
        assert!(ledger.share_by_hash(&hash)?.is_some());
        assert_eq!(ledger.balance(MinerId(42))?, Balance::default());
        Ok(())
    }

    fn rejected_block_receipt_stays_pending(open: OpenStore) -> TestResult {
        let directory = tempfile::tempdir()?;
        let found = found_block()?;
        {
            let host = registered_host(open, directory.path(), EPOCH)?;
            let receipt = BlockReceipt {
                hash: found.share.hash,
                height: found.share.height,
                previous_block_hash: found.share.previous_block_hash,
                coinbase_txid: found.coinbase_txid,
                coinbase_value: found.coinbase_value,
                session: found.share.session,
                job: found.share.job,
                result: BlockValidationResult::DuplicateInvalid,
            };
            host.record_block(&worker(), &found, &Ok(receipt))
                .map_err(|_| TestError::ExpectationFailed("block record available"))?;
        }
        let ledger = Ledger::open(open(directory.path())?, config())?;
        let credit = expected_credit(&found.share, EPOCH);
        assert_eq!(
            ledger
                .round_for_block(&credit.header_hash)?
                .ok_or(TestError::Missing("rejected receipt round"))?
                .state,
            RoundState::Pending
        );
        assert_eq!(ledger.balance(MinerId(42))?, Balance::default());
        assert_eq!(ledger.share_count()?, 1);
        assert!(matches!(
            ledger.record_share(&credit)?,
            ShareReceipt::Duplicate { .. }
        ));
        Ok(())
    }

    fn sv2_permanent_share_conflict_is_rejected(open: OpenStore) -> TestResult {
        let directory = tempfile::tempdir()?;
        let host = registered_host(open, directory.path(), EPOCH)?;
        let account = MinerId(42);
        let first = share()?;
        assert_eq!(
            host.record_accepted_share(account, &first)
                .unwrap_or_else(|_| panic!("first SV2 share record unavailable")),
            RecordOutcome::Recorded
        );
        let mut same_hash = first.clone();
        same_hash.header.nonce = same_hash.header.nonce.wrapping_add(1);
        assert_eq!(
            host.record_accepted_share(account, &same_hash)
                .unwrap_or_else(|error| panic!(
                    "share conflict surfaced as unavailable: {error:?}"
                )),
            RecordOutcome::Rejected
        );
        let mut same_identity = first;
        same_identity.hash = BlockHash::from(Hash256::from_le_bytes(&[9; 32]));
        assert_eq!(
            host.record_accepted_share(account, &same_identity)
                .unwrap_or_else(|error| panic!(
                    "identity conflict surfaced as unavailable: {error:?}"
                )),
            RecordOutcome::Rejected
        );
        assert_eq!(host.ledger().share_count()?, 1);
        Ok(())
    }

    fn sv2_non_conflict_ledger_error_is_unavailable(open: OpenStore) -> TestResult {
        let directory = tempfile::tempdir()?;
        let host = registered_host(open, directory.path(), EPOCH)?;
        let mut bad = share()?;
        bad.extranonce = vec![0u8; pool_ledger::MAX_EXTRANONCE_LEN + 1];
        assert!(
            matches!(
                host.record_accepted_share(MinerId(42), &bad),
                Err(LedgerUnavailable)
            ),
            "non-conflict ledger refusal must stay unavailable"
        );
        assert_eq!(host.ledger().share_count()?, 0);
        Ok(())
    }

    fn block_record_reservations_are_bounded_and_released(open: OpenStore) -> TestResult {
        let directory = tempfile::tempdir()?;
        let host = Arc::new(registered_host(open, directory.path(), EPOCH)?);
        let mut permits = Vec::new();
        for _ in 0..8 {
            permits.push(
                host.try_reserve_block_slot()
                    .ok_or(TestError::Missing("slot below capacity"))?,
            );
        }
        assert!(host.try_reserve_block_slot().is_none());
        drop(
            permits
                .pop()
                .ok_or(TestError::Missing("permit below capacity"))?,
        );
        permits.push(
            host.try_reserve_block_slot()
                .ok_or(TestError::Missing("released slot"))?,
        );
        assert!(host.try_reserve_block_slot().is_none());
        drop(permits);
        let permits: Vec<_> = (0..8)
            .map(|_| {
                host.try_reserve_block_slot()
                    .ok_or(TestError::ExpectationFailed(
                        "full release restores capacity",
                    ))
            })
            .collect::<Result<Vec<_>, _>>()?;
        assert!(host.try_reserve_block_slot().is_none());
        drop(permits);
        Ok(())
    }

    fn durable_undetermined_keeps_reservation_until_waiter_removed(open: OpenStore) -> TestResult {
        use super::ledger::{BlockRecordOutcome, DeferredCharge};
        use bitcoin_rs_wire::mining::pool::BlockStatus;

        let directory = tempfile::tempdir()?;
        let host = Arc::new(registered_host(open, directory.path(), EPOCH)?);
        let mut charges = Vec::new();
        for index in 0..8 {
            let mut found = found_block()?;
            let lane = u32::try_from(index)?;
            found.share.header.nonce = found.share.header.nonce.wrapping_add(lane);
            found.share.hash = found.share.header.compute_hash();
            found.block.header = found.share.header;
            let receipt = BlockReceipt {
                hash: found.share.hash,
                height: found.share.height,
                previous_block_hash: found.share.previous_block_hash,
                coinbase_txid: found.coinbase_txid,
                coinbase_value: found.coinbase_value,
                session: found.share.session,
                job: found.share.job,
                result: BlockValidationResult::Inconclusive,
            };
            assert_eq!(
                receipt.status(),
                BlockStatus::Undetermined,
                "test receipt must stay Undetermined"
            );
            let permit = host
                .try_reserve_block_slot()
                .ok_or(TestError::Missing("slot below capacity"))?;
            let (outcome, charge) = permit.record_or_enqueue(MinerId(42), &found, &Ok(receipt));
            assert!(
                matches!(outcome, BlockRecordOutcome::Durable),
                "good block must record durably"
            );
            let charge = charge.ok_or(TestError::Missing("deferred charge"))?;
            assert!(
                matches!(charge, DeferredCharge::Permit(_)),
                "durable waiter must transfer its permit"
            );
            charges.push(charge);
            assert!(
                host.ledger_store()
                    .round_for_block(&Hash256::from(found.share.hash).to_le_bytes())?
                    .is_some(),
                "durable record must exist"
            );
        }
        assert!(
            host.try_reserve_block_slot().is_none(),
            "eight deferred charges must exhaust shared capacity"
        );
        let dropped = charges.pop().ok_or(TestError::Missing("deferred charge"))?;
        drop(dropped);
        assert!(
            host.try_reserve_block_slot().is_some(),
            "dropping one waiter must re-admit capacity"
        );
        drop(charges);
        Ok(())
    }

    // POOL-03
    #[test]
    fn protocol_admissions_share_total_capacity_and_release_it_on_drop() -> TestResult {
        let shared =
            Arc::new(bitcoin_rs_wire::mining::pool::stratum::sv1::ConnectionLimiter::new(1, 1)?);
        let sv1 = Arc::clone(&shared);
        let sv2 = Arc::clone(&shared);
        let first = sv1
            .try_admit("192.0.2.1".parse()?)
            .map_err(|_| TestError::ExpectationFailed("sv1 admits"))?;
        assert!(matches!(
            sv2.try_admit("192.0.2.2".parse()?),
            Err(bitcoin_rs_wire::mining::pool::stratum::sv1::RefusalReason::ConnectionLimit)
        ));
        assert_eq!(shared.active(), 1);
        drop(first);
        let second = sv2
            .try_admit("192.0.2.2".parse()?)
            .map_err(|_| TestError::ExpectationFailed("sv2 admits after release"))?;
        assert_eq!(shared.active(), 1);
        drop(second);
        assert_eq!(shared.active(), 0);
        Ok(())
    }

    #[test]
    fn protocol_admissions_share_per_ip_capacity_without_consuming_refused_slots() -> TestResult {
        let shared =
            Arc::new(bitcoin_rs_wire::mining::pool::stratum::sv1::ConnectionLimiter::new(3, 1)?);
        let sv1 = Arc::clone(&shared);
        let sv2 = Arc::clone(&shared);
        let same_ip = "192.0.2.1".parse()?;
        let first = sv1
            .try_admit(same_ip)
            .map_err(|_| TestError::ExpectationFailed("per-IP sv1 admits"))?;
        assert!(matches!(
            sv2.try_admit(same_ip),
            Err(bitcoin_rs_wire::mining::pool::stratum::sv1::RefusalReason::PerIpLimit)
        ));
        let other = sv2
            .try_admit("192.0.2.2".parse()?)
            .map_err(|_| TestError::ExpectationFailed("second-IP sv2 admits"))?;
        assert_eq!(shared.active(), 2);
        drop(first);
        let replacement = sv2
            .try_admit(same_ip)
            .map_err(|_| TestError::ExpectationFailed("released per-IP slot re-admits"))?;
        assert_eq!(shared.active(), 2);
        drop((replacement, other));
        assert_eq!(shared.active(), 0);
        Ok(())
    }

    macro_rules! backend_tests {
    ($module:ident, $store:path) => {
        mod $module {
            use super::*;

            fn open(path: &Path) -> Result<Arc<dyn KvStore>, bitcoin_rs_storage::StorageError> {
                Ok(Arc::new(<$store>::open_with_cache(path, 0)?))
            }

            #[test]
            fn block_record_capacity_is_bounded_and_permit_drop_releases_it() -> TestResult {
                block_record_reservations_are_bounded_and_released(open)
            }

            #[test]
            fn durable_undetermined_keeps_shared_reservation_until_waiter_removed() -> TestResult {
                durable_undetermined_keeps_reservation_until_waiter_removed(open)
            }

            #[test]
            fn only_explicitly_registered_accounts_can_authenticate_or_credit_shares() -> TestResult
            {
                registered_account_gating(open)
            }

            #[test]
            fn accepted_share_has_exact_durable_identity_and_idempotent_replay() -> TestResult {
                exact_share_survives_reopen(open)
            }

            #[test]
            fn restart_epoch_prevents_reused_wire_job_identity_collision() -> TestResult {
                restart_epoch_separates_reused_wire_job(open)
            }

            #[test]
            fn sv2_permanent_share_conflict_reports_rejected() -> TestResult {
                sv2_permanent_share_conflict_is_rejected(open)
            }

            #[test]
            fn sv2_non_conflict_ledger_error_stays_unavailable() -> TestResult {
                sv2_non_conflict_ledger_error_is_unavailable(open)
            }

            #[test]
            fn rejected_block_receipt_persists_pending_round_without_funds() -> TestResult {
                rejected_block_receipt_stays_pending(open)
            }

            #[test]
            fn failed_block_submission_persists_pending_round_without_funds() -> TestResult {
                failed_block_receipt_stays_pending(open)
            }
        }
    };
}

    backend_tests!(rocksdb, bitcoin_rs_storage::RocksDbStore);

    // POOL-03
    #[test]
    fn composed_core_bounds_pin_the_contract_literals() -> TestResult {
        let composed = super::composed_core_config(128)?;
        assert_eq!(
            composed.book.max_jobs, 64,
            "retained job bound must stay 64"
        );
        assert_eq!(
            composed.book.max_sessions, 256,
            "session bound must stay twice the connection cap"
        );
        assert_eq!(
            composed.book.max_shares_per_job, 65_536,
            "per-job duplicate-tracking bound must stay 65,536"
        );
        assert_eq!(
            composed.outbox_items, 1024,
            "deferred share-ledger outbox must stay 1024 records"
        );
        assert_eq!(
            composed.outbox_bytes,
            8 * 1024 * 1024,
            "deferred share-ledger outbox must stay 8 MiB"
        );
        Ok(())
    }

    // POOL-02
    #[test]
    fn pool_directory_lock_is_exclusive_while_prepare_resources_live() -> TestResult {
        let directory = tempfile::tempdir()?;
        let datadir = directory.path().join("pool");
        std::fs::create_dir_all(&datadir)?;
        let guard = crate::state::lock_pool_directory(&datadir)?;
        assert!(
            crate::state::lock_pool_directory(&datadir).is_err(),
            "a second pool prepare must not acquire the dedicated directory lock"
        );
        drop(guard);
        let _released = crate::state::lock_pool_directory(&datadir)?;
        Ok(())
    }

    fn ledger_create_open_and_epoch_under_guard(
        backend: bitcoin_rs_storage::StorageBackend,
    ) -> TestResult {
        let directory = tempfile::tempdir()?;
        let datadir = directory.path().join("pool");
        std::fs::create_dir_all(&datadir)?;
        let guard = crate::state::lock_pool_directory(&datadir)?;
        let ledger_path = datadir.join("ledger");
        let policy = || pool_ledger::PoolConfig::new(1_000, vec![0x51]);
        let (ledger, first): (Ledger, u32) = crate::storage_backend::open_generic(
            "pool",
            backend,
            &ledger_path,
            crate::storage_backend::EngineCache::default(),
            &guard,
            super::LedgerComposer { config: policy() },
        )?;
        drop(ledger);
        let (ledger, second): (Ledger, u32) = crate::storage_backend::open_generic(
            "pool",
            backend,
            &ledger_path,
            crate::storage_backend::EngineCache::default(),
            &guard,
            super::LedgerComposer { config: policy() },
        )?;
        assert!(
            second > first,
            "run-epoch allocation must advance across restarts while the directory lock is held"
        );
        drop(ledger);
        let mismatch = pool_ledger::PoolConfig::new(2_000, vec![0x51]);
        let outcome = crate::storage_backend::open_generic(
            "pool",
            backend,
            &ledger_path,
            crate::storage_backend::EngineCache::default(),
            &guard,
            super::LedgerComposer { config: mismatch },
        )
        .map(|_: (Ledger, u32)| ());
        let Err(error) = outcome else {
            panic!("outcome must be error");
        };
        assert!(
            matches!(
                error,
                RunError::PoolLedger(pool_ledger::LedgerError::ConfigMismatch)
            ),
            "a changed policy must fail rather than reinterpret history: {error:?}"
        );
        Ok(())
    }

    // POOL-02
    #[test]
    fn pool_prepare_create_open_and_epoch_run_under_the_directory_lock_rocksdb() -> TestResult {
        ledger_create_open_and_epoch_under_guard(bitcoin_rs_storage::StorageBackend::RocksDb)
    }

    #[test]
    fn node_chain_view_reports_missing_index_observer_errors() -> TestResult {
        let directory = tempfile::tempdir()?;
        let mut config = crate::config::NodeConfig::default_for_network(crate::Network::Regtest);
        config.data_dir = directory.path().to_owned();
        config.rpc.bind = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        config.rpc.auth = crate::Auth::basic("user", "password");
        config.indexes.txindex = false;
        config.indexes.script_index = crate::config::ScriptIndexMode::Disabled;
        config.p2p.listen.clear();
        config.observability.metrics_bind = None;
        let state = crate::state::NodeState::open(config, None)?;
        assert!(state.derived_index_query().is_none());
        assert!(state.script_index_query().is_none());
        let view = super::ledger::NodeChainView::new(
            state.chainstate(),
            state.stable_read(),
            state.mempool_reader(),
            state.derived_index_query(),
            state.script_index_query(),
        )?;
        let txid = [0x07; 32];
        match pool_ledger::ChainView::tx_status(&view, &txid) {
            Err(error) => assert!(
                error.0.contains("txindex"),
                "missing txindex must be reported, not treated as evidence: {error}"
            ),
            Ok(_) => panic!("unknown payout must not resolve without a txindex"),
        }
        let outpoint = pool_ledger::OutPoint {
            txid: [0x09; 32],
            vout: 0,
        };
        match pool_ledger::ChainView::confirmed_spender(&view, &outpoint) {
            Err(error) => assert!(
                error.0.contains("script index"),
                "missing script index must be reported, not treated as evidence: {error}"
            ),
            Ok(_) => panic!("no spend can be observed without a script index"),
        }
        Ok(())
    }

    fn prepared_service(
        directory: &Path,
        port: u16,
    ) -> Result<(crate::state::NodeState, super::PoolService), TestError> {
        let pool_datadir = directory.join("pool");
        let config = enabled_pool_config(directory.join("node"), &pool_datadir, port)?;
        let state = crate::state::NodeState::open(config, None)?;
        let control: Arc<dyn bitcoin_rs_wire::mining::MiningControl> =
            Arc::new(bitcoin_rs_wire::mining::FakeMiningControl::default());
        let service = super::PoolService::prepare(&state, &control)?
            .ok_or(TestError::Missing("enabled pool must prepare a service"))?;
        Ok((state, service))
    }

    fn enabled_pool_config(
        node_datadir: std::path::PathBuf,
        pool_datadir: &Path,
        port: u16,
    ) -> Result<crate::config::NodeConfig, TestError> {
        let mut config = crate::config::NodeConfig::default_for_network(crate::Network::Regtest);
        config.data_dir = node_datadir;
        config.rpc.bind = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        config.rpc.auth = crate::Auth::basic("user", "password");
        config.indexes.txindex = false;
        config.indexes.script_index = crate::config::ScriptIndexMode::Disabled;
        config.p2p.listen.clear();
        config.observability.metrics_bind = None;
        config.storage.backend = bitcoin_rs_storage::StorageBackend::RocksDb;
        config.mining.payout_script = vec![0x51];
        config.pool = Some(crate::config::PoolConfig {
            solo: false,
            datadir: pool_datadir.to_path_buf(),
            v1_bind: Some(std::net::SocketAddr::from(([127, 0, 0, 1], port))),
            sv2_bind: None,
            sv2_authority_key: None,
            allow_non_loopback: false,
            max_connections: 128,
            max_connections_per_ip: 8,
            share_difficulty: "1".to_owned(),
            share_target: bitcoin_rs_wire::mining::pool::ShareTarget::from_pool_difficulty_decimal(
                "1",
            )?,
            window_work: 1_000,
            fee_bps: 0,
            reward_script: vec![0x51],
            maturity: 100,
            payout_confirmations: 6,
            reorg_watch_depth: 1_000,
            min_payout_sat: 1_000,
            max_payout_outputs: 10,
        });
        Ok(config)
    }

    struct ParkingStore {
        inner: bitcoin_rs_storage::RocksDbStore,
        read_park: parking_lot::Mutex<Option<Arc<crate::test_support::ParkPoint>>>,
        read_park_skip: parking_lot::Mutex<usize>,
        commit_park: parking_lot::Mutex<Option<Arc<crate::test_support::ParkPoint>>>,
    }

    impl KvStore for ParkingStore {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.get(cf, key)
        }

        fn iter_prefix<'a>(
            &'a self,
            cf: ColumnFamily,
            prefix: &[u8],
        ) -> Result<KvIter<'a>, StorageError> {
            self.inner.iter_prefix(cf, prefix)
        }

        fn scan_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            limit: PrefixScanLimit,
        ) -> Result<PrefixScan, StorageError> {
            self.inner
                .scan_prefix_from_bounded(cf, prefix, start, limit)
        }

        fn new_batch(&self) -> BufferedWriteBatch {
            self.inner.new_batch()
        }

        fn write(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
            self.inner.write(batch)
        }

        fn write_durable_if(
            &self,
            conditions: &[WriteCondition<'_>],
            batch: BufferedWriteBatch,
        ) -> Result<bool, StorageError> {
            let park = self.commit_park.lock().take();
            if let Some(park) = park {
                park.park();
            }
            self.inner.write_durable_if(conditions, batch)
        }

        fn flush(&self) -> Result<(), StorageError> {
            self.inner.flush()
        }

        fn snapshot(&self) -> Result<Box<dyn KvSnapshot + '_>, StorageError> {
            let mut skip = self.read_park_skip.lock();
            if *skip > 0 {
                *skip -= 1;
                drop(skip);
                return self.inner.snapshot();
            }
            drop(skip);
            let park = self.read_park.lock().take();
            if let Some(park) = park {
                park.park();
            }
            self.inner.snapshot()
        }

        fn multi_get(
            &self,
            cf: ColumnFamily,
            keys: &[&[u8]],
        ) -> Result<Vec<Option<bitcoin_rs_storage::Bytes>>, StorageError> {
            self.inner.multi_get(cf, keys)
        }

        fn ingest_sorted(
            &self,
            cf: ColumnFamily,
            rows: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
            scratch: &Path,
        ) -> Result<u64, StorageError> {
            self.inner.ingest_sorted(cf, rows, scratch)
        }

        fn delete_range(
            &self,
            cf: ColumnFamily,
            start: &[u8],
            end: &[u8],
        ) -> Result<(), StorageError> {
            self.inner.delete_range(cf, start, end)
        }

        fn checkpoint(&self, dir: &Path) -> Result<(), StorageError> {
            self.inner.checkpoint(dir)
        }

        fn engine_cache_bytes(&self) -> u64 {
            self.inner.engine_cache_bytes()
        }

        fn arm_persist_fault(&self, fault: PersistFault) {
            self.inner.arm_persist_fault(fault);
        }
    }

    fn quarantine_evidence() -> bitcoin_rs_storage::recovery_evidence::ConsensusQuarantineEvidence {
        bitcoin_rs_storage::recovery_evidence::ConsensusQuarantineEvidence {
            source: "operator".to_owned(),
            reason: "suspected split".to_owned(),
            block_hash: None,
            block_height: None,
            detail: String::new(),
        }
    }

    struct PendingRound {
        state: crate::state::NodeState,
        store: Arc<ParkingStore>,
        ledger: Arc<Ledger>,
        host: LedgerHost,
        view: super::ledger::NodeChainView,
        hash: [u8; 32],
        block_hash: BlockHash,
        coinbase_tx: bitcoin_rs_consensus::primitives::Tx,
        reward: u64,
        _directory: tempfile::TempDir,
    }

    impl PendingRound {
        fn open() -> Result<Self, TestError> {
            Self::open_inner(false)
        }
        fn open_payout() -> Result<Self, TestError> {
            Self::open_inner(true)
        }
        fn open_inner(txindex: bool) -> Result<Self, TestError> {
            use bitcoin_rs_chain::chain::regtest_fixture;
            use bitcoin_rs_consensus::primitives::{BlockImage, Network, Script};

            let directory = tempfile::tempdir()?;
            let mut node_config =
                crate::config::NodeConfig::default_for_network(crate::Network::Regtest);
            node_config.data_dir = directory.path().join("node");
            node_config.rpc.bind = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
            node_config.rpc.auth = crate::Auth::basic("user", "password");
            node_config.indexes.txindex = txindex;
            node_config.indexes.script_index = crate::config::ScriptIndexMode::Disabled;
            node_config.p2p.listen.clear();
            node_config.observability.metrics_bind = None;
            let mut state = crate::state::NodeState::open(node_config, None)?;
            if txindex {
                state
                    .start_index_workers()
                    .map_err(|_| TestError::ExpectationFailed("index workers start"))?;
            }
            let genesis = Network::Regtest.genesis_block();
            state.apply_block(&BlockImage::from_local(genesis.clone()))?;
            let mut coinbase = regtest_fixture::coinbase(1);
            coinbase.outputs[0].script_pubkey = Script::from_bytes(vec![0x51]);
            let reward = coinbase.outputs[0].value.to_sat();
            let block = regtest_fixture::mined_block_with_prev_hash(
                genesis.block_hash(),
                1,
                vec![coinbase],
            )?;
            state.apply_block(&BlockImage::from_local(block.clone()))?;

            let mut ledger_config = config();
            ledger_config.coinbase_maturity = 1;
            ledger_config.payout_confirmations = 1;
            let store = Arc::new(ParkingStore {
                inner: bitcoin_rs_storage::RocksDbStore::open_with_cache(
                    directory.path().join("ledger"),
                    0,
                )?,
                read_park: parking_lot::Mutex::new(None),
                read_park_skip: parking_lot::Mutex::new(0),
                commit_park: parking_lot::Mutex::new(None),
            });
            let ledger_store: Arc<dyn KvStore> = Arc::<ParkingStore>::clone(&store);
            let ledger = Arc::new(Ledger::create(ledger_store, ledger_config)?);
            ledger.set_payout_script(MinerId(42), &[0x51])?;
            let host = LedgerHost::new(Arc::clone(&ledger), EPOCH, payout_policy());
            let mut found = found_block()?;
            found.share.header = block.header;
            found.share.hash = block.block_hash();
            found.share.height = 1;
            found.share.previous_block_hash = genesis.block_hash();
            found.coinbase_txid = block.txs[0].txid();
            found.coinbase_value = reward;
            found.block = block.clone();
            host.record_found_block(MinerId(42), &found)?;
            let view = super::ledger::NodeChainView::new(
                state.chainstate(),
                state.stable_read(),
                state.mempool_reader(),
                state.derived_index_query(),
                state.script_index_query(),
            )?;
            Ok(Self {
                state,
                store,
                ledger,
                host,
                view,
                hash: Hash256::from(block.block_hash()).to_le_bytes(),
                block_hash: block.block_hash(),
                coinbase_tx: block.txs[0].clone(),
                reward,
                _directory: directory,
            })
        }

        fn round_state(&self) -> Result<RoundState, TestError> {
            Ok(self
                .ledger
                .round_for_block(&self.hash)?
                .ok_or(TestError::Missing("recorded round"))?
                .state)
        }
    }

    // POOL-10
    #[test]
    fn reconciliation_credits_no_round_while_a_consensus_quarantine_is_set() -> TestResult {
        let round = PendingRound::open()?;

        round
            .state
            .chainstate()
            .set_consensus_quarantine(quarantine_evidence())
            .map_err(|_| TestError::ExpectationFailed("quarantine set"))?;
        round.host.reconcile(&round.view, &|| false)?;
        assert_eq!(round.round_state()?, RoundState::Pending);
        assert_eq!(round.ledger.balance(MinerId(42))?, Balance::default());

        round
            .state
            .chainstate()
            .clear_consensus_quarantine("verified")
            .map_err(|_| TestError::ExpectationFailed("quarantine clear"))?;
        round.host.reconcile(&round.view, &|| false)?;
        assert_eq!(round.round_state()?, RoundState::Matured);
        assert_eq!(
            round.ledger.balance(MinerId(42))?.available_sat,
            round.reward
        );
        Ok(())
    }

    // API-39, POOL-10
    #[test]
    fn a_set_waits_for_the_reconcile_page_in_progress() -> TestResult {
        let round = PendingRound::open()?;
        let (point, handle) = crate::test_support::park_point();
        *round.store.commit_park.lock() = Some(point);
        let chain = round.state.chainstate();
        let quarantine = chain.consensus_quarantine_reader();

        let staged = handle.set_while_parked(
            || quarantine.is_quarantined(),
            || round.host.reconcile(&round.view, &|| false),
            || {
                chain
                    .set_consensus_quarantine(quarantine_evidence())
                    .map_err(|_| TestError::ExpectationFailed("quarantine set"))?;
                round.round_state()
            },
        )?;

        assert!(
            !staged.returned_while_parked,
            "a set answered while a reconcile page was still in progress"
        );
        staged.guarded?;
        assert_eq!(
            staged.set?,
            RoundState::Matured,
            "the set answered before the reconcile page committed"
        );
        assert_eq!(
            round.ledger.balance(MinerId(42))?.available_sat,
            round.reward
        );
        Ok(())
    }

    // POOL-10
    #[test]
    fn a_set_that_lands_before_a_pages_abort_check_stops_the_page() -> TestResult {
        let round = PendingRound::open()?;
        let (point, handle) = crate::test_support::park_point();
        *round.store.read_park.lock() = Some(point);
        let chain = round.state.chainstate();
        let quarantine = chain.consensus_quarantine_reader();

        let staged = handle.set_while_parked(
            || quarantine.is_quarantined(),
            || round.host.reconcile(&round.view, &|| false),
            || {
                chain
                    .set_consensus_quarantine(quarantine_evidence())
                    .map_err(|_| TestError::ExpectationFailed("quarantine set"))?;
                round.round_state()
            },
        )?;

        staged.guarded?;
        assert_eq!(
            staged.set?,
            RoundState::Pending,
            "a page that saw the quarantine at its abort check applied a chain observation"
        );
        assert_eq!(round.ledger.balance(MinerId(42))?, Balance::default());
        Ok(())
    }

    // POOL-10
    #[test]
    fn a_set_before_the_payout_abort_check_leaves_the_batch_unchanged() -> TestResult {
        use bitcoin_rs_chain::chain::regtest_fixture;
        use bitcoin_rs_consensus::primitives::encode::ConsensusEncode as _;
        use bitcoin_rs_consensus::primitives::{Amount, BlockImage, OutPoint, Script, TxOut};
        use bitcoin_rs_index::runtime::FixtureIndexWork;

        let round = PendingRound::open_payout()?;
        round.host.reconcile(&round.view, &|| false)?;
        assert_eq!(round.round_state()?, RoundState::Matured);
        let batch = round
            .ledger
            .prepare_payout_batch([7_u8; 32], payout_policy())?
            .ok_or(TestError::Missing("prepared payout batch"))?;
        assert_eq!(batch.state, pool_ledger::BatchState::Prepared);
        let reserved = round.ledger.balance(MinerId(42))?;
        assert_eq!(
            (
                reserved.available_sat,
                reserved.reserved_sat,
                reserved.paid_sat
            ),
            (0, round.reward, 0)
        );

        let mut payout_tx = round.coinbase_tx.clone();
        payout_tx.inputs[0].previous_output = OutPoint {
            txid: round.coinbase_tx.txid(),
            vout: 0,
        };
        payout_tx.inputs[0].script_sig = Script::from_bytes(Vec::new());
        payout_tx.outputs = batch
            .outputs
            .iter()
            .map(|output| TxOut {
                value: Amount::from_sat(output.amount_sat),
                script_pubkey: Script::from_bytes(output.script_pubkey.clone()),
            })
            .collect();
        let mut raw_tx = Vec::new();
        payout_tx.consensus_encode(&mut raw_tx);
        let signed = round.ledger.record_signed(&pool_ledger::PayoutReceipt {
            batch_id: batch.id,
            txid: Hash256::from(payout_tx.txid()).to_le_bytes(),
            raw_tx,
        })?;
        assert_eq!(signed.state, pool_ledger::BatchState::ExternallySigned);

        let mut prev_hash = round.block_hash;
        for height in 2..=100_u32 {
            let mut coinbase = regtest_fixture::coinbase(height);
            coinbase.outputs[0].script_pubkey = Script::from_bytes(vec![0x51]);
            let block =
                regtest_fixture::mined_block_with_prev_hash(prev_hash, height, vec![coinbase])?;
            prev_hash = block.block_hash();
            round.state.apply_block(&BlockImage::from_local(block))?;
        }
        let mut coinbase = regtest_fixture::coinbase(101);
        coinbase.outputs[0].script_pubkey = Script::from_bytes(vec![0x51]);
        let payout_block =
            regtest_fixture::mined_block_with_prev_hash(prev_hash, 101, vec![coinbase, payout_tx])?;
        let payout_hash = Hash256::from(payout_block.block_hash()).to_le_bytes();
        let (indexed, ready) = crossbeam_channel::bounded(1);
        let followers = round.state.chain_followers();
        let index = followers
            .derived_index()
            .ok_or(TestError::Missing("payout transaction index"))?;
        assert!(index.fixture_observe_index_work(move |work| {
            if let FixtureIndexWork::CaughtUp(marks) = work
                && marks
                    .tx_lookup
                    .is_some_and(|mark| mark.height == 101 && mark.hash == payout_hash)
            {
                let _ = indexed.try_send(());
            }
        }));
        round
            .state
            .apply_block(&BlockImage::from_local(payout_block))?;
        ready
            .recv_timeout(std::time::Duration::from_secs(10))
            .map_err(|_| TestError::Timeout("txindex never reached the payout block"))?;

        let before = round
            .ledger
            .batch(&batch.id)?
            .ok_or(TestError::Missing("payout batch"))?;
        let before_balance = round.ledger.balance(MinerId(42))?;
        let (point, handle) = crate::test_support::park_point();
        *round.store.read_park_skip.lock() = 1;
        *round.store.read_park.lock() = Some(point);
        let chain = round.state.chainstate();
        let quarantine = chain.consensus_quarantine_reader();
        let batch_id = batch.id;
        let staged = handle.set_while_parked(
            || quarantine.is_quarantined(),
            || round.host.reconcile(&round.view, &|| false),
            || {
                chain
                    .set_consensus_quarantine(quarantine_evidence())
                    .map_err(|_| TestError::ExpectationFailed("quarantine set"))?;
                let current = round
                    .ledger
                    .batch(&batch_id)?
                    .ok_or(TestError::Missing("payout batch"))?;
                Ok::<_, TestError>((
                    current.state,
                    current.rev,
                    round.ledger.balance(MinerId(42))?,
                ))
            },
        )?;
        staged.guarded?;
        assert_eq!(
            staged.set?,
            (before.state, before.rev, before_balance),
            "a quarantine set before the payout abort check must change nothing"
        );
        let parked = round
            .ledger
            .batch(&batch.id)?
            .ok_or(TestError::Missing("payout batch"))?;
        assert_eq!((parked.state, parked.rev), (before.state, before.rev));
        assert_eq!(round.ledger.balance(MinerId(42))?, before_balance);

        chain
            .clear_consensus_quarantine("verified")
            .map_err(|_| TestError::ExpectationFailed("quarantine clear"))?;
        round.host.reconcile(&round.view, &|| false)?;
        let confirmed = round
            .ledger
            .batch(&batch.id)?
            .ok_or(TestError::Missing("payout batch"))?;
        assert_eq!(confirmed.state, pool_ledger::BatchState::Confirmed);
        assert_eq!(
            confirmed.rev,
            before.rev + 1,
            "exactly one payout transition"
        );
        let paid = round.ledger.balance(MinerId(42))?;
        assert_eq!(
            (paid.available_sat, paid.reserved_sat, paid.paid_sat),
            (0, 0, round.reward)
        );

        round.host.reconcile(&round.view, &|| false)?;
        let again = round
            .ledger
            .batch(&batch.id)?
            .ok_or(TestError::Missing("payout batch"))?;
        assert_eq!(
            (again.state, again.rev),
            (confirmed.state, confirmed.rev),
            "a second reconcile pass must be idempotent"
        );
        assert_eq!(round.ledger.balance(MinerId(42))?, paid);
        Ok(())
    }

    // POOL-09, POOL-10
    #[test]
    fn pool_start_under_consensus_quarantine_binds_listeners_without_a_job() -> TestResult {
        let directory = tempfile::tempdir()?;
        let pool_datadir = directory.path().join("pool");
        let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = probe.local_addr()?.port();
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", port)).is_err(),
            "the held probe must deny a thief the port it guards"
        );
        let config = enabled_pool_config(directory.path().join("node"), &pool_datadir, port)?;
        let state = crate::state::NodeState::open(config, None)?;
        let fake = Arc::new(bitcoin_rs_wire::mining::FakeMiningControl::default());
        *fake.fail.lock() = Some(MiningControlError::Quarantined);
        let control: Arc<dyn bitcoin_rs_wire::mining::MiningControl> = fake;
        let Some(mut service) = super::PoolService::prepare(&state, &control)? else {
            panic!("enabled pool must prepare a service");
        };
        service.v1_listener = Some(probe);
        service.start()?;
        assert!(service.core.current_job().is_none());
        assert!(service.core.is_quarantined());
        std::net::TcpStream::connect(("127.0.0.1", port))?;
        service.shutdown(std::time::Instant::now() + std::time::Duration::from_secs(10))?;
        Ok(())
    }

    #[test]
    fn solo_preparation_needs_no_account_registration_or_ledger_directory() -> TestResult {
        let directory = tempfile::tempdir()?;
        let pool_datadir = directory.path().join("pool");
        let mut config = enabled_pool_config(directory.path().join("node"), &pool_datadir, 48121)?;
        let pool = config
            .pool
            .as_mut()
            .ok_or(TestError::Missing("pool config"))?;
        pool.solo = true;
        pool.window_work = 0;
        pool.reward_script = vec![0, 20];
        pool.reward_script.extend_from_slice(&[0x42; 20]);
        config.mining.payout_script.clone_from(&pool.reward_script);
        let state = crate::state::NodeState::open(config, None)?;
        let control: Arc<dyn bitcoin_rs_wire::mining::MiningControl> =
            Arc::new(bitcoin_rs_wire::mining::FakeMiningControl::default());
        let service = super::PoolService::prepare(&state, &control)?
            .ok_or(TestError::Missing("solo service"))?;
        assert!(service.handles().operator.is_none());
        let accounts = service.accounts();
        let password = Password::new("x");
        let worker = accounts
            .resolve("unregistered.rig", &password)
            .unwrap_or_else(|_| panic!("solo worker refused"));
        assert_eq!(worker.account, "unregistered");
        assert_eq!(worker.worker, "rig");
        for malformed in ["", ".rig", "miner.", "miner.extra.rig"] {
            assert!(accounts.resolve(malformed, &password).is_err());
        }
        drop(service);
        assert!(!pool_datadir.try_exists()?);
        Ok(())
    }

    #[test]
    fn pool_prepare_holds_directory_lock_for_service_lifetime() -> TestResult {
        let directory = tempfile::tempdir()?;
        let pool_datadir = directory.path().join("pool");
        let config = enabled_pool_config(directory.path().join("node"), &pool_datadir, 48121)?;
        let state = crate::state::NodeState::open(config, None)?;
        let control: Arc<dyn bitcoin_rs_wire::mining::MiningControl> =
            Arc::new(bitcoin_rs_wire::mining::FakeMiningControl::default());
        let Some(service) = super::PoolService::prepare(&state, &control)? else {
            panic!("enabled pool must prepare a service");
        };
        assert!(
            crate::state::lock_pool_directory(&pool_datadir).is_err(),
            "pool datadir must stay locked while the prepared service lives"
        );
        drop(service);
        let _released = crate::state::lock_pool_directory(&pool_datadir)?;
        Ok(())
    }

    mod refresh_observation {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        use bitcoin_rs_chain::chain::{TipSnapshot, regtest_fixture};
        use bitcoin_rs_consensus::primitives::{
            BlockImage, Hash256, LockTime, Network, OutPoint, Sequence, Txid,
        };
        use bitcoin_rs_mempool::{AdmissionOrigin, MempoolEntry, MutationResult};
        use bitcoin_rs_wire::mining::pool::{Extranonce, Installed, Job};
        use bitcoin_rs_wire::mining::{MempoolSequenceWake, MiningControl};
        use parking_lot::{Condvar, Mutex};

        use super::{TestError, TestResult, enabled_pool_config};

        const WAIT: Duration = Duration::from_secs(5);

        #[derive(Default)]
        struct Observations {
            tip: Option<(Instant, Hash256)>,
            membership_changes: usize,
            pre_tip_refreshes: usize,
            post_tip_refreshes: usize,
            old_jobs: usize,
            tip_jobs: usize,
            first_tip_job: Option<(Instant, Arc<Job>)>,
        }

        struct Probe {
            coordinator: Arc<crate::MiningCoordinator>,
            genesis: Hash256,
            expected: Hash256,
            observations: Mutex<Observations>,
            refreshed: Condvar,
        }

        impl Probe {
            fn record_refresh(&self, at: Instant, installed: &Installed) {
                let mut log = self.observations.lock();
                if log.tip.is_some_and(|(published, _)| published <= at) {
                    log.post_tip_refreshes += 1;
                } else {
                    log.pre_tip_refreshes += 1;
                }
                let parent = Hash256::from(installed.job.previous_block_hash());
                if parent == self.expected {
                    if installed.fresh {
                        log.tip_jobs += 1;
                        log.first_tip_job
                            .get_or_insert_with(|| (at, Arc::clone(&installed.job)));
                    }
                } else {
                    assert_eq!(parent, self.genesis);
                    log.old_jobs += usize::from(installed.fresh);
                }
                self.refreshed.notify_one();
            }

            fn wait_until(
                &self,
                ready: impl Fn(&Observations) -> bool,
                missing: &'static str,
            ) -> TestResult {
                let deadline = Instant::now() + WAIT;
                let mut log = self.observations.lock();
                while !ready(&log) {
                    if Instant::now() >= deadline {
                        return Err(TestError::Timeout(missing));
                    }
                    self.refreshed.wait_until(&mut log, deadline);
                }
                Ok(())
            }
        }

        impl MempoolSequenceWake for Probe {
            fn publish_generation_from(&self, sequence: u64) {
                self.observations.lock().membership_changes += 1;
                self.coordinator.publish_generation_from(sequence);
            }

            fn stage_tip(&self, tip: &TipSnapshot, block: &BlockImage) {
                self.coordinator.stage_tip(tip, block);
            }

            fn publish_block_generation(&self, hash: Hash256, removals: &MutationResult) {
                let published = Instant::now();
                self.observations.lock().tip = Some((published, hash));
                self.coordinator.publish_block_generation(hash, removals);
            }
        }

        #[test]
        fn pool_worker_builds_usable_tip_jobs_with_and_without_membership_churn() -> TestResult {
            for (case, cycles) in [("quiet", 0), ("churn", 8)] {
                let directory = tempfile::tempdir()?;
                let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
                let config = enabled_pool_config(
                    directory.path().join("node"),
                    &directory.path().join("pool"),
                    listener.local_addr()?.port(),
                )?;
                let state = crate::state::NodeState::open(config, None)?;
                let genesis =
                    state.apply_block(&BlockImage::from_local(Network::Regtest.genesis_block()))?;
                let block = BlockImage::from_local(regtest_fixture::mined_regtest_child_at(
                    genesis.hash.into(),
                    1,
                )?);
                let expected = Hash256::from(block.block_hash());
                let coordinator = Arc::new(crate::MiningCoordinator::new(
                    state.mempool_reader(),
                    state.chainstate(),
                    state.mining_block_memory(),
                    state.stable_read(),
                    state.chain_followers(),
                    state.config().mining.payout_script.clone(),
                    state.config().mining.coinbase_reserve,
                ));
                let probe = Arc::new(Probe {
                    coordinator: Arc::clone(&coordinator),
                    genesis: genesis.hash,
                    expected,
                    observations: Mutex::default(),
                    refreshed: Condvar::new(),
                });
                let control: Arc<dyn MiningControl> = coordinator;
                let wake: Arc<dyn MempoolSequenceWake> = probe.clone();
                let signal = state.mining_generation_signal();
                signal.attach(&control);
                signal.attach_sequence_wake(&wake);
                let mut service = super::super::PoolService::prepare(&state, &control)?
                    .ok_or(TestError::Missing("enabled pool service"))?;
                service.test_install_v1_listener(listener);
                let observer = Arc::clone(&probe);
                service.worker_refresh = Some(Box::new(move |at, installed| {
                    observer.record_refresh(at, installed);
                }));
                service.start()?;
                probe.wait_until(
                    |log| log.pre_tip_refreshes > 0,
                    "pool worker did not refresh genesis",
                )?;
                let initial = service
                    .core
                    .current_job()
                    .ok_or(TestError::Missing("genesis job"))?;
                assert_eq!(Hash256::from(initial.previous_block_hash()), genesis.hash);

                let gateway = state.mempool_gateway();
                let mut tx = regtest_fixture::coinbase(1);
                tx.inputs[0].previous_output =
                    OutPoint::new(Txid::from(Hash256::from_le_bytes(&[7; 32])), 0);
                tx.inputs[0].sequence = Sequence::from_consensus(0);
                tx.lock_time = LockTime::from_consensus(100);
                let vsize = u32::try_from(tx.vsize())?;
                let nonfinal_entry = MempoolEntry::new(Arc::new(tx), vsize, 1_000, 1, 0, 0);
                let churn = || -> TestResult {
                    for _ in 0..cycles {
                        let added =
                            gateway.insert_entry(AdmissionOrigin::Rpc, nonfinal_entry.clone())?;
                        assert_eq!(added.changes.len(), 1);
                        let removed = gateway.clear(AdmissionOrigin::Rpc)?;
                        assert_eq!(removed.changes.len(), 1);
                    }
                    Ok(())
                };

                churn()?;
                let tip = state.apply_block(&block)?;
                churn()?;
                probe.wait_until(
                    |log| log.first_tip_job.is_some(),
                    "no fresh pool job on the new tip",
                )?;
                service.shutdown(Instant::now() + WAIT)?;

                let active = service
                    .core
                    .current_job()
                    .ok_or(TestError::Missing("active job after tip publication"))?;
                assert_eq!(Hash256::from(active.previous_block_hash()), expected);
                let log = probe.observations.lock();
                let (published, parent) = log.tip.ok_or(TestError::Missing("tip publication"))?;
                let (usable, job) = log
                    .first_tip_job
                    .as_ref()
                    .ok_or(TestError::Missing("first fresh job on the new tip"))?;
                assert_eq!(parent, expected);
                assert_eq!(tip.hash, parent);
                assert_ne!(job.id(), initial.id());
                assert_eq!(job.height(), tip.height + 1);
                let header = job
                    .header(
                        Extranonce {
                            session: &[0; 4],
                            rolled: &[0; 4],
                        },
                        job.ntime(),
                        job.version(),
                        0,
                    )
                    .map_err(|_| {
                        TestError::ExpectationFailed("advertised job cannot build a header")
                    })?;
                assert_eq!(Hash256::from(header.prev_blockhash), parent);
                assert_eq!(log.membership_changes, 4 * cycles);
                assert!(
                    log.tip_jobs > 0,
                    "no fresh job on the published tip in {case}"
                );
                let latency = usable.saturating_duration_since(published);
                eprintln!(
                    "A12 case={case} membership_changes={} pre_tip_worker_refreshes={} post_tip_worker_refreshes={} worker_old_parent_job_builds={} worker_new_parent_job_builds={} job_ready_before_publication={} tip_to_first_usable_job_us={}",
                    log.membership_changes,
                    log.pre_tip_refreshes,
                    log.post_tip_refreshes,
                    log.old_jobs,
                    log.tip_jobs,
                    *usable < published,
                    latency.as_micros()
                );
            }
            Ok(())
        }
    }

    // POOL-09, API-11
    #[test]
    fn generation_publications_wake_the_pool_worker_without_a_timer() -> TestResult {
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = tempfile::tempdir()?;
        let (state, mut service) = prepared_service(directory.path(), 1)?;
        let generation = state.mining_generation_signal();
        let (ready, attached) = mpsc::sync_channel(1);
        let (woke, refresh) = mpsc::sync_channel(1);
        let signal = Arc::clone(&service.generation);
        let cancel = service.cancel_reader();
        service.worker = Some(std::thread::Builder::new().spawn(move || {
            let _guard = super::attach_worker(&signal, &cancel);
            let _ = ready.send(());
            while !cancel.is_triggered() {
                std::thread::park();
                let _ = woke.try_send(());
            }
        })?);
        let deadline = Duration::from_secs(5);
        attached
            .recv_timeout(deadline)
            .map_err(|_| TestError::Timeout("worker did not attach"))?;
        generation.publish_generation();
        refresh
            .recv_timeout(deadline)
            .map_err(|_| TestError::Timeout("lost generation wake"))?;
        let membership = Arc::new(bitcoin_rs_wire::mining::FakeMiningControl::default());
        let wake: Arc<dyn bitcoin_rs_wire::mining::MempoolSequenceWake> = membership.clone();
        generation.attach_sequence_wake(&wake);
        generation.publish_generation_from(11);
        refresh
            .recv_timeout(deadline)
            .map_err(|_| TestError::Timeout("lost membership wake"))?;
        generation.set_membership_wake_age_for_test(Duration::ZERO);
        generation.publish_generation_from(12);
        generation.publish_generation_from(13);
        assert_eq!(
            refresh.recv_timeout(Duration::from_millis(500)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        generation.set_membership_wake_age_for_test(
            bitcoin_rs_wire::mining::MiningGenerationSignal::POOL_REFRESH_INTERVAL,
        );
        generation.publish_generation_from(14);
        refresh
            .recv_timeout(deadline)
            .map_err(|_| TestError::Timeout("lost membership retry wake"))?;
        assert_eq!(*membership.published_from.lock(), [11, 12, 13, 14]);
        generation.publish_block_generation(
            Hash256::from_le_bytes(&[1; 32]),
            &bitcoin_rs_mempool::MutationResult::empty(),
        );
        refresh
            .recv_timeout(deadline)
            .map_err(|_| TestError::Timeout("lost tip wake"))?;
        service.shutdown(std::time::Instant::now() + deadline)?;
        Ok(())
    }

    // POOL-09
    #[test]
    fn shutdown_detaches_a_blocked_reconcile_worker() -> TestResult {
        let directory = tempfile::tempdir()?;
        let (_state, mut service) = prepared_service(directory.path(), 1)?;
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        service.worker = Some(
            std::thread::Builder::new()
                .name("pool-reconcile-blocked".into())
                .spawn(move || {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                })?,
        );
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .map_err(|_| TestError::Timeout("the synthetic worker never blocked"))?;
        let error = service
            .shutdown(std::time::Instant::now() + std::time::Duration::from_millis(50))
            .err()
            .ok_or(TestError::Missing(
                "a blocked worker must exceed the shutdown deadline",
            ))?;
        assert!(
            matches!(error, crate::run::RunError::PoolShutdownDeadlineExceeded),
            "a blocked worker must report the deadline, not {error:?}"
        );
        assert!(
            service.worker.is_none(),
            "the deadline path must detach the worker instead of retaining it for Drop"
        );
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("pool-drop-witness".into())
            .spawn(move || {
                drop(service);
                let _ = done_tx.send(());
            })?;
        done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .map_err(|_| {
                TestError::Timeout("drop must return promptly after a detached shutdown")
            })?;
        let _ = release_tx.send(());
        Ok(())
    }

    // POOL-09
    #[test]
    fn abandoned_worker_keeps_later_shutdown_out_of_the_ledger() -> TestResult {
        use super::ledger::BlockRecordOutcome;

        let directory = tempfile::tempdir()?;
        let (_state, mut service) = prepared_service(directory.path(), 1)?;
        let found = found_block()?;
        let conflict = ShareCredit {
            header_hash: Hash256::from(found.share.hash).to_le_bytes(),
            job: 0,
            account: MinerId(7),
            extranonce: found.share.extranonce.clone(),
            nonce: found.share.header.nonce,
            version: found.share.header.version,
            ntime: found.share.header.time,
            work: 1,
        };
        let host = Arc::clone(
            &service
                .accounting
                .as_ref()
                .ok_or(TestError::Missing("pooled accounting"))?
                .host,
        );
        host.ledger_store().record_share(&conflict)?;
        let permit = host
            .try_reserve_block_slot()
            .ok_or(TestError::Missing("a free block record slot"))?;
        let (outcome, charge) = permit.record_or_enqueue(
            MinerId(42),
            &found,
            &Err(MiningControlError::Rejected("stale candidate".into())),
        );
        assert!(
            matches!(outcome, BlockRecordOutcome::Queued),
            "a block that conflicts with a recorded share must wait in the queue"
        );
        assert!(charge.is_none(), "a rejected submission keeps no waiter");
        assert_eq!(host.pending_block_records(), 1);
        let worker_host = Arc::clone(&host);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (exited_tx, exited_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        service.worker = Some(
            std::thread::Builder::new()
                .name("pool-reconcile-in-ledger-write".into())
                .spawn(move || {
                    let write = worker_host.ledger_store().begin_write();
                    let _ = entered_tx.send(write.is_ok());
                    let _ = release_rx.recv();
                    drop(write);
                    drop(worker_host);
                    let _ = exited_tx.send(());
                })?,
        );
        let holds_writer = entered_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .map_err(|_| {
                TestError::Timeout("the synthetic worker never reached its ledger write")
            })?;
        assert!(
            holds_writer,
            "the synthetic worker must hold the ledger writer"
        );
        service
            .shutdown(std::time::Instant::now() + std::time::Duration::from_millis(50))
            .err()
            .ok_or(TestError::UnexpectedSuccess(
                "shutdown with a worker blocked past the deadline succeeded",
            ))?;
        assert!(
            service.worker.is_none(),
            "the deadline path must detach the worker"
        );
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let witness = std::thread::Builder::new()
            .name("pool-shutdown-witness".into())
            .spawn(move || {
                let again = service
                    .shutdown(std::time::Instant::now() + std::time::Duration::from_secs(10));
                let _ = result_tx.send(again);
                drop(service);
                let _ = done_tx.send(());
            })?;
        let returned = done_rx.recv_timeout(std::time::Duration::from_secs(10));
        let _ = release_tx.send(());
        witness.join().map_err(|_| TestError::ThreadPanicked)?;
        exited_rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .map_err(|_| {
                TestError::Timeout("the synthetic worker never released the ledger writer")
            })?;
        returned.map_err(|_| {
            TestError::Timeout("a later shutdown waited for the abandoned worker's ledger write")
        })?;
        let again = result_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .map_err(|_| TestError::Timeout("the later shutdown reported no result"))?;
        assert!(
            matches!(
                again,
                Err(crate::run::RunError::PoolShutdownDeadlineExceeded)
            ),
            "a later shutdown after abandonment must report the deadline, not {again:?}"
        );
        assert_eq!(
            host.pending_block_records(),
            1,
            "a later shutdown after abandonment must not touch the queued block record"
        );
        Ok(())
    }

    // POOL-09
    #[test]
    fn shutdown_preserves_the_first_ledger_failure_with_both_pending_counts() -> TestResult {
        use super::ledger::BlockRecordOutcome;

        let directory = tempfile::tempdir()?;
        let (_state, mut service) = prepared_service(directory.path(), 1)?;
        let host = Arc::clone(
            &service
                .accounting
                .as_ref()
                .ok_or(TestError::Missing("pooled accounting"))?
                .host,
        );
        assert!(
            service.core.seed_pending_share_for_test(
                WorkerIdentity {
                    account: "999999".to_owned(),
                    worker: "rig".to_owned(),
                },
                share()?,
            ),
            "seeded outbox share must be queued"
        );
        assert_eq!(service.core.pending_ledger_writes(), 1);

        let found = found_block()?;
        let conflict = ShareCredit {
            header_hash: Hash256::from(found.share.hash).to_le_bytes(),
            job: 0,
            account: MinerId(7),
            extranonce: found.share.extranonce.clone(),
            nonce: found.share.header.nonce,
            version: found.share.header.version,
            ntime: found.share.header.time,
            work: 1,
        };
        host.ledger_store().record_share(&conflict)?;
        let permit = host
            .try_reserve_block_slot()
            .ok_or(TestError::Missing("a free block record slot"))?;
        let (outcome, charge) = permit.record_or_enqueue(
            MinerId(42),
            &found,
            &Err(MiningControlError::Rejected("stale candidate".into())),
        );
        assert!(
            matches!(outcome, BlockRecordOutcome::Queued),
            "conflicting block record must wait in the queue"
        );
        assert!(charge.is_none());
        assert_eq!(host.pending_block_records(), 1);

        let failure = service
            .stop_and_drain(std::time::Instant::now() + std::time::Duration::from_secs(2))
            .ok_or(TestError::UnexpectedSuccess(
                "a failed final write must produce a shutdown report",
            ))?;
        assert!(matches!(
            &failure.first,
            crate::run::RunError::PoolLedger(inner) if inner.is_permanent_share_conflict()
        ));
        assert!(matches!(
            failure.secondary.as_slice(),
            [
                crate::run::RunError::PoolUnrecordedFoundBlocks,
                crate::run::RunError::PoolUnrecordedAccountingWork
            ]
        ));
        let pending = failure
            .pending
            .ok_or(TestError::Missing("pending counts"))?;
        assert_eq!(pending.block_records, 1);
        assert_eq!(pending.ledger_writes, 1);

        let error = service
            .shutdown(std::time::Instant::now() + std::time::Duration::from_secs(2))
            .err()
            .ok_or(TestError::UnexpectedSuccess(
                "shutdown with a failing final block write must fail",
            ))?;
        assert!(
            matches!(
                &error,
                crate::run::RunError::PoolLedger(inner)
                    if inner.is_permanent_share_conflict()
            ),
            "the first concrete drain failure must be preserved, not {error:?}"
        );
        assert_eq!(
            host.pending_block_records(),
            1,
            "the unrecorded block count must survive the failed drain"
        );
        assert_eq!(
            service.core.pending_ledger_writes(),
            1,
            "the unrecorded ledger write count must survive the failed drain"
        );
        Ok(())
    }

    // POOL-09
    #[test]
    fn shutdown_returns_cleanly_when_both_queues_drain() -> TestResult {
        let directory = tempfile::tempdir()?;
        let (_state, mut service) = prepared_service(directory.path(), 1)?;
        let host = Arc::clone(
            &service
                .accounting
                .as_ref()
                .ok_or(TestError::Missing("pooled accounting"))?
                .host,
        );
        host.ledger_store()
            .set_payout_script(MinerId(999_999), &[0x51])?;
        assert!(
            service.core.seed_pending_share_for_test(
                WorkerIdentity {
                    account: "999999".to_owned(),
                    worker: "rig".to_owned(),
                },
                share()?,
            ),
            "seeded deliverable share must be queued"
        );
        service.shutdown(std::time::Instant::now() + std::time::Duration::from_secs(10))?;
        assert_eq!(service.core.pending_ledger_writes(), 0);
        assert_eq!(host.pending_block_records(), 0);
        Ok(())
    }
}
