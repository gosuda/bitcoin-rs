use crate::{
    ApplyError, ChainTransition, Chainstate, ConnectOutcome, WindowApplyDisposition,
    WindowApplyError,
};
use bitcoin_rs_consensus::primitives::{BlockImage, Hash256};

pub trait ConnectObserver {
    type Change;
    type Error: core::error::Error + Send + Sync + 'static;

    fn begin(&self) -> Result<Self::Change, ApplyError>;
    fn connected(&self, block: &BlockImage, outcome: &ConnectOutcome) -> Result<(), Self::Error>;
    fn finish(&self, change: Self::Change) -> Result<(), ApplyError>;
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectFailure<E> {
    #[error(transparent)]
    Apply(#[from] ApplyError),
    #[error("committed block follower refused settlement: {0}")]
    Follower(#[source] E),
    #[error("chain transition could not be settled: {0}")]
    Settlement(#[source] ApplyError),
    #[error("prepared generation moved before commit")]
    Superseded,
}

pub type ConnectResult<T, E> = Result<T, WindowApplyError<ConnectFailure<E>>>;

#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "Keep committed outcomes inline without a per-block allocation"
)]
pub enum BlockSubmission {
    Committed(ConnectOutcome),
    Duplicate,
}

impl Chainstate {
    pub fn spawn_network_writer(
        self: &std::sync::Arc<Self>,
        mut apply_pending: impl FnMut() + Send + 'static,
    ) -> std::io::Result<(crossbeam_channel::Sender<()>, std::thread::JoinHandle<()>)> {
        use std::sync::atomic::Ordering;

        if self.network_writer_started.swap(true, Ordering::AcqRel) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "network writer already started",
            ));
        }
        let (wake, queued) = crossbeam_channel::bounded(1);
        let chain = std::sync::Arc::clone(self);
        let shutdown = chain.shutdown_reader();
        let worker = std::thread::Builder::new()
            .name("bitcoin-rs-chain-writer".into())
            .spawn(move || {
                let _fail_closed = NetworkWriterExit(&chain);
                while !shutdown.is_triggered() {
                    crossbeam_channel::select_biased! {
                        recv(shutdown.closed()) -> _ => break,
                        recv(queued) -> work => {
                            if work.is_err() || shutdown.is_triggered() {
                                break;
                            }
                            apply_pending();
                        }
                    }
                }
            })
            .inspect_err(|_| self.network_writer_started.store(false, Ordering::Release))?;
        Ok((wake, worker))
    }

    pub fn connect_window<O: ConnectObserver>(
        &self,
        payloads: &[&BlockImage],
        observer: &O,
    ) -> ConnectResult<Vec<ConnectOutcome>, O::Error> {
        let transition = self.begin_transition().map_err(uncommitted)?;
        let change = observer.begin().map_err(uncommitted)?;
        settle_connect(&transition, payloads, observer, change)
    }

    pub fn submit_block<O: ConnectObserver>(
        &self,
        payload: &BlockImage,
        observer: &O,
        still_current: Option<impl FnOnce() -> bool>,
    ) -> ConnectResult<BlockSubmission, O::Error> {
        let transition = self.begin_foreground_transition().map_err(uncommitted)?;
        if self.is_committed_block(payload.block_hash().0) {
            return Ok(BlockSubmission::Duplicate);
        }
        let change = observer.begin().map_err(uncommitted)?;
        if still_current.is_some_and(|is_current| !is_current()) {
            return Err(match observer.finish(change) {
                Ok(()) => refused(
                    Vec::new(),
                    Box::default(),
                    ConnectFailure::Superseded,
                    WindowApplyDisposition::Operational,
                ),
                Err(source) => {
                    self.fail_closed_for_recovery();
                    refused(
                        Vec::new(),
                        Box::default(),
                        ConnectFailure::Settlement(source),
                        WindowApplyDisposition::Fatal,
                    )
                }
            });
        }
        let mut outcomes = settle_connect(&transition, &[payload], observer, change)?;
        outcomes
            .pop()
            .map(BlockSubmission::Committed)
            .ok_or_else(|| {
                uncommitted(ApplyError::DurableHeadCommit(
                    bitcoin_rs_storage::StorageError::InvalidOperation(
                        "connect produced no outcome",
                    ),
                ))
            })
    }

    pub fn committed_submission(&self, hash: Hash256) -> Result<bool, ApplyError> {
        let _transition = self.begin_foreground_transition()?;
        Ok(self.is_committed_block(hash))
    }

    fn is_committed_block(&self, hash: Hash256) -> bool {
        let tree = self.block_tree.read();
        let Some(id) = tree.lookup(hash) else {
            return false;
        };
        let Ok(node) = tree.node(id) else {
            return false;
        };
        node.status != crate::chain::NodeStatus::Invalid
            && (node.chain_tx_count.get().is_some()
                || self.applied_tip.load().as_ref().is_some_and(|tip| {
                    tree.node_at_height_from(tip.tip_id, node.height) == Some(id)
                }))
    }
}

struct NetworkWriterExit<'a>(&'a Chainstate);

impl Drop for NetworkWriterExit<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.fail_closed_for_recovery();
        }
    }
}

fn settle_connect<O: ConnectObserver>(
    transition: &ChainTransition<'_>,
    payloads: &[&BlockImage],
    observer: &O,
    change: O::Change,
) -> ConnectResult<Vec<ConnectOutcome>, O::Error> {
    let chain = transition.chainstate();
    let (committed, failure) = match transition.connect_window(payloads) {
        Ok(outcomes) => (outcomes, None),
        Err(error) => (
            error.committed,
            Some((error.source, error.disposition, error.invalidated)),
        ),
    };
    for (payload, outcome) in payloads.iter().zip(&committed) {
        if let Err(source) = observer.connected(payload, outcome) {
            chain.fail_closed_for_recovery();
            return Err(refused(
                committed,
                failure.map_or_else(Box::default, |(_, _, invalidated)| invalidated),
                ConnectFailure::Follower(source),
                WindowApplyDisposition::Fatal,
            ));
        }
    }
    if failure
        .as_ref()
        .is_none_or(|(_, disposition, _)| *disposition != WindowApplyDisposition::Fatal)
        && let Err(source) = observer.finish(change)
    {
        chain.fail_closed_for_recovery();
        return Err(refused(
            committed,
            failure.map_or_else(Box::default, |(_, _, invalidated)| invalidated),
            ConnectFailure::Settlement(source),
            WindowApplyDisposition::Fatal,
        ));
    }
    match failure {
        Some((source, disposition, invalidated)) => Err(refused(
            committed,
            invalidated,
            ConnectFailure::Apply(*source),
            disposition,
        )),
        None => Ok(committed),
    }
}

fn uncommitted<E: core::error::Error + 'static>(
    source: ApplyError,
) -> WindowApplyError<ConnectFailure<E>> {
    refused(
        Vec::new(),
        Box::default(),
        ConnectFailure::Apply(source),
        WindowApplyDisposition::Operational,
    )
}

fn refused<E: core::error::Error + 'static>(
    committed: Vec<ConnectOutcome>,
    invalidated: Box<[Hash256]>,
    source: ConnectFailure<E>,
    disposition: WindowApplyDisposition,
) -> WindowApplyError<ConnectFailure<E>> {
    WindowApplyError {
        applied: committed.len(),
        committed,
        source: Box::new(source),
        disposition,
        invalidated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::regtest_fixture::mined_regtest_child_at;
    use crate::test_fixtures::{TestError, TestResult, handles};
    use bitcoin_rs_consensus::primitives::Network;
    use bitcoin_rs_storage::utxo::UtxoSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Default)]
    struct Fence {
        active: AtomicBool,
        delivered: AtomicUsize,
    }

    impl ConnectObserver for Fence {
        type Change = ();
        type Error = core::convert::Infallible;

        fn begin(&self) -> Result<(), ApplyError> {
            assert!(!self.active.swap(true, Ordering::SeqCst));
            Ok(())
        }

        fn connected(
            &self,
            _block: &BlockImage,
            _outcome: &ConnectOutcome,
        ) -> Result<(), Self::Error> {
            assert!(self.active.load(Ordering::SeqCst));
            self.delivered.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn finish(&self, (): ()) -> Result<(), ApplyError> {
            assert!(self.active.swap(false, Ordering::SeqCst));
            Ok(())
        }
    }

    // ARCH-07, SYNC-05
    #[test]
    fn fenced_submission_discards_an_obsolete_generation_before_commit() -> TestResult {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let genesis = Network::Regtest.genesis_block();
        let block = BlockImage::from_local(mined_regtest_child_at(genesis.block_hash(), 1)?);
        chain.apply_block(&BlockImage::from_local(genesis))?;
        let prior = chain.durable_head.load()?;
        let fence = Fence::default();
        let stale = chain.submit_block(
            &block,
            &fence,
            Some(|| {
                assert!(fence.active.load(Ordering::SeqCst));
                false
            }),
        );
        assert!(matches!(stale, Err(error) if error.applied == 0
            && matches!(*error.source, ConnectFailure::Superseded)));
        assert!(!fence.active.load(Ordering::SeqCst));
        assert_eq!(chain.durable_head.load()?, prior);
        assert_eq!(fence.delivered.load(Ordering::SeqCst), 0);
        let committed = chain
            .submit_block(&block, &fence, Some(|| true))
            .map_err(|_| TestError::Missing("submission of current block"))?;
        assert!(matches!(committed, BlockSubmission::Committed(outcome)
            if outcome.hash == block.block_hash().0 && outcome.height == 1));
        assert_eq!(fence.delivered.load(Ordering::SeqCst), 1);
        let head = chain.durable_head.load()?;
        assert!(matches!(
            chain.submit_block(&block, &fence, Some(|| true)),
            Ok(BlockSubmission::Duplicate)
        ));
        assert_eq!(fence.delivered.load(Ordering::SeqCst), 1);
        assert_eq!(chain.durable_head.load()?, head);
        Ok(())
    }

    // SYNC-06
    #[test]
    fn shutdown_abandons_the_coalesced_network_tick() -> TestResult {
        let chain = Arc::new(handles(Network::Regtest, Arc::new(UtxoSet::new())));
        let (entered, active) = crossbeam_channel::bounded(1);
        let (resume, finish) = crossbeam_channel::bounded::<()>(1);
        let calls = Arc::new(AtomicUsize::new(0));
        let worker_calls = Arc::clone(&calls);
        let (wake, worker) = chain.spawn_network_writer(move || {
            if worker_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = entered.send(());
                let _ = finish.recv();
            }
        })?;
        wake.send(())
            .map_err(|_| TestError::Missing("writer did not start"))?;
        active
            .recv_timeout(std::time::Duration::from_secs(2))
            .map_err(|_| TestError::Missing("writer did not take the first tick"))?;
        wake.try_send(())
            .map_err(|_| TestError::Missing("one pending tick must fit"))?;
        assert!(matches!(
            wake.try_send(()),
            Err(crossbeam_channel::TrySendError::Full(()))
        ));
        chain.request_shutdown();
        drop(resume);
        worker
            .join()
            .map_err(|_| TestError::Missing("writer panicked"))?;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(matches!(
            chain.committed_submission(Hash256::default()),
            Err(ApplyError::Shutdown)
        ));
        Ok(())
    }
}
