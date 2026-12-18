use crate::chain::{OwnedTransitionAuthorityGuard, TipSnapshot};
use crate::window::EpochState;
use crate::{
    ApplyError, ChainTransition, Chainstate, ConnectOutcome, HeaderAdmissionError,
    HeaderAdmissionOutcome, WindowApplyDisposition, WindowApplyError,
};
use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Header};
use parking_lot::{ArcRwLockReadGuard, RawRwLock};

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

/// A live epoch owns chain mutation and observer settlement until it commits or refuses work.
/// Dropping it before settlement closes the chain for recovery.
pub struct HeldEpoch<O: ConnectObserver> {
    state: EpochState,
    change: Option<O::Change>,
    observer: O,
    _transition: OwnedTransitionAuthorityGuard,
    _admission: ArcRwLockReadGuard<RawRwLock, ()>,
    chainstate: std::sync::Arc<Chainstate>,
}

impl<O: ConnectObserver> HeldEpoch<O> {
    /// Pass the verified prefix first, followed by the new blocks.
    pub fn connect_window(
        &mut self,
        payloads: &[&BlockImage],
    ) -> ConnectResult<Vec<ConnectOutcome>, O::Error> {
        if self.change.is_none() {
            return Err(uncommitted(ApplyError::Shutdown));
        }
        if !self.state.matches_prefix(payloads) {
            return Err(self.refuse_prefix());
        }
        let added = &payloads[self.state.len()..];
        let applied = self.state.connect(&self.chainstate, added);
        let applied = self.chainstate.capture_window(payloads, applied);
        match settle_followers(&self.chainstate, payloads, &self.observer, applied) {
            Ok(committed) => {
                self.state.bind_held_suffix(added);
                Ok(committed)
            }
            Err(error) => {
                if error.disposition == WindowApplyDisposition::Fatal {
                    self.state.abandon(&self.chainstate);
                }
                self.finish(Err(error))
            }
        }
    }

    /// Pass the verified prefix. The reservation stays active through observer settlement.
    pub fn commit(
        mut self,
        payloads: &[&BlockImage],
    ) -> ConnectResult<Vec<ConnectOutcome>, O::Error> {
        if !self.state.matches_prefix(payloads) {
            return Err(self.refuse_prefix());
        }
        let applied = self.state.close(&self.chainstate);
        let applied = self.chainstate.capture_window(payloads, applied);
        let result = settle_followers(&self.chainstate, payloads, &self.observer, applied);
        self.finish(result)
    }

    #[must_use]
    pub fn tip(&self) -> Option<&TipSnapshot> {
        self.state.tip()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.state.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state.is_empty()
    }

    #[must_use]
    pub fn contended(&self) -> bool {
        self.chainstate.chain_transition.contended() || self.chainstate.admission.exclusive_wanted()
    }

    pub fn admit_headers(
        &self,
        headers: &[Header],
    ) -> Result<HeaderAdmissionOutcome, HeaderAdmissionError> {
        if self.change.is_none() {
            return Err(HeaderAdmissionError::Refused(ApplyError::Shutdown));
        }
        self.chainstate.admit_headers_held(headers)
    }

    fn finish(
        &mut self,
        result: ConnectResult<Vec<ConnectOutcome>, O::Error>,
    ) -> ConnectResult<Vec<ConnectOutcome>, O::Error> {
        match self.change.take() {
            Some(change) => finish_connect(&self.chainstate, &self.observer, change, result),
            None => result,
        }
    }

    fn refuse_prefix(&mut self) -> WindowApplyError<ConnectFailure<O::Error>> {
        self.state.abandon(&self.chainstate);
        self.chainstate.fail_closed_for_recovery();
        drop(self.change.take());
        refused(
            Vec::new(),
            Box::default(),
            ConnectFailure::Apply(ApplyError::EpochPrefixMismatch),
            WindowApplyDisposition::Fatal,
        )
    }
}

impl<O: ConnectObserver> Drop for HeldEpoch<O> {
    fn drop(&mut self) {
        if self.change.is_some() || std::thread::panicking() {
            self.state.abandon(&self.chainstate);
            self.chainstate.fail_closed_for_recovery();
        }
    }
}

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
    pub fn hold_epoch<O: ConnectObserver>(
        self: &std::sync::Arc<Self>,
        observer: O,
    ) -> ConnectResult<HeldEpoch<O>, O::Error> {
        if self.shutdown.reader().is_triggered() {
            return Err(uncommitted(ApplyError::Shutdown));
        }
        let admission = self.admission.enter_owned().map_err(uncommitted)?;
        let transition = self.chain_transition.lock_owned();
        self.admission.ensure_open().map_err(uncommitted)?;
        if self.shutdown.reader().is_triggered() {
            return Err(uncommitted(ApplyError::Shutdown));
        }
        let change = observer.begin().map_err(uncommitted)?;
        Ok(HeldEpoch {
            state: EpochState::new(self),
            change: Some(change),
            observer,
            _transition: transition,
            _admission: admission,
            chainstate: std::sync::Arc::clone(self),
        })
    }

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
    let result = settle_followers(
        chain,
        payloads,
        observer,
        transition.connect_window(payloads),
    );
    finish_connect(chain, observer, change, result)
}

fn settle_followers<O: ConnectObserver>(
    chain: &Chainstate,
    payloads: &[&BlockImage],
    observer: &O,
    result: Result<Vec<ConnectOutcome>, WindowApplyError>,
) -> ConnectResult<Vec<ConnectOutcome>, O::Error> {
    let (committed, failure) = match result {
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

fn finish_connect<O: ConnectObserver>(
    chain: &Chainstate,
    observer: &O,
    change: O::Change,
    result: ConnectResult<Vec<ConnectOutcome>, O::Error>,
) -> ConnectResult<Vec<ConnectOutcome>, O::Error> {
    if result
        .as_ref()
        .is_err_and(|error| error.disposition == WindowApplyDisposition::Fatal)
    {
        return result;
    }
    let Err(source) = observer.finish(change) else {
        return result;
    };
    chain.fail_closed_for_recovery();
    let (committed, invalidated) = match result {
        Ok(committed) => (committed, Box::default()),
        Err(error) => (error.committed, error.invalidated),
    };
    Err(refused(
        committed,
        invalidated,
        ConnectFailure::Settlement(source),
        WindowApplyDisposition::Fatal,
    ))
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

    // SYNC-02, SYNC-03
    #[test]
    fn epoch_refuses_different_bytes_for_a_held_header() -> TestResult {
        let chain = Arc::new(handles(Network::Regtest, Arc::new(UtxoSet::new())));
        let genesis = Network::Regtest.genesis_block();
        let block = mined_regtest_child_at(genesis.block_hash(), 1)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        let prior = chain.durable_head.load()?;
        let mut different = block.clone();
        different
            .txs
            .push(crate::chain::regtest_fixture::coinbase(2));
        let block = BlockImage::from_local(block);
        let different = BlockImage::from_local(different);
        assert_eq!(block.block_hash(), different.block_hash());
        let mut epoch = chain
            .hold_epoch(Fence::default())
            .map_err(|_| TestError::Missing("epoch reservation"))?;
        let staged = epoch
            .connect_window(&[&block])
            .map_err(|_| TestError::Missing("staged block"))?;
        assert!(staged.is_empty());
        assert_eq!(epoch.tip().map(|tip| tip.hash), Some(block.block_hash().0));
        let refused = epoch.commit(&[&different]);
        assert!(matches!(
            refused,
            Err(error) if error.disposition == WindowApplyDisposition::Fatal
                && error.committed.is_empty()
                && matches!(
                    *error.source,
                    ConnectFailure::Apply(ApplyError::EpochPrefixMismatch)
                )
        ));
        assert_eq!(chain.durable_head.load()?, prior);
        assert_eq!(chain.applied_tip_snapshot().map(|tip| tip.height), Some(0));
        assert!(chain.is_closed_for_recovery());
        Ok(())
    }

    // SYNC-02, SYNC-04
    #[test]
    fn epoch_refuses_a_witness_swap_before_extending_the_prefix() -> TestResult {
        let chain = Arc::new(handles(Network::Regtest, Arc::new(UtxoSet::new())));
        let genesis = Network::Regtest.genesis_block();
        let block = crate::test_fixtures::witness_child(genesis.block_hash(), 1)?;
        let child = BlockImage::from_local(mined_regtest_child_at(block.block_hash(), 2)?);
        chain.apply_block(&BlockImage::from_local(genesis))?;
        let prior = chain.durable_head.load()?;
        let mut altered = block.clone();
        altered.txs[0].inputs[0].witness =
            bitcoin_rs_consensus::primitives::Witness::from_stack(vec![vec![1; 32]]);
        let valid = BlockImage::from_local(block);
        let altered = BlockImage::from_local(altered);
        assert_eq!(valid.block_hash(), altered.block_hash());
        assert_eq!(valid.tx(0).txid(), altered.tx(0).txid());
        assert_eq!(valid.bytes().len(), altered.bytes().len());
        assert_ne!(valid.tx(0).wtxid(), altered.tx(0).wtxid());
        let mut epoch = chain
            .hold_epoch(Fence::default())
            .map_err(|_| TestError::Missing("epoch reservation"))?;
        let staged = epoch
            .connect_window(&[&valid])
            .map_err(|_| TestError::Missing("staged witness block"))?;
        assert!(staged.is_empty());
        let refused = epoch.connect_window(&[&altered, &child]);
        assert!(matches!(
            refused,
            Err(error) if error.disposition == WindowApplyDisposition::Fatal
                && error.committed.is_empty()
                && matches!(
                    *error.source,
                    ConnectFailure::Apply(ApplyError::EpochPrefixMismatch)
                )
        ));
        assert!(epoch.is_empty());
        assert_eq!(chain.coins.dirty_bytes(), 0);
        assert_eq!(chain.durable_head.load()?, prior);
        assert_eq!(chain.applied_tip_snapshot().map(|tip| tip.height), Some(0));
        assert!(chain.is_closed_for_recovery());
        Ok(())
    }

    // BUD-06, SYNC-02, SYNC-05
    #[test]
    fn held_epoch_releases_old_images_and_commits_independent_identical_bytes() -> TestResult {
        let mut chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        chain.block_body_store = Some(Arc::new(crate::test_support::MemoryBodies::default()));
        chain.set_capture_flags(true, false);
        let chain = Arc::new(chain);
        let genesis = Network::Regtest.genesis_block();
        let first = mined_regtest_child_at(genesis.block_hash(), 1)?;
        let second = mined_regtest_child_at(first.block_hash(), 2)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        let replacement = BlockImage::from_local(first.clone());
        let tail = BlockImage::from_local(second.clone());
        let first_owner = Arc::new(());
        let second_owner = Arc::new(());
        let first_pin = Arc::downgrade(&first_owner);
        let second_pin = Arc::downgrade(&second_owner);
        let first = BlockImage::from_local(first)
            .with_owned_backing(|_| Ok::<_, TestError>(first_owner))?;
        let second = BlockImage::from_local(second)
            .with_owned_backing(|_| Ok::<_, TestError>(second_owner))?;
        let mut epoch = chain
            .hold_epoch(Fence::default())
            .map_err(|_| TestError::Missing("epoch reservation"))?;
        let staged = epoch
            .connect_window(&[&first])
            .map_err(|_| TestError::Missing("first window"))?;
        assert!(staged.is_empty());
        drop(first);
        assert!(first_pin.upgrade().is_some());
        let staged = epoch
            .connect_window(&[&replacement, &second])
            .map_err(|_| TestError::Missing("independent prefix"))?;
        assert!(staged.is_empty());
        drop(second);
        assert!(first_pin.upgrade().is_none());
        assert!(second_pin.upgrade().is_some());
        let committed = epoch
            .commit(&[&replacement, &tail])
            .map_err(|_| TestError::Missing("independent close"))?;
        assert!(second_pin.upgrade().is_none());
        assert_eq!(committed.len(), 2);
        for (outcome, image) in committed.iter().zip([&replacement, &tail]) {
            assert_eq!(outcome.hash, image.block_hash().0);
            assert_eq!(&outcome.block_bytes, image.bytes());
            assert_eq!(
                outcome.raw_txs.as_deref(),
                Some([image.tx(0).span_bytes().to_vec()].as_slice())
            );
        }
        assert_eq!(
            chain.durable_head.load()?.map(|head| head.tip),
            Some(tail.block_hash().0)
        );
        assert!(!chain.is_closed_for_recovery());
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
