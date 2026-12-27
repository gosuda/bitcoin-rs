use bitcoin_rs_consensus::latch::{LatchReader, LatchWriter};
use bitcoin_rs_consensus::primitives::{
    Block, BlockHash, Hash256, OutPoint, Tx, Txid, deserialize, unix_time_secs,
};
use bitcoin_rs_index::CapabilitySnapshot;
use bitcoin_rs_index::IndexCapability;
use bitcoin_rs_index::ScriptHash;
use bitcoin_rs_index::query_api::{
    Answer, ScriptIndexSnapshot, SpendingRecord, TxQueryError, TxUnavailableCause,
};
use bitcoin_rs_mempool::{FeeRate, LocalOrigin, MempoolStats, MutationResult};
pub(crate) use bitcoin_rs_wire::context::SyncProgress;
use bitcoin_rs_wire::context::{ChainAdmissionView, DEFAULT_MAX_RAW_TX_FEE_RATE_SAT_PER_KVB};
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::thread;
use std::time::Instant;
use thiserror::Error;

use crate::lifecycle::{NodeServices, TeardownMode, start_node};
use crate::run::RunError;
use crate::state::NodeState;
use bitcoin_rs_chain::events::ChainSnapshot;

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("node startup failed: {0}")]
    Startup(String),
    #[error("node shutdown failed: {0}")]
    Shutdown(String),
    #[error("chainstate closed for recovery; a supervisor restart must replay the durable state")]
    ClosedForRecovery,
    #[error("node capability unavailable: {0}")]
    Unavailable(String),
    #[error("node object not found: {0}")]
    NotFound(String),
    #[error("transaction broadcast failed: {0}")]
    Broadcast(String),
}

pub struct Node {
    pub(crate) state: NodeState,
    pub(crate) services: Option<NodeServices>,
    pub(crate) context: Arc<bitcoin_rs_wire::context::Context>,
}

type Job = Box<dyn FnOnce() + Send>;

pub(crate) struct EmbeddingWorker {
    jobs: crossbeam_channel::Sender<Job>,
    cancellation: LatchWriter,
    finished: crossbeam_channel::Receiver<()>,
    thread: thread::JoinHandle<()>,
}

impl EmbeddingWorker {
    const MAX_PENDING: usize = 16;

    fn start(context: Arc<bitcoin_rs_wire::context::Context>) -> std::io::Result<Self> {
        let (jobs, receiver) = crossbeam_channel::bounded::<Job>(Self::MAX_PENDING);
        let cancellation = LatchWriter::new();
        let stop = cancellation.reader();
        let (exit, finished) = crossbeam_channel::bounded(0);
        let thread = thread::Builder::new()
            .name("bitcoin-rs-embed".into())
            .spawn(move || {
                for job in receiver {
                    if stop.is_triggered() {
                        break;
                    }
                    job();
                }
                drop(context);
                drop(exit);
            })?;
        Ok(Self {
            jobs,
            cancellation,
            finished,
            thread,
        })
    }

    fn submit(&self, job: Job) -> Result<(), NodeError> {
        self.jobs.try_send(job).map_err(|error| match error {
            crossbeam_channel::TrySendError::Full(_) => {
                NodeError::Unavailable("embedded request queue is full".into())
            }
            crossbeam_channel::TrySendError::Disconnected(_) => {
                NodeError::Unavailable("embedded request worker stopped".into())
            }
        })
    }

    async fn request<T: Send + 'static>(
        &self,
        work: impl FnOnce(&LatchReader) -> Result<T, NodeError> + Send + 'static,
    ) -> Result<T, NodeError> {
        let stop = self.cancellation.reader();
        Placement::Request(self).run(move || work(&stop)).await
    }

    pub(crate) fn stop(
        self,
        deadline: Instant,
    ) -> Result<thread::Result<()>, thread::JoinHandle<()>> {
        self.cancellation.trigger();
        drop(self.jobs);
        if matches!(
            self.finished.recv_deadline(deadline),
            Err(crossbeam_channel::RecvTimeoutError::Timeout)
        ) {
            return Err(self.thread);
        }
        Ok(self.thread.join())
    }
}

fn check_request(stop: &LatchReader) -> Result<(), NodeError> {
    if stop.is_triggered() {
        return Err(NodeError::Unavailable("embedded request cancelled".into()));
    }
    Ok(())
}

enum Placement<'a> {
    Startup,
    Shutdown,
    Request(&'a EmbeddingWorker),
}

struct Completion<T> {
    result: Option<thread::Result<Result<T, NodeError>>>,
    waker: Option<Waker>,
}

impl Placement<'_> {
    async fn run<T: Send + 'static>(
        self,
        work: impl FnOnce() -> Result<T, NodeError> + Send + 'static,
    ) -> Result<T, NodeError> {
        let reply = Arc::new(parking_lot::Mutex::new(Completion {
            result: None,
            waker: None,
        }));
        let receiver = Arc::downgrade(&reply);
        let cancellable = !matches!(self, Self::Shutdown);
        let job = move || {
            if cancellable && receiver.strong_count() == 0 {
                return;
            }
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
            if let Some(reply) = receiver.upgrade() {
                let waker = {
                    let mut state = reply.lock();
                    state.result = Some(result);
                    state.waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            }
        };
        match self {
            Self::Request(worker) => worker.submit(Box::new(job))?,
            Self::Startup | Self::Shutdown => {
                thread::Builder::new()
                    .name("bitcoin-rs-embed-lifecycle".into())
                    .spawn(job)
                    .map_err(|error| {
                        if matches!(self, Self::Startup) {
                            NodeError::Startup(error.to_string())
                        } else {
                            NodeError::Shutdown(error.to_string())
                        }
                    })?;
            }
        }
        let result = std::future::poll_fn(|cx| {
            let mut state = reply.lock();
            if let Some(result) = state.result.take() {
                return Poll::Ready(result);
            }
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await;
        result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    }
}

impl Node {
    pub async fn start(
        config: crate::NodeConfig,
        runtime: crate::RuntimeInputs,
    ) -> Result<Self, NodeError> {
        Placement::Startup
            .run(move || {
                let mut node = start_node(config, runtime, false)
                    .map_err(|error| NodeError::Startup(error.to_string()))?;
                let services = node
                    .services
                    .as_mut()
                    .ok_or_else(|| NodeError::Startup("node services unavailable".into()))?;
                services.embedding = Some(
                    EmbeddingWorker::start(Arc::clone(&node.context))
                        .map_err(|error| NodeError::Startup(error.to_string()))?,
                );
                Ok(node)
            })
            .await
    }

    fn worker(&self) -> Result<&EmbeddingWorker, NodeError> {
        self.services
            .as_ref()
            .and_then(|services| services.embedding.as_ref())
            .ok_or_else(|| NodeError::Unavailable("embedded request worker is not running".into()))
    }

    #[must_use]
    pub fn snapshot(&self) -> ChainSnapshot {
        self.state.chainstate().chain_snapshot()
    }

    pub fn mining_control(&self) -> Result<&dyn bitcoin_rs_wire::mining::MiningControl, NodeError> {
        self.context
            .mining
            .mining_control
            .as_deref()
            .ok_or_else(|| NodeError::Unavailable("mining control is not attached".to_owned()))
    }

    #[must_use]
    pub fn capabilities(&self) -> CapabilitySnapshot {
        bitcoin_rs_index::txindex_snapshot(Some(self.state.derived_index_status().as_ref()))
    }

    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.state.readiness().is_ready()
    }

    #[must_use]
    pub fn sync_progress(&self) -> SyncProgress {
        self.context.chain.sync_progress()
    }

    pub async fn block_by_hash(&self, hash: BlockHash) -> Result<Option<Block>, NodeError> {
        let context = Arc::clone(&self.context);
        self.worker()?
            .request(move |stop| {
                let hash = Hash256::from(hash);
                let Some(record) = context.chain.block_by_hash(hash) else {
                    return Ok(None);
                };
                check_request(stop)?;
                let bytes = match context.chain.block_body_bytes(&record) {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => {
                        return Err(NodeError::Unavailable(format!(
                            "block body pruned for {hash}"
                        )));
                    }
                    Err(error) => {
                        return Err(NodeError::Unavailable(format!(
                            "block body unreadable for {hash}: {error}"
                        )));
                    }
                };
                check_request(stop)?;
                let block = deserialize::<Block>(&bytes).map_err(|error| {
                    NodeError::Unavailable(format!("block body decode failed: {error}"))
                })?;
                if block.block_hash() != record.hash {
                    return Err(NodeError::Unavailable(format!(
                        "block body identity mismatch for {hash}"
                    )));
                }
                Ok(Some(block))
            })
            .await
    }

    pub fn transaction_at_prefix(
        &self,
        txid: &Txid,
    ) -> Result<Answer<Option<(u32, Tx)>>, TxQueryError> {
        let Some(adapter) = self.state.historical_index_adapter() else {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::CapabilityDisabled(IndexCapability::TxLookup),
            ));
        };
        adapter.transaction_at_prefix(txid)
    }

    pub fn script_history_at_prefix(
        &self,
        script: ScriptHash,
    ) -> Result<Answer<ScriptIndexSnapshot>, TxQueryError> {
        let Some(adapter) = self.state.historical_index_adapter() else {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::CapabilityDisabled(IndexCapability::ScriptHistory),
            ));
        };
        adapter.script_history_at_prefix(script)
    }

    pub fn spender_at_prefix(
        &self,
        outpoint: OutPoint,
    ) -> Result<Answer<Option<SpendingRecord>>, TxQueryError> {
        let Some(adapter) = self.state.historical_index_adapter() else {
            return Err(TxQueryError::Unavailable(
                TxUnavailableCause::CapabilityDisabled(IndexCapability::ScriptHistory),
            ));
        };
        adapter.spender_at_prefix(outpoint)
    }

    pub async fn tx_by_id(&self, txid: Txid) -> Result<Tx, NodeError> {
        let pool = self.state.mempool_reader();
        let index = self.state.esplora_derived_index_query();
        self.worker()?
            .request(move |stop| {
                let pooled = pool
                    .read_until_cancelled(stop)
                    .ok_or_else(|| NodeError::Unavailable("embedded request cancelled".into()))?
                    .transaction_by_txid(&txid);
                check_request(stop)?;
                if let Some(tx) = pooled {
                    return Ok((*tx).clone());
                }
                let Some(query) = index else {
                    return Err(NodeError::Unavailable(
                        "confirmed transaction lookup requires txindex or scriptindex".to_owned(),
                    ));
                };
                match query.transaction(&txid) {
                    Ok(Some(tx)) => Ok(tx),
                    Ok(None) => Err(NodeError::NotFound(format!("transaction {txid}"))),
                    Err(error) => Err(NodeError::Unavailable(error.to_string())),
                }
            })
            .await
    }

    #[must_use]
    pub fn mempool_info(&self) -> MempoolStats {
        self.state.mempool_reader().read().stats()
    }

    #[must_use]
    pub fn fee_estimate(&self, confirmation_target_blocks: u32) -> Option<FeeRate> {
        self.state
            .mempool_reader()
            .read()
            .estimate_fee_rate(confirmation_target_blocks)
    }

    pub async fn broadcast(&self, tx: Tx) -> Result<MutationResult, NodeError> {
        let chainstate = self.state.chainstate();
        let gateway = self.state.mempool_gateway();
        self.worker()?
            .request(move |stop| {
                let chain = ChainAdmissionView::new(
                    chainstate.utxo_reader(),
                    chainstate.applied_tip_reader(),
                    chainstate.block_tree_reader(),
                    chainstate.network(),
                    chainstate.rule_profile(),
                );
                check_request(stop)?;
                gateway
                    .submit_local_transaction(
                        Arc::new(tx),
                        LocalOrigin::Rpc,
                        Some(DEFAULT_MAX_RAW_TX_FEE_RATE_SAT_PER_KVB),
                        unix_time_secs(),
                        &chain,
                    )
                    .map_err(|error| NodeError::Broadcast(error.to_string()))
            })
            .await
    }

    pub async fn broadcast_package(&self, txs: Vec<Tx>) -> Result<MutationResult, NodeError> {
        let chainstate = self.state.chainstate();
        let gateway = self.state.mempool_gateway();
        self.worker()?
            .request(move |stop| {
                let chain = ChainAdmissionView::new(
                    chainstate.utxo_reader(),
                    chainstate.applied_tip_reader(),
                    chainstate.block_tree_reader(),
                    chainstate.network(),
                    chainstate.rule_profile(),
                );
                check_request(stop)?;
                gateway
                    .submit_local_package(
                        txs,
                        LocalOrigin::Rpc,
                        Some(DEFAULT_MAX_RAW_TX_FEE_RATE_SAT_PER_KVB),
                        unix_time_secs(),
                        &chain,
                    )
                    .map_err(|error| NodeError::Broadcast(error.to_string()))
            })
            .await
    }

    /// Dispatches clean shutdown on the first poll. Once dispatched, shutdown
    /// continues if the caller drops the future. Dropping an unpolled future
    /// drops the node without publishing a clean checkpoint.
    pub async fn shutdown(self) -> Result<(), NodeError> {
        Placement::Shutdown
            .run(move || self.shutdown_blocking())
            .await
    }

    pub(crate) fn shutdown_blocking(mut self) -> Result<(), NodeError> {
        let Some(services) = self.services.as_mut() else {
            return Err(NodeError::Shutdown("node was already shut down".to_owned()));
        };
        let result = services
            .teardown(Some(&mut self.state), TeardownMode::CleanShutdown)
            .map_err(|error| match error {
                RunError::ClosedForRecovery => NodeError::ClosedForRecovery,
                other => NodeError::Shutdown(other.to_string()),
            });
        self.services = None;
        result
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(services) = self.services.as_mut() {
            if let Err(error) = services.teardown(Some(&mut self.state), TeardownMode::StartupAbort)
            {
                tracing::warn!(%error, "dropped embedded node; teardown reported an error");
            }
            self.services = None;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::future::Future;

    use super::*;
    use crate::NodeConfig;
    use bitcoin_rs_consensus::primitives::{
        Amount, LockTime, Network, OutPoint, Script, Sequence, TxIn, TxOut, Witness,
    };
    use bitcoin_rs_mempool::standardness::AcceptanceRejectReason;
    use bitcoin_rs_mempool::{MempoolEntry, MempoolObserver};
    use bitcoin_rs_storage::utxo::contract::{BlockChanges, UtxoAdd};
    use parking_lot::Mutex;

    use bitcoin_rs_wire::zmq::MempoolSequenceObserver;
    use bitcoin_rs_wire::zmq::{SequenceEvent, ZmqPublisher};

    fn block_on<F: Future>(future: F) -> F::Output {
        use std::task::{Context, Poll, Waker};

        let mut future = std::pin::pin!(future);

        struct Caller(thread::Thread);

        impl std::task::Wake for Caller {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }

        let waker = Waker::from(Arc::new(Caller(thread::current())));
        let mut cx = Context::from_waker(&waker);
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(output) => return output,
                Poll::Pending => thread::park(),
            }
        }
    }

    #[derive(Default)]
    struct RecordingSequencePublisher {
        sequence_events: Mutex<Vec<SequenceEvent>>,
    }

    impl core::fmt::Debug for RecordingSequencePublisher {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("RecordingSequencePublisher")
        }
    }

    impl ZmqPublisher for RecordingSequencePublisher {
        fn wants_notifications(&self) -> bool {
            true
        }

        fn wants_rawtx(&self) -> bool {
            false
        }

        fn wants_rawblock(&self) -> bool {
            false
        }

        fn publish_hashblock(&self, _hash: Hash256) {}

        fn publish_hashtx(&self, _txid: Txid) {}

        fn publish_rawblock(&self, _bytes: &[u8]) {}

        fn publish_rawtx(&self, _bytes: &[u8]) {}

        fn publish_sequence(&self, event: SequenceEvent) {
            self.sequence_events.lock().push(event);
        }
    }

    fn embedded_config(data_dir: &std::path::Path) -> NodeConfig {
        let mut config = NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = data_dir.to_path_buf();
        config.p2p.listen.clear();
        config.rpc.bind = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        config.observability.metrics_bind = None;
        config
    }

    // EMB-02, EMB-07
    #[test]
    fn cancelled_queued_requests_never_run_and_overload_does_not_park() {
        use std::time::Duration;

        let worker = EmbeddingWorker::start(Arc::default()).expect("spawn worker");
        let (release, gate) = crossbeam_channel::bounded::<()>(1);
        let (started, entered) = crossbeam_channel::bounded(1);
        worker
            .submit(Box::new(move || {
                started.send(()).expect("start");
                let _ = gate.recv_timeout(Duration::from_secs(5));
            }))
            .expect("hold worker");
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("worker started");
        let (published, results) = crossbeam_channel::bounded(EmbeddingWorker::MAX_PENDING);
        let mut cx = std::task::Context::from_waker(Waker::noop());
        for _ in 0..EmbeddingWorker::MAX_PENDING {
            let published = published.clone();
            let mut queued = std::pin::pin!(Placement::Request(&worker).run(move || {
                published.try_send(()).expect("queued mutation");
                Ok(())
            }));
            assert!(queued.as_mut().poll(&mut cx).is_pending());
        }
        {
            let mut overflow = std::pin::pin!(Placement::Request(&worker).run(|| Ok(())));
            assert!(matches!(
                overflow.as_mut().poll(&mut cx),
                Poll::Ready(Err(NodeError::Unavailable(_)))
            ));
        }
        release.send(()).expect("release worker");
        worker
            .stop(Instant::now() + Duration::from_secs(5))
            .expect("worker stopped before the deadline")
            .expect("drain worker");
        assert!(results.is_empty(), "cancelled work must not publish");
    }

    // EMB-01, EMB-07
    #[test]
    fn stopping_a_running_request_cancels_it_and_retains_an_overdue_worker() {
        use std::time::Duration;

        let context = Arc::new(bitcoin_rs_wire::context::Context::new());
        let owner = Arc::downgrade(&context);
        let worker = EmbeddingWorker::start(context).expect("spawn worker");
        let (started, entered) = crossbeam_channel::bounded(1);
        let (release, gate) = crossbeam_channel::bounded(1);
        let (cancelled, observed) = crossbeam_channel::bounded(1);
        let bound = Duration::from_secs(2);
        {
            let mut request = std::pin::pin!(worker.request(move |stop| {
                started.send(()).expect("start");
                let _ = stop.closed().recv_timeout(bound);
                cancelled.send(stop.is_triggered()).expect("cancellation");
                let _ = gate.recv_timeout(bound);
                Ok(())
            }));
            let mut cx = std::task::Context::from_waker(Waker::noop());
            assert!(request.as_mut().poll(&mut cx).is_pending());
            entered.recv_timeout(bound).expect("worker started");
        }
        let overdue = worker
            .stop(Instant::now())
            .expect_err("worker still blocked");
        assert!(observed.recv_timeout(bound).expect("wake running request"));
        assert!(owner.upgrade().is_some());
        release.send(()).expect("release");
        overdue.join().expect("join overdue work");
        assert!(owner.upgrade().is_none());
    }

    // EMB-01, EMB-06
    #[test]
    fn stopping_a_lookup_interrupts_the_mempool_lock_wait() {
        use std::time::Duration;

        let worker = EmbeddingWorker::start(Arc::default()).expect("spawn worker");
        let pool = bitcoin_rs_mempool::MempoolReader::new(Arc::new(parking_lot::RwLock::new(
            bitcoin_rs_mempool::Mempool::new(bitcoin_rs_mempool::MempoolLimits::default()),
        )));
        let reader = pool.clone();
        let lock = pool.write();
        let (started, entered) = crossbeam_channel::bounded(1);
        let (result, cancelled) = crossbeam_channel::bounded(1);
        {
            let mut future = std::pin::pin!(worker.request(move |stop| {
                started.send(()).expect("signal entry");
                result
                    .send(reader.read_until_cancelled(stop).is_none())
                    .expect("report lookup");
                Ok(())
            }));
            let mut cx = std::task::Context::from_waker(Waker::noop());
            assert!(future.as_mut().poll(&mut cx).is_pending());
            entered
                .recv_timeout(Duration::from_secs(2))
                .expect("worker entered lookup");
        }
        let joined = worker.stop(Instant::now() + Duration::from_secs(2));
        drop(lock);
        joined
            .expect("lookup must stop before the writer exits")
            .expect("join lookup");
        assert_eq!(cancelled.try_recv(), Ok(true));
    }

    // EMB-02, EMB-06
    #[test]
    fn pending_lookup_yields_and_wakes_the_callers_executor() {
        use std::time::Duration;

        let dir = tempfile::tempdir().expect("tempdir");
        let config = embedded_config(&dir.path().join("node"));
        let node = block_on(Node::start(config, crate::RuntimeInputs::default()))
            .expect("embedded node starts");

        let pool = node.state.mempool();
        let writer = pool.write();
        let txid = Txid(Hash256::from_le_bytes(&[0x82; 32]));

        struct Notify(std::sync::mpsc::SyncSender<()>);

        impl std::task::Wake for Notify {
            fn wake(self: Arc<Self>) {
                let _ = self.0.try_send(());
            }
        }

        std::thread::scope(|scope| {
            let (first_poll_tx, first_poll_rx) = std::sync::mpsc::sync_channel(1);
            let (wake_tx, wake_rx) = std::sync::mpsc::sync_channel(1);
            let node = &node;

            let handle = scope.spawn(move || {
                let waker = std::task::Waker::from(Arc::new(Notify(wake_tx)));
                let mut cx = std::task::Context::from_waker(&waker);
                let mut future = std::pin::pin!(node.tx_by_id(txid));
                let poll = future.as_mut().poll(&mut cx);
                let _ = first_poll_tx.send(poll.is_pending());
                match poll {
                    std::task::Poll::Pending => {
                        wake_rx
                            .recv_timeout(Duration::from_secs(3))
                            .expect("pending lookup must wake its caller");
                        block_on(future)
                    }
                    std::task::Poll::Ready(result) => result,
                }
            });

            let first_poll = first_poll_rx.recv_timeout(Duration::from_secs(3));
            drop(writer);
            assert_eq!(
                first_poll,
                Ok(true),
                "lookup must yield Pending while the mempool write lock is held"
            );

            let result = handle.join().expect("lookup thread must not panic");
            assert!(
                matches!(result, Err(NodeError::Unavailable(_))),
                "a missing transaction without a confirmed index must be Unavailable"
            );
        });

        block_on(node.shutdown()).expect("clean shutdown");
    }

    fn fund_spends(node: &Node, prevouts: &[OutPoint]) -> impl Fn(OutPoint) -> Tx + use<> {
        let mut op_true_p2wsh = vec![0x00, 0x20];
        op_true_p2wsh.extend_from_slice(&[
            0x4a, 0xe8, 0x15, 0x72, 0xf0, 0x6e, 0x1b, 0x88, 0xfd, 0x5c, 0xed, 0x7a, 0x1a, 0x00,
            0x09, 0x45, 0x43, 0x2e, 0x83, 0xe1, 0x55, 0x1e, 0x6f, 0x72, 0x1e, 0xe9, 0xc0, 0x0b,
            0x8c, 0xc3, 0x32, 0x60,
        ]);
        let mut changes = BlockChanges::default();
        for &prevout in prevouts {
            changes.add(UtxoAdd::new(
                prevout,
                TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: Script::from_bytes(op_true_p2wsh.clone()),
                },
                false,
                1,
            ));
        }
        bitcoin_rs_storage::utxo::contract::populate_block_changes(
            node.state.chainstate().coins(),
            &changes,
        )
        .map_err(|error| format!("fixture utxo commit failed: {error}"))
        .expect("fixture utxo commit");
        move |previous_output: OutPoint| Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output,
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_stack(vec![vec![0x51]]),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(92_000),
                script_pubkey: Script::from_bytes(op_true_p2wsh.clone()),
            }],
        }
    }

    // EMB-01, EMB-05, EMB-07
    #[test]
    fn shutdown_times_out_but_keeps_the_directory_locked_during_broadcast() {
        use std::time::Duration;

        use bitcoin_rs_storage::data_dir_lock::{DataDirLock, DataDirLockError};
        use crossbeam_channel::bounded;

        struct BlockedObserver {
            entered: crossbeam_channel::Sender<()>,
            release: crossbeam_channel::Receiver<()>,
        }

        impl MempoolObserver for BlockedObserver {
            fn on_mutation(&self, _: &bitcoin_rs_mempool::MutationEnvelope) {
                let _ = self.entered.try_send(());
                let _ = self.release.recv_timeout(Duration::from_secs(30));
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = embedded_config(&dir.path().join("node"));
        config.persist_mempool = true;
        let (entered, stalled) = bounded(1);
        let (resume, release) = bounded::<()>(1);
        let observer = Arc::new(BlockedObserver { entered, release });
        let node = block_on(Node::start(
            config.clone(),
            crate::RuntimeInputs::default().with_mempool_observer(observer),
        ))
        .expect("embedded node starts");
        assert!(
            node.state
                .publish_checkpoint()
                .expect("seed checkpoint")
                .is_some()
        );
        let current = config.data_dir.join("chainstate-checkpoints/CURRENT");
        let previous = std::fs::read(&current).expect("checkpoint generation");
        let prevout = OutPoint::new(Txid(Hash256::from_le_bytes(&[0x5A; 32])), 0);
        let tx = fund_spends(&node, &[prevout])(prevout);
        let txid = tx.txid();
        let bound = Duration::from_secs(5);
        {
            let mut broadcast = std::pin::pin!(node.broadcast(tx));
            let mut cx = std::task::Context::from_waker(Waker::noop());
            assert!(broadcast.as_mut().poll(&mut cx).is_pending());
            stalled.recv_timeout(bound).expect("observer entered");
            assert!(node.state.mempool_reader().read().contains_txid(&txid));
        }

        let (completed, result) = bounded(1);
        let shutdown = thread::spawn(move || {
            let _ = completed.send(block_on(node.shutdown()));
        });
        let outcome = result.recv_timeout(crate::lifecycle::DRAIN_DEADLINE + bound);
        let locked = matches!(
            DataDirLock::acquire(&config.data_dir),
            Err(DataDirLockError::InUse { .. })
        );
        drop(resume);
        shutdown.join().expect("shutdown thread");
        let error = outcome.expect("shutdown waited for the blocked observer");
        assert!(matches!(
            error,
            Err(NodeError::Shutdown(reason)) if reason.contains("embedded requests")
        ));
        assert!(locked, "the running broadcast must still own its stores");

        let deadline = Instant::now() + bound;
        loop {
            match DataDirLock::acquire(&config.data_dir) {
                Err(DataDirLockError::InUse { .. }) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Ok(_) => break,
                Err(error) => panic!("broadcast did not release the directory: {error}"),
            }
        }
        assert_eq!(std::fs::read(current).expect("checkpoint"), previous);
        assert!(!config.data_dir.join("fee-estimator-history.dat").exists());
        assert!(
            !config
                .data_dir
                .join(bitcoin_rs_mempool::snapshot::FILE_NAME)
                .exists()
        );
        let reopened = block_on(Node::start(config, crate::RuntimeInputs::default()))
            .expect("reopen after the callback exits");
        block_on(reopened.shutdown()).expect("clean restart");
    }

    // EMB-05, EMB-07, MPL-04
    #[test]
    fn expired_broadcast_cannot_commit_after_shutdown_returns() {
        use std::sync::mpsc;
        use std::time::Duration;

        struct ResetPark;
        impl Drop for ResetPark {
            fn drop(&mut self) {
                bitcoin_rs_mempool::reset_admission_park();
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let config = embedded_config(&dir.path().join("node"));
        let publisher = Arc::new(RecordingSequencePublisher::default());
        let observer = Arc::new(MempoolSequenceObserver::new(publisher.clone()));
        let node = block_on(Node::start(
            config,
            crate::RuntimeInputs::default().with_mempool_observer(observer),
        ))
        .expect("embedded node starts");
        let prevout = OutPoint::new(Txid(Hash256::from_le_bytes(&[0x5a; 32])), 0);
        let tx = fund_spends(&node, &[prevout])(prevout);
        let txid = tx.txid();
        let gateway = node.state.mempool_gateway();
        let sequence = gateway.read().sequence_number();
        let finished = node.worker().expect("request worker").finished.clone();
        let (parked, entered) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let bound = Duration::from_secs(5);
        {
            bitcoin_rs_mempool::arm_admission_park(
                Arc::as_ptr(&gateway).expose_provenance(),
                parked,
                resume,
            );
            let _reset = ResetPark;
            let mut broadcast = std::pin::pin!(node.broadcast(tx));
            let mut cx = std::task::Context::from_waker(Waker::noop());
            assert!(broadcast.as_mut().poll(&mut cx).is_pending());
            entered.recv_timeout(bound).expect("verified before commit");
            assert!(!gateway.read().contains_txid(&txid));
        }
        let (done, returned) = mpsc::channel();
        let shutdown = thread::spawn(move || {
            let _ = done.send(block_on(node.shutdown()));
        });
        let result = returned.recv_timeout(crate::lifecycle::DRAIN_DEADLINE + bound);
        drop(release);
        shutdown.join().expect("shutdown thread");
        assert!(matches!(result, Ok(Err(NodeError::Shutdown(_)))));
        assert_eq!(
            finished.recv_timeout(bound),
            Err(crossbeam_channel::RecvTimeoutError::Disconnected)
        );
        let pool = gateway.read();
        assert!(
            !pool.contains_txid(&txid),
            "a verified but uncommitted broadcast changed the pool after shutdown"
        );
        assert_eq!(pool.sequence_number(), sequence);
        assert!(publisher.sequence_events.lock().is_empty());
    }

    // EMB-05
    #[test]
    fn broadcast_publishes_one_ordered_a_event_through_the_shared_gateway() {
        let dir = tempfile::tempdir().expect("tempdir");
        let publisher = Arc::new(RecordingSequencePublisher::default());
        let recording: Arc<dyn bitcoin_rs_wire::zmq::ZmqPublisher> = publisher.clone();
        let observer: Arc<dyn MempoolObserver> = Arc::new(MempoolSequenceObserver::new(recording));
        let config = embedded_config(&dir.path().join("node"));

        let node = block_on(Node::start(
            config,
            crate::RuntimeInputs::default().with_mempool_observer(observer),
        ))
        .expect("embedded node starts");

        let broadcast_prevout = OutPoint::new(Txid(Hash256::from_le_bytes(&[0x5A; 32])), 0);
        let direct_prevout = OutPoint::new(Txid(Hash256::from_le_bytes(&[0x5B; 32])), 0);
        let package_prevout = OutPoint::new(Txid(Hash256::from_le_bytes(&[0x5D; 32])), 0);
        let spending = fund_spends(&node, &[broadcast_prevout, direct_prevout, package_prevout]);

        let broadcast_tx = spending(broadcast_prevout);
        let broadcast_txid = broadcast_tx.txid();
        let result = block_on(node.broadcast(broadcast_tx)).expect("broadcast accepted");
        assert_eq!(result.len(), 1, "one admission commits one change");
        assert_eq!(
            result.changes[0].txid,
            Hash256::from(broadcast_txid),
            "the committed change is the broadcast transaction"
        );
        let sequence = result.sequence_of(0).expect("sequence of the change");

        let events = publisher.sequence_events.lock();
        assert_eq!(
            *events,
            vec![SequenceEvent::Added(broadcast_txid, sequence)],
            "Node::broadcast must publish exactly one ordered A event through the shared gateway"
        );
        drop(events);
        publisher.sequence_events.lock().clear();

        let direct_tx = spending(direct_prevout);
        let vsize = u32::try_from(direct_tx.vsize()).unwrap_or(u32::MAX);
        let entry = MempoolEntry::new(Arc::new(direct_tx), vsize, 8_000, unix_time_secs(), 1, 0);
        node.state
            .mempool()
            .write()
            .insert_entry(entry)
            .expect("direct pool insert fixture");
        assert!(
            publisher.sequence_events.lock().is_empty(),
            "a direct pool insertion must not satisfy the gateway publication assertion"
        );

        let orphan = spending(OutPoint::new(Txid(Hash256::from_le_bytes(&[0x5C; 32])), 0));
        let orphan_txid = orphan.txid();
        let refusal = block_on(node.broadcast(orphan)).expect_err("an unknown prevout is refused");
        assert!(
            matches!(
                &refusal,
                NodeError::Broadcast(reason)
                    if *reason == AcceptanceRejectReason::MissingInputs.to_string()
            ),
            "the embedded envelope carries the gateway's policy reason verbatim: {refusal}"
        );
        let mempool = node.state.mempool_reader();
        assert!(!mempool.read().contains_txid(&orphan_txid));
        assert!(
            publisher.sequence_events.lock().is_empty(),
            "a refused broadcast publishes nothing"
        );

        let mut parent = spending(package_prevout);
        parent.outputs[0].value = Amount::from_sat(100_000);
        let parent_id = parent.txid();
        let child = spending(OutPoint::new(parent_id, 0));
        let child_id = child.txid();
        let result =
            block_on(node.broadcast_package(vec![child, parent])).expect("native CPFP accepted");
        assert_eq!(result.len(), 2);
        assert_eq!(
            publisher.sequence_events.lock().as_slice(),
            &[
                SequenceEvent::Added(parent_id, result.sequence_of(0).expect("parent sequence")),
                SequenceEvent::Added(child_id, result.sequence_of(1).expect("child sequence")),
            ]
        );
        assert!(mempool.read().contains_txid(&parent_id));
        assert!(mempool.read().contains_txid(&child_id));

        block_on(node.shutdown()).expect("clean shutdown");
    }

    struct ClearLifecycleGate {
        kind: crate::lifecycle::LifecycleGateKind,
        data_dir: std::path::PathBuf,
    }

    impl Drop for ClearLifecycleGate {
        fn drop(&mut self) {
            crate::lifecycle::clear_lifecycle_gate(self.kind, &self.data_dir);
        }
    }

    fn checkpoint_current(data_dir: &std::path::Path) -> Option<Vec<u8>> {
        std::fs::read(data_dir.join("chainstate-checkpoints").join("CURRENT")).ok()
    }

    fn reopen_after_drop(data_dir: &std::path::Path) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match NodeState::open(embedded_config(data_dir), None) {
                Ok(state) => {
                    drop(state);
                    return;
                }
                Err(_error) => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "datadir lock must be released after the dropped lifecycle future settles"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
            }
        }
    }

    // ARCH-05
    #[test]
    fn dropping_startup_future_after_service_creation_releases_lock_without_clean_checkpoint() {
        let bound = std::time::Duration::from_secs(10);
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("node-drop-startup");
        let node = block_on(Node::start(
            embedded_config(&data_dir),
            crate::RuntimeInputs::default(),
        ))
        .expect("first startup");
        block_on(node.shutdown()).expect("first clean shutdown");
        let baseline = checkpoint_current(&data_dir);

        let (entered, _entries) = crate::lifecycle::arm_lifecycle_gate(
            crate::lifecycle::LifecycleGateKind::StartupFinish,
            &data_dir,
        );
        let _clear_gate = ClearLifecycleGate {
            kind: crate::lifecycle::LifecycleGateKind::StartupFinish,
            data_dir: data_dir.clone(),
        };
        {
            let mut future = std::pin::pin!(Node::start(
                embedded_config(&data_dir),
                crate::RuntimeInputs::default(),
            ));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(matches!(
                future.as_mut().poll(&mut cx),
                std::task::Poll::Pending
            ));
            entered
                .recv_timeout(bound)
                .expect("startup must reach the finish gate after service creation");
        }
        crate::lifecycle::release_lifecycle_gate(
            crate::lifecycle::LifecycleGateKind::StartupFinish,
            &data_dir,
        );
        reopen_after_drop(&data_dir);
        assert_eq!(
            checkpoint_current(&data_dir).as_ref(),
            baseline.as_ref(),
            "a dropped startup must not publish a clean checkpoint"
        );
    }

    // ARCH-05
    #[test]
    fn dropping_dispatched_shutdown_future_publishes_clean_checkpoint_exactly_once() {
        let bound = std::time::Duration::from_secs(10);
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("node-drop-shutdown");
        let node = block_on(Node::start(
            embedded_config(&data_dir),
            crate::RuntimeInputs::default(),
        ))
        .expect("startup");
        let baseline = checkpoint_current(&data_dir);

        let (entered, entries) = crate::lifecycle::arm_lifecycle_gate(
            crate::lifecycle::LifecycleGateKind::CleanCheckpoint,
            &data_dir,
        );
        let _clear_gate = ClearLifecycleGate {
            kind: crate::lifecycle::LifecycleGateKind::CleanCheckpoint,
            data_dir: data_dir.clone(),
        };
        {
            let mut future = std::pin::pin!(node.shutdown());
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(matches!(
                future.as_mut().poll(&mut cx),
                std::task::Poll::Pending
            ));
            entered
                .recv_timeout(bound)
                .expect("dispatched shutdown must reach checkpoint publication");
        }
        crate::lifecycle::release_lifecycle_gate(
            crate::lifecycle::LifecycleGateKind::CleanCheckpoint,
            &data_dir,
        );
        reopen_after_drop(&data_dir);
        assert_eq!(
            entries.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a dispatched shutdown dropped mid-publication must publish exactly once"
        );
        assert_ne!(
            checkpoint_current(&data_dir).as_ref(),
            baseline.as_ref(),
            "a dispatched shutdown must still publish its clean checkpoint"
        );
    }

    // ARCH-05
    #[test]
    fn dropping_unpolled_shutdown_future_uses_node_drop_without_clean_checkpoint() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("node-unpolled-shutdown");
        let node = block_on(Node::start(
            embedded_config(&data_dir),
            crate::RuntimeInputs::default(),
        ))
        .expect("startup");
        let baseline = checkpoint_current(&data_dir);
        let future = node.shutdown();
        drop(future);
        assert_eq!(
            checkpoint_current(&data_dir).as_ref(),
            baseline.as_ref(),
            "an unpolled shutdown future must follow Node drop semantics"
        );
        let resumed =
            NodeState::open(embedded_config(&data_dir), None).expect("datadir lock released");
        drop(resumed);
    }
}
