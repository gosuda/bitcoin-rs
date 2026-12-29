use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;

use super::TxIndexSpawn;

#[derive(Debug, thiserror::Error)]
pub enum IndexWorkerError {
    #[error("spawn derived-index worker")]
    Spawn(#[from] std::io::Error),
    #[error("derived-index worker exited with a detached backend open still in flight")]
    DetachedBackendOpen,
    #[error("derived-index worker did not exit within the join deadline; join abandoned")]
    JoinDeadlineExceeded,
}

pub(super) struct DerivedIndexHost {
    status: Arc<bitcoin_rs_index::runtime::DerivedIndexCapability>,
    enabled: Option<EnabledDerivedIndex>,
    #[cfg(test)]
    spawned_workers: usize,
    #[cfg(test)]
    worker_joined: Arc<AtomicBool>,
}

struct EnabledDerivedIndex {
    runtime: Arc<bitcoin_rs_index::runtime::DerivedIndexRuntime>,
    lifecycle: Arc<ArcSwap<bitcoin_rs_index::runtime::DerivedIndexLifecycle>>,
    adapter: Arc<bitcoin_rs_index::runtime::DerivedIndexQueryAdapter>,
    phase: DerivedIndexPhase,
}

enum DerivedIndexPhase {
    Ready(Box<TxIndexSpawn>),
    Running(bitcoin_rs_index::runtime::DerivedIndexWorker),
    Stopped,
}

type DerivedIndexParts = (
    Arc<bitcoin_rs_index::runtime::DerivedIndexRuntime>,
    TxIndexSpawn,
    Arc<ArcSwap<bitcoin_rs_index::runtime::DerivedIndexLifecycle>>,
    Arc<bitcoin_rs_index::runtime::DerivedIndexQueryAdapter>,
);

impl DerivedIndexHost {
    pub(super) fn from_parts(
        enabled: Option<DerivedIndexParts>,
        status: Arc<bitcoin_rs_index::runtime::DerivedIndexCapability>,
    ) -> Self {
        let enabled = enabled.map(|(runtime, spawn, lifecycle, adapter)| EnabledDerivedIndex {
            runtime,
            lifecycle,
            adapter,
            phase: DerivedIndexPhase::Ready(Box::new(spawn)),
        });
        Self {
            status,
            enabled,
            #[cfg(test)]
            spawned_workers: 0,
            #[cfg(test)]
            worker_joined: Arc::new(AtomicBool::new(false)),
        }
    }

    pub(super) fn readiness_projection(
        &self,
        required: bitcoin_rs_index::IndexCapabilities,
    ) -> bitcoin_rs_index::runtime::DerivedIndexCapability {
        bitcoin_rs_index::runtime::DerivedIndexCapability::new(
            self.enabled
                .as_ref()
                .map(|enabled| Arc::clone(&enabled.lifecycle)),
            self.enabled
                .as_ref()
                .map(|enabled| Arc::clone(&enabled.runtime)),
            required,
        )
    }

    pub(super) fn start(
        &mut self,
        chainstate: &bitcoin_rs_chain::Chainstate,
        history: bitcoin_rs_storage::pruning::HistoryAccess,
    ) -> Result<(), IndexWorkerError> {
        let Some(enabled) = self.enabled.as_mut() else {
            return Ok(());
        };
        let DerivedIndexPhase::Ready(_) = &enabled.phase else {
            return Ok(());
        };
        let DerivedIndexPhase::Ready(spawn) =
            core::mem::replace(&mut enabled.phase, DerivedIndexPhase::Stopped)
        else {
            return Ok(());
        };
        let worker = bitcoin_rs_index::runtime::DerivedIndexWorker::spawn_with_open(
            Arc::clone(&enabled.runtime),
            spawn.spec,
            Arc::clone(&enabled.lifecycle),
            spawn.generation,
            chainstate.applied_tip_reader(),
            chainstate.block_tree_reader(),
            chainstate.block_body_store_handle(),
            history,
            Some(spawn.body_source),
            Arc::new(super::IndexChainCursorSource(
                chainstate.chain_events_handle(),
            )),
            spawn.recovery_reporter,
            chainstate.shutdown_reader(),
            spawn.wake_rx,
        )
        .map_err(IndexWorkerError::Spawn)?;
        enabled.phase = DerivedIndexPhase::Running(worker);
        #[cfg(test)]
        {
            self.spawned_workers += 1;
        }
        Ok(())
    }

    pub(super) fn shutdown(&mut self, deadline: Duration) -> Result<(), IndexWorkerError> {
        let start = Instant::now();
        let Some(enabled) = self.enabled.as_mut() else {
            return Ok(());
        };
        enabled.runtime.request_shutdown();
        let DerivedIndexPhase::Running(mut worker) =
            core::mem::replace(&mut enabled.phase, DerivedIndexPhase::Stopped)
        else {
            return Ok(());
        };
        let tx_deadline = start + deadline;
        while Instant::now() < tx_deadline {
            if worker.is_finished() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if worker.is_finished() {
            let open_abandoned = worker.open_was_abandoned();
            worker.join();
            #[cfg(test)]
            self.worker_joined.store(true, Ordering::Release);
            if open_abandoned {
                return Err(IndexWorkerError::DetachedBackendOpen);
            }
            return Ok(());
        }
        log::warn!("derived-index worker still blocked; abandoning join");
        worker.generation.revoke();
        enabled.lifecycle.store(Arc::new(
            bitcoin_rs_index::runtime::DerivedIndexLifecycle::ShutdownAbandoned,
        ));
        worker.poison_namespace();
        worker.detach();
        Err(IndexWorkerError::JoinDeadlineExceeded)
    }

    pub(super) fn status(&self) -> Arc<dyn bitcoin_rs_index::DerivedIndexCapabilitySource> {
        self.status.clone()
    }

    pub(super) fn adapter(
        &self,
    ) -> Option<&Arc<bitcoin_rs_index::runtime::DerivedIndexQueryAdapter>> {
        self.enabled.as_ref().map(|enabled| &enabled.adapter)
    }

    #[cfg(test)]
    pub(super) fn is_running(&self) -> bool {
        self.enabled
            .as_ref()
            .is_some_and(|enabled| matches!(enabled.phase, DerivedIndexPhase::Running(_)))
    }

    #[cfg(test)]
    pub(super) fn spawn_count(&self) -> usize {
        self.spawned_workers
    }

    #[cfg(test)]
    pub(super) fn worker_joined(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.worker_joined)
    }

    #[cfg(test)]
    pub(super) fn lifecycle_is_opening(&self) -> bool {
        self.enabled.as_ref().is_some_and(|enabled| {
            matches!(
                &**enabled.lifecycle.load(),
                bitcoin_rs_index::runtime::DerivedIndexLifecycle::Opening
            )
        })
    }

    #[cfg(test)]
    pub(super) fn lifecycle_is_failed(&self) -> bool {
        self.enabled.as_ref().is_some_and(|enabled| {
            matches!(
                &**enabled.lifecycle.load(),
                bitcoin_rs_index::runtime::DerivedIndexLifecycle::Failed(_)
                    | bitcoin_rs_index::runtime::DerivedIndexLifecycle::ShutdownAbandoned
            )
        })
    }
}

impl Drop for DerivedIndexHost {
    fn drop(&mut self) {
        let Some(enabled) = self.enabled.as_mut() else {
            return;
        };
        if let DerivedIndexPhase::Running(worker) =
            core::mem::replace(&mut enabled.phase, DerivedIndexPhase::Stopped)
        {
            worker.join();
            #[cfg(test)]
            self.worker_joined.store(true, Ordering::Release);
        }
    }
}

#[cfg(feature = "test-seam")]
impl super::NodeState {
    #[doc(hidden)]
    #[must_use]
    pub fn fixture_index_runtime(
        &self,
    ) -> Option<Arc<bitcoin_rs_index::runtime::DerivedIndexRuntime>> {
        self.derived_index
            .enabled
            .as_ref()
            .map(|enabled| Arc::clone(&enabled.runtime))
    }
}

#[cfg(all(test, feature = "test-seam"))]
mod readiness_tests {
    use std::sync::Arc;

    use bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at_time;
    use bitcoin_rs_consensus::primitives::{
        Block, BlockImage, Network, consensus_bytes, unix_time_secs,
    };
    use bitcoin_rs_index::runtime::{
        DerivedIndexLifecycle, DerivedIndexWorkerError, open_derived_index_store_on_worker,
    };
    use bitcoin_rs_index::{
        IndexCapabilities, IndexWriter, PreparedBatch, PreparedBatchLimits, SpentCoin, SpentCoins,
    };
    use bitcoin_rs_storage::memory_kv::MemoryKvStore;

    use crate::config::ScriptIndexMode;
    use crate::state::NodeState;
    use crate::test_support::{TestError, TestResult};

    struct NoSpends;

    impl SpentCoins for NoSpends {
        fn spent_coin(&self, _: &[u8; 32], _: u32) -> Option<SpentCoin<'_>> {
            None
        }
    }

    // SYNC-01, SYNC-05
    #[test]
    fn public_readiness_and_metric_follow_required_index_identity_and_health() -> TestResult {
        let dir = tempfile::tempdir()?;
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        let ready = |node: &crate::Node, expected: bool| {
            assert_eq!(node.is_ready(), expected);
            ::metrics::with_local_recorder(&recorder, || {
                crate::metrics::publish_node_readiness(&node.state.readiness());
            });
            let body = metrics.render();
            let measured = body.lines().find_map(|line| {
                line.strip_prefix("node_ready ")
                    .and_then(|value| value.parse::<f64>().ok())
            });
            assert_eq!(measured, Some(f64::from(expected)));
        };
        let genesis = Network::Regtest.genesis_block();
        let now = u32::try_from(unix_time_secs())?;
        let canonical = mined_regtest_child_at_time(genesis.block_hash(), now, 1)?;
        let wrong = mined_regtest_child_at_time(genesis.block_hash(), now.saturating_add(1), 1)?;
        assert_ne!(canonical.block_hash(), wrong.block_hash());

        for script_index in [ScriptIndexMode::Disabled, ScriptIndexMode::Full] {
            let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
            config.indexes.txindex = false;
            config.validation.mode = bitcoin_rs_chain::ValidationMode::Full;
            config.indexes.script_index = script_index;
            config.indexes.blockfilterindex = script_index == ScriptIndexMode::Full;
            config.data_dir = dir.path().join(if script_index == ScriptIndexMode::Full {
                "required"
            } else {
                "chain-only"
            });
            let node = crate::Node {
                state: NodeState::open(config, None)?,
                services: None,
                context: Arc::new(bitcoin_rs_wire::context::Context::new()),
            };
            ready(&node, false);
            node.state
                .apply_block(&BlockImage::from_local(genesis.clone()))?;
            node.state
                .apply_block(&BlockImage::from_local(canonical.clone()))?;
            if script_index == ScriptIndexMode::Disabled {
                ready(&node, true);
                let durable = node.state.durable_head();
                let head = durable
                    .load()?
                    .ok_or(TestError::Missing("committed child"))?;
                assert_eq!(head.tip, canonical.block_hash().0);
                let chain = node.state.chainstate();
                let store = chain.commit_authority().store();
                let mut batch = store.new_batch();
                batch.delete(
                    bitcoin_rs_storage::ColumnFamily::UtxoMeta,
                    bitcoin_rs_storage::durable_head::SCRIPT_ATTESTATION_KEY,
                );
                store.write_durable(batch)?;
                ready(&node, false);
                assert_eq!(durable.load()?, Some(head));
                durable.attest(&head, bitcoin_rs_storage::ScriptAttestation::AssumeValid)?;
                ready(&node, false);
                durable.attest(&head, bitcoin_rs_storage::ScriptAttestation::Full)?;
                ready(&node, true);
                continue;
            }

            let owner = node
                .state
                .derived_index
                .enabled
                .as_ref()
                .ok_or(TestError::Missing("configured projection owner"))?;
            let chain = node.state.chainstate();
            let make_engine = |child: &Block| {
                let store = Arc::new(MemoryKvStore::default());
                let limits = PreparedBatchLimits {
                    max_rows: 1024,
                    max_bytes: 1 << 20,
                };
                let mut writer = IndexWriter::open(Arc::clone(&store), 1)
                    .map_err(|error| TestError::message(error.to_string()))?;
                for (height, block) in [(0, &genesis), (1, child)] {
                    let prepared = writer
                        .prepare_block_with_spent_scripts(
                            IndexCapabilities::ALL,
                            height,
                            block.block_hash().0.to_le_bytes(),
                            &consensus_bytes(block),
                            &NoSpends,
                        )
                        .map_err(|error| TestError::message(error.to_string()))?;
                    let mut batch = PreparedBatch::new(limits);
                    batch
                        .try_push(prepared)
                        .map_err(|_| TestError::Missing("fixture index batch"))?;
                    writer
                        .commit_forward(batch)
                        .map_err(|error| TestError::message(error.to_string()))?;
                }
                let opened = open_derived_index_store_on_worker(store, limits, 1)
                    .map_err(|error| TestError::message(error.to_string()))?;
                Ok::<_, TestError>(Arc::new(DerivedIndexLifecycle::Serving(
                    opened.fixture_query_engine(
                        Arc::clone(&owner.runtime),
                        &chain,
                        IndexCapabilities::ALL,
                    ),
                )))
            };
            ready(&node, false);
            owner.lifecycle.store(make_engine(&wrong)?);
            ready(&node, false);
            owner.lifecycle.store(make_engine(&canonical)?);
            ready(&node, true);
            owner
                .runtime
                .fail_compact_filters(&DerivedIndexWorkerError::Stopped);
            ready(&node, true);
            owner
                .runtime
                .fail_tx_lookup(&DerivedIndexWorkerError::Stopped);
            ready(&node, false);
        }
        Ok(())
    }

    // SYNC-01, SYNC-05
    #[test]
    fn http_sampler_and_embedded_views_agree_on_txlookup_lag_identity_and_filters() -> TestResult {
        use std::io::{Read as _, Write as _};
        use std::net::TcpStream;
        use std::thread::JoinHandle;
        use std::time::{Duration, Instant};

        use crate::metrics::tests::{
            SERVER_TEST_LOCK, identity, scrape_node_ready, spawn_stepped_readiness_sampler,
        };
        use bitcoin_rs_consensus::latch::LatchWriter;
        use bitcoin_rs_p2p::service::{JoinOutcome, join_with_deadline};

        struct ProbeWorker<T> {
            name: &'static str,
            shutdown: LatchWriter,
            thread: Option<JoinHandle<T>>,
        }

        impl<T> ProbeWorker<T> {
            fn stop(&mut self) -> Result<T, TestError> {
                self.shutdown.trigger();
                let thread = self.thread.take().ok_or(TestError::Missing(self.name))?;
                let deadline = Instant::now() + Duration::from_secs(10);
                match join_with_deadline(thread, deadline, self.name) {
                    JoinOutcome::Joined(result) => {
                        result.map_err(|_| TestError::Panicked(self.name))
                    }
                    JoinOutcome::TimedOut => Err(TestError::Timeout(self.name)),
                }
            }
        }

        impl<T> Drop for ProbeWorker<T> {
            fn drop(&mut self) {
                if self.thread.is_some() {
                    let _ = self.stop();
                }
            }
        }

        let _server_guard = SERVER_TEST_LOCK.lock();
        let dir = tempfile::tempdir()?;
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.indexes.txindex = true;
        config.indexes.script_index = ScriptIndexMode::Disabled;
        config.indexes.blockfilterindex = true;
        config.validation.mode = bitcoin_rs_chain::ValidationMode::Full;
        config.data_dir = dir.path().join("three-views");
        let node = crate::Node {
            state: NodeState::open(config, None)?,
            services: None,
            context: Arc::new(bitcoin_rs_wire::context::Context::new()),
        };
        let genesis = Network::Regtest.genesis_block();
        let now = u32::try_from(unix_time_secs())?;
        let canonical = mined_regtest_child_at_time(genesis.block_hash(), now, 1)?;
        let wrong = mined_regtest_child_at_time(genesis.block_hash(), now.saturating_add(1), 1)?;
        assert_ne!(canonical.block_hash(), wrong.block_hash());
        node.state
            .apply_block(&BlockImage::from_local(genesis.clone()))?;
        node.state
            .apply_block(&BlockImage::from_local(canonical.clone()))?;
        let owner = node
            .state
            .derived_index
            .enabled
            .as_ref()
            .ok_or(TestError::Missing("configured projection owner"))?;
        let chain = node.state.chainstate();
        let enabled = IndexCapabilities::TX_LOOKUP.with_compact_filters(true);
        let make_engine = |child: &Block,
                           advanced: IndexCapabilities|
         -> Result<Arc<DerivedIndexLifecycle>, TestError> {
            let store = Arc::new(MemoryKvStore::default());
            let limits = PreparedBatchLimits {
                max_rows: 1024,
                max_bytes: 1 << 20,
            };
            let mut writer = IndexWriter::open(Arc::clone(&store), 1)
                .map_err(|error| TestError::message(error.to_string()))?;
            for (height, block, capabilities) in [(0, &genesis, enabled), (1, child, advanced)] {
                let prepared = writer
                    .prepare_block_with_spent_scripts(
                        capabilities,
                        height,
                        block.block_hash().0.to_le_bytes(),
                        &consensus_bytes(block),
                        &NoSpends,
                    )
                    .map_err(|error| TestError::message(error.to_string()))?;
                let mut batch = PreparedBatch::new(limits);
                batch
                    .try_push(prepared)
                    .map_err(|_| TestError::Missing("fixture index batch"))?;
                writer
                    .commit_forward(batch)
                    .map_err(|error| TestError::message(error.to_string()))?;
            }
            let opened = open_derived_index_store_on_worker(store, limits, 1)?;
            Ok(Arc::new(DerivedIndexLifecycle::Serving(
                opened.fixture_query_engine(Arc::clone(&owner.runtime), &chain, enabled),
            )))
        };

        let readiness = node.state.readiness();
        let context = Arc::new(
            bitcoin_rs_wire::context::Context::new().with_readiness(move || readiness.is_ready()),
        );
        let handler = Arc::new(bitcoin_rs_wire::Handler::new(context));
        let server = bitcoin_rs_wire::RpcServer::bind(
            "127.0.0.1:0",
            Arc::new(bitcoin_rs_wire::Auth::basic("user", "password")),
            handler,
            8,
            Duration::from_secs(5),
            false,
        )?;
        let http_addr = server.local_addr()?;
        let http_shutdown = LatchWriter::new();
        let http_reader = http_shutdown.reader();
        let (started_tx, started_rx) = crossbeam_channel::bounded(1);
        let mut http = ProbeWorker {
            name: "readiness RPC listener",
            shutdown: http_shutdown,
            thread: Some(std::thread::Builder::new().spawn(move || {
                server.serve_surface_with_startup_acknowledgement(
                    http_reader,
                    bitcoin_rs_wire::RpcSurface::Shared,
                    started_tx,
                )
            })?),
        };
        started_rx.recv_timeout(Duration::from_secs(10))?;

        let mut metrics_server = crate::metrics::MetricsServer::bind(
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            &identity(),
        )?;
        let sampler_shutdown = LatchWriter::new();
        let (thread, tick) =
            spawn_stepped_readiness_sampler(&node.state, sampler_shutdown.reader())?;
        let mut sampler = ProbeWorker {
            name: "readiness sampler",
            shutdown: sampler_shutdown,
            thread: Some(thread),
        };

        let ready = |expected: bool| -> TestResult {
            tick()?;
            assert_eq!(node.is_ready(), expected, "embedded readiness");
            let mut stream = TcpStream::connect_timeout(&http_addr, Duration::from_secs(5))?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            stream.write_all(
                b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dXNlcjpwYXNzd29yZA==\r\nConnection: close\r\n\r\n",
            )?;
            let mut response = String::new();
            stream.read_to_string(&mut response)?;
            let expected_status = if expected { "200" } else { "503" };
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected_status} ")),
                "http readiness for expected {expected}: {response}"
            );
            assert_eq!(
                scrape_node_ready(metrics_server.local_addr()),
                Some(f64::from(expected)),
                "sampled node.ready"
            );
            Ok(())
        };

        owner
            .lifecycle
            .store(make_engine(&canonical, IndexCapabilities::COMPACT_FILTERS)?);
        ready(false)?;
        let caught_up = make_engine(&canonical, enabled)?;
        owner.lifecycle.store(Arc::clone(&caught_up));
        ready(true)?;
        owner.lifecycle.store(make_engine(&wrong, enabled)?);
        ready(false)?;
        owner.lifecycle.store(caught_up);
        ready(true)?;
        owner
            .lifecycle
            .store(make_engine(&canonical, IndexCapabilities::TX_LOOKUP)?);
        ready(true)?;
        owner
            .runtime
            .fail_compact_filters(&DerivedIndexWorkerError::Stopped);
        ready(true)?;
        owner
            .runtime
            .fail_tx_lookup(&DerivedIndexWorkerError::Stopped);
        ready(false)?;

        sampler.stop()?;
        http.stop()??;
        metrics_server.stop_and_join(Instant::now() + Duration::from_secs(10))?;
        Ok(())
    }

    // SYNC-03, SYNC-06
    #[test]
    fn foreground_submission_commits_while_the_real_index_open_is_paused() -> TestResult {
        use std::time::{Duration, Instant};

        use bitcoin_rs_wire::mining::{BlockValidationResult, CoinbaseReserve, MiningControl};

        let dir = tempfile::tempdir()?;
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.indexes.txindex = true;
        config.data_dir = dir.path().to_path_buf();
        config.p2p.listen.clear();
        let mut state = NodeState::open(config, None)?;
        let genesis = Network::Regtest.genesis_block();
        let now = u32::try_from(unix_time_secs())?;
        let child = mined_regtest_child_at_time(genesis.block_hash(), now, 1)?;
        state.apply_block(&BlockImage::from_local(genesis))?;
        let mining = crate::MiningCoordinator::new(
            state.mempool_reader(),
            state.chainstate(),
            state.mining_block_memory(),
            state.stable_read(),
            state.chain_followers(),
            vec![0x51],
            CoinbaseReserve::default(),
        );
        let (entered, opening) = crossbeam_channel::bounded(1);
        let (release, gated) = crossbeam_channel::bounded::<()>(0);
        let owner = state
            .derived_index
            .enabled
            .as_mut()
            .ok_or(TestError::Missing("index owner"))?;
        let super::DerivedIndexPhase::Ready(spawn) = &mut owner.phase else {
            return Err(TestError::Missing("index start spec"));
        };
        let real_open = Arc::clone(&spawn.spec.open_store);
        spawn.spec.open_store = Arc::new(move |path| {
            let _ = entered.send(());
            let _ = gated.recv();
            real_open(path)
        });
        state.start_index_workers()?;
        let expected = child.block_hash().0;
        let durable = state.durable_head();
        let (verdict, head, still_opening) = std::thread::scope(|scope| {
            let release = release;
            opening
                .recv_timeout(Duration::from_secs(2))
                .map_err(|_| TestError::Timeout("real index open did not reach the gate"))?;
            let (committed, commit) = crossbeam_channel::bounded(1);
            scope.spawn(move || {
                let _ = committed.send(mining.submit_block(BlockImage::from_local(child)));
            });
            let verdict = commit.recv_timeout(Duration::from_secs(2));
            let head = durable.load();
            let still_opening = state.derived_index.lifecycle_is_opening();
            drop(release);
            Ok::<_, TestError>((
                verdict.map_err(|_| {
                    TestError::Timeout("local commit waited for the paused index")
                })??,
                head?,
                still_opening,
            ))
        })?;
        assert!(matches!(verdict, BlockValidationResult::Accepted));
        assert_eq!(
            head.map(|head| (head.height, head.tip)),
            Some((1, expected))
        );
        assert!(still_opening);
        let opened = Instant::now() + Duration::from_secs(60);
        while state.derived_index.lifecycle_is_opening() {
            if Instant::now() >= opened {
                let _ = state.bounded_index_shutdown(Duration::from_secs(2));
                return Err(TestError::Timeout("the released index open never resumed"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if state.derived_index.lifecycle_is_failed() {
            return Err(TestError::ExpectationFailed(
                "the released index open failed",
            ));
        }
        state.bounded_index_shutdown(Duration::from_secs(2))?;
        Ok(())
    }

    // ARCH-03, BUD-02
    #[test]
    fn shared_rocksdb_resources_charge_once_and_live_through_last_database() -> TestResult {
        use bitcoin_rs_storage::budget::{BudgetOwner, ChargeHandle};
        use bitcoin_rs_storage::{ColumnFamily, KvStore, RocksDbResources, RocksDbStore};

        let dir = tempfile::tempdir()?;
        let cache = bitcoin_rs_storage::split_chainstate_cache_budget(64 << 20);
        let budget = Arc::new(crate::budget::NodeBudget::from_chainstate_cache_budget(
            cache, 2,
        ));
        let bytes = cache.engine_bytes;
        let resources = Arc::new(RocksDbResources::new(
            bytes,
            ChargeHandle::new(budget.clone(), BudgetOwner::EngineCache),
        )?);
        let chain = RocksDbStore::open_shared(dir.path().join("chain"), Arc::clone(&resources))?;
        let index = RocksDbStore::open_shared(dir.path().join("index"), Arc::clone(&resources))?;
        index.put(ColumnFamily::UtxoMeta, b"marker", b"index")?;
        assert_eq!(budget.charged_bytes(BudgetOwner::EngineCache), bytes);
        drop(resources);
        drop(chain);
        assert_eq!(budget.charged_bytes(BudgetOwner::EngineCache), bytes);
        let marker = index.get(ColumnFamily::UtxoMeta, b"marker")?;
        assert_eq!(marker.as_deref(), Some(&b"index"[..]));
        drop(index);
        assert_eq!(budget.charged_bytes(BudgetOwner::EngineCache), 0);
        Ok(())
    }
}
