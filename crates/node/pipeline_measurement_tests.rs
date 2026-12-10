use std::collections::BTreeMap;
use std::io::{Error, ErrorKind, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bitcoin::hex::DisplayHex;
use bitcoin_rs_chain::chain::{HeaderValidationMode, accept_headers, regtest_fixture};
use bitcoin_rs_chain::{ApplyError, ValidationMode};
use bitcoin_rs_consensus::ConsensusError;
use bitcoin_rs_consensus::primitives::{
    Amount, BlockHash, BlockImage, Hash256, Header, LockTime, Network, OutPoint, Script, Sequence,
    Tx, TxIn, TxOut, Txid, Witness, consensus_bytes,
};
use bitcoin_rs_index::{
    CapabilityState, DerivedIndexCapabilitySource, ScriptHash, ScriptHistoryRecord,
    ScriptIndexRecord,
};
use bitcoin_rs_node::p2p::download_window::{SyncBudget, default_sync_budget};
use bitcoin_rs_node::state::NodeState;
use bitcoin_rs_node::{
    ConnectMutationError, NodeConfig, ScriptIndexMode, TestError, ValidationEngine,
};
use bitcoin_rs_p2p::test_support::{connect_peer, synthetic_peer};
use bitcoin_rs_p2p::{InboundBlock, PeerEndpoint, PeerRemote};
use bitcoin_rs_storage::{StorageBackend, budget::BudgetOwner};
use metrics::{
    Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit,
};
use parking_lot::Mutex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use sonic_rs::json;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::{Layer, Registry, filter};

const SEED_HEIGHT: u32 = 100;
const BLOCKS: u32 = 24;
const TARGET_HEIGHT: u32 = SEED_HEIGHT + BLOCKS;
const CACHE_MIB: u64 = 16;
const FUNDING_SAT: u64 = 1_000;
const OP_1: u8 = 0x51;
const OP_2: u8 = 0x52;
const OP_EQUAL: u8 = 0x87;
const SCRIPT: &[u8] = &[OP_1, OP_EQUAL];
const INDEX_DEADLINE: Duration = Duration::from_secs(10);
const PREPARATION: &[&str] = &[
    "node.window.context_seconds",
    "node.window.parse_seconds",
    "node.window.prepare_seconds",
];
const VALIDATION: &[&str] = &[
    "node.window.verify_seconds",
    "node.apply_block.block_rules_seconds",
    "node.apply_block.bip30_bip34_seconds",
];
const APPLICATION: &[&str] = &[
    "node.apply_block.total_seconds",
    "node.sync.apply_buffered_blocks_seconds",
    "node.apply_block.undo_persist_seconds",
    "node.apply_block.block_body_persist_seconds",
    "node.apply_block.block_tree_insert_seconds",
    "node.apply_block.coin_stats_finish_seconds",
];
const GAUGES: &[&str] = &[
    "node.sync.received_bytes",
    "node.sync.staged_bytes_high_water",
    "node.sync.staged_decoded_bytes",
    "node.sync.staged_retained_bytes",
    "node.sync.staged_retained_bytes_high_water",
];
const RECEIVED_BLOCKS: &str = "node.sync.received_blocks";
const VERIFIED_WINDOWS: &str = "node.window.verify_success_total";

type TestResult<T = ()> = Result<T, PipelineMeasurementError>;

#[derive(Debug, thiserror::Error)]
enum PipelineMeasurementError {
    #[error(transparent)]
    NodeTest(Box<TestError>),
    #[error("could not enqueue fixture block: {0}")]
    Inbound(#[source] Box<crossbeam_channel::TrySendError<InboundBlock>>),
}

impl From<TestError> for PipelineMeasurementError {
    fn from(error: TestError) -> Self {
        Self::NodeTest(Box::new(error))
    }
}

impl From<std::io::Error> for PipelineMeasurementError {
    fn from(error: std::io::Error) -> Self {
        TestError::from(error).into()
    }
}

impl From<crossbeam_channel::TrySendError<InboundBlock>> for PipelineMeasurementError {
    fn from(error: crossbeam_channel::TrySendError<InboundBlock>) -> Self {
        Self::Inbound(Box::new(error))
    }
}

#[derive(Default)]
struct MetricSamples {
    series: BTreeMap<&'static str, Vec<f64>>,
    verified_windows: u64,
}

#[derive(Debug, Serialize)]
struct Samples<'a> {
    unit: &'static str,
    sample_count: usize,
    samples: &'a [f64],
}

impl MetricSamples {
    fn require(
        &self,
        names: &[&'static str],
        unit: &'static str,
    ) -> TestResult<BTreeMap<&'static str, Samples<'_>>> {
        names
            .iter()
            .map(|&name| {
                let samples = self
                    .series
                    .get(name)
                    .filter(|samples| !samples.is_empty())
                    .ok_or_else(|| Error::other(format!("missing measurement {name}")))?;
                if samples
                    .iter()
                    .any(|sample| !sample.is_finite() || *sample < 0.0)
                {
                    return Err(Error::other(format!("invalid measurement {name}")).into());
                }
                Ok((
                    name,
                    Samples {
                        unit,
                        sample_count: samples.len(),
                        samples,
                    },
                ))
            })
            .collect()
    }
}

#[derive(Default)]
struct PipelineRecorder(Arc<Mutex<MetricSamples>>);

struct MetricHandle {
    samples: Arc<Mutex<MetricSamples>>,
    name: &'static str,
}

impl MetricHandle {
    fn sample(&self, value: f64) {
        self.samples
            .lock()
            .series
            .entry(self.name)
            .or_default()
            .push(value);
    }
}

impl CounterFn for MetricHandle {
    fn increment(&self, value: u64) {
        self.samples.lock().verified_windows += value;
    }

    fn absolute(&self, value: u64) {
        let mut samples = self.samples.lock();
        samples.verified_windows = samples.verified_windows.max(value);
    }
}

impl GaugeFn for MetricHandle {
    fn increment(&self, _value: f64) {
        panic!("{} stopped publishing absolute observations", self.name);
    }

    fn decrement(&self, _value: f64) {
        panic!("{} stopped publishing absolute observations", self.name);
    }

    fn set(&self, value: f64) {
        self.sample(value);
    }
}

impl HistogramFn for MetricHandle {
    fn record(&self, value: f64) {
        self.sample(value);
    }
}

impl Recorder for PipelineRecorder {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        if key.name() == VERIFIED_WINDOWS {
            Counter::from_arc(Arc::new(MetricHandle {
                samples: Arc::clone(&self.0),
                name: VERIFIED_WINDOWS,
            }))
        } else {
            Counter::noop()
        }
    }

    fn register_gauge(&self, key: &Key, _: &Metadata<'_>) -> Gauge {
        GAUGES
            .iter()
            .copied()
            .chain([RECEIVED_BLOCKS])
            .find(|&name| name == key.name())
            .map_or_else(Gauge::noop, |name| {
                Gauge::from_arc(Arc::new(MetricHandle {
                    samples: Arc::clone(&self.0),
                    name,
                }))
            })
    }

    fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
        PREPARATION
            .iter()
            .chain(VALIDATION)
            .chain(APPLICATION)
            .copied()
            .find(|&name| name == key.name())
            .map_or_else(Histogram::noop, |name| {
                Histogram::from_arc(Arc::new(MetricHandle {
                    samples: Arc::clone(&self.0),
                    name,
                }))
            })
    }
}

#[derive(Default)]
struct ProfileFields {
    blocks: Option<u64>,
    sync_us: Option<u64>,
    commit_us: Option<u64>,
    flush_wait_us: Option<u64>,
    units: Option<u64>,
    checks_us: Option<u64>,
}

impl Visit for ProfileFields {
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}

    fn record_u128(&mut self, field: &Field, value: u128) {
        if let Ok(value) = u64::try_from(value) {
            self.record_u64(field, value);
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "blocks" => self.blocks = Some(value),
            "sync_us" => self.sync_us = Some(value),
            "commit_us" => self.commit_us = Some(value),
            "flush_wait_us" => self.flush_wait_us = Some(value),
            "units" => self.units = Some(value),
            "checks_us" => self.checks_us = Some(value),
            _ => {}
        }
    }
}

#[derive(Serialize)]
struct DurableGroup {
    blocks: u64,
    sync_us: u64,
    commit_us: u64,
}

#[derive(Default)]
struct Profiles {
    first_durable_group: Option<Instant>,
    groups: Vec<DurableGroup>,
    flush_wait_us: Vec<u64>,
    verification_units: Vec<u64>,
    script_preparation_us: Vec<u64>,
}

#[derive(Clone, Default)]
struct ProfileCapture(Arc<Mutex<Profiles>>);

impl<S: Subscriber> Layer<S> for ProfileCapture {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut fields = ProfileFields::default();
        event.record(&mut fields);
        let mut samples = self.0.lock();
        if let (Some(blocks), Some(sync_us), Some(commit_us)) =
            (fields.blocks, fields.sync_us, fields.commit_us)
        {
            samples.first_durable_group.get_or_insert_with(Instant::now);
            samples.groups.push(DurableGroup {
                blocks,
                sync_us,
                commit_us,
            });
        }
        if let Some(flush_wait_us) = fields.flush_wait_us {
            samples.flush_wait_us.push(flush_wait_us);
        }
        if let Some(units) = fields.units {
            samples.verification_units.push(units);
        }
        if let Some(checks_us) = fields.checks_us {
            samples.script_preparation_us.push(checks_us);
        }
    }
}

struct TimedBlock {
    height: u32,
    hash: BlockHash,
    transactions: [(Txid, Vec<u8>); 2],
}

fn spend(previous_output: OutPoint, value_sat: u64, unlocking_opcode: u8) -> Tx {
    Tx {
        version: 2,
        lock_time: LockTime::ZERO,
        inputs: vec![TxIn {
            previous_output,
            script_sig: Script::from_bytes(vec![unlocking_opcode]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        outputs: vec![TxOut {
            value: Amount::from_sat(value_sat),
            script_pubkey: Script::from_bytes(SCRIPT.to_vec()),
        }],
    }
}

fn wait_for_index(status: &dyn DerivedIndexCapabilitySource, height: u32) -> TestResult<Instant> {
    let deadline = Instant::now() + INDEX_DEADLINE;
    loop {
        let state = status.capability().state;
        if matches!(state, CapabilityState::Ready) {
            return Ok(Instant::now());
        }
        if matches!(
            state,
            CapabilityState::Disabled | CapabilityState::ShutdownAbandoned
        ) {
            return Err(
                Error::other(format!("index failed before height {height}: {state:?}")).into(),
            );
        }
        if Instant::now() >= deadline {
            return Err(Error::new(
                ErrorKind::TimedOut,
                format!("index did not become ready at height {height}: {state:?}"),
            )
            .into());
        }
        std::thread::yield_now();
    }
}

fn charged_bytes(state: &NodeState) -> BTreeMap<&'static str, u64> {
    let budget = state.budget();
    [
        ("coin_cache", BudgetOwner::CoinCache),
        ("engine_cache", BudgetOwner::EngineCache),
        ("facts_queue", BudgetOwner::FactsQueue),
        ("index_builder", BudgetOwner::IndexBuilder),
        ("staged_images", BudgetOwner::StagedImages),
        ("query_views", BudgetOwner::QueryViews),
        ("peer_outbound", BudgetOwner::PeerOutbound),
        ("peer_receive", BudgetOwner::PeerReceive),
    ]
    .into_iter()
    .map(|(label, owner)| (label, budget.charged_bytes(owner)))
    .collect()
}

fn process_peak_rss_kib() -> TestResult<u64> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let peak = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|field| field.split_ascii_whitespace().next())
        .ok_or_else(|| Error::other("missing Linux VmHWM in /proc/self/status"))?;
    Ok(peak.parse().map_err(TestError::from)?)
}

#[test]
#[ignore = "opt-in Linux measurement; run alone to attribute process peak RSS"]
fn measure_real_node_pipeline() -> TestResult {
    let temp = tempfile::tempdir()?;
    let mut config = NodeConfig::default_for_network(Network::Regtest);
    config.data_dir = temp.path().join("node");
    config.p2p.listen.clear();
    config.storage.backend = StorageBackend::RocksDb;
    config.storage.dbcache_mb = CACHE_MIB;
    config.indexes.txindex = true;
    config.indexes.script_index = ScriptIndexMode::Full;
    config.indexes.blockfilterindex = false;
    config.validation.mode = ValidationMode::Full;
    config.validation.engine = ValidationEngine::Native;
    config.validation.assume_valid_height = 0;
    let mut state = NodeState::open(config, None).map_err(TestError::from)?;
    let chain = state.chainstate();

    let genesis = BlockImage::from_local(Network::Regtest.genesis_block());
    let genesis_time = genesis.header().time;
    let mut prev_hash = genesis.block_hash();
    let mut stream_digest = Sha256::new();
    stream_digest.update(genesis.bytes());
    state.apply_block(&genesis).map_err(TestError::from)?;
    let mut funding_txid = None;
    for height in 1..=SEED_HEIGHT {
        let mut coinbase = regtest_fixture::coinbase(height);
        if height == 1 {
            coinbase.outputs[0] = TxOut {
                value: Amount::from_sat(FUNDING_SAT),
                script_pubkey: Script::from_bytes(SCRIPT.to_vec()),
            };
            funding_txid = Some(coinbase.txid());
        }
        let block = regtest_fixture::mined_block_with_prev_hash(prev_hash, height, vec![coinbase])
            .map_err(TestError::from)?;
        let image = BlockImage::from_local(block);
        prev_hash = image.block_hash();
        stream_digest.update(image.bytes());
        state.apply_block(&image).map_err(TestError::from)?;
    }
    let seed_tip = prev_hash;
    let funding_txid = funding_txid.ok_or_else(|| Error::other("missing funding coinbase"))?;
    state.start_index_workers().map_err(TestError::from)?;
    let status = state.derived_index_status();
    wait_for_index(status.as_ref(), SEED_HEIGHT)?;

    let mut prevout = OutPoint::new(funding_txid, 0);
    let mut headers: Vec<Header> = Vec::new();
    let mut deliveries = Vec::new();
    let mut expected = Vec::new();
    let mut timed_bytes = 0;
    for height in SEED_HEIGHT + 1..=TARGET_HEIGHT {
        let tx = spend(prevout, FUNDING_SAT - u64::from(height - SEED_HEIGHT), OP_1);
        let spend_txid = tx.txid();
        let coinbase = regtest_fixture::coinbase(height);
        let transactions = [
            (coinbase.txid(), consensus_bytes(&coinbase)),
            (spend_txid, consensus_bytes(&tx)),
        ];
        let block =
            regtest_fixture::mined_block_with_prev_hash(prev_hash, height, vec![coinbase, tx])
                .map_err(TestError::from)?;
        prevout = OutPoint::new(spend_txid, 0);
        prev_hash = block.block_hash();
        headers.push(block.header);
        expected.push(TimedBlock {
            height,
            hash: prev_hash,
            transactions,
        });
        let delivery = InboundBlock::from_local(block);
        stream_digest.update(delivery.payload().bytes());
        timed_bytes += delivery.payload().bytes().len();
        deliveries.push(delivery);
    }
    let stream_sha256 = stream_digest.finalize().as_slice().to_lower_hex_string();
    let target = Hash256::from(prev_hash);
    accept_headers(
        &mut chain.block_tree().write(),
        &headers,
        Network::Regtest,
        genesis_time + TARGET_HEIGHT,
        HeaderValidationMode::LiveAdmission,
    )
    .map_err(TestError::from)?;

    let sync = state.sync();
    let block_count = usize::try_from(BLOCKS).map_err(TestError::from)?;
    sync.install_budget(SyncBudget {
        max_pending_blocks: block_count,
        max_received_blocks: block_count,
        max_peer_inflight: block_count,
        getdata_batch_limit: block_count,
        ..default_sync_budget(Network::Regtest)
    });
    let peer = PeerRemote::Endpoint(PeerEndpoint::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        8333,
    ));
    let _outbound = connect_peer(
        &state.peer_table(),
        synthetic_peer(peer, i32::try_from(TARGET_HEIGHT).map_err(TestError::from)?),
    );
    sync.tick();
    let inbound = state.inbound_blocks_sender();
    let mut deliveries = deliveries.into_iter();
    let first = deliveries
        .next()
        .ok_or_else(|| Error::other("missing first timed block"))?;
    let rss_after_setup = process_peak_rss_kib()?;
    let charged_after_setup = charged_bytes(&state);
    let recorder = PipelineRecorder::default();
    for block in deliveries.rev() {
        inbound.try_send(block)?;
    }
    metrics::with_local_recorder(&recorder, || sync.tick());
    let staged = {
        let metrics = recorder.0.lock();
        let observations = metrics.require(&[RECEIVED_BLOCKS], "blocks")?;
        observations[RECEIVED_BLOCKS].samples.last().copied()
    };
    assert_eq!(
        staged.map(f64::to_bits),
        Some(f64::from(BLOCKS - 1).to_bits())
    );
    let Some(before) = chain.applied_tip_snapshot() else {
        return Err(Error::other("missing applied setup tip").into());
    };
    assert_eq!(
        (before.height, before.hash),
        (SEED_HEIGHT, Hash256::from(seed_tip))
    );
    let charged_while_staged = charged_bytes(&state);

    let profiles = ProfileCapture::default();
    let subscriber =
        Registry::default().with(profiles.clone().with_filter(filter::filter_fn(|meta| {
            let fields = meta.fields();
            meta.is_event()
                && *meta.level() == Level::DEBUG
                && meta.target().starts_with("bitcoin_rs_chain::window")
                && (fields.field("commit_us").is_some()
                    || (fields.field("flush_wait_us").is_some()
                        && fields.field("flush_error").is_none())
                    || (fields.field("units").is_some() && fields.field("verify_us").is_some()))
        })));
    let (tick_started, tick_finished) = tracing::subscriber::with_default(subscriber, || {
        metrics::with_local_recorder(&recorder, || -> TestResult<(Instant, Instant)> {
            let started = Instant::now();
            inbound.try_send(first)?;
            sync.tick();
            Ok((started, Instant::now()))
        })
    })?;
    let Some(applied) = chain.applied_tip_snapshot() else {
        return Err(Error::other("missing applied target after release").into());
    };
    assert_eq!((applied.height, applied.hash), (TARGET_HEIGHT, target));
    let index_ready = wait_for_index(status.as_ref(), TARGET_HEIGHT)?;
    let rss_after_index = process_peak_rss_kib()?;
    let charged_after_index = charged_bytes(&state);

    let durable = state
        .durable_head()
        .load()
        .map_err(TestError::from)?
        .ok_or_else(|| Error::other("missing durable head"))?;
    assert_eq!((durable.height, durable.tip), (TARGET_HEIGHT, target));
    let tx_index = state
        .derived_index_query()
        .ok_or_else(|| Error::other("missing transaction index"))?;
    let script_index = state
        .script_index_query()
        .ok_or_else(|| Error::other("missing script index"))?;
    let info = tx_index.index_info().map_err(TestError::from)?;
    assert!(info.synced);
    assert_eq!(info.best_block_height, TARGET_HEIGHT);
    let script = ScriptHash::from_script_bytes(SCRIPT);
    let mut history = script_index
        .confirmed_history(script)
        .map_err(TestError::from)?;
    history.sort_unstable_by_key(|row| row.height);
    let expected_history: Vec<_> = std::iter::once(ScriptHistoryRecord {
        txid: funding_txid,
        height: 1,
    })
    .chain(expected.iter().map(|block| ScriptHistoryRecord {
        txid: block.transactions[1].0,
        height: block.height,
    }))
    .collect();
    assert_eq!(
        history, expected_history,
        "funding and every linked spend must be indexed exactly once"
    );
    for block in &expected {
        for (txid, bytes) in &block.transactions {
            let Some((tx, locator)) = tx_index.transaction_block(txid).map_err(TestError::from)?
            else {
                return Err(Error::other(format!(
                    "missing indexed transaction {txid} at height {}",
                    block.height
                ))
                .into());
            };
            assert_eq!(
                (locator.height, locator.hash),
                (block.height, Hash256::from(block.hash))
            );
            assert_eq!(&consensus_bytes(&tx), bytes);
        }
    }
    let final_value = FUNDING_SAT - u64::from(BLOCKS);
    assert_eq!(
        script_index
            .unspent_outputs(script)
            .map_err(TestError::from)?,
        [ScriptIndexRecord {
            txid: prevout.txid,
            height: TARGET_HEIGHT,
            value: final_value,
            vout: 0,
        }],
        "only the final spend output may be live",
    );
    drop(tx_index);
    drop(script_index);

    let invalid = regtest_fixture::mined_block_with_prev_hash(
        prev_hash,
        TARGET_HEIGHT + 1,
        vec![
            regtest_fixture::coinbase(TARGET_HEIGHT + 1),
            spend(prevout, final_value - 1, OP_2),
        ],
    )
    .map_err(TestError::from)?;
    let refused = state.apply_block(&BlockImage::from_local(invalid));
    assert!(
        matches!(
            refused,
            Err(ConnectMutationError::NotCommitted(ApplyError::Consensus(
                ConsensusError::Script { input_index: 0, .. }
            )))
        ),
        "wrong unlocking value was not rejected as a script failure: {refused:?}"
    );
    assert_eq!(
        chain
            .applied_tip_snapshot()
            .map(|tip| (tip.height, tip.hash)),
        Some((TARGET_HEIGHT, target))
    );
    assert_eq!(
        state
            .durable_head()
            .load()
            .map_err(TestError::from)?
            .map(|head| (head.height, head.tip)),
        Some((TARGET_HEIGHT, target))
    );

    let metrics = recorder.0.lock();
    let preparation = metrics.require(PREPARATION, "seconds")?;
    let validation = metrics.require(VALIDATION, "seconds")?;
    let application = metrics.require(APPLICATION, "seconds")?;
    let retained = metrics.require(GAUGES, "bytes")?;
    let profiles = profiles.0.lock();
    let first_durable_group = profiles
        .first_durable_group
        .ok_or_else(|| Error::other("missing durable sync/commit profile"))?;
    assert_eq!(
        profiles
            .groups
            .iter()
            .map(|group| group.blocks)
            .sum::<u64>(),
        u64::from(BLOCKS)
    );
    assert!(
        !profiles.flush_wait_us.is_empty(),
        "missing successful group flush profile"
    );
    assert!(
        metrics.verified_windows > 0,
        "missing successful timed script verification"
    );
    assert_eq!(
        profiles.verification_units.iter().sum::<u64>(),
        u64::from(BLOCKS),
        "all timed blocks must reach window script verification"
    );
    assert!(
        profiles.script_preparation_us.len() == profiles.verification_units.len(),
        "missing window script preparation profile"
    );
    let elapsed_seconds = tick_finished.duration_since(tick_started).as_secs_f64();
    assert!(
        elapsed_seconds.is_normal(),
        "measurement clock did not advance"
    );
    let hashes: Vec<_> = expected
        .iter()
        .map(|block| block.hash.to_string())
        .collect();
    drop(status);
    state.request_shutdown();
    drop(chain);
    drop(state);
    let report = json!({
        "schema": "node_pipeline_measurement/v1",
        "workload": {
            "network": "regtest", "storage": "rocksdb", "cache_mib": CACHE_MIB,
            "validation": "full/native", "indexes": ["tx_lookup", "script_history", "script_live"],
            "setup_first_height": 0, "setup_last_height": SEED_HEIGHT, "setup_tip": seed_tip.to_string(),
            "timed_first_height": SEED_HEIGHT + 1, "timed_last_height": TARGET_HEIGHT,
            "timed_blocks": BLOCKS, "timed_transactions": BLOCKS * 2, "timed_spends": BLOCKS,
            "timed_block_hashes": hashes, "timed_serialized_bytes": timed_bytes,
            "block_stream_sha256": stream_sha256,
            "block_stream_scope": "concatenated consensus bytes in ascending height order, including genesis and seed",
            "enqueue_order": "reverse heights above the first timed block, then release the missing first block",
            "header_scope": "validated test-seam header staging during setup; production header authority and admission are not timed",
        },
        "preparation": preparation,
        "validation": {
            "histograms": validation, "successful_windows": metrics.verified_windows,
            "window_units_sample_count": profiles.verification_units.len(),
            "window_units": &profiles.verification_units,
            "script_preparation_us": &profiles.script_preparation_us,
            "invalid_script_successor_rejected": true,
        },
        "application": {"histograms": application, "scope": "per-block total excludes later group flush; buffered-application total contains window preparation, grouped application, durable flush and settlement; these are nested timings, not additive"},
        "durable_commit": {
            "unit": "microseconds", "group_sample_count": profiles.groups.len(),
            "groups": &profiles.groups, "flush_wait_sample_count": profiles.flush_wait_us.len(),
            "flush_wait_us": &profiles.flush_wait_us,
            "scope": "sync_us is block-body sync; commit_us is accepted-prefix durable commit; flush_wait_us covers the full group flush and overlaps both",
        },
        "index_application": {
            "unit": "seconds", "sample_count": 1, "covered_height": TARGET_HEIGHT,
            "first_durable_group_to_ready": index_ready.duration_since(first_durable_group).as_secs_f64(),
            "tick_return_to_ready": index_ready.duration_since(tick_finished).as_secs_f64(),
            "scope": "warm worker; first durable-group completion event through first aggregate Ready observation; transaction, script history, and script live queries independently gate the report at the exact applied tip; queue and batch wait, write work and any remaining chain settlement overlap; readiness polling begins after the releasing tick; not isolated index service time",
        },
        "throughput": {
            "unit": "blocks/second", "sample_count": 1, "elapsed_seconds": elapsed_seconds,
            "blocks_per_second": f64::from(BLOCKS) / elapsed_seconds,
            "scope": "enqueue the missing head through return of one synchronous sync tick; excludes reverse staging, post-tick index wait, and query checks",
        },
        "retained_memory": {
            "gauges": retained,
            "gauges_scope": "serialized bytes and attributed staged capacity, sampled after reverse staging and the releasing tick; not RSS",
            "owner_charge_unit": "bytes", "owner_charge_sample_count_per_owner": 3,
            "owner_charge_scope": "individual node-budget ledger observations by owner; neither simultaneous totals nor allocated heap or process RSS",
            "owner_charges": {"after_setup": charged_after_setup, "while_staged": charged_while_staged, "after_index_ready": charged_after_index},
            "rss_unit": "KiB", "rss_sample_count": 2,
            "linux_process_peak_rss": {"after_setup": rss_after_setup, "after_index_ready": rss_after_index},
            "rss_scope": "Linux VmHWM process-wide high water, both observations include setup; second includes staging, chain tick and index catch-up but not correctness queries or shutdown",
        },
        "capture": "local metrics recorder, chain-window DEBUG profiles, no other test in process",
    });
    writeln!(
        std::io::stdout().lock(),
        "{}",
        sonic_rs::to_string(&report).map_err(TestError::from)?
    )?;
    Ok(())
}
