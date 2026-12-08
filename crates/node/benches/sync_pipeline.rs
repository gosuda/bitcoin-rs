#![allow(clippy::print_stdout)]
#![allow(clippy::print_stderr)]
#![expect(
    clippy::as_conversions,
    reason = "benchmark casts are intentionally lossy for perf measurement"
)]
#![expect(
    clippy::unwrap_used,
    reason = "benchmark: panicking on setup failure is correct behavior"
)]
#![expect(
    clippy::cast_possible_truncation,
    reason = "benchmark: truncation is intentional for perf measurement"
)]
#![expect(
    clippy::cast_sign_loss,
    reason = "benchmark: sign loss is intentional for perf measurement"
)]
#![expect(
    clippy::cast_precision_loss,
    reason = "benchmark summary casts u64 counts/nanos to f64 rates/ms"
)]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{All, Message as SecpMessage, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{
    Amount as OracleAmount, OutPoint as OracleOutPoint, ScriptBuf as OracleScriptBuf,
    Sequence as OracleSequence, Transaction as OracleTx, TxIn as OracleTxIn, TxOut as OracleTxOut,
    Txid as OracleTxid, Witness as OracleWitness, absolute, opcodes,
    script::Builder as OracleBuilder, transaction,
};
use bitcoin_rs_chain::chain::regtest_fixture;
use bitcoin_rs_consensus::ValidationEngine;
use bitcoin_rs_consensus::primitives::encode::{deserialize, double_sha256};
use bitcoin_rs_consensus::primitives::{
    Amount, Block, BlockImage, CompactTarget, Hash256, Header, LockTime, Network, OutPoint,
    Sequence, Tx, TxIn, TxOut, Txid, Witness,
};
use bitcoin_rs_consensus::script::push_int;
use bitcoin_rs_consensus::verify_block::compute_merkle_root;
use bitcoin_rs_index::CapabilityState;
use bitcoin_rs_node::metrics::{CorpusIdentity, EvidenceIdentity, Sha256Hex};
use bitcoin_rs_node::state::NodeState;
use bitcoin_rs_node::{NodeConfig, ScriptIndexMode};
use bitcoin_rs_p2p::{
    InboundBlock, Message, PeerInfo, PeerLease, PeerRemote, PeerTable, QueuedFrame,
};
use bitcoin_rs_storage::StorageBackend;
use crossbeam_channel::{Receiver, unbounded};
use parking_lot::Mutex as ParkingMutex;
use sonic_rs::json;
use tempfile::TempDir;

pub mod evidence;

use evidence::disk_backed_tmpdir;
use evidence::{Cell, Interval, IntervalKind, LEDGER_SCHEMA, Ledger, Quantiles, Sample};

const WITNESS_COMMITMENT_PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
const WITNESS_RESERVED_VALUE: [u8; 32] = [0u8; 32];

const SPEND_PROXY_COINBASE_MATURITY: u32 = 100;
const SPEND_PROXY_FANOUT: u32 = 64;

const SYNC_PROXY_HEADER_EXTRA: u32 = 16;
const WINDOW_GROUP_BLOCKS: usize = 64;

const HARNESS_SCHEMA: &str = "ibd-harness-result-v1";
const WINDOW_ATTRIBUTION_SCHEMA: &str = "bitcoin-rs-window-attribution-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BenchMode {
    Smoke,
    LocalNoIndex,
    LocalIndexed,
    SchedulerReplay,
    WindowAttribution,
    All,
}

impl BenchMode {
    const fn label(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::LocalNoIndex => "local-no-index",
            Self::LocalIndexed => "local-indexed",
            Self::SchedulerReplay => "scheduler-replay",
            Self::WindowAttribution => "window-attribution",
            Self::All => "all",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "smoke" => Some(Self::Smoke),
            "local-no-index" => Some(Self::LocalNoIndex),
            "local-indexed" => Some(Self::LocalIndexed),
            "scheduler-replay" => Some(Self::SchedulerReplay),
            "window-attribution" => Some(Self::WindowAttribution),
            "all" => Some(Self::All),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CorpusProfile {
    Coinbase,
    SpendHeavy,
}

impl CorpusProfile {
    const fn label(self) -> &'static str {
        match self {
            Self::Coinbase => "coinbase",
            Self::SpendHeavy => "spend-heavy",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "coinbase" => Some(Self::Coinbase),
            "spend-heavy" => Some(Self::SpendHeavy),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeliveryOrder {
    InOrder,
    Reverse,
}

impl DeliveryOrder {
    const fn label(self) -> &'static str {
        match self {
            Self::InOrder => "in-order",
            Self::Reverse => "reverse",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "in-order" => Some(Self::InOrder),
            "reverse" => Some(Self::Reverse),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WindowArm {
    Control,
    Candidate,
}

impl WindowArm {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "control" => Some(Self::Control),
            "candidate" => Some(Self::Candidate),
            _ => None,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Candidate => "candidate",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WindowScenario {
    id: &'static str,
    body_blocks: u32,
    expected_groups: usize,
    spend_heavy: bool,
}

impl WindowScenario {
    const fn groups(self) -> usize {
        self.expected_groups
    }
}

const WINDOW_SCENARIOS: [WindowScenario; 3] = [
    WindowScenario {
        id: "single_group",
        body_blocks: 64,
        expected_groups: 1,
        spend_heavy: false,
    },
    WindowScenario {
        id: "multi_group",
        body_blocks: 128,
        expected_groups: 2,
        spend_heavy: false,
    },
    WindowScenario {
        id: "spend_heavy",
        body_blocks: 32,
        expected_groups: 1,
        spend_heavy: true,
    },
];

#[derive(Clone, Debug)]
struct HarnessArgs {
    mode: BenchMode,
    corpus_profile: CorpusProfile,
    measured_blocks: u32,
    seed_blocks: u32,
    warmup: usize,
    runs: usize,
    peers: usize,
    delivery: DeliveryOrder,
    backend: StorageBackend,
    dbcache_mb: u64,
    txindex: Option<bool>,
    script_index: Option<ScriptIndexMode>,
    blockfilterindex: Option<bool>,
    archive: Option<PathBuf>,
    manifest: Option<PathBuf>,
    output: Option<PathBuf>,
    arm: String,
    allow_volatile_tmp: bool,
    window_arm: Option<WindowArm>,
    window_scenario: Option<WindowScenario>,
}

impl Default for HarnessArgs {
    fn default() -> Self {
        Self {
            mode: BenchMode::Smoke,
            corpus_profile: CorpusProfile::SpendHeavy,
            measured_blocks: 64,
            seed_blocks: SPEND_PROXY_COINBASE_MATURITY,
            warmup: 1,
            runs: 3,
            peers: 4,
            delivery: DeliveryOrder::InOrder,
            backend: StorageBackend::RocksDb,
            dbcache_mb: 256,
            txindex: None,
            script_index: None,
            blockfilterindex: None,
            archive: None,
            manifest: None,
            output: None,
            arm: "candidate".into(),
            allow_volatile_tmp: false,
            window_arm: None,
            window_scenario: None,
        }
    }
}

fn parse_bool_flag(value: &str) -> Option<bool> {
    match value {
        "true" | "1" | "on" | "yes" => Some(true),
        "false" | "0" | "off" | "no" => Some(false),
        _ => None,
    }
}

fn parse_backend(value: &str) -> Option<StorageBackend> {
    match value {
        "rocksdb" => Some(StorageBackend::RocksDb),
        #[cfg(feature = "surrealkv")]
        "surrealkv" => Some(StorageBackend::SurrealKv),
        #[cfg(feature = "mdbx")]
        "mdbx" => Some(StorageBackend::Mdbx),
        _ => None,
    }
}

fn parse_script_index_flag(value: &str) -> Option<ScriptIndexMode> {
    ScriptIndexMode::parse(value)
}

fn print_usage_and_exit(code: i32) -> ! {
    eprintln!(
        "usage:\n\
         \tsync_pipeline [--smoke]\n\
         \tsync_pipeline --mode <local-no-index|local-indexed|scheduler-replay|window-attribution|all> [options]\n\
         \tsync_pipeline --window-attribution <control|candidate> <single_group|multi_group|spend_heavy>\n\n\
         note:\n\
         \tscheduler-replay injects decoded InboundBlocks into BlockSync channels\n\
         \t(scheduler/stager/apply replay; use ibd_bench.py p2p-loopback for wire P2P).\n\n\
         options:\n\
         \t--corpus-profile <coinbase|spend-heavy>   Synthetic corpus shape (default: spend-heavy)\n\
         \t--blocks <N>                              Measured blocks after seed (default: 64)\n\
         \t--seed-blocks <N>                         Starting-state blocks before timer (default: 100 for spend-heavy, 0 for coinbase)\n\
         \t--warmup <N>                              Warmup units excluded from stats (default: 1)\n\
         \t--runs <N>                                Measured units (default: 3)\n\
         \t--peers <N>                               Synthetic peer count for scheduler-replay (default: 4)\n\
         \t--delivery <in-order|reverse>             InboundBlock delivery order (default: in-order)\n\
         \t--backend <rocksdb|surrealkv|mdbx>        Storage backend (default: rocksdb)\n\
         \t--dbcache <MiB>                           Cache budget in MiB (default: 256)\n\
         \t--txindex <true|false>                    Override txindex\n\
         \t--scriptindex <off|utxo|full>             Override scriptindex\n\
         \t--blockfilterindex <true|false>           Override blockfilterindex\n\
         \t--archive <path>                          Core-framed archive file\n\
         \t--manifest <path>                         Corpus manifest JSON\n\
         \t--output <path>                           Write JSON report\n\
         \t--arm <label>                             Arm label (default: candidate)\n\
         \t--allow-volatile-tmp                      Allow tmpfs/ramfs TMPDIR (non-durable warning)"
    );
    std::process::exit(code);
}

fn parse_cli(raw_args: &[String]) -> HarnessArgs {
    let filtered: Vec<&str> = raw_args
        .iter()
        .map(String::as_str)
        .filter(|arg| *arg != "--bench")
        .collect();
    if filtered.iter().any(|arg| *arg == "--help" || *arg == "-h") {
        print_usage_and_exit(0);
    }

    let mut args = HarnessArgs::default();
    let mut blocks_explicit = false;
    let mut seed_explicit = false;
    let mut i = 0_usize;
    while i < filtered.len() {
        let flag = filtered[i];
        let next = |idx: &mut usize, name: &str| -> &str {
            *idx += 1;
            filtered.get(*idx).copied().unwrap_or_else(|| {
                eprintln!("missing value for {name}");
                print_usage_and_exit(2);
            })
        };
        match flag {
            "--smoke" => args.mode = BenchMode::Smoke,
            "--allow-volatile-tmp" => args.allow_volatile_tmp = true,
            "--mode" => {
                let value = next(&mut i, "--mode");
                args.mode = BenchMode::parse(value).unwrap_or_else(|| {
                    eprintln!("unknown --mode {value:?}");
                    print_usage_and_exit(2);
                });
            }
            "--corpus-profile" => {
                let value = next(&mut i, "--corpus-profile");
                args.corpus_profile = CorpusProfile::parse(value).unwrap_or_else(|| {
                    eprintln!("unknown --corpus-profile {value:?}");
                    print_usage_and_exit(2);
                });
            }
            "--blocks" => {
                let value = next(&mut i, "--blocks");
                args.measured_blocks = value.parse().unwrap_or_else(|_| {
                    eprintln!("invalid --blocks {value:?}");
                    print_usage_and_exit(2);
                });
                blocks_explicit = true;
            }
            "--seed-blocks" => {
                let value = next(&mut i, "--seed-blocks");
                args.seed_blocks = value.parse().unwrap_or_else(|_| {
                    eprintln!("invalid --seed-blocks {value:?}");
                    print_usage_and_exit(2);
                });
                seed_explicit = true;
            }
            "--warmup" => {
                let value = next(&mut i, "--warmup");
                args.warmup = value.parse().unwrap_or_else(|_| {
                    eprintln!("invalid --warmup {value:?}");
                    print_usage_and_exit(2);
                });
            }
            "--runs" => {
                let value = next(&mut i, "--runs");
                args.runs = value.parse().unwrap_or_else(|_| {
                    eprintln!("invalid --runs {value:?}");
                    print_usage_and_exit(2);
                });
            }
            "--peers" => {
                let value = next(&mut i, "--peers");
                args.peers = value.parse().unwrap_or_else(|_| {
                    eprintln!("invalid --peers {value:?}");
                    print_usage_and_exit(2);
                });
            }
            "--delivery" => {
                let value = next(&mut i, "--delivery");
                args.delivery = DeliveryOrder::parse(value).unwrap_or_else(|| {
                    eprintln!("unknown --delivery {value:?}");
                    print_usage_and_exit(2);
                });
            }
            "--backend" => {
                let value = next(&mut i, "--backend");
                args.backend = parse_backend(value).unwrap_or_else(|| {
                    eprintln!("unsupported --backend {value:?}");
                    print_usage_and_exit(2);
                });
            }
            "--dbcache" => {
                let value = next(&mut i, "--dbcache");
                args.dbcache_mb = value.parse().unwrap_or_else(|_| {
                    eprintln!("invalid --dbcache {value:?}");
                    print_usage_and_exit(2);
                });
            }
            "--txindex" => {
                let value = next(&mut i, "--txindex");
                args.txindex = Some(parse_bool_flag(value).unwrap_or_else(|| {
                    eprintln!("invalid --txindex {value:?}");
                    print_usage_and_exit(2);
                }));
            }
            "--scriptindex" => {
                let value = next(&mut i, "--scriptindex");
                args.script_index = Some(parse_script_index_flag(value).unwrap_or_else(|| {
                    eprintln!("invalid --scriptindex {value:?}");
                    print_usage_and_exit(2);
                }));
            }
            "--blockfilterindex" => {
                let value = next(&mut i, "--blockfilterindex");
                args.blockfilterindex = Some(parse_bool_flag(value).unwrap_or_else(|| {
                    eprintln!("invalid --blockfilterindex {value:?}");
                    print_usage_and_exit(2);
                }));
            }
            "--archive" => args.archive = Some(PathBuf::from(next(&mut i, "--archive"))),
            "--manifest" => args.manifest = Some(PathBuf::from(next(&mut i, "--manifest"))),
            "--output" => args.output = Some(PathBuf::from(next(&mut i, "--output"))),
            "--arm" => args.arm = next(&mut i, "--arm").to_owned(),
            "--window-attribution" => {
                args.mode = BenchMode::WindowAttribution;
                let arm_str = next(&mut i, "--window-attribution arm");
                let scen_str = next(&mut i, "--window-attribution scenario");
                args.window_arm = Some(WindowArm::parse(arm_str).unwrap_or_else(|| {
                    eprintln!("unknown window arm {arm_str:?}");
                    print_usage_and_exit(2);
                }));
                args.window_scenario = Some(
                    WINDOW_SCENARIOS
                        .iter()
                        .copied()
                        .find(|s| s.id == scen_str)
                        .unwrap_or_else(|| {
                            eprintln!("unknown window scenario {scen_str:?}");
                            print_usage_and_exit(2);
                        }),
                );
            }
            other => {
                eprintln!("unknown argument {other:?}");
                print_usage_and_exit(2);
            }
        }
        i += 1;
    }

    if !seed_explicit && args.corpus_profile == CorpusProfile::Coinbase {
        args.seed_blocks = 0;
    }
    if args.mode == BenchMode::Smoke && !blocks_explicit {
        args.measured_blocks = 8;
        args.warmup = 0;
        args.runs = 1;
    }
    if (args.archive.is_some()) != (args.manifest.is_some()) {
        eprintln!("--archive and --manifest must be passed together");
        print_usage_and_exit(2);
    }
    args
}

// ============================================================================
// Global telemetry capture: tracing spans + existing metrics:: signals
// ============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WindowSpanKind {
    TransitionHeld,
    FlushWait,
    FlushFailed,
}

#[derive(Clone, Copy, Debug)]
struct WindowSpan {
    kind: WindowSpanKind,
    duration_ns: u64,
    blocks: Option<u64>,
}

static WINDOW_SPANS: ParkingMutex<Vec<WindowSpan>> = ParkingMutex::new(Vec::new());

struct WindowSpanSubscriber;

impl WindowSpanSubscriber {
    fn watches(metadata: &tracing::Metadata<'_>) -> bool {
        metadata.is_event()
            && (metadata.fields().field("transition_held_us").is_some()
                || metadata.fields().field("flush_wait_us").is_some())
    }
}

#[derive(Default)]
struct WindowSpanVisitor {
    transition_held_us: Option<u128>,
    flush_wait_us: Option<u128>,
    blocks: Option<u64>,
    failed: bool,
}

impl tracing::field::Visit for WindowSpanVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, _value: &dyn std::fmt::Debug) {
        if field.name() == "flush_error" {
            self.failed = true;
        }
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        match field.name() {
            "blocks" => self.blocks = Some(value),
            "transition_held_us" => self.transition_held_us = Some(u128::from(value)),
            "flush_wait_us" => self.flush_wait_us = Some(u128::from(value)),
            _ => {}
        }
    }

    fn record_u128(&mut self, field: &tracing::field::Field, value: u128) {
        match field.name() {
            "transition_held_us" => self.transition_held_us = Some(value),
            "flush_wait_us" => self.flush_wait_us = Some(value),
            _ => {}
        }
    }
}

impl tracing::Subscriber for WindowSpanSubscriber {
    fn register_callsite(
        &self,
        metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        if Self::watches(metadata) {
            tracing::subscriber::Interest::always()
        } else {
            tracing::subscriber::Interest::never()
        }
    }

    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        Self::watches(metadata)
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = WindowSpanVisitor::default();
        event.record(&mut visitor);
        let micros_to_nanos =
            |micros: u128| u64::try_from(micros.saturating_mul(1_000)).unwrap_or(u64::MAX);
        let span = match (visitor.transition_held_us, visitor.flush_wait_us) {
            (Some(micros), None) => WindowSpan {
                kind: WindowSpanKind::TransitionHeld,
                duration_ns: micros_to_nanos(micros),
                blocks: None,
            },
            (None, Some(micros)) => WindowSpan {
                kind: if visitor.failed {
                    WindowSpanKind::FlushFailed
                } else {
                    WindowSpanKind::FlushWait
                },
                duration_ns: micros_to_nanos(micros),
                blocks: visitor.blocks,
            },
            _ => return,
        };
        WINDOW_SPANS.lock().push(span);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

#[derive(Default)]
struct MetricBag {
    counters: ParkingMutex<BTreeMap<String, u64>>,
    gauges: ParkingMutex<BTreeMap<String, f64>>,
    histograms: ParkingMutex<BTreeMap<String, Vec<u64>>>,
    recording: AtomicBool,
}

impl MetricBag {
    fn reset_and_enable(&self) {
        self.counters.lock().clear();
        self.gauges.lock().clear();
        self.histograms.lock().clear();
        WINDOW_SPANS.lock().clear();
        self.recording.store(true, Ordering::SeqCst);
    }

    fn disable(&self) {
        self.recording.store(false, Ordering::SeqCst);
    }

    fn snapshot(&self) -> MetricSnapshot {
        self.disable();
        MetricSnapshot {
            counters: self.counters.lock().clone(),
            gauges: self.gauges.lock().clone(),
            histograms: self.histograms.lock().clone(),
            spans: std::mem::take(&mut *WINDOW_SPANS.lock()),
        }
    }
}

static GLOBAL_METRICS: MetricBag = MetricBag {
    counters: ParkingMutex::new(BTreeMap::new()),
    gauges: ParkingMutex::new(BTreeMap::new()),
    histograms: ParkingMutex::new(BTreeMap::new()),
    recording: AtomicBool::new(false),
};

struct BagCounter(String);
impl metrics::CounterFn for BagCounter {
    fn increment(&self, value: u64) {
        if GLOBAL_METRICS.recording.load(Ordering::Relaxed) {
            let mut map = GLOBAL_METRICS.counters.lock();
            *map.entry(self.0.clone()).or_insert(0) += value;
        }
    }

    fn absolute(&self, value: u64) {
        if GLOBAL_METRICS.recording.load(Ordering::Relaxed) {
            GLOBAL_METRICS.counters.lock().insert(self.0.clone(), value);
        }
    }
}

struct BagGauge(String);
impl metrics::GaugeFn for BagGauge {
    fn increment(&self, value: f64) {
        if GLOBAL_METRICS.recording.load(Ordering::Relaxed) {
            let mut map = GLOBAL_METRICS.gauges.lock();
            let entry = map.entry(self.0.clone()).or_insert(0.0);
            *entry += value;
        }
    }

    fn decrement(&self, value: f64) {
        if GLOBAL_METRICS.recording.load(Ordering::Relaxed) {
            let mut map = GLOBAL_METRICS.gauges.lock();
            let entry = map.entry(self.0.clone()).or_insert(0.0);
            *entry -= value;
        }
    }

    fn set(&self, value: f64) {
        if GLOBAL_METRICS.recording.load(Ordering::Relaxed) {
            let mut map = GLOBAL_METRICS.gauges.lock();
            let entry = map.entry(self.0.clone()).or_insert(0.0);
            if self.0.contains("high_water") {
                if value > *entry {
                    *entry = value;
                }
            } else {
                *entry = value;
            }
        }
    }
}

struct BagHistogram {
    name: String,
    is_seconds: bool,
}

impl metrics::HistogramFn for BagHistogram {
    fn record(&self, value: f64) {
        if GLOBAL_METRICS.recording.load(Ordering::Relaxed) {
            let scaled = if self.is_seconds {
                (value * 1e9).round().max(0.0) as u64
            } else {
                value.round().max(0.0) as u64
            };
            GLOBAL_METRICS
                .histograms
                .lock()
                .entry(self.name.clone())
                .or_default()
                .push(scaled);
        }
    }
}

fn format_metric_key(key: &metrics::Key) -> String {
    let mut labels = key.labels();
    if let Some(first) = labels.next() {
        let mut out = format!("{}[{}={}", key.name(), first.key(), first.value());
        for label in labels {
            out.push(',');
            out.push_str(label.key());
            out.push('=');
            out.push_str(label.value());
        }
        out.push(']');
        out
    } else {
        key.name().to_owned()
    }
}

struct GlobalMetricsRecorder;

impl metrics::Recorder for GlobalMetricsRecorder {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        metrics::Counter::from_arc(Arc::new(BagCounter(format_metric_key(key))))
    }

    fn register_gauge(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::from_arc(Arc::new(BagGauge(format_metric_key(key))))
    }

    fn register_histogram(
        &self,
        key: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        let formatted = format_metric_key(key);
        let is_seconds = key.name().ends_with("_seconds");
        metrics::Histogram::from_arc(Arc::new(BagHistogram {
            name: formatted,
            is_seconds,
        }))
    }
}

struct MetricSnapshot {
    counters: BTreeMap<String, u64>,
    gauges: BTreeMap<String, f64>,
    histograms: BTreeMap<String, Vec<u64>>,
    spans: Vec<WindowSpan>,
}

impl MetricSnapshot {
    fn histogram_summary_json(&self) -> sonic_rs::Value {
        let mut out = serde_map();
        for (name, values) in &self.histograms {
            if let Ok(q) = Quantiles::of(values) {
                let sum: u128 = values.iter().map(|v| u128::from(*v)).sum();
                out.insert(
                    name.clone(),
                    json!({
                        "count": q.n,
                        "sum": u64::try_from(sum).unwrap_or(u64::MAX),
                        "p50": q.p50,
                        "p95": q.p95,
                        "p99": q.p99,
                        "max": q.max,
                    }),
                );
            }
        }
        sonic_rs::to_value(&out).unwrap()
    }

    fn span_values(&self, kind: WindowSpanKind) -> Vec<u64> {
        self.spans
            .iter()
            .filter(|s| s.kind == kind)
            .map(|s| s.duration_ns)
            .collect()
    }

    fn flush_group_blocks(&self) -> Vec<u64> {
        self.spans
            .iter()
            .filter(|s| s.kind == WindowSpanKind::FlushWait)
            .filter_map(|s| s.blocks)
            .collect()
    }
}

fn serde_map() -> BTreeMap<String, sonic_rs::Value> {
    BTreeMap::new()
}

// ============================================================================
// OS resource counters (/proc/self/{stat,status,io}) & storage footprint
// ============================================================================

#[derive(Clone, Copy, Debug, Default)]
struct ProcIoSnapshot {
    read_bytes: u64,
    write_bytes: u64,
    cancelled_write_bytes: u64,
}

fn read_proc_io() -> Option<ProcIoSnapshot> {
    let text = std::fs::read_to_string("/proc/self/io").ok()?;
    let mut out = ProcIoSnapshot::default();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim().parse::<u64>().unwrap_or(0);
            match k.trim() {
                "read_bytes" => out.read_bytes = val,
                "write_bytes" => out.write_bytes = val,
                "cancelled_write_bytes" => out.cancelled_write_bytes = val,
                _ => {}
            }
        }
    }
    Some(out)
}

fn read_proc_text(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn proc_kib(path: &str, field: &str) -> Option<u64> {
    let text = read_proc_text(path)?;
    text.lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|rest| rest.split_ascii_whitespace().next())
        .and_then(|value| value.parse().ok())
}

fn host_clk_tck_hz() -> u64 {
    if let Ok(bytes) = std::fs::read("/proc/self/auxv") {
        const WORD: usize = std::mem::size_of::<usize>();
        for pair in bytes.as_chunks::<{ WORD * 2 }>().0 {
            let (k_slice, v_slice) = pair.split_at(WORD);
            if let (Ok(k), Ok(v)) = (
                <[u8; WORD]>::try_from(k_slice),
                <[u8; WORD]>::try_from(v_slice),
            ) {
                let key = usize::from_ne_bytes(k);
                let val = usize::from_ne_bytes(v);
                if key == 0 {
                    break;
                }
                if key == 17 && val > 0 {
                    return u64::try_from(val).unwrap_or(100);
                }
            }
        }
    }
    if let Ok(out) = std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        && out.status.success()
        && let Ok(hz) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>()
        && hz > 0
    {
        return hz;
    }
    100
}

fn ticks_to_ns(delta_ticks: u64) -> u64 {
    let hz = host_clk_tck_hz().max(1);
    u64::try_from((u128::from(delta_ticks) * 1_000_000_000) / u128::from(hz)).unwrap_or(u64::MAX)
}

fn mount_fstype_for_tempdir() -> String {
    match disk_backed_tmpdir::require_disk_backed_temp_dir() {
        Ok(mount) => mount.fstype,
        Err(disk_backed_tmpdir::TempDirMountError::Volatile { fstype, .. }) => fstype,
        Err(_) => "unknown".into(),
    }
}

fn source_commit() -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn rustc_version() -> String {
    std::process::Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn compiled_features() -> String {
    let mut feats = Vec::new();
    if cfg!(feature = "ibd-bench") {
        feats.push("ibd-bench");
    }
    if cfg!(feature = "test-seam") {
        feats.push("test-seam");
    }
    if cfg!(feature = "kernel") {
        feats.push("kernel");
    }
    if cfg!(feature = "zmq") {
        feats.push("zmq");
    }
    if cfg!(feature = "silent-payments") {
        feats.push("silent-payments");
    }
    if cfg!(feature = "pool") {
        feats.push("pool");
    }
    if cfg!(feature = "pool-sv2") {
        feats.push("pool-sv2");
    }
    if cfg!(feature = "surrealkv") {
        feats.push("surrealkv");
    }
    if cfg!(feature = "mdbx") {
        feats.push("mdbx");
    }
    if feats.is_empty() {
        "none".into()
    } else {
        feats.join(",")
    }
}

const fn validation_mode_label(mode: bitcoin_rs_chain::ValidationMode) -> &'static str {
    match mode {
        bitcoin_rs_chain::ValidationMode::Full => "full",
        bitcoin_rs_chain::ValidationMode::AssumeValid => "assume-valid",
    }
}

const fn script_index_label(mode: ScriptIndexMode) -> &'static str {
    match mode {
        ScriptIndexMode::Disabled => "off",
        ScriptIndexMode::Utxo => "utxo",
        ScriptIndexMode::Full => "full",
    }
}

fn process_cpu_ticks() -> u64 {
    let Some(stat) = read_proc_text("/proc/self/stat") else {
        return 0;
    };
    let Some((_, after_comm)) = stat.rsplit_once(')') else {
        return 0;
    };
    let mut fields = after_comm.split_ascii_whitespace().skip(11);
    let user: u64 = fields.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let system: u64 = fields.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    user.saturating_add(system)
}

fn reset_peak_rss() -> (u64, bool) {
    let reset = std::fs::OpenOptions::new()
        .write(true)
        .open("/proc/self/clear_refs")
        .and_then(|mut file| file.write_all(b"5"));
    let resident_kib = proc_kib("/proc/self/status", "VmRSS:").unwrap_or(0);
    if reset.is_err() {
        return (resident_kib.saturating_mul(1024), false);
    }
    (resident_kib.saturating_mul(1024), true)
}

fn dir_apparent_bytes(root: &Path) -> u64 {
    let mut total = 0_u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push(entry.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

// ============================================================================
// Synthetic corpus & Core-framed archive loader
// ============================================================================

struct SigningKeys {
    secp: Secp256k1<All>,
    p2pkh: Vec<bitcoin::PublicKey>,
    p2wpkh: Vec<bitcoin::PublicKey>,
    p2wsh: Vec<bitcoin::PublicKey>,
}

impl SigningKeys {
    fn new() -> Self {
        let secp = Secp256k1::new();
        let p2pkh = (0..SPEND_PROXY_FANOUT)
            .map(|i| secret_pubkey(&secp, 0xA0 + (i as u8 % 32)))
            .collect();
        let p2wpkh = (0..SPEND_PROXY_FANOUT)
            .map(|i| secret_pubkey(&secp, 0xB0 + (i as u8 % 32)))
            .collect();
        let p2wsh = (0..3).map(|i| secret_pubkey(&secp, 0xC0 + i)).collect();
        Self {
            secp,
            p2pkh,
            p2wpkh,
            p2wsh,
        }
    }
}

fn secret_pubkey(secp: &Secp256k1<All>, byte: u8) -> bitcoin::PublicKey {
    let secret =
        SecretKey::from_slice(&[byte; 32]).unwrap_or_else(|e| panic!("invalid secret key: {e}"));
    bitcoin::PublicKey::new(bitcoin::secp256k1::PublicKey::from_secret_key(
        secp, &secret,
    ))
}

fn secret_key(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap_or_else(|e| panic!("invalid secret key: {e}"))
}

fn coinbase_script_sig(height: u32) -> Vec<u8> {
    let mut script = push_int(i64::from(height));
    script.push(0x01);
    script.push(0x00);
    script
}

fn regtest_block_subsidy(height: u32) -> u64 {
    let halvings = height / 150;
    if halvings >= 64 {
        0
    } else {
        5_000_000_000_u64 >> halvings
    }
}

fn coinbase_transaction(height: u32) -> Tx {
    Tx {
        version: 2,
        lock_time: LockTime::ZERO,
        inputs: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: coinbase_script_sig(height).into(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        outputs: vec![TxOut {
            value: Amount::from_sat(regtest_block_subsidy(height)),
            script_pubkey: vec![0x51].into(),
        }],
    }
}

fn child_coinbase_block(parent: &Block, height: u32) -> Block {
    let mut block = Block {
        header: Header {
            version: 4,
            prev_blockhash: parent.block_hash(),
            merkle_root: Hash256::default(),
            time: parent.header.time.saturating_add(1),
            bits: CompactTarget::from_consensus(regtest_fixture::REGTEST_BITS),
            nonce: 0,
        },
        txs: vec![coinbase_transaction(height)],
    };
    block.header.merkle_root = regtest_fixture::merkle_root(&block.txs).unwrap_or_default();
    regtest_fixture::mine_block_to_declared_target(&mut block)
        .unwrap_or_else(|error| panic!("mining proxy block failed: {error}"));
    block
}

fn p2wsh_2of3_redeem_script(keys: &SigningKeys) -> OracleScriptBuf {
    OracleBuilder::new()
        .push_int(2)
        .push_key(&keys.p2wsh[0])
        .push_key(&keys.p2wsh[1])
        .push_key(&keys.p2wsh[2])
        .push_int(3)
        .push_opcode(opcodes::all::OP_CHECKMULTISIG)
        .into_script()
}

fn witness_commitment_for_coinbase() -> Hash256 {
    let root = [0u8; 32];
    let mut buffer = [0u8; 64];
    buffer[..32].copy_from_slice(&root);
    buffer[32..].copy_from_slice(&WITNESS_RESERVED_VALUE);
    double_sha256(&buffer)
}

fn witness_commitment_script_pubkey(commitment: &Hash256) -> Vec<u8> {
    let mut script = Vec::with_capacity(38);
    script.extend_from_slice(&WITNESS_COMMITMENT_PREFIX);
    script.extend_from_slice(commitment.as_byte_array());
    script
}

fn block_witness_commitment(txs: &[Tx]) -> Hash256 {
    let mut leaves: Vec<[u8; 32]> = txs
        .iter()
        .enumerate()
        .map(|(i, tx)| {
            if i == 0 {
                [0u8; 32]
            } else {
                *tx.wtxid().as_bytes()
            }
        })
        .collect();
    let root = compute_merkle_root(&mut leaves).unwrap_or([0u8; 32]);
    let mut buffer = [0u8; 64];
    buffer[..32].copy_from_slice(&root);
    buffer[32..].copy_from_slice(&WITNESS_RESERVED_VALUE);
    double_sha256(&buffer)
}

fn signed_fanout_coinbase_transaction(height: u32, keys: &SigningKeys) -> Tx {
    let output_value = regtest_block_subsidy(height) / u64::from(SPEND_PROXY_FANOUT);
    let mut outputs = Vec::with_capacity(SPEND_PROXY_FANOUT as usize + 1);
    for i in 0..22u32 {
        let pkh = keys.p2pkh[usize::try_from(i).unwrap()].pubkey_hash();
        let script = OracleScriptBuf::new_p2pkh(&pkh);
        outputs.push(TxOut {
            value: Amount::from_sat(output_value),
            script_pubkey: script.as_bytes().to_vec().into(),
        });
    }
    for i in 0..22u32 {
        let pkh = keys.p2wpkh[usize::try_from(i).unwrap()]
            .wpubkey_hash()
            .unwrap();
        let script = OracleScriptBuf::new_p2wpkh(&pkh);
        outputs.push(TxOut {
            value: Amount::from_sat(output_value),
            script_pubkey: script.as_bytes().to_vec().into(),
        });
    }
    for _ in 0..20u32 {
        let redeem = p2wsh_2of3_redeem_script(keys);
        let script_hash = redeem.wscript_hash();
        let script = OracleScriptBuf::new_p2wsh(&script_hash);
        outputs.push(TxOut {
            value: Amount::from_sat(output_value),
            script_pubkey: script.as_bytes().to_vec().into(),
        });
    }
    let commitment = witness_commitment_for_coinbase();
    outputs.push(TxOut {
        value: Amount::from_sat(0),
        script_pubkey: witness_commitment_script_pubkey(&commitment).into(),
    });

    Tx {
        version: 2,
        lock_time: LockTime::ZERO,
        inputs: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: coinbase_script_sig(height).into(),
            sequence: Sequence::MAX,
            witness: vec![WITNESS_RESERVED_VALUE.to_vec()].into(),
        }],
        outputs,
    }
}

fn bench_p2pkh_output_script(keys: &SigningKeys) -> Vec<u8> {
    OracleScriptBuf::new_p2pkh(&keys.p2pkh[0].pubkey_hash())
        .as_bytes()
        .to_vec()
}

fn to_native_tx(tx: &OracleTx) -> Tx {
    let bytes = bitcoin::consensus::serialize(tx);
    deserialize(&bytes).unwrap_or_else(|e| panic!("oracle transaction must decode natively: {e}"))
}

fn build_signed_p2pkh_spend(
    source_txid: OracleTxid,
    vout: u32,
    keys: &SigningKeys,
    key_index: usize,
    output_value: u64,
) -> Tx {
    let pubkey = keys.p2pkh[key_index];
    let pkh = pubkey.pubkey_hash();
    let script_pubkey = OracleScriptBuf::new_p2pkh(&pkh);
    let mut tx = OracleTx {
        version: transaction::Version(2),
        lock_time: absolute::LockTime::ZERO,
        input: vec![OracleTxIn {
            previous_output: OracleOutPoint {
                txid: source_txid,
                vout,
            },
            script_sig: OracleScriptBuf::new(),
            sequence: OracleSequence::MAX,
            witness: OracleWitness::new(),
        }],
        output: vec![OracleTxOut {
            value: OracleAmount::from_sat(output_value),
            script_pubkey: OracleScriptBuf::from_bytes(bench_p2pkh_output_script(keys)),
        }],
    };
    let cache = SighashCache::new(&tx);
    let sighash = cache
        .legacy_signature_hash(0, &script_pubkey, EcdsaSighashType::All as u32)
        .unwrap_or_else(|e| panic!("p2pkh sighash: {e}"));
    let secret = secret_key(0xA0 + (key_index as u8 % 32));
    let message = SecpMessage::from_digest(*sighash.as_byte_array());
    let mut sig = keys.secp.sign_ecdsa(&message, &secret);
    sig.normalize_s();
    let mut sig_bytes = sig.serialize_der().as_ref().to_vec();
    sig_bytes.push(EcdsaSighashType::All as u8);
    let mut script_sig = Vec::with_capacity(sig_bytes.len() + 35);
    script_sig.push(sig_bytes.len() as u8);
    script_sig.extend_from_slice(&sig_bytes);
    let pubkey_bytes = pubkey.inner.serialize();
    script_sig.push(pubkey_bytes.len() as u8);
    script_sig.extend_from_slice(&pubkey_bytes);
    tx.input[0].script_sig = OracleScriptBuf::from_bytes(script_sig);
    to_native_tx(&tx)
}

fn build_signed_p2wpkh_spend(
    source_txid: OracleTxid,
    vout: u32,
    prevout_value: u64,
    keys: &SigningKeys,
    key_index: usize,
    output_value: u64,
) -> Tx {
    let pubkey = keys.p2wpkh[key_index];
    let wpkh = pubkey.wpubkey_hash().unwrap();
    let script_pubkey = OracleScriptBuf::new_p2wpkh(&wpkh);
    let mut tx = OracleTx {
        version: transaction::Version(2),
        lock_time: absolute::LockTime::ZERO,
        input: vec![OracleTxIn {
            previous_output: OracleOutPoint {
                txid: source_txid,
                vout,
            },
            script_sig: OracleScriptBuf::new(),
            sequence: OracleSequence::MAX,
            witness: OracleWitness::new(),
        }],
        output: vec![OracleTxOut {
            value: OracleAmount::from_sat(output_value),
            script_pubkey: OracleScriptBuf::from_bytes(bench_p2pkh_output_script(keys)),
        }],
    };
    let mut cache = SighashCache::new(&tx);
    let sighash = cache
        .p2wpkh_signature_hash(
            0,
            &script_pubkey,
            OracleAmount::from_sat(prevout_value),
            EcdsaSighashType::All,
        )
        .unwrap_or_else(|e| panic!("p2wpkh sighash: {e}"));
    let secret = secret_key(0xB0 + (key_index as u8 % 32));
    let message = SecpMessage::from_digest(*sighash.as_byte_array());
    let mut sig = keys.secp.sign_ecdsa(&message, &secret);
    sig.normalize_s();
    let mut sig_bytes = sig.serialize_der().as_ref().to_vec();
    sig_bytes.push(EcdsaSighashType::All as u8);
    tx.input[0].witness =
        OracleWitness::from_slice(&[sig_bytes, pubkey.inner.serialize().to_vec()]);
    to_native_tx(&tx)
}

fn build_signed_p2wsh_spend(
    source_txid: OracleTxid,
    vout: u32,
    prevout_value: u64,
    keys: &SigningKeys,
    output_value: u64,
) -> Tx {
    let redeem = p2wsh_2of3_redeem_script(keys);
    let mut tx = OracleTx {
        version: transaction::Version(2),
        lock_time: absolute::LockTime::ZERO,
        input: vec![OracleTxIn {
            previous_output: OracleOutPoint {
                txid: source_txid,
                vout,
            },
            script_sig: OracleScriptBuf::new(),
            sequence: OracleSequence::MAX,
            witness: OracleWitness::new(),
        }],
        output: vec![OracleTxOut {
            value: OracleAmount::from_sat(output_value),
            script_pubkey: OracleScriptBuf::from_bytes(bench_p2pkh_output_script(keys)),
        }],
    };
    let mut cache = SighashCache::new(&tx);
    let sighash = cache
        .p2wsh_signature_hash(
            0,
            &redeem,
            OracleAmount::from_sat(prevout_value),
            EcdsaSighashType::All,
        )
        .unwrap_or_else(|e| panic!("p2wsh sighash: {e}"));
    let mut sigs = Vec::with_capacity(2);
    for &key_byte in &[0xC0u8, 0xC1] {
        let secret = secret_key(key_byte);
        let message = SecpMessage::from_digest(*sighash.as_byte_array());
        let mut sig = keys.secp.sign_ecdsa(&message, &secret);
        sig.normalize_s();
        let mut sig_bytes = sig.serialize_der().as_ref().to_vec();
        sig_bytes.push(EcdsaSighashType::All as u8);
        sigs.push(sig_bytes);
    }
    let witness_items: Vec<Vec<u8>> = vec![
        Vec::new(),
        sigs[0].clone(),
        sigs[1].clone(),
        redeem.as_bytes().to_vec(),
    ];
    tx.input[0].witness = OracleWitness::from_slice(&witness_items);
    to_native_tx(&tx)
}

fn build_signed_spend_tx(
    source_txid: Txid,
    vout: u32,
    prevout_value: u64,
    keys: &SigningKeys,
) -> Tx {
    let output_value = prevout_value.saturating_sub(1);
    let oracle_txid = OracleTxid::from_slice(source_txid.as_bytes()).unwrap();
    if vout < 22 {
        build_signed_p2pkh_spend(oracle_txid, vout, keys, vout as usize, output_value)
    } else if vout < 44 {
        build_signed_p2wpkh_spend(
            oracle_txid,
            vout,
            prevout_value,
            keys,
            (vout - 22) as usize,
            output_value,
        )
    } else {
        build_signed_p2wsh_spend(oracle_txid, vout, prevout_value, keys, output_value)
    }
}

fn child_signed_fanout_coinbase_block(parent: &Block, height: u32, keys: &SigningKeys) -> Block {
    let coinbase = signed_fanout_coinbase_transaction(height, keys);
    let mut block = Block {
        header: Header {
            version: 4,
            prev_blockhash: parent.block_hash(),
            merkle_root: Hash256::default(),
            time: parent.header.time.saturating_add(1),
            bits: CompactTarget::from_consensus(regtest_fixture::REGTEST_BITS),
            nonce: 0,
        },
        txs: vec![coinbase],
    };
    block.header.merkle_root = regtest_fixture::merkle_root(&block.txs).unwrap_or_default();
    regtest_fixture::mine_block_to_declared_target(&mut block)
        .unwrap_or_else(|error| panic!("mining proxy block failed: {error}"));
    block
}

fn child_signed_spend_fanout_block(
    parent: &Block,
    height: u32,
    source_block: &Block,
    keys: &SigningKeys,
) -> Block {
    let source_coinbase = source_block
        .txs
        .first()
        .unwrap_or_else(|| panic!("signed-spend source block missing coinbase"));
    let source_txid = source_coinbase.txid();
    let mut spends = Vec::with_capacity(SPEND_PROXY_FANOUT as usize);
    for vout in 0..SPEND_PROXY_FANOUT {
        let prevout_value = source_coinbase.outputs[vout as usize].value.to_sat();
        spends.push(build_signed_spend_tx(
            source_txid,
            vout,
            prevout_value,
            keys,
        ));
    }
    let mut txs = Vec::with_capacity(spends.len() + 1);
    txs.push(signed_fanout_coinbase_transaction(height, keys));
    txs.extend(spends);
    let mut block = Block {
        header: Header {
            version: 4,
            prev_blockhash: parent.block_hash(),
            merkle_root: Hash256::default(),
            time: parent.header.time.saturating_add(1),
            bits: CompactTarget::from_consensus(regtest_fixture::REGTEST_BITS),
            nonce: 0,
        },
        txs,
    };
    let commitment = block_witness_commitment(&block.txs);
    let last = block.txs[0].outputs.last_mut().unwrap();
    last.script_pubkey = witness_commitment_script_pubkey(&commitment).into();
    block.header.merkle_root = regtest_fixture::merkle_root(&block.txs).unwrap_or_default();
    regtest_fixture::mine_block_to_declared_target(&mut block)
        .unwrap_or_else(|error| panic!("mining signed target block failed: {error}"));
    block
}

struct CorpusData {
    network: Network,
    id: String,
    manifest_sha256: Sha256Hex,
    archive_sha256: Option<Sha256Hex>,
    start_height: u32,
    stop_height: u32,
    stop_hash: String,
    genesis: Block,
    seed_blocks: Vec<Block>,
    measured_blocks: Vec<Block>,
}

fn build_synthetic_corpus(
    profile: CorpusProfile,
    seed_count: u32,
    measured_count: u32,
) -> CorpusData {
    let genesis = Network::Regtest.genesis_block();
    let total = seed_count.saturating_add(measured_count);
    let mut all_blocks = Vec::with_capacity(total as usize + 1);
    all_blocks.push(genesis.clone());
    let mut parent = genesis.clone();

    match profile {
        CorpusProfile::Coinbase => {
            for height in 1..=total {
                let block = child_coinbase_block(&parent, height);
                parent = block.clone();
                all_blocks.push(block);
            }
        }
        CorpusProfile::SpendHeavy => {
            let keys = SigningKeys::new();
            let effective_seed = seed_count.max(SPEND_PROXY_COINBASE_MATURITY);
            let effective_total = effective_seed.saturating_add(measured_count);
            all_blocks.reserve(effective_total as usize);
            for height in 1..=effective_total {
                let block = if height <= SPEND_PROXY_COINBASE_MATURITY {
                    child_signed_fanout_coinbase_block(&parent, height, &keys)
                } else {
                    let source_height = height.saturating_sub(SPEND_PROXY_COINBASE_MATURITY);
                    let source_idx = usize::try_from(source_height).unwrap();
                    child_signed_spend_fanout_block(&parent, height, &all_blocks[source_idx], &keys)
                };
                parent = block.clone();
                all_blocks.push(block);
            }
        }
    }

    let split = if profile == CorpusProfile::SpendHeavy {
        usize::try_from(seed_count.max(SPEND_PROXY_COINBASE_MATURITY)).unwrap()
    } else {
        usize::try_from(seed_count).unwrap()
    };
    let seed_blocks = all_blocks[1..=split].to_vec();
    let measured_blocks = all_blocks[split + 1..].to_vec();

    let mut digest_input = Vec::new();
    for block in &measured_blocks {
        digest_input.extend_from_slice(block.block_hash().as_bytes());
    }
    let manifest_sha256 = Sha256Hex::digest(&digest_input);
    let start_height = u32::try_from(split).unwrap();
    let stop_height = u32::try_from(split.saturating_add(measured_blocks.len())).unwrap();
    let stop_hash = measured_blocks.last().map_or_else(
        || format!("{}", genesis.block_hash()),
        |b| format!("{}", b.block_hash()),
    );
    CorpusData {
        network: Network::Regtest,
        id: format!(
            "synthetic.{}.{}x{}",
            profile.label(),
            split,
            measured_blocks.len()
        ),
        manifest_sha256,
        archive_sha256: None,
        start_height,
        stop_height,
        stop_hash,
        genesis,
        seed_blocks,
        measured_blocks,
    }
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum RawCorpusManifest {
    Framed {
        network: String,
        network_magic: String,
        #[serde(default)]
        start_height: Option<u32>,
        #[serde(default)]
        stop_height: Option<u32>,
        #[serde(default)]
        archive_sha256: Option<String>,
        blocks: Vec<RawManifestEntry>,
    },
    Corpus {
        network: String,
        network_magic: String,
        #[serde(default)]
        start_height: Option<u32>,
        #[serde(default)]
        stop_height: Option<u32>,
        #[serde(default)]
        archive_sha256: Option<String>,
        entries: Vec<RawManifestEntry>,
    },
}

#[derive(serde::Deserialize)]
struct RawManifestEntry {
    height: u32,
    payload_length: usize,
    hash: String,
}

fn load_archive_corpus(archive_path: &Path, manifest_path: &Path, seed_count: u32) -> CorpusData {
    let manifest_bytes = std::fs::read(manifest_path)
        .unwrap_or_else(|e| panic!("read manifest {}: {e}", manifest_path.display()));
    let manifest_sha256 = Sha256Hex::digest(&manifest_bytes);
    let archive_bytes = std::fs::read(archive_path)
        .unwrap_or_else(|e| panic!("read archive {}: {e}", archive_path.display()));
    let archive_sha256 = Sha256Hex::digest(&archive_bytes);
    let parsed: RawCorpusManifest = sonic_rs::from_slice(&manifest_bytes)
        .unwrap_or_else(|e| panic!("parse manifest {}: {e}", manifest_path.display()));
    let (network_name, magic_hex, declared_start, declared_stop, declared_archive_sha, entries) =
        match parsed {
            RawCorpusManifest::Framed {
                network,
                network_magic,
                start_height,
                stop_height,
                archive_sha256,
                blocks,
            } => (
                network,
                network_magic,
                start_height,
                stop_height,
                archive_sha256,
                blocks,
            ),
            RawCorpusManifest::Corpus {
                network,
                network_magic,
                start_height,
                stop_height,
                archive_sha256,
                entries,
            } => (
                network,
                network_magic,
                start_height,
                stop_height,
                archive_sha256,
                entries,
            ),
        };
    if let Some(expected_sha) = declared_archive_sha {
        assert_eq!(
            archive_sha256.to_string(),
            expected_sha.to_ascii_lowercase(),
            "archive sha256 mismatch against manifest"
        );
    }
    let network = match network_name.as_str() {
        "mainnet" => Network::Mainnet,
        "testnet" | "testnet3" => Network::Testnet3,
        "testnet4" => Network::Testnet4,
        "signet" => Network::Signet,
        "regtest" => Network::Regtest,
        other => panic!("unsupported manifest network {other:?}"),
    };
    let expected_magic = network.magic();
    let parsed_magic: [u8; 4] = bitcoin_rs_consensus::primitives::hex::hex_decode_array(&magic_hex)
        .unwrap_or_else(|_| panic!("invalid network_magic {magic_hex:?}"));
    assert_eq!(parsed_magic, expected_magic, "manifest magic mismatch");

    assert!(
        !entries.is_empty(),
        "archive manifest must contain at least genesis"
    );
    let first_height = entries[0].height;
    if let Some(declared) = declared_start {
        assert_eq!(
            declared, first_height,
            "manifest start_height ({declared}) mismatches first entry height ({first_height})"
        );
    }
    assert_eq!(
        first_height, 0,
        "sync_pipeline archive replay starts from genesis height 0; got start_height={first_height}"
    );
    let last_height = entries.last().unwrap().height;
    if let Some(declared) = declared_stop {
        assert_eq!(
            declared, last_height,
            "manifest stop_height ({declared}) mismatches last entry height ({last_height})"
        );
    }

    let mut cursor = std::io::Cursor::new(&archive_bytes);
    let mut blocks = Vec::with_capacity(entries.len());
    for (idx, entry) in entries.iter().enumerate() {
        let expected_height = u32::try_from(idx).unwrap();
        assert_eq!(
            entry.height, expected_height,
            "manifest height gap or out-of-order entry at index {idx}: expected {expected_height}, got {}",
            entry.height
        );
        let mut hdr = [0u8; 8];
        cursor
            .read_exact(&mut hdr)
            .unwrap_or_else(|e| panic!("read record header at height {}: {e}", entry.height));
        assert_eq!(
            hdr[..4],
            expected_magic,
            "archive magic mismatch at height {}",
            entry.height
        );
        let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        assert_eq!(
            len, entry.payload_length,
            "archive payload length mismatch at height {}",
            entry.height
        );
        let mut payload = vec![0u8; len];
        cursor
            .read_exact(&mut payload)
            .unwrap_or_else(|e| panic!("read payload at height {}: {e}", entry.height));
        let block: Block = deserialize(&payload)
            .unwrap_or_else(|e| panic!("decode block at height {}: {e}", entry.height));
        let actual_hash = format!("{}", block.block_hash());
        assert_eq!(
            actual_hash,
            entry.hash.to_ascii_lowercase(),
            "archive block hash mismatch at height {}",
            entry.height
        );
        blocks.push(block);
    }
    assert_eq!(
        usize::try_from(cursor.position()).unwrap(),
        archive_bytes.len(),
        "archive has trailing bytes beyond manifest entries"
    );
    let genesis = blocks.remove(0);
    let split = usize::try_from(seed_count).unwrap().min(blocks.len());
    let seed_blocks = blocks[..split].to_vec();
    let measured_blocks = blocks[split..].to_vec();
    assert!(
        !measured_blocks.is_empty(),
        "archive must have at least one measured block after --seed-blocks {seed_count}"
    );
    let start_height = u32::try_from(seed_blocks.len()).unwrap();
    let stop_height =
        u32::try_from(seed_blocks.len().saturating_add(measured_blocks.len())).unwrap();
    let stop_hash = format!("{}", measured_blocks.last().unwrap().block_hash());
    CorpusData {
        network,
        id: format!(
            "archive.{}.{}x{}",
            network.identity_name(),
            seed_blocks.len(),
            measured_blocks.len()
        ),
        manifest_sha256,
        archive_sha256: Some(archive_sha256),
        start_height,
        stop_height,
        stop_hash,
        genesis,
        seed_blocks,
        measured_blocks,
    }
}

// ============================================================================
// Node configuration, starting-state preparation & workload execution
// ============================================================================

fn bench_engine() -> ValidationEngine {
    let spelling =
        std::env::var("BITCOIN_RS_VALIDATION_ENGINE").unwrap_or_else(|_| "native".into());
    let engine = ValidationEngine::parse(&spelling)
        .unwrap_or_else(|| panic!("unknown BITCOIN_RS_VALIDATION_ENGINE {spelling:?}"));
    assert!(
        engine.is_supported(),
        "BITCOIN_RS_VALIDATION_ENGINE={spelling:?} is not compiled in this build"
    );
    engine
}

fn node_config_for(
    data_dir: &Path,
    network: Network,
    backend: StorageBackend,
    dbcache_mb: u64,
    txindex: bool,
    script_index: ScriptIndexMode,
    blockfilterindex: bool,
) -> NodeConfig {
    let mut config = NodeConfig::default_for_network(network);
    config.data_dir = data_dir.to_path_buf();
    config.p2p.listen.clear();
    config.storage.backend = backend;
    config.storage.dbcache_mb = dbcache_mb;
    config.indexes.txindex = txindex;
    config.indexes.script_index = script_index;
    config.indexes.blockfilterindex = blockfilterindex;
    config.validation.assume_valid_height = 0;
    config.validation.mode = bitcoin_rs_chain::ValidationMode::Full;
    config.validation.engine = bench_engine();
    config
}

fn install_synthetic_peers(
    peer_table: &Arc<PeerTable>,
    peer_count: usize,
    best_height: i32,
) -> Vec<Receiver<QueuedFrame>> {
    let mut rxs = Vec::with_capacity(peer_count);
    for index in 0..peer_count {
        let port = u16::try_from(18_333_usize.saturating_add(index)).unwrap();
        let endpoint = bitcoin_rs_p2p::PeerEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let addr = PeerRemote::Endpoint(endpoint);
        let (tx, rx) = unbounded::<QueuedFrame>();
        let lease = PeerLease::new(tx);
        peer_table.register(addr, lease.clone());
        let info: PeerInfo = bitcoin_rs_p2p::test_support::synthetic_peer(addr, best_height);
        peer_table.publish_info(addr, &lease, info);
        rxs.push(rx);
    }
    rxs
}

fn drain_getdata_requests(
    rxs: &[Receiver<QueuedFrame>],
    mut on_request: impl FnMut(Hash256),
) -> usize {
    rxs.iter()
        .flat_map(Receiver::try_iter)
        .filter_map(|frame| match frame.into_message() {
            Message::GetData(items) => Some(items),
            _ => None,
        })
        .flatten()
        .filter_map(|item| bitcoin_rs_p2p::inv::inventory_block_hash(&item))
        .inspect(|hash| on_request(*hash))
        .count()
}

fn seed_starting_state(state: &NodeState, corpus: &CorpusData) {
    let genesis_image = BlockImage::from_local(corpus.genesis.clone());
    state
        .apply_block(&genesis_image)
        .unwrap_or_else(|e| panic!("apply genesis failed: {e}"));
    if !corpus.seed_blocks.is_empty() {
        let seed_headers: Vec<Header> = corpus.seed_blocks.iter().map(|b| b.header).collect();
        state
            .chainstate()
            .admit_headers(&seed_headers)
            .unwrap_or_else(|e| panic!("admit seed headers failed: {e}"));
        let seed_images: Vec<BlockImage> = corpus
            .seed_blocks
            .iter()
            .cloned()
            .map(BlockImage::from_local)
            .collect();
        apply_images_in_windows(state, &seed_images);
    }
    state
        .publish_checkpoint()
        .unwrap_or_else(|e| panic!("seed checkpoint publish failed: {e}"));
}

fn apply_images_in_windows(state: &NodeState, images: &[BlockImage]) {
    let mut cursor = 0_usize;
    while cursor < images.len() {
        let win_len = state
            .window_len(&mut images[cursor..].iter().map(|img| img.bytes().len()))
            .max(1);
        let end = cursor.saturating_add(win_len).min(images.len());
        let refs: Vec<&BlockImage> = images[cursor..end].iter().collect();
        let applied = state
            .apply_window(&refs)
            .unwrap_or_else(|e| panic!("apply_window failed at offset {cursor}: {e}"));
        assert_eq!(applied, refs.len(), "short window apply at offset {cursor}");
        cursor = end;
    }
}

fn wait_for_indexes_ready(
    state: &NodeState,
    target_height: u32,
    txindex: bool,
    script_index: ScriptIndexMode,
    blockfilterindex: bool,
) {
    let status = state.derived_index_status();
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    // Coverage order matches `IndexCapability::ALL`:
    // [0] TxLookup, [1] ScriptHistory, [2] ScriptLive, [3] CompactFilters.
    // Note: `ScriptIndexMode::Full` enables TxLookup, ScriptHistory, and ScriptLive.
    let required = [
        txindex || script_index == ScriptIndexMode::Full,
        script_index == ScriptIndexMode::Full,
        script_index.is_enabled(),
        blockfilterindex,
    ];
    loop {
        let cap = status.capability();
        if let CapabilityState::Failed { reason } = &cap.state {
            panic!("derived index worker failed: {reason}");
        }
        let coverages = status.capability_coverage();
        let all_caught_up = required
            .iter()
            .zip(coverages.iter())
            .all(|(&need, &cov)| !need || cov.is_some_and(|h| h >= target_height));
        if cap.state == CapabilityState::Ready && all_caught_up {
            return;
        }
        if std::time::Instant::now() >= deadline {
            panic!(
                "timed out waiting for indexes at height {target_height}; state={:?}, required={required:?}, coverage={coverages:?}",
                cap.state
            );
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[derive(Clone, Copy, Debug)]
enum UnitKind {
    LocalNoIndex,
    LocalIndexed,
    SchedulerReplay,
}

impl UnitKind {
    const fn label(self) -> &'static str {
        match self {
            Self::LocalNoIndex => "local-no-index",
            Self::LocalIndexed => "local-indexed",
            Self::SchedulerReplay => "scheduler-replay",
        }
    }

    const fn default_indexes(self) -> (bool, ScriptIndexMode, bool) {
        match self {
            Self::LocalNoIndex => (false, ScriptIndexMode::Disabled, false),
            Self::LocalIndexed => (true, ScriptIndexMode::Full, true),
            Self::SchedulerReplay => (false, ScriptIndexMode::Disabled, false),
        }
    }
}

struct MeasuredUnit {
    tip_wall_ns: u64,
    index_ready_wall_ns: u64,
    cpu_ns: u64,
    rss_start_bytes: u64,
    rss_peak_bytes: u64,
    rss_reset: bool,
    io_read_bytes: Option<u64>,
    io_write_bytes: Option<u64>,
    storage_bytes: u64,
    committed_blocks: u64,
    committed_txs: u64,
    committed_block_bytes: u64,
    requested_blocks: usize,
    final_height: u32,
    txindex: bool,
    script_index: ScriptIndexMode,
    blockfilterindex: bool,
    indexes_enabled: bool,
    assume_valid_height: u32,
    validation_mode: String,
    validation_engine: String,
    backend: String,
    dbcache_mb: u64,
    mount_fstype: String,
    metrics: MetricSnapshot,
}

fn run_single_unit(
    kind: UnitKind,
    corpus: &CorpusData,
    args: &HarnessArgs,
) -> (MeasuredUnit, EvidenceIdentity) {
    let dir = TempDir::new().unwrap_or_else(|e| panic!("tempdir failed: {e}"));
    let data_dir = dir.path().join("node");
    let (def_tx, def_script, def_filter) = kind.default_indexes();
    let txindex = args.txindex.unwrap_or(def_tx);
    let script_index = args.script_index.unwrap_or(def_script);
    let blockfilterindex = args.blockfilterindex.unwrap_or(def_filter);
    let indexes_enabled = txindex || script_index.is_enabled() || blockfilterindex;

    let config = node_config_for(
        &data_dir,
        corpus.network,
        args.backend,
        args.dbcache_mb,
        txindex,
        script_index,
        blockfilterindex,
    );
    let assume_valid_height = config.validation.assume_valid_height;
    let validation_mode = validation_mode_label(config.validation.mode).to_owned();
    let validation_engine = config.validation.engine.to_string();
    let backend = config.storage.backend.as_str().to_owned();
    let dbcache_mb = config.storage.dbcache_mb;
    let mount_fstype = mount_fstype_for_tempdir();

    let mut normalized_config = config.clone();
    normalized_config.data_dir = PathBuf::from("<data-dir>");
    let mut identity = EvidenceIdentity::of_process(&normalized_config)
        .unwrap_or_else(|e| panic!("identity capture failed: {e}"));
    identity.corpus = Some(CorpusIdentity {
        id: corpus.id.clone(),
        manifest_sha256: corpus.manifest_sha256,
    });

    let mut state =
        NodeState::open(config, None).unwrap_or_else(|e| panic!("NodeState::open failed: {e}"));
    seed_starting_state(&state, corpus);

    if indexes_enabled {
        state
            .start_index_workers()
            .unwrap_or_else(|e| panic!("start_index_workers failed: {e}"));
        let seed_height = u32::try_from(corpus.seed_blocks.len()).unwrap();
        wait_for_indexes_ready(&state, seed_height, txindex, script_index, blockfilterindex);
    }

    let measured_headers: Vec<Header> = corpus.measured_blocks.iter().map(|b| b.header).collect();
    let extra_header_time = measured_headers
        .last()
        .map_or(corpus.genesis.header.time, |h| h.time);
    let mut all_headers = measured_headers;
    let extra_headers =
        if matches!(kind, UnitKind::SchedulerReplay) && corpus.archive_sha256.is_none() {
            SYNC_PROXY_HEADER_EXTRA
        } else {
            0
        };
    if extra_headers != 0 {
        let mut prev_hash = all_headers
            .last()
            .map_or_else(|| corpus.genesis.block_hash(), Header::compute_hash);
        let mut t = extra_header_time;
        for _ in 0..extra_headers {
            t = t.saturating_add(1);
            let mut h = Header {
                version: 4,
                prev_blockhash: prev_hash,
                merkle_root: Hash256::default(),
                time: t,
                bits: CompactTarget::from_consensus(regtest_fixture::REGTEST_BITS),
                nonce: 0,
            };
            regtest_fixture::mine_header_to_declared_target(&mut h)
                .unwrap_or_else(|e| panic!("mine extra header failed: {e}"));
            prev_hash = h.compute_hash();
            all_headers.push(h);
        }
    }

    let images: Vec<BlockImage> = corpus
        .measured_blocks
        .iter()
        .cloned()
        .map(BlockImage::from_local)
        .collect();
    let total_txs: u64 = corpus
        .measured_blocks
        .iter()
        .map(|b| u64::try_from(b.txs.len()).unwrap_or(0))
        .sum();
    let total_block_bytes: u64 = images
        .iter()
        .map(|img| u64::try_from(img.bytes().len()).unwrap_or(0))
        .sum();
    let target_height =
        u32::try_from(corpus.seed_blocks.len() + corpus.measured_blocks.len()).unwrap();

    let peer_rxs = if matches!(kind, UnitKind::SchedulerReplay) {
        let best_h = i32::try_from(target_height + extra_headers).unwrap();
        install_synthetic_peers(&state.peer_table(), args.peers.max(1), best_h)
    } else {
        Vec::new()
    };

    let (rss_start_bytes, rss_reset) = reset_peak_rss();
    let cpu_before = process_cpu_ticks();
    let io_before = read_proc_io();
    GLOBAL_METRICS.reset_and_enable();
    let started = quanta::Instant::now();

    let mut requested_blocks = 0_usize;
    match kind {
        UnitKind::LocalNoIndex | UnitKind::LocalIndexed => {
            state
                .chainstate()
                .admit_headers(&all_headers)
                .unwrap_or_else(|e| panic!("admit measured headers failed: {e}"));
            apply_images_in_windows(&state, &images);
        }
        UnitKind::SchedulerReplay => {
            state
                .chainstate()
                .admit_headers(&all_headers)
                .unwrap_or_else(|e| panic!("admit scheduler-replay headers failed: {e}"));
            let sync = state.sync();
            let inbound_tx = state.inbound_blocks_sender();
            sync.tick();
            let archive_replay = corpus.archive_sha256.is_some();
            let mut requests = Vec::new();
            requested_blocks += drain_getdata_requests(&peer_rxs, |hash| {
                if archive_replay {
                    requests.push(hash);
                }
            });

            let ordered_blocks: Vec<Block> = match args.delivery {
                DeliveryOrder::InOrder => corpus.measured_blocks.clone(),
                DeliveryOrder::Reverse => {
                    let mut v: Vec<Block> =
                        corpus.measured_blocks[1..].iter().cloned().rev().collect();
                    if let Some(first) = corpus.measured_blocks.first() {
                        v.push(first.clone());
                    }
                    v
                }
            };
            let archive_order: std::collections::HashMap<_, _> = if archive_replay {
                ordered_blocks
                    .iter()
                    .enumerate()
                    .map(|(index, block)| (Hash256::from(block.block_hash()), index))
                    .collect()
            } else {
                for chunk in ordered_blocks.chunks(64) {
                    for block in chunk {
                        inbound_tx
                            .send(InboundBlock::from_local(block.clone()))
                            .unwrap_or_else(|e| panic!("send inbound block failed: {e}"));
                    }
                    sync.tick();
                    requested_blocks += drain_getdata_requests(&peer_rxs, |_| {});
                }
                std::collections::HashMap::new()
            };
            let deadline = std::time::Instant::now() + Duration::from_secs(120);
            loop {
                if let Some(tip) = state.chainstate().applied_tip_snapshot()
                    && tip.height >= target_height
                {
                    break;
                }
                if sync.closed_for_recovery() || state.chainstate().is_closed_for_recovery() {
                    let cur = state.chainstate().applied_tip_snapshot().map(|t| t.height);
                    panic!(
                        "scheduler-replay closed for recovery at applied_tip={cur:?} before target_height={target_height}"
                    );
                }
                if std::time::Instant::now() >= deadline {
                    let cur = state.chainstate().applied_tip_snapshot().map(|t| t.height);
                    panic!(
                        "scheduler-replay stalled after 120s at applied_tip={cur:?} (target_height={target_height})"
                    );
                }
                let mut pending: Vec<_> = requests
                    .drain(..)
                    .filter_map(|hash| archive_order.get(&hash).copied())
                    .collect();
                pending.sort_unstable();
                pending.dedup();
                for chunk in pending.chunks(64) {
                    for &index in chunk {
                        inbound_tx
                            .send(InboundBlock::from_local(ordered_blocks[index].clone()))
                            .unwrap_or_else(|e| panic!("send requested archive block failed: {e}"));
                    }
                    sync.tick();
                }
                if pending.is_empty() {
                    sync.tick();
                }
                requested_blocks += drain_getdata_requests(&peer_rxs, |hash| {
                    if archive_replay {
                        requests.push(hash);
                    }
                });
                std::thread::yield_now();
            }
        }
    }

    let tip_wall_ns = started.elapsed().as_nanos() as u64;
    if indexes_enabled {
        wait_for_indexes_ready(
            &state,
            target_height,
            txindex,
            script_index,
            blockfilterindex,
        );
    }
    let index_ready_wall_ns = started.elapsed().as_nanos() as u64;
    let metrics = GLOBAL_METRICS.snapshot();

    let cpu_after = process_cpu_ticks();
    let io_after = read_proc_io();
    let rss_peak_bytes = proc_kib("/proc/self/status", "VmHWM:")
        .unwrap_or(0)
        .saturating_mul(1024);

    let applied_tip = state
        .chainstate()
        .applied_tip_snapshot()
        .unwrap_or_else(|| panic!("missing applied tip after run"));
    assert_eq!(
        applied_tip.height, target_height,
        "applied tip height mismatch"
    );
    drop(state);
    let storage_bytes = dir_apparent_bytes(&data_dir);

    let (io_read_bytes, io_write_bytes) = match (io_before, io_after) {
        (Some(b), Some(a)) => (
            Some(a.read_bytes.saturating_sub(b.read_bytes)),
            Some(
                a.write_bytes.saturating_sub(b.write_bytes).saturating_sub(
                    a.cancelled_write_bytes
                        .saturating_sub(b.cancelled_write_bytes),
                ),
            ),
        ),
        _ => (None, None),
    };

    let unit = MeasuredUnit {
        tip_wall_ns,
        index_ready_wall_ns,
        cpu_ns: ticks_to_ns(cpu_after.saturating_sub(cpu_before)),
        rss_start_bytes,
        rss_peak_bytes,
        rss_reset,
        io_read_bytes,
        io_write_bytes,
        storage_bytes,
        committed_blocks: corpus.measured_blocks.len() as u64,
        committed_txs: total_txs,
        committed_block_bytes: total_block_bytes,
        requested_blocks,
        final_height: applied_tip.height,
        txindex,
        script_index,
        blockfilterindex,
        indexes_enabled,
        assume_valid_height,
        validation_mode,
        validation_engine,
        backend,
        dbcache_mb,
        mount_fstype,
        metrics,
    };
    (unit, identity)
}

fn quantiles_json(values: &[u64]) -> sonic_rs::Value {
    let Ok(q) = Quantiles::of(values) else {
        return json!({ "n": 0 });
    };
    json!({
        "n": q.n,
        "p99_supported": q.p99_supported(),
        "p50": q.p50,
        "p95": q.p95,
        "p99": q.p99,
        "max": q.max,
    })
}

fn rate_per_sec(count: u64, wall_ns: u64) -> f64 {
    if wall_ns == 0 {
        0.0
    } else {
        (count as f64) / ((wall_ns as f64) / 1e9)
    }
}

fn summarize_workload(kind: UnitKind, corpus: &CorpusData, args: &HarnessArgs) -> sonic_rs::Value {
    for _ in 0..args.warmup {
        let _ = run_single_unit(kind, corpus, args);
    }
    let mut units = Vec::with_capacity(args.runs.max(1));
    let mut last_identity = None;
    for _ in 0..args.runs.max(1) {
        let (unit, identity) = run_single_unit(kind, corpus, args);
        last_identity = Some(identity);
        units.push(unit);
    }

    let tip_walls: Vec<u64> = units.iter().map(|u| u.tip_wall_ns).collect();
    let index_walls: Vec<u64> = units.iter().map(|u| u.index_ready_wall_ns).collect();
    let cpu_ns: Vec<u64> = units.iter().map(|u| u.cpu_ns).collect();
    let rss_peak: Vec<u64> = units.iter().map(|u| u.rss_peak_bytes).collect();
    let storage_bytes: Vec<u64> = units.iter().map(|u| u.storage_bytes).collect();
    let tip_q = Quantiles::of(&tip_walls).unwrap();
    let idx_q = Quantiles::of(&index_walls).unwrap();

    let sample_blocks = units[0].committed_blocks;
    let sample_txs = units[0].committed_txs;
    let sample_bytes = units[0].committed_block_bytes;

    let mut all_transition_held = Vec::new();
    let mut all_flush_wait = Vec::new();
    let mut all_flush_blocks = Vec::new();
    for u in &units {
        all_transition_held.extend(u.metrics.span_values(WindowSpanKind::TransitionHeld));
        all_flush_wait.extend(u.metrics.span_values(WindowSpanKind::FlushWait));
        all_flush_blocks.extend(u.metrics.flush_group_blocks());
    }

    let last = units.last().unwrap();
    let run_records: Vec<sonic_rs::Value> = units
        .iter()
        .enumerate()
        .map(|(idx, u)| {
            json!({
                "run": idx + 1,
                "tip_wall_ns": u.tip_wall_ns,
                "index_ready_wall_ns": u.index_ready_wall_ns,
                "cpu_ns": u.cpu_ns,
                "rss_start_bytes": u.rss_start_bytes,
                "rss_peak_bytes": u.rss_peak_bytes,
                "rss_reset": u.rss_reset,
                "io_read_bytes": u.io_read_bytes,
                "io_write_bytes": u.io_write_bytes,
                "storage_bytes": u.storage_bytes,
                "committed_blocks": u.committed_blocks,
                "committed_txs": u.committed_txs,
                "committed_block_bytes": u.committed_block_bytes,
                "requested_blocks": u.requested_blocks,
                "final_height": u.final_height,
                "blocks_per_sec_tip": rate_per_sec(u.committed_blocks, u.tip_wall_ns),
                "txs_per_sec_tip": rate_per_sec(u.committed_txs, u.tip_wall_ns),
                "mib_per_sec_tip": rate_per_sec(u.committed_block_bytes, u.tip_wall_ns) / (1024.0 * 1024.0),
                "blocks_per_sec_index_ready": rate_per_sec(u.committed_blocks, u.index_ready_wall_ns),
                "counters": u.metrics.counters,
                "gauges": u.metrics.gauges,
                "histograms": u.metrics.histogram_summary_json(),
            })
        })
        .collect();

    println!(
        "[ibd-bench] mode={} corpus={} runs={} tip_p50_ms={:.3} idx_ready_p50_ms={:.3} blocks/s={:.1} tx/s={:.1} MiB/s={:.2} storage_KiB={}",
        kind.label(),
        corpus.id,
        units.len(),
        (tip_q.p50 as f64) / 1e6,
        (idx_q.p50 as f64) / 1e6,
        rate_per_sec(sample_blocks, tip_q.p50),
        rate_per_sec(sample_txs, tip_q.p50),
        rate_per_sec(sample_bytes, tip_q.p50) / (1024.0 * 1024.0),
        last.storage_bytes / 1024,
    );

    let first = units.first().unwrap();
    json!({
        "mode": kind.label(),
        "path_kind": if matches!(kind, UnitKind::SchedulerReplay) {
            "scheduler-stager-apply"
        } else {
            "local-window-apply"
        },
        "identity": last_identity,
        "config": {
            "backend": first.backend,
            "dbcache_mb": first.dbcache_mb,
            "txindex": first.txindex,
            "scriptindex": script_index_label(first.script_index),
            "blockfilterindex": first.blockfilterindex,
            "indexes_enabled": first.indexes_enabled,
            "assume_valid_height": first.assume_valid_height,
            "validation_mode": first.validation_mode,
            "validation_engine": first.validation_engine,
            "mount_fstype": first.mount_fstype,
        },
        "corpus": {
            "id": corpus.id,
            "manifest_sha256": corpus.manifest_sha256,
            "archive_sha256": corpus.archive_sha256,
            "start_height": corpus.start_height,
            "stop_height": corpus.stop_height,
            "stop_hash": corpus.stop_hash,
            "seed_blocks": corpus.seed_blocks.len(),
            "measured_blocks": corpus.measured_blocks.len(),
            "committed_txs": sample_txs,
            "committed_block_bytes": sample_bytes,
        },
        "summary": {
            "tip_wall_ns": quantiles_json(&tip_walls),
            "index_ready_wall_ns": quantiles_json(&index_walls),
            "cpu_ns": quantiles_json(&cpu_ns),
            "rss_peak_bytes": quantiles_json(&rss_peak),
            "storage_bytes": quantiles_json(&storage_bytes),
            "throughput_tip_p50": {
                "blocks_per_sec": rate_per_sec(sample_blocks, tip_q.p50),
                "txs_per_sec": rate_per_sec(sample_txs, tip_q.p50),
                "mib_per_sec": rate_per_sec(sample_bytes, tip_q.p50) / (1024.0 * 1024.0),
            },
            "throughput_index_ready_p50": {
                "blocks_per_sec": rate_per_sec(sample_blocks, idx_q.p50),
                "txs_per_sec": rate_per_sec(sample_txs, idx_q.p50),
            },
            "attribution": {
                "transition_held_ns": quantiles_json(&all_transition_held),
                "flush_wait_ns": quantiles_json(&all_flush_wait),
                "commit_group_blocks": quantiles_json(&all_flush_blocks),
            },
        },
        "runs": run_records,
    })
}

fn run_window_attribution(
    arm: WindowArm,
    scenario: WindowScenario,
    args: &HarnessArgs,
) -> sonic_rs::Value {
    let profile = if scenario.spend_heavy {
        CorpusProfile::SpendHeavy
    } else {
        CorpusProfile::Coinbase
    };
    let seed_blocks = if scenario.spend_heavy {
        SPEND_PROXY_COINBASE_MATURITY
    } else {
        0
    };
    let corpus = build_synthetic_corpus(profile, seed_blocks, scenario.body_blocks);
    let mut unit_args = args.clone();
    unit_args.warmup = args.warmup.max(1);
    unit_args.runs = args.runs.max(3);

    for _ in 0..unit_args.warmup {
        let _ = run_single_unit(UnitKind::SchedulerReplay, &corpus, &unit_args);
    }

    let mut units = Vec::with_capacity(unit_args.runs);
    let mut last_identity = None;
    for _ in 0..unit_args.runs {
        let (unit, identity) = run_single_unit(UnitKind::SchedulerReplay, &corpus, &unit_args);
        if !scenario.spend_heavy {
            let flush_count = unit.metrics.span_values(WindowSpanKind::FlushWait).len();
            assert!(
                flush_count >= scenario.groups(),
                "expected at least {} group flushes, got {flush_count}",
                scenario.groups()
            );
        }
        last_identity = Some(identity);
        units.push(unit);
    }

    let identity = last_identity.unwrap();
    let commit = source_commit();
    let features = compiled_features();
    let build_profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let cell = format!("window_attribution.{}.{}", scenario.id, arm.label());
    let out_dir = args
        .output
        .as_ref()
        .and_then(|p| p.parent())
        .map_or_else(|| PathBuf::from("target/benchmarks"), PathBuf::from);
    std::fs::create_dir_all(&out_dir).unwrap();
    let ledger_path = out_dir.join("window_attribution.toml");
    let mut ledger = if ledger_path.exists() {
        let text = std::fs::read_to_string(&ledger_path).unwrap();
        Ledger::parse(&text).unwrap()
    } else {
        Ledger {
            schema: LEDGER_SCHEMA.into(),
            cells: Vec::new(),
            contract: BTreeMap::new(),
        }
    };
    if !ledger.cells.iter().any(|c| c.id == cell) {
        ledger.cells.push(Cell {
            id: cell.clone(),
            samples: Vec::new(),
        });
    }
    let mut cursor = 0_u64;
    for u in &units {
        ledger
            .record(
                &cell,
                Sample {
                    path: "cell.wall".into(),
                    owner: "node".into(),
                    source_commit: commit.clone(),
                    features: features.clone(),
                    allocator: "system".into(),
                    validation_mode: u.validation_mode.clone(),
                    validation_engine: u.validation_engine.clone(),
                    assume_valid_height: u.assume_valid_height,
                    start_height: corpus.start_height,
                    stop_height: corpus.stop_height,
                    seed_blocks: u32::try_from(corpus.seed_blocks.len()).unwrap(),
                    dbcache_mb: u.dbcache_mb,
                    profile: build_profile.into(),
                    mount_fstype: u.mount_fstype.clone(),
                    indexes_enabled: u.indexes_enabled,
                    index_ready_elapsed_ns: u.indexes_enabled.then_some(u.index_ready_wall_ns),
                    identity: identity.clone(),
                    interval: Interval {
                        kind: IntervalKind::Inside,
                        start_ns: cursor,
                        end_ns: cursor.saturating_add(u.tip_wall_ns),
                    },
                    cpu_ns: Some(u.cpu_ns),
                    elapsed_ns: u.tip_wall_ns,
                    rss_peak_bytes: Some(u.rss_peak_bytes),
                    io_bytes: u.io_write_bytes,
                    storage_bytes: Some(u.storage_bytes),
                },
            )
            .unwrap();
        cursor = cursor.saturating_add(u.tip_wall_ns);
    }
    std::fs::write(&ledger_path, ledger.render().unwrap()).unwrap();

    let walls: Vec<u64> = units.iter().map(|u| u.tip_wall_ns).collect();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let record_dir = out_dir.join("window_attribution");
    std::fs::create_dir_all(&record_dir).unwrap();
    let record_path = record_dir.join(format!("{}.{}.{ts}.json", arm.label(), scenario.id));
    let doc = json!({
        "schema": WINDOW_ATTRIBUTION_SCHEMA,
        "claim_scope": "diagnostic: deterministic regtest replay; mechanism and measurement surface only, not mainnet speed",
        "arm": arm.label(),
        "scenario": scenario.id,
        "body_blocks": scenario.body_blocks,
        "group_blocks": WINDOW_GROUP_BLOCKS,
        "expected_groups": scenario.groups(),
        "identity": identity,
        "summary": {
            "wall_ns": quantiles_json(&walls),
        },
        "ledger": { "path": ledger_path.display().to_string(), "cell": cell },
    });
    std::fs::write(&record_path, sonic_rs::to_vec_pretty(&doc).unwrap()).unwrap();
    println!(
        "[window-attribution] arm={} scenario={} runs={} wall_p50_ms={:.3} record={}",
        arm.label(),
        scenario.id,
        units.len(),
        (Quantiles::of(&walls).unwrap().p50 as f64) / 1e6,
        record_path.display()
    );
    doc
}

fn toolchain_identity() -> sonic_rs::Value {
    json!({
        "rustc_version": rustc_version(),
        "edition": "2024",
        "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "features": compiled_features(),
        "allocator": "system",
        "engine": std::env::var("BITCOIN_RS_VALIDATION_ENGINE").unwrap_or_else(|_| "native".into()),
        "source_commit": source_commit(),
        "os": std::env::consts::OS,
        "os_release": std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|version| version.trim().to_owned()),
        "arch": std::env::consts::ARCH,
    })
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let args = parse_cli(&raw_args);

    let _ = tracing::subscriber::set_global_default(WindowSpanSubscriber);
    let _ = metrics::set_global_recorder(&GlobalMetricsRecorder);

    if args.mode != BenchMode::Smoke && !args.allow_volatile_tmp {
        match disk_backed_tmpdir::require_disk_backed_temp_dir() {
            Ok(mount) => {
                eprintln!(
                    "ibd-bench: TMPDIR {} on {} ({}) mounted at {}",
                    mount.temp_dir.display(),
                    mount.fstype,
                    mount.device,
                    mount.mount_point
                );
            }
            Err(error) => {
                eprintln!("{error} (pass --allow-volatile-tmp to override)");
                std::process::exit(2);
            }
        }
    }

    if let (Some(arm), Some(scenario)) = (args.window_arm, args.window_scenario) {
        let _ = run_window_attribution(arm, scenario, &args);
        return;
    }

    let corpus = match (&args.archive, &args.manifest) {
        (Some(archive), Some(manifest)) => load_archive_corpus(archive, manifest, args.seed_blocks),
        _ => build_synthetic_corpus(args.corpus_profile, args.seed_blocks, args.measured_blocks),
    };

    let mut workloads = Vec::new();
    match args.mode {
        BenchMode::Smoke => {
            workloads.push(summarize_workload(UnitKind::LocalNoIndex, &corpus, &args));
            workloads.push(summarize_workload(UnitKind::LocalIndexed, &corpus, &args));
            workloads.push(summarize_workload(
                UnitKind::SchedulerReplay,
                &corpus,
                &args,
            ));
        }
        BenchMode::LocalNoIndex => {
            workloads.push(summarize_workload(UnitKind::LocalNoIndex, &corpus, &args));
        }
        BenchMode::LocalIndexed => {
            workloads.push(summarize_workload(UnitKind::LocalIndexed, &corpus, &args));
        }
        BenchMode::SchedulerReplay => {
            workloads.push(summarize_workload(
                UnitKind::SchedulerReplay,
                &corpus,
                &args,
            ));
        }
        BenchMode::WindowAttribution => {
            let arm = WindowArm::parse(&args.arm)
                .unwrap_or_else(|| panic!("invalid window attribution arm {:?}", args.arm));
            for scenario in WINDOW_SCENARIOS {
                workloads.push(run_window_attribution(arm, scenario, &args));
            }
        }
        BenchMode::All => {
            workloads.push(summarize_workload(UnitKind::LocalNoIndex, &corpus, &args));
            workloads.push(summarize_workload(UnitKind::LocalIndexed, &corpus, &args));
            workloads.push(summarize_workload(
                UnitKind::SchedulerReplay,
                &corpus,
                &args,
            ));
        }
    }

    let mount = disk_backed_tmpdir::require_disk_backed_temp_dir()
        .ok()
        .map(|mount| {
            json!({
                "device": mount.device,
                "mount_point": mount.mount_point,
                "fstype": mount.fstype,
                "options": mount.options,
            })
        });
    let report = json!({
        "schema": HARNESS_SCHEMA,
        "arm": args.arm,
        "mode": args.mode.label(),
        "delivery": args.delivery.label(),
        "backend": args.backend.as_str(),
        "dbcache_mb": args.dbcache_mb,
        "toolchain": toolchain_identity(),
        "mount": mount,
        "workloads": workloads,
    });

    if let Some(output_path) = &args.output {
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(output_path, sonic_rs::to_vec_pretty(&report).unwrap()).unwrap();
        println!("wrote {}", output_path.display());
    }
}
