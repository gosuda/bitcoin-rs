use std::io::{IsTerminal as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use crate::config::{NodeConfig, RuntimeInputs};

mod logging;

pub(crate) fn loopback_connect_addr(local_addr: SocketAddr) -> SocketAddr {
    match local_addr {
        SocketAddr::V4(addr) if addr.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
        }
        SocketAddr::V6(addr) if addr.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
        }
        addr => addr,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error(transparent)]
    Config(Box<crate::config::ConfigError>),
    #[error(transparent)]
    Open(Box<crate::state::open::NodeOpenError>),
    #[error(transparent)]
    IndexWorker(#[from] crate::state::IndexWorkerError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Storage(#[from] bitcoin_rs_storage::StorageError),
    #[error(transparent)]
    P2pStart(#[from] bitcoin_rs_p2p::P2pServiceError),
    #[error(transparent)]
    P2pJoin(#[from] bitcoin_rs_p2p::P2pJoinError),
    #[error(transparent)]
    Maintenance(#[from] bitcoin_rs_chain::MaintenanceError),
    #[error(transparent)]
    Checkpoint(Box<bitcoin_rs_chain::CheckpointError>),
    #[error("{0}")]
    Node(crate::embed::NodeError),
    #[error("failed to bind RPC listener at {address}")]
    RpcBind {
        address: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to bind public HTTP listener at {address}")]
    PublicRpcBind {
        address: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("running node has no block body store")]
    NoBlockBodyStore,
    #[error("pow-valid hook already installed")]
    PowValidHookInstalled,
    #[error("inbound tx receiver already taken")]
    InboundTxReceiverTaken,
    #[error("{0}")]
    GatewayObserverLeg(&'static str),
    #[error("failed to bootstrap genesis")]
    BootstrapGenesis {
        #[source]
        source: Box<crate::chain_effects::ConnectMutationError>,
    },
    #[error("install prometheus recorder: {error}")]
    MetricsInstall {
        error: metrics_exporter_prometheus::BuildError,
    },
    #[error("metrics recorder already serves a different evidence identity")]
    MetricsIdentityMismatch,
    #[error("metrics scrape thread panicked")]
    MetricsScrapeThreadPanicked,
    #[error("spawn readiness sampler: {error}")]
    SpawnReadinessSampler { error: std::io::Error },
    #[error("readiness sampler panicked")]
    ReadinessSamplerPanicked,
    #[error("signal forwarding thread panicked")]
    SignalForwardingPanicked,
    #[error("shutdown forwarder thread panicked")]
    ShutdownForwarderPanicked,
    #[error("timed out joining {worker} within the shutdown deadline")]
    ShutdownJoinTimeout { worker: &'static str },
    #[error("event loop thread panicked")]
    EventLoopPanicked,
    #[error("chainstate closed for recovery; a supervisor restart must replay the durable state")]
    ClosedForRecovery,
    #[error("rpc listener thread panicked")]
    RpcListenerPanicked,
    #[error("tx ingress consumer panicked")]
    TxIngressPanicked,
    #[error("tx relay worker panicked")]
    TxRelayPanicked,
    #[error("block announce worker panicked")]
    BlockAnnouncePanicked,
    #[error("chainstate maintenance worker panicked")]
    MaintenanceWorkerPanicked,
    #[error("automatic prune worker panicked")]
    PruneWorkerPanicked,
    #[cfg(feature = "pool")]
    #[error("pool session bound overflow")]
    PoolSessionBoundOverflow,
    #[error(transparent)]
    TryFromInt(#[from] core::num::TryFromIntError),
    #[cfg(feature = "pool")]
    #[error("creating pool data directory")]
    PoolDataDirCreate {
        #[source]
        source: std::io::Error,
    },
    #[cfg(feature = "pool")]
    #[error(transparent)]
    PoolDirLock(#[from] crate::state::DataDirLockError),
    #[cfg(feature = "pool")]
    #[error(transparent)]
    PoolLedger(#[from] bitcoin_rs_wire::mining::pool::ledger::LedgerError),
    #[cfg(feature = "pool")]
    #[error(transparent)]
    PoolCore(#[from] bitcoin_rs_wire::mining::pool::JobError),
    #[cfg(feature = "pool")]
    #[error(transparent)]
    PoolChainView(#[from] bitcoin_rs_wire::mining::pool::ledger::ChainViewError),
    #[cfg(feature = "pool")]
    #[error("initial pool template")]
    PoolInitialTemplate {
        #[source]
        source: bitcoin_rs_wire::mining::pool::RefreshError,
    },
    #[cfg(feature = "pool")]
    #[error(transparent)]
    PoolLimiter(#[from] bitcoin_rs_wire::mining::pool::stratum::sv1::ConfigError),
    #[cfg(feature = "pool")]
    #[error("invalid pool difficulty: {difficulty_debug}")]
    PoolDifficulty { difficulty_debug: String },
    #[cfg(feature = "pool-sv2")]
    #[error("loading SV2 authority key")]
    PoolSv2AuthorityKey {
        #[source]
        source: crate::pool::authority::AuthorityKeyError,
    },
    #[cfg(feature = "pool")]
    #[error("binding SV2 listener {bind}")]
    PoolSv2Bind {
        bind: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[cfg(feature = "pool")]
    #[error("setting SV2 listener nonblocking")]
    PoolSv2Nonblocking {
        #[source]
        source: std::io::Error,
    },
    #[cfg(feature = "pool")]
    #[error("spawning SV2 listener")]
    PoolSv2ListenerSpawn {
        #[source]
        source: std::io::Error,
    },
    #[cfg(feature = "pool")]
    #[error("SV2 start requires a listener address")]
    PoolSv2BindMissing,
    #[cfg(feature = "pool")]
    #[error("SV2 start requires an authority key")]
    PoolSv2AuthorityKeyMissing,
    #[cfg(feature = "pool")]
    #[error("SV2 listener thread panicked")]
    PoolSv2ListenerPanicked,
    #[cfg(feature = "pool")]
    #[error("timed out joining SV2 connection threads")]
    PoolSv2ConnectionJoinTimeout,
    #[cfg(feature = "pool")]
    #[error("SV2 connection thread panicked")]
    PoolSv2ConnectionPanicked,
    #[cfg(feature = "pool")]
    #[error("SV2 handshake timed out")]
    PoolSv2HandshakeTimeout,
    #[cfg(feature = "pool")]
    #[error("SV2 connection idle timed out")]
    PoolSv2IdleTimeout,
    #[cfg(feature = "pool-sv2")]
    #[error(transparent)]
    PoolSv2Protocol(#[from] bitcoin_rs_wire::mining::pool::stratum::sv2::Error),
    #[cfg(feature = "pool-sv2")]
    #[error("creating authenticated SV2 connection")]
    PoolSv2ConnectionAccept {
        #[source]
        source: bitcoin_rs_wire::mining::pool::stratum::sv2::ConfigError,
    },
    #[cfg(feature = "pool")]
    #[error("SV2 block channel has no admitted ledger account")]
    PoolSv2BlockChannelUnaccounted,
    #[cfg(feature = "pool")]
    #[error("SV2 block event has no host record reservation")]
    PoolSv2BlockReservationMissing,
    #[cfg(feature = "pool")]
    #[error("SV2 block lost its submission")]
    PoolSv2BlockSubmissionLost,
    #[cfg(feature = "pool")]
    #[error("SV2 durable recovery has no reservation")]
    PoolSv2DurableReservationMissing,
    #[cfg(feature = "pool")]
    #[error("SV2 queued recovery has no reservation")]
    PoolSv2QueuedReservationMissing,
    #[cfg(feature = "pool")]
    #[error("SV2 block cannot be represented by the durable ledger")]
    PoolSv2BlockUnrecordable,
    #[cfg(feature = "pool")]
    #[error("SV2 block submission failed")]
    PoolSv2BlockSubmissionFailed {
        #[source]
        source: bitcoin_rs_wire::mining::MiningControlError,
    },
    #[cfg(feature = "pool")]
    #[error("SV2 Undetermined block lost its reservation")]
    PoolSv2UndeterminedReservationLost,
    #[cfg(feature = "pool")]
    #[error("node rejected submitted SV2 block")]
    PoolSv2BlockRejected,
    #[cfg(feature = "pool")]
    #[error("timed out draining SV2 connection output")]
    PoolSv2DrainTimeout,
    #[cfg(feature = "pool")]
    #[error("timed out joining {name}")]
    PoolSv2JoinTimeout { name: String },
    #[error("pool SV1 session panicked")]
    PoolSv1SessionPanicked,
    #[error("pool shutdown deadline exceeded")]
    PoolShutdownDeadlineExceeded,
    #[error("pool reconciliation worker panicked")]
    PoolReconciliationPanicked,
    #[error("pool shutdown left unrecorded found blocks")]
    PoolUnrecordedFoundBlocks,
    #[error("pool shutdown left unrecorded SV1 accounting work")]
    PoolUnrecordedAccountingWork,
}

impl From<crate::config::ConfigError> for RunError {
    fn from(error: crate::config::ConfigError) -> Self {
        Self::Config(Box::new(error))
    }
}

impl From<crate::state::open::NodeOpenError> for RunError {
    fn from(error: crate::state::open::NodeOpenError) -> Self {
        Self::Open(Box::new(error))
    }
}

impl From<bitcoin_rs_chain::CheckpointError> for RunError {
    fn from(error: bitcoin_rs_chain::CheckpointError) -> Self {
        Self::Checkpoint(Box::new(error))
    }
}

const DEFAULT_FILTER: &str = "info,rocksdb=warn";

fn startup_levels(startup: &str) -> Vec<(String, log::LevelFilter)> {
    use tracing_subscriber::filter::Targets;

    let mut levels = Targets::new();
    for directive in startup.split(',') {
        let Ok(parsed) = directive.parse::<Targets>() else {
            continue;
        };
        if let Some(level) = parsed.default_level() {
            levels = levels.with_default(level);
        }
        levels = levels.with_targets(parsed.iter());
    }
    let convert = |level: tracing_subscriber::filter::LevelFilter| {
        level.into_level().map_or(log::LevelFilter::Off, |level| {
            log_level(&level).to_level_filter()
        })
    };
    let mut ordered: Vec<_> = levels
        .iter()
        .map(|(target, level)| (target.to_owned(), convert(level)))
        .collect();
    ordered.sort_unstable_by_key(|(target, _)| std::cmp::Reverse(target.len()));
    if let Some(level) = levels.default_level() {
        ordered.push((String::new(), convert(level)));
    }
    ordered
}

fn log_level(level: &tracing::Level) -> log::Level {
    match *level {
        tracing::Level::ERROR => log::Level::Error,
        tracing::Level::WARN => log::Level::Warn,
        tracing::Level::INFO => log::Level::Info,
        tracing::Level::DEBUG => log::Level::Debug,
        tracing::Level::TRACE => log::Level::Trace,
    }
}

fn timestamp() -> std::io::Result<String> {
    use tracing_subscriber::fmt::{format::Writer, time::FormatTime as _};

    let mut timestamp = String::with_capacity(32);
    tracing_subscriber::fmt::time::SystemTime
        .format_time(&mut Writer::new(&mut timestamp))
        .map_err(std::io::Error::other)?;
    Ok(timestamp)
}

fn diagnostic_fields<'a>(
    record: &'a log::Record<'_>,
) -> impl Iterator<Item = (&'static str, log::kv::Value<'a>)> {
    ["addr", "surface"].into_iter().filter_map(move |key| {
        record
            .key_values()
            .get(key.into())
            .map(|value| (key, value))
    })
}

fn write_terminal(record: &log::Record<'_>) -> std::io::Result<()> {
    let mut stderr = std::io::stderr().lock();
    write!(
        stderr,
        "{} {} {}: {}",
        timestamp()?,
        record.level(),
        record.target(),
        record.args()
    )?;
    for (key, value) in diagnostic_fields(record) {
        write!(stderr, " {key}={value}")?;
    }
    writeln!(stderr)
}

fn json_line(record: &log::Record<'_>) -> std::io::Result<Vec<u8>> {
    struct Fields<'a>(&'a log::Record<'a>);

    impl serde::Serialize for Fields<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            use serde::ser::SerializeMap as _;
            let mut fields = serializer.serialize_map(None)?;
            fields.serialize_entry("message", self.0.args())?;
            for (key, value) in diagnostic_fields(self.0) {
                fields.serialize_entry(key, &format_args!("{value}"))?;
            }
            fields.end()
        }
    }

    #[derive(serde::Serialize)]
    struct Diagnostic<'a> {
        timestamp: String,
        level: &'static str,
        fields: Fields<'a>,
        target: &'a str,
    }

    let mut bytes = sonic_rs::to_vec(&Diagnostic {
        timestamp: timestamp()?,
        level: record.level().as_str(),
        fields: Fields(record),
        target: record.target(),
    })
    .map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_json(record: &log::Record<'_>) -> std::io::Result<()> {
    std::io::stderr().write_all(&json_line(record)?)
}

fn install_logging(startup: &str) -> Option<Arc<dyn bitcoin_rs_wire::context::LoggingControl>> {
    use tracing_subscriber::{EnvFilter, filter::dynamic_filter_fn, layer::SubscriberExt as _};

    let terminal = std::io::stderr().is_terminal();
    let levels = startup_levels(startup);
    let categories = logging::Categories::new(&levels);
    let control = categories.control();
    let logger = logging::Logger {
        categories: Arc::clone(&categories),
        levels,
        emit: if terminal { write_terminal } else { write_json },
    };
    let filter = EnvFilter::try_new(startup).ok()?;
    let subscriber = tracing_subscriber::registry().with(dynamic_filter_fn(move |meta, ctx| {
        categories
            .override_level(meta.target(), log_level(meta.level()))
            .unwrap_or_else(|| filter.enabled(meta, ctx.clone()))
    }));
    let output = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    if terminal {
        tracing::subscriber::set_global_default(subscriber.with(output.with_target(true))).ok()?;
    } else {
        tracing::subscriber::set_global_default(subscriber.with(output.json())).ok()?;
    }
    log::set_boxed_logger(Box::new(logger)).ok()?;
    log::set_max_level(log::LevelFilter::Trace);
    Some(control)
}

fn build_filter_directive(level: &str) -> String {
    if level.is_empty() || level == "info" {
        DEFAULT_FILTER.to_owned()
    } else if level.contains(',') || level.contains('=') {
        level.to_owned()
    } else {
        format!("{level},rocksdb=warn")
    }
}

fn wait_for_shutdown(shutdown: &bitcoin_rs_consensus::latch::LatchReader) {
    if !shutdown.is_triggered() {
        let _ = shutdown.closed().recv();
    }
}

pub fn run(config: NodeConfig, runtime: RuntimeInputs) -> Result<(), RunError> {
    crate::config::validate_log_level(&config.observability.log_level)?;
    let logging = install_logging(&build_filter_directive(&config.observability.log_level));
    let node = crate::lifecycle::start_node_with_logging(config, runtime, true, logging)?;
    let shutdown_reader = node.state.shutdown_reader();
    wait_for_shutdown(&shutdown_reader);
    node.shutdown_blocking().map_err(RunError::Node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tracing_subscriber::EnvFilter;

    #[test]
    fn log_records_remain_one_json_line_with_escaped_messages() -> std::io::Result<()> {
        let record = log::Record::builder()
            .target("bitcoin_rs_node::pool")
            .level(log::Level::Warn)
            .args(format_args!("rejected \"share\"\nnext"))
            .build();
        let bytes = json_line(&record)?;
        assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 1);
        let line: sonic_rs::Value = sonic_rs::from_slice(&bytes).map_err(std::io::Error::other)?;
        assert_eq!(line["fields"]["message"], "rejected \"share\"\nnext");
        assert_eq!(line["target"], "bitcoin_rs_node::pool");
        assert_eq!(line["level"], "WARN");
        Ok(())
    }

    #[test]
    fn diagnostics_publish_only_the_bound_listener_fields() -> std::io::Result<()> {
        let fields = [
            ("addr", "[::1]:34967"),
            ("surface", "Management"),
            ("unrelated", "not a diagnostic field"),
        ];
        let record = log::Record::builder()
            .args(format_args!("rpc listener bound"))
            .key_values(&fields)
            .build();
        let line: sonic_rs::Value =
            sonic_rs::from_slice(&json_line(&record)?).map_err(std::io::Error::other)?;
        assert_eq!(
            line["fields"],
            sonic_rs::json!({"message":"rpc listener bound","addr":"[::1]:34967","surface":"Management"})
        );
        Ok(())
    }

    #[test]
    fn explicit_directive_is_respected_as_is() {
        let level = "debug,bitcoin_rs_p2p=trace";
        let directive = build_filter_directive(level);
        assert_eq!(directive, level);
    }

    #[test]
    fn bare_levels_cap_storage_targets() {
        for (level, expected) in [
            ("", "info,rocksdb=warn"),
            ("info", "info,rocksdb=warn"),
            ("debug", "debug,rocksdb=warn"),
            ("warn", "warn,rocksdb=warn"),
            ("error", "error,rocksdb=warn"),
            ("trace", "trace,rocksdb=warn"),
            ("off", "off,rocksdb=warn"),
        ] {
            let directive = build_filter_directive(level);
            assert_eq!(directive, expected, "bare level {level:?}");
            EnvFilter::try_new(&directive).unwrap_or_else(|error| {
                panic!("bare level {level:?} with per-target caps must parse: {error}")
            });
        }
    }

    #[test]
    fn wait_for_shutdown_wakes_promptly_on_trigger() {
        let writer = bitcoin_rs_consensus::latch::LatchWriter::new();
        let reader = writer.reader();
        let (tx, rx) = crossbeam_channel::bounded(1);
        let handle = std::thread::spawn(move || {
            wait_for_shutdown(&reader);
            let _ = tx.send(());
        });
        std::thread::sleep(Duration::from_millis(5));
        writer.trigger();
        let res = rx.recv_timeout(Duration::from_secs(10));
        assert!(
            res.is_ok(),
            "wait_for_shutdown did not wake promptly: timed out waiting for trigger"
        );
        assert!(handle.join().is_ok(), "thread panicked");
    }
}
