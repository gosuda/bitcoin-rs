use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin_rs_index::{CapabilityState, DerivedIndexCapabilitySource};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use parking_lot::Mutex;

use bitcoin_rs_p2p::service::{JoinOutcome, join_with_deadline};

use crate::run::RunError;

const DROP_JOIN_BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sha256Hex(pub [u8; 32]);

impl Sha256Hex {
    #[must_use]
    pub fn digest(bytes: &[u8]) -> Self {
        use sha2::Digest as _;
        Self(sha2::Sha256::digest(bytes).into())
    }
}

impl core::fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum Sha256HexError {
    #[error("digest {text:?} is not 64 lowercase hex characters")]
    Malformed { text: String },
}

impl core::str::FromStr for Sha256Hex {
    type Err = Sha256HexError;

    fn from_str(text: &str) -> Result<Self, Sha256HexError> {
        let malformed = || Sha256HexError::Malformed {
            text: text.to_owned(),
        };
        if text.len() != 64 {
            return Err(malformed());
        }
        let mut bytes = [0_u8; 32];
        for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
            let text = core::str::from_utf8(pair).map_err(|_| malformed())?;
            if text.bytes().any(|c| c.is_ascii_uppercase()) {
                return Err(malformed());
            }
            *byte = u8::from_str_radix(text, 16).map_err(|_| malformed())?;
        }
        Ok(Self(bytes))
    }
}

impl serde::Serialize for Sha256Hex {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Sha256Hex {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusIdentity {
    pub id: String,
    pub manifest_sha256: Sha256Hex,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceIdentity {
    pub binary_sha256: Sha256Hex,
    pub version: String,
    pub config_sha256: Sha256Hex,
    pub corpus: Option<CorpusIdentity>,
    pub backend: String,
    pub durability: String,
    pub hardware: String,
}

fn hardware_identity() -> String {
    let model = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|info| {
            info.lines()
                .find_map(|line| line.strip_prefix("model name"))
                .and_then(|rest| rest.split_once(':'))
                .map(|(_, model)| model.trim().to_owned())
        })
        .unwrap_or_else(|| "unknown-cpu".into());
    let cores = std::thread::available_parallelism().map_or(0, usize::from);
    format!("{model} x{cores}")
}

impl EvidenceIdentity {
    #[cfg(feature = "ibd-identity")]
    #[must_use]
    pub fn node_features() -> Vec<&'static str> {
        [
            (cfg!(feature = "default"), "default"),
            (cfg!(feature = "ibd-bench"), "ibd-bench"),
            (cfg!(feature = "ibd-identity"), "ibd-identity"),
            (cfg!(feature = "kernel"), "kernel"),
            (cfg!(feature = "mdbx"), "mdbx"),
            (cfg!(feature = "pool"), "pool"),
            (cfg!(feature = "pool-sv2"), "pool-sv2"),
            (cfg!(feature = "silent-payments"), "silent-payments"),
            (cfg!(feature = "surrealkv"), "surrealkv"),
            (cfg!(feature = "test-seam"), "test-seam"),
            (cfg!(feature = "zmq"), "zmq"),
        ]
        .into_iter()
        .filter_map(|(enabled, feature)| enabled.then_some(feature))
        .collect()
    }

    pub fn of_process(config: &crate::config::NodeConfig) -> std::io::Result<Self> {
        let executable = std::env::current_exe()?;
        let binary_sha256 = Sha256Hex::digest(&std::fs::read(&executable)?);
        let durability = "atomic-batch".to_owned();
        Ok(Self {
            binary_sha256,
            version: env!("CARGO_PKG_VERSION").into(),
            config_sha256: Sha256Hex::digest(format!("{config:?}").as_bytes()),
            corpus: None,
            backend: config.storage.backend.as_str().into(),
            durability,
            hardware: hardware_identity(),
        })
    }
}

fn describe_node_metrics() {
    metrics::describe_counter!(
        "node.log.write_failures",
        "diagnostic records or flushes that failed on stderr"
    );
    metrics::describe_gauge!(
        "rpc.esplora.expensive.active",
        "admitted address and scripthash projections across all node listeners"
    );
    metrics::describe_counter!(
        "rpc.esplora.expensive.rejected_total",
        "Esplora projections rejected before index work because the query quota is full"
    );
    metrics::describe_histogram!(
        "rpc.esplora.expensive.execution_seconds",
        "admitted Esplora projection duration including failed queries, excluding socket writes"
    );
    metrics::describe_counter!(
        "node.event_loop.sync_ticks",
        "event loop requests for a chain-writer sync tick, coalesced in the bounded writer channel; not completed tick calls"
    );
    metrics::describe_counter!(
        "node.event_loop.sync_wakes",
        "block sync wakeups from inbound p2p data"
    );
    metrics::describe_gauge!(
        "node.shutdown.requested",
        "whether shutdown has been requested"
    );
    metrics::describe_counter!(
        "node.mempool.observer_failures_total",
        "mempool observer callback failures"
    );
    metrics::describe_counter!(
        "node.package_charge_overrun",
        "bytes by which a decoded peer package's measured heap exceeded its planned charge"
    );
    metrics::describe_counter!(
        "node.budget.release_failures",
        "counts refused budget releases from over-release accounting bugs"
    );
    metrics::describe_histogram!(
        "node.event_loop.tick_seconds",
        "event loop tick latency seconds"
    );
    metrics::describe_counter!(
        "node.sync.duplicate_deliveries",
        "blocks received that were already staged"
    );
    metrics::describe_histogram!(
        "node.sync.apply_idle_seconds",
        "durations the apply frontier stayed starved while the window owed downloads"
    );
    metrics::describe_histogram!(
        "node.sync.download_blocked_by_apply_seconds",
        "durations the window front stayed in flight while apply held the frontier"
    );
    metrics::describe_gauge!(
        "node.sync.pending_blocks_high_water",
        "highest in-flight block count observed"
    );
    metrics::describe_gauge!(
        "node.sync.pending_bytes_high_water",
        "highest in-flight byte estimate observed"
    );
    metrics::describe_gauge!(
        "node.sync.staged_blocks_high_water",
        "highest staged block count observed"
    );
    metrics::describe_gauge!(
        "node.sync.staged_bytes_high_water",
        "highest staged serialized byte total observed"
    );
    metrics::describe_gauge!(
        "node.sync.staged_decoded_bytes",
        "decoded heap capacity bytes owned by staged blocks, excluding allocator rounding"
    );
    metrics::describe_gauge!(
        "node.sync.staged_retained_bytes",
        "attributed staged bytes: decoded heap capacity plus preserved serialized buffers, excluding allocator rounding; not process RSS"
    );
    metrics::describe_gauge!(
        "node.sync.staged_retained_bytes_high_water",
        "highest attributed staged retained byte total observed"
    );
    metrics::describe_gauge!(
        "node.sync.inbound_block_queue_depth",
        "block bodies queued in the bounded inbound channel when the sync drain pass emitted its gauges, after it emptied the receiver; a residual, not a peak"
    );
    metrics::describe_gauge!(
        "node.sync.inbound_header_queue_depth",
        "header batches remaining in the bounded inbound channel when sync emits its gauges; a sampled backlog, not a peak or byte count"
    );
    metrics::describe_counter!(
        "storage.writes_total",
        "storage write batches applied, by backend and durability"
    );
    metrics::describe_counter!(
        "storage.flushes_total",
        "storage durability flushes by backend"
    );
    metrics::describe_histogram!("storage.write_bytes", "storage write batch payload bytes");
    metrics::describe_gauge!(
        "storage.cache_capacity_bytes",
        "configured per-engine cache capacity in bytes"
    );
    metrics::describe_gauge!(
        bitcoin_rs_chain::quarantine::QUARANTINE_GAUGE,
        "0 when clear, 1 while a consensus quarantine is set, 2 while it is set in memory only because its record could not be written"
    );
    metrics::describe_gauge!(
        TXINDEX_READINESS_GAUGE,
        "txindex capability readiness from the live getcapabilities source; 1 for the active state label, 0 for the others"
    );
    metrics::describe_gauge!(
        NODE_READINESS_GAUGE,
        "1 when the durable chain, its script attestation, and each required index cover the selected tip, and every required RPC listener has started; 0 during initial block download, after a required listener exits, or after shutdown begins"
    );
    metrics::describe_histogram!(
        "index.family_planned_write_bytes",
        "pre-coalescing planned logical write bytes by index row family"
    );
    metrics::describe_gauge!(
        "rpc.connections.active",
        "admitted live HTTP connections, by listener surface"
    );
    metrics::describe_counter!(
        "rpc.connections.rejected_total",
        "HTTP connection budget refusals, by listener surface"
    );
    metrics::describe_histogram!(
        "rpc.http.request_seconds",
        "HTTP time from complete request head through response, by listener surface and route family"
    );
}

static PROMETHEUS_HANDLE: Mutex<Option<(EvidenceIdentity, PrometheusHandle)>> = Mutex::new(None);

fn prometheus_handle(identity: &EvidenceIdentity) -> Result<PrometheusHandle, RunError> {
    let mut slot = PROMETHEUS_HANDLE.lock();
    if let Some((installed, handle)) = slot.as_ref() {
        if installed != identity {
            return Err(RunError::MetricsIdentityMismatch);
        }
        return Ok(handle.clone());
    }
    let handle = PrometheusBuilder::new()
        .install_recorder()
        .map_err(|error| RunError::MetricsInstall { error })?;
    *slot = Some((identity.clone(), handle.clone()));
    Ok(handle)
}

pub(crate) struct MetricsServer {
    #[cfg(test)]
    local_addr: SocketAddr,
    cancel: bitcoin_rs_consensus::latch::LatchWriter,
    thread: Option<JoinHandle<()>>,
}

impl MetricsServer {
    pub(crate) fn bind(
        addr: SocketAddr,
        shutdown: impl Into<bitcoin_rs_consensus::latch::LatchReader>,
        identity: &EvidenceIdentity,
    ) -> Result<Self, RunError> {
        let shutdown = shutdown.into();
        let cancel = shutdown.child();
        let cancel_reader = cancel.reader();
        let listener = TcpListener::bind(addr)?;
        #[cfg(test)]
        let local_addr = listener.local_addr()?;
        let listener = ScrapeListener::new(listener)?;
        let handle = prometheus_handle(identity)?;
        describe_node_metrics();
        let thread = thread::Builder::new()
            .name("bitcoin-rs-metrics".into())
            .spawn(move || {
                serve_metrics_accept_loop(
                    &handle,
                    &cancel_reader,
                    listener,
                    mio::net::TcpListener::accept,
                )
            })?;
        Ok(Self {
            #[cfg(test)]
            local_addr,
            cancel,
            thread: Some(thread),
        })
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub(crate) fn stop_and_join(&mut self, deadline: std::time::Instant) -> Result<(), RunError> {
        self.cancel.trigger();
        if let Some(thread) = self.thread.take() {
            match join_with_deadline(thread, deadline, "metrics scrape") {
                JoinOutcome::Joined(Ok(())) => {}
                JoinOutcome::Joined(Err(_)) => {
                    return Err(RunError::MetricsScrapeThreadPanicked);
                }
                JoinOutcome::TimedOut => {
                    return Err(RunError::ShutdownJoinTimeout {
                        worker: "metrics scrape",
                    });
                }
            }
        }
        Ok(())
    }
}

impl Drop for MetricsServer {
    fn drop(&mut self) {
        if let Err(error) = self.stop_and_join(std::time::Instant::now() + DROP_JOIN_BUDGET) {
            tracing::warn!(%error, "metrics shutdown failed");
        }
    }
}

pub(crate) fn start_metrics(
    bind: Option<SocketAddr>,
    shutdown: impl Into<bitcoin_rs_consensus::latch::LatchReader>,
    identity: &EvidenceIdentity,
) -> Result<Option<MetricsServer>, RunError> {
    let shutdown = shutdown.into();
    bind.map(|addr| MetricsServer::bind(addr, shutdown, identity))
        .transpose()
}

struct ScrapeListener {
    socket: mio::net::TcpListener,
    poll: mio::Poll,
    waker: mio::Waker,
}

impl ScrapeListener {
    fn new(listener: TcpListener) -> std::io::Result<Self> {
        listener.set_nonblocking(true)?;
        let mut socket = mio::net::TcpListener::from_std(listener);
        let poll = mio::Poll::new()?;
        poll.registry()
            .register(&mut socket, LISTENER_TOKEN, mio::Interest::READABLE)?;
        let waker = mio::Waker::new(poll.registry(), WAKER_TOKEN)?;
        Ok(Self {
            socket,
            poll,
            waker,
        })
    }
}

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

const LISTENER_TOKEN: mio::Token = mio::Token(0);
const WAKER_TOKEN: mio::Token = mio::Token(1);

const MAX_SCRAPE_WORKERS: usize = 16;

const SCRAPE_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);

const SCRAPE_CANCEL_POLL: Duration = Duration::from_millis(100);

/// accept(2) reports an already-pending failure of the peer connection with these errnos; Linux documents them as retryable, not as listener failures.
#[cfg(any(target_os = "linux", target_os = "android"))]
const PENDING_NETWORK_ERRNOS: [rustix::io::Errno; 8] = [
    rustix::io::Errno::PROTO,
    rustix::io::Errno::NOPROTOOPT,
    rustix::io::Errno::NETDOWN,
    rustix::io::Errno::NETUNREACH,
    rustix::io::Errno::HOSTDOWN,
    rustix::io::Errno::HOSTUNREACH,
    rustix::io::Errno::NONET,
    rustix::io::Errno::OPNOTSUPP,
];

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
const PENDING_NETWORK_ERRNOS: [rustix::io::Errno; 7] = [
    rustix::io::Errno::PROTO,
    rustix::io::Errno::NOPROTOOPT,
    rustix::io::Errno::NETDOWN,
    rustix::io::Errno::NETUNREACH,
    rustix::io::Errno::HOSTDOWN,
    rustix::io::Errno::HOSTUNREACH,
    rustix::io::Errno::OPNOTSUPP,
];

fn accept_error_is_transient(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::Interrupted
        | ErrorKind::WouldBlock
        | ErrorKind::ConnectionAborted
        | ErrorKind::ConnectionReset => true,
        _ => {
            #[cfg(unix)]
            {
                let code = error.raw_os_error();
                code.is_some_and(|code| {
                    code == rustix::io::Errno::MFILE.raw_os_error()
                        || code == rustix::io::Errno::NFILE.raw_os_error()
                        || code == rustix::io::Errno::NOMEM.raw_os_error()
                        || code == rustix::io::Errno::NOBUFS.raw_os_error()
                        || PENDING_NETWORK_ERRNOS
                            .iter()
                            .any(|errno| errno.raw_os_error() == code)
                })
            }
            #[cfg(not(unix))]
            {
                false
            }
        }
    }
}

fn wait_accept_readiness(
    cancel: &bitcoin_rs_consensus::latch::LatchReader,
    poll: &mut mio::Poll,
    events: &mut mio::Events,
) -> bool {
    while !cancel.is_triggered() {
        match poll.poll(events, None) {
            Ok(()) if !events.is_empty() => return true,
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => {
                log::error!(
                    "metrics accept readiness poll failed; stopping metrics server: {error}"
                );
                return false;
            }
        }
    }
    false
}

fn wait_accept_backoff(cancel: &bitcoin_rs_consensus::latch::LatchReader) -> bool {
    if cancel.is_triggered() {
        return false;
    }
    crossbeam_channel::select! {
        recv(crossbeam_channel::after(ACCEPT_ERROR_BACKOFF)) -> _ => true,
        recv(cancel.closed()) -> _ => false,
    }
}

struct ScrapeSlot {
    in_flight: Arc<AtomicUsize>,
}

impl Drop for ScrapeSlot {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

fn reap_finished_workers(workers: &mut Vec<JoinHandle<()>>) {
    for worker in core::mem::take(workers) {
        if worker.is_finished() {
            if worker.join().is_err() {
                log::error!("metrics scrape worker panicked");
            }
        } else {
            workers.push(worker);
        }
    }
}

fn serve_metrics_accept_loop(
    handle: &PrometheusHandle,
    cancel: &bitcoin_rs_consensus::latch::LatchReader,
    ready: ScrapeListener,
    mut accept: impl FnMut(&mio::net::TcpListener) -> std::io::Result<(mio::net::TcpStream, SocketAddr)>,
) {
    let ScrapeListener {
        socket,
        mut poll,
        waker,
    } = ready;
    let poll_waker = Arc::new(waker);
    let cancellation = Arc::clone(&poll_waker);
    let _cancel_guard = cancel.on_cancel(move || {
        let _ = cancellation.wake();
    });
    let mut events = mio::Events::with_capacity(2);
    let in_flight = Arc::new(AtomicUsize::new(0));
    let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
    while !cancel.is_triggered() {
        match accept(&socket) {
            Ok((stream, _)) => {
                if cancel.is_triggered() {
                    break;
                }
                if in_flight.fetch_add(1, Ordering::Relaxed) >= MAX_SCRAPE_WORKERS {
                    in_flight.fetch_sub(1, Ordering::Relaxed);
                    log::warn!("metrics scrape shed: scrape worker pool saturated");
                    continue;
                }
                reap_finished_workers(&mut workers);
                let handle = handle.clone();
                let worker_in_flight = Arc::clone(&in_flight);
                let cancel_worker = cancel.clone();
                let stream: TcpStream = stream.into();
                let spawned = thread::Builder::new()
                    .name("bitcoin-rs-metrics-scrape".into())
                    .spawn(move || {
                        let _slot = ScrapeSlot {
                            in_flight: worker_in_flight,
                        };
                        serve_scrape_connection(stream, &handle, &cancel_worker);
                    });
                match spawned {
                    Ok(worker) => workers.push(worker),
                    Err(_) => {
                        in_flight.fetch_sub(1, Ordering::Relaxed);
                        log::warn!("metrics scrape worker spawn failed");
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if !wait_accept_readiness(cancel, &mut poll, &mut events) {
                    break;
                }
            }
            Err(error) if accept_error_is_transient(&error) => {
                log::warn!("metrics accept failed; retrying after backoff: {error}");
                if !wait_accept_backoff(cancel) {
                    break;
                }
            }
            Err(error) => {
                log::error!("metrics accept failed; stopping metrics server: {error}");
                break;
            }
        }
    }

    for worker in workers {
        if worker.join().is_err() {
            log::error!("metrics scrape worker panicked");
        }
    }
}

fn serve_scrape_connection(
    stream: TcpStream,
    handle: &PrometheusHandle,
    cancel: &bitcoin_rs_consensus::latch::LatchReader,
) {
    let mut stream = stream;
    if stream.set_nodelay(true).is_err() {
        log::warn!("metrics scrape could not set nodelay");
    }
    if let Err(error) = stream.set_nonblocking(false) {
        log::warn!("metrics scrape could not restore blocking mode: {error}");
        return;
    }
    if let Err(error) = stream.set_read_timeout(Some(SCRAPE_CANCEL_POLL)) {
        log::warn!("metrics scrape could not set read timeout: {error}");
        return;
    }
    if let Err(error) = stream.set_write_timeout(Some(SCRAPE_REQUEST_TIMEOUT)) {
        log::warn!("metrics scrape could not set write timeout: {error}");
        return;
    }
    if await_scrape_request(&mut stream, cancel) {
        serve_scrape(&mut stream, handle);
    }
}

fn serve_scrape(stream: &mut TcpStream, handle: &PrometheusHandle) {
    let body = handle.render();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn await_scrape_request(
    stream: &mut TcpStream,
    cancel: &bitcoin_rs_consensus::latch::LatchReader,
) -> bool {
    let deadline = Instant::now() + SCRAPE_REQUEST_TIMEOUT;
    let mut buf = [0_u8; 1024];
    loop {
        if cancel.is_triggered() {
            return false;
        }
        match stream.read(&mut buf) {
            Ok(0) => return false,
            Ok(_) => return true,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if Instant::now() >= deadline {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
}

pub(crate) const TXINDEX_READINESS_GAUGE: &str = "node.capability.txindex_readiness";
pub(crate) const NODE_READINESS_GAUGE: &str = "node.ready";

const READINESS_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

enum ReadinessSchedule {
    Interval(Duration),
    #[cfg(all(test, feature = "test-seam"))]
    Stepped {
        requested: crossbeam_channel::Receiver<()>,
        completed: crossbeam_channel::Sender<()>,
    },
}

pub(crate) fn publish_txindex_readiness(source: &dyn DerivedIndexCapabilitySource) {
    let status = source.capability();
    let active = status.state.wire_name();
    for outcome in CapabilityState::ALL {
        metrics::gauge!(TXINDEX_READINESS_GAUGE, "state" => outcome.wire_name())
            .set(f64::from(outcome.wire_name() == active));
    }
}

pub(crate) fn publish_node_readiness(readiness: &crate::state::Readiness) {
    metrics::gauge!(NODE_READINESS_GAUGE).set(f64::from(readiness.is_ready()));
}

pub(crate) fn spawn_readiness_sampler(
    source: Arc<dyn DerivedIndexCapabilitySource>,
    readiness: crate::state::Readiness,
    shutdown: bitcoin_rs_consensus::latch::LatchReader,
) -> Result<JoinHandle<()>, RunError> {
    spawn_readiness_sampler_polling(
        source,
        Some(readiness),
        shutdown,
        ReadinessSchedule::Interval(READINESS_SAMPLE_INTERVAL),
    )
}

fn spawn_readiness_sampler_polling(
    source: Arc<dyn DerivedIndexCapabilitySource>,
    readiness: Option<crate::state::Readiness>,
    shutdown: bitcoin_rs_consensus::latch::LatchReader,
    schedule: ReadinessSchedule,
) -> Result<JoinHandle<()>, RunError> {
    std::thread::Builder::new()
        .name("bitcoin-rs-metrics-readiness".into())
        .spawn(move || {
            while !shutdown.is_triggered() {
                #[cfg(all(test, feature = "test-seam"))]
                if let ReadinessSchedule::Stepped { requested, .. } = &schedule {
                    crossbeam_channel::select! {
                        recv(shutdown.closed()) -> _ => break,
                        recv(requested) -> request => if request.is_err() { break; },
                    }
                }
                publish_txindex_readiness(source.as_ref());
                if let Some(readiness) = &readiness {
                    publish_node_readiness(readiness);
                }
                match &schedule {
                    ReadinessSchedule::Interval(interval) => crossbeam_channel::select! {
                        recv(shutdown.closed()) -> _ => break,
                        recv(crossbeam_channel::after(*interval)) -> _ => {}
                    },
                    #[cfg(all(test, feature = "test-seam"))]
                    ReadinessSchedule::Stepped { completed, .. } => {
                        if completed.try_send(()).is_err() {
                            break;
                        }
                    }
                }
            }
            if readiness.is_some() {
                metrics::gauge!(NODE_READINESS_GAUGE).set(0.0);
            }
        })
        .map_err(|error| RunError::SpawnReadinessSampler { error })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at_time;
    use bitcoin_rs_consensus::primitives::{BlockImage, Network, unix_time_secs};
    use bitcoin_rs_index::{
        CapabilityState, CapabilityStatus, DerivedIndexCapabilitySource, derived_index_status,
    };
    use metrics_exporter_prometheus::PrometheusBuilder;
    use parking_lot::Mutex;

    use super::{
        CorpusIdentity, EvidenceIdentity, MetricsServer, PROMETHEUS_HANDLE, ReadinessSchedule,
        Sha256Hex, TXINDEX_READINESS_GAUGE, publish_txindex_readiness,
        spawn_readiness_sampler_polling, start_metrics,
    };

    use crate::config::ScriptIndexMode;
    use crate::state::NodeState;
    use crate::test_support::TestResult;

    pub(crate) static SERVER_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[cfg(feature = "test-seam")]
    pub(crate) fn spawn_stepped_readiness_sampler(
        state: &NodeState,
        shutdown: bitcoin_rs_consensus::latch::LatchReader,
    ) -> Result<(thread::JoinHandle<()>, impl Fn() -> TestResult + use<>), crate::run::RunError>
    {
        let (request, requested) = crossbeam_channel::bounded(1);
        let (completed, completion) = crossbeam_channel::bounded(1);
        let worker = spawn_readiness_sampler_polling(
            state.derived_index_status(),
            Some(state.readiness()),
            shutdown,
            ReadinessSchedule::Stepped {
                requested,
                completed,
            },
        )?;
        let tick = move || {
            request.try_send(()).map_err(|_| {
                crate::test_support::TestError::ChannelSend("readiness sampler tick")
            })?;
            completion.recv_timeout(Duration::from_secs(10))?;
            Ok(())
        };
        Ok((worker, tick))
    }

    #[cfg(feature = "test-seam")]
    pub(crate) fn scrape_node_ready(addr: SocketAddr) -> Option<f64> {
        let (status, body) = scrape(addr);
        assert_eq!(status, 200, "metrics scrape: {body}");
        node_ready_sample(&body)
    }

    impl MetricsServer {
        pub(crate) fn with_worker_for_test(worker: thread::JoinHandle<()>) -> Self {
            Self {
                local_addr: unused_ephemeral(),
                cancel: bitcoin_rs_consensus::latch::LatchWriter::new(),
                thread: Some(worker),
            }
        }
    }

    fn unused_ephemeral() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    pub(crate) fn identity() -> EvidenceIdentity {
        EvidenceIdentity {
            binary_sha256: Sha256Hex([1; 32]),
            version: "test".into(),
            config_sha256: Sha256Hex([2; 32]),
            corpus: Some(CorpusIdentity {
                id: "probe".into(),
                manifest_sha256: Sha256Hex([3; 32]),
            }),
            backend: "memory".into(),
            durability: "checkpoint-only".into(),
            hardware: "test x1".into(),
        }
    }

    fn scrape(addr: SocketAddr) -> (u16, String) {
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .unwrap_or_else(|error| panic!("scrape connect {addr}: {error}"));
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap_or_else(|error| panic!("scrape read timeout: {error}"));
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap_or_else(|error| panic!("scrape write timeout: {error}"));
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap_or_else(|error| panic!("write scrape request: {error}"));
        stream
            .flush()
            .unwrap_or_else(|error| panic!("flush scrape request: {error}"));
        let mut body = String::new();
        stream
            .read_to_string(&mut body)
            .unwrap_or_else(|error| panic!("read scrape response: {error}"));
        let status = body
            .split_whitespace()
            .nth(1)
            .and_then(|token| token.parse().ok())
            .unwrap_or(0);
        (status, body)
    }

    // API-39
    #[test]
    fn consensus_quarantine_gauge_publishes_the_state_at_metrics_start_and_at_each_change() {
        use bitcoin_rs_chain::quarantine::{ConsensusQuarantine, QUARANTINE_GAUGE};

        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let evidence = || bitcoin_rs_storage::recovery_evidence::ConsensusQuarantineEvidence {
            source: "monitor".to_owned(),
            reason: "reference rejects a local block".to_owned(),
            block_hash: None,
            block_height: None,
            detail: String::new(),
        };
        let owner = ConsensusQuarantine::open(
            directory.path(),
            bitcoin_rs_consensus::primitives::Network::Regtest,
        );
        owner
            .set(evidence(), 1)
            .unwrap_or_else(|error| panic!("set before the recorder exists: {error}"));

        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let sample_name = QUARANTINE_GAUGE.replace('.', "_");
        let value = || {
            handle.render().lines().find_map(|line| {
                line.strip_prefix(sample_name.as_str())
                    .and_then(|rest| rest.strip_prefix(' '))
                    .and_then(|value| value.trim().parse::<f64>().ok())
            })
        };
        metrics::with_local_recorder(&recorder, || {
            assert_eq!(value(), None, "nothing is published before metrics start");
            owner.reader().publish_gauge();
            assert_eq!(
                value(),
                Some(1.0),
                "metrics start publishes the standing quarantine"
            );
            owner
                .clear("verified")
                .unwrap_or_else(|error| panic!("clear: {error}"));
            assert_eq!(value(), Some(0.0));
            owner
                .set(evidence(), 2)
                .unwrap_or_else(|error| panic!("set: {error}"));
            assert_eq!(value(), Some(1.0));

            owner
                .clear("verified again")
                .unwrap_or_else(|error| panic!("clear: {error}"));
            assert_eq!(value(), Some(0.0));
            let staging = directory.path().join("consensus-quarantine.json.tmp");
            std::fs::create_dir(&staging)
                .unwrap_or_else(|error| panic!("block the staging path: {error}"));
            assert!(owner.set(evidence(), 3).is_err());
            assert_eq!(
                value(),
                Some(2.0),
                "a record held in memory only is told apart from a written one"
            );
            std::fs::remove_dir(&staging)
                .unwrap_or_else(|error| panic!("the fault clears: {error}"));
            owner.retry_unsaved();
            assert_eq!(value(), Some(1.0));
        });
    }

    #[test]
    fn occupied_address_bind_errors_and_in_process_retry_succeeds() {
        let _guard = SERVER_TEST_LOCK.lock();
        let shutdown = bitcoin_rs_consensus::latch::LatchReader::fixture_never();
        let occupied = TcpListener::bind(unused_ephemeral())
            .unwrap_or_else(|error| panic!("occupy port: {error}"));
        let addr = occupied
            .local_addr()
            .unwrap_or_else(|error| panic!("occupied local addr: {error}"));
        let installed_before = PROMETHEUS_HANDLE.lock().is_some();

        let first = start_metrics(Some(addr), shutdown.clone(), &identity());
        assert!(first.is_err(), "occupied bind must fail");
        assert_eq!(
            PROMETHEUS_HANDLE.lock().is_some(),
            installed_before,
            "failed bind must not install the process recorder"
        );

        drop(occupied);
        let mut server = start_metrics(Some(unused_ephemeral()), shutdown, &identity())
            .unwrap_or_else(|error| panic!("retry after occupied bind: {error}"))
            .unwrap_or_else(|| panic!("metrics server"));
        metrics::counter!("node_metrics_retry_probe").increment(1);
        let (status, body) = scrape(server.local_addr());
        assert_eq!(status, 200);
        assert!(
            body.contains("node_metrics_retry_probe"),
            "retry scrape missing recorded metric: {body}"
        );
        server
            .stop_and_join(Instant::now() + Duration::from_secs(10))
            .unwrap_or_else(|error| panic!("join metrics scrape worker: {error}"));
    }

    #[test]
    fn scrape_returns_operator_metrics_without_evidence_identity_labels() {
        let _guard = SERVER_TEST_LOCK.lock();
        let shutdown = bitcoin_rs_consensus::latch::LatchReader::fixture_never();
        let mut server = MetricsServer::bind(unused_ephemeral(), shutdown, &identity())
            .unwrap_or_else(|error| panic!("bind metrics: {error}"));
        metrics::counter!("node_metrics_scrape_probe").increment(1);
        publish_txindex_readiness(&FixedSource::enabled(CapabilityState::Ready));
        let (status, body) = scrape(server.local_addr());
        assert_eq!(status, 200);
        assert!(
            body.contains("text/plain"),
            "content-type must be prometheus text: {body}"
        );
        let (_, exposition) = body
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("HTTP response missing header boundary: {body}"));
        let samples = exposition
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'));
        assert!(
            samples
                .clone()
                .any(|line| line.starts_with("node_metrics_scrape_probe")),
            "probe sample missing from scrape: {body}"
        );
        assert_one_active(&readiness_samples(exposition), "Ready");
        for sample in samples {
            for retired_label in [
                "binary_sha256=",
                "version=",
                "config_sha256=",
                "corpus_id=",
                "corpus_manifest_sha256=",
                "hardware=",
            ] {
                assert!(
                    !sample.contains(retired_label),
                    "operator metrics must not carry evidence label {retired_label}: {sample}"
                );
            }
            if !sample.starts_with("storage_") {
                for identity_label in ["backend=", "durability="] {
                    assert!(
                        !sample.contains(identity_label),
                        "non-storage metrics must not inherit global identity {identity_label}: {sample}"
                    );
                }
            }
        }
        server
            .stop_and_join(Instant::now() + Duration::from_secs(10))
            .unwrap_or_else(|error| panic!("join metrics scrape worker: {error}"));
    }

    #[test]
    fn two_sequential_servers_in_one_process_both_serve() {
        let _guard = SERVER_TEST_LOCK.lock();
        let shutdown = bitcoin_rs_consensus::latch::LatchReader::fixture_never();
        let mut first = MetricsServer::bind(unused_ephemeral(), shutdown.clone(), &identity())
            .unwrap_or_else(|error| panic!("first: {error}"));
        metrics::counter!("node_metrics_sequential_probe").increment(1);
        let (status, body) = scrape(first.local_addr());
        assert_eq!(status, 200);
        assert!(body.contains("node_metrics_sequential_probe"));
        first
            .stop_and_join(Instant::now() + Duration::from_secs(10))
            .unwrap_or_else(|error| panic!("join first metrics scrape worker: {error}"));

        let mut second = MetricsServer::bind(unused_ephemeral(), shutdown, &identity())
            .unwrap_or_else(|error| panic!("second: {error}"));
        metrics::counter!("node_metrics_sequential_probe").increment(1);
        let (status, body) = scrape(second.local_addr());
        assert_eq!(status, 200);
        assert!(body.contains("node_metrics_sequential_probe"));
        second
            .stop_and_join(Instant::now() + Duration::from_secs(10))
            .unwrap_or_else(|error| panic!("join second metrics scrape worker: {error}"));
    }

    // EMB-09
    #[test]
    fn shutdown_exits_the_listener_thread() {
        let _guard = SERVER_TEST_LOCK.lock();
        let shutdown = bitcoin_rs_consensus::latch::LatchWriter::new();
        let mut server = MetricsServer::bind(unused_ephemeral(), shutdown.reader(), &identity())
            .unwrap_or_else(|error| panic!("bind metrics: {error}"));
        let addr = server.local_addr();
        let listener_thread = server
            .thread
            .take()
            .unwrap_or_else(|| panic!("metrics thread missing"));
        let (done_tx, done_rx) = crossbeam_channel::bounded(1);
        let joiner = thread::spawn(move || {
            let _ = done_tx.send(listener_thread.join().is_ok());
        });
        shutdown.trigger();
        assert!(
            done_rx.recv_timeout(Duration::from_secs(5)) == Ok(true),
            "metrics thread did not finish on the shutdown flag"
        );
        joiner
            .join()
            .unwrap_or_else(|_| panic!("joiner thread panicked"));
        server
            .stop_and_join(Instant::now() + Duration::from_secs(10))
            .unwrap_or_else(|error| panic!("join metrics scrape worker: {error}"));
        TcpListener::bind(addr).unwrap_or_else(|error| {
            panic!("listener must be dropped after the owning thread exits: {error}")
        });
    }

    type RenderedSample = (String, f64);

    fn is_one(value: f64) -> bool {
        value.to_bits() == 1.0f64.to_bits()
    }

    fn is_zero(value: f64) -> bool {
        value.to_bits() == 0.0f64.to_bits()
    }

    struct FixedSource {
        enabled: bool,
        state: CapabilityState,
    }

    impl FixedSource {
        fn enabled(state: CapabilityState) -> Self {
            Self {
                enabled: true,
                state,
            }
        }
    }

    impl DerivedIndexCapabilitySource for FixedSource {
        fn capability(&self) -> CapabilityStatus {
            derived_index_status(self.enabled, self.state.clone())
        }
    }

    fn scrape_body(addr: SocketAddr) -> String {
        scrape(addr).1
    }

    fn readiness_samples(body: &str) -> Vec<RenderedSample> {
        let metric = TXINDEX_READINESS_GAUGE.replace('.', "_");
        let prefix = format!("{metric}{{");
        body.lines()
            .filter_map(|line| {
                let rest = line.strip_prefix(&prefix)?;
                let (labels, value) = rest.split_once('}')?;
                let state = labels.split(',').find_map(|label| {
                    label
                        .trim()
                        .strip_prefix("state=\"")
                        .and_then(|spelled| spelled.strip_suffix('"'))
                })?;
                let value = value.trim().parse::<f64>().ok()?;
                Some((state.to_owned(), value))
            })
            .collect()
    }

    fn node_ready_sample(body: &str) -> Option<f64> {
        body.lines().find_map(|line| {
            line.strip_prefix("node_ready ")
                .and_then(|value| value.trim().parse().ok())
        })
    }

    fn assert_one_active(samples: &[RenderedSample], expected: &str) {
        let active: Vec<_> = samples.iter().filter(|(_, value)| is_one(*value)).collect();
        assert_eq!(
            active.len(),
            1,
            "exactly one outcome must be active: {samples:?}"
        );
        assert_eq!(
            active.first().map(|(state, _)| state.as_str()),
            Some(expected),
            "the active label must be the getcapabilities spelling"
        );
    }

    #[test]
    fn published_gauge_flips_its_active_label_with_the_rpc_source() {
        let _guard = SERVER_TEST_LOCK.lock();
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let samples = || readiness_samples(&handle.render());
        let active = || {
            samples()
                .into_iter()
                .filter(|(_, value)| is_one(*value))
                .map(|(state, _)| state)
                .collect::<Vec<_>>()
        };
        let value_of = |state: &str| {
            samples()
                .into_iter()
                .find(|(name, _)| name == state)
                .map(|(_, value)| value)
        };
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let hammer_barrier = Arc::clone(&barrier);
        let hammer = thread::spawn(move || {
            for _ in 0..6 {
                hammer_barrier.wait();
                for _ in 0..5 {
                    publish_txindex_readiness(&FixedSource::enabled(CapabilityState::Ready));
                }
                hammer_barrier.wait();
            }
        });
        metrics::with_local_recorder(&recorder, || {
            for _ in 0..3 {
                publish_txindex_readiness(&FixedSource::enabled(CapabilityState::Ready));
                assert_eq!(active(), ["Ready"]);
                barrier.wait();
                barrier.wait();
                assert_eq!(
                    active(),
                    ["Ready"],
                    "a concurrent global publish must not move the local handle"
                );

                publish_txindex_readiness(&FixedSource::enabled(CapabilityState::Rebuilding {
                    processed_height: 40,
                    target_height: 101,
                }));
                assert_eq!(active(), ["Rebuilding"]);
                assert!(
                    value_of("Ready").is_some_and(is_zero),
                    "the retired Ready label must read 0 after the transition"
                );
                barrier.wait();
                barrier.wait();
                assert_eq!(
                    active(),
                    ["Rebuilding"],
                    "a concurrent global publish must not move the local handle"
                );
            }
            publish_txindex_readiness(&FixedSource {
                enabled: false,
                state: CapabilityState::Disabled,
            });
            assert_eq!(active(), ["Disabled"]);
            assert!(
                value_of("Ready").is_some_and(is_zero)
                    && value_of("Rebuilding").is_some_and(is_zero),
                "retired labels must read 0 after the transition"
            );
        });
        hammer.join().unwrap_or_else(|_| panic!("hammer panicked"));
    }

    #[test]
    fn readiness_sampler_stops_promptly_on_cancellation() {
        let _guard = SERVER_TEST_LOCK.lock();
        let writer = bitcoin_rs_consensus::latch::LatchWriter::new();
        let reader = writer.reader();
        let source = Arc::new(FixedSource::enabled(CapabilityState::Ready));
        let worker = spawn_readiness_sampler_polling(
            source,
            None,
            reader,
            ReadinessSchedule::Interval(Duration::from_secs(3600)),
        )
        .unwrap_or_else(|error| panic!("spawn readiness sampler: {error}"));
        let (tx, rx) = crossbeam_channel::bounded(1);
        let handle = std::thread::spawn(move || {
            let _ = worker.join();
            let _ = tx.send(());
        });
        std::thread::sleep(Duration::from_millis(5));
        writer.trigger();
        let res = rx.recv_timeout(Duration::from_secs(10));
        assert!(
            res.is_ok(),
            "readiness sampler did not exit promptly: timed out waiting for trigger"
        );
        assert!(handle.join().is_ok(), "thread panicked");
    }

    // SYNC-01
    #[test]
    fn readiness_sampler_zeroes_node_ready_when_shutdown_begins() -> TestResult {
        let _guard = SERVER_TEST_LOCK.lock();
        let directory = tempfile::tempdir()?;
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = directory.path().join("node");
        config.indexes.txindex = false;
        config.indexes.blockfilterindex = false;
        config.indexes.script_index = ScriptIndexMode::Disabled;
        let state = NodeState::open(config, None)?;
        let genesis = Network::Regtest.genesis_block();
        let now = u32::try_from(unix_time_secs())?;
        let child = mined_regtest_child_at_time(genesis.block_hash(), now, 1)?;
        state.apply_block(&BlockImage::from_local(genesis))?;
        state.apply_block(&BlockImage::from_local(child))?;
        let readiness = state.readiness();
        assert!(
            readiness.is_ready(),
            "the fixture must be ready before it is sampled"
        );

        let server_shutdown = bitcoin_rs_consensus::latch::LatchReader::fixture_never();
        let mut server = MetricsServer::bind(unused_ephemeral(), server_shutdown, &identity())?;
        let sampler_shutdown = bitcoin_rs_consensus::latch::LatchWriter::new();
        let source = Arc::new(FixedSource::enabled(CapabilityState::Ready));
        let sampler = spawn_readiness_sampler_polling(
            source,
            Some(readiness),
            sampler_shutdown.reader(),
            ReadinessSchedule::Interval(Duration::from_secs(3600)),
        )?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let observed = node_ready_sample(&scrape_body(server.local_addr()));
            if observed.is_some_and(is_one) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the readiness sampler never published node.ready 1 for the ready fixture"
            );
            thread::sleep(Duration::from_millis(20));
        }

        sampler_shutdown.trigger();
        assert!(sampler.join().is_ok(), "readiness sampler panicked");
        let after_shutdown = node_ready_sample(&scrape_body(server.local_addr()));
        assert!(
            after_shutdown.is_some_and(is_zero),
            "node.ready must read 0 once shutdown has begun"
        );
        server.stop_and_join(Instant::now() + Duration::from_secs(10))?;
        Ok(())
    }

    // EMB-09
    #[test]
    fn metrics_listener_stops_promptly_on_cancellation() {
        let _guard = SERVER_TEST_LOCK.lock();
        let writer = bitcoin_rs_consensus::latch::LatchWriter::new();
        let reader = writer.reader();
        let mut server = MetricsServer::bind(unused_ephemeral(), reader, &identity())
            .unwrap_or_else(|error| panic!("bind metrics: {error}"));
        let (tx, rx) = crossbeam_channel::bounded(1);
        let handle = std::thread::spawn(move || {
            let res = server.stop_and_join(Instant::now() + Duration::from_secs(10));
            let _ = tx.send(res);
        });
        writer.trigger();
        let Ok(outcome) = rx.recv_timeout(Duration::from_secs(5)) else {
            panic!("join deadline exceeded: metrics server did not stop within 5 seconds");
        };
        assert!(outcome.is_ok(), "stop_and_join failed: {outcome:?}");
        assert!(handle.join().is_ok(), "thread panicked");
    }

    // EMB-09
    #[test]
    fn parent_latch_trigger_stops_metrics_listener_before_stop_and_join() {
        let _guard = SERVER_TEST_LOCK.lock();
        let parent = bitcoin_rs_consensus::latch::LatchWriter::new();
        let mut server = MetricsServer::bind(unused_ephemeral(), parent.reader(), &identity())
            .unwrap_or_else(|error| panic!("bind metrics: {error}"));
        let (status, _) = scrape(server.local_addr());
        assert_eq!(status, 200, "the live listener must serve a scrape");
        let listener_thread = server
            .thread
            .take()
            .unwrap_or_else(|| panic!("metrics thread missing"));
        let (done_tx, done_rx) = crossbeam_channel::bounded(1);
        let joiner = thread::spawn(move || {
            let _ = done_tx.send(listener_thread.join().is_ok());
        });
        parent.trigger();
        assert!(
            done_rx.recv_timeout(Duration::from_secs(5)) == Ok(true),
            "metrics thread did not finish on the parent latch trigger alone"
        );
        joiner
            .join()
            .unwrap_or_else(|_| panic!("joiner thread panicked"));
        let outcome = server.stop_and_join(Instant::now() + Duration::from_secs(5));
        assert!(
            outcome.is_ok(),
            "stop_and_join after the latch wake failed: {outcome:?}"
        );
    }

    // EMB-09
    #[test]
    fn accept_loop_wakes_on_parent_latch_without_a_wake_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let _guard = SERVER_TEST_LOCK.lock();
        let listener =
            TcpListener::bind(unused_ephemeral()).unwrap_or_else(|error| panic!("bind: {error}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("local addr: {error}"));
        let listener = super::ScrapeListener::new(listener)
            .unwrap_or_else(|error| panic!("register metrics listener: {error}"));
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_worker = Arc::clone(&accepted);
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let parent = bitcoin_rs_consensus::latch::LatchWriter::new();
        let child = parent.reader().child();
        let child_reader = child.reader();
        let (parked_tx, parked_rx) = crossbeam_channel::bounded::<()>(1);
        let (done_tx, done_rx) = crossbeam_channel::bounded::<()>(1);
        let worker = thread::spawn(move || {
            let accept_closure = move |listener: &mio::net::TcpListener| {
                let result = listener.accept();
                match &result {
                    Ok(_) => {
                        accepted_worker.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        let _ = parked_tx.try_send(());
                    }
                    Err(_) => {}
                }
                result
            };
            super::serve_metrics_accept_loop(&handle, &child_reader, listener, accept_closure);
            let _ = done_tx.send(());
        });
        parked_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("accept loop never parked"));
        let (status, _) = scrape(addr);
        assert_eq!(status, 200, "the live listener must serve a scrape");
        parked_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("accept loop never parked after the scrape"));
        parent.trigger();
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("accept loop did not finish on the parent latch trigger"));
        worker
            .join()
            .unwrap_or_else(|_| panic!("accept loop panicked"));
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "only the real scrape may be accepted; no wake connection"
        );
    }

    // EMB-09
    #[test]
    fn accept_backoff_wakes_on_cancellation() {
        use std::io;
        let _guard = SERVER_TEST_LOCK.lock();
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let parent = bitcoin_rs_consensus::latch::LatchWriter::new();
        let child = parent.reader().child();
        let reader = child.reader();
        let listener =
            TcpListener::bind(unused_ephemeral()).unwrap_or_else(|error| panic!("bind: {error}"));
        let listener = super::ScrapeListener::new(listener)
            .unwrap_or_else(|error| panic!("register metrics listener: {error}"));
        let (entered_tx, entered_rx) = crossbeam_channel::bounded::<()>(1);
        let (done_tx, done_rx) = crossbeam_channel::bounded::<()>(1);
        let worker = thread::spawn(move || {
            super::serve_metrics_accept_loop(
                &handle,
                &reader,
                listener,
                move |_: &mio::net::TcpListener| {
                    let _ = entered_tx.try_send(());
                    Err(io::Error::from(io::ErrorKind::Interrupted))
                },
            );
            let _ = done_tx.send(());
        });
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("accept loop never entered its backoff"));
        parent.trigger();
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| panic!("accept loop did not wake from backoff"));
        worker
            .join()
            .unwrap_or_else(|_| panic!("accept loop panicked"));
    }

    // EMB-09
    #[test]
    fn accept_recovers_from_transient_errors_then_serves_scrape() {
        use std::io;
        let _guard = SERVER_TEST_LOCK.lock();
        let listener =
            TcpListener::bind(unused_ephemeral()).unwrap_or_else(|error| panic!("bind: {error}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("local addr: {error}"));
        let listener = super::ScrapeListener::new(listener)
            .unwrap_or_else(|error| panic!("register metrics listener: {error}"));
        let mut errors = vec![
            io::Error::from_raw_os_error(rustix::io::Errno::MFILE.raw_os_error()),
            io::Error::from(io::ErrorKind::Interrupted),
        ];
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let cancel = bitcoin_rs_consensus::latch::LatchWriter::new();
        let reader = cancel.reader();
        let start = Instant::now();
        let worker = thread::spawn(move || {
            super::serve_metrics_accept_loop(
                &handle,
                &reader,
                listener,
                move |listener: &mio::net::TcpListener| {
                    if errors.is_empty() {
                        listener.accept()
                    } else {
                        Err(errors.remove(0))
                    }
                },
            );
        });
        let (status, _) = scrape(addr);
        assert_eq!(status, 200, "the loop must survive EMFILE and Interrupted");
        assert!(
            start.elapsed() >= super::ACCEPT_ERROR_BACKOFF,
            "transient errors must back off before retrying"
        );
        cancel.trigger();
        worker
            .join()
            .unwrap_or_else(|_| panic!("accept loop panicked"));
    }

    #[cfg(unix)]
    #[test]
    fn pending_network_accept_errors_are_transient() {
        use std::io;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let expected = [
            rustix::io::Errno::PROTO,
            rustix::io::Errno::NOPROTOOPT,
            rustix::io::Errno::NETDOWN,
            rustix::io::Errno::NETUNREACH,
            rustix::io::Errno::HOSTDOWN,
            rustix::io::Errno::HOSTUNREACH,
            rustix::io::Errno::NONET,
            rustix::io::Errno::OPNOTSUPP,
        ];
        #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
        let expected = [
            rustix::io::Errno::PROTO,
            rustix::io::Errno::NOPROTOOPT,
            rustix::io::Errno::NETDOWN,
            rustix::io::Errno::NETUNREACH,
            rustix::io::Errno::HOSTDOWN,
            rustix::io::Errno::HOSTUNREACH,
            rustix::io::Errno::OPNOTSUPP,
        ];
        assert_eq!(super::PENDING_NETWORK_ERRNOS, expected);
        for errno in expected {
            let error = io::Error::from_raw_os_error(errno.raw_os_error());
            assert!(
                super::accept_error_is_transient(&error),
                "accept errno {errno:?} must not stop the metrics listener"
            );
        }
        let denied = io::Error::from_raw_os_error(rustix::io::Errno::ACCESS.raw_os_error());
        assert!(
            !super::accept_error_is_transient(&denied),
            "a broken listener must still stop the metrics server"
        );
    }

    #[test]
    fn accept_loop_joins_parked_scrape_workers_before_returning() {
        use std::io;
        let _guard = SERVER_TEST_LOCK.lock();
        let listener =
            TcpListener::bind(unused_ephemeral()).unwrap_or_else(|error| panic!("bind: {error}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("local addr: {error}"));
        let mut client = TcpStream::connect(addr)
            .unwrap_or_else(|error| panic!("connect parked client: {error}"));
        let (parked, parked_peer) = listener
            .accept()
            .unwrap_or_else(|error| panic!("accept parked connection: {error}"));
        parked
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("nonblocking parked connection: {error}"));
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let cancel = bitcoin_rs_consensus::latch::LatchWriter::new();
        let reader = cancel.reader();
        let listener = super::ScrapeListener::new(listener)
            .unwrap_or_else(|error| panic!("register metrics listener: {error}"));
        let mut parked = Some(parked);
        let worker = thread::spawn(move || {
            super::serve_metrics_accept_loop(
                &handle,
                &reader,
                listener,
                move |_: &mio::net::TcpListener| match parked.take() {
                    Some(connection) => {
                        Ok((mio::net::TcpStream::from_std(connection), parked_peer))
                    }
                    None => {
                        cancel.trigger();
                        Err(io::Error::from(io::ErrorKind::WouldBlock))
                    }
                },
            );
        });
        worker
            .join()
            .unwrap_or_else(|_| panic!("accept loop panicked"));
        client
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap_or_else(|error| panic!("parked client read timeout: {error}"));
        let mut response = [0_u8; 32];
        match client.read(&mut response) {
            Ok(0) => {}
            other => {
                panic!("a parked scrape must be closed once the accept loop returns: {other:?}")
            }
        }
    }

    #[test]
    fn concurrent_scrapes_are_not_serialized_behind_a_silent_connection() {
        let _guard = SERVER_TEST_LOCK.lock();
        let listener =
            TcpListener::bind(unused_ephemeral()).unwrap_or_else(|error| panic!("bind: {error}"));
        let addr = listener
            .local_addr()
            .unwrap_or_else(|error| panic!("local addr: {error}"));
        let _silent_client = TcpStream::connect(addr)
            .unwrap_or_else(|error| panic!("connect silent client: {error}"));
        let (stuck, stuck_peer) = listener
            .accept()
            .unwrap_or_else(|error| panic!("accept silent connection: {error}"));
        stuck
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("nonblocking stuck connection: {error}"));
        let listener = super::ScrapeListener::new(listener)
            .unwrap_or_else(|error| panic!("register metrics listener: {error}"));
        let mut stuck = Some((stuck, stuck_peer));
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let cancel = bitcoin_rs_consensus::latch::LatchWriter::new();
        let reader = cancel.reader();
        let worker = thread::spawn(move || {
            super::serve_metrics_accept_loop(
                &handle,
                &reader,
                listener,
                move |listener: &mio::net::TcpListener| {
                    stuck
                        .take()
                        .map(|(stream, peer)| Ok((mio::net::TcpStream::from_std(stream), peer)))
                        .unwrap_or_else(|| listener.accept())
                },
            );
        });
        let (tx, rx) = crossbeam_channel::bounded::<(u16, String)>(1);
        let scrape_thread = thread::spawn(move || {
            let outcome = scrape(addr);
            let _ = tx.send(outcome);
        });
        let (status, _) = rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap_or_else(|_| panic!("a second scrape must not wait out the silent connection"));
        assert_eq!(status, 200);
        scrape_thread
            .join()
            .unwrap_or_else(|_| panic!("scrape thread panicked"));
        cancel.trigger();
        worker
            .join()
            .unwrap_or_else(|_| panic!("accept loop panicked"));
    }

    #[test]
    fn scrape_slot_releases_the_pool_slot_while_unwinding() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let in_flight = Arc::new(AtomicUsize::new(1));
        let slot_in_flight = Arc::clone(&in_flight);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _slot = super::ScrapeSlot {
                in_flight: slot_in_flight,
            };
            panic!("probe panic while holding a scrape slot");
        }));
        assert!(outcome.is_err(), "the probe panic must unwind");
        assert_eq!(
            in_flight.load(Ordering::Relaxed),
            0,
            "unwinding must drop the slot and release the pool slot"
        );
    }

    #[test]
    fn reap_finished_workers_joins_finished_scrape_workers() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(0);
        let parked_flag = Arc::new(AtomicBool::new(false));
        let parked_flag_worker = Arc::clone(&parked_flag);
        let parked_worker = thread::spawn(move || {
            let _ = release_rx.recv();
            parked_flag_worker.store(true, Ordering::Relaxed);
        });
        let (done_tx, done_rx) = crossbeam_channel::bounded::<()>(1);
        let returned_worker = thread::spawn(move || {
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|error| panic!("finished worker never signalled done: {error}"));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !returned_worker.is_finished() {
            if Instant::now() >= deadline {
                panic!("returned worker never finished");
            }
            thread::yield_now();
        }
        let mut workers = vec![parked_worker, returned_worker];
        super::reap_finished_workers(&mut workers);
        assert_eq!(workers.len(), 1, "the finished worker must be reaped");
        assert!(
            !parked_flag.load(Ordering::Relaxed),
            "the parked worker must still be parked"
        );
        release_tx
            .send(())
            .unwrap_or_else(|error| panic!("release parked worker: {error}"));
        let parked_worker = workers
            .pop()
            .unwrap_or_else(|| panic!("the parked worker must remain"));
        parked_worker
            .join()
            .unwrap_or_else(|_| panic!("parked scrape worker panicked"));
        assert!(
            parked_flag.load(Ordering::Relaxed),
            "releasing the parked worker must let it run to completion"
        );
    }
}
