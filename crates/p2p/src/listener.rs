use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::hashes::Hash as _;
use bitcoin::p2p::Magic;
use bitcoin_rs_primitives::Network;
use crossbeam_channel::{SendTimeoutError, Sender};
use parking_lot::RwLock;
use thiserror::Error;

use crate::handshake::run_inbound_handshake;
use crate::peer::Peer;
use crate::socket::{HANDSHAKE_TIMEOUT, configure_peer_stream};

const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Maximum backoff for transient accept errors (ECONNABORTED, EMFILE, …).
/// Bounded so the listener recovers quickly once the pressure clears.
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(10);

type ChainQueryHandle = Option<Arc<dyn crate::dispatch::ChainQuery + 'static>>;

type TxInventoryHandle = Option<Arc<dyn crate::dispatch::TxInventory + 'static>>;

type CompactHintsHandle = Option<Arc<dyn crate::compact_blocks::CompactBlockHints + 'static>>;

type SyncWakeHandle = Option<Sender<()>>;

type PeerReadyHandle = Option<Arc<dyn Fn(crate::PeerSource) + Send + Sync>>;

/// Optional node-owned handles layered onto a listener or outbound session.
///
/// Chain serving and sync wake stay positional on the P2P-owned entry points.
/// Transaction inventory and inbound `tx` forwarding live here so those
/// production paths do not grow another suffix each time a handle is added.
#[derive(Clone, Default)]
pub struct ListenerExtras {
    /// Mempool / orphan / recent-rejects view for the `inv` filter and
    /// transaction `getdata` serving.
    pub tx_inventory: TxInventoryHandle,
    /// Compact-block short-ID hints (the shared mempool gateway) for BIP152
    /// reconstruction.
    pub compact_hints: CompactHintsHandle,
    /// Bounded ingress for decoded `tx` bodies from Ready peers.
    pub inbound_tx: Option<Sender<crate::InboundTx>>,
    /// Chain-owned initial-block-download latch. `None` means transaction
    /// relay is open (callers without a chain, and tests). While `Some` and
    /// active, tx-typed `inv` vectors are not requested and `tx` bodies are
    /// dropped before ingress (Core 31.1 `net_processing.cpp:4401`, `:4716`).
    pub ibd: Option<Arc<bitcoin_rs_chain::InitialBlockDownload>>,
}

/// State shared by the listener and every connection thread it spawns.
///
/// The peer table and ban list are the authoritative stores shared with the
/// node and its network control plane; `activity` and `totals` carry the
/// kill-switch and aggregate traffic accounting and are present only when the
/// entry point was built from a [`crate::NetworkControls`] instance.
#[derive(Clone)]
struct ConnectionShared {
    peer_table: Arc<crate::PeerTable>,
    banned: Arc<RwLock<Vec<crate::BannedSubnet>>>,
    activity: Option<Arc<crate::NetworkActivity>>,
    totals: Option<Arc<crate::TrafficTotals>>,
    chain_query: ChainQueryHandle,
    tx_inventory: TxInventoryHandle,
    compact_hints: CompactHintsHandle,
    session_cancel: Option<Arc<AtomicBool>>,
    peer_ready: PeerReadyHandle,
    ibd: Option<Arc<bitcoin_rs_chain::InitialBlockDownload>>,
}

impl ConnectionShared {
    fn from_parts(
        peer_table: Arc<crate::PeerTable>,
        banned: Arc<RwLock<Vec<crate::BannedSubnet>>>,
        chain_query: ChainQueryHandle,
    ) -> Self {
        Self {
            peer_table,
            banned,
            activity: None,
            totals: None,
            chain_query,
            tx_inventory: None,
            compact_hints: None,
            session_cancel: None,
            peer_ready: None,
            ibd: None,
        }
    }

    fn from_controls(
        controls: &Arc<crate::NetworkControls>,
        chain_query: ChainQueryHandle,
    ) -> Self {
        Self {
            peer_table: Arc::clone(controls.peer_table()),
            banned: Arc::clone(controls.banned()),
            activity: Some(Arc::clone(controls.activity())),
            totals: Some(Arc::clone(controls.totals())),
            chain_query,
            tx_inventory: None,
            compact_hints: None,
            session_cancel: None,
            peer_ready: None,
            ibd: None,
        }
    }

    fn with_tx_inventory(mut self, tx_inventory: TxInventoryHandle) -> Self {
        self.tx_inventory = tx_inventory;
        self
    }

    fn with_compact_hints(mut self, compact_hints: CompactHintsHandle) -> Self {
        self.compact_hints = compact_hints;
        self
    }

    fn with_session_cancel(mut self, session_cancel: Arc<AtomicBool>) -> Self {
        self.session_cancel = Some(session_cancel);
        self
    }

    fn with_peer_ready(mut self, peer_ready: Arc<dyn Fn(crate::PeerSource) + Send + Sync>) -> Self {
        self.peer_ready = Some(peer_ready);
        self
    }

    fn with_ibd(mut self, ibd: Option<Arc<bitcoin_rs_chain::InitialBlockDownload>>) -> Self {
        self.ibd = ibd;
        self
    }

    fn notify_peer_ready(&self, source: crate::PeerSource) {
        if let Some(peer_ready) = &self.peer_ready {
            peer_ready(source);
        }
    }

    /// Publish ready metadata, then notify only while this lease is current.
    ///
    /// The table lock is not held across notify: `BlockSync` takes the
    /// download window after checking identity, matching `tick`. Publication
    /// and stale-predecessor rules are owned by P2P-02.
    fn publish_info_and_notify_ready(
        &self,
        peer_addr: SocketAddr,
        lease: &crate::PeerLease,
        info: crate::PeerInfo,
    ) -> bool {
        let source = lease.source(peer_addr);
        if self.peer_table.publish_info(peer_addr, lease, info)
            && self.peer_table.is_current(source)
        {
            self.notify_peer_ready(source);
            true
        } else {
            false
        }
    }

    fn is_session_cancelled(&self) -> bool {
        self.session_cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }
}

#[derive(Clone)]
struct InboundSyncSinks {
    headers_tx: Sender<crate::InboundHeaders>,
    blocks_tx: Sender<crate::InboundBlock>,
    tx_tx: Option<Sender<crate::InboundTx>>,
    wake_tx: SyncWakeHandle,
    session_cancel: Option<Arc<AtomicBool>>,
}

impl InboundSyncSinks {
    fn new(
        headers_tx: Sender<crate::InboundHeaders>,
        blocks_tx: Sender<crate::InboundBlock>,
        wake_tx: SyncWakeHandle,
    ) -> Self {
        Self {
            headers_tx,
            blocks_tx,
            tx_tx: None,
            wake_tx,
            session_cancel: None,
        }
    }

    fn with_inbound_tx(mut self, tx_tx: Option<Sender<crate::InboundTx>>) -> Self {
        self.tx_tx = tx_tx;
        self
    }

    fn attach_session_cancel(&mut self, shared: &ConnectionShared) {
        self.session_cancel.clone_from(&shared.session_cancel);
    }

    #[cfg(test)]
    fn with_session_cancel(mut self, session_cancel: Arc<AtomicBool>) -> Self {
        self.session_cancel = Some(session_cancel);
        self
    }

    fn is_cancelled(&self) -> bool {
        self.session_cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn send_headers(
        &self,
        source: crate::PeerSource,
        headers: Vec<bitcoin_rs_primitives::Header>,
        wire_response: bool,
        body_fetch_owned: bool,
    ) {
        if let Err(error) = self.headers_tx.send(crate::InboundHeaders {
            headers,
            source: Some(source),
            wire_response,
            body_fetch_owned,
        }) {
            tracing::warn!(peer_addr = %source.addr, %error, "p2p inbound headers channel disconnected");
        } else {
            wake_sync(self.wake_tx.as_ref());
        }
    }

    fn send_block(
        &self,
        source: crate::PeerSource,
        block: bitcoin_rs_primitives::Block,
        serialized: bytes::Bytes,
    ) {
        // Every body carries its own header; route it through the headers
        // sink too so tips learned only by body delivery (`inv` getdata,
        // compact reconstruction, or an unsolicited push) reach header
        // admission. Without a tree node the body can never become the
        // apply frontier's expected block, and no announced-tip credit
        // reaches the delivering peer. The headers drain runs before the
        // blocks drain each tick, so the body lands already expected. The
        // forward is not a `headers` response: it must not consume an
        // outstanding `getheaders` request's pending state.
        self.send_headers(source, vec![block.header], false, false);
        let mut inbound = crate::InboundBlock {
            block,
            serialized,
            source: Some(source),
        };
        loop {
            if self.is_cancelled() {
                tracing::debug!(
                    peer_addr = %source.addr,
                    "dropping inbound block: session cancelled"
                );
                return;
            }
            match self.blocks_tx.send_timeout(inbound, POLL_INTERVAL) {
                Ok(()) => {
                    wake_sync(self.wake_tx.as_ref());
                    return;
                }
                Err(SendTimeoutError::Timeout(returned)) => inbound = returned,
                Err(SendTimeoutError::Disconnected(_)) => {
                    tracing::warn!(
                        peer_addr = %source.addr,
                        "p2p inbound blocks channel disconnected"
                    );
                    return;
                }
            }
        }
    }

    /// Forwards a decoded transaction into the node's ingress channel.
    ///
    /// The `tx` sink contract lives in `docs/policies/p2p-compatibility.md`.
    /// A full channel drops this body so the read loop can still service
    /// ping, headers, and blocks from this peer.
    fn send_tx(&self, source: crate::PeerSource, tx: bitcoin_rs_primitives::Tx) {
        let Some(tx_tx) = self.tx_tx.as_ref() else {
            return;
        };
        if self.is_cancelled() {
            return;
        }
        match tx_tx.try_send(crate::InboundTx::new(tx, source)) {
            Ok(()) => {}
            Err(crossbeam_channel::TrySendError::Full(_)) => {
                tracing::debug!(
                    peer_addr = %source.addr,
                    "p2p inbound tx channel full; dropping body"
                );
            }
            Err(crossbeam_channel::TrySendError::Disconnected(_)) => {
                tracing::warn!(
                    peer_addr = %source.addr,
                    "p2p inbound tx channel disconnected"
                );
            }
        }
    }
}

/// Errors returned by the P2P listener accept loop.
#[derive(Debug, Error)]
pub enum ListenerError {
    /// Failed to bind the TCP listener.
    #[error("bind {addr}: {source}")]
    Bind {
        /// Address the listener attempted to bind.
        addr: SocketAddr,
        /// Underlying bind or listener setup failure.
        source: io::Error,
    },
    /// Accept loop returned a fatal I/O error.
    #[error("accept: {0}")]
    Accept(#[from] io::Error),
}

/// Binds `addr` and runs an accept loop until `shutdown` is set.
///
/// On each accepted connection, spawns a thread that runs the inbound
/// handshake followed by a message-dispatch loop. Socket flags come from
/// [`crate::socket::configure_peer_stream`]. The handshake uses
/// [`crate::socket::HANDSHAKE_TIMEOUT`]; after handshake, the message loop
/// polls inbound reads every [`crate::socket::STREAM_POLL_INTERVAL`] while
/// enforcing a 60s inbound idle timeout.
/// The thread terminates on:
///   - successful handshake then idle (60s of no inbound messages)
///   - wire / FSM error
///   - explicit FSM disconnect transition
///
/// Per-connection threads are NOT joined by the outer shutdown — they
/// outlive the listener by up to the timeout. On exit (clean or error),
/// the peer is removed from the authoritative peer table.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub fn serve_with_shutdown(
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    network_active: Arc<AtomicBool>,
    magic: Magic,
    peer_table: Arc<crate::PeerTable>,
    inbound_headers_tx: Sender<crate::InboundHeaders>,
    inbound_blocks_tx: Sender<crate::InboundBlock>,
    banned: Arc<RwLock<Vec<crate::BannedSubnet>>>,
) -> Result<(), ListenerError> {
    serve_with_shutdown_with_chain_and_sync_wake(
        addr,
        shutdown,
        network_active,
        magic,
        peer_table,
        inbound_headers_tx,
        inbound_blocks_tx,
        banned,
        None,
        None,
    )
}

/// Binds `addr` and runs an accept loop with active-chain and sync-wake handles.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub fn serve_with_shutdown_with_chain_and_sync_wake(
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    network_active: Arc<AtomicBool>,
    magic: Magic,
    peer_table: Arc<crate::PeerTable>,
    inbound_headers_tx: Sender<crate::InboundHeaders>,
    inbound_blocks_tx: Sender<crate::InboundBlock>,
    banned: Arc<RwLock<Vec<crate::BannedSubnet>>>,
    chain_query: Option<Arc<dyn crate::dispatch::ChainQuery + 'static>>,
    sync_wake_tx: Option<Sender<()>>,
) -> Result<(), ListenerError> {
    let mut shared = ConnectionShared::from_parts(peer_table, banned, chain_query);
    shared.activity = Some(Arc::new(crate::NetworkActivity::from_shared(
        network_active,
    )));
    let inbound_sync_sinks =
        InboundSyncSinks::new(inbound_headers_tx, inbound_blocks_tx, sync_wake_tx);
    serve_connections(addr, &shutdown, magic, &shared, &inbound_sync_sinks)
}

/// Binds `addr` and marks the socket non-blocking for the accept loop.
///
/// Callers that report startup success must bind here first so an occupied
/// address fails before workers are spawned.
pub fn bind_listener(addr: SocketAddr) -> Result<TcpListener, ListenerError> {
    let listener =
        TcpListener::bind(addr).map_err(|source| ListenerError::Bind { addr, source })?;
    listener
        .set_nonblocking(true)
        .map_err(|source| ListenerError::Bind { addr, source })?;
    Ok(listener)
}

/// Accept-loop core shared by every listener entry point.
///
/// Bind and `set_nonblocking` failures are fatal and propagated as
/// [`ListenerError::Bind`]. Transient `accept` errors (ECONNABORTED,
/// EMFILE/ENFILE under fd pressure, etc.) are logged at warn and the loop
/// continues after a bounded backoff — matching Bitcoin Core's tolerant
/// accept loop so inbound P2P stays alive through temporary resource
/// exhaustion rather than permanently killing the listener thread.
fn serve_connections(
    addr: SocketAddr,
    shutdown: &AtomicBool,
    magic: Magic,
    shared: &ConnectionShared,
    inbound_sync_sinks: &InboundSyncSinks,
) -> Result<(), ListenerError> {
    let listener = bind_listener(addr)?;
    accept_connections(addr, &listener, shutdown, magic, shared, inbound_sync_sinks);
    Ok(())
}

fn accept_connections(
    addr: SocketAddr,
    listener: &TcpListener,
    shutdown: &AtomicBool,
    magic: Magic,
    shared: &ConnectionShared,
    inbound_sync_sinks: &InboundSyncSinks,
) {
    let mut accept_backoff = POLL_INTERVAL;
    while !shutdown.load(Ordering::Relaxed) && !shared.is_session_cancelled() {
        #[cfg(test)]
        if ACCEPT_ERROR_INJECT.swap(false, Ordering::Relaxed) {
            tracing::warn!(addr = %addr, "test-injected accept error; backing off");
            std::thread::sleep(POLL_INTERVAL);
            continue;
        }
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                accept_backoff = POLL_INTERVAL;
                if crate::subnet::is_banned(
                    &shared.banned.read(),
                    peer_addr.ip(),
                    SystemTime::now(),
                ) {
                    drop(stream);
                    tracing::debug!(peer_addr = %peer_addr, "p2p inbound rejected: banned");
                    continue;
                }
                if shared
                    .activity
                    .as_ref()
                    .is_some_and(|activity| !activity.is_active())
                {
                    drop(stream);
                    tracing::debug!(peer_addr = %peer_addr, "p2p inbound rejected: network inactive");
                    continue;
                }
                spawn_handshake_thread(
                    stream,
                    peer_addr,
                    magic,
                    shared.clone(),
                    inbound_sync_sinks.clone(),
                );
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(error) => {
                tracing::warn!(
                    addr = %addr,
                    %error,
                    backoff_ms = accept_backoff.as_millis(),
                    "p2p accept error; backing off and continuing",
                );
                std::thread::sleep(accept_backoff);
                accept_backoff = std::cmp::min(accept_backoff * 2, ACCEPT_BACKOFF_MAX);
            }
        }
    }
}

/// Binds `addr` and runs the accept loop driven by one
/// [`crate::NetworkControls`] instance.
///
/// Unlike the part-wise entry points, the listener enforces the control
/// plane's network-activity switch on new inbound connections and accounts
/// aggregate traffic into its shared totals.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub fn serve_with_controls(
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    magic: Magic,
    controls: Arc<crate::NetworkControls>,
    inbound_headers_tx: Sender<crate::InboundHeaders>,
    inbound_blocks_tx: Sender<crate::InboundBlock>,
    chain_query: Option<Arc<dyn crate::dispatch::ChainQuery + 'static>>,
    sync_wake_tx: Option<Sender<()>>,
) -> Result<(), ListenerError> {
    let shared = ConnectionShared::from_controls(&controls, chain_query);
    let inbound_sync_sinks =
        InboundSyncSinks::new(inbound_headers_tx, inbound_blocks_tx, sync_wake_tx);
    serve_connections(addr, &shutdown, magic, &shared, &inbound_sync_sinks)
}

/// Spawns an outbound TCP connection to `addr`, performs the outbound P2P
/// handshake, and enters the same message loop the inbound path uses.
///
/// Returns a `JoinHandle` for the spawned thread. Errors during connect or
/// handshake bubble up via the `JoinHandle`'s `Result`.
#[allow(clippy::needless_pass_by_value)]
pub fn spawn_outbound_connection(
    addr: SocketAddr,
    network_active: Arc<AtomicBool>,
    magic: Magic,
    peer_table: Arc<crate::PeerTable>,
    inbound_headers_tx: Sender<crate::InboundHeaders>,
    inbound_blocks_tx: Sender<crate::InboundBlock>,
    banned: Arc<RwLock<Vec<crate::BannedSubnet>>>,
) -> std::thread::JoinHandle<Result<(), crate::wire::PeerError>> {
    spawn_outbound_connection_with_chain_and_sync_wake(
        addr,
        magic,
        peer_table,
        inbound_headers_tx,
        inbound_blocks_tx,
        banned,
        network_active,
        None,
        None,
    )
}

/// Spawns an outbound connection with active-chain and sync-wake handles.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub fn spawn_outbound_connection_with_chain_and_sync_wake(
    addr: SocketAddr,
    magic: Magic,
    peer_table: Arc<crate::PeerTable>,
    inbound_headers_tx: Sender<crate::InboundHeaders>,
    inbound_blocks_tx: Sender<crate::InboundBlock>,
    banned: Arc<RwLock<Vec<crate::BannedSubnet>>>,
    network_active: Arc<AtomicBool>,
    chain_query: Option<Arc<dyn crate::dispatch::ChainQuery + 'static>>,
    sync_wake_tx: Option<Sender<()>>,
) -> std::thread::JoinHandle<Result<(), crate::wire::PeerError>> {
    let mut shared = ConnectionShared::from_parts(peer_table, banned, chain_query);
    shared.activity = Some(Arc::new(crate::NetworkActivity::from_shared(
        network_active,
    )));
    spawn_outbound(
        addr,
        magic,
        shared,
        InboundSyncSinks::new(inbound_headers_tx, inbound_blocks_tx, sync_wake_tx),
    )
}

/// Listener accept loop that also observes a start-scoped cancellation token.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub fn serve_with_session_cancel(
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    network_active: Arc<AtomicBool>,
    magic: Magic,
    peer_table: Arc<crate::PeerTable>,
    inbound_headers_tx: Sender<crate::InboundHeaders>,
    inbound_blocks_tx: Sender<crate::InboundBlock>,
    banned: Arc<RwLock<Vec<crate::BannedSubnet>>>,
    chain_query: Option<Arc<dyn crate::dispatch::ChainQuery + 'static>>,
    sync_wake_tx: Option<Sender<()>>,
    session_cancel: Arc<AtomicBool>,
) -> Result<(), ListenerError> {
    let mut shared = ConnectionShared::from_parts(peer_table, banned, chain_query)
        .with_session_cancel(session_cancel);
    shared.activity = Some(Arc::new(crate::NetworkActivity::from_shared(
        network_active,
    )));
    let inbound_sync_sinks =
        InboundSyncSinks::new(inbound_headers_tx, inbound_blocks_tx, sync_wake_tx);
    serve_connections(addr, &shutdown, magic, &shared, &inbound_sync_sinks)
}

/// Runs the accept loop on an already-bound listener while observing a
/// start-scoped cancellation token.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub fn serve_bound_with_session_cancel(
    addr: SocketAddr,
    listener: TcpListener,
    shutdown: Arc<AtomicBool>,
    network_active: Arc<AtomicBool>,
    magic: Magic,
    peer_table: Arc<crate::PeerTable>,
    inbound_headers_tx: Sender<crate::InboundHeaders>,
    inbound_blocks_tx: Sender<crate::InboundBlock>,
    banned: Arc<RwLock<Vec<crate::BannedSubnet>>>,
    chain_query: Option<Arc<dyn crate::dispatch::ChainQuery + 'static>>,
    sync_wake_tx: Option<Sender<()>>,
    session_cancel: Arc<AtomicBool>,
    peer_ready: Arc<dyn Fn(crate::PeerSource) + Send + Sync>,
    extras: ListenerExtras,
) -> Result<(), ListenerError> {
    let mut shared = ConnectionShared::from_parts(peer_table, banned, chain_query)
        .with_session_cancel(session_cancel)
        .with_peer_ready(peer_ready)
        .with_tx_inventory(extras.tx_inventory)
        .with_compact_hints(extras.compact_hints)
        .with_ibd(extras.ibd);
    shared.activity = Some(Arc::new(crate::NetworkActivity::from_shared(
        network_active,
    )));
    let inbound_sync_sinks =
        InboundSyncSinks::new(inbound_headers_tx, inbound_blocks_tx, sync_wake_tx)
            .with_inbound_tx(extras.inbound_tx);
    accept_connections(
        addr,
        &listener,
        &shutdown,
        magic,
        &shared,
        &inbound_sync_sinks,
    );
    Ok(())
}

/// Outbound dial that also observes a start-scoped cancellation token.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub fn spawn_outbound_connection_with_session_cancel(
    addr: SocketAddr,
    magic: Magic,
    peer_table: Arc<crate::PeerTable>,
    inbound_headers_tx: Sender<crate::InboundHeaders>,
    inbound_blocks_tx: Sender<crate::InboundBlock>,
    banned: Arc<RwLock<Vec<crate::BannedSubnet>>>,
    network_active: Arc<AtomicBool>,
    chain_query: Option<Arc<dyn crate::dispatch::ChainQuery + 'static>>,
    sync_wake_tx: Option<Sender<()>>,
    session_cancel: Arc<AtomicBool>,
    peer_ready: Arc<dyn Fn(crate::PeerSource) + Send + Sync>,
    extras: ListenerExtras,
) -> std::thread::JoinHandle<Result<(), crate::wire::PeerError>> {
    let mut shared = ConnectionShared::from_parts(peer_table, banned, chain_query)
        .with_session_cancel(session_cancel)
        .with_peer_ready(peer_ready)
        .with_tx_inventory(extras.tx_inventory)
        .with_compact_hints(extras.compact_hints)
        .with_ibd(extras.ibd);
    shared.activity = Some(Arc::new(crate::NetworkActivity::from_shared(
        network_active,
    )));
    spawn_outbound(
        addr,
        magic,
        shared,
        InboundSyncSinks::new(inbound_headers_tx, inbound_blocks_tx, sync_wake_tx)
            .with_inbound_tx(extras.inbound_tx),
    )
}

/// Spawns an outbound connection driven by one [`crate::NetworkControls`]
/// instance.
///
/// The dial is refused while the control plane's network-activity switch is
/// off, and aggregate traffic is accounted into the shared totals.
#[allow(clippy::needless_pass_by_value, clippy::too_many_arguments)]
pub fn spawn_outbound_connection_with_controls(
    addr: SocketAddr,
    magic: Magic,
    controls: Arc<crate::NetworkControls>,
    inbound_headers_tx: Sender<crate::InboundHeaders>,
    inbound_blocks_tx: Sender<crate::InboundBlock>,
    chain_query: Option<Arc<dyn crate::dispatch::ChainQuery + 'static>>,
    sync_wake_tx: Option<Sender<()>>,
) -> std::thread::JoinHandle<Result<(), crate::wire::PeerError>> {
    let shared = ConnectionShared::from_controls(&controls, chain_query);
    spawn_outbound(
        addr,
        magic,
        shared,
        InboundSyncSinks::new(inbound_headers_tx, inbound_blocks_tx, sync_wake_tx),
    )
}

fn spawn_outbound(
    addr: SocketAddr,
    magic: Magic,
    shared: ConnectionShared,
    mut inbound_sync_sinks: InboundSyncSinks,
) -> std::thread::JoinHandle<Result<(), crate::wire::PeerError>> {
    inbound_sync_sinks.attach_session_cancel(&shared);
    let thread_name = format!("bitcoin-rs-p2p-outbound-{addr}");
    let result = std::thread::Builder::new()
        .name(thread_name)
        .spawn(move || run_outbound_connection(addr, magic, &shared, &inbound_sync_sinks));

    match result {
        Ok(handle) => handle,
        Err(error) => {
            tracing::warn!(
                addr = %addr,
                %error,
                "p2p outbound spawn failed",
            );
            std::thread::spawn(move || Err(crate::wire::PeerError::Io(error)))
        }
    }
}

fn run_outbound_connection(
    addr: SocketAddr,
    magic: Magic,
    shared: &ConnectionShared,
    inbound_sync_sinks: &InboundSyncSinks,
) -> Result<(), crate::wire::PeerError> {
    if crate::subnet::is_banned(&shared.banned.read(), addr.ip(), SystemTime::now()) {
        return Err(crate::wire::PeerError::BannedDestination(addr.ip()));
    }
    if shared
        .activity
        .as_ref()
        .is_some_and(|activity| !activity.is_active())
    {
        return Err(crate::wire::PeerError::Protocol("network inactive"));
    }
    if shared.is_session_cancelled() {
        return Err(crate::wire::PeerError::Protocol("p2p startup cancelled"));
    }

    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(crate::wire::PeerError::Io)?;
    configure_peer_stream(&stream).map_err(crate::wire::PeerError::Io)?;
    if shared.is_session_cancelled() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return Err(crate::wire::PeerError::Protocol("p2p startup cancelled"));
    }

    // Wrapped before registration and the handshake, so failed socket
    // posture cannot leave a dead peer in live-connection accounting.
    let counters = std::sync::Arc::new(crate::PeerCounters::default());
    let stream = crate::CountingStream::from_connected(stream, counters)
        .map_err(crate::wire::PeerError::Io)?;

    // Register the connection before the handshake so live-connection
    // accounting covers handshaking peers exactly like Core's connman.
    let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded::<crate::Message>();
    let lease = crate::PeerLease::new(outbound_tx);
    shared.peer_table.register(addr, lease.clone());
    if shared.is_session_cancelled() {
        shared.peer_table.remove_current(addr, &lease);
        lease.cancel();
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return Ok(());
    }

    let nonce = generate_nonce(addr);

    let addr_bind = stream.local_addr().map_err(crate::wire::PeerError::Io)?;
    let counters = std::sync::Arc::clone(stream.counters());
    let mut peer = Peer::new(stream, magic);
    let handshake_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    if let Err(error) = run_outbound_handshake(
        &mut peer,
        nonce,
        0,
        &lease,
        shared.totals.as_ref(),
        handshake_deadline,
    ) {
        // `remove_current` cancels as a side effect, so revocation must be
        // read before it: a pre-cancelled lease means an external shutdown,
        // while a live lease means this handshake failed on its own.
        let revoked = lease.is_cancelled();
        shared.peer_table.remove_current(addr, &lease);
        let _ = peer.stream.shutdown(std::net::Shutdown::Both);
        if revoked {
            tracing::debug!(peer_addr = %addr, "p2p outbound lease revoked during handshake");
            return Ok(());
        }
        return Err(error);
    }

    let Some(remote_version) = peer.remote_version.as_ref() else {
        shared.peer_table.remove_current(addr, &lease);
        let _ = peer.stream.shutdown(std::net::Shutdown::Both);
        return Err(crate::wire::PeerError::Protocol(
            "missing remote version after outbound handshake",
        ));
    };
    let handshake_now = SystemTime::now();
    let conn_time = unix_secs(handshake_now);
    let info = crate::PeerInfo::outbound_from_version(
        addr,
        addr_bind,
        remote_version,
        conn_time,
        peer.version_received_time.unwrap_or(conn_time),
        counters,
    );
    lease
        .stats()
        .set_time_offset(remote_version.timestamp - unix_secs_i64(handshake_now));

    run_connected_session(
        &mut peer,
        addr,
        magic,
        shared,
        inbound_sync_sinks,
        lease,
        outbound_rx,
        info,
    )
}

fn run_outbound_handshake<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    nonce: u64,
    start_height: i32,
    lease: &crate::PeerLease,
    totals: Option<&Arc<crate::TrafficTotals>>,
    deadline: Instant,
) -> Result<(), crate::wire::PeerError> {
    let outbound_messages = crate::handshake::start(peer, nonce, start_height);
    for message in outbound_messages {
        crate::handshake::send_handshake_message(peer, &message, lease, totals)?;
    }

    while peer.state != crate::peer::PeerState::Ready {
        let (inbound, _) = crate::handshake::read_handshake_message(peer, lease, totals, deadline)?;
        let responses = crate::dispatch::dispatch_inbound(peer, &inbound)?;
        for response in responses {
            crate::handshake::send_handshake_message(peer, &response, lease, totals)?;
        }
    }
    crate::handshake::send_post_verack_messages(peer, lease, totals)?;
    Ok(())
}

fn spawn_handshake_thread(
    stream: TcpStream,
    peer_addr: SocketAddr,
    magic: Magic,
    shared: ConnectionShared,
    mut inbound_sync_sinks: InboundSyncSinks,
) {
    inbound_sync_sinks.attach_session_cancel(&shared);
    let thread_name = format!("bitcoin-rs-p2p-handshake-{peer_addr}");
    let spawn_result = std::thread::Builder::new()
        .name(thread_name)
        .spawn(move || {
            if let Err(error) =
                run_handshake(stream, peer_addr, magic, &shared, &inbound_sync_sinks)
            {
                tracing::warn!(
                    peer_addr = %peer_addr,
                    %error,
                    "p2p inbound handshake failed",
                );
            }
        });

    if let Err(error) = spawn_result {
        tracing::warn!(
            peer_addr = %peer_addr,
            %error,
            "failed to spawn p2p inbound handshake thread",
        );
    }
    // The handle is intentionally dropped: per-connection threads outlive
    // this listener thread by up to HANDSHAKE_TIMEOUT.
}

fn run_handshake(
    stream: TcpStream,
    peer_addr: SocketAddr,
    magic: Magic,
    shared: &ConnectionShared,
    inbound_sync_sinks: &InboundSyncSinks,
) -> Result<(), crate::wire::PeerError> {
    configure_peer_stream(&stream).map_err(crate::wire::PeerError::Io)?;

    // Wrapped before the handshake, so the bytes it spends are counted too.
    let counters = std::sync::Arc::new(crate::PeerCounters::default());
    let stream = crate::CountingStream::from_connected(stream, counters)
        .map_err(crate::wire::PeerError::Io)?;
    let addr_bind = stream.local_addr().map_err(crate::wire::PeerError::Io)?;
    let counters = std::sync::Arc::clone(stream.counters());

    // Register the connection before the handshake so live-connection
    // accounting covers handshaking peers exactly like Core's connman.
    if shared.is_session_cancelled() {
        return Err(crate::wire::PeerError::Protocol("p2p startup cancelled"));
    }

    let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded::<crate::Message>();
    let lease = crate::PeerLease::new_inbound(outbound_tx);
    shared.peer_table.register(peer_addr, lease.clone());
    if shared.is_session_cancelled() {
        shared.peer_table.remove_current(peer_addr, &lease);
        lease.cancel();
        return Ok(());
    }

    let nonce = generate_nonce(peer_addr);
    let mut peer = Peer::new(stream, magic);
    let handshake_deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    if let Err(error) = run_inbound_handshake(
        &mut peer,
        nonce,
        0,
        &lease,
        shared.totals.as_ref(),
        handshake_deadline,
    ) {
        // `remove_current` cancels as a side effect, so revocation must be
        // read before it: a pre-cancelled lease means an external shutdown,
        // while a live lease means this handshake failed on its own.
        let revoked = lease.is_cancelled();
        shared.peer_table.remove_current(peer_addr, &lease);
        let _ = peer.stream.shutdown(std::net::Shutdown::Both);
        if revoked {
            tracing::debug!(peer_addr = %peer_addr, "p2p inbound lease revoked during handshake");
            return Ok(());
        }
        return Err(error);
    }

    let Some(remote_version) = peer.remote_version.as_ref() else {
        shared.peer_table.remove_current(peer_addr, &lease);
        let _ = peer.stream.shutdown(std::net::Shutdown::Both);
        return Err(crate::wire::PeerError::Protocol(
            "missing remote version after successful handshake",
        ));
    };
    let handshake_now = SystemTime::now();
    let conn_time = unix_secs(handshake_now);
    let info = crate::PeerInfo::inbound_from_version(
        peer_addr,
        addr_bind,
        remote_version,
        conn_time,
        peer.version_received_time.unwrap_or(conn_time),
        counters,
    );
    lease
        .stats()
        .set_time_offset(remote_version.timestamp - unix_secs_i64(handshake_now));

    run_connected_session(
        &mut peer,
        peer_addr,
        magic,
        shared,
        inbound_sync_sinks,
        lease,
        outbound_rx,
        info,
    )
}

/// Runs one established connection to completion.
///
/// Teardown invariant (both exit paths, in this order):
/// `PeerTable::remove_current` → `lease.cancel()` → `stream.shutdown(Both)` →
/// `drop(lease)` → `writer.join()`. `cancel()` raises the writer's close
/// signal so an idle writer wakes deterministically even when foreign lease
/// clones (registration handles, concurrent pings) are still alive; the
/// shutdown unblocks a writer blocked mid-`write_all`. Connection threads
/// are intentionally not joined by outer listener shutdown.
fn run_connected_session(
    peer: &mut Peer<crate::CountingStream<TcpStream>>,
    peer_addr: SocketAddr,
    magic: Magic,
    shared: &ConnectionShared,
    inbound_sync_sinks: &InboundSyncSinks,
    lease: crate::PeerLease,
    outbound_rx: crossbeam_channel::Receiver<crate::Message>,
    mut info: crate::PeerInfo,
) -> Result<(), crate::wire::PeerError> {
    // BIP339 announcement preference is the peer's received wtxidrelay,
    // independently of our own advertisement. Publish it atomically with the
    // completed handshake so relay never chooses a type during negotiation.
    info.wtxid_relay = peer.wtxid_relay.peer_supported();
    let setup_result: Result<std::thread::JoinHandle<()>, crate::wire::PeerError> = (|| {
        #[cfg(test)]
        if WRITER_SETUP_FAIL.swap(false, Ordering::Relaxed) {
            return Err(crate::wire::PeerError::Io(io::Error::other(
                "test-injected writer setup failure",
            )));
        }
        let writer_stream = peer
            .stream
            .try_clone()
            .map_err(crate::wire::PeerError::Io)?;
        spawn_connection_writer(
            writer_stream,
            magic,
            outbound_rx,
            lease.close_signal(),
            lease.budget_handle(),
            peer_addr,
            lease.stats_handle(),
            shared.totals.clone(),
        )
        .map_err(crate::wire::PeerError::Io)
    })();
    let writer = match setup_result {
        Ok(handle) => handle,
        Err(error) => {
            // The lease was already registered into peer_table at
            // handshake time.  Run the same cleanup the normal exit path
            // does so a spawn failure (e.g. EAGAIN under thread/fd
            // pressure) does not leave a phantom peer registered.
            shared.peer_table.remove_current(peer_addr, &lease);
            lease.cancel();
            let _ = peer.stream.shutdown(std::net::Shutdown::Both);
            drop(lease);
            return Err(error);
        }
    };
    shared.publish_info_and_notify_ready(peer_addr, &lease, info);

    let inbound = lease.is_inbound();
    tracing::info!(
        peer_addr = %peer_addr,
        inbound,
        "p2p handshake complete; entering message loop",
    );

    let loop_result = run_message_loop(
        peer,
        peer_addr,
        &lease,
        shared.peer_table.as_ref(),
        inbound_sync_sinks,
        shared.chain_query.as_deref(),
        shared.tx_inventory.as_deref(),
        shared.compact_hints.as_deref(),
        shared.ibd.as_ref(),
        shared.totals.as_ref(),
    );

    shared.peer_table.remove_current(peer_addr, &lease);
    lease.cancel();
    let _ = peer.stream.shutdown(std::net::Shutdown::Both);
    drop(lease);
    let _ = writer.join();
    if let Err(error) = &loop_result {
        tracing::warn!(
            peer_addr = %peer_addr,
            inbound,
            %error,
            "p2p peer disconnected with error"
        );
    } else {
        tracing::debug!(peer_addr = %peer_addr, inbound, "p2p peer disconnected cleanly");
    }
    loop_result
}

/// The consensus network a connection's wire magic belongs to.
///
/// PRE: `magic` is the magic the connection was admitted under; the
/// handshake rejects every foreign magic.
/// POST: returns the supported network whose [`Network::magic`] equals
/// `magic`; no byte table is re-pinned here, the scan compares against the
/// networks' own magic constants.
/// INVARIANT: the unreachable fallback is mainnet, the highest work floor,
/// so an impossible magic fails closed and keeps the relay gate shut.
fn network_of_magic(magic: Magic) -> Network {
    let bytes = magic.to_bytes();
    for network in [
        Network::Mainnet,
        Network::Testnet3,
        Network::Testnet4,
        Network::Signet,
        Network::Regtest,
    ] {
        if network.magic() == bytes {
            return network;
        }
    }
    Network::Mainnet
}

#[allow(clippy::too_many_arguments)]
// The transaction-relay gate adds one documented parameter and one lazy
// closure to an already-large dispatch loop.
#[allow(clippy::too_many_lines)]
fn run_message_loop<S: std::io::Read + std::io::Write>(
    peer: &mut Peer<S>,
    peer_addr: SocketAddr,
    lease: &crate::PeerLease,
    peer_table: &crate::PeerTable,
    inbound_sync_sinks: &InboundSyncSinks,
    chain_query: Option<&dyn crate::dispatch::ChainQuery>,
    tx_inventory: Option<&dyn crate::dispatch::TxInventory>,
    compact_hints: Option<&dyn crate::compact_blocks::CompactBlockHints>,
    ibd: Option<&Arc<bitcoin_rs_chain::InitialBlockDownload>>,
    totals: Option<&Arc<crate::TrafficTotals>>,
) -> Result<(), crate::wire::PeerError> {
    use crate::peer::PeerState;
    use std::time::Instant;

    const IDLE_DISCONNECT: Duration = Duration::from_mins(1);

    // PRE: the handle is the RPC-shared IBD Arc; `network` is this
    // connection's handshake magic resolved to its consensus network, the
    // node's own, because the latch holds no network of its own. POST: a
    // closed gate requests no announced transaction and enqueues no tx body.
    // INVARIANT: blocks and punishment are unchanged; read lazily per
    // relevant message, never at connect, so opening the gate needs no
    // reconnect.
    let network = network_of_magic(peer.magic);
    let tx_relay_open = || ibd.is_none_or(|latch| !latch.is_active(unix_time_secs(), network));

    let mut last_inbound = Instant::now();
    let budget = lease.budget_handle();
    let mut compact_reconstruction = crate::compact_blocks::Reconstruction::new();
    loop {
        if peer.state == PeerState::Disconnecting {
            return Ok(());
        }

        if lease.is_cancelled() {
            tracing::debug!(peer_addr = %peer_addr, "p2p peer lease revoked; closing");
            return Ok(());
        }

        if last_inbound.elapsed() >= IDLE_DISCONNECT {
            tracing::debug!(peer_addr = %peer_addr, "p2p peer idle 60s; closing");
            return Ok(());
        }

        let read_result = crate::wire::read_message(&mut peer.stream, peer.magic);
        if lease.is_cancelled() {
            tracing::debug!(peer_addr = %peer_addr, "p2p peer lease revoked during read; closing");
            return Ok(());
        }
        match read_result {
            Ok((message, raw)) => {
                last_inbound = Instant::now();
                let wire_len = raw.len() + crate::wire::HEADER_LEN;
                lease
                    .stats()
                    .record_recv(u64::try_from(wire_len).unwrap_or(u64::MAX));
                lease.stats().record_msg_recv();
                if let Some(totals) = totals {
                    totals.record_recv(u64::try_from(wire_len).unwrap_or(u64::MAX));
                }
                tracing::trace!(
                    peer_addr = %peer_addr,
                    command = ?std::mem::discriminant(&message),
                    "p2p message received",
                );
                crate::dispatch::dispatch_inbound_full(
                    peer,
                    &message,
                    chain_query,
                    tx_inventory,
                    &tx_relay_open,
                    &|| budget.has_block_production_headroom(),
                    &mut |response| {
                        lease.send(response).map_err(|_| {
                            crate::wire::PeerError::Protocol("outbound queue closed or saturated")
                        })
                    },
                )?;
                match message {
                    crate::Message::Headers(headers) => {
                        inbound_sync_sinks.send_headers(
                            lease.source(peer_addr),
                            headers,
                            true,
                            false,
                        );
                    }
                    crate::Message::Block(block) => {
                        inbound_sync_sinks.send_block(lease.source(peer_addr), block, raw);
                    }
                    crate::Message::Tx(tx) => forward_tx_if_relay_open(
                        inbound_sync_sinks,
                        lease.source(peer_addr),
                        tx,
                        peer_addr,
                        tx_relay_open(),
                    ),
                    crate::Message::Pong(nonce) => {
                        lease.stats().complete_ping(nonce, unix_micros());
                    }
                    crate::Message::SendCmpct(send_cmpct) => {
                        // Any `sendcmpct` (v1 or v2) announces BIP152 relay:
                        // the peer may serve `MSG_CMPCT_BLOCK` getdata at our
                        // advertised version. The high-bandwidth push
                        // preference is a separate per-peer choice and must
                        // not gate compact-fetch eligibility — an inbound peer
                        // (how the node sees its Core dial) is never selected
                        // for push announcements.
                        if matches!(send_cmpct.version, 1 | 2) {
                            peer_table.note_compact_relay(lease.source(peer_addr));
                        }
                    }
                    crate::Message::CmpctBlock(_) | crate::Message::BlockTxn(_) => {
                        process_compact_wire_message(
                            &message,
                            &mut compact_reconstruction,
                            peer.compact_blocks.local_version,
                            compact_hints,
                            lease,
                            peer_addr,
                            inbound_sync_sinks,
                        );
                    }
                    _ => {}
                }
            }
            Err(crate::wire::PeerError::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Handles one `cmpctblock`/`blocktxn` wire message for a connection. A
/// compact announcement is itself a tip announcement: its embedded header
/// is offered to admission even when reconstruction pends or falls back,
/// so the announced tip reaches the tree and the ordinary window
/// machinery can fetch the body.
fn process_compact_wire_message(
    message: &crate::Message,
    compact_reconstruction: &mut crate::compact_blocks::Reconstruction,
    local_compact_version: Option<u64>,
    compact_hints: Option<&dyn crate::compact_blocks::CompactBlockHints>,
    lease: &crate::PeerLease,
    peer_addr: SocketAddr,
    inbound_sync_sinks: &InboundSyncSinks,
) {
    let identity_version =
        local_compact_version.unwrap_or(crate::compact_blocks::COMPACT_BLOCK_VERSION);
    let outcome = process_compact_message(
        compact_reconstruction,
        message,
        identity_version,
        compact_hints,
        Instant::now(),
    );
    // A compact announcement is itself a tip announcement: when the outcome
    // emits no body (`Complete` already forwards its header via `send_block`),
    // this forward is the only path the embedded header takes to admission.
    if let crate::Message::CmpctBlock(cmpct) = message
        && !matches!(outcome, crate::compact_blocks::Outcome::Complete(_))
        && let Some(header) = crate::compact_blocks::native_header(&cmpct.compact_block.header)
    {
        // When the outcome itself fetches the body (`RequestMissing` issues
        // a `getblocktxn`, `Fallback` a full-block `getdata`), the window
        // must record that in-flight fetch instead of scheduling a
        // duplicate request for the freshly admitted tip.
        let body_fetch_owned = matches!(
            outcome,
            crate::compact_blocks::Outcome::RequestMissing(_)
                | crate::compact_blocks::Outcome::Fallback(_)
        );
        inbound_sync_sinks.send_headers(
            lease.source(peer_addr),
            vec![header],
            false,
            body_fetch_owned,
        );
    }
    handle_compact_outcome(outcome, lease, peer_addr, inbound_sync_sinks);
}

/// Applies one BIP152 receive-side outcome: a finished block enters the
/// ordinary block sink exactly like a `block` message, a missing list
/// becomes a `getblocktxn` request on the same connection, and an
/// unrecoverable reconstruction falls back to one full-block `getdata` —
/// the node's download window resolves both by hash on arrival, so no
/// request ownership is lost or duplicated.
fn handle_compact_outcome(
    outcome: crate::compact_blocks::Outcome,
    lease: &crate::PeerLease,
    peer_addr: SocketAddr,
    inbound_sync_sinks: &InboundSyncSinks,
) {
    let follow_up = |message: crate::Message| {
        if let Err(error) = lease.send(message) {
            tracing::debug!(peer_addr = %peer_addr, %error, "p2p compact-block follow-up dropped");
        }
    };
    match outcome {
        crate::compact_blocks::Outcome::Complete(block) => {
            let serialized = bitcoin_rs_primitives::consensus_bytes(&block);
            tracing::info!(peer_addr = %peer_addr, hash = %block.block_hash(), "p2p compact block reconstructed");
            inbound_sync_sinks.send_block(lease.source(peer_addr), block, serialized.into());
        }
        crate::compact_blocks::Outcome::RequestMissing(request) => {
            tracing::info!(peer_addr = %peer_addr, "p2p compact reconstruction missing");
            follow_up(crate::Message::GetBlockTxn(request));
        }
        crate::compact_blocks::Outcome::Fallback(hash) => {
            tracing::info!(peer_addr = %peer_addr, "p2p compact reconstruction fallback");
            follow_up(crate::Message::GetData(vec![
                bitcoin::p2p::message_blockdata::Inventory::WitnessBlock(
                    bitcoin::BlockHash::from_byte_array(*hash.as_bytes()),
                ),
            ]));
        }
        crate::compact_blocks::Outcome::Idle => {}
    }
}

/// Feeds one receive-side BIP152 message into the loop's reconstruction
/// state and returns the outcome.
fn process_compact_message(
    reconstruction: &mut crate::compact_blocks::Reconstruction,
    message: &crate::Message,
    identity_version: u64,
    compact_hints: Option<&dyn crate::compact_blocks::CompactBlockHints>,
    now: std::time::Instant,
) -> crate::compact_blocks::Outcome {
    match message {
        crate::Message::CmpctBlock(cmpct) => match compact_hints {
            Some(hints) => reconstruction.receive_cmpctblock(cmpct, identity_version, hints, now),
            None => crate::compact_blocks::Outcome::Fallback(
                crate::compact_blocks::native_block_hash(cmpct.compact_block.header.block_hash()),
            ),
        },
        crate::Message::BlockTxn(txns) => reconstruction.receive_blocktxn(txns, now),
        _ => crate::compact_blocks::Outcome::Idle,
    }
}

/// Spawns a per-connection writer thread that drains queued outbound messages
/// and writes them to the peer. Decoupling writes from the blocking inbound
/// read ensures a momentarily silent peer can never delay outbound sends (the
/// next `getdata` during IBD). Sent bytes are accounted on the connection's
/// telemetry and, when present, the shared aggregate totals. Exits on the
/// lease close signal, when every sender drops, or on write failure. Every exit
/// shuts down the socket so the reader half cannot outlive a failed writer.
fn spawn_connection_writer(
    mut stream: crate::CountingStream<TcpStream>,
    magic: Magic,
    outbound_rx: crossbeam_channel::Receiver<crate::Message>,
    close_rx: crossbeam_channel::Receiver<()>,
    budget: Arc<crate::connection::OutboundBudget>,
    peer_addr: SocketAddr,
    stats: Arc<crate::PeerStats>,
    totals: Option<Arc<crate::TrafficTotals>>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name(format!("bitcoin-rs-p2p-writer-{peer_addr}"))
        .spawn(move || {
            run_writer_loop(
                &outbound_rx,
                close_rx,
                &budget,
                &mut stream,
                magic,
                &stats,
                totals.as_ref(),
            );
            let _ = stream.shutdown(std::net::Shutdown::Both);
        })
}

/// Drains ready control messages behind `first` into one writev burst.
///
/// A bulk payload is never coalesced: it returns as a leftover so the writer
/// emits it as its own frame after the control burst (or immediately when it
/// is `first`).
fn collect_write_burst(
    first: crate::Message,
    outbound_rx: &crossbeam_channel::Receiver<crate::Message>,
) -> (Vec<crate::Message>, Option<crate::Message>) {
    if first.is_bulk_payload() {
        return (vec![first], None);
    }
    let mut burst = Vec::with_capacity(crate::wire::MAX_WRITE_BURST);
    burst.push(first);
    while burst.len() < crate::wire::MAX_WRITE_BURST {
        match outbound_rx.try_recv() {
            Ok(next) if next.is_bulk_payload() => return (burst, Some(next)),
            Ok(next) => burst.push(next),
            Err(_) => break,
        }
    }
    (burst, None)
}

fn account_written(
    sizes: &[usize],
    stats: &Arc<crate::PeerStats>,
    totals: Option<&Arc<crate::TrafficTotals>>,
    budget: &Arc<crate::connection::OutboundBudget>,
) {
    for &bytes in sizes {
        stats.record_sent(u64::try_from(bytes).unwrap_or(u64::MAX));
        stats.record_msg_sent();
        if let Some(totals) = totals {
            totals.record_sent(u64::try_from(bytes).unwrap_or(u64::MAX));
        }
        budget.release(bytes);
    }
}

/// Writes `first` and any immediately ready follow-up control messages.
///
/// Returns `false` when a write fails so the caller can exit the writer loop.
fn write_ready_burst(
    first: crate::Message,
    outbound_rx: &crossbeam_channel::Receiver<crate::Message>,
    writer: &mut dyn std::io::Write,
    magic: Magic,
    stats: &Arc<crate::PeerStats>,
    totals: Option<&Arc<crate::TrafficTotals>>,
    budget: &Arc<crate::connection::OutboundBudget>,
) -> bool {
    let mut pending = Some(first);
    while let Some(head) = pending.take() {
        let (burst, leftover) = collect_write_burst(head, outbound_rx);
        match crate::wire::write_messages(writer, magic, &burst) {
            Ok(sizes) => {
                account_written(&sizes, stats, totals, budget);
                pending = leftover;
            }
            Err(error) => {
                tracing::debug!(%error, "p2p writer thread exiting");
                return false;
            }
        }
    }
    true
}

/// Writer loop body shared by the spawned writer thread and deterministic
/// tests: receives one message or the close signal, coalesces a ready burst
/// of control messages into one writev, and releases the admitted full wire
/// byte count after a successful burst. Exits on the close signal, sender
/// drop, or write error — never by polling. On a write error the budget is
/// deliberately not released (the connection is dying).
fn run_writer_loop(
    outbound_rx: &crossbeam_channel::Receiver<crate::Message>,
    mut close_rx: crossbeam_channel::Receiver<()>,
    budget: &Arc<crate::connection::OutboundBudget>,
    writer: &mut dyn std::io::Write,
    magic: Magic,
    stats: &Arc<crate::PeerStats>,
    totals: Option<&Arc<crate::TrafficTotals>>,
) {
    loop {
        crossbeam_channel::select! {
            recv(outbound_rx) -> message => {
                let Ok(first) = message else { break };
                if !write_ready_burst(
                    first,
                    outbound_rx,
                    writer,
                    magic,
                    stats,
                    totals,
                    budget,
                ) {
                    break;
                }
            }
            recv(close_rx) -> signal => {
                if signal.is_ok() {
                    break;
                }
                // A disconnected close channel is permanently ready. Disable
                // that select arm so the disconnected outbound channel alone
                // drains any messages accepted before the last lease dropped.
                close_rx = crossbeam_channel::never();
            }
        }
    }
}

fn unix_secs(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// Forwards a decoded transaction into ingress while the relay gate is open.
///
/// PRE: `relay_open` was read from the RPC-shared IBD handle for this
/// message. POST: a closed gate enqueues no body and never punishes the peer.
/// INVARIANT: the gate is read per message, so opening it needs no reconnect.
fn forward_tx_if_relay_open(
    inbound_sync_sinks: &InboundSyncSinks,
    source: crate::PeerSource,
    tx: bitcoin_rs_primitives::Tx,
    peer_addr: SocketAddr,
    relay_open: bool,
) {
    if relay_open {
        inbound_sync_sinks.send_tx(source, tx);
    } else {
        // Unsolicited transactions are not a protocol violation; Core drops
        // them unpunished while in initial block download (:4716).
        tracing::debug!(peer_addr = %peer_addr, "tx dropped: initial block download");
    }
}

fn unix_secs_i64(now: SystemTime) -> i64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |duration| {
        i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
    })
}

fn unix_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
        })
}

/// UNIX seconds for the chain-owned initial-block-download latch.
fn unix_time_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn wake_sync(sync_wake_tx: Option<&Sender<()>>) {
    if let Some(tx) = sync_wake_tx {
        let _ = tx.try_send(());
    }
}

fn generate_nonce(peer_addr: SocketAddr) -> u64 {
    use std::hash::{BuildHasher, Hash, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};

    let random_state = std::collections::hash_map::RandomState::new();
    let mut hasher = random_state.build_hasher();
    peer_addr.hash(&mut hasher);
    std::thread::current().id().hash(&mut hasher);
    if let Ok(duration) = SystemTime::now().duration_since(UNIX_EPOCH) {
        duration.hash(&mut hasher);
    }
    hasher.finish()
}

#[cfg(test)]
mod outbound_tests {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use super::spawn_outbound_connection;
    use crate::PeerTable;
    use bitcoin::p2p::Magic;
    use parking_lot::RwLock;

    #[test]
    fn spawn_outbound_connection_to_closed_port_fails_quickly()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let addr = listener.local_addr()?;
        drop(listener);

        let peer_table = Arc::new(PeerTable::new());
        let (headers_tx, _headers_rx) = crossbeam_channel::unbounded();
        let (blocks_tx, _blocks_rx) = crossbeam_channel::unbounded();
        let banned = Arc::new(RwLock::new(Vec::new()));

        let handle = spawn_outbound_connection(
            addr,
            Arc::new(AtomicBool::new(true)),
            Magic::BITCOIN,
            peer_table,
            headers_tx,
            blocks_tx,
            banned,
        );
        let inner = match handle.join() {
            Ok(inner) => inner,
            Err(error) => std::panic::resume_unwind(error),
        };

        assert!(
            inner.is_err(),
            "expected connection failure to unlistened port"
        );

        Ok(())
    }
}

#[cfg(test)]
mod sync_wake_tests {
    use super::wake_sync;

    #[test]
    fn sync_wake_is_bounded_and_nonblocking() {
        let (wake_tx, wake_rx) = crossbeam_channel::bounded(1);

        wake_sync(Some(&wake_tx));
        wake_sync(Some(&wake_tx));

        assert_eq!(wake_rx.try_iter().count(), 1);
    }
}

#[cfg(test)]
static ACCEPT_ERROR_INJECT: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
#[allow(clippy::expect_used)]
mod session_socket_tests {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

    use crate::socket::{HANDSHAKE_TIMEOUT, STREAM_POLL_INTERVAL, configure_peer_stream};

    /// Contract: `docs/contracts/p2p-wire.md` `P2P-04`.
    #[test]
    fn session_sockets_disable_nagle() {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = listener.accept().expect("accept");

        configure_peer_stream(&client).expect("configure client");
        configure_peer_stream(&server).expect("configure server");

        assert!(client.nodelay().expect("client nodelay"));
        assert!(server.nodelay().expect("server nodelay"));
        assert_eq!(
            client.read_timeout().expect("client read timeout"),
            Some(STREAM_POLL_INTERVAL)
        );
        assert_eq!(
            server.write_timeout().expect("server write timeout"),
            Some(HANDSHAKE_TIMEOUT)
        );
    }
}

#[cfg(test)]
static WRITER_SETUP_FAIL: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
#[allow(clippy::expect_used)]
mod resilient_accept_tests {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use bitcoin::p2p::Magic;
    use parking_lot::RwLock;

    use super::{ACCEPT_ERROR_INJECT, ConnectionShared, InboundSyncSinks, serve_connections};

    fn shared_state() -> ConnectionShared {
        let peer_table = Arc::new(crate::PeerTable::new());
        let banned = Arc::new(RwLock::new(Vec::new()));
        ConnectionShared::from_parts(peer_table, banned, None)
    }

    fn sinks() -> InboundSyncSinks {
        let (headers_tx, _headers_rx) = crossbeam_channel::unbounded();
        let (blocks_tx, _blocks_rx) = crossbeam_channel::unbounded();
        InboundSyncSinks::new(headers_tx, blocks_tx, None)
    }

    /// A transient accept error must not kill the listener thread — the loop
    /// logs, backs off, and continues until shutdown.
    #[test]
    fn serve_connections_survives_transient_accept_error() {
        // Grab an ephemeral port, then release it so serve_connections can bind.
        let probe =
            TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind probe");
        let addr = probe.local_addr().expect("local_addr");
        drop(probe);

        let shutdown = Arc::new(AtomicBool::new(false));
        let shared = shared_state();
        let sinks = sinks();

        // Inject one transient accept error.
        ACCEPT_ERROR_INJECT.store(true, Ordering::Relaxed);

        let thread_shutdown = Arc::clone(&shutdown);
        let thread_shared = shared;
        let handle = std::thread::spawn(move || {
            serve_connections(
                addr,
                &thread_shutdown,
                Magic::BITCOIN,
                &thread_shared,
                &sinks,
            )
        });

        // Give the loop time to process the injected error and continue.
        std::thread::sleep(Duration::from_millis(300));

        // The listener must still be alive — connect a real client to prove it.
        let _client = TcpStream::connect(addr).expect("listener should still accept");

        // Shut down cleanly.
        shutdown.store(true, Ordering::Relaxed);
        let result = handle.join().expect("listener thread panicked");
        assert!(
            result.is_ok(),
            "serve_connections must return Ok after shutdown, got {result:?}"
        );
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod writer_setup_cleanup_tests {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::Ordering;

    use bitcoin::p2p::Magic;
    use parking_lot::RwLock;

    use super::{ConnectionShared, InboundSyncSinks, WRITER_SETUP_FAIL, run_connected_session};
    use crate::peer::Peer;

    fn peer_info(addr: SocketAddr, conn_time: u64) -> crate::PeerInfo {
        crate::PeerInfo {
            addr,
            version: 70_016,
            wtxid_relay: false,
            compact_block_relay: false,
            services: 0,
            user_agent: String::from("/test/"),
            start_height: 0,
            best_known_height: 0,
            conn_time,
            inbound: false,
            addr_bind: addr,
            time_offset: 0,
            counters: Arc::new(crate::PeerCounters::default()),
        }
    }

    fn sinks() -> InboundSyncSinks {
        let (headers_tx, _headers_rx) = crossbeam_channel::unbounded();
        let (blocks_tx, _blocks_rx) = crossbeam_channel::unbounded();
        InboundSyncSinks::new(headers_tx, blocks_tx, None)
    }

    /// When the writer-thread setup fails (`try_clone` or `spawn`), the lease
    #[test]
    fn writer_setup_failure_cleans_up_lease() {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind");
        let addr = listener.local_addr().expect("local_addr");

        let client = TcpStream::connect(addr).expect("connect");
        let (server_stream, peer_addr) = listener.accept().expect("accept");
        drop(server_stream);

        let peer_table = Arc::new(crate::PeerTable::new());
        let banned = Arc::new(RwLock::new(Vec::new()));
        let shared = ConnectionShared::from_parts(peer_table, banned, None);

        let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(outbound_tx);
        let lease_probe = lease.clone();
        shared.peer_table.register(peer_addr, lease.clone());

        // Lease must be registered before the failure.
        assert!(
            shared.peer_table.is_connected(peer_addr),
            "lease must be registered before writer setup"
        );

        // Inject writer setup failure.
        WRITER_SETUP_FAIL.store(true, Ordering::Relaxed);

        let counters = std::sync::Arc::new(crate::PeerCounters::default());
        let stream = crate::CountingStream::new(client, counters);
        let mut peer = Peer::new(stream, Magic::BITCOIN);
        let info = peer_info(peer_addr, 0);
        let result = run_connected_session(
            &mut peer,
            peer_addr,
            Magic::BITCOIN,
            &shared,
            &sinks(),
            lease,
            outbound_rx,
            info,
        );

        assert!(result.is_err(), "writer setup failure must return Err");
        assert!(
            shared.peer_table.is_empty(),
            "peer_table must be cleaned up after writer setup failure"
        );
        assert!(
            lease_probe.is_cancelled(),
            "writer setup failure must cancel the registered lease"
        );
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod writer_shutdown_tests {
    use std::cell::Cell;
    use std::io;
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use std::time::Duration;

    use bitcoin::p2p::Magic;
    use parking_lot::RwLock;

    use super::{
        ConnectionShared, InboundSyncSinks, collect_write_burst, run_connected_session,
        run_message_loop, run_writer_loop, spawn_connection_writer,
    };
    use crate::connection::OutboundBudget;
    use crate::peer::{Peer, PeerState};

    const FAILSAFE: Duration = Duration::from_secs(5);

    // CONTRACT: docs/policies/p2p-compatibility.md#5-message-surface (a
    // handshake failure on a live lease surfaces its protocol error; only an
    // externally revoked lease is muted as a shutdown).
    #[test]
    fn inbound_handshake_failure_on_live_lease_returns_err() {
        let peer_table = Arc::new(crate::PeerTable::new());
        let banned = Arc::new(parking_lot::RwLock::new(Vec::new()));
        let shared = ConnectionShared::from_parts(peer_table, banned, None);
        let (headers_tx, _headers_rx) = crossbeam_channel::unbounded();
        let sinks = InboundSyncSinks::new(headers_tx, crossbeam_channel::unbounded().0, None);
        let (mut client, server, peer_addr) = loopback_pair();

        // A validly framed message with a foreign magic fails the handshake
        // while the lease is fully live: nothing external revoked it. The
        // revocation mask (remove_current cancels) must not swallow this.
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33]);
        frame.extend_from_slice(b"version\0\0\0\0\0");
        frame.extend_from_slice(&0_u32.to_le_bytes());
        frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        io::Write::write_all(&mut client, &frame).expect("frame write");
        drop(client);

        let result =
            crate::listener::run_handshake(server, peer_addr, Magic::BITCOIN, &shared, &sinks);
        let Err(error) = result else {
            panic!("handshake failure on a live lease must not be masked as revoked");
        };
        assert!(
            error.to_string().contains("magic"),
            "unexpected handshake error: {error}"
        );
    }

    fn loopback_pair() -> (TcpStream, TcpStream, SocketAddr) {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, peer_addr) = listener.accept().expect("accept");
        (client, server, peer_addr)
    }

    fn ping_len() -> usize {
        crate::wire::wire_len(&crate::Message::Ping(9)).expect("ping encodes")
    }

    fn peer_info(addr: SocketAddr, start_height: i32) -> crate::PeerInfo {
        crate::PeerInfo {
            addr,
            version: 70_016,
            wtxid_relay: false,
            compact_block_relay: false,
            services: 1,
            user_agent: String::from("/test/"),
            start_height,
            conn_time: 0,
            best_known_height: start_height,
            inbound: false,
            addr_bind: addr,
            time_offset: 0,
            counters: std::sync::Arc::new(crate::PeerCounters::default()),
        }
    }

    #[test]
    fn sinks_stamp_exact_connection_source() -> Result<(), Box<dyn std::error::Error>> {
        let (headers_tx, headers_rx) = crossbeam_channel::unbounded();
        let (blocks_tx, blocks_rx) = crossbeam_channel::unbounded();
        let sinks = InboundSyncSinks::new(headers_tx, blocks_tx, None);
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 18_443));
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(tx);
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
        let block_bytes = bitcoin::consensus::encode::serialize(&genesis);
        let block = bitcoin_rs_primitives::Block::consensus_decode(&block_bytes)
            .map_err(|_| std::io::Error::other("genesis block must decode"))?;
        let serialized = bytes::Bytes::from(block_bytes);
        let source = lease.source(addr);

        sinks.send_headers(source, Vec::new(), true, false);
        sinks.send_block(source, block, serialized.clone());

        assert_eq!(headers_rx.try_recv()?.source, Some(source));
        let received = blocks_rx.try_recv()?;
        assert_eq!(received.source, Some(source));
        assert_eq!(received.serialized, serialized);
        Ok(())
    }

    #[test]
    fn send_block_forwards_the_blocks_header() -> Result<(), Box<dyn std::error::Error>> {
        // Every inbound body carries its own header; `send_block` must also
        // emit it through the headers sink so body-only announcements
        // (`inv` getdata, compact reconstruction, pushes) reach admission.
        let (headers_tx, headers_rx) = crossbeam_channel::unbounded();
        let (blocks_tx, _blocks_rx) = crossbeam_channel::unbounded();
        let sinks = InboundSyncSinks::new(headers_tx, blocks_tx, None);
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 18_449));
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(tx);
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
        let block_bytes = bitcoin::consensus::encode::serialize(&genesis);
        let block = bitcoin_rs_primitives::Block::consensus_decode(&block_bytes)
            .map_err(|_| std::io::Error::other("genesis block must decode"))?;
        let header = block.header;
        let source = lease.source(addr);

        sinks.send_block(source, block, bytes::Bytes::from(block_bytes));

        let forwarded = headers_rx.try_recv()?;
        assert_eq!(forwarded.source, Some(source));
        assert_eq!(forwarded.headers, vec![header]);
        assert!(
            !forwarded.wire_response,
            "a body-carried header is not a getheaders response"
        );
        Ok(())
    }

    #[test]
    fn send_block_unblocks_when_session_is_cancelled() -> Result<(), Box<dyn std::error::Error>> {
        let (headers_tx, _headers_rx) = crossbeam_channel::unbounded();
        let (blocks_tx, blocks_rx) = crossbeam_channel::bounded(1);
        let session_cancel = Arc::new(AtomicBool::new(false));
        let sinks = InboundSyncSinks::new(headers_tx, blocks_tx, None)
            .with_session_cancel(Arc::clone(&session_cancel));
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 18_448));
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(tx);
        let genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest);
        let first_bytes = bitcoin::consensus::encode::serialize(&genesis);
        let first = bitcoin_rs_primitives::Block::consensus_decode(&first_bytes)
            .map_err(|_| std::io::Error::other("genesis block must decode"))?;
        let second_bytes = first_bytes.clone();
        let second = bitcoin_rs_primitives::Block::consensus_decode(&second_bytes)
            .map_err(|_| std::io::Error::other("genesis block must decode"))?;
        let source = lease.source(addr);
        sinks.send_block(source, first, bytes::Bytes::from(first_bytes));

        let blocked = std::thread::spawn(move || {
            sinks.send_block(source, second, bytes::Bytes::from(second_bytes));
        });
        let started = std::time::Instant::now();
        while !blocked.is_finished() && started.elapsed() < Duration::from_millis(250) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !blocked.is_finished(),
            "full inbound block channel must block until cancel"
        );
        session_cancel.store(true, Ordering::Release);
        blocked
            .join()
            .map_err(|_| std::io::Error::other("send_block thread panicked"))?;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "cancelled send_block must not wait on the full queue"
        );
        drop(blocks_rx);
        Ok(())
    }

    #[test]
    fn message_loop_exits_before_read_when_cancelled() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 18_444));
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(tx);
        lease.cancel();
        let mut peer = Peer::new(
            ScriptedStream {
                script: io::Cursor::new(Vec::new()),
            },
            Magic::BITCOIN,
        );
        peer.state = PeerState::Ready;

        let sinks = InboundSyncSinks::new(
            crossbeam_channel::unbounded().0,
            crossbeam_channel::unbounded().0,
            None,
        );
        let peer_table = crate::PeerTable::new();
        assert!(
            run_message_loop(
                &mut peer,
                addr,
                &lease,
                &peer_table,
                &sinks,
                None,
                None,
                None,
                None,
                None,
            )
            .is_ok()
        );
    }

    #[test]
    fn message_loop_exits_after_replacement_during_read() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 18_445));
        let table = crate::PeerTable::new();
        let (old_tx, _old_rx) = crossbeam_channel::unbounded();
        let old = crate::PeerLease::new(old_tx);
        table.register(addr, old.clone());
        let (replacement_tx, _replacement_rx) = crossbeam_channel::unbounded();
        let replacement = crate::PeerLease::new(replacement_tx);
        table.register(addr, replacement.clone());

        let mut wire = Vec::new();
        crate::wire::write_message(
            &mut wire,
            Magic::BITCOIN,
            &crate::Message::Headers(Vec::new()),
        )
        .expect("headers encodes");
        let (headers_tx, headers_rx) = crossbeam_channel::unbounded();
        let sinks = InboundSyncSinks::new(headers_tx, crossbeam_channel::unbounded().0, None);
        let mut peer = Peer::new(
            ScriptedStream {
                script: io::Cursor::new(wire),
            },
            Magic::BITCOIN,
        );
        peer.state = PeerState::Ready;

        assert!(
            run_message_loop(
                &mut peer, addr, &old, &table, &sinks, None, None, None, None, None
            )
            .is_ok()
        );
        assert!(headers_rx.try_recv().is_err());
        assert!(old.is_cancelled());
        assert!(table.is_current(replacement.source(addr)));
    }

    // CONTRACT: docs/policies/p2p-compatibility.md#4-handshake-contract (a
    // known-version sendcmpct raises the published relay preference).
    /// Drives one scripted `sendcmpct` through the message loop on a fresh
    /// table and reports the published relay preference afterwards.
    fn sendcmpct_scenario(send_compact: bool, version: u64, port: u16) -> bool {
        let mut wire = Vec::new();
        crate::wire::write_message(
            &mut wire,
            Magic::BITCOIN,
            &crate::Message::SendCmpct(bitcoin::p2p::message_compact_blocks::SendCmpct {
                send_compact,
                version,
            }),
        )
        .expect("sendcmpct encodes");
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let table = crate::PeerTable::new();
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(tx);
        table.register(addr, lease.clone());
        assert!(table.publish_info(
            addr,
            &lease,
            crate::PeerInfo {
                addr,
                version: 70_016,
                wtxid_relay: false,
                compact_block_relay: false,
                services: 0,
                user_agent: String::from("/test/"),
                start_height: 0,
                best_known_height: 0,
                conn_time: 0,
                inbound: false,
                addr_bind: addr,
                time_offset: 0,
                counters: std::sync::Arc::new(crate::PeerCounters::default()),
            },
        ));
        let mut peer = Peer::new(ScriptedEof(io::Cursor::new(wire)), Magic::BITCOIN);
        peer.state = PeerState::Ready;
        let sinks = InboundSyncSinks::new(
            crossbeam_channel::unbounded().0,
            crossbeam_channel::unbounded().0,
            None,
        );
        // Script end ends the connection; the arm already ran.
        assert!(
            run_message_loop(
                &mut peer, addr, &lease, &table, &sinks, None, None, None, None, None
            )
            .is_err()
        );
        table.compact_relay_of(addr)
    }

    #[test]
    fn sendcmpct_raises_published_compact_relay_preference() {
        // A post-verack sendcmpct announces BIP152 relay, with or without the
        // high-bandwidth push preference: an inbound peer is never selected
        // for push, and fetch eligibility must not depend on it.
        assert!(sendcmpct_scenario(true, 2, 18_448));
        assert!(sendcmpct_scenario(false, 2, 18_449));
        // An unknown BIP152 version is not a relay announcement.
        assert!(!sendcmpct_scenario(false, 7, 18_450));
    }

    /// Serves the scripted bytes, then ends the connection with a clean
    /// EOF so the message loop exits without the idle timeout.
    struct ScriptedEof(io::Cursor<Vec<u8>>);

    impl io::Read for ScriptedEof {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match io::Read::read(&mut self.0, buf)? {
                0 => Err(io::ErrorKind::UnexpectedEof.into()),
                read => Ok(read),
            }
        }
    }

    impl io::Write for ScriptedEof {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct ContinuingStream(Arc<AtomicUsize>);

    impl io::Read for ContinuingStream {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            if self.0.fetch_add(1, Ordering::Relaxed) == 0 {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            }
        }
    }

    impl io::Write for ContinuingStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn message_loop_keeps_current_lease_running() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 18_446));
        let reads = Arc::new(AtomicUsize::new(0));
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(tx);
        let mut peer = Peer::new(ContinuingStream(Arc::clone(&reads)), Magic::BITCOIN);
        peer.state = PeerState::Ready;
        let sinks = InboundSyncSinks::new(
            crossbeam_channel::unbounded().0,
            crossbeam_channel::unbounded().0,
            None,
        );

        let peer_table = crate::PeerTable::new();
        assert!(
            run_message_loop(
                &mut peer,
                addr,
                &lease,
                &peer_table,
                &sinks,
                None,
                None,
                None,
                None,
                None,
            )
            .is_err()
        );
        assert_eq!(reads.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn registration_cancels_replaced_lease() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 18_447));
        let table = crate::PeerTable::new();
        let (old_tx, _old_rx) = crossbeam_channel::unbounded();
        let old = crate::PeerLease::new(old_tx);
        table.register(addr, old.clone());
        let (replacement_tx, _replacement_rx) = crossbeam_channel::unbounded();
        let replacement = crate::PeerLease::new(replacement_tx);

        assert!(table.register(addr, replacement.clone()));
        table.publish_info(addr, &replacement, peer_info(addr, 2));
        assert!(old.is_cancelled());
        assert!(table.is_current(replacement.source(addr)));
        assert_eq!(table.infos(), vec![peer_info(addr, 2)]);
    }

    #[test]
    fn stale_release_preserves_replacement_and_current_release_removes_it() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 18_448));
        let table = crate::PeerTable::new();
        let (stale_tx, _stale_rx) = crossbeam_channel::unbounded();
        let stale = crate::PeerLease::new(stale_tx);
        let (current_tx, _current_rx) = crossbeam_channel::unbounded();
        let current = crate::PeerLease::new(current_tx);
        table.register(addr, current.clone());
        table.publish_info(addr, &current, peer_info(addr, 2));

        assert!(!table.remove_current(addr, &stale));
        assert!(!current.is_cancelled());
        assert!(table.is_current(current.source(addr)));
        assert!(table.remove_current(addr, &current));
        assert!(current.is_cancelled());
        assert!(table.is_empty());
    }

    /// Test-only writer that admits exactly `remaining` bytes, then blocks
    /// on a channel signal instead of an OS socket buffer; the unblock
    /// failure simulates what `stream.shutdown(Both)` does to a real
    /// `write_all` mid-write.
    struct BlockingTestWriter {
        remaining: Cell<usize>,
        unblock: crossbeam_channel::Receiver<()>,
        blocked: crossbeam_channel::Sender<()>,
    }

    impl io::Write for BlockingTestWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let remaining = self.remaining.get();
            if buf.len() <= remaining {
                self.remaining.set(remaining - buf.len());
                Ok(buf.len())
            } else {
                let _ = self.blocked.try_send(());
                let _ = self.unblock.recv();
                Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "test: unblocked",
                ))
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Test-only writer that accepts everything and emits one event after
    /// each `write` returns, so tests synchronize on writes without polling.
    struct EventWriter {
        events: crossbeam_channel::Sender<()>,
    }

    impl io::Write for EventWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let _ = self.events.send(());
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Serves one encoded message, then keeps the reader in the poll path.
    struct ScriptedStream {
        script: io::Cursor<Vec<u8>>,
    }

    impl io::Read for ScriptedStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match io::Read::read(&mut self.script, buf)? {
                0 => Err(io::Error::from(io::ErrorKind::WouldBlock)),
                read => Ok(read),
            }
        }
    }

    impl io::Write for ScriptedStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn cancel_wakes_writer_blocked_on_empty_queue_with_live_senders() {
        let (_client, server, peer_addr) = loopback_pair();
        let writer_stream = crate::CountingStream::new(
            server.try_clone().expect("try_clone"),
            std::sync::Arc::new(crate::PeerCounters::default()),
        );
        let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(outbound_tx);
        let lease_probe = lease.clone();

        let (done_tx, done_rx) = crossbeam_channel::bounded(1);
        let writer = spawn_connection_writer(
            writer_stream,
            Magic::BITCOIN,
            outbound_rx,
            lease.close_signal(),
            lease.budget_handle(),
            peer_addr,
            lease.stats_handle(),
            None,
        )
        .expect("spawn writer");
        let waiter = std::thread::spawn(move || {
            writer.join().expect("writer join");
            let _ = done_tx.send(());
        });

        // The queue is idle and a foreign lease clone keeps every sender
        // alive; only the close signal can wake the writer.
        lease.cancel();
        done_rx
            .recv_timeout(FAILSAFE)
            .expect("close signal must wake an idle writer with live senders");
        waiter.join().expect("waiter join");
        assert!(lease_probe.is_cancelled());
    }

    #[test]
    fn writer_mid_write_exits_on_unblock_deterministically() {
        let frame = ping_len();
        let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new_with_budget(
            outbound_tx,
            false,
            OutboundBudget::with_block_reserve(100, 100 * frame, 0),
        );

        for _ in 0..5 {
            lease
                .send(crate::Message::Ping(9))
                .expect("fresh queue admits a ping");
        }
        assert_eq!(lease.budget_handle().pending(), (5, 5 * frame));

        let (unblock_tx, unblock_rx) = crossbeam_channel::bounded(1);
        let (blocked_tx, blocked_rx) = crossbeam_channel::bounded(1);
        let mut writer = BlockingTestWriter {
            remaining: Cell::new(2 * frame),
            unblock: unblock_rx,
            blocked: blocked_tx,
        };
        let (done_tx, done_rx) = crossbeam_channel::bounded(1);
        let budget = lease.budget_handle();
        let close_rx = lease.close_signal();
        let stats = lease.stats_handle();
        let worker = std::thread::spawn(move || {
            run_writer_loop(
                &outbound_rx,
                close_rx,
                &budget,
                &mut writer,
                Magic::BITCOIN,
                &stats,
                None,
            );
            let _ = done_tx.send(());
        });

        // Five pings are queued as one control burst. Two full frames (64 B)
        // succeed; the third header exceeds the remaining budget and the
        // burst fails as a unit, so nothing is released.
        blocked_rx
            .recv_timeout(FAILSAFE)
            .expect("writer must exhaust its byte budget");
        assert_eq!(
            lease.budget_handle().pending(),
            (5, 5 * frame),
            "a failed burst releases nothing"
        );

        // The close signal alone cannot interrupt a mid-`write_all` writer;
        // the unblock failure simulates the stream shutdown.
        lease.cancel();
        let _ = unblock_tx.send(());
        done_rx
            .recv_timeout(FAILSAFE)
            .expect("unblock must release the blocked writer");
        worker.join().expect("worker join");

        // The write-error path deliberately releases nothing.
        assert_eq!(lease.budget_handle().pending(), (5, 5 * frame));
    }

    #[test]
    fn writer_releases_budget_after_write() {
        let frame = ping_len();
        let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new_with_budget(
            outbound_tx,
            false,
            OutboundBudget::with_block_reserve(100, 100 * frame, 0),
        );
        lease
            .send(crate::Message::Ping(9))
            .expect("fresh queue admits a ping");
        assert_eq!(lease.budget_handle().pending(), (1, frame));

        let (event_tx, event_rx) = crossbeam_channel::unbounded();
        let mut writer = EventWriter { events: event_tx };
        let (done_tx, done_rx) = crossbeam_channel::bounded(1);
        let budget = lease.budget_handle();
        let worker_budget = Arc::clone(&budget);
        let close_rx = lease.close_signal();
        let stats = lease.stats_handle();
        let worker = std::thread::spawn(move || {
            run_writer_loop(
                &outbound_rx,
                close_rx,
                &worker_budget,
                &mut writer,
                Magic::BITCOIN,
                &stats,
                None,
            );
            let _ = done_tx.send(());
        });

        // Drop every sender clone (the lease holds the last one) so the
        // writer exits on Disconnected after processing the queue.
        drop(lease);

        event_rx
            .recv_timeout(FAILSAFE)
            .expect("writer must emit an event after write returns");
        done_rx
            .recv_timeout(FAILSAFE)
            .expect("writer must exit after senders drop");
        worker.join().expect("worker join");

        // Release was processed between the write and the next recv; the
        // released byte count equals the admitted wire length.
        assert_eq!(
            budget.pending(),
            (0, 0),
            "written bytes must be fully released"
        );
    }

    #[test]
    fn writer_exit_shuts_down_the_reader_socket_clone() {
        let (mut client, server, peer_addr) = loopback_pair();
        let reader_stream = server.try_clone().expect("reader clone");
        client.set_nonblocking(true).expect("nonblocking client");
        let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(outbound_tx);
        let writer = spawn_connection_writer(
            crate::CountingStream::new(server, std::sync::Arc::new(crate::PeerCounters::default())),
            Magic::BITCOIN,
            outbound_rx,
            lease.close_signal(),
            lease.budget_handle(),
            peer_addr,
            lease.stats_handle(),
            None,
        )
        .expect("spawn writer");

        lease.cancel();
        writer.join().expect("writer join");

        let mut byte = [0_u8; 1];
        assert_eq!(
            io::Read::read(&mut client, &mut byte).expect("shutdown must produce EOF"),
            0
        );
        drop(reader_stream);
    }

    #[test]
    fn run_connected_session_publishes_peer_relay_preference_and_joins_writer() {
        for peer_requested_wtxid in [false, true] {
            let (client, server, peer_addr) = loopback_pair();
            // The client EOFs immediately, so the session's first read fails.
            drop(client);

            let peer_table = Arc::new(crate::PeerTable::new());
            let banned = Arc::new(RwLock::new(Vec::new()));
            let (published_tx, published_rx) = crossbeam_channel::bounded(1);
            let observed_table = Arc::clone(&peer_table);
            let shared = ConnectionShared::from_parts(peer_table, banned, None).with_peer_ready(
                Arc::new(move |_source| {
                    let requested = observed_table.infos()[0].wtxid_relay;
                    let _ = published_tx.try_send(requested);
                }),
            );

            let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded();
            let lease = crate::PeerLease::new(outbound_tx);
            let lease_probe = lease.clone();
            shared.peer_table.register(peer_addr, lease.clone());

            let info = crate::PeerInfo {
                addr: peer_addr,
                version: 70_016,
                wtxid_relay: false,
                compact_block_relay: false,
                services: 0,
                user_agent: String::from("/test/"),
                start_height: 0,
                best_known_height: 0,
                conn_time: 0,
                inbound: false,
                addr_bind: peer_addr,
                time_offset: 0,
                counters: std::sync::Arc::new(crate::PeerCounters::default()),
            };
            let sinks = InboundSyncSinks::new(
                crossbeam_channel::unbounded().0,
                crossbeam_channel::unbounded().0,
                None,
            );

            let (done_tx, done_rx) = crossbeam_channel::bounded(1);
            let worker = std::thread::spawn(move || {
                let mut peer = Peer::new(
                    crate::CountingStream::new(
                        server,
                        std::sync::Arc::new(crate::PeerCounters::default()),
                    ),
                    Magic::BITCOIN,
                );
                // Receiving wtxidrelay chooses outbound inventory; our own
                // advertisement alone must not switch the remote preference.
                if peer_requested_wtxid {
                    peer.wtxid_relay.mark_peer_supported();
                } else {
                    peer.wtxid_relay.mark_local_advertised();
                }
                let result = run_connected_session(
                    &mut peer,
                    peer_addr,
                    Magic::BITCOIN,
                    &shared,
                    &sinks,
                    lease,
                    outbound_rx,
                    info,
                );
                let _ = done_tx.send(result);
            });

            // The external clone keeps the queue's senders alive for the whole
            // call; only the teardown close signal lets the writer exit, so the
            // session must still return under the failsafe.
            let result = done_rx
                .recv_timeout(FAILSAFE)
                .expect("session must return while an external lease clone is alive");
            worker.join().expect("worker join");
            assert!(result.is_err(), "EOF on read must end the session");
            assert!(lease_probe.is_cancelled());
            assert_eq!(
                published_rx.try_recv().expect("published ready metadata"),
                peer_requested_wtxid
            );
        }
    }

    #[test]
    fn message_loop_disconnects_saturated_peer() {
        let (outbound_tx, _outbound_rx) = crossbeam_channel::unbounded();
        let lease =
            crate::PeerLease::new_with_budget(outbound_tx, false, OutboundBudget::new(0, 0));

        let mut wire = Vec::new();
        crate::wire::write_message(&mut wire, Magic::BITCOIN, &crate::Message::Ping(41))
            .expect("ping encodes");
        let mut peer = Peer::new(
            ScriptedStream {
                script: io::Cursor::new(wire),
            },
            Magic::BITCOIN,
        );
        peer.state = PeerState::Ready;

        let sinks = InboundSyncSinks::new(
            crossbeam_channel::unbounded().0,
            crossbeam_channel::unbounded().0,
            None,
        );
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 18_447));

        // The Pong response cannot be admitted onto the zero budget, so the
        // saturation policy cancels the lease and ends the loop.
        let peer_table = crate::PeerTable::new();
        let result = run_message_loop(
            &mut peer,
            addr,
            &lease,
            &peer_table,
            &sinks,
            None,
            None,
            None,
            None,
            None,
        );
        assert!(result.is_err(), "saturation must end the message loop");
        assert!(lease.is_cancelled());
    }

    #[test]
    fn collect_write_burst_coalesces_control_until_a_bulk_payload() {
        let (tx, rx) = crossbeam_channel::unbounded();
        tx.send(crate::Message::Pong(1)).expect("pong");
        tx.send(crate::Message::Block(
            bitcoin_rs_primitives::Block::default(),
        ))
        .expect("block");
        tx.send(crate::Message::Ping(2))
            .expect("later ping stays queued");

        let (burst, leftover) = collect_write_burst(crate::Message::Ping(0), &rx);
        assert_eq!(
            burst,
            vec![crate::Message::Ping(0), crate::Message::Pong(1)]
        );
        assert!(matches!(leftover, Some(crate::Message::Block(_))));
        assert!(matches!(rx.try_recv(), Ok(crate::Message::Ping(2))));
    }

    #[test]
    fn collect_write_burst_emits_a_bulk_payload_alone() {
        let (tx, rx) = crossbeam_channel::unbounded();
        tx.send(crate::Message::Ping(1)).expect("ping");
        let (burst, leftover) = collect_write_burst(
            crate::Message::Block(bitcoin_rs_primitives::Block::default()),
            &rx,
        );
        assert_eq!(burst.len(), 1);
        assert!(leftover.is_none());
        assert!(matches!(rx.try_recv(), Ok(crate::Message::Ping(1))));
    }
}

#[cfg(test)]
mod ready_notify_tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use parking_lot::RwLock;

    use super::ConnectionShared;

    fn peer_info(addr: SocketAddr, start_height: i32) -> crate::PeerInfo {
        crate::PeerInfo {
            addr,
            version: 70_016,
            wtxid_relay: false,
            compact_block_relay: false,
            services: 1,
            user_agent: String::from("/test/"),
            start_height,
            conn_time: 0,
            best_known_height: start_height,
            inbound: false,
            addr_bind: addr,
            time_offset: 0,
            counters: Arc::new(crate::PeerCounters::default()),
        }
    }

    fn shared_with_notify_counter(notified: &Arc<AtomicUsize>) -> ConnectionShared {
        let peer_table = Arc::new(crate::PeerTable::new());
        let banned = Arc::new(RwLock::new(Vec::new()));
        let notified = Arc::clone(notified);
        ConnectionShared::from_parts(peer_table, banned, None).with_peer_ready(Arc::new(
            move |_| {
                notified.fetch_add(1, Ordering::Relaxed);
            },
        ))
    }

    #[test]
    fn stale_predecessor_does_not_notify_peer_ready() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 18_450));
        let notified = Arc::new(AtomicUsize::new(0));
        let shared = shared_with_notify_counter(&notified);

        let (stale_tx, _stale_rx) = crossbeam_channel::unbounded();
        let stale = crate::PeerLease::new(stale_tx);
        let (current_tx, _current_rx) = crossbeam_channel::unbounded();
        let current = crate::PeerLease::new(current_tx);
        shared.peer_table.register(addr, stale.clone());
        shared.peer_table.register(addr, current.clone());

        assert!(
            !shared.publish_info_and_notify_ready(addr, &stale, peer_info(addr, 1)),
            "replaced predecessor must not publish or notify"
        );
        assert_eq!(notified.load(Ordering::Relaxed), 0);
        assert!(shared.peer_table.infos().is_empty());

        assert!(shared.publish_info_and_notify_ready(addr, &current, peer_info(addr, 2)));
        assert_eq!(notified.load(Ordering::Relaxed), 1);
        assert_eq!(shared.peer_table.infos()[0].start_height, 2);
    }

    #[test]
    fn current_lease_publishes_then_notifies_ready() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 18_451));
        let notified = Arc::new(AtomicUsize::new(0));
        let shared = shared_with_notify_counter(&notified);

        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(tx);
        shared.peer_table.register(addr, lease.clone());

        assert!(shared.publish_info_and_notify_ready(addr, &lease, peer_info(addr, 3)));
        assert_eq!(notified.load(Ordering::Relaxed), 1);
        assert_eq!(shared.peer_table.infos(), vec![peer_info(addr, 3)]);
    }
}
