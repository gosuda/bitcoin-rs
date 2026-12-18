use bitcoin_rs_consensus::primitives::PeerEndpoint;
use std::borrow::Borrow;
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use bitcoin::p2p::Magic;
use bitcoin::p2p::ServiceFlags;
use bitcoin::secp256k1::rand::RngCore as _;
use crossbeam_channel::{Receiver, Sender, TrySendError};
use hashbrown::HashMap;
use parking_lot::{Mutex, RwLock};
use thiserror::Error;

mod pinned;

use crate::listener::ListenerError;

const DEFAULT_OUTBOUND_FULL_RELAY_SLOTS: usize = 8;

const DEFAULT_OUTBOUND_BLOCK_RELAY_SLOTS: usize = 2;

const DEFAULT_OUTBOUND_QUEUE_LIMIT: usize = DEFAULT_OUTBOUND_FULL_RELAY_SLOTS;

const OUTBOUND_TICK: Duration = Duration::from_secs(1);

const INACTIVE_TICK: Duration = Duration::from_millis(100);

const WORKER_TEARDOWN_JOIN_BUDGET: Duration = Duration::from_secs(5);

const EXTRA_PEER_CHECK_INTERVAL: Duration = Duration::from_secs(45);

const JOIN_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::as_conversions,
    reason = "53-bit input is exact and finite delay fits u64; preserve Core multiply-then-add rounding without FMA"
)]
fn feeler_delay(uniform: u64) -> Duration {
    let fraction = (uniform >> 11) as f64 * (1.0 / 9_007_199_254_740_992.0);
    let micros = (-(-fraction).ln_1p() * 120_000_000.0 + 0.5) as u64;
    Duration::from_micros(micros)
}

const DEFAULT_INBOUND_BLOCK_QUEUE_LIMIT: usize = 256;

const INBOUND_HEADER_QUEUE_LIMIT: usize = 64;

const DEFAULT_MAX_PEER_CONNECTIONS: usize = 200;

const MAX_PARKED_DIALS: usize = 64;

#[derive(Clone, Debug)]
pub struct P2pServiceConfig {
    pub listen_addrs: Vec<SocketAddr>,
    pub onion_listener: bool,

    pub magic: Magic,
    pub address_book_path: Option<std::path::PathBuf>,
    pub asmap_path: Option<std::path::PathBuf>,
    pub allow_local_addresses: bool,
    pub dns_seeds_enabled: bool,
    pub dns_seeds: Vec<String>,
    pub dns_port: u16,
    pub fixed_peers: Vec<String>,
    pub noban_subnets: Vec<crate::IpSubnet>,
    pub max_peer_connections: usize,
    pub outbound_full_relay_slots: usize,
    pub local_services: ServiceFlags,
    /// The subversion advertised in the version handshake and reported by
    /// `getnetworkinfo`; defaults to [`bitcoin_rs_consensus::primitives::USER_AGENT`]
    /// and carries the composed `-uacomment` comments when configured.
    pub user_agent: String,
    pub v2_transport: bool,
    pub v2_only: bool,
    pub blocksonly: bool,
    pub relay_offers: crate::RelayOffers,
    pub outbound_block_relay_slots: usize,
    pub outbound_queue_limit: usize,
    pub inbound_block_queue_limit: usize,
    pub overlay: crate::overlay::OverlayConfig,
}

impl Default for P2pServiceConfig {
    fn default() -> Self {
        Self {
            listen_addrs: Vec::new(),
            onion_listener: false,
            magic: Magic::from_bytes([0; 4]),
            address_book_path: None,
            asmap_path: None,
            allow_local_addresses: false,
            dns_seeds_enabled: false,
            dns_seeds: Vec::new(),
            dns_port: 0,
            fixed_peers: Vec::new(),
            noban_subnets: Vec::new(),
            max_peer_connections: DEFAULT_MAX_PEER_CONNECTIONS,
            outbound_full_relay_slots: DEFAULT_OUTBOUND_FULL_RELAY_SLOTS,
            outbound_block_relay_slots: DEFAULT_OUTBOUND_BLOCK_RELAY_SLOTS,
            outbound_queue_limit: DEFAULT_OUTBOUND_QUEUE_LIMIT,
            inbound_block_queue_limit: DEFAULT_INBOUND_BLOCK_QUEUE_LIMIT,
            local_services: ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            user_agent: bitcoin_rs_consensus::primitives::USER_AGENT.to_owned(),
            v2_transport: false,
            v2_only: false,
            blocksonly: false,
            relay_offers: crate::RelayOffers::default(),
            overlay: crate::overlay::OverlayConfig::default(),
        }
    }
}

impl P2pServiceConfig {
    pub fn validate_onion_listener(
        overlay: &crate::overlay::OverlayConfig,
        listen_addrs: &[SocketAddr],
    ) -> io::Result<()> {
        let [bind] = listen_addrs else {
            return Err(crate::overlay::invalid(
                "an onion listener requires exactly one bind address",
            ));
        };
        if !bind.ip().is_loopback() || bind.port() == 0 {
            return Err(crate::overlay::invalid(
                "an onion listener requires a loopback address and a nonzero port",
            ));
        }
        if overlay.tor_control.is_some() {
            return Err(crate::overlay::invalid(
                "an onion listener cannot be combined with tor-control",
            ));
        }
        if !overlay.onlynet.is_empty() && !overlay.onlynet.contains(&crate::PeerNetwork::Onion) {
            return Err(crate::overlay::invalid(
                "the onion listener is excluded by onlynet",
            ));
        }
        if [overlay.proxy, overlay.onion_proxy, overlay.i2p_sam]
            .into_iter()
            .flatten()
            .any(|route| {
                route.port() == bind.port() && route.ip().to_canonical() == bind.ip().to_canonical()
            })
        {
            return Err(crate::overlay::invalid(
                "the onion listener must not share a proxy or SAM address",
            ));
        }
        Ok(())
    }

    #[must_use]
    fn total_outbound_active_limit(&self) -> usize {
        self.outbound_full_relay_slots
            .saturating_add(self.outbound_block_relay_slots)
    }

    #[must_use]
    pub(crate) fn max_inbound(&self) -> usize {
        self.max_peer_connections
            .saturating_sub(self.outbound_full_relay_slots)
            .saturating_sub(self.outbound_block_relay_slots)
    }

    fn apply_to(&self, shared: &mut crate::listener::ConnectionShared) {
        shared.max_inbound = self.max_inbound();
        shared.local_services = self.local_services;
        shared.user_agent.clone_from(&self.user_agent);
        shared.v2_transport = self.v2_transport;
        shared.v2_only = self.v2_only;
        shared.blocksonly = self.blocksonly;
        shared.relay_offers = self.relay_offers;
        shared.dial_routes = self.overlay.dial_routes();
    }
}

#[derive(Debug, Error)]
pub enum P2pServiceError {
    #[error("v2-only mode requires v2 transport")]
    V2OnlyDisabled,
    #[error("p2p service is already started")]
    AlreadyStarted,
    #[error("p2p service start rollback left a worker running; the service cannot start again")]
    StartRollbackDetached,
    #[error("spawn p2p worker: {0}")]
    Spawn(#[from] io::Error),
    #[error(transparent)]
    Listener(#[from] ListenerError),
    #[error("p2p overlay setup: {0}")]
    Overlay(io::Error),
}

#[derive(Debug, Error)]
pub enum P2pJoinError {
    #[error(transparent)]
    Listener(#[from] ListenerError),
    #[error("p2p listener panicked")]
    ListenerPanic,
    #[error("p2p outbound drain panicked")]
    OutboundPanic,
    #[error("p2p bootstrap worker panicked")]
    BootstrapPanic,
    #[error("timed out joining {worker} within the shutdown deadline")]
    JoinTimeout { worker: &'static str },
}

pub enum JoinOutcome<T> {
    Joined(std::thread::Result<T>),
    TimedOut,
}

pub fn join_with_deadline<T>(
    handle: JoinHandle<T>,
    deadline: Instant,
    worker: &'static str,
) -> JoinOutcome<T> {
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            log::warn!(
                "worker {worker} did not exit within the shutdown deadline; detaching its join handle"
            );
            return JoinOutcome::TimedOut;
        }
        std::thread::sleep(JOIN_POLL_INTERVAL);
    }
    JoinOutcome::Joined(handle.join())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum P2pControlError {
    #[error("destination network disabled")]
    NetworkDisabled,
    #[error("destination is banned")]
    Banned,
    #[error("p2p outbound queue is full")]
    QueueFull,
    #[error("p2p outbound queue is closed")]
    Closed,
    #[error("node already added")]
    AlreadyAdded,
    #[error("v2 transport is disabled")]
    V2Disabled,
    #[error("v2 transport is required")]
    V2Required,
    #[error("connection capacity reached")]
    Capacity,
}

struct Workers {
    shutdown: bitcoin_rs_consensus::latch::LatchWriter,
    overlay_shutdown: Arc<bitcoin_rs_consensus::latch::LatchWriter>,
    session_cancel: Arc<bitcoin_rs_consensus::latch::LatchWriter>,
    listeners: Vec<JoinHandle<Result<(), ListenerError>>>,
    outbound: Option<JoinHandle<()>>,
    bootstrap: Option<JoinHandle<()>>,
    overlay_threads: Vec<JoinHandle<()>>,
    sam_session: Option<Arc<crate::sam::SamSession>>,
}

impl Default for Workers {
    fn default() -> Self {
        Self {
            shutdown: bitcoin_rs_consensus::latch::LatchWriter::new(),
            overlay_shutdown: Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new()),
            session_cancel: Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new()),
            listeners: Vec::new(),
            outbound: None,
            bootstrap: None,
            overlay_threads: Vec::new(),
            sam_session: None,
        }
    }
}

impl Workers {
    fn new(
        shutdown: bitcoin_rs_consensus::latch::LatchWriter,
        overlay_shutdown: Arc<bitcoin_rs_consensus::latch::LatchWriter>,
        session_cancel: Arc<bitcoin_rs_consensus::latch::LatchWriter>,
    ) -> Self {
        Self {
            shutdown,
            overlay_shutdown,
            session_cancel,
            listeners: Vec::new(),
            outbound: None,
            bootstrap: None,
            overlay_threads: Vec::new(),
            sam_session: None,
        }
    }

    fn cancel(&self, peer_table: &crate::PeerTable, addresses: &Mutex<Vec<crate::PeerEndpoint>>) {
        self.session_cancel.trigger();
        self.shutdown.trigger();
        self.overlay_shutdown.trigger();
        peer_table.cancel_all();
        if let Some(session) = &self.sam_session {
            session.close();
        }
        addresses.lock().clear();
    }

    fn join_all(&mut self, deadline: Instant) -> bool {
        let mut joined = true;
        for handle in self.overlay_threads.drain(..) {
            joined &= matches!(
                join_with_deadline(handle, deadline, "p2p overlay worker"),
                JoinOutcome::Joined(_)
            );
        }
        for handle in self.listeners.drain(..) {
            joined &= matches!(
                join_with_deadline(handle, deadline, "p2p listener"),
                JoinOutcome::Joined(_)
            );
        }
        if let Some(handle) = self.outbound.take() {
            joined &= matches!(
                join_with_deadline(handle, deadline, "p2p outbound drain"),
                JoinOutcome::Joined(_)
            );
        }
        if let Some(handle) = self.bootstrap.take() {
            joined &= matches!(
                join_with_deadline(handle, deadline, "p2p bootstrap worker"),
                JoinOutcome::Joined(_)
            );
        }
        joined
    }

    fn teardown(
        &mut self,
        peer_table: &crate::PeerTable,
        addresses: &Mutex<Vec<crate::PeerEndpoint>>,
        deadline: Instant,
    ) -> bool {
        self.cancel(peer_table, addresses);
        self.join_all(deadline)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboundDial {
    pub addr: PeerEndpoint,
    pub manual: bool,
    pub v2_transport: Option<bool>,
    pub kind: Option<crate::peer_info::AddConnectionKind>,
    purpose: DialPurpose,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DialPurpose {
    Regular,
    OneTry,
    Feeler,
    Anchor,
}

impl OutboundDial {
    #[must_use]
    pub const fn auto(addr: PeerEndpoint) -> Self {
        Self {
            addr,
            manual: false,
            v2_transport: None,
            kind: None,
            purpose: DialPurpose::Regular,
        }
    }

    #[must_use]
    pub const fn pinned(addr: PeerEndpoint) -> Self {
        Self {
            addr,
            manual: true,
            v2_transport: None,
            kind: None,
            purpose: DialPurpose::Regular,
        }
    }
}

struct QueuedDial {
    dial: OutboundDial,
    slot: Option<crate::peer_table::OutboundDialSlot>,
}

impl From<OutboundDial> for QueuedDial {
    fn from(dial: OutboundDial) -> Self {
        Self { dial, slot: None }
    }
}

#[derive(Clone, Copy)]
enum ActiveOutbound {
    Pinned,
    OneTry,
    Automatic(crate::PeerRole),
    Probe,
    Explicit(crate::AddConnectionKind),
}

impl ActiveOutbound {
    fn steady_role(self) -> Option<crate::PeerRole> {
        match self {
            Self::Automatic(role) => Some(role),
            Self::Explicit(
                kind @ (crate::AddConnectionKind::OutboundFullRelay
                | crate::AddConnectionKind::BlockRelayOnly),
            ) => Some(kind.role()),
            Self::Pinned | Self::OneTry | Self::Probe | Self::Explicit(_) => None,
        }
    }

    fn owns_address_claim(self) -> bool {
        matches!(self, Self::Automatic(_) | Self::Probe)
    }
}

#[derive(Clone, Debug)]
pub struct BannedReader {
    inner: Arc<RwLock<Vec<crate::BannedSubnet>>>,
    discouraged: Arc<Mutex<crate::discouragement::DiscouragedPeers>>,
    protected: Arc<[crate::IpSubnet]>,
    routing: Arc<crate::overlay::OverlayConfig>,
}

impl BannedReader {
    #[must_use]
    pub fn new(inner: Arc<RwLock<Vec<crate::BannedSubnet>>>) -> Self {
        Self::with_protection(inner, Vec::new())
    }

    fn with_protection(
        inner: Arc<RwLock<Vec<crate::BannedSubnet>>>,
        protected: Vec<crate::IpSubnet>,
    ) -> Self {
        Self {
            inner,
            discouraged: Arc::new(Mutex::new(
                crate::discouragement::DiscouragedPeers::default(),
            )),
            protected: protected.into(),
            routing: Arc::new(crate::overlay::OverlayConfig::default()),
        }
    }

    #[must_use]
    pub fn automatic_snapshot(
        &self,
        now: SystemTime,
    ) -> crate::discouragement::AutomaticPeerPolicy {
        let banned = self.inner.read().clone();
        let discouraged = self.discouraged.lock().snapshot(Instant::now());
        crate::discouragement::AutomaticPeerPolicy {
            banned,
            discouraged,
            protected: Arc::clone(&self.protected),
            now,
            routing: Arc::clone(&self.routing),
        }
    }

    #[must_use]
    pub fn is_noban(&self, ip: impl Into<crate::PeerAddress>) -> bool {
        ip.into()
            .ip()
            .is_some_and(|ip| self.protected.iter().any(|subnet| subnet.contains(ip)))
    }

    #[must_use]
    pub fn is_discouraged(&self, ip: impl Into<crate::PeerAddress>) -> bool {
        {
            let ip = ip.into();
            !self.is_noban(ip) && self.discouraged.lock().contains(ip, Instant::now())
        }
    }

    pub(crate) fn discourage(&self, ip: impl Into<crate::PeerAddress>) -> bool {
        self.discouraged.lock().insert(ip, Instant::now())
    }

    pub fn read(&self) -> parking_lot::RwLockReadGuard<'_, Vec<crate::BannedSubnet>> {
        self.inner.read()
    }

    #[must_use]
    pub fn is_banned(&self, ip: impl Into<crate::PeerAddress>, now: SystemTime) -> bool {
        ip.into()
            .ip()
            .is_some_and(|ip| crate::subnet::is_banned(&self.inner.read(), ip, now))
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub fn fixture_empty() -> Self {
        Self::new(Arc::new(RwLock::new(Vec::new())))
    }
}

impl From<Arc<RwLock<Vec<crate::BannedSubnet>>>> for BannedReader {
    fn from(inner: Arc<RwLock<Vec<crate::BannedSubnet>>>) -> Self {
        Self::new(inner)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddedNodeRecord {
    pub endpoint: PeerEndpoint,
    pub name: String,
}

impl Borrow<PeerEndpoint> for AddedNodeRecord {
    fn borrow(&self) -> &PeerEndpoint {
        &self.endpoint
    }
}

#[derive(Clone)]
struct ManualNode {
    name: String,
    dial: OutboundDial,
}

impl Borrow<PeerEndpoint> for ManualNode {
    fn borrow(&self) -> &PeerEndpoint {
        &self.dial.addr
    }
}

impl ManualNode {
    fn shares_identity(&self, addr: PeerEndpoint, name: &str) -> bool {
        self.name == name || self.dial.addr.to_canonical() == addr.to_canonical()
    }
}

pub struct P2pService {
    overlay: Arc<crate::overlay::OverlayTransport>,
    config: P2pServiceConfig,
    shutdown: bitcoin_rs_consensus::latch::LatchReader,
    worker_shutdown: RwLock<Arc<bitcoin_rs_consensus::latch::LatchWriter>>,
    network_active: Arc<AtomicBool>,
    start_rollback_detached: AtomicBool,
    peer_table: Arc<crate::PeerTable>,
    banned: BannedReader,
    address_book: Arc<crate::addrman::AddressBook>,
    added_nodes: Arc<RwLock<Vec<ManualNode>>>,
    fixed_destinations: Arc<RwLock<Vec<PeerEndpoint>>>,
    outbound_tx: Sender<QueuedDial>,
    outbound_rx: Arc<Mutex<Receiver<QueuedDial>>>,
    inbound_headers_tx: Sender<crate::InboundHeaders>,
    inbound_headers_rx: Mutex<Option<Receiver<crate::InboundHeaders>>>,
    inbound_blocks_tx: Sender<crate::InboundBlock>,
    inbound_blocks_rx: Mutex<Option<Receiver<crate::InboundBlock>>>,
    workers: Mutex<Option<Workers>>,
    session_cancel: Mutex<Arc<bitcoin_rs_consensus::latch::LatchWriter>>,
    shared_outbound: Arc<crate::connection::SharedOutboundBudget>,
    overlay_addresses: Arc<Mutex<Vec<crate::PeerEndpoint>>>,
}

impl std::fmt::Debug for P2pService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P2pService")
            .field("config", &self.config)
            .field("network_active", &self.network_active())
            .finish_non_exhaustive()
    }
}

impl P2pService {
    #[must_use]
    pub fn new(
        config: P2pServiceConfig,
        shutdown: bitcoin_rs_consensus::latch::LatchReader,
    ) -> Self {
        let (outbound_tx, outbound_rx) = crossbeam_channel::bounded(config.outbound_queue_limit);
        let (inbound_headers_tx, inbound_headers_rx) =
            crossbeam_channel::bounded(INBOUND_HEADER_QUEUE_LIMIT);
        let (inbound_blocks_tx, inbound_blocks_rx) =
            crossbeam_channel::bounded(config.inbound_block_queue_limit);
        let address_book = crate::addrman::AddressBook::open(
            config.address_book_path.clone(),
            config.magic.to_bytes(),
            config.allow_local_addresses,
            config.asmap_path.as_deref(),
        );
        let overlay = Arc::new(crate::overlay::OverlayTransport::new(Arc::new(
            config.overlay.clone(),
        )));
        let mut banned = BannedReader::with_protection(
            Arc::new(RwLock::new(Vec::new())),
            config.noban_subnets.clone(),
        );
        banned.routing = Arc::clone(&overlay.config);
        Self {
            overlay,
            config,
            address_book,
            shutdown,
            worker_shutdown: RwLock::new(Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new())),
            network_active: Arc::new(AtomicBool::new(true)),
            start_rollback_detached: AtomicBool::new(false),
            peer_table: Arc::new(crate::PeerTable::new()),
            session_cancel: Mutex::new(Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new())),
            banned,
            added_nodes: Arc::new(RwLock::new(Vec::new())),
            fixed_destinations: Arc::new(RwLock::new(Vec::new())),
            outbound_tx,
            outbound_rx: Arc::new(Mutex::new(outbound_rx)),
            inbound_headers_tx,
            inbound_headers_rx: Mutex::new(Some(inbound_headers_rx)),
            inbound_blocks_tx,
            inbound_blocks_rx: Mutex::new(Some(inbound_blocks_rx)),
            workers: Mutex::new(None),
            shared_outbound: Arc::new(crate::connection::SharedOutboundBudget::new()),
            overlay_addresses: Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[must_use]
    pub fn overlay_addresses(&self) -> Vec<crate::PeerEndpoint> {
        self.overlay_addresses.lock().clone()
    }

    pub fn proxy_randomize_credentials(&self) -> bool {
        self.config.overlay.randomize_credentials
    }

    pub fn network_states(&self) -> Vec<crate::OverlayNetworkState> {
        self.overlay.states(&self.peer_table)
    }

    pub fn resolve_peer(&self, endpoint: &str) -> io::Result<Vec<PeerEndpoint>> {
        self.overlay
            .resolve(endpoint, &|| self.shutdown.is_triggered())
    }

    pub fn set_outbound_ledger(&self, ledger: Arc<dyn crate::connection::OutboundLedger>) {
        self.shared_outbound.set_ledger(ledger);
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub fn shared_outbound_budget(&self) -> Arc<crate::connection::SharedOutboundBudget> {
        Arc::clone(&self.shared_outbound)
    }

    pub fn start(
        &self,
        chain_query: Option<&Arc<dyn crate::ChainQuery + 'static>>,
        sync_wake_tx: Option<&Sender<()>>,
        peer_ready: &Arc<dyn Fn(crate::PeerSource) + Send + Sync>,
        extras: crate::listener::ListenerExtras,
    ) -> Result<(), P2pServiceError> {
        let mut shutdown = self
            .worker_shutdown
            .try_write()
            .ok_or(P2pServiceError::AlreadyStarted)?;
        let mut slot = self.workers.lock();
        if self.start_rollback_detached.load(Ordering::Acquire) {
            return Err(P2pServiceError::StartRollbackDetached);
        }
        if slot.is_some() {
            return Err(P2pServiceError::AlreadyStarted);
        }
        if self.config.v2_only && !self.config.v2_transport {
            return Err(P2pServiceError::V2OnlyDisabled);
        }

        let overlay_shutdown = Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new());
        let session_cancel = Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new());
        *self.session_cancel.lock() = Arc::clone(&session_cancel);
        *shutdown = Arc::clone(&overlay_shutdown);

        let mut workers = Workers::new(
            bitcoin_rs_consensus::latch::LatchWriter::new(),
            overlay_shutdown,
            session_cancel,
        );

        match self.start_workers(&mut workers, chain_query, sync_wake_tx, peer_ready, extras) {
            Ok(()) => {
                *slot = Some(workers);
                Ok(())
            }
            Err(error) => {
                self.roll_back_failed_start(
                    &mut workers,
                    Instant::now() + WORKER_TEARDOWN_JOIN_BUDGET,
                );
                Err(error)
            }
        }
    }

    fn roll_back_failed_start(&self, workers: &mut Workers, deadline: Instant) -> bool {
        let detached = !workers.teardown(&self.peer_table, &self.overlay_addresses, deadline);
        if detached {
            self.start_rollback_detached.store(true, Ordering::Release);
        }
        detached
    }

    fn start_workers(
        &self,
        workers: &mut Workers,
        chain_query: Option<&Arc<dyn crate::ChainQuery + 'static>>,
        sync_wake_tx: Option<&Sender<()>>,
        peer_ready: &Arc<dyn Fn(crate::PeerSource) + Send + Sync>,
        extras: crate::listener::ListenerExtras,
    ) -> Result<(), P2pServiceError> {
        self.config.overlay.validate()?;
        if self.config.onion_listener {
            P2pServiceConfig::validate_onion_listener(
                &self.config.overlay,
                &self.config.listen_addrs,
            )
            .map_err(P2pServiceError::Overlay)?;
        }
        let mut bound_listeners = Vec::with_capacity(self.config.listen_addrs.len());
        for addr in &self.config.listen_addrs {
            if !self.config.onion_listener
                && !self
                    .config
                    .overlay
                    .allows(PeerEndpoint::from(*addr).address().network())
            {
                continue;
            }
            let listener = crate::listener::bind_listener(*addr)?;
            tracing::info!(addr = %addr, "p2p listener bound");
            bound_listeners.push((*addr, listener));
        }

        let mut shared = crate::listener::ConnectionShared::new(
            Arc::clone(&self.peer_table),
            self.banned_reader(),
            Arc::new(crate::NetworkActivity::from_shared(Arc::clone(
                &self.network_active,
            ))),
            workers.session_cancel.reader(),
            Some(Arc::clone(peer_ready)),
            self.config.magic,
            self.inbound_headers_tx.clone(),
            self.inbound_blocks_tx.clone(),
            chain_query.cloned(),
            sync_wake_tx.cloned(),
            extras,
        );
        self.config.apply_to(&mut shared);
        shared.overlay = Arc::clone(&self.overlay);
        shared.address_book = Some(Arc::clone(&self.address_book));
        self.address_book.set_addrv2_gossip(
            self.config.overlay.tor_configured(),
            self.config.overlay.i2p_configured(),
        );
        shared = shared.with_shared_outbound(&self.shared_outbound);

        let overlay_shutdown = workers.overlay_shutdown.reader();
        workers
            .listeners
            .extend(self.overlay.start(&shared, &overlay_shutdown)?);
        for (listener_addr, listener) in bound_listeners {
            let shutdown = workers.shutdown.reader();
            let mut shared = shared.clone();
            shared.onion_listener = self.config.onion_listener;
            let handle = thread::Builder::new()
                .name(format!("bitcoin-rs-p2p-{listener_addr}"))
                .spawn(move || crate::listener::serve(listener, shutdown, shared))?;
            workers.listeners.push(handle);
        }

        let routes = crate::RouteTable::from_routes(&shared.dial_routes);
        let dial_allowance = shared.block_sync.clone();
        let outbound = self.spawn_outbound_worker(shared, &workers.shutdown.reader())?;
        workers.outbound = Some(outbound);

        let bootstrap = self.spawn_bootstrap_worker(
            dial_allowance,
            chain_query.cloned(),
            &workers.shutdown.reader(),
            routes,
        )?;
        workers.bootstrap = bootstrap;

        Ok(())
    }

    fn spawn_outbound_worker(
        &self,
        shared: crate::listener::ConnectionShared,
        shutdown: &bitcoin_rs_consensus::latch::LatchReader,
    ) -> Result<JoinHandle<()>, io::Error> {
        let address_book = Arc::clone(&self.address_book);
        let manual_nodes = Arc::clone(&self.added_nodes);
        let fixed_destinations = Arc::clone(&self.fixed_destinations);
        let outbound_rx = Arc::clone(&self.outbound_rx);
        let peer_table = Arc::clone(&self.peer_table);
        let shutdown = shutdown.clone();
        let process_shutdown = self.shutdown.clone();
        let full_relay_slots = self.config.outbound_full_relay_slots;
        let block_relay_slots = self.config.outbound_block_relay_slots;
        let active_limit = self.config.total_outbound_active_limit();
        let max_peer_connections = self.config.max_peer_connections;
        let allow_feelers = self.config.fixed_peers.is_empty() && active_limit > 0;
        thread::Builder::new()
            .name("bitcoin-rs-p2p-outbound-drain".to_owned())
            .spawn(move || {
                let mut active: HashMap<PeerEndpoint, ActiveOutbound> = HashMap::new();
                let mut parked: VecDeque<QueuedDial> = VecDeque::new();
                let mut handles = Vec::new();
                let mut pinned = pinned::PinnedPeers::default();
                let mut next_extra_peer_check = Instant::now() + EXTRA_PEER_CHECK_INTERVAL;
                let mut next_feeler = Instant::now()
                    + feeler_delay(bitcoin::secp256k1::rand::thread_rng().next_u64());
                while !shutdown.is_triggered()
                    && !shared.session_cancel.is_triggered()
                    && !process_shutdown.is_triggered()
                {
                    let now = Instant::now();
                    for endpoint in
                        reap_finished_outbound_connections(&mut active, &mut handles, &address_book)
                    {
                        pinned.finished(endpoint, now);
                    }
                    if now >= next_extra_peer_check {
                        next_extra_peer_check = now + EXTRA_PEER_CHECK_INTERVAL;
                        retire_extra_full_relay_connection(
                            &peer_table,
                            shared.block_sync.as_deref(),
                            full_relay_slots,
                            now,
                        );
                    }
                    if !shared.activity.is_active() {
                        crossbeam_channel::select! {
                            recv(shutdown.closed()) -> _ => break,
                            recv(shared.session_cancel.closed()) -> _ => break,
                            recv(process_shutdown.closed()) -> _ => break,
                            recv(crossbeam_channel::after(INACTIVE_TICK)) -> _ => {}
                        }
                        continue;
                    }
                    let extra_dial = shared
                        .block_sync
                        .as_ref()
                        .is_some_and(|sync| sync.allow_extra_full_relay_dial());
                    let waits_for_slot =
                        |dial: &OutboundDial, active: &HashMap<PeerEndpoint, ActiveOutbound>| {
                            if dial.manual {
                                let addr = crate::addrman::canonical(dial.addr);
                                return active.contains_key(&addr)
                                    && peer_table.lease(addr).is_none();
                            }
                            !dial_has_capacity(
                                dial,
                                active,
                                active_limit,
                                block_relay_slots,
                                extra_dial,
                            )
                        };
                    let dispatch = |queued: QueuedDial,
                                    active: &mut HashMap<PeerEndpoint, ActiveOutbound>,
                                    handles: &mut Vec<_>| {
                        let dial = queued.dial;
                        let manual = manual_nodes.read();
                        if dial.purpose == DialPurpose::OneTry {
                            let addr = crate::addrman::canonical(dial.addr);
                            let pin = manual
                                .iter()
                                .find(|node| crate::addrman::canonical(node.dial.addr) == addr)
                                .map(|node| node.dial.v2_transport.unwrap_or(shared.v2_transport))
                                .or_else(|| {
                                    is_manual_endpoint(&fixed_destinations.read(), addr)
                                        .then_some(shared.v2_transport)
                                });
                            if pin == Some(dial.v2_transport.unwrap_or(shared.v2_transport)) {
                                return;
                            }
                        }
                        if !dial.manual
                            && dial.kind.is_none()
                            && is_manual_endpoint(&manual, dial.addr)
                        {
                            defer_rejected_dial(&dial, &address_book, active);
                            return;
                        }
                        spawn_outbound_dial(
                            queued,
                            &shared,
                            active,
                            handles,
                            full_relay_slots,
                            block_relay_slots,
                            extra_dial,
                            max_peer_connections,
                        );
                    };
                    for _ in 0..parked.len() {
                        let Some(queued) = parked.pop_front() else {
                            break;
                        };
                        if waits_for_slot(&queued.dial, &active) {
                            parked.push_back(queued);
                            continue;
                        }
                        dispatch(queued, &mut active, &mut handles);
                    }
                    if allow_feelers && now >= next_feeler {
                        next_feeler =
                            now + feeler_delay(bitcoin::secp256k1::rand::thread_rng().next_u64());
                        let manual = manual_nodes.read();
                        spawn_feeler(
                            &shared,
                            &address_book,
                            &manual,
                            &mut active,
                            &mut handles,
                            max_peer_connections,
                        );
                    }
                    {
                        let manual = manual_nodes.read();
                        let fixed = fixed_destinations.read();
                        for dial in pinned.due(&manual, &fixed, &active, &peer_table, now) {
                            spawn_outbound_dial(
                                dial.into(),
                                &shared,
                                &mut active,
                                &mut handles,
                                full_relay_slots,
                                block_relay_slots,
                                extra_dial,
                                max_peer_connections,
                            );
                            if !active.contains_key(&dial.addr) {
                                pinned.finished(dial.addr, now);
                            }
                        }
                    }
                    let next_dial = {
                        let receiver = outbound_rx.lock();
                        let receiver = &*receiver;
                        crossbeam_channel::select! {
                            recv(receiver) -> res => res.ok(),
                            recv(crossbeam_channel::after(OUTBOUND_TICK)) -> _ => {
                                continue;
                            }
                            recv(shutdown.closed()) -> _ => break,
                            recv(shared.session_cancel.closed()) -> _ => break,
                            recv(process_shutdown.closed()) -> _ => break,
                        }
                    };
                    let Some(queued) = next_dial else {
                        break;
                    };
                    if queued.dial.manual && queued.dial.purpose != DialPurpose::OneTry {
                        continue;
                    }
                    if waits_for_slot(&queued.dial, &active) {
                        let addr = queued.dial.addr;
                        if !park_dial(&mut parked, queued, &address_book, &active) {
                            log::warn!(
                                "p2p outbound request shed: parked dial queue full for peer {addr}"
                            );
                        }
                        continue;
                    }
                    dispatch(queued, &mut active, &mut handles);
                }
                finish_outbound_epoch(parked, &active, handles, &address_book);
            })
    }

    fn spawn_bootstrap_worker(
        &self,
        block_sync: Option<Arc<dyn crate::listener::BlockSyncObserver>>,
        chain_query: Option<Arc<dyn crate::ChainQuery>>,
        shutdown: &bitcoin_rs_consensus::latch::LatchReader,
        routes: crate::RouteTable,
    ) -> Result<Option<JoinHandle<()>>, io::Error> {
        if !self.config.fixed_peers.is_empty() {
            let shutdown = shutdown.clone();
            let network_active = Arc::clone(&self.network_active);
            let destinations = Arc::clone(&self.fixed_destinations);
            let endpoints = self.config.fixed_peers.clone();
            let overlay = Arc::clone(&self.overlay);
            return thread::Builder::new()
                .name("bitcoin-rs-fixed-peer-bootstrap".to_owned())
                .spawn(move || {
                    run_fixed_peer_resolution(
                        shutdown,
                        network_active,
                        destinations,
                        endpoints,
                        overlay,
                    );
                })
                .map(Some);
        }
        let shutdown = shutdown.clone();
        let network_active = Arc::clone(&self.network_active);
        let peer_table = Arc::clone(&self.peer_table);
        let outbound_tx = self.outbound_tx.clone();
        let port = self.config.dns_port;
        let seeds = if self.config.dns_seeds_enabled && self.config.overlay.local_dns_allowed() {
            self.config.dns_seeds.clone()
        } else {
            Vec::new()
        };
        let target = self.config.total_outbound_active_limit();
        let maintenance = AddressMaintenance {
            shutdown,
            network_active,
            peer_table,
            outbound_tx,
            port,
            seeds,
            target,
            block_slots: self.config.outbound_block_relay_slots,
            block_sync,
            chain_query,
            address_book: Arc::clone(&self.address_book),
            banned: self.banned_reader(),
            manual_nodes: Arc::clone(&self.added_nodes),
            routes,
        };
        thread::Builder::new()
            .name("bitcoin-rs-address-maintenance".to_owned())
            .spawn(move || run_address_maintenance(&maintenance))
            .map(Some)
    }

    fn drain_outbound_queue(&self) {
        let receiver = self.outbound_rx.lock();
        let active = HashMap::new();
        for queued in receiver.try_iter().take(receiver.len()) {
            defer_rejected_dial(&queued.dial, &self.address_book, &active);
        }
    }

    pub fn shutdown(&self) {
        let shutdown = self.worker_shutdown.read();
        let demonstrated = anchor_peers(&self.peer_table, &self.address_book);
        let workers = self.workers.lock();
        if let Some(workers) = workers.as_ref() {
            workers.cancel(&self.peer_table, &self.overlay_addresses);
        }
        shutdown.trigger();
        self.session_cancel.lock().trigger();
        self.drain_outbound_queue();
        drop(workers);
        self.overlay_addresses.lock().clear();
        if !demonstrated.is_empty() {
            self.address_book
                .remember_anchors(&demonstrated, crate::addrman::now());
        }

        self.peer_table
            .set_network_active(&self.network_active, false);
        self.address_book
            .return_restart_anchors(crate::addrman::now());
        self.address_book.save();
    }

    #[must_use]
    pub fn shutdown_reader(&self) -> &bitcoin_rs_consensus::latch::LatchReader {
        &self.shutdown
    }

    pub fn join_core_workers(&self, deadline: Instant) -> Result<(), P2pJoinError> {
        let _session = self.worker_shutdown.read();
        self.join_core(deadline)
    }

    fn join_core(&self, deadline: Instant) -> Result<(), P2pJoinError> {
        let (listeners, outbound, overlay_threads) = {
            let mut slot = self.workers.lock();
            let Some(workers) = slot.as_mut() else {
                return Ok(());
            };
            let listeners = std::mem::take(&mut workers.listeners);
            let outbound = workers.outbound.take();
            let overlay_threads = std::mem::take(&mut workers.overlay_threads);
            if workers.bootstrap.is_none() {
                *slot = None;
            }
            (listeners, outbound, overlay_threads)
        };
        let mut first_error = None;
        let mut detached = false;
        for handle in overlay_threads {
            match join_with_deadline(handle, deadline, "p2p overlay worker") {
                JoinOutcome::Joined(Ok(())) => {}
                JoinOutcome::Joined(Err(_)) => {
                    tracing::error!("p2p overlay worker panicked");
                }
                JoinOutcome::TimedOut => {
                    detached = true;
                    if first_error.is_none() {
                        first_error = Some(P2pJoinError::JoinTimeout {
                            worker: "p2p overlay worker",
                        });
                    }
                }
            }
        }
        for handle in listeners {
            match join_with_deadline(handle, deadline, "p2p listener") {
                JoinOutcome::Joined(Ok(Ok(()))) => tracing::info!("p2p listener exited cleanly"),
                JoinOutcome::Joined(Ok(Err(error))) => {
                    tracing::warn!(%error, "p2p listener exited with error");
                    if first_error.is_none() {
                        first_error = Some(P2pJoinError::Listener(error));
                    }
                }
                JoinOutcome::Joined(Err(_)) => {
                    tracing::error!("p2p listener panicked");
                    if first_error.is_none() {
                        first_error = Some(P2pJoinError::ListenerPanic);
                    }
                }
                JoinOutcome::TimedOut => {
                    detached = true;
                    if first_error.is_none() {
                        first_error = Some(P2pJoinError::JoinTimeout {
                            worker: "p2p listener",
                        });
                    }
                }
            }
        }
        if let Some(handle) = outbound {
            match join_with_deadline(handle, deadline, "p2p outbound drain") {
                JoinOutcome::Joined(Ok(())) => {}
                JoinOutcome::Joined(Err(_)) => {
                    tracing::error!("p2p outbound drain panicked");
                    if first_error.is_none() {
                        first_error = Some(P2pJoinError::OutboundPanic);
                    }
                }
                JoinOutcome::TimedOut => {
                    detached = true;
                    if first_error.is_none() {
                        first_error = Some(P2pJoinError::JoinTimeout {
                            worker: "p2p outbound drain",
                        });
                    }
                }
            }
        }
        if detached {
            self.start_rollback_detached.store(true, Ordering::Release);
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    pub fn join_bootstrap_worker(&self, deadline: Instant) -> Result<(), P2pJoinError> {
        let _session = self.worker_shutdown.read();
        self.join_bootstrap(deadline)
    }

    fn join_bootstrap(&self, deadline: Instant) -> Result<(), P2pJoinError> {
        let bootstrap = {
            let mut slot = self.workers.lock();
            let Some(workers) = slot.as_mut() else {
                return Ok(());
            };
            let bootstrap = workers.bootstrap.take();
            if workers.listeners.is_empty() && workers.outbound.is_none() {
                *slot = None;
            }
            bootstrap
        };
        if let Some(handle) = bootstrap {
            match join_with_deadline(handle, deadline, "p2p bootstrap worker") {
                JoinOutcome::Joined(result) => {
                    if self.session_cancel.lock().reader().is_triggered() {
                        self.drain_outbound_queue();
                    }
                    if result.is_err() {
                        tracing::error!("p2p bootstrap worker panicked");
                        return Err(P2pJoinError::BootstrapPanic);
                    }
                }
                JoinOutcome::TimedOut => {
                    self.start_rollback_detached.store(true, Ordering::Release);
                    return Err(P2pJoinError::JoinTimeout {
                        worker: "p2p bootstrap worker",
                    });
                }
            }
        }
        self.address_book.save();
        Ok(())
    }

    pub fn join(&self, deadline: Instant) -> Result<(), P2pJoinError> {
        let _session = self.worker_shutdown.read();
        let core = self.join_core(deadline);
        let bootstrap = self.join_bootstrap(deadline);
        core.and(bootstrap)
    }

    #[cfg(feature = "test-seam")]
    #[doc(hidden)]
    pub fn test_install_outbound_worker(&self, handle: JoinHandle<()>) {
        self.workers
            .lock()
            .get_or_insert_with(Workers::default)
            .outbound = Some(handle);
    }

    #[cfg(feature = "test-seam")]
    #[doc(hidden)]
    pub fn test_install_bootstrap_worker(&self, handle: JoinHandle<()>) {
        self.workers
            .lock()
            .get_or_insert_with(Workers::default)
            .bootstrap = Some(handle);
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[doc(hidden)]
    #[must_use]
    pub fn test_workers_started(&self) -> bool {
        self.workers.lock().is_some()
    }

    #[must_use]
    pub fn table(&self) -> Arc<crate::PeerTable> {
        Arc::clone(&self.peer_table)
    }

    #[must_use]
    pub fn overlay_config(&self) -> &crate::overlay::OverlayConfig {
        &self.config.overlay
    }

    #[must_use]
    pub fn local_services(&self) -> bitcoin::p2p::ServiceFlags {
        self.config.local_services
    }

    #[must_use]
    pub fn local_relay(&self) -> bool {
        !self.config.blocksonly
    }

    #[must_use]
    pub fn user_agent(&self) -> &str {
        &self.config.user_agent
    }

    #[must_use]
    pub fn network_active(&self) -> bool {
        self.network_active.load(Ordering::Acquire)
    }

    pub fn set_network_active(&self, active: bool) {
        self.peer_table
            .set_network_active(&self.network_active, active);
    }

    pub fn set_ban(&self, entry: crate::BannedSubnet) {
        let mut banned = self.banned.inner.write();
        banned.retain(|current| current.subnet != entry.subnet);
        banned.push(entry);
    }

    pub fn remove_ban(&self, subnet: crate::IpSubnet) {
        self.banned
            .inner
            .write()
            .retain(|entry| entry.subnet != subnet);
    }

    pub fn clear_banned(&self) {
        self.banned.inner.write().clear();
    }

    #[must_use]
    pub fn banned_reader(&self) -> BannedReader {
        self.banned.clone()
    }

    #[must_use]
    pub fn banned(&self) -> Vec<crate::BannedSubnet> {
        self.banned.read().clone()
    }

    #[must_use]
    pub fn added_nodes(&self) -> Vec<AddedNodeRecord> {
        self.added_nodes
            .read()
            .iter()
            .map(|node| AddedNodeRecord {
                endpoint: node.dial.addr,
                name: node.name.clone(),
            })
            .collect()
    }

    pub fn validate_dial_transport(
        &self,
        v2_transport: Option<bool>,
    ) -> Result<(), P2pControlError> {
        match v2_transport {
            Some(false) if self.config.v2_only => Err(P2pControlError::V2Required),
            Some(true) if !self.config.v2_transport => Err(P2pControlError::V2Disabled),
            _ => Ok(()),
        }
    }

    pub fn add_node(&self, addr: PeerEndpoint, name: &str) -> Result<(), P2pControlError> {
        self.add_node_with_transport(addr, name, None)
    }

    pub fn add_node_with_transport(
        &self,
        addr: PeerEndpoint,
        name: &str,
        v2_transport: Option<bool>,
    ) -> Result<(), P2pControlError> {
        {
            let added = self.added_nodes.read();
            if added.iter().any(|node| node.shares_identity(addr, name)) {
                return Err(P2pControlError::AlreadyAdded);
            }
        }
        let dial = self.manual_dial(addr, v2_transport)?;
        let mut added = self.added_nodes.write();
        if added.iter().any(|node| node.shares_identity(addr, name)) {
            return Err(P2pControlError::AlreadyAdded);
        }
        added.push(ManualNode {
            name: name.to_owned(),
            dial,
        });
        drop(added);
        if self.network_active() {
            let _ = self.outbound_tx.try_send(dial.into());
        }
        Ok(())
    }

    pub fn add_node_onetry(&self, addr: PeerEndpoint, name: &str) -> Result<(), P2pControlError> {
        self.add_node_onetry_with_transport(addr, name, None)
    }

    pub fn add_node_onetry_with_transport(
        &self,
        addr: PeerEndpoint,
        _name: &str,
        v2_transport: Option<bool>,
    ) -> Result<(), P2pControlError> {
        let dial = OutboundDial {
            purpose: DialPurpose::OneTry,
            ..self.manual_dial(addr, v2_transport)?
        };
        let session = self.session_cancel.lock();
        if !self.network_active() {
            return Ok(());
        }
        if self.shutdown.is_triggered() || session.reader().is_triggered() {
            return Err(P2pControlError::Closed);
        }
        self.outbound_tx
            .try_send(dial.into())
            .map_err(|error| match error {
                TrySendError::Full(_) => P2pControlError::QueueFull,
                TrySendError::Disconnected(_) => P2pControlError::Closed,
            })
    }

    pub fn add_connection(
        &self,
        addr: PeerEndpoint,
        kind: crate::peer_info::AddConnectionKind,
        v2_transport: bool,
    ) -> Result<(), P2pControlError> {
        if self.config.magic != Magic::REGTEST {
            return Err(P2pControlError::NetworkDisabled);
        }
        self.manual_dial(addr, Some(v2_transport))?;
        let session = self.session_cancel.lock();
        if self.shutdown.is_triggered() || session.reader().is_triggered() {
            return Err(P2pControlError::Closed);
        }
        if !self.network_active() {
            return Ok(());
        }
        let slot = self
            .peer_table
            .reserve_explicit(
                kind,
                self.config.outbound_full_relay_slots,
                self.config.outbound_block_relay_slots,
            )
            .ok_or(P2pControlError::Capacity)?;
        let dial = OutboundDial {
            addr,
            manual: false,
            v2_transport: Some(v2_transport),
            purpose: if kind == crate::AddConnectionKind::Feeler {
                DialPurpose::Feeler
            } else {
                DialPurpose::Regular
            },
            kind: Some(kind),
        };
        self.outbound_tx
            .try_send(QueuedDial {
                dial,
                slot: Some(slot),
            })
            .map_err(|error| match error {
                TrySendError::Full(_) => P2pControlError::Capacity,
                TrySendError::Disconnected(_) => P2pControlError::Closed,
            })
    }

    fn manual_dial(
        &self,
        addr: PeerEndpoint,
        v2_transport: Option<bool>,
    ) -> Result<OutboundDial, P2pControlError> {
        self.validate_dial_transport(v2_transport)?;
        if !self.overlay.config.allows(addr.address().network()) {
            return Err(P2pControlError::NetworkDisabled);
        }
        if self.banned.is_banned(addr.address(), SystemTime::now()) {
            return Err(P2pControlError::Banned);
        }
        Ok(OutboundDial {
            v2_transport,
            ..OutboundDial::pinned(addr)
        })
    }

    pub fn remove_node(&self, name: &str, addr: Option<PeerEndpoint>) -> bool {
        let mut added = self.added_nodes.write();
        let before = added.len();
        added.retain(|node| {
            node.name != name
                && addr.is_none_or(|addr| node.dial.addr.to_canonical() != addr.to_canonical())
        });
        added.len() != before
    }

    pub fn disconnect(&self, addr: impl Into<crate::PeerRemote>) -> bool {
        self.peer_table.disconnect(addr)
    }

    pub fn disconnect_ready(&self, addr: impl Into<crate::PeerRemote>) -> bool {
        self.peer_table.disconnect_ready(addr)
    }

    pub fn disconnect_ready_node_id(&self, node_id: u64) -> bool {
        self.peer_table.disconnect_ready_node_id(node_id)
    }

    pub fn disconnect_ready_node_id_at(
        &self,
        addr: impl Into<crate::PeerRemote>,
        node_id: u64,
    ) -> bool {
        self.peer_table.disconnect_ready_node_id_at(addr, node_id)
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn test_queue_automatic_dial(
        &self,
        addr: PeerEndpoint,
    ) -> Result<(), crossbeam_channel::SendError<OutboundDial>> {
        self.outbound_tx
            .send(OutboundDial::auto(addr).into())
            .map_err(|error| crossbeam_channel::SendError(error.0.dial))
    }

    pub fn take_inbound_headers_receiver(&self) -> Option<Receiver<crate::InboundHeaders>> {
        self.inbound_headers_rx.lock().take()
    }

    pub fn take_inbound_blocks_receiver(&self) -> Option<Receiver<crate::InboundBlock>> {
        self.inbound_blocks_rx.lock().take()
    }

    #[must_use]
    pub fn inbound_blocks_sender(&self) -> Sender<crate::InboundBlock> {
        self.inbound_blocks_tx.clone()
    }
}

fn defer_rejected_dial(
    dial: &OutboundDial,
    book: &crate::addrman::AddressBook,
    active: &HashMap<PeerEndpoint, ActiveOutbound>,
) {
    if dial.manual
        || dial.kind.is_some()
        || active.iter().any(|(addr, running)| {
            running.owns_address_claim()
                && crate::addrman::canonical(*addr) == crate::addrman::canonical(dial.addr)
        })
    {
        return;
    }
    if dial.purpose == DialPurpose::Anchor {
        book.defer_anchor(dial.addr);
    } else if dial.purpose == DialPurpose::Feeler {
        book.reject_queued_feeler(dial.addr);
    } else {
        book.reject_queued(dial.addr);
    }
}

fn finish_outbound_epoch(
    parked: VecDeque<QueuedDial>,
    active: &HashMap<PeerEndpoint, ActiveOutbound>,
    handles: Vec<(PeerEndpoint, JoinHandle<Result<(), crate::PeerError>>)>,
    book: &crate::addrman::AddressBook,
) {
    for queued in parked {
        defer_rejected_dial(&queued.dial, book, active);
    }
    for (addr, handle) in handles {
        let _ = handle.join();
        if active
            .get(&addr)
            .is_some_and(|dial| dial.owns_address_claim())
        {
            book.unqueue(addr);
        }
    }
    book.return_restart_anchors(crate::addrman::now());
}

fn reap_finished_outbound_connections(
    active: &mut HashMap<PeerEndpoint, ActiveOutbound>,
    handles: &mut Vec<(PeerEndpoint, JoinHandle<Result<(), crate::PeerError>>)>,
    book: &crate::addrman::AddressBook,
) -> Vec<PeerEndpoint> {
    let mut finished = Vec::new();
    let mut index = 0;
    while index < handles.len() {
        if !handles[index].1.is_finished() {
            index += 1;
            continue;
        }
        let (addr, handle) = handles.swap_remove(index);
        if let Some(dial) = active.remove(&addr) {
            if matches!(dial, ActiveOutbound::Pinned) {
                finished.push(addr);
            } else if dial.owns_address_claim() {
                book.unqueue(addr);
            }
        }
        match handle.join() {
            Ok(Ok(())) => tracing::debug!(addr = %addr, "p2p outbound connection exited cleanly"),
            Ok(Err(error)) => {
                tracing::warn!(addr = %addr, %error, "p2p outbound connection exited with error");
            }
            Err(_) => tracing::warn!(addr = %addr, "p2p outbound connection panicked"),
        }
    }
    finished
}

fn spawn_feeler(
    shared: &crate::listener::ConnectionShared,
    book: &crate::addrman::AddressBook,
    manual: &[ManualNode],
    active: &mut HashMap<PeerEndpoint, ActiveOutbound>,
    handles: &mut Vec<(PeerEndpoint, JoinHandle<Result<(), crate::PeerError>>)>,
    max_peer_connections: usize,
) {
    if active.values().any(|entry| {
        matches!(
            entry,
            ActiveOutbound::Probe | ActiveOutbound::Explicit(crate::AddConnectionKind::Feeler)
        )
    }) || !shared.activity.is_active()
        || shared.session_cancel.is_triggered()
    {
        return;
    }
    let connected: Vec<_> = shared
        .peer_table
        .sessions()
        .into_iter()
        .filter(|session| !session.lease.is_cancelled())
        .filter_map(|session| session.addr.endpoint())
        .collect();
    let mut addresses: Vec<_> = active.keys().copied().collect();
    addresses.extend_from_slice(&connected);
    let policy = shared.banned.automatic_snapshot(SystemTime::now());
    let routes = crate::RouteTable::from_routes(&shared.dial_routes);
    let Some(addr) = book.feeler(&addresses, &connected, crate::addrman::now(), |addr| {
        !is_manual_endpoint(manual, addr)
            && policy.allows(addr.address())
            && routes.denial(&addr).is_none()
    }) else {
        return;
    };
    if !book.queued_feeler(addr) {
        return;
    }
    spawn_outbound_dial(
        OutboundDial {
            purpose: DialPurpose::Feeler,
            ..OutboundDial::auto(addr)
        }
        .into(),
        shared,
        active,
        handles,
        0,
        0,
        false,
        max_peer_connections,
    );
}

fn is_manual_endpoint(manual: &[impl Borrow<PeerEndpoint>], addr: PeerEndpoint) -> bool {
    let addr = crate::addrman::canonical(addr);
    manual
        .iter()
        .any(|pin| crate::addrman::canonical(*pin.borrow()) == addr)
}

fn wait_for_shutdown(shutdown: &bitcoin_rs_consensus::latch::LatchReader, delay: Duration) -> bool {
    if shutdown.is_triggered() {
        return true;
    }
    crossbeam_channel::select! {
        recv(shutdown.closed()) -> _ => true,
        recv(crossbeam_channel::after(delay)) -> _ => false,
    }
}

#[cfg(test)]
fn bootstrap_fixed_peer_endpoints<R, I>(
    network_active: &AtomicBool,
    peer_table: &crate::PeerTable,
    outbound_tx: &Sender<OutboundDial>,
    endpoints: &[String],
    mut resolve: R,
) where
    R: FnMut(&str) -> io::Result<I>,
    I: IntoIterator<Item = SocketAddr>,
{
    'endpoints: for endpoint in endpoints {
        if !network_active.load(Ordering::Acquire) {
            break 'endpoints;
        }
        match crate::endpoint::classify_endpoint(endpoint) {
            crate::endpoint::ClassifiedEndpoint::Valid(parsed) => {
                if peer_table.is_connected(parsed) || !network_active.load(Ordering::Acquire) {
                    continue;
                }
                if outbound_tx.try_send(OutboundDial::pinned(parsed)).is_err() {
                    break 'endpoints;
                }
            }
            crate::endpoint::ClassifiedEndpoint::InvalidOverlay => {
                tracing::warn!(
                    endpoint,
                    "fixed peer rejected: invalid overlay name must not resolve via DNS"
                );
            }
            crate::endpoint::ClassifiedEndpoint::NonOverlay => {
                let addresses = match resolve(endpoint.as_str()) {
                    Ok(addresses) => addresses,
                    Err(error) => {
                        tracing::warn!(endpoint, %error, "fixed peer resolution failed");
                        continue;
                    }
                };
                for addr in addresses {
                    if peer_table.is_connected(crate::PeerEndpoint::Ip(addr))
                        || !network_active.load(Ordering::Acquire)
                    {
                        continue;
                    }
                    if outbound_tx
                        .try_send(OutboundDial::pinned(crate::PeerEndpoint::Ip(addr)))
                        .is_err()
                    {
                        break 'endpoints;
                    }
                }
            }
        }
    }
}

fn run_fixed_peer_resolution(
    shutdown: bitcoin_rs_consensus::latch::LatchReader,
    network_active: Arc<AtomicBool>,
    destinations: Arc<RwLock<Vec<PeerEndpoint>>>,
    endpoints: Vec<String>,
    overlay: Arc<crate::overlay::OverlayTransport>,
) {
    while !shutdown.is_triggered() {
        if !network_active.load(Ordering::Acquire) {
            if wait_for_shutdown(&shutdown, Duration::from_millis(100)) {
                break;
            }
            continue;
        }
        let mut resolved = Vec::new();
        for endpoint in &endpoints {
            match overlay.resolve(endpoint, &|| {
                shutdown.is_triggered() || !network_active.load(Ordering::Acquire)
            }) {
                Ok(addresses) => resolved.extend(addresses),
                Err(error) => tracing::warn!(endpoint, %error, "fixed peer resolution failed"),
            }
        }
        *destinations.write() = resolved;
        if wait_for_shutdown(&shutdown, Duration::from_secs(2)) {
            break;
        }
    }
}
fn dial_outbound_role(
    dial: &OutboundDial,
    peer_table: &crate::PeerTable,
    pending: &HashMap<PeerEndpoint, ActiveOutbound>,
    full_relay_slots: usize,
    block_relay_slots: usize,
    extra_full_relay: bool,
) -> crate::peer_info::PeerRole {
    if dial.manual {
        return crate::peer_info::PeerRole::FullRelay;
    }
    if let Some(kind) = dial.kind {
        return kind.role();
    }
    if dial.purpose == DialPurpose::Feeler {
        return crate::peer_info::PeerRole::BlockRelayOnly;
    }
    if dial.purpose == DialPurpose::Anchor {
        return crate::PeerRole::BlockRelayOnly;
    }
    next_outbound_role(
        peer_table,
        pending,
        full_relay_slots,
        block_relay_slots,
        extra_full_relay,
    )
}

fn count_address_failure(
    peer_table: &crate::PeerTable,
    maximum: usize,
    book: &crate::addrman::AddressBook,
) -> bool {
    let outbound: Vec<_> = peer_table
        .sessions()
        .into_iter()
        .filter(|session| {
            !session.lease.is_inbound()
                && !session.lease.is_cancelled()
                && !session
                    .addr
                    .endpoint()
                    .is_some_and(|addr| book.is_feeler(addr))
        })
        .filter_map(|session| session.addr.endpoint())
        .collect();
    book.count_failure(&outbound, maximum)
}

fn dial_is_admissible(dial: &OutboundDial, shared: &crate::listener::ConnectionShared) -> bool {
    let services_allowed = dial.manual
        || dial.kind.is_some()
        || dial.purpose == DialPurpose::Feeler
        || shared.address_book.as_ref().is_none_or(|book| {
            let depth =
                crate::listener::approximate_best_block_depth(shared.chain_query.as_deref());
            book.ordinary_services_eligible(dial.addr, depth)
        });
    let allowed = if dial.manual || dial.kind.is_some() {
        !shared
            .banned
            .is_banned(dial.addr.address(), SystemTime::now())
    } else {
        shared
            .banned
            .automatic_snapshot(SystemTime::now())
            .allows(dial.addr.address())
    };
    shared.activity.is_active()
        && !shared.session_cancel.is_triggered()
        && services_allowed
        && allowed
}

fn dial_is_already_active(
    dial: &OutboundDial,
    active: &HashMap<PeerEndpoint, ActiveOutbound>,
    peer_table: &crate::PeerTable,
) -> bool {
    active
        .keys()
        .any(|addr| crate::addrman::canonical(*addr) == dial.addr)
        || peer_table.sessions().iter().any(|session| {
            !session.lease.is_cancelled()
                && session.addr.endpoint().map(crate::addrman::canonical) == Some(dial.addr)
        })
}

fn address_book_allows_dispatch(
    dial: &OutboundDial,
    book: Option<&crate::addrman::AddressBook>,
) -> bool {
    if dial.manual || dial.kind.is_some() {
        return true;
    }
    let Some(book) = book else {
        return dial.purpose != DialPurpose::Anchor;
    };
    match dial.purpose {
        DialPurpose::Regular => book.queued(dial.addr),
        DialPurpose::Feeler | DialPurpose::OneTry => true,
        DialPurpose::Anchor => book.anchor_dispatched(dial.addr),
    }
}

fn spawn_outbound_dial(
    queued: QueuedDial,
    shared: &crate::listener::ConnectionShared,
    active: &mut HashMap<PeerEndpoint, ActiveOutbound>,
    handles: &mut Vec<(PeerEndpoint, JoinHandle<Result<(), crate::PeerError>>)>,
    full_relay_slots: usize,
    block_relay_slots: usize,
    extra_dial: bool,
    max_peer_connections: usize,
) {
    let dial = OutboundDial {
        addr: crate::addrman::canonical(queued.dial.addr),
        ..queued.dial
    };
    if !dial_is_admissible(&dial, shared) {
        if let Some(book) = &shared.address_book {
            defer_rejected_dial(&dial, book, active);
        }
        return;
    }
    let peer_table = shared.peer_table.as_ref();
    if dial_is_already_active(&dial, active, peer_table) {
        if !dial.manual
            && active
                .get(&dial.addr)
                .is_none_or(|running| !running.owns_address_claim())
        {
            if let Some(book) = &shared.address_book {
                defer_rejected_dial(&dial, book, active);
            }
        }
        tracing::debug!(
            addr = %dial.addr,
            "p2p outbound request skipped: already active"
        );
        return;
    }
    let role = dial_outbound_role(
        &dial,
        peer_table,
        active,
        full_relay_slots,
        block_relay_slots,
        extra_dial,
    );
    let (role, slot) = if dial.manual || dial.kind.is_some() {
        (role, queued.slot)
    } else {
        let kind = if dial.purpose == DialPurpose::Feeler {
            crate::AddConnectionKind::Feeler
        } else if role == crate::PeerRole::BlockRelayOnly {
            crate::AddConnectionKind::BlockRelayOnly
        } else {
            crate::AddConnectionKind::OutboundFullRelay
        };
        let Some(slot) = shared.peer_table.reserve_outbound(
            kind,
            Some(dial.addr),
            full_relay_slots.saturating_add(usize::from(extra_dial)),
            block_relay_slots,
        ) else {
            if let Some(book) = &shared.address_book {
                defer_rejected_dial(&dial, book, active);
            }
            return;
        };
        (slot.role(), Some(slot))
    };
    if !address_book_allows_dispatch(&dial, shared.address_book.as_deref()) {
        return;
    }
    let count_failure = !dial.manual
        && dial.kind.is_none()
        && shared
            .address_book
            .as_ref()
            .is_some_and(|book| count_address_failure(peer_table, max_peer_connections, book));
    let mut shared = shared.clone();
    shared.v2_transport = dial.v2_transport.unwrap_or(shared.v2_transport);
    shared.feeler = dial.purpose == DialPurpose::Feeler;
    shared.outbound_slot = slot.map(Arc::new);
    #[cfg(test)]
    if let Some(starts) = peer_table.dial_starts.get() {
        assert!(starts.try_send(dial.addr).is_ok());
    }
    let handle = if dial.manual {
        crate::listener::spawn_pinned_outbound_connection(dial.addr, shared, role)
    } else if let Some(kind) = dial.kind {
        crate::listener::spawn_addconnection_dial(dial.addr, shared, kind)
    } else {
        let accounting = if count_failure {
            crate::listener::FailureAccounting::Count
        } else {
            crate::listener::FailureAccounting::Ignore
        };
        crate::listener::spawn_automatic_dial(dial.addr, shared, role, accounting)
    };
    let origin = if let Some(kind) = dial.kind {
        ActiveOutbound::Explicit(kind)
    } else if dial.purpose == DialPurpose::OneTry {
        ActiveOutbound::OneTry
    } else if dial.manual {
        ActiveOutbound::Pinned
    } else if dial.purpose == DialPurpose::Feeler {
        ActiveOutbound::Probe
    } else {
        ActiveOutbound::Automatic(role)
    };
    active.insert(dial.addr, origin);
    handles.push((dial.addr, handle));
}

fn next_outbound_role(
    peer_table: &crate::PeerTable,
    pending: &HashMap<PeerEndpoint, ActiveOutbound>,
    full_relay_slots: usize,
    block_relay_slots: usize,
    extra_full_relay: bool,
) -> crate::peer_info::PeerRole {
    use crate::peer_info::PeerRole;
    let mut full = 0;
    let mut block = 0;
    let mut count = |role| match role {
        PeerRole::FullRelay => full += 1,
        PeerRole::BlockRelayOnly => block += 1,
    };
    for role in pending.values().filter_map(|entry| entry.steady_role()) {
        count(role);
    }
    for session in peer_table.sessions() {
        let lease = &session.lease;
        if lease.is_inbound()
            || lease.is_cancelled()
            || lease.is_manual()
            || session
                .endpoint
                .is_some_and(|addr| pending.contains_key(&addr))
            || matches!(
                lease.addconnection_kind(),
                Some(crate::AddConnectionKind::AddrFetch | crate::AddConnectionKind::Feeler)
            )
        {
            continue;
        }
        count(lease.role());
    }
    if full >= full_relay_slots.saturating_add(usize::from(extra_full_relay))
        && block < block_relay_slots
    {
        PeerRole::BlockRelayOnly
    } else {
        PeerRole::FullRelay
    }
}

fn retire_extra_full_relay_connection(
    peer_table: &crate::PeerTable,
    sync: Option<&dyn crate::listener::BlockSyncObserver>,
    slots: usize,
    now: Instant,
) {
    let Some(sync) = sync else {
        return;
    };
    if sync.allow_extra_full_relay_dial() {
        return;
    }
    let Some(session) = newest_excess_full_relay(peer_table, slots, now, |source| {
        sync.is_downloading_bodies(source)
    }) else {
        return;
    };
    if session.endpoint.is_some_and(|endpoint| {
        peer_table.disconnect_connection(endpoint, session.lease.connection_id())
    }) {
        tracing::info!(
            peer_addr = ?session.endpoint,
            "p2p retiring the extra full-relay connection: the tip is moving again"
        );
    }
}

fn newest_excess_full_relay(
    peer_table: &crate::PeerTable,
    slots: usize,
    now: Instant,
    is_downloading: impl Fn(crate::PeerSource) -> bool,
) -> Option<crate::peer_table::PeerSession> {
    let sessions: Vec<crate::peer_table::PeerSession> = peer_table
        .sessions()
        .into_iter()
        .filter(|session| {
            !session.lease.is_inbound()
                && !session.lease.is_cancelled()
                && !session.lease.is_manual()
                && session.lease.addconnection_kind() != Some(crate::AddConnectionKind::AddrFetch)
                && session.lease.role() == crate::peer_info::PeerRole::FullRelay
        })
        .collect();
    let excess = sessions.len().saturating_sub(slots);
    if excess == 0 {
        return None;
    }
    sessions
        .iter()
        .rev()
        .take(excess)
        .find(|session| {
            now.saturating_duration_since(session.lease.connected_at())
                >= crate::peer::MINIMUM_CONNECT_TIME
                && !is_downloading(session.lease.source(session.endpoint))
        })
        .cloned()
}

fn dial_has_capacity(
    dial: &OutboundDial,
    active: &HashMap<PeerEndpoint, ActiveOutbound>,
    total: usize,
    blocks: usize,
    extra: bool,
) -> bool {
    if !has_automatic_outbound_capacity(active, total, extra) {
        return false;
    }
    use crate::AddConnectionKind;
    let (role, limit) = match dial.kind {
        Some(AddConnectionKind::OutboundFullRelay) => (
            crate::PeerRole::FullRelay,
            total
                .saturating_sub(blocks)
                .saturating_add(usize::from(extra)),
        ),
        Some(AddConnectionKind::BlockRelayOnly) => (crate::PeerRole::BlockRelayOnly, blocks),
        None if dial.purpose == DialPurpose::Anchor => (crate::PeerRole::BlockRelayOnly, blocks),
        _ => return true,
    };
    active
        .values()
        .filter(|entry| entry.steady_role() == Some(role))
        .count()
        < limit
}

fn has_automatic_outbound_capacity(
    active: &HashMap<PeerEndpoint, ActiveOutbound>,
    active_limit: usize,
    extra_dial: bool,
) -> bool {
    let count = active
        .values()
        .filter(|outbound| {
            matches!(
                outbound,
                ActiveOutbound::Automatic(_) | ActiveOutbound::Explicit(_)
            )
        })
        .count();
    count < active_limit.saturating_add(usize::from(extra_dial))
}

struct AddressMaintenance {
    shutdown: bitcoin_rs_consensus::latch::LatchReader,
    network_active: Arc<AtomicBool>,
    peer_table: Arc<crate::PeerTable>,
    outbound_tx: Sender<QueuedDial>,
    port: u16,
    seeds: Vec<String>,
    target: usize,
    block_slots: usize,
    block_sync: Option<Arc<dyn crate::listener::BlockSyncObserver>>,
    chain_query: Option<Arc<dyn crate::ChainQuery>>,
    address_book: Arc<crate::addrman::AddressBook>,
    banned: BannedReader,
    manual_nodes: Arc<RwLock<Vec<ManualNode>>>,
    routes: crate::RouteTable,
}

fn park_dial(
    parked: &mut VecDeque<QueuedDial>,
    queued: QueuedDial,
    book: &crate::addrman::AddressBook,
    active: &HashMap<PeerEndpoint, ActiveOutbound>,
) -> bool {
    let dial = queued.dial;
    if dial.manual {
        let addr = crate::addrman::canonical(dial.addr);
        if parked.iter().any(|queued| {
            queued.dial.manual
                && queued.dial.v2_transport == dial.v2_transport
                && crate::addrman::canonical(queued.dial.addr) == addr
        }) {
            return true;
        }
    }

    if parked.len() >= MAX_PARKED_DIALS {
        defer_rejected_dial(&dial, book, active);
        return false;
    }
    parked.push_back(queued);
    true
}

fn ready_address_count(peer_table: &crate::PeerTable, book: &crate::addrman::AddressBook) -> usize {
    peer_table
        .sessions()
        .into_iter()
        .filter(|session| {
            !session.lease.is_inbound()
                && !session.lease.is_manual()
                && !session.lease.is_cancelled()
                && session.info.is_some()
                && !session
                    .addr
                    .endpoint()
                    .is_some_and(|addr| book.is_feeler(addr))
        })
        .count()
}

fn anchor_peers(table: &crate::PeerTable, book: &crate::addrman::AddressBook) -> Vec<PeerEndpoint> {
    table
        .sessions()
        .into_iter()
        .filter(|session| {
            !session.lease.is_cancelled()
                && !session.lease.is_inbound()
                && !session.lease.is_manual()
                && session.lease.role() == crate::PeerRole::BlockRelayOnly
                && session.info.is_some()
                && !session.demonstrated_tips.is_empty()
                && !session
                    .addr
                    .endpoint()
                    .is_some_and(|addr| book.is_feeler(addr))
        })
        .filter_map(|session| session.addr.endpoint())
        .collect()
}

fn queue_restart_anchors(
    maintenance: &AddressMaintenance,
    anchors: &mut VecDeque<PeerEndpoint>,
    attempting: &mut Option<PeerEndpoint>,
    active: &mut Vec<PeerEndpoint>,
    now: u64,
) -> usize {
    if maintenance.shutdown.is_triggered() || !maintenance.network_active.load(Ordering::Acquire) {
        return 0;
    }
    let sessions = maintenance.peer_table.sessions();
    let ready_blocks: Vec<_> = sessions
        .iter()
        .filter(|session| {
            !session.lease.is_cancelled()
                && !session.lease.is_inbound()
                && !session.lease.is_manual()
                && session.lease.role() == crate::PeerRole::BlockRelayOnly
                && session.info.is_some()
                && !session
                    .addr
                    .endpoint()
                    .is_some_and(|addr| maintenance.address_book.is_feeler(addr))
        })
        .filter_map(|session| session.addr.endpoint())
        .collect();
    if let Some(addr) = *attempting
        && maintenance.address_book.anchor_eligible(addr, &[], now)
    {
        anchors.push_front(addr);
        *attempting = None;
    }
    if let Some(addr) = *attempting
        && maintenance.address_book.is_pending(addr)
        && !maintenance.address_book.is_feeler(addr)
        && !ready_blocks.contains(&addr)
    {
        return anchors.len().min(
            maintenance
                .block_slots
                .saturating_sub(ready_blocks.len() + 1),
        );
    }
    *attempting = None;
    if ready_blocks.len() >= maintenance.block_slots {
        anchors.clear();
        maintenance.address_book.return_restart_anchors(now);
        return 0;
    }
    let depth = crate::listener::approximate_best_block_depth(maintenance.chain_query.as_deref());
    let policy = maintenance.banned.automatic_snapshot(SystemTime::now());
    let manual = maintenance.manual_nodes.read();
    while let Some(addr) = anchors.pop_front() {
        if is_manual_endpoint(&manual, addr)
            || !maintenance.address_book.anchor_eligible(addr, active, now)
            || !maintenance
                .address_book
                .ordinary_services_eligible(addr, depth)
            || !policy.allows(addr.address())
            || maintenance.routes.denial(&addr).is_some()
        {
            maintenance.address_book.return_restart_anchor(addr, now);
            continue;
        }
        if !maintenance.address_book.queue_anchor(addr) {
            continue;
        }
        if maintenance
            .outbound_tx
            .try_send(
                OutboundDial {
                    purpose: DialPurpose::Anchor,
                    ..OutboundDial::auto(addr)
                }
                .into(),
            )
            .is_err()
        {
            maintenance.address_book.defer_anchor(addr);
            anchors.push_front(addr);
            break;
        }
        *attempting = Some(addr);
        active.push(addr);
        break;
    }
    anchors.len().min(
        maintenance
            .block_slots
            .saturating_sub(ready_blocks.len() + usize::from(attempting.is_some())),
    )
}

fn run_address_maintenance(maintenance: &AddressMaintenance) {
    let resolver = crate::peer::SystemDnsResolver::new(maintenance.port);
    let mut next_dns = Instant::now()
        + if maintenance.address_book.len() < 64 {
            Duration::ZERO
        } else {
            Duration::from_secs(60)
        };
    let mut next_save = Instant::now() + Duration::from_mins(15);
    let mut anchors = VecDeque::new();
    let mut anchors_taken = false;
    let mut anchor_attempt = None;
    while !maintenance.shutdown.is_triggered() {
        let tick_time = SystemTime::now();
        let now = tick_time
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        let ready_count = ready_address_count(&maintenance.peer_table, &maintenance.address_book);
        if maintenance.network_active.load(Ordering::Acquire) {
            if !anchors_taken && maintenance.block_slots > 0 {
                anchors = maintenance.address_book.take_restart_anchors(now).into();
                anchors_taken = true;
            }
            if maintenance.shutdown.is_triggered()
                || !maintenance.network_active.load(Ordering::Acquire)
            {
                continue;
            }
            let connected: Vec<_> = maintenance
                .peer_table
                .sessions()
                .into_iter()
                .filter(|session| !session.lease.is_cancelled())
                .filter_map(|session| session.addr.endpoint())
                .collect();
            let policy = maintenance.banned.automatic_snapshot(tick_time);
            {
                let manual = maintenance.manual_nodes.read();
                if maintenance.shutdown.is_triggered()
                    || !maintenance.network_active.load(Ordering::Acquire)
                {
                    continue;
                }
                maintenance
                    .address_book
                    .resolve_collisions(&connected, now, |addr| {
                        !is_manual_endpoint(&manual, addr) && policy.allows(addr.address())
                    });
            }
            if dns_recovery_due(
                maintenance.address_book.len(),
                ready_count,
                maintenance.target,
                Instant::now(),
                &mut next_dns,
            ) {
                for seed in &maintenance.seeds {
                    match resolver.resolve(seed) {
                        Ok(addresses) => maintenance.address_book.learn_dns(seed, &addresses, now),
                        Err(error) => tracing::warn!(seed, %error, "DNS bootstrap unavailable"),
                    }
                }
            }
            let mut active: Vec<_> = maintenance
                .peer_table
                .sessions()
                .into_iter()
                .filter(|session| {
                    !session.lease.is_cancelled()
                        && !session.lease.is_inbound()
                        && !session
                            .addr
                            .endpoint()
                            .is_some_and(|addr| maintenance.address_book.is_feeler(addr))
                })
                .filter_map(|session| session.addr.endpoint())
                .collect();
            let reserved = queue_restart_anchors(
                maintenance,
                &mut anchors,
                &mut anchor_attempt,
                &mut active,
                now,
            );
            queue_address_candidates(maintenance, now, tick_time, reserved);
        }
        let demonstrated = anchor_peers(&maintenance.peer_table, &maintenance.address_book);
        if !demonstrated.is_empty() {
            maintenance
                .address_book
                .remember_anchors(&demonstrated, now);
        }
        save_address_book_if_due(&maintenance.address_book, Instant::now(), &mut next_save);
        if wait_for_shutdown(&maintenance.shutdown, Duration::from_secs(1)) {
            break;
        }
    }
    maintenance
        .address_book
        .return_restart_anchors(crate::addrman::now());
    maintenance.address_book.save();
}

fn dns_recovery_due(
    book_len: usize,
    ready: usize,
    target: usize,
    tick: Instant,
    next: &mut Instant,
) -> bool {
    if tick < *next || (book_len >= 64 && ready >= target) {
        return false;
    }
    *next = tick + Duration::from_secs(60);
    true
}

fn save_address_book_if_due(book: &crate::addrman::AddressBook, tick: Instant, next: &mut Instant) {
    if tick >= *next {
        *next = tick + Duration::from_mins(15);
        book.save();
    }
}

fn queue_address_candidates(
    maintenance: &AddressMaintenance,
    now: u64,
    tick_time: SystemTime,
    reserved_anchors: usize,
) {
    let extra = usize::from(
        maintenance
            .block_sync
            .as_ref()
            .is_some_and(|sync| sync.allow_extra_full_relay_dial()),
    );
    let sessions = maintenance.peer_table.sessions();
    let mut active: Vec<_> = sessions
        .iter()
        .filter(|session| !session.lease.is_cancelled())
        .filter_map(|session| session.addr.endpoint())
        .collect();
    let grouped: Vec<_> = sessions
        .iter()
        .filter(|session| {
            !session.lease.is_cancelled()
                && !session.lease.is_inbound()
                && !session
                    .addr
                    .endpoint()
                    .is_some_and(|addr| maintenance.address_book.is_feeler(addr))
        })
        .filter_map(|session| session.addr.endpoint())
        .collect();
    let automatic: Vec<_> = sessions
        .iter()
        .filter(|session| {
            !session.lease.is_cancelled()
                && !session.lease.is_inbound()
                && !session.lease.is_manual()
                && !session
                    .addr
                    .endpoint()
                    .is_some_and(|addr| maintenance.address_book.is_feeler(addr))
        })
        .filter_map(|session| session.addr.endpoint())
        .collect();
    let occupied = automatic.len() + maintenance.address_book.pending_count_excluding(&automatic);
    let needed = (maintenance.target + extra).saturating_sub(occupied + reserved_anchors);
    let policy = maintenance.banned.automatic_snapshot(tick_time);
    let depth = crate::listener::approximate_best_block_depth(maintenance.chain_query.as_deref());
    let manual = maintenance.manual_nodes.read();
    for _ in 0..needed {
        if maintenance.shutdown.is_triggered()
            || !maintenance.network_active.load(Ordering::Acquire)
        {
            break;
        }
        let Some(addr) = maintenance
            .address_book
            .select(&active, &grouped, now, depth, |addr| {
                !is_manual_endpoint(&manual, addr)
                    && policy.allows(addr.address())
                    && maintenance.routes.denial(&addr).is_none()
            })
        else {
            break;
        };
        if !maintenance.address_book.queued(addr) {
            continue;
        }
        if maintenance
            .outbound_tx
            .try_send(OutboundDial::auto(addr).into())
            .is_err()
        {
            maintenance.address_book.reject_queued(addr);
            break;
        }
        active.push(addr);
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::PeerSource;
    use bitcoin_rs_consensus::primitives::PeerEndpoint;
    use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _};
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};

    #[test]
    fn feeler_poisson_delay_matches_actual_core_uniform_vectors() {
        let data: sonic_rs::Value = sonic_rs::from_str(include_str!(
            "../../../testdata/wire/data/core-poisson-v31.1.json"
        ))
        .expect("actual Core sampling fixture");
        for row in data["rows"].as_array().expect("rows") {
            assert_eq!(
                feeler_delay(row["uniform"].as_u64().expect("uniform")).as_micros(),
                u128::from(row["delay_us"].as_u64().expect("microseconds")),
                "{row}"
            );
        }
    }

    fn idle_ready() -> Arc<dyn Fn(PeerSource) + Send + Sync> {
        Arc::new(|_source: PeerSource| {})
    }

    #[test]
    fn relay_feature_switches_default_off_and_reach_connections_independently() {
        let (headers, _) = crossbeam_channel::bounded(1);
        let (blocks, _) = crossbeam_channel::bounded(1);
        let mut shared = crate::listener::ConnectionShared::new(
            Arc::new(crate::PeerTable::new()),
            BannedReader::fixture_empty(),
            Arc::new(crate::NetworkActivity::from_shared(Arc::new(
                AtomicBool::new(true),
            ))),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            None,
            Magic::REGTEST,
            headers,
            blocks,
            None,
            None,
            crate::listener::ListenerExtras::default(),
        );
        P2pServiceConfig::default().apply_to(&mut shared);
        assert_eq!(shared.relay_offers, crate::RelayOffers::default());

        for offers in [
            crate::RelayOffers {
                package_relay: true,
                ..crate::RelayOffers::default()
            },
            crate::RelayOffers {
                stale_tip_relay: true,
                ..crate::RelayOffers::default()
            },
            crate::RelayOffers {
                stale_tip_relay: true,
                stale_tip_prefers_blocks: true,
                ..crate::RelayOffers::default()
            },
            crate::RelayOffers::default(),
        ] {
            P2pServiceConfig {
                relay_offers: offers,
                ..P2pServiceConfig::default()
            }
            .apply_to(&mut shared);
            assert_eq!(shared.relay_offers, offers);
        }
    }

    #[test]
    fn static_onion_listener_requires_one_dedicated_loopback_socket() {
        let bind = SocketAddr::from(([127, 0, 0, 1], 8334));
        let mut overlay = crate::overlay::OverlayConfig::default();
        P2pServiceConfig::validate_onion_listener(&overlay, &[bind])
            .expect("a static hidden service needs no outbound proxy");
        for addresses in [
            vec![],
            vec![bind, SocketAddr::from(([127, 0, 0, 1], 8335))],
            vec![SocketAddr::from(([0, 0, 0, 0], 8334))],
            vec![SocketAddr::from(([127, 0, 0, 1], 0))],
        ] {
            assert!(P2pServiceConfig::validate_onion_listener(&overlay, &addresses).is_err());
        }
        overlay.onlynet = vec![crate::PeerNetwork::Ipv4];
        assert!(P2pServiceConfig::validate_onion_listener(&overlay, &[bind]).is_err());
        overlay.onlynet = vec![crate::PeerNetwork::Onion];
        overlay.onion_proxy = Some(SocketAddr::from(([127, 0, 0, 1], 9050)));
        P2pServiceConfig::validate_onion_listener(&overlay, &[bind])
            .expect("the loopback transport carries onion peers, not IPv4 peers");
        overlay.tor_control = Some(SocketAddr::from(([127, 0, 0, 1], 9051)));
        assert!(P2pServiceConfig::validate_onion_listener(&overlay, &[bind]).is_err());
        overlay.tor_control = None;
        overlay.onion_proxy = Some(bind);
        assert!(P2pServiceConfig::validate_onion_listener(&overlay, &[bind]).is_err());
    }

    #[test]
    fn static_onion_listener_applies_onion_policy_before_binding_loopback() {
        let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("occupy port");
        let bind = occupied.local_addr().expect("loopback socket");
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("proxy port");
        let route = proxy.local_addr().expect("proxy socket");
        for collision in [false, true] {
            let service = P2pService::new(
                P2pServiceConfig {
                    listen_addrs: vec![bind],
                    onion_listener: true,
                    overlay: crate::overlay::OverlayConfig {
                        proxy: collision.then_some(bind),
                        onion_proxy: Some(route),
                        onlynet: vec![crate::PeerNetwork::Onion],
                        ..crate::overlay::OverlayConfig::default()
                    },
                    ..P2pServiceConfig::default()
                },
                bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            );
            let result = service.start(None, None, &idle_ready(), crate::ListenerExtras::default());
            service.shutdown();
            service
                .join(Instant::now() + Duration::from_secs(10))
                .expect("clean join");
            if collision {
                assert!(matches!(result, Err(P2pServiceError::Overlay(_))));
            } else {
                assert!(matches!(
                    result,
                    Err(P2pServiceError::Listener(ListenerError::Bind { .. }))
                ));
            }
        }
    }

    #[test]
    fn start_fails_when_listener_cannot_bind() {
        let occupied = TcpListener::bind(
            PeerEndpoint::from((Ipv4Addr::LOCALHOST, 0))
                .socket_addr()
                .unwrap_or_else(|| panic!("expected IP fixture")),
        )
        .expect("occupy port");
        let addr = occupied.local_addr().expect("local_addr");
        let service = P2pService::new(
            P2pServiceConfig {
                listen_addrs: vec![addr],
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let error = service
            .start(
                None,
                None,
                &idle_ready(),
                crate::listener::ListenerExtras::default(),
            )
            .expect_err("occupied listen addr must fail start");
        assert!(
            matches!(error, P2pServiceError::Listener(ListenerError::Bind { .. })),
            "start must surface the bind failure, got {error:?}"
        );
        service.shutdown();
        service
            .join(Instant::now() + Duration::from_secs(10))
            .expect("failed start must leave the service joinable");
        drop(occupied);
    }

    #[test]
    fn detached_start_rollback_refuses_a_later_start() {
        let service = P2pService::new(
            P2pServiceConfig::default(),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(1);
        let wedged = std::thread::Builder::new()
            .name("bitcoin-rs-p2p-bootstrap".to_owned())
            .spawn(move || {
                let _ = release_rx.recv();
            })
            .expect("spawn wedged bootstrap worker");
        let mut workers = Workers {
            bootstrap: Some(wedged),
            ..Workers::default()
        };
        assert!(
            service.roll_back_failed_start(&mut workers, Instant::now()),
            "an expired rollback deadline must detach the wedged worker"
        );
        let error = service
            .start(
                None,
                None,
                &idle_ready(),
                crate::listener::ListenerExtras::default(),
            )
            .expect_err("a detached rollback must refuse a later start");
        assert!(
            matches!(error, P2pServiceError::StartRollbackDetached),
            "start must report the detached rollback, got {error:?}"
        );
        let _ = release_tx.send(());
    }

    #[test]
    fn detached_normal_join_refuses_a_later_start() {
        let service = P2pService::new(
            P2pServiceConfig::default(),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(1);
        let wedged = std::thread::Builder::new()
            .name("bitcoin-rs-p2p-outbound-drain".to_owned())
            .spawn(move || {
                let _ = release_rx.recv();
            })
            .expect("spawn wedged outbound worker");
        *service.workers.lock() = Some(Workers {
            outbound: Some(wedged),
            ..Workers::default()
        });
        let error = service
            .join_core_workers(Instant::now())
            .expect_err("an expired join deadline must detach the wedged worker");
        assert!(
            matches!(error, P2pJoinError::JoinTimeout { .. }),
            "join must report the timeout, got {error:?}"
        );
        let error = service
            .start(
                None,
                None,
                &idle_ready(),
                crate::listener::ListenerExtras::default(),
            )
            .expect_err("a detached normal join must refuse a later start");
        assert!(
            matches!(error, P2pServiceError::StartRollbackDetached),
            "start must report the detached join, got {error:?}"
        );
        let _ = release_tx.send(());
    }

    #[test]
    fn independent_services_own_independent_aggregate_budgets() {
        let first = P2pService::new(
            P2pServiceConfig::default(),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let second = P2pService::new(
            P2pServiceConfig::default(),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let a = first.shared_outbound_budget();
        let b = second.shared_outbound_budget();
        assert!(!Arc::ptr_eq(&a, &b), "services must not share an aggregate");
        let (queue, _receiver) = crate::test_support::message_channel();
        let lease = crate::PeerLease::new(queue).with_shared_budget(&a);
        assert!(lease.send(crate::Message::Ping(1)).is_ok());
        assert!(a.pending() > 0, "the send counts against its service");
        assert_eq!(b.pending(), 0, "the other service is unaffected");
    }

    #[test]
    fn start_and_join_succeed_without_listeners() {
        let service = P2pService::new(
            P2pServiceConfig::default(),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        service
            .start(
                None,
                None,
                &idle_ready(),
                crate::listener::ListenerExtras::default(),
            )
            .expect("empty listen set starts");
        service.shutdown();
        service
            .join(Instant::now() + Duration::from_secs(10))
            .expect("clean join");
    }

    #[test]
    fn overlay_workers_are_retained_for_join_and_rollback() {
        let dir = tempfile::tempdir().expect("identity dir");
        let mut config = P2pServiceConfig::default();
        config.overlay.onion_proxy = Some(SocketAddr::from(([127, 0, 0, 1], 19051)));
        config.overlay.tor_control = Some(SocketAddr::from(([127, 0, 0, 1], 19052)));
        config.overlay.identity_dir = dir.path().to_path_buf();
        let service = P2pService::new(
            config,
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        service
            .start(
                None,
                None,
                &idle_ready(),
                crate::listener::ListenerExtras::default(),
            )
            .expect("overlay start succeeds");
        service.shutdown();
        service
            .join(Instant::now() + Duration::from_secs(10))
            .expect("join waits for overlay teardown");
    }

    #[test]
    fn network_activity_transition_cancels_leases_only_when_disabled() {
        let table = crate::PeerTable::new();
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(tx);
        table.register(
            PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333)),
            lease.clone(),
        );
        let flag = AtomicBool::new(true);

        table.set_network_active(&flag, true);
        assert!(flag.load(Ordering::Acquire));
        assert!(!lease.is_cancelled());

        table.set_network_active(&flag, false);
        assert!(!flag.load(Ordering::Acquire));
        assert!(lease.is_cancelled());
    }

    #[test]
    fn manual_connection_does_not_fill_automatic_full_relay_slot() {
        use crate::connection::PeerLease;
        use crate::peer_info::PeerRole;

        let table = crate::PeerTable::new();
        let (manual_tx, _manual_rx) = crossbeam_channel::unbounded();
        table.register(
            PeerEndpoint::from(([127, 0, 0, 1], 1)),
            PeerLease::new_manual(manual_tx, PeerRole::FullRelay),
        );
        let mut pending = HashMap::from([(
            PeerEndpoint::from(([127, 0, 0, 1], 2)),
            ActiveOutbound::Pinned,
        )]);
        let automatic_dial = OutboundDial::auto(PeerEndpoint::from(([127, 0, 0, 1], 3)));

        assert_eq!(
            dial_outbound_role(&automatic_dial, &table, &pending, 1, 1, false),
            PeerRole::FullRelay,
            "manual peers and dials must not fill automatic slots"
        );
        assert!(
            has_automatic_outbound_capacity(&pending, 1, false),
            "a pending manual dial must not use automatic capacity"
        );

        pending.insert(
            PeerEndpoint::from(([127, 0, 0, 1], 4)),
            ActiveOutbound::Automatic(PeerRole::FullRelay),
        );
        assert!(
            !has_automatic_outbound_capacity(&pending, 1, false),
            "a pending automatic dial must use automatic capacity"
        );
    }

    #[test]
    fn next_outbound_role_fills_full_relay_slots_first() {
        use crate::connection::PeerLease;
        let table = crate::PeerTable::new();
        assert!(
            matches!(
                next_outbound_role(&table, &HashMap::new(), 1, 1, false),
                crate::peer_info::PeerRole::FullRelay
            ),
            "an empty table takes the full-relay slot first"
        );

        let (full_tx, _full_rx) = crossbeam_channel::unbounded();
        table.register(
            PeerEndpoint::from(([127, 0, 0, 1], 1)),
            PeerLease::new(full_tx),
        );
        assert!(
            matches!(
                next_outbound_role(&table, &HashMap::new(), 1, 1, false),
                crate::peer_info::PeerRole::BlockRelayOnly
            ),
            "the full-relay slot is held, so the next dial is block-relay"
        );
        assert!(
            matches!(
                next_outbound_role(&table, &HashMap::new(), 1, 1, true),
                crate::peer_info::PeerRole::FullRelay
            ),
            "a stale tip raises the full-relay target by one"
        );

        let (block_tx, _block_rx) = crossbeam_channel::unbounded();
        table.register(
            PeerEndpoint::from(([127, 0, 0, 1], 2)),
            PeerLease::new_block_relay(block_tx),
        );
        assert!(
            matches!(
                next_outbound_role(&table, &HashMap::new(), 1, 1, false),
                crate::peer_info::PeerRole::FullRelay
            ),
            "with both classes full, a requested dial stays full relay"
        );
    }

    // P2P-12
    #[test]
    fn transient_dials_use_total_capacity_without_taking_a_relay_slot() {
        use crate::AddConnectionKind::{AddrFetch, BlockRelayOnly, Feeler, OutboundFullRelay};
        let table = crate::PeerTable::new();
        let first = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        let next = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8334));
        for transient in [AddrFetch, Feeler] {
            let mut active = HashMap::from([(first, ActiveOutbound::Explicit(transient))]);
            assert_eq!(
                next_outbound_role(&table, &active, 1, 1, false),
                crate::PeerRole::FullRelay
            );
            for kind in [OutboundFullRelay, BlockRelayOnly] {
                let dial = OutboundDial {
                    kind: Some(kind),
                    ..OutboundDial::auto(next)
                };
                assert!(dial_has_capacity(&dial, &active, 2, 1, false));
                assert!(!dial_has_capacity(&dial, &active, 1, 0, false));
            }
            active.insert(next, ActiveOutbound::Explicit(OutboundFullRelay));
            assert!(!has_automatic_outbound_capacity(&active, 2, false));
        }
    }

    #[test]
    fn in_flight_dials_hold_their_class() {
        use crate::peer_info::PeerRole;

        let table = crate::PeerTable::new();
        let mut pending: HashMap<PeerEndpoint, ActiveOutbound> = HashMap::new();
        for port in 1..=8_u16 {
            pending.insert(
                PeerEndpoint::from(([127, 0, 0, 1], port)),
                ActiveOutbound::Automatic(PeerRole::FullRelay),
            );
        }
        assert!(
            matches!(
                next_outbound_role(&table, &pending, 8, 2, false),
                PeerRole::BlockRelayOnly
            ),
            "eight unregistered full-relay dials already fill the full-relay slots"
        );
        for port in 9..=10_u16 {
            pending.insert(
                PeerEndpoint::from(([127, 0, 0, 1], port)),
                ActiveOutbound::Automatic(PeerRole::BlockRelayOnly),
            );
        }
        assert!(
            matches!(
                next_outbound_role(&table, &pending, 8, 2, false),
                PeerRole::FullRelay
            ),
            "with both classes dialled full, a requested dial stays full relay"
        );
    }

    #[test]
    fn a_registered_dial_counts_once() {
        use crate::connection::PeerLease;
        use crate::peer_info::PeerRole;

        let table = crate::PeerTable::new();
        let mut pending: HashMap<PeerEndpoint, ActiveOutbound> = HashMap::new();
        for port in 1..=5_u16 {
            let addr = PeerEndpoint::from(([127, 0, 0, 1], port));
            let (tx, _rx) = crossbeam_channel::unbounded();
            table.register(addr, PeerLease::new(tx));
            pending.insert(addr, ActiveOutbound::Automatic(PeerRole::FullRelay));
        }
        assert!(
            matches!(
                next_outbound_role(&table, &pending, 8, 2, false),
                PeerRole::FullRelay
            ),
            "five connected full-relay peers hold five of eight slots, not ten"
        );
    }

    #[test]
    fn newest_excess_full_relay_picks_the_newest_aged_connection() {
        use crate::connection::PeerLease;
        use crate::peer::MINIMUM_CONNECT_TIME;
        use crate::peer_info::PeerRole;

        fn addr(port: u16) -> PeerEndpoint {
            PeerEndpoint::from(([127, 0, 0, 1], port))
        }

        let now = Instant::now();
        let aged = now
            .checked_sub(MINIMUM_CONNECT_TIME)
            .expect("test clock is past the minimum connect time");
        let table = crate::PeerTable::new();
        for port in 1..=2_u16 {
            let (tx, _rx) = crossbeam_channel::unbounded();
            let mut lease = PeerLease::new(tx);
            lease.backdate_for_test(aged);
            table.register(addr(port), lease);
        }
        let (block_tx, _block_rx) = crossbeam_channel::unbounded();
        let mut block_lease = PeerLease::new_block_relay(block_tx);
        block_lease.backdate_for_test(aged);
        table.register(addr(3), block_lease);
        let (inbound_tx, _inbound_rx) = crossbeam_channel::unbounded();
        let mut inbound_lease = PeerLease::new_inbound(inbound_tx);
        inbound_lease.backdate_for_test(aged);
        table.register(addr(4), inbound_lease);

        assert!(
            newest_excess_full_relay(&table, 2, now, |_| false).is_none(),
            "two full-relay connections fill two slots, and neither a              block-relay nor an inbound connection counts as one"
        );

        let (young_tx, _young_rx) = crossbeam_channel::unbounded();
        let young_lease = PeerLease::new(young_tx);
        table.register(addr(5), young_lease);
        let (third_tx, _third_rx) = crossbeam_channel::unbounded();
        let mut third_lease = PeerLease::new(third_tx);
        third_lease.backdate_for_test(aged);
        table.register(addr(6), third_lease);

        let excess = newest_excess_full_relay(&table, 2, now, |_| false)
            .expect("three full-relay peers are one extra");
        assert_eq!(
            excess.addr,
            crate::PeerRemote::Endpoint(addr(6)),
            "the newest aged connection is the one"
        );
        assert_eq!(excess.lease.role(), PeerRole::FullRelay);

        let (pinned_tx, _pinned_rx) = crossbeam_channel::unbounded();
        let mut pinned_lease = PeerLease::new_manual(pinned_tx, PeerRole::FullRelay);
        pinned_lease.backdate_for_test(aged);
        table.register(addr(7), pinned_lease);
        assert_eq!(
            newest_excess_full_relay(&table, 2, now, |_| false)
                .expect("the pinned connection is not a candidate")
                .endpoint
                .expect("identified excess peer"),
            excess.endpoint.expect("identified excess peer"),
            "the newest automatic connection stays the victim while a pinned one is newer"
        );
    }

    #[test]
    fn a_pinned_dial_takes_full_relay_whatever_the_slots_hold() {
        use crate::connection::PeerLease;
        use crate::peer_info::PeerRole;

        let table = crate::PeerTable::new();
        let addr = PeerEndpoint::from(([127, 0, 0, 1], 1));
        let (tx, _rx) = crossbeam_channel::unbounded();
        table.register(addr, PeerLease::new(tx));

        assert!(
            matches!(
                next_outbound_role(&table, &HashMap::new(), 1, 1, false),
                PeerRole::BlockRelayOnly
            ),
            "premise: the automatic chooser answers a full slot with block relay"
        );
        assert!(
            matches!(
                dial_outbound_role(
                    &OutboundDial::pinned(PeerEndpoint::from(([127, 0, 0, 1], 2))),
                    &table,
                    &HashMap::new(),
                    1,
                    1,
                    false,
                ),
                PeerRole::FullRelay
            ),
            "the operator's pin is answered with full relay regardless"
        );
    }

    #[test]
    fn the_excess_victim_comes_from_the_excess_slice_only() {
        use crate::connection::PeerLease;
        use crate::peer::MINIMUM_CONNECT_TIME;

        fn addr(port: u16) -> PeerEndpoint {
            PeerEndpoint::from(([127, 0, 0, 1], port))
        }

        let now = Instant::now();
        let aged = now
            .checked_sub(MINIMUM_CONNECT_TIME)
            .expect("test clock is past the minimum connect time");
        let table = crate::PeerTable::new();

        for port in 1..=2_u16 {
            let (tx, _rx) = crossbeam_channel::unbounded();
            let mut lease = PeerLease::new(tx);
            lease.backdate_for_test(aged);
            table.register(addr(port), lease);
        }
        let (young_tx, _young_rx) = crossbeam_channel::unbounded();
        table.register(addr(3), PeerLease::new(young_tx));

        assert!(
            newest_excess_full_relay(&table, 2, now, |_| false).is_none(),
            "the only excess candidate is too young, so nobody in the slots is retired"
        );

        let (aged_tx, _aged_rx) = crossbeam_channel::unbounded();
        let mut downloading = PeerLease::new(aged_tx);
        downloading.backdate_for_test(aged);
        table.register(addr(4), downloading);
        let source = table
            .lease(addr(4))
            .map(|lease| lease.source(Some(addr(4))))
            .expect("the downloading excess peer is registered");

        assert!(
            newest_excess_full_relay(&table, 2, now, |candidate| candidate == source).is_none(),
            "the downloading excess peer is passed over and nothing else is beyond the slots"
        );
        assert_eq!(
            newest_excess_full_relay(&table, 2, now, |_| false)
                .expect("the aged excess peer is eligible")
                .addr,
            crate::PeerRemote::Endpoint(addr(4)),
            "the same peer is the victim once its download completes"
        );
    }

    #[test]
    fn a_pinned_peer_beyond_a_full_set_creates_no_excess() {
        use crate::connection::PeerLease;
        use crate::peer::MINIMUM_CONNECT_TIME;
        use crate::peer_info::PeerRole;

        fn addr(port: u16) -> PeerEndpoint {
            PeerEndpoint::from(([127, 0, 0, 1], port))
        }

        let now = Instant::now();
        let aged = now
            .checked_sub(MINIMUM_CONNECT_TIME)
            .expect("test clock is past the minimum connect time");
        let table = crate::PeerTable::new();

        for port in 1..=2_u16 {
            let (tx, _rx) = crossbeam_channel::unbounded();
            let mut lease = PeerLease::new(tx);
            lease.backdate_for_test(aged);
            table.register(addr(port), lease);
        }
        let (pinned_tx, _pinned_rx) = crossbeam_channel::unbounded();
        let mut pinned_lease = PeerLease::new_manual(pinned_tx, PeerRole::FullRelay);
        pinned_lease.backdate_for_test(aged);
        table.register(addr(3), pinned_lease);

        assert!(
            newest_excess_full_relay(&table, 2, now, |_| false).is_none(),
            "a full automatic set plus a pinned peer is still no connection over"
        );

        let (extra_tx, _extra_rx) = crossbeam_channel::unbounded();
        let mut extra_lease = PeerLease::new(extra_tx);
        extra_lease.backdate_for_test(aged);
        table.register(addr(4), extra_lease);

        assert_eq!(
            newest_excess_full_relay(&table, 2, now, |_| false)
                .expect("three automatic connections are one extra")
                .addr,
            crate::PeerRemote::Endpoint(addr(4)),
            "a real automatic excess still retires its newest aged peer"
        );
    }

    fn paused_opening<const N: usize>(listener: &TcpListener) -> (std::net::TcpStream, [u8; N]) {
        use std::io::Read as _;

        listener.set_nonblocking(true).expect("nonblocking accept");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).expect("blocking reader");
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .expect("read timeout");
                    let mut opening = [0; N];
                    stream.read_exact(&mut opening).expect("opening bytes");
                    return (stream, opening);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "missing loopback dial");
                    thread::sleep(JOIN_POLL_INTERVAL);
                }
                Err(error) => panic!("accept: {error}"),
            }
        }
    }

    // P2P-12
    #[test]
    fn automatic_full_relay_reserves_its_class_before_registration_until_worker_exit() {
        use crate::AddConnectionKind::{BlockRelayOnly, OutboundFullRelay};

        let proxy = TcpListener::bind("127.0.0.1:0").expect("loopback proxy");
        let service = P2pService::new(
            P2pServiceConfig {
                magic: Magic::REGTEST,
                allow_local_addresses: true,
                outbound_full_relay_slots: 1,
                outbound_block_relay_slots: 1,
                overlay: crate::overlay::OverlayConfig {
                    proxy: Some(proxy.local_addr().expect("proxy address")),
                    randomize_credentials: false,
                    ..crate::overlay::OverlayConfig::default()
                },
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let endpoint = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        let other = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8334));
        let block = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8335));
        service
            .address_book
            .learn_dns("loopback", &[endpoint], crate::addrman::now());
        service.address_book.set_services(endpoint, 9);
        let mut shared = crate::listener::test_shared(
            service.table(),
            service.inbound_headers_tx.clone(),
            service.inbound_blocks_tx.clone(),
        );
        service.config.apply_to(&mut shared);
        shared.overlay = Arc::clone(&service.overlay);
        shared.address_book = Some(Arc::clone(&service.address_book));
        let mut handles = Vec::new();
        spawn_outbound_dial(
            OutboundDial::auto(endpoint).into(),
            &shared,
            &mut HashMap::new(),
            &mut handles,
            1,
            1,
            false,
            DEFAULT_MAX_PEER_CONNECTIONS,
        );
        let (_, worker) = handles.pop().expect("automatic dial worker");
        let (stream, hello) = paused_opening::<3>(&proxy);
        assert_eq!(hello, [5, 1, 0]);
        assert!(service.peer_table.sessions().is_empty());
        assert!(service.address_book.is_pending(endpoint));
        let competing = service.add_connection(other, OutboundFullRelay, false);
        let independent = service.add_connection(block, BlockRelayOnly, false);
        drop(stream);
        assert!(matches!(
            join_with_deadline(worker, Instant::now() + Duration::from_secs(3), "automatic"),
            JoinOutcome::Joined(Ok(Err(_)))
        ));
        assert_eq!(competing, Err(P2pControlError::Capacity));
        independent.expect("block slot stays available");
        service
            .add_connection(other, OutboundFullRelay, false)
            .expect("failed automatic worker released the full-relay slot");
    }

    // P2P-11
    #[test]
    fn removing_a_pin_before_start_discards_its_queued_notification() {
        let removed = TcpListener::bind("127.0.0.1:0").expect("removed listener");
        let fence = TcpListener::bind("127.0.0.1:0").expect("drain fence");
        removed.set_nonblocking(true).expect("nonblocking probe");
        fence.set_nonblocking(true).expect("nonblocking fence");
        let service = P2pService::new(
            P2pServiceConfig {
                magic: Magic::REGTEST,
                outbound_full_relay_slots: 0,
                outbound_block_relay_slots: 0,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let (starts, launched) = crossbeam_channel::bounded(4);
        service
            .peer_table
            .dial_starts
            .set(starts)
            .expect("first observer");
        service
            .add_node(removed.local_addr().expect("removed address").into(), "pin")
            .expect("add pin");
        assert!(service.remove_node("pin", None));
        service
            .add_node_onetry(fence.local_addr().expect("fence address").into(), "fence")
            .expect("queue fence");
        service
            .start(None, None, &idle_ready(), crate::ListenerExtras::default())
            .expect("start drain");
        let deadline = Instant::now() + Duration::from_secs(5);
        let accepted = loop {
            match fence.accept() {
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(JOIN_POLL_INTERVAL);
                }
                result => break result.map(drop),
            }
        };
        service.shutdown();
        service
            .join(Instant::now() + Duration::from_secs(5))
            .expect("join drain");
        accepted.expect("drain reached one-shot fence");
        assert_eq!(
            launched.try_iter().collect::<Vec<_>>(),
            [PeerEndpoint::from(
                fence.local_addr().expect("fence address")
            )]
        );
        assert_eq!(
            removed.accept().expect_err("removed pin was dialed").kind(),
            io::ErrorKind::WouldBlock
        );
    }

    // P2P-12
    #[test]
    fn onetry_is_inert_while_inactive_and_closed_after_shutdown_reactivation() {
        let service = P2pService::new(
            P2pServiceConfig::default(),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let endpoint = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        service.set_network_active(false);
        assert_eq!(service.add_node_onetry(endpoint, "inactive"), Ok(()));
        assert!(service.outbound_rx.lock().is_empty());
        service.shutdown();
        assert_eq!(service.add_node_onetry(endpoint, "stopped"), Ok(()));
        assert!(service.outbound_rx.lock().is_empty());
        service.set_network_active(true);
        assert_eq!(
            service.add_node_onetry(endpoint, "reactivated"),
            Err(P2pControlError::Closed)
        );
        assert!(service.outbound_rx.lock().is_empty());
    }

    // P2P-11
    #[test]
    fn onetry_uses_its_own_transport_during_canonical_pin_backoff() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let endpoint = PeerEndpoint::from(address);
        let mapped = PeerEndpoint::from(SocketAddr::from((
            Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
            address.port(),
        )));
        let service = P2pService::new(
            P2pServiceConfig {
                magic: Magic::REGTEST,
                v2_transport: true,
                outbound_full_relay_slots: 0,
                outbound_block_relay_slots: 0,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let (starts, launched) = crossbeam_channel::bounded(4);
        service
            .peer_table
            .dial_starts
            .set(starts)
            .expect("first observer");
        service.set_network_active(false);
        service
            .add_node_with_transport(endpoint, "pin", Some(false))
            .expect("persistent v1 pin");
        service.set_network_active(true);
        service
            .start(None, None, &idle_ready(), crate::ListenerExtras::default())
            .expect("start drain");
        let (pin, first) = paused_opening::<16>(&listener);
        assert_eq!(&first[4..], b"version\0\0\0\0\0");
        drop(pin);
        let deadline = Instant::now() + Duration::from_secs(3);
        while service.peer_table.lease(endpoint).is_some() {
            assert!(Instant::now() < deadline, "pin did not disconnect");
            thread::sleep(JOIN_POLL_INTERVAL);
        }
        service
            .add_node_onetry_with_transport(mapped, "alias", Some(true))
            .expect("one-shot v2 request");
        let (attempt, second) = paused_opening::<64>(&listener);
        let fence = TcpListener::bind("127.0.0.1:0").expect("drain fence");
        service
            .add_node_onetry_with_transport(endpoint, "duplicate", Some(true))
            .expect("competing request");
        service
            .add_node_onetry_with_transport(
                fence.local_addr().expect("fence address").into(),
                "fence",
                Some(false),
            )
            .expect("queue fence");
        let (_fence, _) = paused_opening::<16>(&fence);
        service.shutdown();
        service
            .join(Instant::now() + Duration::from_secs(5))
            .expect("join drain");
        drop(attempt);
        assert_eq!(
            launched.try_iter().collect::<Vec<_>>(),
            [
                endpoint,
                endpoint,
                PeerEndpoint::from(fence.local_addr().expect("fence address"))
            ]
        );
        assert_ne!(&second[4..16], b"version\0\0\0\0\0");
        assert_eq!(service.added_nodes.read()[0].dial.v2_transport, Some(false));
        assert_eq!(
            listener.accept().expect_err("no parallel dial").kind(),
            io::ErrorKind::WouldBlock
        );
    }

    // P2P-02
    #[test]
    fn bootstrap_join_releases_automatic_claim_enqueued_after_shutdown_drain() {
        let service = P2pService::new(
            P2pServiceConfig {
                allow_local_addresses: true,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let endpoint = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        let book = Arc::clone(&service.address_book);
        book.learn_dns("loopback", &[endpoint], crate::addrman::now());
        let sender = service.outbound_tx.clone();
        let (release, wait) = crossbeam_channel::bounded(1);
        let (sent, received) = crossbeam_channel::bounded(1);
        let bootstrap = thread::spawn(move || {
            wait.recv_timeout(Duration::from_secs(3)).expect("shutdown");
            assert!(book.queued(endpoint));
            sender
                .try_send(OutboundDial::auto(endpoint).into())
                .expect("late maintenance dial");
            sent.try_send(()).expect("signal enqueue");
        });
        *service.workers.lock() = Some(Workers {
            bootstrap: Some(bootstrap),
            ..Workers::default()
        });
        service.shutdown();
        release.try_send(()).expect("release maintenance");
        received
            .recv_timeout(Duration::from_secs(3))
            .expect("maintenance enqueued after drain");
        assert!(service.address_book.is_pending(endpoint));
        service
            .join(Instant::now() + Duration::from_secs(3))
            .expect("join maintenance");
        assert!(service.outbound_rx.lock().is_empty());
        assert!(!service.address_book.is_pending(endpoint));
    }

    // P2P-02
    #[test]
    fn restart_waits_for_the_last_join_and_preserves_the_next_session() {
        for (bootstrap, together) in [(false, false), (true, false), (false, true), (true, true)] {
            let join = if together {
                P2pService::join
            } else if bootstrap {
                P2pService::join_bootstrap_worker
            } else {
                P2pService::join_core_workers
            };
            let service = P2pService::new(
                P2pServiceConfig {
                    dns_seeds_enabled: false,
                    outbound_full_relay_slots: 0,
                    outbound_block_relay_slots: 0,
                    ..P2pServiceConfig::default()
                },
                bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            );
            let (release, wait) = crossbeam_channel::bounded(1);
            let blocked = thread::spawn(move || {
                wait.recv_timeout(Duration::from_secs(5))
                    .expect("release old worker");
            });
            let mut workers = Workers::default();
            if bootstrap {
                workers.bootstrap = Some(blocked);
            } else {
                workers.outbound = Some(blocked);
            }
            *service.workers.lock() = Some(workers);
            service.shutdown();
            let start =
                || service.start(None, None, &idle_ready(), crate::ListenerExtras::default());
            let (attempt, joined, took_handle) = thread::scope(|scope| {
                let deadline = Instant::now() + Duration::from_secs(4);
                let service = &service;
                let joining = scope.spawn(move || join(service, deadline));
                while service.test_workers_started() && Instant::now() < deadline {
                    thread::sleep(JOIN_POLL_INTERVAL);
                }
                let took_handle = !service.test_workers_started();
                let attempt = start();
                if attempt.is_ok() {
                    service.shutdown();
                }
                release.try_send(()).expect("release worker");
                (attempt, joining.join().expect("join thread"), took_handle)
            });
            if attempt.is_ok() {
                service
                    .join(Instant::now() + Duration::from_secs(3))
                    .expect("cleanup unexpected restart");
            }
            joined.expect("old worker joined");
            assert!(took_handle, "the join did not take the worker");
            assert!(matches!(attempt, Err(P2pServiceError::AlreadyStarted)));
            start().expect("restart after join");
            service.shutdown();
            service
                .join(Instant::now() + Duration::from_secs(3))
                .expect("new session joined");
        }
    }

    // P2P-02
    #[test]
    fn shutdown_excludes_restart_until_the_network_is_inactive() {
        let service = P2pService::new(
            P2pServiceConfig {
                dns_seeds_enabled: false,
                outbound_full_relay_slots: 0,
                outbound_block_relay_slots: 0,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let cancelled = service.session_cancel.lock().reader();
        let start = || service.start(None, None, &idle_ready(), crate::ListenerExtras::default());
        let (paused, attempt) = thread::scope(|scope| {
            let addresses = service.overlay_addresses.lock();
            let stopping = scope.spawn(|| service.shutdown());
            let deadline = Instant::now() + Duration::from_secs(3);
            while !cancelled.is_triggered() && Instant::now() < deadline {
                thread::sleep(JOIN_POLL_INTERVAL);
            }
            let paused = cancelled.is_triggered() && service.network_active();
            let attempt = start();
            drop(addresses);
            stopping.join().expect("shutdown");
            (paused, attempt)
        });
        if attempt.is_ok() {
            service.shutdown();
            service
                .join(Instant::now() + Duration::from_secs(3))
                .expect("cleanup unexpected restart");
        }
        assert!(paused, "shutdown did not reach the deactivation boundary");
        assert!(matches!(attempt, Err(P2pServiceError::AlreadyStarted)));
        assert!(!service.network_active());
        start().expect("restart after shutdown");
        service.shutdown();
        service
            .join(Instant::now() + Duration::from_secs(3))
            .expect("join");
    }

    // P2P-11
    #[test]
    fn queued_manual_dials_retry_an_unanswered_v2_handshake_only_when_permitted() {
        use std::io::Read as _;

        for (v2_only, request, expected_v1) in [
            (true, None, &[false][..]),
            (true, Some(true), &[false][..]),
            (false, Some(true), &[false, true][..]),
            (false, Some(false), &[true][..]),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
            listener.set_nonblocking(true).expect("nonblocking");
            let endpoint = PeerEndpoint::from(listener.local_addr().expect("endpoint"));
            let service = P2pService::new(
                P2pServiceConfig {
                    magic: Magic::BITCOIN,
                    v2_transport: true,
                    v2_only,
                    ..P2pServiceConfig::default()
                },
                bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            );
            service
                .add_node_onetry_with_transport(endpoint, "peer", request)
                .expect("permitted request");
            let dial = service.outbound_rx.lock().try_recv().expect("queued dial");
            let mut shared = crate::listener::test_shared(
                service.table(),
                service.inbound_headers_tx.clone(),
                service.inbound_blocks_tx.clone(),
            );
            service.config.apply_to(&mut shared);
            let mut handles = Vec::new();
            spawn_outbound_dial(
                dial,
                &shared,
                &mut HashMap::new(),
                &mut handles,
                0,
                0,
                false,
                DEFAULT_MAX_PEER_CONNECTIONS,
            );
            let (_, worker) = handles.pop().expect("manual dial worker");
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut v1_openings = Vec::new();
            while !worker.is_finished() && Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).expect("blocking reader");
                        stream
                            .set_read_timeout(Some(Duration::from_secs(1)))
                            .expect("read timeout");
                        let mut prefix = [0; 16];
                        stream.read_exact(&mut prefix).expect("opening bytes");
                        v1_openings.push(&prefix[4..] == b"version\0\0\0\0\0");
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(JOIN_POLL_INTERVAL);
                    }
                    Err(error) => panic!("accept: {error}"),
                }
            }
            assert!(worker.is_finished(), "the dial must finish on remote close");
            assert!(worker.join().expect("worker").is_err());
            assert_eq!(v1_openings, expected_v1, "strict={v2_only}, {request:?}");
        }
    }

    // P2P-11
    #[test]
    fn v2_only_cannot_start_with_v2_disabled() {
        let service = P2pService::new(
            P2pServiceConfig {
                v2_transport: false,
                v2_only: true,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        assert!(matches!(
            service.start(None, None, &idle_ready(), crate::ListenerExtras::default()),
            Err(P2pServiceError::V2OnlyDisabled)
        ));
        assert!(!service.test_workers_started());
    }

    // P2P-11
    #[test]
    fn add_node_transport_conflicts_never_create_a_pin_or_queue_a_dial() {
        let endpoint = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        for (enabled, only, requested, error) in [
            (false, false, true, P2pControlError::V2Disabled),
            (true, true, false, P2pControlError::V2Required),
        ] {
            let service = P2pService::new(
                P2pServiceConfig {
                    v2_transport: enabled,
                    v2_only: only,
                    ..P2pServiceConfig::default()
                },
                bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            );
            for active in [false, true] {
                service.set_network_active(active);
                assert_eq!(
                    service.add_node_with_transport(endpoint, "peer", Some(requested)),
                    Err(error)
                );
                assert_eq!(
                    service.add_node_onetry_with_transport(endpoint, "peer", Some(requested)),
                    Err(error)
                );
                assert!(service.added_nodes().is_empty());
                assert!(service.outbound_rx.lock().is_empty());
            }
        }
    }

    // P2P-11
    #[test]
    fn added_node_identity_outranks_conflicting_transport() {
        let endpoint = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        let other = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8334));
        let mapped = "[::ffff:127.0.0.1]:8333".parse().expect("mapped");
        for v2_only in [false, true] {
            let service = P2pService::new(
                P2pServiceConfig {
                    v2_transport: v2_only,
                    v2_only,
                    ..P2pServiceConfig::default()
                },
                bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            );
            service.add_node(endpoint, "peer").expect("initial pin");
            for (addr, name) in [(other, "peer"), (mapped, "alias")] {
                assert_eq!(
                    service.add_node_with_transport(addr, name, Some(!v2_only)),
                    Err(P2pControlError::AlreadyAdded)
                );
            }
            assert_eq!(service.added_nodes().len(), 1);
            let queue = service.outbound_rx.lock();
            assert_eq!(
                queue.try_recv().expect("pinned dial").dial,
                OutboundDial::pinned(endpoint)
            );
            assert!(queue.is_empty());
        }
    }

    // P2P-11
    #[test]
    fn add_node_transport_is_scoped_to_each_request_and_survives_a_full_queue() {
        let service = P2pService::new(
            P2pServiceConfig {
                v2_transport: true,
                outbound_queue_limit: 3,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let endpoint = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        for requested in [Some(false), None, Some(true)] {
            service
                .add_node_onetry_with_transport(endpoint, "peer", requested)
                .expect("one-shot request");
        }
        assert!(service.added_nodes().is_empty());
        let mapped = "[::ffff:127.0.0.1]:8333".parse().expect("mapped");
        service
            .add_node_with_transport(mapped, "alias", Some(false))
            .expect("persist despite full queue");
        assert_eq!(
            service.add_node_with_transport(endpoint, "peer", Some(true)),
            Err(P2pControlError::AlreadyAdded)
        );
        for requested in [Some(false), None, Some(true)] {
            let dial = service.outbound_rx.lock().try_recv().expect("queued dial");
            assert_eq!(dial.dial.v2_transport, requested);
        }
        let mut pins = pinned::PinnedPeers::default();
        let now = Instant::now();
        let active = HashMap::new();
        for tick in [now, now + Duration::from_secs(1)] {
            let due = pins.due(
                &service.added_nodes.read(),
                &[endpoint],
                &active,
                &service.peer_table,
                tick,
            );
            assert_eq!(due.len(), 1);
            assert_eq!(due[0].addr, endpoint);
            assert_eq!(due[0].v2_transport, Some(false));
            pins.finished(endpoint, tick);
        }
        assert!(service.remove_node("alias", None));
        let due = pins.due(
            &service.added_nodes.read(),
            &[endpoint],
            &active,
            &service.peer_table,
            now + Duration::from_secs(3),
        );
        assert_eq!(due, [OutboundDial::pinned(endpoint)]);
    }

    #[test]
    fn add_node_enqueues_and_respects_queue_capacity() {
        let service = P2pService::new(
            P2pServiceConfig {
                outbound_queue_limit: 1,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let addr1: PeerEndpoint = "127.0.0.1:8333".parse().expect("addr");
        let addr2: PeerEndpoint = "127.0.0.2:8333".parse().expect("addr");

        assert!(service.add_node(addr1, "127.0.0.1:8333").is_ok());
        assert_eq!(
            service.added_nodes().as_slice(),
            &[AddedNodeRecord {
                endpoint: addr1,
                name: "127.0.0.1:8333".to_owned()
            }]
        );
        let dial = service.outbound_rx.lock().try_recv().expect("recv");
        assert_eq!(dial.dial, OutboundDial::pinned(addr1));

        service
            .outbound_tx
            .try_send(OutboundDial::pinned(addr1).into())
            .expect("send");

        assert_eq!(
            service.add_node_onetry(addr2, "127.0.0.2:8333"),
            Err(P2pControlError::QueueFull)
        );

        assert!(service.add_node(addr2, "127.0.0.2:8333").is_ok());
        assert_eq!(
            service.added_nodes().as_slice(),
            &[
                AddedNodeRecord {
                    endpoint: addr1,
                    name: "127.0.0.1:8333".to_owned()
                },
                AddedNodeRecord {
                    endpoint: addr2,
                    name: "127.0.0.2:8333".to_owned()
                }
            ]
        );
    }

    #[test]
    fn add_node_inactive_skips_queueing() {
        let service = P2pService::new(
            P2pServiceConfig::default(),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        service.set_network_active(false);
        let addr: PeerEndpoint = "127.0.0.1:8333".parse().expect("addr");
        assert!(service.add_node(addr, "127.0.0.1:8333").is_ok());
        assert_eq!(
            service.added_nodes().as_slice(),
            &[AddedNodeRecord {
                endpoint: addr,
                name: "127.0.0.1:8333".to_owned()
            }]
        );
        assert!(service.outbound_rx.lock().try_recv().is_err());
    }

    #[test]
    fn add_node_rejects_banned_address() {
        let service = P2pService::new(
            P2pServiceConfig::default(),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let subnet: crate::IpSubnet = "127.0.0.0/24".parse().expect("subnet");
        service.set_ban(crate::BannedSubnet {
            subnet,
            ban_created: SystemTime::now(),
            banned_until: None,
            reason: String::new(),
        });
        let addr: PeerEndpoint = "127.0.0.1:8333".parse().expect("addr");
        assert_eq!(
            service.add_node(addr, "127.0.0.1:8333"),
            Err(P2pControlError::Banned)
        );
        assert_eq!(service.added_nodes().as_slice(), &[]);
        assert!(service.outbound_rx.lock().try_recv().is_err());
    }
    // P2P-12
    #[test]
    fn explicit_admission_reserves_one_slot_across_concurrent_requests() {
        let service = P2pService::new(
            P2pServiceConfig {
                magic: Magic::REGTEST,
                outbound_full_relay_slots: 1,
                outbound_block_relay_slots: 0,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let barrier = std::sync::Barrier::new(4);
        let results = thread::scope(|scope| {
            let workers = [8333, 8334, 8335, 8336].map(|port| {
                let barrier = &barrier;
                let service = &service;
                scope.spawn(move || {
                    barrier.wait();
                    service.add_connection(
                        PeerEndpoint::from((Ipv4Addr::LOCALHOST, port)),
                        crate::AddConnectionKind::OutboundFullRelay,
                        false,
                    )
                })
            });
            workers.map(|worker| worker.join().expect("admission worker"))
        });
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == Err(P2pControlError::Capacity))
                .count(),
            3
        );
    }

    // P2P-12
    #[test]
    fn addconnection_queues_an_explicit_dial_without_a_pin() {
        let service = P2pService::new(
            P2pServiceConfig {
                magic: Magic::REGTEST,
                outbound_full_relay_slots: 1,
                outbound_block_relay_slots: 1,
                outbound_queue_limit: 4,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let endpoint = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        service
            .add_connection(endpoint, crate::AddConnectionKind::BlockRelayOnly, false)
            .expect("explicit admission");
        assert!(
            service.added_nodes().is_empty(),
            "addconnection must not pin"
        );
        let held = service.outbound_rx.lock().try_recv().expect("queued dial");
        assert_eq!(
            dial_outbound_role(
                &held.dial,
                &service.peer_table,
                &HashMap::new(),
                1,
                1,
                false
            ),
            crate::PeerRole::BlockRelayOnly
        );
        let next = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8334));
        assert_eq!(
            service.add_connection(next, crate::AddConnectionKind::BlockRelayOnly, false),
            Err(P2pControlError::Capacity)
        );
        drop(held);
        service
            .add_connection(next, crate::AddConnectionKind::BlockRelayOnly, false)
            .expect("failed dial releases the slot");
        service.shutdown();
        assert!(service.outbound_rx.lock().is_empty());
        assert!(
            service
                .table()
                .reserve_explicit(crate::AddConnectionKind::BlockRelayOnly, 1, 1)
                .is_some(),
            "the cancelled request must release its block slot"
        );
        assert_eq!(
            service.add_connection(endpoint, crate::AddConnectionKind::BlockRelayOnly, false),
            Err(P2pControlError::Closed)
        );
    }

    // P2P-12
    #[test]
    fn addconnection_capacity_counts_sessions_and_pending_not_manual_peers() {
        let endpoint = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        let other = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8334));
        let service = P2pService::new(
            P2pServiceConfig {
                magic: Magic::REGTEST,
                outbound_full_relay_slots: 1,
                outbound_block_relay_slots: 1,
                outbound_queue_limit: 8,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let (tx, _rx) = crossbeam_channel::unbounded();
        service
            .peer_table
            .register(endpoint, crate::PeerLease::new(tx));
        assert!(service.peer_table.is_connected(endpoint));
        assert_eq!(
            service.add_connection(endpoint, crate::AddConnectionKind::OutboundFullRelay, false),
            Err(P2pControlError::Capacity),
            "a live automatic full-relay session consumes the slot"
        );
        service
            .add_connection(other, crate::AddConnectionKind::BlockRelayOnly, false)
            .expect("block slot is still free");
        assert_eq!(
            service.add_connection(other, crate::AddConnectionKind::AddrFetch, false),
            Err(P2pControlError::Capacity),
            "the pending block dial plus the live session fill total outbound"
        );

        let manual_service = P2pService::new(
            P2pServiceConfig {
                magic: Magic::REGTEST,
                outbound_full_relay_slots: 1,
                outbound_block_relay_slots: 1,
                outbound_queue_limit: 8,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let (tx, _rx) = crossbeam_channel::unbounded();
        manual_service.peer_table.register(
            endpoint,
            crate::PeerLease::new_manual(tx, crate::PeerRole::FullRelay),
        );
        assert!(manual_service.peer_table.is_connected(endpoint));
        manual_service
            .add_connection(endpoint, crate::AddConnectionKind::OutboundFullRelay, false)
            .expect("manual sessions do not consume automatic slots");
    }

    // P2P-12
    #[test]
    fn explicit_dial_retries_an_unanswered_v2_handshake_over_v1() {
        use std::io::Read as _;

        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let endpoint = PeerEndpoint::from(listener.local_addr().expect("endpoint"));
        let service = P2pService::new(
            P2pServiceConfig {
                magic: Magic::REGTEST,
                outbound_full_relay_slots: 1,
                v2_transport: true,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        service
            .add_connection(endpoint, crate::AddConnectionKind::OutboundFullRelay, true)
            .expect("explicit v2 request");
        let queued = service.outbound_rx.lock().try_recv().expect("queued dial");
        assert_eq!(
            queued.dial.kind,
            Some(crate::AddConnectionKind::OutboundFullRelay)
        );
        assert_eq!(queued.dial.v2_transport, Some(true));
        assert!(!queued.dial.manual);
        let mut shared = crate::listener::test_shared(
            service.table(),
            service.inbound_headers_tx.clone(),
            service.inbound_blocks_tx.clone(),
        );
        service.config.apply_to(&mut shared);
        let mut handles = Vec::new();
        let mut active = HashMap::new();
        spawn_outbound_dial(
            queued,
            &shared,
            &mut active,
            &mut handles,
            8,
            2,
            false,
            DEFAULT_MAX_PEER_CONNECTIONS,
        );
        drop(shared);
        assert!(matches!(
            active.get(&endpoint),
            Some(ActiveOutbound::Explicit(
                crate::AddConnectionKind::OutboundFullRelay
            ))
        ));
        let (_, worker) = handles.pop().expect("explicit dial worker");
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut v1_openings = Vec::new();
        while !worker.is_finished() && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).expect("blocking reader");
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .expect("read timeout");
                    let mut prefix = [0; 16];
                    stream.read_exact(&mut prefix).expect("opening bytes");
                    v1_openings.push(&prefix[4..] == b"version\0\0\0\0\0");
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(JOIN_POLL_INTERVAL);
                }
                Err(error) => panic!("accept: {error}"),
            }
        }
        assert!(worker.is_finished(), "the dial must finish on remote close");
        assert!(worker.join().expect("worker").is_err());
        assert!(
            service
                .add_connection(endpoint, crate::AddConnectionKind::OutboundFullRelay, false)
                .is_ok()
        );
        assert_eq!(
            v1_openings,
            [false, true],
            "explicit v2 first, then the unanswered-v2 v1 retry"
        );
    }
    #[test]
    fn added_node_duplicate_outranks_ban() {
        let service = P2pService::new(
            P2pServiceConfig::default(),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let addr: PeerEndpoint = "127.0.0.1:8333".parse().expect("addr");
        service.add_node(addr, "127.0.0.1:8333").expect("add");
        let subnet: crate::IpSubnet = "127.0.0.0/24".parse().expect("subnet");
        service.set_ban(crate::BannedSubnet {
            subnet,
            ban_created: SystemTime::now(),
            banned_until: None,
            reason: String::new(),
        });
        assert_eq!(
            service.add_node(addr, "127.0.0.1:8333"),
            Err(P2pControlError::AlreadyAdded)
        );
        assert_eq!(
            service.add_node(addr, "other-name:8333"),
            Err(P2pControlError::AlreadyAdded)
        );
        assert_eq!(service.added_nodes().len(), 1);
    }
    #[test]
    fn add_node_retains_the_accepted_name_beside_the_endpoint() {
        let service = P2pService::new(
            P2pServiceConfig {
                overlay: crate::overlay::OverlayConfig {
                    i2p_sam: Some("127.0.0.1:7656".parse().expect("loopback SAM endpoint")),
                    ..crate::overlay::OverlayConfig::default()
                },
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let endpoint = PeerEndpoint::new(crate::PeerAddress::I2p([7; 32]), 8333);
        service
            .add_node(endpoint, "peername.i2p:8333")
            .expect("named addnode");
        assert_eq!(
            service.added_nodes().as_slice(),
            &[AddedNodeRecord {
                endpoint,
                name: "peername.i2p:8333".to_owned(),
            }]
        );
        assert_eq!(
            service.add_node(endpoint, "peername.i2p:8333"),
            Err(P2pControlError::AlreadyAdded)
        );
        assert_eq!(
            service.add_node(endpoint, "other.i2p:8333"),
            Err(P2pControlError::AlreadyAdded)
        );
        assert_eq!(service.added_nodes().len(), 1);
        assert!(service.remove_node("peername.i2p:8333", Some(endpoint)));
        assert!(!service.remove_node("peername.i2p:8333", Some(endpoint)));
        assert!(service.added_nodes().is_empty());
    }

    #[test]
    fn added_node_alias_spellings_share_one_identity() {
        let service = P2pService::new(
            P2pServiceConfig::default(),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let native: PeerEndpoint = "127.0.0.1:8333".parse().expect("addr");
        let mapped: PeerEndpoint = "[::ffff:127.0.0.1]:8333".parse().expect("alias");
        service.add_node(native, "127.0.0.1:8333").expect("add");
        assert_eq!(
            service.add_node(mapped, "[::ffff:127.0.0.1]:8333"),
            Err(P2pControlError::AlreadyAdded)
        );
        assert_eq!(
            service.add_node(native, "other-name.i2p:8333"),
            Err(P2pControlError::AlreadyAdded)
        );
        assert_eq!(service.added_nodes().as_slice()[0].name, "127.0.0.1:8333");
        assert!(service.remove_node("[::ffff:127.0.0.1]:8333", Some(mapped)));
        assert!(service.added_nodes().is_empty());
    }

    // P2P-11
    #[test]
    fn parked_manual_dials_coalesce_only_matching_transport_choices() {
        let endpoint = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        let mapped = "[::ffff:127.0.0.1]:8333".parse().expect("mapped");
        let book = crate::addrman::AddressBook::open(None, [1; 4], true, None);
        let active = HashMap::new();
        let mut parked = VecDeque::new();
        let requests = [Some(false), Some(true), None].map(|v2_transport| OutboundDial {
            v2_transport,
            ..OutboundDial::pinned(endpoint)
        });
        for dial in requests {
            assert!(park_dial(&mut parked, dial.into(), &book, &active));
            let alias = OutboundDial {
                addr: mapped,
                ..dial
            };
            assert!(park_dial(&mut parked, alias.into(), &book, &active));
        }
        assert!(parked.iter().map(|q| q.dial).eq(requests));
    }

    #[test]
    fn parked_overflow_releases_the_address_for_another_selection() {
        let address = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        let book = crate::addrman::AddressBook::open(None, [1; 4], true, None);
        book.learn_dns("seed", &[address], 10_000);
        book.queued(address);
        assert_eq!(book.select(&[], &[], 10_000, u64::MAX, |_| true), None);
        let mut parked = (0..MAX_PARKED_DIALS)
            .map(|_| OutboundDial::auto(address).into())
            .collect();
        assert!(!park_dial(
            &mut parked,
            OutboundDial::auto(address).into(),
            &book,
            &HashMap::new()
        ));
        assert_eq!(
            book.select(&[], &[], 10_000, u64::MAX, |_| true),
            Some(address)
        );
    }
    fn maintenance_fixture(
        target: usize,
    ) -> (
        AddressMaintenance,
        Receiver<QueuedDial>,
        bitcoin_rs_consensus::latch::LatchWriter,
    ) {
        let (tx, rx) = crossbeam_channel::bounded(16);
        let shutdown = bitcoin_rs_consensus::latch::LatchWriter::new();
        let book = crate::addrman::AddressBook::open(None, [1; 4], false, None);
        for n in 1..100 {
            let addr = PeerEndpoint::from(([8, n, 1, 1], 8333));
            book.learn_dns("seed", &[addr], 10_000);
            book.learn_peer(
                crate::PeerRemote::Endpoint(addr),
                &[(addr, 9, 10_000)],
                10_000,
            );
        }
        (
            AddressMaintenance {
                block_slots: 2,
                manual_nodes: Arc::new(RwLock::new(Vec::new())),
                shutdown: shutdown.reader(),
                network_active: Arc::new(AtomicBool::new(true)),
                peer_table: Arc::new(crate::PeerTable::new()),
                outbound_tx: tx,
                port: 8333,
                seeds: Vec::new(),
                target,
                block_sync: None,
                chain_query: None,
                address_book: book,
                banned: BannedReader::fixture_empty(),
                routes: crate::RouteTable::default(),
            },
            rx,
            shutdown,
        )
    }

    #[test]
    fn fresh_unreachable_book_reseeds_on_a_bounded_cooldown() {
        let tick = Instant::now();
        let mut next = tick + Duration::from_secs(60);
        assert!(!dns_recovery_due(64, 0, 8, tick, &mut next));
        assert!(dns_recovery_due(
            64,
            0,
            8,
            tick + Duration::from_secs(60),
            &mut next
        ));
        assert!(!dns_recovery_due(
            64,
            0,
            8,
            tick + Duration::from_secs(61),
            &mut next
        ));
        assert!(!dns_recovery_due(
            64,
            8,
            8,
            tick + Duration::from_secs(120),
            &mut next
        ));
        assert!(dns_recovery_due(
            64,
            7,
            8,
            tick + Duration::from_secs(120),
            &mut next
        ));
        assert_eq!(next, tick + Duration::from_secs(180));
    }

    #[test]
    fn block_relay_readiness_counts_for_dns_without_refreshing_gossip_time() {
        let book = crate::addrman::AddressBook::open(None, [1; 4], false, None);
        let full = PeerEndpoint::from(([8, 1, 1, 1], 8333));
        book.learn_dns("seed", &[full], 5000);
        let block = (2..=255)
            .map(|n| PeerEndpoint::from(([8, n, 1, 1], 8333)))
            .find(|peer| {
                book.learn_dns("seed", &[*peer], 5000);
                book.len() == 2
            })
            .expect("distinct candidate slot");
        let table = crate::PeerTable::new();
        for (addr, block_only) in [(full, false), (block, true)] {
            let (tx, _) = crossbeam_channel::bounded(1);
            let lease = if block_only {
                crate::PeerLease::new_block_relay(tx)
            } else {
                crate::PeerLease::new(tx)
            };
            table.register(addr, lease.clone());
            let info = crate::PeerInfo {
                addr: crate::PeerRemote::Endpoint(addr),
                endpoint: Some(addr),
                network: addr.net(),
                version: 70016,
                wtxid_relay: false,
                relay_transactions: true,
                compact_block_relay: false,
                send_headers: false,
                services: 9,
                user_agent: String::new(),
                start_height: 0,
                best_known_height: 0,
                conn_time: 0,
                inbound: false,
                addr_bind: crate::TransportRemote::new(
                    addr.socket_addr()
                        .unwrap_or_else(|| panic!("expected IP fixture")),
                ),
                time_offset: 0,
                counters: Arc::new(crate::PeerCounters::default()),
                transport: crate::TransportProtocol::V1,
            };
            assert!(table.publish_info(addr, &lease, info));
        }
        assert_eq!(ready_address_count(&table, &book), 2);
        assert!(book.queued_feeler(block));
        assert_eq!(
            ready_address_count(&table, &book),
            1,
            "exclude ready feelers"
        );
        book.reject_queued_feeler(block);
        assert_eq!(ready_address_count(&table, &book), 2);
        let response = book.gossip(10_000);
        for (addr, expected) in [(full, 5000), (block, 5000)] {
            let timestamp = response
                .iter()
                .find(|advertised| {
                    advertised.socket_addr().ok().map(PeerEndpoint::from) == Some(addr)
                })
                .expect("advertised")
                .time;
            assert_eq!(
                timestamp, expected,
                "active connections never refresh gossip timestamp"
            );
        }
    }

    #[test]
    fn failure_accounting_uses_persistent_tcp_groups_including_manual_before_ready() {
        let table = crate::PeerTable::new();
        let book = crate::addrman::AddressBook::open(None, [1; 4], false, None);
        assert!(!count_address_failure(&table, 125, &book));
        assert!(count_address_failure(&table, 1, &book));
        let (tx, _) = crossbeam_channel::bounded(1);
        let automatic = crate::PeerLease::new(tx.clone());
        table.register(PeerEndpoint::from(([8, 1, 1, 1], 8333)), automatic);
        assert!(!count_address_failure(&table, 125, &book));
        assert!(count_address_failure(&table, 2, &book));
        let same_group = crate::PeerLease::new_manual(tx.clone(), crate::PeerRole::FullRelay);
        table.register(PeerEndpoint::from(([8, 1, 2, 2], 8333)), same_group);
        assert!(!count_address_failure(&table, 125, &book));
        let manual = crate::PeerLease::new_manual(tx.clone(), crate::PeerRole::FullRelay);
        table.register(PeerEndpoint::from(([8, 2, 1, 1], 8333)), manual.clone());
        assert!(
            table
                .sessions()
                .iter()
                .all(|session| session.info.is_none())
        );
        assert!(
            count_address_failure(&table, 125, &book),
            "Core counts established TCP sessions before handshake publication"
        );
        manual.cancel();
        let probe = PeerEndpoint::from(([9, 4, 1, 1], 8333));
        assert!(book.queued_feeler(probe));
        let probe_lease = register_ready_block_peer(&table, probe);
        assert!(!count_address_failure(&table, 125, &book));
        assert!(count_address_failure(&table, 2, &book));
        assert_eq!(ready_address_count(&table, &book), 0);
        assert_eq!(anchor_peers(&table, &book), Vec::<PeerEndpoint>::new());
        table.remove_current(probe, &probe_lease);
        book.unqueue(probe);
        table.register(
            PeerEndpoint::from(([8, 3, 1, 1], 8333)),
            crate::PeerLease::new_inbound(tx),
        );
        assert!(
            !count_address_failure(&table, 125, &book),
            "inbound and cancelled sessions do not certify connectivity"
        );
    }

    #[test]
    fn failure_census_uses_the_same_configured_asmap_for_persistent_tcp_sessions() {
        let directory = tempfile::tempdir().expect("directory");
        let map = directory.path().join("asmap.raw");
        std::fs::write(
            &map,
            include_bytes!("../../../testdata/wire/data/asmap-source-quota-core-v31.1.raw"),
        )
        .expect("Core map");
        let book = crate::addrman::AddressBook::open(None, [1; 4], false, Some(&map));
        let table = crate::PeerTable::new();
        let (tx, _) = crossbeam_channel::bounded(1);
        table.register(
            "8.8.0.1:8333".parse::<PeerEndpoint>().expect("peer"),
            crate::PeerLease::new(tx.clone()),
        );
        table.register(
            "9.9.0.1:8333".parse::<PeerEndpoint>().expect("same ASN"),
            crate::PeerLease::new_manual(tx.clone(), crate::PeerRole::FullRelay),
        );
        assert!(
            !count_address_failure(&table, 125, &book),
            "different prefixes in one ASN count once"
        );
        assert!(count_address_failure(&table, 2, &book));
        let independent = crate::PeerLease::new_manual(tx.clone(), crate::PeerRole::FullRelay);
        table.register(
            "8.8.1.1:8333"
                .parse::<PeerEndpoint>()
                .expect("independent ASN"),
            independent.clone(),
        );
        assert!(
            table
                .sessions()
                .iter()
                .all(|session| session.info.is_none())
        );
        assert!(
            count_address_failure(&table, 125, &book),
            "independent ASN in same /16 establishes second group"
        );
        std::fs::remove_file(&map).expect("loaded map stays immutable");
        assert!(count_address_failure(&table, 125, &book));
        independent.cancel();
        table.register(
            "8.8.1.2:8333".parse::<PeerEndpoint>().expect("inbound"),
            crate::PeerLease::new_inbound(tx),
        );
        assert!(!count_address_failure(&table, 125, &book));
    }

    #[test]
    fn auxiliary_save_interval_retains_immediate_explicit_save() {
        let dir = tempfile::tempdir().expect("dir");
        let base = dir.path().join("peers.dat");
        let book = crate::addrman::AddressBook::open(Some(base.clone()), [1; 4], true, None);
        let addr = PeerEndpoint::from(([127, 0, 0, 1], 8333));
        book.learn_dns("seed", &[addr], 10_000);
        let tick = Instant::now();
        let mut next = tick + Duration::from_mins(15);
        save_address_book_if_due(&book, tick, &mut next);
        assert_eq!(
            crate::addrman::AddressBook::open(Some(base.clone()), [1; 4], true, None).len(),
            0
        );
        save_address_book_if_due(&book, tick + Duration::from_mins(15), &mut next);
        assert_eq!(
            crate::addrman::AddressBook::open(Some(base.clone()), [1; 4], true, None).len(),
            1
        );
        book.connected(addr, 20_000);
        save_address_book_if_due(&book, tick + Duration::from_secs(901), &mut next);
        assert_eq!(
            crate::addrman::AddressBook::open(Some(base.clone()), [1; 4], true, None)
                .gossip(20_000)[0]
                .time,
            10_000
        );
        book.save();
        assert_eq!(
            crate::addrman::AddressBook::open(Some(base), [1; 4], true, None).gossip(20_000)[0]
                .time,
            20_000,
            "shutdown and anchor-consumption barriers bypass the periodic throttle"
        );
    }

    #[test]
    fn automatic_policy_and_manual_bans_are_distinct() {
        let ip: std::net::IpAddr = "8.8.8.8".parse().expect("ip");
        let protected: crate::IpSubnet = "8.8.8.0/24".parse().expect("subnet");
        let service = P2pService::new(
            P2pServiceConfig {
                noban_subnets: vec![protected],
                ..Default::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let reader = service.banned_reader();
        reader.discourage(ip);
        assert!(
            reader.is_noban(
                "::ffff:8.8.8.8"
                    .parse::<std::net::IpAddr>()
                    .expect("mapped ip")
            )
        );
        assert!(reader.automatic_snapshot(SystemTime::now()).allows(ip));
        service.set_ban(crate::BannedSubnet {
            subnet: protected,
            banned_until: None,
            ban_created: SystemTime::now(),
            reason: "manual".into(),
        });
        assert!(!reader.automatic_snapshot(SystemTime::now()).allows(ip));
        service.clear_banned();
        assert!(reader.automatic_snapshot(SystemTime::now()).allows(ip));
    }

    #[test]
    fn all_automatic_selection_classes_exclude_discouraged_addresses() {
        let (maintenance, queue, _shutdown) = maintenance_fixture(4);
        let now = crate::addrman::now();
        for n in 1..100 {
            let addr = PeerEndpoint::from(([8, n, 1, 1], 8333));
            maintenance.address_book.learn_dns("seed", &[addr], now);
            maintenance.address_book.learn_peer(
                crate::PeerRemote::Endpoint(addr),
                &[(addr, 9, now)],
                now,
            );
        }
        assert!(
            maintenance
                .address_book
                .select(&[], &[], now, u64::MAX, |_| true)
                .is_some()
        );
        assert!(
            maintenance
                .address_book
                .feeler(&[], &[], now, |_| true)
                .is_some()
        );
        for n in 1..100 {
            maintenance
                .banned
                .discourage(std::net::IpAddr::from([8, n, 1, 1]));
        }
        queue_address_candidates(&maintenance, now, SystemTime::now(), 0);
        assert!(
            queue.is_empty(),
            "regular selection must apply the policy snapshot"
        );
        let address = PeerEndpoint::from(([8, 1, 1, 1], 8333));
        maintenance.address_book.succeeded(address, 9, now);
        maintenance.address_book.remember_anchors(&[address], now);
        let mut anchors: VecDeque<_> = maintenance.address_book.take_restart_anchors(now).into();
        assert!(
            maintenance.address_book.anchor_eligible(address, &[], now),
            "anchor must otherwise be eligible"
        );
        queue_restart_anchors(&maintenance, &mut anchors, &mut None, &mut Vec::new(), now);
        assert!(
            !maintenance.address_book.is_pending(address),
            "a discouraged anchor must release its standby reservation"
        );
        assert!(
            queue.is_empty(),
            "restart anchors must apply the same policy"
        );
        let (headers, _) = crossbeam_channel::unbounded();
        let (blocks, _) = crossbeam_channel::unbounded();
        let shared = crate::listener::ConnectionShared::new(
            Arc::clone(&maintenance.peer_table),
            maintenance.banned.clone(),
            Arc::new(crate::NetworkActivity::from_shared(Arc::clone(
                &maintenance.network_active,
            ))),
            maintenance.shutdown.clone(),
            None,
            Magic::BITCOIN,
            headers,
            blocks,
            None,
            None,
            crate::listener::ListenerExtras::default(),
        );
        let mut active = HashMap::new();
        let mut handles = Vec::new();
        spawn_feeler(
            &shared,
            &maintenance.address_book,
            &[],
            &mut active,
            &mut handles,
            DEFAULT_MAX_PEER_CONNECTIONS,
        );
        assert!(
            active.is_empty() && handles.is_empty(),
            "feeler selection must not start a discouraged dial"
        );
    }

    #[test]
    fn maintenance_counts_queued_parked_and_inflight_automatic_claims_once() {
        let (mut maintenance, rx, _shutdown) = maintenance_fixture(3);
        let tick = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        queue_address_candidates(&maintenance, 10_000, tick, 0);
        assert_eq!(rx.len(), 3);
        for _ in 0..4 {
            queue_address_candidates(&maintenance, 10_000, tick, 0);
        }
        assert_eq!(
            rx.len(),
            3,
            "ticks cannot keep filling a pending dial pipeline"
        );
        let parked = rx.try_recv().expect("queued").dial;
        queue_address_candidates(&maintenance, 10_000, tick, 0);
        assert_eq!(rx.len(), 2, "parking keeps the claim occupied");
        maintenance.address_book.attempt_failed(parked.addr, 10_001);
        queue_address_candidates(&maintenance, 10_100, tick + Duration::from_secs(100), 0);
        assert_eq!(
            rx.len(),
            2,
            "a slow connect keeps capacity occupied beyond retry backoff"
        );
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(tx);
        maintenance.peer_table.register(parked.addr, lease.clone());
        maintenance.address_book.succeeded(parked.addr, 9, 10_100);
        maintenance.target = 4;
        queue_address_candidates(&maintenance, 10_100, tick + Duration::from_secs(100), 0);
        assert_eq!(rx.len(), 3, "the live session and its claim count once");
        let (tx, _rx) = crossbeam_channel::unbounded();
        maintenance.peer_table.register(
            PeerEndpoint::from(([9, 9, 1, 1], 8333)),
            crate::PeerLease::new_manual(tx, crate::PeerRole::FullRelay),
        );
        maintenance.target = 5;
        queue_address_candidates(&maintenance, 10_100, tick + Duration::from_secs(100), 0);
        assert_eq!(
            rx.len(),
            4,
            "manual sessions do not consume automatic slots"
        );
        lease.cancel();
        maintenance.address_book.unqueue(parked.addr);
        queue_address_candidates(&maintenance, 10_100, tick + Duration::from_secs(100), 0);
        assert_eq!(
            rx.len(),
            5,
            "finished cancelled automatic claims release their slot"
        );
    }

    #[test]
    fn selection_uses_one_ban_snapshot_at_the_tick_time() {
        let (maintenance, rx, _shutdown) = maintenance_fixture(1);
        let until = SystemTime::UNIX_EPOCH + Duration::from_secs(10_001);
        maintenance.banned.inner.write().push(crate::BannedSubnet {
            subnet: "8.0.0.0/8".parse().expect("subnet"),
            banned_until: Some(until),
            ban_created: SystemTime::UNIX_EPOCH,
            reason: String::new(),
        });
        queue_address_candidates(&maintenance, 10_000, until - Duration::from_secs(1), 0);
        assert_eq!(
            rx.len(),
            0,
            "the entire banned subnet is excluded before expiry"
        );
        queue_address_candidates(&maintenance, 10_001, until, 0);
        assert_eq!(
            rx.len(),
            1,
            "expiry uses the supplied tick, not a later wall clock read"
        );
    }

    #[test]
    fn shutdown_releases_parked_automatic_claims_before_restart() {
        let service = P2pService::new(
            P2pServiceConfig {
                outbound_full_relay_slots: 0,
                outbound_block_relay_slots: 0,
                allow_local_addresses: true,
                dns_seeds_enabled: false,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let address = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        let now = crate::addrman::now();
        service.address_book.learn_dns("seed", &[address], now);
        service.address_book.queued(address);
        service
            .outbound_tx
            .try_send(OutboundDial::auto(address).into())
            .expect("queue");
        let outbound_rx = service.outbound_rx.lock().clone();
        service
            .start(
                None,
                None,
                &idle_ready(),
                crate::listener::ListenerExtras::default(),
            )
            .expect("start");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !outbound_rx.is_empty() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            outbound_rx.is_empty(),
            "worker must have parked the request"
        );
        assert_eq!(service.address_book.pending_count_excluding(&[]), 1);
        service.shutdown();
        service
            .join(Instant::now() + Duration::from_secs(10))
            .expect("join");
        assert_eq!(service.address_book.pending_count_excluding(&[]), 0);
        assert_eq!(
            service
                .address_book
                .select(&[], &[], now, u64::MAX, |_| true),
            Some(address)
        );
        service.set_network_active(true);
        service
            .start(
                None,
                None,
                &idle_ready(),
                crate::listener::ListenerExtras::default(),
            )
            .expect("restart");
        service.shutdown();
        service
            .join(Instant::now() + Duration::from_secs(10))
            .expect("restarted join");
    }

    #[test]
    fn manual_dial_cannot_release_an_automatic_claim_and_reaper_releases_only_its_owner() {
        let table = Arc::new(crate::PeerTable::new());
        let (headers, _) = crossbeam_channel::bounded(1);
        let (blocks, _) = crossbeam_channel::bounded(1);
        let mut shared = crate::listener::ConnectionShared::new(
            table,
            BannedReader::fixture_empty(),
            Arc::new(crate::NetworkActivity::from_shared(Arc::new(
                AtomicBool::new(true),
            ))),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            None,
            Magic::REGTEST,
            headers,
            blocks,
            None,
            None,
            crate::listener::ListenerExtras::default(),
        );
        let book = crate::addrman::AddressBook::open(None, [1; 4], true, None);
        shared.address_book = Some(book.clone());
        let address = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        book.queued(address);
        let mut active = HashMap::from([(address, ActiveOutbound::Pinned)]);
        let mut handles = Vec::new();
        spawn_outbound_dial(
            OutboundDial::pinned(address).into(),
            &shared,
            &mut active,
            &mut handles,
            1,
            0,
            false,
            DEFAULT_MAX_PEER_CONNECTIONS,
        );
        assert_eq!(
            book.pending_count_excluding(&[]),
            1,
            "manual duplicate must not clear the automatic owner"
        );
        for manual in [true, false] {
            active.insert(
                address,
                if manual {
                    ActiveOutbound::Pinned
                } else {
                    ActiveOutbound::Automatic(crate::PeerRole::FullRelay)
                },
            );
            handles.push((address, thread::spawn(|| Ok(()))));
            let deadline = Instant::now() + Duration::from_secs(5);
            while !handles.is_empty() && Instant::now() < deadline {
                let _ = reap_finished_outbound_connections(&mut active, &mut handles, &book);
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(handles.len(), 0);
            assert_eq!(book.pending_count_excluding(&[]), usize::from(manual));
        }
    }

    #[test]
    fn anchors_require_automatic_block_relay_and_demonstrated_chain_evidence() {
        let book = crate::addrman::AddressBook::open(None, [1; 4], true, None);
        let table = crate::PeerTable::new();
        let mut leases = Vec::new();
        for port in 1..=4_u16 {
            let address = PeerEndpoint::from((Ipv4Addr::LOCALHOST, port));
            let (sender, _receiver) = crossbeam_channel::unbounded();
            let lease = match port {
                1 | 2 => crate::PeerLease::new_block_relay(sender),
                3 => crate::PeerLease::new_manual(sender, crate::PeerRole::BlockRelayOnly),
                _ => crate::PeerLease::new(sender),
            };
            let version = crate::handshake::version_message(
                1,
                1_000_000,
                crate::PeerRole::FullRelay,
                ServiceFlags::NETWORK | ServiceFlags::WITNESS,
                bitcoin_rs_consensus::primitives::USER_AGENT,
            );
            let info = crate::PeerInfo::outbound_from_version(
                address,
                address
                    .socket_addr()
                    .unwrap_or_else(|| panic!("expected IP fixture")),
                &version,
                10_000,
                10_000,
                Arc::new(crate::PeerCounters::default()),
            );
            table.register(address, lease.clone());
            assert!(table.publish_info(address, &lease, info));
            if port != 1 {
                assert!(table.note_announced_tip(
                    lease.source(Some(address)),
                    bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[7; 32]),
                    Some(2)
                ));
            }
            leases.push(lease);
        }
        assert_eq!(
            anchor_peers(&table, &book),
            vec![PeerEndpoint::from((Ipv4Addr::LOCALHOST, 2))]
        );
        leases[1].cancel();
        assert_eq!(anchor_peers(&table, &book), Vec::<PeerEndpoint>::new());
    }

    #[test]
    fn anchor_dials_prefer_block_slots_without_displacing_manual_roles() {
        let table = crate::PeerTable::new();
        let address = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        let anchor = OutboundDial {
            purpose: DialPurpose::Anchor,
            ..OutboundDial::auto(address)
        };
        assert_eq!(
            dial_outbound_role(&anchor, &table, &HashMap::new(), 8, 2, false),
            crate::PeerRole::BlockRelayOnly
        );
        assert_eq!(
            dial_outbound_role(
                &OutboundDial::pinned(address),
                &table,
                &HashMap::new(),
                8,
                2,
                false
            ),
            crate::PeerRole::FullRelay
        );
        let mut pending = HashMap::new();
        pending.insert(address, ActiveOutbound::Probe);
        assert!(
            has_automatic_outbound_capacity(&pending, 1, false),
            "a probe does not consume a steady slot"
        );
        assert_eq!(
            next_outbound_role(&table, &pending, 0, 1, false),
            crate::PeerRole::BlockRelayOnly
        );
    }

    #[test]
    fn anchor_queue_preserves_diversity_and_releases_a_saturated_attempt() {
        let (mut maintenance, _, _shutdown) = maintenance_fixture(2);
        let (sender, receiver) = crossbeam_channel::bounded(1);
        maintenance.outbound_tx = sender;
        let book = crate::addrman::AddressBook::open(None, [1; 4], false, None);
        maintenance.address_book = Arc::clone(&book);
        let first: PeerEndpoint = "8.1.1.1:8333".parse().expect("first");
        let other: PeerEndpoint = "9.2.1.1:8333".parse().expect("other");
        for addr in [first, other] {
            book.learn_dns("seed", &[addr], 10_000);
            book.succeeded(addr, 9, 10_001);
        }
        book.remember_anchors(&[first, other], 10_001);
        let mut anchors: VecDeque<_> = book.take_restart_anchors(10_002).into();
        let mut current = None;
        let mut active = Vec::new();
        maintenance
            .outbound_tx
            .try_send(OutboundDial::pinned(first).into())
            .expect("saturate");
        assert_eq!(
            queue_restart_anchors(
                &maintenance,
                &mut anchors,
                &mut current,
                &mut active,
                10_002
            ),
            2
        );
        assert!(book.anchor_eligible(first, &[], 10_002));
        assert!(receiver.try_recv().expect("drain").dial.manual);
        queue_restart_anchors(
            &maintenance,
            &mut anchors,
            &mut current,
            &mut active,
            10_002,
        );
        assert_eq!(receiver.try_recv().expect("first").dial.addr, first);
        assert!(book.anchor_dispatched(first));
        let _lease = register_ready_block_peer(&maintenance.peer_table, first);
        queue_restart_anchors(
            &maintenance,
            &mut anchors,
            &mut current,
            &mut active,
            10_003,
        );
        assert_eq!(
            receiver.try_recv().expect("diverse second").dial.addr,
            other
        );
        assert_eq!(anchors, VecDeque::<PeerEndpoint>::new());
        book.defer_anchor(other);
        book.return_restart_anchors(10_004);
        assert_eq!(book.take_restart_anchors(10_004), vec![other]);
        maintenance.manual_nodes.write().push(ManualNode {
            dial: OutboundDial::pinned(other),
            name: other.to_string(),
        });
        let mut pinned = VecDeque::from(vec![other]);
        queue_restart_anchors(
            &maintenance,
            &mut pinned,
            &mut None,
            &mut Vec::new(),
            10_004,
        );
        assert!(receiver.try_recv().is_err());
        book.return_restart_anchors(10_004);
        assert!(!book.is_pending(other));
    }

    #[test]
    fn a_queued_or_registered_probe_never_occupies_a_steady_outbound_slot() {
        for registered in [false, true] {
            let (maintenance, receiver, _shutdown) = maintenance_fixture(1);
            let book = &maintenance.address_book;
            let probe = book
                .select(&[], &[], 10_000, u64::MAX, |_| true)
                .expect("probe candidate");
            assert!(book.queued_feeler(probe));
            book.attempt_failed(probe, 10_000);
            assert_eq!(book.pending_count_excluding(&[]), 0);
            let (sender, _receiver) = crossbeam_channel::unbounded();
            let lease = crate::PeerLease::new_block_relay(sender);
            if registered {
                maintenance.peer_table.register(probe, lease.clone());
            }
            queue_address_candidates(
                &maintenance,
                10_001,
                SystemTime::UNIX_EPOCH + Duration::from_secs(10_001),
                0,
            );
            let regular = receiver
                .try_recv()
                .expect("the vacant steady slot is filled while probe is in flight")
                .dial;
            assert_ne!(regular.addr, probe);
            assert_eq!(regular.purpose, DialPurpose::Regular);
            queue_address_candidates(
                &maintenance,
                10_002,
                SystemTime::UNIX_EPOCH + Duration::from_secs(10_002),
                0,
            );
            assert!(
                receiver.try_recv().is_err(),
                "the steady claim itself still fills its slot"
            );
            maintenance.peer_table.remove_current(probe, &lease);
            book.unqueue(probe);
            queue_address_candidates(
                &maintenance,
                10_003,
                SystemTime::UNIX_EPOCH + Duration::from_secs(10_003),
                0,
            );
            assert!(receiver.try_recv().is_err());
        }
    }
    #[test]
    fn mapped_manual_pins_exclude_all_automatic_dial_classes_without_rewriting_configuration() {
        let (maintenance, queue, _shutdown) = maintenance_fixture(4);
        let now = crate::addrman::now();
        for n in 1..100 {
            maintenance.address_book.learn_dns(
                "seed",
                &[PeerEndpoint::from(([8, n, 1, 1], 8333))],
                now,
            );
        }
        let book = &maintenance.address_book;
        let anchor = book
            .select(&[], &[], now, u64::MAX, |_| true)
            .expect("eligible ordinary candidate");
        book.succeeded(anchor, 9, now);
        book.remember_anchors(&[anchor], now);
        assert_eq!(book.take_restart_anchors(now), vec![anchor]);
        assert!(
            book.anchor_eligible(anchor, &[], now),
            "the anchor would otherwise be selectable"
        );
        assert!(
            book.feeler(&[], &[], now, |_| true).is_some(),
            "unproven probe candidates exist"
        );
        for n in 1..100 {
            let endpoint = PeerEndpoint::new(
                std::net::IpAddr::V6(Ipv4Addr::new(8, n, 1, 1).to_ipv6_mapped()),
                8333,
            );
            maintenance.manual_nodes.write().push(ManualNode {
                dial: OutboundDial::pinned(endpoint),
                name: endpoint.to_string(),
            });
        }
        queue_address_candidates(&maintenance, now, SystemTime::now(), 0);
        assert!(
            queue.try_recv().is_err(),
            "ordinary selection must honor a mapped spelling of a manual pin"
        );
        let mut anchors = VecDeque::from(vec![anchor]);
        queue_restart_anchors(&maintenance, &mut anchors, &mut None, &mut Vec::new(), now);
        assert!(
            queue.try_recv().is_err(),
            "anchor selection must honor mapped manual pins"
        );
        assert_eq!(anchors, VecDeque::<PeerEndpoint>::new());
        let (headers, _) = crossbeam_channel::bounded(1);
        let (blocks, _) = crossbeam_channel::bounded(1);
        let mut shared = crate::listener::ConnectionShared::new(
            Arc::clone(&maintenance.peer_table),
            maintenance.banned.clone(),
            Arc::new(crate::NetworkActivity::from_shared(Arc::new(
                AtomicBool::new(false),
            ))),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            None,
            Magic::REGTEST,
            headers,
            blocks,
            None,
            None,
            crate::listener::ListenerExtras::default(),
        );
        shared.address_book = Some(Arc::clone(book));
        let pins = maintenance.manual_nodes.read().clone();
        let mut active = HashMap::new();
        let mut handles = Vec::new();
        spawn_feeler(
            &shared,
            book,
            &pins,
            &mut active,
            &mut handles,
            DEFAULT_MAX_PEER_CONNECTIONS,
        );
        let spawned = handles.len();
        for (_, handle) in handles {
            let _ = handle.join();
        }
        assert_eq!(spawned, 0, "feeler selection must honor mapped manual pins");
        assert!(active.is_empty());
        assert!(
            maintenance
                .manual_nodes
                .read()
                .iter()
                .all(|node| node.dial.addr.is_ipv6()),
            "operator spelling is retained"
        );
        assert!(
            !is_manual_endpoint(&pins, PeerEndpoint::new(anchor.address(), 8334)),
            "a different port is a different endpoint"
        );
    }
    #[test]
    fn onlynet_prefilter_selects_no_forbidden_network_dial() {
        let (mut maintenance, queue, _shutdown) = maintenance_fixture(4);
        maintenance.routes.onlynet = vec![crate::NetworkLabel::Onion];
        let now = 10_000;
        queue_address_candidates(&maintenance, now, SystemTime::now(), 0);
        assert!(
            queue.try_recv().is_err(),
            "an IP-heavy book under onlynet=onion must queue no ordinary dial"
        );
        let book = &maintenance.address_book;
        let anchor = book
            .select(&[], &[], now, u64::MAX, |_| true)
            .expect("eligible ordinary candidate");
        book.succeeded(anchor, 9, now);
        book.remember_anchors(&[anchor], now);
        assert_eq!(book.take_restart_anchors(now), vec![anchor]);
        assert!(
            book.anchor_eligible(anchor, &[], now),
            "the anchor would otherwise be selectable"
        );
        let mut anchors = VecDeque::from(vec![anchor]);
        queue_restart_anchors(&maintenance, &mut anchors, &mut None, &mut Vec::new(), now);
        assert!(
            queue.try_recv().is_err(),
            "anchor selection must honor the route prefilter"
        );
    }
    fn register_ready_block_peer(table: &crate::PeerTable, addr: PeerEndpoint) -> crate::PeerLease {
        let (sender, _receiver) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new_block_relay(sender);
        let version = crate::handshake::version_message(
            1,
            0,
            crate::PeerRole::FullRelay,
            ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            bitcoin_rs_consensus::primitives::USER_AGENT,
        );
        let info = crate::PeerInfo::outbound_from_version(
            addr,
            addr.socket_addr()
                .unwrap_or_else(|| panic!("expected IP fixture")),
            &version,
            10_000,
            10_000,
            Arc::new(crate::PeerCounters::default()),
        );
        table.register(addr, lease.clone());
        assert!(table.publish_info(addr, &lease, info));
        assert!(table.note_announced_tip(
            lease.source(Some(addr)),
            bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[7; 32]),
            Some(1)
        ));
        lease
    }

    #[test]
    fn failed_first_anchor_retains_the_second_for_a_single_block_slot() {
        for target in [1, 2] {
            let (mut maintenance, queue, _shutdown) = maintenance_fixture(target);
            maintenance.block_slots = 1;
            let book = crate::addrman::AddressBook::open(None, [1; 4], false, None);
            maintenance.address_book = Arc::clone(&book);
            let first: PeerEndpoint = "8.1.1.1:8333".parse().expect("first");
            let second: PeerEndpoint = "9.2.1.1:8333".parse().expect("second");
            let full: PeerEndpoint = "11.3.1.1:8333".parse().expect("ordinary full relay");
            for addr in [first, second, full] {
                book.learn_dns("seed", &[addr], 10_000);
            }
            for addr in [first, second] {
                book.succeeded(addr, 9, 10_001);
            }
            book.remember_anchors(&[first, second], 10_001);
            let mut anchors: VecDeque<_> = book.take_restart_anchors(10_002).into();
            assert_eq!(
                book.pending_count_excluding(&[]),
                0,
                "standby reservations consume no steady capacity"
            );
            let mut current = None;
            let reserved = queue_restart_anchors(
                &maintenance,
                &mut anchors,
                &mut current,
                &mut Vec::new(),
                10_002,
            );
            assert_eq!(queue.try_recv().expect("first anchor").dial.addr, first);
            assert_eq!(
                book.pending_count_excluding(&[]),
                1,
                "only the queued first attempt consumes a slot"
            );
            assert!(book.anchor_dispatched(first));
            book.attempt_failed(first, 10_002);
            queue_address_candidates(
                &maintenance,
                10_002,
                SystemTime::UNIX_EPOCH + Duration::from_secs(10_002),
                reserved,
            );
            if target == 2 {
                let ordinary = queue
                    .try_recv()
                    .expect("the free full-relay slot remains usable")
                    .dial;
                assert_eq!(ordinary.addr, full);
                assert_eq!(ordinary.purpose, DialPurpose::Regular);
            }
            assert!(
                queue.try_recv().is_err(),
                "ordinary selection must not steal the second anchor"
            );
            assert!(
                !book.queued_feeler(second),
                "a racing feeler cannot claim a reserved anchor"
            );
            assert_eq!(anchors, VecDeque::from(vec![second]));
            book.unqueue(first);
            let reserved = queue_restart_anchors(
                &maintenance,
                &mut anchors,
                &mut current,
                &mut Vec::new(),
                10_003,
            );
            let fallback = queue.try_recv().expect("second persisted anchor").dial;
            assert_eq!(fallback.addr, second);
            assert_eq!(fallback.purpose, DialPurpose::Anchor);
            assert_eq!(
                dial_outbound_role(
                    &fallback,
                    &maintenance.peer_table,
                    &HashMap::new(),
                    target - 1,
                    1,
                    false
                ),
                crate::PeerRole::BlockRelayOnly
            );
            queue_address_candidates(
                &maintenance,
                10_003,
                SystemTime::UNIX_EPOCH + Duration::from_secs(10_003),
                reserved,
            );
            assert!(queue.try_recv().is_err());
        }
    }

    #[test]
    fn a_queued_anchor_waits_for_its_block_slot_without_blocking_a_full_slot() {
        let first: PeerEndpoint = "8.1.1.1:8333".parse().expect("first");
        let second: PeerEndpoint = "9.2.1.1:8333".parse().expect("second");
        let busy = HashMap::from([(
            first,
            ActiveOutbound::Automatic(crate::PeerRole::BlockRelayOnly),
        )]);
        assert!(
            !dial_has_capacity(
                &OutboundDial {
                    purpose: DialPurpose::Anchor,
                    ..OutboundDial::auto(second)
                },
                &busy,
                2,
                1,
                false
            ),
            "a queued anchor cannot oversubscribe a block slot"
        );
        assert!(dial_has_capacity(
            &OutboundDial::auto(second),
            &busy,
            2,
            1,
            false
        ));
    }

    #[test]
    fn shutdown_captures_anchors_before_cancelling_workers() {
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join("peers.dat");
        let service = P2pService::new(
            P2pServiceConfig {
                address_book_path: Some(path.clone()),
                magic: Magic::REGTEST,
                allow_local_addresses: true,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let addr = PeerEndpoint::from((Ipv4Addr::LOCALHOST, 8333));
        let now = crate::addrman::now();
        service.address_book.learn_dns("fixture", &[addr], now);
        service.address_book.succeeded(addr, 9, now);
        let lease = register_ready_block_peer(&service.peer_table, addr);
        *service.workers.lock() = Some(Workers::default());
        assert!(service.workers.lock().is_some());
        service.shutdown();
        assert!(lease.is_cancelled(), "shutdown must cancel live sessions");
        let restored =
            crate::addrman::AddressBook::open(Some(path), Magic::REGTEST.to_bytes(), true, None);
        assert_eq!(restored.take_restart_anchors(now), vec![addr]);
    }

    fn saved_book(path: &std::path::Path) -> sonic_rs::Value {
        let bytes = std::fs::read(path).expect("saved book");
        sonic_rs::from_slice(&bytes[..bytes.len() - 32]).expect("book JSON")
    }

    #[test]
    fn rejected_duplicates_preserve_active_feeler_and_dispatched_anchor_claims_until_join() {
        for feeler in [false, true] {
            let address: PeerEndpoint = "127.0.0.1:8333".parse().expect("address");
            let book = crate::addrman::AddressBook::open(None, [1; 4], true, None);
            book.learn_dns("seed", &[address], 10_000);
            if feeler {
                assert!(book.queued_feeler(address));
                assert!(
                    !book.queued(address),
                    "regular cannot acquire a feeler claim"
                );
            } else {
                book.succeeded(address, 9, 10_000);
                book.remember_anchors(&[address], 10_000);
                assert_eq!(book.take_restart_anchors(10_001), vec![address]);
                assert!(book.queue_anchor(address));
                assert!(book.anchor_dispatched(address));
            }
            let mut active = HashMap::from([(
                address,
                if feeler {
                    ActiveOutbound::Probe
                } else {
                    ActiveOutbound::Automatic(crate::PeerRole::BlockRelayOnly)
                },
            )]);
            let mut shared = crate::listener::ConnectionShared::new(
                Arc::new(crate::PeerTable::new()),
                BannedReader::fixture_empty(),
                Arc::new(crate::NetworkActivity::from_shared(Arc::new(
                    AtomicBool::new(false),
                ))),
                bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
                None,
                Magic::REGTEST,
                crossbeam_channel::bounded(1).0,
                crossbeam_channel::bounded(1).0,
                None,
                None,
                crate::listener::ListenerExtras::default(),
            );
            shared.address_book = Some(Arc::clone(&book));
            let mapped = PeerEndpoint::new(
                std::net::IpAddr::V6(std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
                8333,
            );
            let duplicate = OutboundDial::auto(mapped);
            let mut handles = Vec::new();
            spawn_outbound_dial(
                duplicate.into(),
                &shared,
                &mut active,
                &mut handles,
                1,
                1,
                false,
                125,
            );
            assert!(handles.is_empty());
            assert!(
                book.is_pending(address),
                "inactive duplicate must preserve active owner"
            );
            assert!(is_manual_endpoint(&[mapped], address));
            defer_rejected_dial(&duplicate, &book, &active);
            assert!(
                book.is_pending(address),
                "manual-policy rejection preserves active owner"
            );
            let mut parked = (0..MAX_PARKED_DIALS).map(|_| duplicate.into()).collect();
            assert!(!park_dial(&mut parked, duplicate.into(), &book, &active));
            assert!(book.is_pending(address), "overflow preserves active owner");
            assert_eq!(book.is_feeler(address), feeler);
            let worker_book = Arc::clone(&book);
            handles.push((
                address,
                thread::spawn(move || {
                    assert!(
                        worker_book.is_pending(address),
                        "claim remains through worker teardown"
                    );
                    Ok(())
                }),
            ));
            finish_outbound_epoch(parked, &active, handles, &book);
            assert!(!book.is_pending(address));
            assert!(
                book.take_restart_anchors(10_002).is_empty(),
                "dispatched anchor is never returned"
            );
        }
    }

    #[test]
    fn rejected_anchor_returns_original_metadata_and_releases_its_asmap_group() {
        let (mut maintenance, queue, _shutdown) = maintenance_fixture(1);
        let directory = tempfile::tempdir().expect("directory");
        let map = directory.path().join("asmap.raw");
        std::fs::write(
            &map,
            include_bytes!("../../../testdata/wire/data/asmap-source-quota-core-v31.1.raw"),
        )
        .expect("map");
        let base = directory.path().join("peers.dat");
        let path = directory.path().join("peers-01010101.dat");
        let book = crate::addrman::AddressBook::open(Some(base), [1; 4], false, Some(&map));
        maintenance.address_book = Arc::clone(&book);
        let anchor: PeerEndpoint = "8.8.0.1:8333".parse::<PeerEndpoint>().expect("anchor");
        let same_as: PeerEndpoint = "9.9.0.1:8333".parse::<PeerEndpoint>().expect("same ASN");
        book.learn_dns("seed", &[anchor], 10_000);
        book.succeeded(anchor, 9, 10_000);
        book.learn_dns("seed", &[same_as], 10_000);
        assert_eq!(
            book.select(&[], &[], 10_000, u64::MAX, |addr| addr == same_as),
            Some(same_as)
        );
        book.remember_anchors(&[anchor], 10_000);
        let mut anchors = book.take_restart_anchors(10_001).into();
        assert_eq!(
            book.select(&[], &[], 10_001, u64::MAX, |addr| addr == same_as),
            None
        );
        maintenance.banned = BannedReader::new(Arc::new(RwLock::new(vec![crate::BannedSubnet {
            subnet: "8.8.0.1/32".parse().expect("anchor ban"),
            banned_until: None,
            ban_created: SystemTime::now(),
            reason: String::new(),
        }])));
        queue_restart_anchors(
            &maintenance,
            &mut anchors,
            &mut None,
            &mut Vec::new(),
            10_002,
        );
        assert!(queue.try_recv().is_err());
        assert!(!book.is_pending(anchor));
        assert_eq!(
            book.select(&[], &[], 10_002, u64::MAX, |addr| addr == same_as),
            Some(same_as)
        );
        assert_eq!(saved_book(&path)["anchors"][0]["confirmed_at"], 10_000);
        assert_eq!(book.take_restart_anchors(10_003), vec![anchor]);
    }

    #[test]
    fn inactive_boot_preserves_anchors_and_shutdown_returns_queued_undispatched_payload() {
        let (mut maintenance, queue, shutdown) = maintenance_fixture(1);
        let directory = tempfile::tempdir().expect("directory");
        let base = directory.path().join("peers.dat");
        let path = directory.path().join("peers-01010101.dat");
        let book = crate::addrman::AddressBook::open(Some(base), [1; 4], false, None);
        maintenance.address_book = Arc::clone(&book);
        maintenance.network_active.store(false, Ordering::Release);
        let address: PeerEndpoint = "8.8.8.8:8333".parse().expect("address");
        let now = crate::addrman::now();
        book.learn_dns("seed", &[address], now);
        book.succeeded(address, 9, now);
        book.remember_anchors(&[address], now);
        book.save();
        let original = std::fs::read(&path).expect("original");
        let maintenance = Arc::new(maintenance);
        let worker_maintenance = Arc::clone(&maintenance);
        let worker = thread::spawn(move || run_address_maintenance(&worker_maintenance));
        assert!(queue.recv_timeout(Duration::from_millis(250)).is_err());
        assert!(!book.is_pending(address));
        assert_eq!(std::fs::read(&path).expect("inactive book"), original);
        maintenance.network_active.store(true, Ordering::Release);
        let queued = queue
            .recv_timeout(Duration::from_secs(3))
            .expect("first active anchor")
            .dial;
        assert_eq!(queued.addr, address);
        assert_eq!(queued.purpose, DialPurpose::Anchor);
        assert!(book.is_pending(address));
        shutdown.trigger();
        worker.join().expect("maintenance shutdown");
        assert!(!book.is_pending(address));
        assert!(
            !book.anchor_dispatched(address),
            "stale queued endpoint cannot dispatch after return"
        );
        assert_eq!(saved_book(&path)["anchors"][0]["confirmed_at"], now);
        assert_eq!(book.take_restart_anchors(now), vec![address]);
    }
    struct ServiceTip {
        time: std::sync::atomic::AtomicU32,
        pause: Mutex<Option<(Sender<()>, Receiver<()>)>>,
    }
    impl crate::ChainQuery for ServiceTip {
        fn stale_tip_announcement(
            &self,
            _: bitcoin_rs_consensus::primitives::Hash256,
            _: &[bitcoin_rs_consensus::primitives::Hash256],
        ) -> Option<crate::dispatch::StaleTipHeaders> {
            None
        }
        fn headers_after(
            &self,
            _: &[bitcoin_rs_consensus::primitives::BlockHash],
            _: bitcoin_rs_consensus::primitives::BlockHash,
            _: usize,
        ) -> Vec<bitcoin_rs_consensus::primitives::Header> {
            Vec::new()
        }
        fn serve_inventory_blocks(
            &self,
            _: &[bitcoin::p2p::message_blockdata::Inventory],
            _: Option<u64>,
            _: &dyn Fn() -> bool,
            _: &mut dyn FnMut(crate::Message) -> Result<(), crate::PeerError>,
        ) -> Result<crate::dispatch::InventoryServing, crate::PeerError> {
            Ok(crate::dispatch::InventoryServing::default())
        }
        fn block_transactions(
            &self,
            _: &bitcoin::bip152::BlockTransactionsRequest,
            _: Option<u64>,
            _: &dyn Fn() -> bool,
        ) -> Result<Option<crate::Message>, crate::PeerError> {
            Ok(None)
        }
        fn best_block_time(&self) -> Option<u32> {
            let pause = self.pause.lock().take();
            if let Some((entered, release)) = pause {
                entered.send(()).expect("query entered");
                release
                    .recv_timeout(Duration::from_secs(5))
                    .expect("release query");
            }
            Some(self.time.load(Ordering::Acquire))
        }
    }

    #[test]
    fn ordinary_queue_rechecks_services_and_tip_before_dispatch_and_tcp() {
        for tip_changes in [false, true] {
            let server = TcpListener::bind("127.0.0.1:0").expect("listener");
            server.set_nonblocking(true).expect("nonblocking");
            let address = server.local_addr().expect("address");
            let now = crate::addrman::now();
            let tip = Arc::new(ServiceTip {
                time: std::sync::atomic::AtomicU32::new(
                    u32::try_from(now - 143 * 600).expect("tip time"),
                ),
                pause: Mutex::new(None),
            });
            let query: Arc<dyn crate::ChainQuery> = tip.clone();
            let book = crate::addrman::AddressBook::open(None, [1; 4], true, None);
            book.learn_dns("seed", &[address.into()], now);
            book.succeeded(address.into(), if tip_changes { 1032 } else { 9 }, now);
            let (mut maintenance, queue, _shutdown) = maintenance_fixture(1);
            maintenance.address_book = Arc::clone(&book);
            maintenance.chain_query = Some(Arc::clone(&query));
            queue_address_candidates(&maintenance, now, SystemTime::now(), 0);
            let candidate = queue.try_recv().expect("eligible candidate is queued");
            let mut parked = VecDeque::new();
            assert!(park_dial(&mut parked, candidate, &book, &HashMap::new()));
            if tip_changes {
                tip.time.store(
                    u32::try_from(now - 144 * 600).expect("older tip"),
                    Ordering::Release,
                );
            } else {
                book.set_services(address.into(), 1);
            }
            let mut shared = crate::listener::ConnectionShared::new(
                Arc::clone(&maintenance.peer_table),
                BannedReader::fixture_empty(),
                Arc::new(crate::NetworkActivity::from_shared(Arc::new(
                    AtomicBool::new(true),
                ))),
                bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
                None,
                Magic::REGTEST,
                crossbeam_channel::bounded(1).0,
                crossbeam_channel::bounded(1).0,
                Some(query),
                None,
                crate::listener::ListenerExtras::default(),
            );
            shared.address_book = Some(Arc::clone(&book));
            let mut active = HashMap::new();
            let mut handles = Vec::new();
            spawn_outbound_dial(
                parked.pop_front().expect("parked dial"),
                &shared,
                &mut active,
                &mut handles,
                1,
                0,
                false,
                125,
            );
            assert_eq!(
                handles.len(),
                0,
                "stale parked metadata never starts a worker"
            );
            assert!(
                !book.is_pending(address.into()),
                "rejected ordinary claim is released"
            );
            let result = crate::listener::spawn_outbound_connection(
                address.into(),
                shared,
                crate::PeerRole::FullRelay,
            )
            .join()
            .expect("thread");
            assert!(
                matches!(
                    result,
                    Err(crate::PeerError::Protocol(
                        "outbound peer lacks desirable services"
                    ))
                ),
                "final listener admission must independently recheck"
            );
            assert!(
                matches!(server.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
                "no TCP connection reached the listener"
            );
        }
    }

    #[test]
    fn ordinary_selection_skips_known_incomplete_peer_and_anchor_return_preserves_age() {
        let (mut maintenance, queue, _shutdown) = maintenance_fixture(1);
        let directory = tempfile::tempdir().expect("directory");
        let book = crate::addrman::AddressBook::open(
            Some(directory.path().join("peers.dat")),
            [1; 4],
            false,
            None,
        );
        maintenance.address_book = Arc::clone(&book);
        let bad: PeerEndpoint = "8.8.8.8:8333".parse().expect("incomplete");
        let healthy: PeerEndpoint = "9.9.9.9:8333".parse().expect("healthy");
        book.learn_dns("seed", &[bad, healthy], 10_000);
        book.succeeded(bad, 9, 10_000);
        book.succeeded(healthy, 9, 10_000);
        book.remember_anchors(&[bad], 10_000);
        let mut anchors = book.take_restart_anchors(10_001).into();
        book.set_services(bad, 1);
        queue_restart_anchors(
            &maintenance,
            &mut anchors,
            &mut None,
            &mut Vec::new(),
            10_002,
        );
        assert!(queue.try_recv().is_err());
        assert!(!book.is_pending(bad));
        assert_eq!(
            saved_book(&directory.path().join("peers-01010101.dat"))["anchors"][0]["confirmed_at"],
            10_000
        );
        queue_address_candidates(
            &maintenance,
            10_002,
            SystemTime::UNIX_EPOCH + Duration::from_secs(10_002),
            0,
        );
        assert_eq!(
            queue
                .try_recv()
                .expect("healthy ordinary candidate")
                .dial
                .addr,
            healthy
        );
    }
    #[test]
    fn disable_during_outbound_tip_query_refuses_registration_before_handshake() {
        let directory = tempfile::tempdir().expect("directory");
        let service = Arc::new(P2pService::new(
            P2pServiceConfig {
                address_book_path: Some(directory.path().join("peers.dat")),
                allow_local_addresses: true,
                dns_seeds_enabled: false,
                magic: Magic::REGTEST,
                ..P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        let server = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = server.local_addr().expect("address");
        let now = crate::addrman::now();
        service
            .address_book
            .learn_dns("loopback", &[address.into()], now);
        service.address_book.set_services(address.into(), 9);
        let (entered, entered_rx) = crossbeam_channel::bounded(1);
        let (release, release_rx) = crossbeam_channel::bounded(1);
        let query: Arc<dyn crate::ChainQuery> = Arc::new(ServiceTip {
            time: std::sync::atomic::AtomicU32::new(u32::try_from(now).expect("tip time")),
            pause: Mutex::new(Some((entered, release_rx))),
        });
        let ready = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ready_count = Arc::clone(&ready);
        let mut shared = crate::listener::ConnectionShared::new(
            Arc::clone(&service.peer_table),
            service.banned_reader(),
            Arc::new(crate::NetworkActivity::from_shared(Arc::clone(
                &service.network_active,
            ))),
            service.session_cancel.lock().reader(),
            Some(Arc::new(move |_| {
                ready_count.fetch_add(1, Ordering::Relaxed);
            })),
            Magic::REGTEST,
            crossbeam_channel::bounded(1).0,
            crossbeam_channel::bounded(1).0,
            Some(query),
            None,
            crate::listener::ListenerExtras::default(),
        );
        shared.address_book = Some(Arc::clone(&service.address_book));
        let worker = crate::listener::spawn_outbound_connection(
            address.into(),
            shared,
            crate::PeerRole::FullRelay,
        );
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("passed early activity check, paused before TCP");
        let disabling_service = Arc::clone(&service);
        let (disabled_tx, disabled_rx) = crossbeam_channel::bounded(1);
        let disable = thread::spawn(move || {
            disabling_service.set_network_active(false);
            disabled_tx.send(()).expect("disabled");
        });
        let disabled = disabled_rx.recv_timeout(Duration::from_secs(5));
        release.send(()).expect("release metadata query");
        disable.join().expect("disable worker");
        let (mut remote, _) = server.accept().expect("TCP can complete after disable");
        remote
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        let mut byte = [0];
        let received = std::io::Read::read(&mut remote, &mut byte);
        let _ = remote.shutdown(std::net::Shutdown::Both);
        drop(remote);
        let result = worker.join().expect("outbound worker");
        disabled.expect("disable does not wait for socket I/O or metadata query");
        assert_eq!(received.expect("closed without handshake"), 0);
        assert!(
            matches!(
                result,
                Err(crate::PeerError::Protocol(
                    "transport or network unavailable"
                ))
            ),
            "unexpected outbound result: {result:?}"
        );
        assert_eq!(service.peer_table.sessions().len(), 0);
        assert_eq!(ready.load(Ordering::Relaxed), 0);
        service.address_book.save();
        let record = &saved_book(&directory.path().join("peers-fabfb5da.dat"))["records"][0];
        assert_eq!(record["last_success"], 0);
        assert_eq!(record["tried"], false);
    }

    #[test]
    fn workers_teardown_cleans_resources_and_cancels_sessions() {
        let peer_table = Arc::new(crate::PeerTable::new());
        let addresses = Mutex::new(vec![crate::PeerEndpoint::Ip(SocketAddr::from((
            [127, 0, 0, 1],
            8333,
        )))]);
        let overlay_shutdown = Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new());
        let session_cancel = Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new());
        let mut workers = Workers::new(
            bitcoin_rs_consensus::latch::LatchWriter::new(),
            Arc::clone(&overlay_shutdown),
            Arc::clone(&session_cancel),
        );
        let shutdown = workers.shutdown.reader();

        let thread_shutdown = shutdown.clone();
        let handle = thread::spawn(move || {
            let _ = thread_shutdown.closed().recv();
            Ok(())
        });
        workers.listeners.push(handle);

        assert!(!shutdown.is_triggered());
        assert!(!session_cancel.reader().is_triggered());
        assert!(!overlay_shutdown.reader().is_triggered());
        assert!(!addresses.lock().is_empty());

        workers.teardown(
            &peer_table,
            &addresses,
            Instant::now() + Duration::from_secs(10),
        );

        assert!(shutdown.is_triggered());
        assert!(session_cancel.reader().is_triggered());
        assert!(overlay_shutdown.reader().is_triggered());
        assert!(addresses.lock().is_empty());
        assert!(workers.listeners.is_empty());
    }

    #[test]
    fn bootstrap_fixed_peer_endpoints_valid_typed_endpoints_bypass_resolver() {
        let network_active = AtomicBool::new(true);
        let peer_table = crate::PeerTable::new();
        let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded();

        let good_tor_payload =
            bitcoin_rs_consensus::primitives::endpoint::tor_v3_payload(&[7u8; 32]);
        let valid_onion = format!(
            "{}.onion:8333",
            bitcoin_rs_consensus::primitives::endpoint::base32_encode(&good_tor_payload)
        );
        let valid_i2p = format!("{}.b32.i2p:8333", "a".repeat(52));

        let mut resolve_calls = 0;
        let valid_overlay_targets = vec![valid_onion, valid_i2p];
        bootstrap_fixed_peer_endpoints(
            &network_active,
            &peer_table,
            &outbound_tx,
            &valid_overlay_targets,
            |_host| {
                resolve_calls += 1;
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], 8333))])
            },
        );
        assert_eq!(
            resolve_calls, 0,
            "injected resolver must remain untouched for valid overlay targets"
        );
        assert!(matches!(
            outbound_rx.try_recv().expect("valid onion dial").addr,
            crate::PeerEndpoint::TorV3 { .. }
        ));
        assert!(matches!(
            outbound_rx.try_recv().expect("valid i2p dial").addr,
            crate::PeerEndpoint::I2p { .. }
        ));

        bootstrap_fixed_peer_endpoints(
            &network_active,
            &peer_table,
            &outbound_tx,
            &["127.0.0.1:8333".to_owned()],
            |_host| {
                resolve_calls += 1;
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], 8333))])
            },
        );
        assert_eq!(
            resolve_calls, 0,
            "injected resolver must remain untouched for direct IP"
        );
        assert_eq!(
            outbound_rx.try_recv().expect("direct ip dial").addr,
            crate::PeerEndpoint::Ip(SocketAddr::from(([127, 0, 0, 1], 8333)))
        );
    }

    fn malformed_reserved_overlay_targets_testdata() -> Vec<String> {
        let good_tor_payload =
            bitcoin_rs_consensus::primitives::endpoint::tor_v3_payload(&[7u8; 32]);
        let valid_onion = format!(
            "{}.onion:8333",
            bitcoin_rs_consensus::primitives::endpoint::base32_encode(&good_tor_payload)
        );
        let valid_i2p = format!("{}.b32.i2p:8333", "a".repeat(52));

        let mut bad_payload = good_tor_payload;
        bad_payload[32] ^= 1;
        let invalid_checksum_onion = format!(
            "{}.onion:8333",
            bitcoin_rs_consensus::primitives::endpoint::base32_encode(&bad_payload)
        );
        let good_b32 = bitcoin_rs_consensus::primitives::endpoint::base32_encode(&good_tor_payload);

        vec![
            invalid_checksum_onion,
            "abc.onion:8333".to_owned(),
            format!("{}.b32.i2p:8333", "a".repeat(51)),
            format!("{}.b32.i2p:8333", "a".repeat(53)),
            format!("{good_b32}.onion:notaport"),
            format!("{good_b32}.onion:0"),
            format!("{good_b32}.onion:99999"),
            format!("{good_b32}.onion"),
            format!("{}.b32.i2p", "a".repeat(52)),
            valid_onion.to_uppercase(),
            valid_i2p.to_uppercase(),
            format!("{good_b32}.onion.:8333"),
            format!("{good_b32}.onion."),
            format!("{}.b32.i2p.:8333", "a".repeat(52)),
            format!("{}.b32.i2p.", "a".repeat(52)),
            "foo.i2p:8333".to_owned(),
            "foo.i2p".to_owned(),
            "FOO.I2P:8333".to_owned(),
            "foo.I2P:8333".to_owned(),
            "foo.i2p.:8333".to_owned(),
            "foo.i2p.".to_owned(),
            "b32.i2p:8333".to_owned(),
            "b32.i2p".to_owned(),
            "B32.I2P:8333".to_owned(),
            "b32.i2p.:8333".to_owned(),
            "b32.i2p.".to_owned(),
            "onion.:8333".to_owned(),
            "onion.".to_owned(),
            "ONION.:8333".to_owned(),
            "i2p.:8333".to_owned(),
            "i2p.".to_owned(),
            "I2P.:8333".to_owned(),
        ]
    }

    #[test]
    fn bootstrap_fixed_peer_endpoints_malformed_reserved_overlay_names_bypass_resolver() {
        let network_active = AtomicBool::new(true);
        let peer_table = crate::PeerTable::new();
        let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded();

        let rejected_overlay_targets = malformed_reserved_overlay_targets_testdata();

        let mut resolve_calls = 0;
        bootstrap_fixed_peer_endpoints(
            &network_active,
            &peer_table,
            &outbound_tx,
            &rejected_overlay_targets,
            |_host| {
                resolve_calls += 1;
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], 8333))])
            },
        );
        assert_eq!(
            resolve_calls, 0,
            "injected resolver must remain untouched for rejected overlay targets"
        );
        assert!(
            outbound_rx.try_recv().is_err(),
            "no dial should be generated for rejected overlay targets"
        );
    }

    #[test]
    fn bootstrap_fixed_peer_endpoints_ordinary_dns_and_lan_use_resolver() {
        let network_active = AtomicBool::new(true);
        let peer_table = crate::PeerTable::new();
        let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded();

        let ordinary_hostnames = vec![
            "seed.bitcoin.sipa.be:8333".to_owned(),
            "fakeb32.i2p.org:8333".to_owned(),
            "onion:8333".to_owned(),
            "i2p:8333".to_owned(),
        ];
        let expected_addr = SocketAddr::from(([192, 0, 2, 42], 8333));
        let mut resolve_calls = 0;
        bootstrap_fixed_peer_endpoints(
            &network_active,
            &peer_table,
            &outbound_tx,
            &ordinary_hostnames,
            |_host| {
                resolve_calls += 1;
                Ok(vec![expected_addr])
            },
        );
        assert_eq!(
            resolve_calls, 4,
            "injected resolver must be called for ordinary DNS and LAN hostnames"
        );
        for _ in 0..4 {
            assert_eq!(
                outbound_rx.try_recv().expect("dns dial").addr,
                crate::PeerEndpoint::Ip(expected_addr)
            );
        }
    }

    #[test]
    fn bootstrap_fixed_peer_endpoints_queue_and_cancellation() {
        let peer_table = crate::PeerTable::new();

        let network_inactive = AtomicBool::new(false);
        let (outbound_tx, outbound_rx) = crossbeam_channel::unbounded();
        let mut resolve_calls = 0;
        bootstrap_fixed_peer_endpoints(
            &network_inactive,
            &peer_table,
            &outbound_tx,
            &[
                "seed.bitcoin.sipa.be:8333".to_owned(),
                "127.0.0.1:8333".to_owned(),
            ],
            |_host| {
                resolve_calls += 1;
                Ok(vec![SocketAddr::from(([192, 0, 2, 42], 8333))])
            },
        );
        assert_eq!(resolve_calls, 0);
        assert!(outbound_rx.try_recv().is_err());

        let network_active = AtomicBool::new(true);
        let (bounded_tx, bounded_rx) = crossbeam_channel::bounded(1);
        bootstrap_fixed_peer_endpoints(
            &network_active,
            &peer_table,
            &bounded_tx,
            &["127.0.0.1:8333".to_owned(), "127.0.0.2:8333".to_owned()],
            |_host| Ok(vec![SocketAddr::from(([127, 0, 0, 1], 8333))]),
        );
        assert!(bounded_rx.try_recv().is_ok());
        assert!(bounded_rx.try_recv().is_err());
    }
}
