use std::collections::{HashMap, VecDeque};
use std::io::{self, Read as _};
use std::net::SocketAddr;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bitcoin_rs_consensus::latch::{LatchReader, LatchWriter};
use bitcoin_rs_wire::mining::MiningControl;
use bitcoin_rs_wire::mining::pool::ledger::MinerId;
use bitcoin_rs_wire::mining::pool::stratum::sv1::{ConnectionLimiter, ConnectionPermit};
use bitcoin_rs_wire::mining::pool::stratum::sv2::{
    AdmitError, AuthorityKeypair, BlockSubmission, Connection, ERROR_CODE_POOL_BUSY,
    ERROR_CODE_SHARE_NOT_RECORDED, ERROR_CODE_SUBMIT_SHARES_STALE_SHARE, Event, Limits,
    MAX_FEED_LEN, PendingBlock, ServerConfig,
};
use bitcoin_rs_wire::mining::pool::{BlockStatus, PoolCore, RecordOutcome, ShareTarget};
use crossbeam_channel::{Receiver, Sender};
use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Token, Waker};

use super::authority;
use super::ledger::{BlockRecordOutcome, BlockRecordPermit, DeferredCharge, LedgerHost};
use crate::config::PoolConfig;
use crate::run::RunError;

const CERTIFICATE_VALIDITY: Duration = Duration::new(86_400, 0);
const SHARDS: usize = 2;
const ADMISSION_QUEUE: usize = 32;
const ADMISSION_BATCH: usize = 8;
const READY_BATCH: usize = 64;
const WRITE_QUANTUM: usize = 16 * 1024;
const WAKE: Token = Token(0);
const MAINTENANCE_INTERVAL: Duration = Duration::from_millis(100);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
const JOIN_POLL_INTERVAL: Duration = Duration::from_millis(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);

struct DeferredBlock {
    submission: BlockSubmission,
    recovery: Option<BlockRecovery>,
}

struct BlockRecovery {
    pending: PendingBlock,
    attempts: u32,
    _charge: DeferredCharge,
}

const DEFERRED_RESUBMIT_ATTEMPTS: u32 = 5;

struct BlockPipeline<'a> {
    permit: &'a mut Option<BlockRecordPermit>,
    deferred: &'a mut VecDeque<DeferredBlock>,
}

fn settle_one_deferred(
    mut entry: DeferredBlock,
    ledger: &LedgerHost,
    control: &dyn MiningControl,
    connection: &mut Connection,
    core: &PoolCore,
) -> Option<DeferredBlock> {
    if !matches!(
        ledger.found_block_recorded(entry.submission.receipt().hash),
        Ok(true)
    ) {
        return Some(entry);
    }
    if entry.submission.receipt().status() == BlockStatus::Undetermined
        && let Some(recovery) = &mut entry.recovery
        && recovery.attempts < DEFERRED_RESUBMIT_ATTEMPTS
    {
        recovery.attempts += 1;
        entry.submission = recovery.pending.submit(control).unwrap_or(entry.submission);
        if entry.submission.receipt().status() == BlockStatus::Applied {
            core.invalidate_active();
        }
    }
    let reply = match entry.submission.receipt().status() {
        BlockStatus::Applied => connection.confirm_block(&entry.submission),
        BlockStatus::Rejected if entry.submission.receipt().is_stale_parent() => {
            connection.reject_block(&entry.submission, ERROR_CODE_SUBMIT_SHARES_STALE_SHARE)
        }
        BlockStatus::Rejected => {
            connection
                .session_mut()
                .resume_block_timeout(&entry.submission);
            return None;
        }
        BlockStatus::Undetermined => {
            if entry
                .recovery
                .as_ref()
                .is_none_or(|recovery| recovery.attempts < DEFERRED_RESUBMIT_ATTEMPTS)
            {
                return Some(entry);
            }
            connection.reject_block(&entry.submission, ERROR_CODE_POOL_BUSY)
        }
    };
    reply.err().map(|_| entry)
}

pub(crate) struct Sv2Service {
    cancel: LatchWriter,
    listener: Option<JoinHandle<()>>,
    workers: Vec<JoinHandle<()>>,
    worker_panicked: bool,
}

impl Sv2Service {
    pub(crate) fn stop(&self) {
        self.cancel.trigger();
    }

    pub(crate) fn stop_join(&mut self, deadline: Instant) -> Result<(), RunError> {
        self.stop();
        wait_until_finished(self.listener.as_ref(), deadline, "SV2 listener")?;
        while self.workers.iter().any(|worker| !worker.is_finished()) {
            if Instant::now() >= deadline {
                return Err(RunError::PoolSv2ConnectionJoinTimeout);
            }
            thread::sleep(
                JOIN_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        let listener_panicked = self.listener.take().is_some_and(|h| h.join().is_err());
        for worker in self.workers.drain(..) {
            if worker.join().is_err() {
                self.worker_panicked = true;
                log::warn!("SV2 connection worker panicked");
            }
        }
        if listener_panicked {
            return Err(RunError::PoolSv2ListenerPanicked);
        }
        if self.worker_panicked {
            return Err(RunError::PoolSv2ConnectionPanicked);
        }
        Ok(())
    }

    pub(crate) fn abandon(&mut self) {
        self.stop();
        let _listener = self.listener.take();
        self.workers.clear();
    }
}

impl Drop for Sv2Service {
    fn drop(&mut self) {
        self.stop();
        if let Some(listener) = self.listener.take() {
            let _ = listener.join();
        }
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn make_server_config(ledger: Arc<LedgerHost>, initial_target: ShareTarget) -> ServerConfig {
    let admit_user = Arc::new(move |identity: &[u8]| {
        let login = std::str::from_utf8(identity).map_err(|_| AdmitError::InvalidIdentity)?;
        ledger
            .account(login)
            .map(|_| ())
            .ok_or(AdmitError::UnknownUser)
    });
    let mut server_config = ServerConfig::new(initial_target);
    server_config.limits = Limits {
        max_frame_payload: 8 * 1024,
        max_channels: 8,
        max_jobs_per_channel: 16,
        max_pending_acks: 16,
        pending_ack_timeout: Limits::DEFAULT.pending_ack_timeout,
        max_outbound_frames: 256,
        max_pending_events: 32,
        max_outbound_bytes: 1_048_576,
    };
    server_config.admit_user = admit_user;
    server_config
}

struct Sv2Services {
    core: Arc<PoolCore>,
    ledger: Arc<LedgerHost>,
    control: Arc<dyn MiningControl>,
}

struct Endpoint {
    authority: AuthorityKeypair,
    config: ServerConfig,
    services: Sv2Services,
}

struct Incoming {
    stream: TcpStream,
    peer: SocketAddr,
    permit: ConnectionPermit,
}

struct Ingress {
    sender: Sender<Incoming>,
    wake: Arc<Waker>,
}

impl Ingress {
    fn dispatch(shards: &mut VecDeque<Self>, mut incoming: Incoming) {
        shards.rotate_left(1);
        for shard in shards {
            match shard.sender.try_send(incoming) {
                Ok(()) => {
                    if let Err(error) = shard.wake.wake() {
                        log::warn!("could not wake SV2 worker: {error}");
                    }
                    return;
                }
                Err(error) => incoming = error.into_inner(),
            }
        }
        log::debug!("SV2 admission queues full for {}", incoming.peer);
    }
}

pub(crate) fn start(
    config: &PoolConfig,
    core: Arc<PoolCore>,
    ledger: Arc<LedgerHost>,
    control: Arc<dyn MiningControl>,
    cancel: LatchReader,
    limiter: Arc<ConnectionLimiter>,
) -> Result<Sv2Service, RunError> {
    let bind = config.sv2_bind.ok_or(RunError::PoolSv2BindMissing)?;
    let key_path = config
        .sv2_authority_key
        .as_deref()
        .ok_or(RunError::PoolSv2AuthorityKeyMissing)?;
    let authority =
        authority::load(key_path).map_err(|source| RunError::PoolSv2AuthorityKey { source })?;
    let listener =
        TcpListener::bind(bind).map_err(|source| RunError::PoolSv2Bind { bind, source })?;
    let server_config = make_server_config(Arc::clone(&ledger), config.share_target);
    start_listener(
        listener,
        Endpoint {
            authority,
            config: server_config,
            services: Sv2Services {
                core,
                ledger,
                control,
            },
        },
        cancel,
        limiter,
    )
}

fn start_listener(
    mut listener: TcpListener,
    endpoint: Endpoint,
    cancel: LatchReader,
    limiter: Arc<ConnectionLimiter>,
) -> Result<Sv2Service, RunError> {
    let mut service = Sv2Service {
        cancel: cancel.child(),
        listener: None,
        workers: Vec::with_capacity(SHARDS),
        worker_panicked: false,
    };
    let poll = Poll::new()?;
    poll.registry()
        .register(&mut listener, Token(1), Interest::READABLE)
        .map_err(|source| RunError::PoolSv2Nonblocking { source })?;
    let wake = Arc::new(Waker::new(poll.registry(), WAKE)?);
    let listener_wake = Arc::clone(&wake);
    let cancel = service.cancel.reader();
    let guard = cancel.on_cancel(move || {
        let _ = wake.wake();
    });
    let endpoint = Arc::new(endpoint);
    let mut shards = VecDeque::with_capacity(SHARDS);
    for index in 0..SHARDS {
        let (ingress, worker) = spawn_shard(index, Arc::clone(&endpoint), service.cancel.reader())?;
        service.workers.push(worker);
        shards.push_back(ingress);
    }
    let listener_thread = thread::Builder::new()
        .name("pool-sv2-listener".to_owned())
        .spawn(move || {
            let _wake = listener_wake;
            let _guard = guard;
            let admissions = Admissions { shards, limiter };
            if let Err(error) = accept_clients(poll, || listener.accept(), admissions, &cancel) {
                log::error!("SV2 listener failed: {error}");
            }
        })
        .map_err(|source| RunError::PoolSv2ListenerSpawn { source })?;
    service.listener = Some(listener_thread);
    Ok(service)
}

fn spawn_shard(
    index: usize,
    endpoint: Arc<Endpoint>,
    cancel: LatchReader,
) -> Result<(Ingress, JoinHandle<()>), RunError> {
    let poll = Poll::new()?;
    let wake = Arc::new(Waker::new(poll.registry(), WAKE)?);
    let (sender, receiver) = crossbeam_channel::bounded(ADMISSION_QUEUE);
    let worker_wake = Arc::clone(&wake);
    let guard = cancel.on_cancel(move || {
        let _ = worker_wake.wake();
    });
    let worker = thread::Builder::new()
        .name(format!("pool-sv2-{index}"))
        .spawn(move || {
            let _guard = guard;
            if let Err(error) = serve_shard(poll, receiver, &endpoint, &cancel) {
                log::error!("SV2 worker poll failed: {error}");
            }
        })
        .map_err(|source| RunError::PoolSv2ListenerSpawn { source })?;
    Ok((Ingress { sender, wake }, worker))
}

struct Admissions {
    shards: VecDeque<Ingress>,
    limiter: Arc<ConnectionLimiter>,
}

fn accept_needs_backoff(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::NetworkDown
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
    ) {
        return true;
    }
    #[cfg(windows)]
    if let Some(code) = error.raw_os_error() {
        use windows_sys::Win32::Networking::WinSock::{WSAEMFILE, WSAENOBUFS};

        return matches!(code, WSAEMFILE | WSAENOBUFS);
    }
    #[cfg(unix)]
    if let Some(code) = error.raw_os_error() {
        use rustix::io::Errno;

        return [
            Errno::PROTO,
            Errno::NOPROTOOPT,
            Errno::HOSTDOWN,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Errno::NONET,
            Errno::OPNOTSUPP,
            Errno::MFILE,
            Errno::NFILE,
            Errno::NOBUFS,
            Errno::NOMEM,
        ]
        .iter()
        .any(|errno| errno.raw_os_error() == code);
    }
    false
}

fn accept_clients(
    mut poll: Poll,
    mut accept: impl FnMut() -> io::Result<(TcpStream, SocketAddr)>,
    mut admissions: Admissions,
    cancel: &LatchReader,
) -> io::Result<()> {
    use io::ErrorKind;

    let mut events = Events::with_capacity(2);
    while !cancel.is_triggered() {
        match poll.poll(&mut events, Some(MAINTENANCE_INTERVAL)) {
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            result => result?,
        }
        while !cancel.is_triggered() {
            let (stream, peer) = match accept() {
                Ok(accepted) => accepted,
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::Interrupted
                            | ErrorKind::ConnectionAborted
                            | ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(error) if accept_needs_backoff(&error) => {
                    log::warn!("SV2 accept failed; retrying after backoff: {error}");
                    let _ = cancel.closed().recv_timeout(ACCEPT_ERROR_BACKOFF);
                    continue;
                }
                Err(error) => return Err(error),
            };
            if let Ok(permit) = admissions.limiter.try_admit(peer.ip()) {
                Ingress::dispatch(
                    &mut admissions.shards,
                    Incoming {
                        stream,
                        peer,
                        permit,
                    },
                );
            }
        }
    }
    Ok(())
}

struct Shard<'a> {
    endpoint: &'a Endpoint,
    clients: HashMap<Token, Client<'a>>,
    next: usize,
    ready: VecDeque<Token>,
    maintenance: Instant,
}

impl Shard<'_> {
    fn admit(&mut self, poll: &Poll, incoming: Incoming) -> Result<(), RunError> {
        let token = Token(self.next);
        self.next = self.next.wrapping_add(1).max(1);
        if self.clients.contains_key(&token) {
            return Ok(());
        }
        let mut client = Client::new(incoming, self.endpoint)?;
        poll.registry()
            .register(&mut client.stream, token, Interest::READABLE)?;
        self.clients.insert(token, client);
        Ok(())
    }

    fn schedule(&mut self, events: &Events) {
        for event in events {
            let token = event.token();
            if let Some(client) = self.clients.get_mut(&token)
                && client.interest.is_some()
            {
                client.readable |=
                    event.is_readable() || event.is_read_closed() || event.is_error();
                client.enqueue(token, &mut self.ready);
            }
        }
        let now = Instant::now();
        if now >= self.maintenance {
            self.maintenance = now + MAINTENANCE_INTERVAL;
            for (&token, client) in &mut self.clients {
                client.maintenance = true;
                client.enqueue(token, &mut self.ready);
            }
        }
    }

    fn run_ready(&mut self, poll: &Poll, input: &mut [u8], cancel: &LatchReader) {
        for _ in 0..self.ready.len().min(READY_BATCH) {
            if cancel.is_triggered() {
                break;
            }
            let Some(token) = self.ready.pop_front() else {
                break;
            };
            let Some(client) = self.clients.get_mut(&token) else {
                continue;
            };
            client.queued = false;
            match client.turn(poll, token, input) {
                Ok(Turn::Again) => client.enqueue(token, &mut self.ready),
                Ok(Turn::Wait | Turn::WaitPermit) => {}
                Ok(Turn::Close) => {
                    self.clients.remove(&token);
                }
                Err(error) => {
                    log::debug!("SV2 connection closed for {}: {error}", client.peer);
                    self.clients.remove(&token);
                }
            }
        }
    }
}

fn serve_shard(
    mut poll: Poll,
    receiver: Receiver<Incoming>,
    endpoint: &Endpoint,
    cancel: &LatchReader,
) -> io::Result<()> {
    let mut shard = Shard {
        endpoint,
        clients: HashMap::new(),
        next: 1,
        ready: VecDeque::new(),
        maintenance: Instant::now() + MAINTENANCE_INTERVAL,
    };
    let mut events = Events::with_capacity(READY_BATCH);
    let mut input = vec![0; MAX_FEED_LEN];
    while !cancel.is_triggered() {
        let timeout = if shard.ready.is_empty() && receiver.is_empty() {
            shard.maintenance.saturating_duration_since(Instant::now())
        } else {
            Duration::ZERO
        };
        match poll.poll(&mut events, Some(timeout)) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        }
        for incoming in receiver.try_iter().take(ADMISSION_BATCH) {
            if cancel.is_triggered() {
                return Ok(());
            }
            let peer = incoming.peer;
            if let Err(error) = shard.admit(&poll, incoming) {
                log::debug!("SV2 admission failed for {peer}: {error}");
            }
        }
        shard.schedule(&events);
        shard.run_ready(&poll, &mut input, cancel);
    }
    Ok(())
}

enum Turn {
    Wait,
    WaitPermit,
    Again,
    Close,
}

enum Drain {
    Quarantined(Instant),
    Closing(Instant),
}

struct Client<'a> {
    services: &'a Sv2Services,
    stream: TcpStream,
    peer: SocketAddr,
    _permit: ConnectionPermit,
    connection: Connection,
    accounts: HashMap<u32, MinerId>,
    deferred: VecDeque<DeferredBlock>,
    transmit: PendingTransmit,
    started: Instant,
    last_progress: Instant,
    drain: Option<Drain>,
    queued: bool,
    readable: bool,
    interest: Option<Interest>,
    maintenance: bool,
}

impl<'a> Client<'a> {
    fn new(incoming: Incoming, endpoint: &'a Endpoint) -> Result<Self, RunError> {
        incoming.stream.set_nodelay(true)?;
        let services = &endpoint.services;
        let connection = services
            .core
            .with_job_book(|book| {
                Connection::accept(
                    &endpoint.authority,
                    CERTIFICATE_VALIDITY,
                    endpoint.config.clone(),
                    book,
                )
            })
            .map_err(|source| RunError::PoolSv2ConnectionAccept { source })?;
        let started = Instant::now();
        Ok(Self {
            services,
            stream: incoming.stream,
            peer: incoming.peer,
            _permit: incoming.permit,
            connection,
            accounts: HashMap::new(),
            deferred: VecDeque::new(),
            transmit: PendingTransmit::default(),
            started,
            last_progress: started,
            drain: None,
            queued: false,
            readable: false,
            interest: Some(Interest::READABLE),
            maintenance: false,
        })
    }

    fn enqueue(&mut self, token: Token, ready: &mut VecDeque<Token>) {
        if !self.queued {
            self.queued = true;
            ready.push_back(token);
        }
    }

    fn maintain(&mut self) -> Result<(), RunError> {
        self.maintenance = false;
        if let Some(entry) = self.deferred.pop_front() {
            match settle_one_deferred(
                entry,
                &self.services.ledger,
                &*self.services.control,
                &mut self.connection,
                &self.services.core,
            ) {
                Some(waiter) => self.deferred.push_back(waiter),
                None => self.last_progress = Instant::now(),
            }
        }
        if self.connection.session().is_open() {
            announce_current_job(&mut self.connection, &self.services.core)?;
        }
        Ok(())
    }

    fn read_one(&mut self, input: &mut [u8]) -> Result<Turn, RunError> {
        let Some(permit) = self.services.ledger.try_reserve_block_slot() else {
            return Ok(Turn::WaitPermit);
        };
        let read_len = self.connection.read_hint().clamp(1, input.len());
        let length = match self.stream.read(&mut input[..read_len]) {
            Ok(0) => return Ok(Turn::Close),
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                self.readable = false;
                return Ok(Turn::Wait);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(Turn::Again),
            Err(error) => return Err(error.into()),
        };
        self.last_progress = Instant::now();
        let services = self.services;
        services
            .core
            .with_job_book(|book| self.connection.feed(&input[..length], book))?;
        handle_events(
            &mut self.connection,
            &services.core,
            &services.ledger,
            &*services.control,
            &mut self.accounts,
            BlockPipeline {
                permit: &mut Some(permit),
                deferred: &mut self.deferred,
            },
        )?;
        if self.connection.session().pending_acks() > 0 {
            let expired = services.core.with_job_book(|book| {
                self.connection
                    .session_mut()
                    .expire_tickets(book, Instant::now())
            });
            if !expired.is_empty() {
                log::debug!("SV2 pending tickets expired: {}", expired.len());
            }
        }
        Ok(Turn::Again)
    }

    fn advance(&mut self, input: &mut [u8]) -> Result<Turn, RunError> {
        if close_for_consensus_quarantine(&mut self.connection, &self.services.core) {
            return Ok(Turn::Close);
        }
        if self.maintenance {
            self.maintain()?;
        }
        if self.connection.is_closing() {
            return Ok(Turn::Close);
        }
        if self.readable {
            return self.read_one(input);
        }
        Ok(Turn::Wait)
    }

    fn check_deadlines(&self, now: Instant) -> Result<(), RunError> {
        if let Some(Drain::Closing(deadline) | Drain::Quarantined(deadline)) = self.drain
            && now >= deadline
        {
            return Err(RunError::PoolSv2DrainTimeout);
        }
        if !self.connection.session().is_open()
            && now.duration_since(self.started) >= HANDSHAKE_TIMEOUT
        {
            return Err(RunError::PoolSv2HandshakeTimeout);
        }
        if now.duration_since(self.last_progress) >= IDLE_TIMEOUT {
            return Err(RunError::PoolSv2IdleTimeout);
        }
        Ok(())
    }

    fn prepare_output(&mut self, input: &mut [u8]) -> Result<Turn, RunError> {
        let result = if let Some(Drain::Quarantined(_)) = self.drain {
            close_for_consensus_quarantine(&mut self.connection, &self.services.core);
            Ok(Turn::Close)
        } else {
            self.advance(input)
        };
        self.transmit.bytes = self.connection.take_transmit();
        if self.transmit.remaining() == 0 {
            return result;
        }
        let turn = result.unwrap_or_else(|error| {
            log::debug!("SV2 connection draining for {}: {error}", self.peer);
            Turn::Close
        });
        if matches!(turn, Turn::Close) || self.connection.is_closing() {
            let deadline = match self.drain {
                Some(Drain::Quarantined(deadline)) => deadline,
                _ => Instant::now() + MAINTENANCE_INTERVAL,
            };
            self.drain = Some(Drain::Closing(deadline));
        }
        Ok(turn)
    }

    fn drive(&mut self, input: &mut [u8]) -> Result<Turn, RunError> {
        let now = Instant::now();
        self.check_deadlines(now)?;
        if self.transmit.remaining() == 0 {
            let turn = self.prepare_output(input)?;
            if self.transmit.remaining() == 0 {
                return Ok(turn);
            }
        } else if self.drain.is_none() && self.services.core.is_quarantined() {
            self.drain = Some(Drain::Quarantined(now + MAINTENANCE_INTERVAL));
        }
        let pending = self.transmit.remaining();
        let turn = self.transmit.flush(&mut self.stream)?;
        if self.transmit.remaining() < pending {
            self.last_progress = Instant::now();
        }
        if self.transmit.remaining() == 0 && matches!(self.drain, Some(Drain::Closing(_))) {
            return Ok(Turn::Close);
        }
        Ok(turn)
    }

    fn turn(&mut self, poll: &Poll, token: Token, input: &mut [u8]) -> Result<Turn, RunError> {
        let turn = self.drive(input)?;
        let interest = match turn {
            Turn::Close => return Ok(Turn::Close),
            Turn::WaitPermit => None,
            _ if self.transmit.remaining() > 0 => Some(Interest::WRITABLE),
            _ => Some(Interest::READABLE),
        };
        if self.interest == interest {
            return Ok(turn);
        }
        let registry = poll.registry();
        match (self.interest, interest) {
            (_, None) => registry.deregister(&mut self.stream)?,
            (None, Some(next)) => registry.register(&mut self.stream, token, next)?,
            (Some(_), Some(next)) => registry.reregister(&mut self.stream, token, next)?,
        }
        self.interest = interest;
        Ok(turn)
    }
}

impl Drop for Client<'_> {
    fn drop(&mut self) {
        self.services
            .core
            .with_job_book(|book| self.connection.release(book));
    }
}

fn close_for_consensus_quarantine(connection: &mut Connection, core: &PoolCore) -> bool {
    if !core.is_quarantined() {
        return false;
    }
    if let Some(group) = connection.session().group_channel_id() {
        let _ = core
            .with_job_book(|book| connection.close_channel(book, group, "consensus-quarantine"));
    }
    true
}

fn announce_current_job(connection: &mut Connection, core: &PoolCore) -> Result<(), RunError> {
    if let Some(installed) = core.current_installed() {
        connection.announce(&installed)?;
    }
    Ok(())
}

fn handle_block_found(
    connection: &mut Connection,
    core: &PoolCore,
    control: &dyn MiningControl,
    account: MinerId,
    pending: PendingBlock,
    pipeline: BlockPipeline<'_>,
) -> Result<(), RunError> {
    let BlockPipeline {
        permit: block_permit,
        deferred,
    } = pipeline;
    let permit = block_permit
        .take()
        .ok_or(RunError::PoolSv2BlockReservationMissing)?;
    let found = pending.found_block();
    let submission = pending.submit(control);
    if let Ok(submitted) = &submission
        && submitted.receipt().status() == BlockStatus::Applied
    {
        core.invalidate_active();
    }
    let receipt = submission
        .as_ref()
        .map(|submitted| submitted.receipt().clone())
        .map_err(Clone::clone);
    let (record, charge) = permit.record_or_enqueue(account, found, &receipt);
    if matches!(record, BlockRecordOutcome::Unrecordable) {
        return Err(RunError::PoolSv2BlockUnrecordable);
    }
    let submission =
        submission.map_err(|source| RunError::PoolSv2BlockSubmissionFailed { source })?;
    let queued = matches!(record, BlockRecordOutcome::Queued);
    let status = submission.receipt().status();
    let needs_recovery =
        status == BlockStatus::Undetermined || (queued && status == BlockStatus::Applied);
    if needs_recovery || (queued && submission.receipt().is_stale_parent()) {
        let recovery = if needs_recovery {
            let missing = if queued {
                RunError::PoolSv2QueuedReservationMissing
            } else {
                RunError::PoolSv2DurableReservationMissing
            };
            let charge = charge.ok_or(missing)?;
            Some(BlockRecovery {
                pending,
                attempts: 0,
                _charge: charge,
            })
        } else {
            None
        };
        connection.session_mut().defer_block(&submission);
        deferred.push_back(DeferredBlock {
            submission,
            recovery,
        });
        return Ok(());
    }
    debug_assert!(charge.is_none());
    match status {
        BlockStatus::Applied => {
            connection.confirm_block(&submission)?;
        }
        BlockStatus::Undetermined => {
            return Err(RunError::PoolSv2UndeterminedReservationLost);
        }
        BlockStatus::Rejected if submission.receipt().is_stale_parent() => {
            connection.reject_block(&submission, ERROR_CODE_SUBMIT_SHARES_STALE_SHARE)?;
        }
        BlockStatus::Rejected => {
            return Err(RunError::PoolSv2BlockRejected);
        }
    }
    Ok(())
}

fn handle_events(
    connection: &mut Connection,
    core: &PoolCore,
    ledger: &LedgerHost,
    control: &dyn MiningControl,
    accounts: &mut HashMap<u32, MinerId>,
    pipeline: BlockPipeline<'_>,
) -> Result<(), RunError> {
    let BlockPipeline {
        permit: block_permit,
        deferred,
    } = pipeline;
    while let Some(event) = connection.poll_event() {
        match event {
            Event::ChannelOpened {
                channel_id,
                user_identity,
                ..
            } => {
                if let Ok(login) = std::str::from_utf8(&user_identity)
                    && let Some(account) = ledger.account(login)
                {
                    accounts.insert(channel_id, account);
                }
            }
            Event::ChannelClosed { channel_id, .. } => {
                accounts.remove(&channel_id);
            }
            Event::ShareAccepted(event) => {
                let recorded = accounts
                    .get(&event.channel_id)
                    .copied()
                    .is_some_and(|account| {
                        matches!(
                            ledger.record_accepted_share(account, &event.outcome),
                            Ok(RecordOutcome::Recorded | RecordOutcome::AlreadyRecorded)
                        )
                    });
                if recorded {
                    connection.confirm_share(event.ticket)?;
                } else if connection.reject_share(event.ticket, ERROR_CODE_SHARE_NOT_RECORDED)? {
                    core.with_job_book(|book| {
                        let _ = book.unburn(&event.outcome.hash);
                    });
                }
            }
            Event::BlockFound(pending) => {
                let Some(account) = accounts.get(&pending.channel_id()).copied() else {
                    return Err(RunError::PoolSv2BlockChannelUnaccounted);
                };
                handle_block_found(
                    connection,
                    core,
                    control,
                    account,
                    pending,
                    BlockPipeline {
                        permit: block_permit,
                        deferred,
                    },
                )?;
            }
            Event::SetupRejected { code } => log::debug!("SV2 setup rejected: {code}"),
            Event::ChannelOpenRejected { code, .. } => {
                log::debug!("SV2 channel open rejected: {code}");
            }
            Event::ShareRejected { code, .. } => log::debug!("SV2 share rejected: {code}"),
            Event::SetupCompleted { .. } => {}
        }
    }
    drop(block_permit.take());
    Ok(())
}

#[derive(Default)]
struct PendingTransmit {
    bytes: Vec<u8>,
    offset: usize,
}

impl PendingTransmit {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn flush(&mut self, stream: &mut impl io::Write) -> io::Result<Turn> {
        let end = self.offset + self.remaining().min(WRITE_QUANTUM);
        match stream.write(&self.bytes[self.offset..end]) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "SV2 socket closed",
            )),
            Ok(written) => {
                self.offset += written;
                if self.remaining() == 0 {
                    self.bytes = Vec::new();
                    self.offset = 0;
                }
                Ok(Turn::Again)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(Turn::Wait),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(Turn::Again),
            Err(error) => Err(error),
        }
    }
}

fn wait_until_finished(
    handle: Option<&JoinHandle<()>>,
    deadline: Instant,
    name: &str,
) -> Result<(), RunError> {
    while handle.is_some_and(|handle| !handle.is_finished()) {
        if Instant::now() >= deadline {
            return Err(RunError::PoolSv2JoinTimeout {
                name: name.to_owned(),
            });
        }
        thread::sleep(JOIN_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    use std::path::Path;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use crate::pool::ledger::Ledger;
    use binary_sv2::{Encodable, GetSize, Str0255, U256};
    use bitcoin::secp256k1::{Keypair, Secp256k1};
    use bitcoin_rs_chain::chain::compact_is_met_by;
    use bitcoin_rs_consensus::primitives::{BlockHash, CompactTarget, Hash256, Network};
    use bitcoin_rs_mempool::{Mempool, MempoolLimits};
    use bitcoin_rs_storage::KvStore;
    use bitcoin_rs_wire::context::PoolOperator as _;
    use bitcoin_rs_wire::mining::pool::ledger::{MinerId, PayoutPolicy, PoolConfig};
    use bitcoin_rs_wire::mining::pool::stratum::sv1::ConnectionLimiter;
    use bitcoin_rs_wire::mining::pool::stratum::sv2::{
        AdmitError, AuthorityKeypair, Connection, FLAG_REQUIRES_STANDARD_JOBS, Limits, ServerConfig,
    };
    use bitcoin_rs_wire::mining::pool::{
        BIP320_VERSION_MASK, Extranonce, ExtranonceLayout, Job, JobBookConfig,
        MAX_NTIME_FORWARD_SECS, PoolCore, ShareLedger, ShareTarget,
    };
    use bitcoin_rs_wire::mining::{
        BlockValidationResult, Candidate, CandidateContext, CoinbaseBudget, FakeMiningControl,
        MiningControl, MiningControlError, assemble_candidate,
    };
    use codec_sv2::{
        Decoded, Decrypted, Handshake, InitiatorSent, MessageFrame, NoiseDecoder, NoiseEncoder,
        TransportDecryptState, TransportEncryptState,
    };
    use common_messages_sv2::{
        MESSAGE_TYPE_SETUP_CONNECTION, MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS, Protocol,
        SetupConnection,
    };
    use mining_sv2::{
        MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL,
        MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, MESSAGE_TYPE_SUBMIT_SHARES_ERROR,
        MESSAGE_TYPE_SUBMIT_SHARES_STANDARD, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS,
        OpenStandardMiningChannel, OpenStandardMiningChannelSuccess, SubmitSharesError,
        SubmitSharesStandard,
    };
    use noise_sv2::{INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE, Initiator};
    use zeroize::Zeroizing;

    use super::{
        BlockPipeline, DeferredBlock, LedgerHost, announce_current_job,
        close_for_consensus_quarantine, handle_events,
    };

    type TestResult = Result<(), FixtureError>;

    #[derive(Debug, thiserror::Error)]
    enum FixtureError {
        #[error("SV2 {stage} failed: {detail}")]
        Sv2 { stage: &'static str, detail: String },
        #[error("miner fixture is missing {0}")]
        Missing(&'static str),
        #[error("no received frame has type {0:#04x}")]
        NoFrame(u8),
        #[error("fewer than {0} nonces of the requested class exist")]
        NonceSpace(usize),
        #[error(transparent)]
        Io(#[from] std::io::Error),
        #[error(transparent)]
        Storage(#[from] bitcoin_rs_storage::StorageError),
        #[error(transparent)]
        Ledger(#[from] bitcoin_rs_wire::mining::pool::ledger::LedgerError),
        #[error(transparent)]
        Mining(#[from] bitcoin_rs_wire::mining::MiningError),
        #[error(transparent)]
        Job(#[from] bitcoin_rs_wire::mining::pool::JobError),
        #[error(transparent)]
        Secp(#[from] bitcoin::secp256k1::Error),
        #[error(transparent)]
        Sv2Config(#[from] bitcoin_rs_wire::mining::pool::stratum::sv2::ConfigError),
        #[error(transparent)]
        Transport(#[from] bitcoin_rs_wire::mining::pool::stratum::sv2::Error),
        #[error(transparent)]
        Run(#[from] crate::run::RunError),
    }

    fn sv2<E: std::fmt::Debug>(stage: &'static str) -> impl FnOnce(E) -> FixtureError {
        move |error| FixtureError::Sv2 {
            stage,
            detail: format!("{error:?}"),
        }
    }

    type Store = bitcoin_rs_storage::RocksDbStore;

    const LOGIN: &str = "42.rig";
    const PAYOUT: &[u8] = &[0x51];
    const EPOCH: u32 = 17;

    fn ledger_host(path: &Path) -> Result<Arc<LedgerHost>, FixtureError> {
        let store: Arc<dyn KvStore> = Arc::new(Store::open_with_cache(path, 0)?);
        let ledger = Ledger::create(store, PoolConfig::new(1_000, PAYOUT.to_vec()))?;
        ledger.set_payout_script(MinerId(42), PAYOUT)?;
        Ok(Arc::new(LedgerHost::new(
            Arc::new(ledger),
            EPOCH,
            PayoutPolicy {
                min_payout_sat: 1_000,
                max_outputs: 10,
            },
        )))
    }

    fn candidate(height: u32, parent: u8) -> Result<Arc<Candidate>, FixtureError> {
        let context = CandidateContext {
            previous_block_hash: Hash256::from_le_bytes(&[parent; 32]),
            height,
            version: 0x2000_0000,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            min_time: 1_700_000_001,
            current_time: 1_700_000_600,
            locktime_cutoff: 1_700_000_000,
            staged_parent_mtp: 1_700_000_000,
            coinbase_reserve: bitcoin_rs_wire::mining::CoinbaseReserve::EXACT,
            network: Network::Regtest,
            csv_active: true,
            segwit_active: true,
            max_weight: 4_000_000,
            max_size: 4_000_000,
            max_sigops: 80_000,
        };
        let pool = Mempool::new(MempoolLimits::default());
        Ok(Arc::new(assemble_candidate(&context, &pool, PAYOUT)?))
    }

    fn pool_core(
        control: &Arc<FakeMiningControl>,
        ledger: &Arc<LedgerHost>,
    ) -> Result<PoolCore, FixtureError> {
        let control: Arc<dyn MiningControl> = Arc::<FakeMiningControl>::clone(control);
        let ledger: Arc<dyn ShareLedger> = Arc::<LedgerHost>::clone(ledger);
        let config = JobBookConfig {
            budget: CoinbaseBudget {
                additional_size: 0,
                additional_sigops: 0,
            },
            extranonce: ExtranonceLayout::new(4, 4),
            coinbase_tag: b"/btcrs/".to_vec(),
            version_mask: BIP320_VERSION_MASK,
            ntime_forward_secs: MAX_NTIME_FORWARD_SECS,
            max_jobs: 8,
            max_sessions: 4,
            max_shares_per_job: 64,
        };
        Ok(PoolCore::new(config, control, ledger)?)
    }

    fn server_config(ledger: &Arc<LedgerHost>) -> Result<ServerConfig, FixtureError> {
        let mut config = ServerConfig::new(ShareTarget::from_le_bytes([0xff; 32])?);
        config.limits = Limits {
            max_frame_payload: 8 * 1024,
            max_channels: 8,
            max_jobs_per_channel: 16,
            max_pending_acks: 16,
            pending_ack_timeout: Limits::DEFAULT.pending_ack_timeout,
            max_outbound_frames: 256,
            max_pending_events: 32,
            max_outbound_bytes: 1_048_576,
        };
        let ledger = Arc::clone(ledger);
        config.admit_user = Arc::new(move |identity: &[u8]| {
            let login = std::str::from_utf8(identity).map_err(|_| AdmitError::InvalidIdentity)?;
            ledger
                .account(login)
                .map(|_| ())
                .ok_or(AdmitError::UnknownUser)
        });
        Ok(config)
    }

    fn authority() -> Result<AuthorityKeypair, FixtureError> {
        let secp = Secp256k1::new();
        let pair = Keypair::from_seckey_slice(&secp, &[0x11; 32])?;
        Ok(AuthorityKeypair::from_bytes(
            pair.x_only_public_key().0.serialize(),
            Zeroizing::new(pair.secret_bytes()),
        ))
    }

    struct Frame {
        msg_type: u8,
        payload: Vec<u8>,
    }

    struct Channel {
        id: u32,
        prefix: Vec<u8>,
    }

    struct Miner {
        enc: TransportEncryptState,
        dec: Option<TransportDecryptState>,
        encoder: NoiseEncoder,
        decoder: NoiseDecoder,
        inbuf: Vec<u8>,
    }

    fn text(value: &'static str) -> Result<Str0255<'static>, FixtureError> {
        Str0255::try_from(value).map_err(sv2("text"))
    }

    impl Miner {
        fn seal<T: Encodable + GetSize>(
            &mut self,
            msg_type: u8,
            channel_msg: bool,
            msg: T,
        ) -> Result<Vec<u8>, FixtureError> {
            let frame =
                MessageFrame::from_message(msg, msg_type, 0, channel_msg).map_err(sv2("frame"))?;
            let sealed = self
                .encoder
                .encode_transport(frame, &mut self.enc)
                .map_err(sv2("encrypt"))?;
            let bytes: &[u8] = sealed.as_ref();
            Ok(bytes.to_vec())
        }

        fn open(&mut self, bytes: &[u8]) -> Result<Vec<Frame>, FixtureError> {
            self.inbuf.extend_from_slice(bytes);
            let mut frames = Vec::new();
            loop {
                let state = self
                    .dec
                    .take()
                    .ok_or(FixtureError::Missing("decrypt state"))?;
                match self
                    .decoder
                    .next_transport_frame(state)
                    .map_err(sv2("server frame"))?
                {
                    Decrypted::Frame(mut frame, state) => {
                        self.dec = Some(state);
                        let msg_type = frame.header().msg_type();
                        frames.push(Frame {
                            msg_type,
                            payload: frame.payload().to_vec(),
                        });
                    }
                    Decrypted::Incomplete(state) => {
                        self.dec = Some(state);
                        let want = self.decoder.read_len();
                        if self.inbuf.len() < want {
                            break;
                        }
                        let window = self.decoder.read_buf();
                        window.copy_from_slice(&self.inbuf[..want]);
                        self.inbuf.drain(..want);
                        self.decoder.advance(want).map_err(sv2("server frame"))?;
                    }
                }
            }
            Ok(frames)
        }

        fn setup(&mut self) -> Result<Vec<u8>, FixtureError> {
            let setup = SetupConnection {
                protocol: Protocol::MiningProtocol,
                min_version: 2,
                max_version: 2,
                flags: FLAG_REQUIRES_STANDARD_JOBS,
                endpoint_host: text("pool.invalid")?,
                endpoint_port: 3333,
                vendor: text("host-test")?,
                hardware_version: text("sim-1")?,
                firmware: text("fw-0")?,
                device_id: text("")?,
            };
            self.seal(MESSAGE_TYPE_SETUP_CONNECTION, false, setup)
        }

        fn open_channel(&mut self) -> Result<Vec<u8>, FixtureError> {
            let open = OpenStandardMiningChannel {
                request_id: 7,
                user_identity: text(LOGIN)?,
                nominal_hash_rate: 1.0e12,
                max_target: U256::from(&[0xff_u8; 32]),
            };
            self.seal(MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL, false, open)
        }

        fn submit(
            &mut self,
            channel: &Channel,
            sequence_number: u32,
            job: &Job,
            nonce: u32,
        ) -> Result<Vec<u8>, FixtureError> {
            let share = SubmitSharesStandard {
                channel_id: channel.id,
                sequence_number,
                job_id: job.id().get(),
                nonce,
                ntime: job.ntime(),
                version: job.version(),
            };
            self.seal(MESSAGE_TYPE_SUBMIT_SHARES_STANDARD, true, share)
        }
    }

    fn handshake(
        pinned: [u8; 32],
        exchange: impl FnOnce(&[u8]) -> Result<Vec<u8>, FixtureError>,
    ) -> Result<Miner, FixtureError> {
        let initiator =
            Handshake::initiator(Initiator::from_raw_k(pinned).map_err(sv2("authority key"))?);
        let (act1, initiator) = initiator.step_0().map_err(sv2("handshake step 0"))?;
        let mut encoder = NoiseEncoder::new();
        let wire = encoder.encode_handshake(act1);
        let wire: &[u8] = wire.as_ref();
        let reply = exchange(wire)?;
        let mut decoder = NoiseDecoder::new();
        let mut offset = 0;
        let act2 = loop {
            match decoder
                .next_handshake_frame::<InitiatorSent>()
                .map_err(sv2("handshake decode"))?
            {
                Decoded::Frame(frame) => break frame,
                Decoded::Incomplete => {
                    let window = decoder.read_buf();
                    let end = offset + window.len();
                    window.copy_from_slice(
                        reply
                            .get(offset..end)
                            .ok_or(FixtureError::Missing("handshake reply bytes"))?,
                    );
                    let len = window.len();
                    offset = end;
                    decoder.advance(len).map_err(sv2("handshake decode"))?;
                }
            }
        };
        let act2: [u8; INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE] = act2
            .payload()
            .try_into()
            .map_err(|_| FixtureError::Missing("act 2 of the expected length"))?;
        let transport = initiator.step_2(act2).map_err(sv2("handshake step 2"))?;
        let (enc, dec) = transport.split();
        Ok(Miner {
            enc,
            dec: Some(dec),
            encoder,
            decoder: NoiseDecoder::new(),
            inbuf: Vec::new(),
        })
    }

    fn header_hash(job: &Job, prefix: &[u8], nonce: u32) -> Result<BlockHash, FixtureError> {
        let (session, rolled) = prefix.split_at(job.extranonce_layout().session_len());
        job.header(
            Extranonce { session, rolled },
            job.ntime(),
            job.version(),
            nonce,
        )
        .map(|header| header.compute_hash())
        .map_err(sv2("header"))
    }

    fn block_nonces(job: &Job, prefix: &[u8], count: usize) -> Result<Vec<u32>, FixtureError> {
        nonces(job, prefix, true, count)
    }

    fn share_nonce(job: &Job, prefix: &[u8]) -> Result<u32, FixtureError> {
        nonces(job, prefix, false, 1)?
            .pop()
            .ok_or(FixtureError::NonceSpace(1))
    }

    fn nonces(
        job: &Job,
        prefix: &[u8],
        meets_target: bool,
        count: usize,
    ) -> Result<Vec<u32>, FixtureError> {
        let mut found = Vec::with_capacity(count);
        for nonce in 0..u32::MAX {
            let hash = header_hash(job, prefix, nonce)?;
            if compact_is_met_by(job.bits(), Hash256::from(hash)) == meets_target {
                found.push(nonce);
                if found.len() == count {
                    return Ok(found);
                }
            }
        }
        Err(FixtureError::NonceSpace(count))
    }

    fn take(frames: &mut Vec<Frame>, msg_type: u8) -> Result<Frame, FixtureError> {
        let at = frames
            .iter()
            .position(|frame| frame.msg_type == msg_type)
            .ok_or(FixtureError::NoFrame(msg_type))?;
        Ok(frames.remove(at))
    }

    fn has(frames: &[Frame], msg_type: u8) -> bool {
        frames.iter().any(|frame| frame.msg_type == msg_type)
    }

    fn share_error(frames: &mut Vec<Frame>) -> Result<(u32, String), FixtureError> {
        let mut frame = take(frames, MESSAGE_TYPE_SUBMIT_SHARES_ERROR)?;
        let error: SubmitSharesError =
            binary_sv2::from_bytes(&mut frame.payload).map_err(sv2("share error decode"))?;
        Ok((error.sequence_number, error.error_code.as_utf8_or_hex()))
    }

    struct Host {
        core: PoolCore,
        ledger: Arc<LedgerHost>,
        control: Arc<FakeMiningControl>,
        connection: Connection,
        accounts: HashMap<u32, MinerId>,
        miner: Miner,
        job: Arc<Job>,
        deferred: VecDeque<DeferredBlock>,
        _directory: tempfile::TempDir,
    }

    impl Host {
        fn new() -> Result<Self, FixtureError> {
            let directory = tempfile::tempdir()?;
            let ledger = ledger_host(directory.path())?;
            let control = Arc::new(FakeMiningControl::default());
            let core = pool_core(&control, &ledger)?;
            let job = core.install(candidate(100, 0xab)?, Vec::new())?.job;
            let authority = authority()?;
            let config = server_config(&ledger)?;
            let mut connection = core.with_job_book(|book| {
                Connection::accept(&authority, Duration::from_secs(3_600), config, book)
            })?;
            let miner = handshake(*authority.public(), |wire| {
                core.with_job_book(|book| connection.feed(wire, book))?;
                Ok(connection.take_transmit())
            })?;
            Ok(Self {
                core,
                ledger,
                control,
                connection,
                accounts: HashMap::new(),
                miner,
                job,
                deferred: VecDeque::new(),
                _directory: directory,
            })
        }

        fn deliver(&mut self, wire: &[u8]) -> Result<Vec<Frame>, FixtureError> {
            announce_current_job(&mut self.connection, &self.core)?;
            let permit = self
                .ledger
                .try_reserve_block_slot()
                .ok_or(FixtureError::Missing("block record permit"))?;
            let mut permit = Some(permit);
            self.core
                .with_job_book(|book| self.connection.feed(wire, book))?;
            handle_events(
                &mut self.connection,
                &self.core,
                &self.ledger,
                self.control.as_ref(),
                &mut self.accounts,
                BlockPipeline {
                    permit: &mut permit,
                    deferred: &mut self.deferred,
                },
            )?;
            let sent = self.connection.take_transmit();
            self.miner.open(&sent)
        }

        fn open_channel(&mut self) -> Result<Channel, FixtureError> {
            let setup = self.miner.setup()?;
            let frames = self.deliver(&setup)?;
            assert!(has(&frames, MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS));
            let open = self.miner.open_channel()?;
            let mut frames = self.deliver(&open)?;
            let mut frame = take(
                &mut frames,
                MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS,
            )?;
            let opened: OpenStandardMiningChannelSuccess =
                binary_sv2::from_bytes(&mut frame.payload).map_err(sv2("open decode"))?;
            let channel = Channel {
                id: opened.channel_id,
                prefix: opened.extranonce_prefix.as_bytes().to_vec(),
            };
            assert_eq!(self.accounts.get(&channel.id), Some(&MinerId(42)));
            Ok(channel)
        }

        fn submit(
            &mut self,
            channel: &Channel,
            sequence_number: u32,
            job: &Job,
            nonce: u32,
        ) -> Result<Vec<Frame>, FixtureError> {
            let wire = self.miner.submit(channel, sequence_number, job, nonce)?;
            self.deliver(&wire)
        }

        fn node_submissions(&self) -> usize {
            self.control.submit_calls.load(Ordering::Relaxed)
        }

        fn credited_shares(&self) -> Result<u64, FixtureError> {
            Ok(self.ledger.ledger().share_count()?)
        }
    }

    // POOL-10
    #[test]
    fn a_consensus_quarantine_closes_the_channel_group_and_ends_the_connection() -> TestResult {
        let mut host = Host::new()?;
        let _channel = host.open_channel()?;
        assert!(!close_for_consensus_quarantine(
            &mut host.connection,
            &host.core
        ));
        *host.control.fail.lock() = Some(bitcoin_rs_wire::mining::MiningControlError::Quarantined);
        assert!(host.core.refresh(None, Vec::new()).is_err());
        assert!(
            close_for_consensus_quarantine(&mut host.connection, &host.core),
            "the connection loop must end"
        );
        let sent = host.connection.take_transmit();
        let mut frames = host.miner.open(&sent)?;
        let mut frame = take(&mut frames, mining_sv2::MESSAGE_TYPE_CLOSE_CHANNEL)?;
        let close: mining_sv2::CloseChannel =
            binary_sv2::from_bytes(&mut frame.payload).map_err(sv2("close decode"))?;
        assert_eq!(close.reason_code.as_utf8_or_hex(), "consensus-quarantine");
        assert_eq!(host.connection.session().channel_count(), 0);
        Ok(())
    }

    fn new_parent_work_is_accepted(host: &mut Host, channel: &Channel) -> TestResult {
        let next = host.core.install(candidate(101, 0xcd)?, Vec::new())?.job;
        let nonce = share_nonce(&next, &channel.prefix)?;
        let frames = host.submit(channel, 4, &next, nonce)?;
        assert!(has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS));
        assert_eq!(host.credited_shares()?, 2);
        assert_eq!(host.node_submissions(), 1);
        Ok(())
    }

    #[test]
    fn applied_sv2_block_retires_the_common_job_before_a_sibling_reaches_the_node() -> TestResult {
        let mut host = Host::new()?;
        let channel = host.open_channel()?;
        let job = Arc::clone(&host.job);
        let winners = block_nonces(&job, &channel.prefix, 2)?;
        let &[first, second] = winners.as_slice() else {
            return Err(FixtureError::NonceSpace(2));
        };

        let applied = host.submit(&channel, 1, &job, first)?;
        assert!(has(&applied, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS));
        assert_eq!(host.node_submissions(), 1);
        let first_hash = header_hash(&job, &channel.prefix, first)?;
        assert!(host.ledger.found_block_recorded(first_hash)?);
        assert_eq!(host.credited_shares()?, 1);

        let sibling = host.submit(&channel, 2, &job, second);
        assert_eq!(
            host.node_submissions(),
            1,
            "sibling winner reached the node after an Applied block"
        );
        let mut frames = sibling?;
        assert_eq!(share_error(&mut frames)?, (2, "stale-share".to_owned()));
        let second_hash = header_hash(&job, &channel.prefix, second)?;
        assert!(!host.ledger.found_block_recorded(second_hash)?);
        assert_eq!(host.credited_shares()?, 1);

        let mut frames = host.submit(&channel, 3, &job, first)?;
        assert_eq!(share_error(&mut frames)?, (3, "duplicate-share".to_owned()));
        assert_eq!(host.node_submissions(), 1);
        assert_eq!(host.credited_shares()?, 1);

        new_parent_work_is_accepted(&mut host, &channel)
    }

    #[test]
    fn undetermined_sv2_block_withholds_success_and_retries_authoritative_state() -> TestResult {
        let mut host = Host::new()?;
        let channel = host.open_channel()?;
        let job = Arc::clone(&host.job);
        let winner = block_nonces(&job, &channel.prefix, 1)?
            .pop()
            .ok_or(FixtureError::NonceSpace(1))?;

        *host.control.submit.lock() = bitcoin_rs_wire::mining::BlockValidationResult::Inconclusive;
        let pending = host.submit(&channel, 1, &job, winner)?;
        assert!(
            !has(&pending, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS),
            "Undetermined success must be withheld, not confirmed"
        );
        let hash = header_hash(&job, &channel.prefix, winner)?;
        assert!(host.ledger.found_block_recorded(hash)?);
        assert_eq!(host.deferred.len(), 1, "Undetermined work is retained");
        assert_eq!(host.node_submissions(), 1);

        *host.control.submit.lock() = bitcoin_rs_wire::mining::BlockValidationResult::Accepted;
        let entry = host
            .deferred
            .pop_front()
            .ok_or(FixtureError::Missing("retained waiter"))?;
        let waiter = super::settle_one_deferred(
            entry,
            &host.ledger,
            host.control.as_ref(),
            &mut host.connection,
            &host.core,
        );
        assert!(
            waiter.is_none(),
            "Applied retry confirms and drops the waiter"
        );
        assert_eq!(
            host.node_submissions(),
            2,
            "deferred retry re-queries node state"
        );
        let confirmed = host.miner.open(&host.connection.take_transmit())?;
        assert!(has(&confirmed, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS));
        Ok(())
    }

    fn exercise_last_retry(
        last_result: Result<BlockValidationResult, MiningControlError>,
    ) -> Result<Vec<Frame>, FixtureError> {
        let mut host = Host::new()?;
        let channel = host.open_channel()?;
        let job = Arc::clone(&host.job);
        let winner = block_nonces(&job, &channel.prefix, 1)?
            .pop()
            .ok_or(FixtureError::NonceSpace(1))?;
        *host.control.submit.lock() = BlockValidationResult::Inconclusive;
        let pending = host.submit(&channel, 1, &job, winner)?;
        assert!(!has(&pending, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS));
        assert!(!has(&pending, MESSAGE_TYPE_SUBMIT_SHARES_ERROR));
        let hash = header_hash(&job, &channel.prefix, winner)?;
        assert!(host.ledger.found_block_recorded(hash)?);
        assert_eq!(host.node_submissions(), 1);
        assert_eq!(host.connection.session().pending_acks(), 1);

        let mut other_permits = Vec::with_capacity(7);
        for _ in 0..7 {
            other_permits.push(
                host.ledger
                    .try_reserve_block_slot()
                    .ok_or(FixtureError::Missing("available block record slot"))?,
            );
        }
        assert!(host.ledger.try_reserve_block_slot().is_none());
        let mut entry = host
            .deferred
            .pop_front()
            .ok_or(FixtureError::Missing("retained waiter"))?;
        let settle = |host: &mut Host, entry| {
            super::settle_one_deferred(
                entry,
                &host.ledger,
                host.control.as_ref(),
                &mut host.connection,
                &host.core,
            )
        };
        for retry in 1..=4 {
            entry = settle(&mut host, entry)
                .ok_or(FixtureError::Missing("waiter before final retry"))?;
            assert_eq!(host.node_submissions(), 1 + retry);
            assert_eq!(host.connection.session().pending_acks(), 1);
            assert!(host.connection.take_transmit().is_empty());
            assert!(host.ledger.try_reserve_block_slot().is_none());
        }
        match last_result {
            Ok(result) => *host.control.submit.lock() = result,
            Err(error) => *host.control.fail.lock() = Some(error),
        }
        assert!(
            settle(&mut host, entry).is_none(),
            "retry five must retire the waiter"
        );
        assert!(host.deferred.is_empty());
        assert_eq!(host.node_submissions(), 6);
        assert_eq!(host.connection.session().pending_acks(), 0);
        assert!(host.connection.session().is_open());
        assert_eq!(host.connection.session().channel_count(), 1);
        assert!(host.ledger.found_block_recorded(hash)?);
        let _released = host
            .ledger
            .try_reserve_block_slot()
            .ok_or(FixtureError::Missing("released recovery slot"))?;
        assert!(host.ledger.try_reserve_block_slot().is_none());
        host.miner.open(&host.connection.take_transmit())
    }

    // POOL-05
    #[test]
    fn undetermined_sv2_block_ends_after_retry_budget_without_success_or_waiter() -> TestResult {
        for outcome in [
            Ok(BlockValidationResult::Inconclusive),
            Err(MiningControlError::InvalidRequest(
                "submission refused".into(),
            )),
        ] {
            let mut frames = exercise_last_retry(outcome)?;
            assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS));
            assert_eq!(share_error(&mut frames)?, (1, "pool-busy".to_owned()));
            assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_ERROR));
        }
        Ok(())
    }

    // POOL-05
    #[test]
    fn undetermined_sv2_block_accepted_on_last_retry_confirms_exactly_once() -> TestResult {
        let frames = exercise_last_retry(Ok(BlockValidationResult::Accepted))?;
        assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_ERROR));
        assert_eq!(
            frames
                .iter()
                .filter(|frame| frame.msg_type == MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS)
                .count(),
            1
        );
        Ok(())
    }

    // POOL-05
    #[test]
    fn memory_refusal_withholds_success_and_retries_authoritative_state() -> TestResult {
        let mut host = Host::new()?;
        let channel = host.open_channel()?;
        let job = Arc::clone(&host.job);
        let winner = block_nonces(&job, &channel.prefix, 1)?
            .pop()
            .ok_or(FixtureError::NonceSpace(1))?;

        *host.control.fail.lock() = Some(bitcoin_rs_wire::mining::MiningControlError::Unavailable(
            compact_str::CompactString::from("block memory exhausted"),
        ));
        let pending = host.submit(&channel, 1, &job, winner)?;
        assert!(
            !has(&pending, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS),
            "memory refusal must be withheld, not confirmed"
        );
        let hash = header_hash(&job, &channel.prefix, winner)?;
        assert!(host.ledger.found_block_recorded(hash)?);
        assert_eq!(host.deferred.len(), 1, "refused work is retained");
        assert_eq!(host.node_submissions(), 1);

        *host.control.fail.lock() = None;
        let entry = host
            .deferred
            .pop_front()
            .ok_or(FixtureError::Missing("retained waiter"))?;
        let waiter = super::settle_one_deferred(
            entry,
            &host.ledger,
            host.control.as_ref(),
            &mut host.connection,
            &host.core,
        );
        assert!(
            waiter.is_none(),
            "retry after memory refusal confirms and drops the waiter"
        );
        assert_eq!(
            host.node_submissions(),
            2,
            "deferred retry re-queries node state"
        );
        let confirmed = host.miner.open(&host.connection.take_transmit())?;
        assert!(has(&confirmed, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS));
        Ok(())
    }

    // POOL-05
    #[cfg(feature = "test-seam")]
    #[test]
    fn queued_stale_sv2_block_waits_for_the_durable_record() -> TestResult {
        use crate::pool::ledger::{FailAction, FailPlan, FailPoint, OP_RECORD_BLOCK};
        use bitcoin_rs_wire::mining::{BlockValidationResult, STALE_PARENT_REASON};

        let mut host = Host::new()?;
        let channel = host.open_channel()?;
        let job = Arc::clone(&host.job);
        let winners = block_nonces(&job, &channel.prefix, 2)?;
        let &[winner, control_nonce] = winners.as_slice() else {
            return Err(FixtureError::NonceSpace(2));
        };
        let hash = header_hash(&job, &channel.prefix, winner)?;
        *host.control.submit.lock() = BlockValidationResult::Rejected(STALE_PARENT_REASON.into());
        host.ledger.ledger_store().arm_fail_plan(FailPlan {
            op: OP_RECORD_BLOCK,
            point: FailPoint::AfterCommit,
            action: FailAction::ReturnError,
        });
        let frames = host.submit(&channel, 1, &job, winner)?;
        assert_eq!(host.credited_shares()?, 1);
        assert!(!host.ledger.found_block_recorded(hash)?);
        assert_eq!(host.ledger.pending_block_records(), 1);
        assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS));
        assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_ERROR));

        let nonce = share_nonce(&job, &channel.prefix)?;
        let block = host.miner.submit(&channel, 2, &job, control_nonce)?;
        let share = host.miner.submit(&channel, 3, &job, nonce)?;
        host.core
            .with_job_book(|book| host.connection.feed(&block, book))?;
        host.core
            .with_job_book(|book| host.connection.feed(&share, book))?;
        let Some(super::Event::BlockFound(unowned)) = host.connection.poll_event() else {
            return Err(FixtureError::Missing("unowned block"));
        };
        let Some(super::Event::ShareAccepted(share)) = host.connection.poll_event() else {
            return Err(FixtureError::Missing("unowned share"));
        };
        assert_eq!(host.connection.session().pending_acks(), 3);
        let aged = Instant::now() + Limits::DEFAULT.pending_ack_timeout + Duration::from_secs(1);
        let expired = host
            .core
            .with_job_book(|book| host.connection.session_mut().expire_tickets(book, aged));
        assert_eq!(expired.len(), 2);
        assert!(expired.contains(&unowned.ticket()));
        assert!(expired.contains(&share.ticket));
        assert_eq!(host.connection.session().pending_acks(), 1);

        let entry = host
            .deferred
            .pop_front()
            .ok_or(FixtureError::Missing("stale waiter"))?;
        let entry = super::settle_one_deferred(
            entry,
            &host.ledger,
            host.control.as_ref(),
            &mut host.connection,
            &host.core,
        )
        .ok_or(FixtureError::Missing("waiter before round commit"))?;
        let frames = host.miner.open(&host.connection.take_transmit())?;
        assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS));
        assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_ERROR));

        assert!(host.ledger.drain_one_block_record()?);
        assert!(!host.ledger.drain_one_block_record()?);
        assert!(host.ledger.found_block_recorded(hash)?);
        assert_eq!(host.credited_shares()?, 1);
        assert!(
            super::settle_one_deferred(
                entry,
                &host.ledger,
                host.control.as_ref(),
                &mut host.connection,
                &host.core,
            )
            .is_none()
        );
        assert!(host.deferred.is_empty());
        let mut frames = host.miner.open(&host.connection.take_transmit())?;
        let mut frame = take(&mut frames, MESSAGE_TYPE_SUBMIT_SHARES_ERROR)?;
        let error: SubmitSharesError =
            binary_sv2::from_bytes(&mut frame.payload).map_err(sv2("share error decode"))?;
        assert_eq!(error.channel_id, channel.id);
        assert_eq!(error.sequence_number, 1);
        assert_eq!(error.error_code.as_utf8_or_hex(), "stale-share");
        assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_ERROR));
        assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS));
        assert_eq!(host.connection.session().pending_acks(), 0);
        assert_eq!(host.node_submissions(), 1);

        let frames = host.submit(&channel, 4, &job, nonce)?;
        assert!(has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS));
        assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_ERROR));
        Ok(())
    }

    // POOL-05
    #[test]
    fn non_stale_sv2_block_rejection_is_not_answered_stale() -> TestResult {
        use bitcoin_rs_wire::mining::BlockValidationResult;

        let mut host = Host::new()?;
        let channel = host.open_channel()?;
        let job = Arc::clone(&host.job);
        let winner = block_nonces(&job, &channel.prefix, 1)?
            .pop()
            .ok_or(FixtureError::NonceSpace(1))?;
        let hash = header_hash(&job, &channel.prefix, winner)?;
        *host.control.submit.lock() = BlockValidationResult::Rejected("bad-blk-time".into());
        assert!(matches!(
            host.submit(&channel, 1, &job, winner),
            Err(FixtureError::Run(
                crate::run::RunError::PoolSv2BlockRejected
            ))
        ));
        assert!(host.ledger.found_block_recorded(hash)?);
        assert!(host.deferred.is_empty());
        let frames = host.miner.open(&host.connection.take_transmit())?;
        assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_ERROR));
        assert!(!has(&frames, MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS));
        Ok(())
    }

    #[test]
    fn stop_join_joins_remaining_workers_after_panic() {
        let (tx, rx) = crossbeam_channel::bounded(1);
        let mut service = super::Sv2Service {
            cancel: bitcoin_rs_consensus::latch::LatchWriter::new(),
            listener: None,
            workers: vec![
                std::thread::spawn(|| panic!("SV2 worker boom")),
                std::thread::spawn(move || {
                    let _ = tx.send(());
                }),
            ],
            worker_panicked: false,
        };
        for _ in 0..2 {
            assert!(matches!(
                service.stop_join(Instant::now() + Duration::from_secs(5)),
                Err(crate::run::RunError::PoolSv2ConnectionPanicked)
            ));
            assert!(service.workers.is_empty());
        }
        assert_eq!(rx.try_recv(), Ok(()));
    }

    fn socket_miner(stream: &mut TcpStream, pinned: [u8; 32]) -> Result<Miner, FixtureError> {
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(3)))?;
        handshake(pinned, |wire| {
            stream.write_all(wire)?;
            let mut reply = vec![0; INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE];
            stream.read_exact(&mut reply)?;
            Ok(reply)
        })
    }

    fn receive_until(miner: &mut Miner, stream: &mut TcpStream, msg_type: u8) -> TestResult {
        let mut input = [0; 512];
        loop {
            let n = stream.read(&mut input)?;
            if n == 0 {
                return Err(FixtureError::NoFrame(msg_type));
            }
            if has(&miner.open(&input[..n])?, msg_type) {
                return Ok(());
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn sv2_accept_retries_exhausted_socket_and_buffer_capacity() {
        use windows_sys::Win32::Networking::WinSock::{WSAEMFILE, WSAENOBUFS};

        for code in [WSAEMFILE, WSAENOBUFS] {
            assert!(super::accept_needs_backoff(
                &std::io::Error::from_raw_os_error(code)
            ));
        }
        assert!(!super::accept_needs_backoff(
            &std::io::ErrorKind::InvalidInput.into()
        ));
    }

    #[cfg(unix)]
    #[test]
    fn sv2_accept_backs_off_for_pending_network_errors_not_broken_listeners() {
        use rustix::io::Errno;

        for errno in [
            Errno::NETDOWN,
            Errno::PROTO,
            Errno::NOPROTOOPT,
            Errno::HOSTDOWN,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Errno::NONET,
            Errno::HOSTUNREACH,
            Errno::OPNOTSUPP,
            Errno::NETUNREACH,
            Errno::MFILE,
            Errno::NFILE,
            Errno::NOBUFS,
            Errno::NOMEM,
        ] {
            let error = std::io::Error::from_raw_os_error(errno.raw_os_error());
            assert!(super::accept_needs_backoff(&error), "{errno:?}");
        }
        for errno in [Errno::BADF, Errno::INVAL, Errno::ACCESS] {
            let error = std::io::Error::from_raw_os_error(errno.raw_os_error());
            assert!(!super::accept_needs_backoff(&error), "{errno:?}");
        }
    }

    #[test]
    fn sv2_accept_dispatches_after_transient_errors_and_returns_listener_failure() -> TestResult {
        use std::io::ErrorKind;

        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (stream, peer) = listener.accept()?;
        stream.set_nonblocking(true)?;
        let mut accepts = [
            Err(ErrorKind::Interrupted.into()),
            Err(ErrorKind::ConnectionAborted.into()),
            Err(ErrorKind::ConnectionReset.into()),
            Err(ErrorKind::NetworkDown.into()),
            Ok((mio::net::TcpStream::from_std(stream), peer)),
            Err(ErrorKind::InvalidInput.into()),
        ]
        .into_iter();
        let limiter = Arc::new(ConnectionLimiter::new(1, 1).map_err(sv2("limiter"))?);
        let cancel = bitcoin_rs_consensus::latch::LatchWriter::new();
        let poll = mio::Poll::new()?;
        let wake = Arc::new(mio::Waker::new(poll.registry(), super::WAKE)?);
        let (sender, receiver) = crossbeam_channel::bounded(1);
        wake.wake()?;
        let start = Instant::now();
        let result = super::accept_clients(
            poll,
            || {
                accepts
                    .next()
                    .unwrap_or_else(|| panic!("retried an invalid listener"))
            },
            super::Admissions {
                shards: VecDeque::from([super::Ingress { sender, wake }]),
                limiter: Arc::clone(&limiter),
            },
            &cancel.reader(),
        );
        assert!(matches!(result, Err(error) if error.kind() == ErrorKind::InvalidInput));
        assert!(start.elapsed() >= super::ACCEPT_ERROR_BACKOFF);
        let queued = receiver.try_recv().map_err(sv2("queued admission"))?;
        assert_eq!(queued.peer, client.local_addr()?);
        assert_eq!(limiter.active(), 1);
        drop(queued);
        assert_eq!(limiter.active(), 0);
        Ok(())
    }

    #[test]
    fn saturated_sv2_admission_sheds_the_new_socket_and_releases_its_permit() -> TestResult {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let limiter = Arc::new(ConnectionLimiter::new(2, 2).map_err(sv2("limiter"))?);
        let poll = mio::Poll::new()?;
        let wake = Arc::new(mio::Waker::new(poll.registry(), super::WAKE)?);
        let (sender, receiver) = crossbeam_channel::bounded(1);
        let mut shards = VecDeque::from([super::Ingress { sender, wake }]);
        let mut front = None;
        for _ in 0..2 {
            let socket = TcpStream::connect(addr)?;
            front.get_or_insert(socket.local_addr()?);
            let (stream, peer) = listener.accept()?;
            stream.set_nonblocking(true)?;
            let permit = limiter.try_admit(peer.ip()).map_err(sv2("admission"))?;
            super::Ingress::dispatch(
                &mut shards,
                super::Incoming {
                    stream: mio::net::TcpStream::from_std(stream),
                    peer,
                    permit,
                },
            );
            assert_eq!(limiter.active(), 1);
        }
        let queued = receiver.try_recv().map_err(sv2("queued admission"))?;
        assert_eq!(Some(queued.peer), front);
        drop(queued);
        assert_eq!(limiter.active(), 0);
        Ok(())
    }

    #[test]
    fn sv2_multiplexes_fragmented_noise_without_starvation_and_stops_promptly() -> TestResult {
        let directory = tempfile::tempdir()?;
        let ledger = ledger_host(directory.path())?;
        let control = Arc::new(FakeMiningControl::default());
        let core = Arc::new(pool_core(&control, &ledger)?);
        let mut config = server_config(&ledger)?;
        let threads = Arc::new(Mutex::new(HashSet::new()));
        let seen = Arc::clone(&threads);
        let admit = config.admit_user;
        config.admit_user = Arc::new(move |identity| {
            seen.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(std::thread::current().id());
            admit(identity)
        });
        let authority = authority()?;
        let pinned = *authority.public();
        let listener = mio::net::TcpListener::bind(([127, 0, 0, 1], 0).into())?;
        let addr = listener.local_addr()?;
        let limiter = Arc::new(ConnectionLimiter::new(16, 16).map_err(sv2("limiter"))?);
        let cancel = bitcoin_rs_consensus::latch::LatchWriter::new();
        let mut service = super::start_listener(
            listener,
            super::Endpoint {
                authority,
                config,
                services: super::Sv2Services {
                    core,
                    ledger,
                    control,
                },
            },
            cancel.reader(),
            Arc::clone(&limiter),
        )?;
        let mut sockets = Vec::new();
        for _ in 0..4 {
            let mut stream = TcpStream::connect(addr)?;
            stream.write_all(&[0])?;
            sockets.push(stream);
        }
        let mut split = TcpStream::connect(addr)?;
        let mut miner = socket_miner(&mut split, pinned)?;
        let setup = miner.setup()?;
        split.write_all(&setup[..3])?;
        for _ in 0..4 {
            let mut stream = TcpStream::connect(addr)?;
            let mut active = socket_miner(&mut stream, pinned)?;
            let mut requests = active.setup()?;
            requests.extend_from_slice(&active.open_channel()?);
            stream.write_all(&requests)?;
            receive_until(
                &mut active,
                &mut stream,
                MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS,
            )?;
            sockets.push(stream);
        }
        split.write_all(&setup[3..])?;
        receive_until(
            &mut miner,
            &mut split,
            MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS,
        )?;
        let worker_count = threads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        assert!((1..4).contains(&worker_count), "one thread per miner");
        assert_eq!(limiter.active(), sockets.len() + 1);
        service.stop_join(Instant::now() + Duration::from_secs(2))?;
        assert_eq!(limiter.active(), 0, "shutdown retained admission permits");
        Ok(())
    }

    #[test]
    fn partial_writes_preserve_ciphertext_and_yield_after_one_quantum() -> TestResult {
        let mut host = Host::new()?;
        let setup = host.miner.setup()?;
        host.core
            .with_job_book(|book| host.connection.feed(&setup, book))?;
        let mut transmit = super::PendingTransmit {
            bytes: host.connection.take_transmit(),
            offset: 0,
        };
        let mut first = [0; 3];
        transmit.flush(&mut first.as_mut_slice())?;
        assert!(host.miner.open(&first)?.is_empty());
        let mut tail = Vec::new();
        transmit.flush(&mut tail)?;
        let frames = host.miner.open(&tail)?;
        assert!(has(&frames, MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS));
        assert_eq!(transmit.remaining(), 0);

        let mut large = super::PendingTransmit {
            bytes: vec![1; super::WRITE_QUANTUM + 1],
            offset: 0,
        };
        let mut sent = Vec::new();
        large.flush(&mut sent)?;
        assert_eq!(sent.len(), super::WRITE_QUANTUM);
        assert_eq!(large.remaining(), 1);
        Ok(())
    }

    #[test]
    fn oversized_encrypted_frame_is_rejected_before_buffering_its_body() -> TestResult {
        use bitcoin_rs_wire::mining::pool::stratum::sv2::{Error, TransportError};

        let host = Host::new()?;
        let authority = authority()?;
        let mut config = server_config(&host.ledger)?;
        config.limits.max_frame_payload = 64;
        let mut connection = host.core.with_job_book(|book| {
            Connection::accept(&authority, super::CERTIFICATE_VALIDITY, config, book)
        })?;
        let mut miner = handshake(*authority.public(), |wire| {
            host.core
                .with_job_book(|book| connection.feed(wire, book))?;
            Ok(connection.take_transmit())
        })?;
        let request = OpenStandardMiningChannel {
            request_id: 1,
            user_identity: text("1234567890123456789012345678901234567890")?,
            nominal_hash_rate: 1.0e12,
            max_target: U256::from(&[0xff_u8; 32]),
        };
        let wire = miner.seal(MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL, false, request)?;
        let header = &wire[..codec_sv2::ENCRYPTED_SV2_FRAME_HEADER_SIZE];
        assert!(matches!(
            host.core
                .with_job_book(|book| connection.feed(header, book)),
            Err(Error::Transport(TransportError::FrameTooLarge {
                limit: 64
            }))
        ));
        assert!(connection.is_closing());
        Ok(())
    }
}
