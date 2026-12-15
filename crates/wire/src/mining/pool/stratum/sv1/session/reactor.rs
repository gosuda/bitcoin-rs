use super::super::LineBuffer;
use super::{
    AccountResolver, AuthDenied, Authorization, ConnectionPermit, Flow, LatchReader, RefusalReason,
    RequestId, ServerEvent, SessionEnd, SessionState, Shared, ShutdownReport, WorkerIdentity,
};
use crossbeam_channel::{Receiver, Sender, bounded};
use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const LISTENER: Token = Token(0);
const WAKE: Token = Token(1);
const MAX_WORKERS: usize = 4;
const ACCEPT_BATCH: usize = 32;
const IO_BATCH: usize = 128;
const FRAME_BATCH: usize = 16;
const WRITE_BATCH: usize = 64 * 1024;

struct Protocol {
    token: Token,
    session: SessionState,
    input: LineBuffer,
    buffered: bool,
    resume_frames: bool,
    output: Vec<u8>,
    closing: Option<SessionEnd>,
    last_activity: Instant,
    next_poll: Instant,
}

impl Protocol {
    fn poll_due(&self, now: Instant) -> bool {
        self.session.is_ready() && (self.session.poll_hint || self.next_poll <= now)
    }

    fn process(&mut self) {
        let now = Instant::now();
        if self.session.is_ready() && !std::mem::take(&mut self.resume_frames) {
            let flow = if self.poll_due(now) {
                let flow = self.session.poll(&mut self.output);
                self.next_poll = Instant::now() + self.session.shared.config.poll_interval;
                flow
            } else {
                self.session.publish(&mut self.output)
            };
            if let Flow::Close(end) = flow {
                self.closing = Some(end);
                return;
            }
            if !self.output.is_empty() {
                self.resume_frames = self.buffered;
                return;
            }
        }
        if !self.buffered {
            return;
        }
        for _ in 0..FRAME_BATCH {
            if self.session.shared.cancel.is_triggered() {
                return;
            }
            let frame = match self.input.next_frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => {
                    self.buffered = false;
                    return;
                }
                Err(_) => {
                    self.closing = Some(SessionEnd::FrameTooLong);
                    return;
                }
            };
            self.last_activity = Instant::now();
            if let Flow::Close(end) = self.session.handle_frame(&frame, &mut self.output) {
                self.closing = Some(end);
                return;
            }
            if self.session.poll_hint || self.session.authorization.is_some() {
                break;
            }
        }
    }
}

struct Client {
    stream: TcpStream,
    peer: SocketAddr,
    protocol: Option<Box<Protocol>>,
    scheduled: bool,
    writable: bool,
    started: Instant,
    partial_since: Option<Instant>,
    write_until: Option<Instant>,
    sent: usize,
    _permit: ConnectionPermit,
}

enum Step {
    Again,
    Park,
    Process,
    Authorize,
}

fn write_chunk(
    stream: &mut impl Write,
    output: &[u8],
    sent: &mut usize,
) -> Result<Step, SessionEnd> {
    let pending = &output[*sent..];
    match stream.write(&pending[..pending.len().min(WRITE_BATCH)]) {
        Ok(0) => Err(SessionEnd::Io(io::ErrorKind::WriteZero)),
        Ok(count) => {
            *sent += count;
            Ok(Step::Again)
        }
        Err(error) => match error.kind() {
            io::ErrorKind::WouldBlock => Ok(Step::Park),
            io::ErrorKind::Interrupted => Ok(Step::Again),
            io::ErrorKind::TimedOut => Err(SessionEnd::WriteTimeout),
            kind => Err(SessionEnd::Io(kind)),
        },
    }
}

impl Client {
    fn expiry(&self, protocol: &Protocol) -> (Instant, SessionEnd) {
        let config = &protocol.session.shared.config;
        let mut expiry = (
            protocol.last_activity + config.idle_timeout,
            SessionEnd::IdleTimeout,
        );
        if !protocol.session.is_ready() && self.started + config.handshake_timeout <= expiry.0 {
            expiry = (
                self.started + config.handshake_timeout,
                SessionEnd::HandshakeTimeout,
            );
        }
        if let Some(partial) = self.partial_since
            && partial + config.frame_timeout < expiry.0
        {
            expiry = (partial + config.frame_timeout, SessionEnd::FrameTimeout);
        }
        if let Some(until) = self.write_until
            && (until <= expiry.0 || protocol.closing.is_some())
        {
            expiry = (until, SessionEnd::WriteTimeout);
        }
        expiry
    }

    fn deadline(&self, protocol: &Protocol) -> Instant {
        let expiry = self.expiry(protocol).0;
        if self.write_until.is_none() && protocol.session.is_ready() {
            expiry.min(protocol.next_poll)
        } else {
            expiry
        }
    }

    fn step(&mut self, protocol: &mut Protocol, chunk: &mut [u8]) -> Result<Step, SessionEnd> {
        let now = Instant::now();
        let (until, end) = self.expiry(protocol);
        if now >= until {
            return Err(end);
        }
        if !protocol.output.is_empty() {
            self.write_until
                .get_or_insert_with(|| now + protocol.session.shared.config.write_timeout);
            let step = write_chunk(&mut self.stream, &protocol.output, &mut self.sent)?;
            if self.sent == protocol.output.len() {
                protocol.output.clear();
                self.sent = 0;
                self.write_until = None;
            }
            return Ok(step);
        }
        if let Some(end) = protocol.closing.take() {
            return Err(end);
        }
        if protocol.session.authorization.is_some() {
            return Ok(Step::Authorize);
        }
        if protocol.buffered {
            return Ok(Step::Process);
        }
        let count = match self.stream.read(chunk) {
            Ok(0) => return Err(SessionEnd::ClientClosed),
            Ok(count) => count,
            Err(error) => {
                return match error.kind() {
                    io::ErrorKind::WouldBlock if protocol.poll_due(now) => Ok(Step::Process),
                    io::ErrorKind::WouldBlock => Ok(Step::Park),
                    io::ErrorKind::Interrupted => Ok(Step::Again),
                    kind => Err(SessionEnd::Io(kind)),
                };
            }
        };
        let bytes = &chunk[..count];
        protocol
            .input
            .push(bytes)
            .map_err(|_| SessionEnd::FrameTooLong)?;
        if bytes.contains(&b'\n') {
            self.partial_since = (!bytes.ends_with(b"\n")).then_some(now);
        } else {
            self.partial_since.get_or_insert(now);
        }
        protocol.buffered = true;
        Ok(Step::Process)
    }
}

enum Completed {
    Processed(Token, Option<Box<Protocol>>),
    Authorized {
        token: Token,
        id: Option<RequestId>,
        login: String,
        identity: Option<Result<WorkerIdentity, AuthDenied>>,
    },
}

fn resolve(
    jobs: &Receiver<(Token, Authorization)>,
    done: &Sender<Completed>,
    wake: &std::sync::Weak<Waker>,
    cancel: &LatchReader,
    accounts: &dyn AccountResolver,
) {
    while let Ok((token, (id, authorize))) = jobs.recv() {
        if cancel.is_triggered() {
            break;
        }
        let identity = catch_unwind(AssertUnwindSafe(|| {
            accounts.resolve(&authorize.login, &authorize.password)
        }))
        .ok();
        let result = Completed::Authorized {
            token,
            id,
            login: authorize.login,
            identity,
        };
        if done.send(result).is_err() {
            break;
        }
        if let Some(wake) = wake.upgrade() {
            let _ = wake.wake();
        }
    }
}

fn work(jobs: &Receiver<Box<Protocol>>, done: &Sender<Completed>, wake: &Waker) {
    while let Ok(mut protocol) = jobs.recv() {
        let token = protocol.token;
        let result = catch_unwind(AssertUnwindSafe(move || {
            if !protocol.session.shared.cancel.is_triggered() {
                protocol.process();
            }
            protocol
        }));
        if done.send(Completed::Processed(token, result.ok())).is_err() {
            break;
        }
        let _ = wake.wake();
    }
}

struct Reactor {
    shared: Arc<Shared>,
    poll: Poll,
    clients: HashMap<Token, Client>,
    deadlines: BTreeSet<(Instant, Token)>,
    ready: VecDeque<Token>,
    pending: VecDeque<Token>,
    running: usize,
    auth_pending: VecDeque<Token>,
    resolving: Vec<Token>,
    next_token: usize,
    report: ShutdownReport,
}

fn register(
    registry: &Registry,
    stream: &mut TcpStream,
    token: Token,
    nodelay: impl FnOnce(&TcpStream) -> io::Result<()>,
) -> io::Result<()> {
    let _ = nodelay(stream);
    registry.register(stream, token, Interest::READABLE)
}

impl Reactor {
    fn admit(&mut self, mut stream: TcpStream, peer: SocketAddr) {
        let mut refuse = |stream: &TcpStream, reason| {
            let _ = stream.shutdown(Shutdown::Both);
            if catch_unwind(AssertUnwindSafe(|| {
                self.shared.emit(&ServerEvent::Refused { peer, reason })
            }))
            .is_err()
            {
                self.report.sessions_panicked += 1;
            }
        };
        if self.clients.len() >= self.shared.config.max_connections {
            refuse(&stream, RefusalReason::ConnectionLimit);
            return;
        }
        let permit = match self.shared.limiter.try_admit(peer.ip()) {
            Ok(permit) => permit,
            Err(reason) => {
                refuse(&stream, reason);
                return;
            }
        };
        let token = loop {
            self.next_token = self.next_token.wrapping_add(1).max(2);
            let next = Token(self.next_token);
            if !self.clients.contains_key(&next) && !self.resolving.contains(&next) {
                break next;
            }
        };
        if register(self.poll.registry(), &mut stream, token, |socket| {
            socket.set_nodelay(true)
        })
        .is_err()
        {
            metrics::counter!("pool.sv1.connection_spawn_failures_total").increment(1);
            refuse(&stream, RefusalReason::SpawnFailed);
            return;
        }
        let now = Instant::now();
        let protocol = Protocol {
            token,
            session: SessionState::new(Arc::clone(&self.shared), token.0 - 1, peer),
            input: LineBuffer::new(self.shared.config.max_frame_bytes),
            buffered: false,
            resume_frames: false,
            output: Vec::new(),
            closing: None,
            last_activity: now,
            next_poll: now + self.shared.config.poll_interval,
        };
        self.clients.insert(
            token,
            Client {
                stream,
                peer,
                protocol: Some(Box::new(protocol)),
                scheduled: true,
                writable: false,
                started: now,
                partial_since: None,
                write_until: None,
                sent: 0,
                _permit: permit,
            },
        );
        if catch_unwind(AssertUnwindSafe(|| {
            self.shared.emit(&ServerEvent::Accepted { peer })
        }))
        .is_err()
        {
            self.finish(token, None);
        } else {
            self.ready.push_back(token);
        }
    }

    fn finish(&mut self, token: Token, end: Option<SessionEnd>) {
        if let Some(client) = self.clients.remove(&token) {
            self.close(client, end);
        }
    }

    fn close(&mut self, mut client: Client, end: Option<SessionEnd>) {
        let _ = self.poll.registry().deregister(&mut client.stream);
        let _ = client.stream.shutdown(Shutdown::Both);
        let peer = client.peer;
        drop(client);
        if let Some(end) = end
            && catch_unwind(AssertUnwindSafe(|| {
                self.shared.emit(&ServerEvent::SessionEnded { peer, end })
            }))
            .is_ok()
        {
            self.report.sessions_joined += 1;
        } else {
            self.report.sessions_panicked += 1;
        }
    }

    fn schedule(&mut self, token: Token) {
        if let Some(client) = self.clients.get_mut(&token)
            && !client.scheduled
            && let Some(protocol) = &client.protocol
        {
            self.deadlines.remove(&(client.deadline(protocol), token));
            client.scheduled = true;
            self.ready.push_back(token);
        }
    }

    fn advance(&mut self, token: Token, chunk: &mut [u8]) {
        let Some(client) = self.clients.get_mut(&token) else {
            return;
        };
        let Some(mut protocol) = client.protocol.take() else {
            return;
        };
        let mut step = client.step(&mut protocol, chunk);
        let write = client.write_until.is_some();
        if step.is_ok() && client.writable != write {
            let interest = if write {
                Interest::WRITABLE
            } else {
                Interest::READABLE
            };
            if let Err(error) = self
                .poll
                .registry()
                .reregister(&mut client.stream, token, interest)
            {
                step = Err(SessionEnd::Io(error.kind()));
            }
            client.writable = write;
        }
        match step {
            Ok(Step::Again) => self.ready.push_back(token),
            Ok(Step::Process) => {
                self.deadlines.insert((client.expiry(&protocol).0, token));
                self.pending.push_back(token);
            }
            Ok(Step::Authorize) => {
                self.deadlines.insert((client.expiry(&protocol).0, token));
                self.auth_pending.push_back(token);
            }
            Ok(Step::Park) => {
                client.scheduled = false;
                self.deadlines.insert((client.deadline(&protocol), token));
            }
            Err(end) => {
                drop(protocol);
                self.finish(token, Some(end));
                return;
            }
        }
        client.protocol = Some(protocol);
    }

    fn complete(&mut self, completed: Completed) {
        match completed {
            Completed::Processed(token, protocol) => {
                self.running -= 1;
                let Some(protocol) = protocol else {
                    self.finish(token, None);
                    return;
                };
                if let Some(client) = self.clients.get_mut(&token) {
                    client.protocol = Some(protocol);
                    self.ready.push_back(token);
                }
            }
            Completed::Authorized {
                token,
                id,
                login,
                identity,
            } => {
                self.resolving.retain(|&active| active != token);
                let Some(client) = self.clients.get_mut(&token) else {
                    return;
                };
                let Some(mut protocol) = client.protocol.take() else {
                    return;
                };
                let (deadline, end) = client.expiry(&protocol);
                self.deadlines.remove(&(deadline, token));
                let Some(identity) = identity else {
                    drop(protocol);
                    self.finish(token, None);
                    return;
                };
                if Instant::now() >= deadline {
                    drop(protocol);
                    self.finish(token, Some(end));
                    return;
                }
                let verdict =
                    protocol
                        .session
                        .on_authorize(id, login, identity, &mut protocol.output);
                if let Flow::Close(end) = protocol.session.apply(verdict) {
                    protocol.closing = Some(end);
                }
                client.protocol = Some(protocol);
                self.ready.push_back(token);
            }
        }
    }

    fn run(
        &mut self,
        listener: &TcpListener,
        jobs: &Sender<Box<Protocol>>,
        auth_jobs: &Sender<(Token, Authorization)>,
        results: &Receiver<Completed>,
        workers: usize,
    ) -> io::Result<()> {
        let mut events = Events::with_capacity(256);
        let mut chunk = [0; 4096];
        let mut accept_at = None;
        while !self.shared.cancel.is_triggered() {
            for result in results.try_iter() {
                self.complete(result);
            }
            let now = Instant::now();
            if accept_at.is_some_and(|at| at <= now) {
                accept_at = Some(now);
                for _ in 0..ACCEPT_BATCH {
                    if self.shared.cancel.is_triggered() {
                        return Ok(());
                    }
                    match listener.accept() {
                        Ok((stream, peer)) => self.admit(stream, peer),
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            accept_at = None;
                            break;
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => {
                            accept_at = Some(now + Duration::from_millis(10));
                            break;
                        }
                    }
                }
            }
            let mut expired_pending = false;
            while let Some(&(deadline, token)) = self.deadlines.first()
                && deadline <= now
            {
                if let Some(client) = self.clients.get(&token)
                    && client.scheduled
                    && let Some(protocol) = &client.protocol
                {
                    let (_, end) = client.expiry(protocol);
                    self.deadlines.pop_first();
                    self.finish(token, Some(end));
                    expired_pending = true;
                } else {
                    self.schedule(token);
                }
            }
            if expired_pending {
                self.pending
                    .retain(|token| self.clients.contains_key(token));
                self.auth_pending
                    .retain(|token| self.clients.contains_key(token));
            }
            for _ in 0..self.ready.len().min(IO_BATCH) {
                if let Some(token) = self.ready.pop_front() {
                    self.advance(token, &mut chunk);
                }
            }
            while self.running < workers
                && let Some(token) = self.pending.pop_front()
            {
                if let Some(client) = self.clients.get_mut(&token)
                    && let Some(protocol) = client.protocol.take()
                {
                    self.deadlines.remove(&(client.expiry(&protocol).0, token));
                    jobs.try_send(protocol)
                        .map_err(|_| io::Error::other("stratum worker unavailable"))?;
                    self.running += 1;
                }
            }
            while self.resolving.len() < workers
                && let Some(token) = self.auth_pending.pop_front()
            {
                if let Some(client) = self.clients.get_mut(&token)
                    && let Some(protocol) = &mut client.protocol
                    && let Some(auth) = protocol.session.authorization.take()
                {
                    auth_jobs
                        .try_send((token, auth))
                        .map_err(|_| io::Error::other("stratum resolver unavailable"))?;
                    self.resolving.push(token);
                }
            }
            let timeout = if self.ready.is_empty() {
                self.deadlines
                    .first()
                    .map(|&(deadline, _)| deadline)
                    .into_iter()
                    .chain(accept_at)
                    .min()
                    .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            } else {
                Some(Duration::ZERO)
            };
            match self.poll.poll(&mut events, timeout) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
            for event in &events {
                match event.token() {
                    LISTENER => {
                        accept_at.get_or_insert_with(Instant::now);
                    }
                    WAKE => {}
                    token => self.schedule(token),
                }
            }
        }
        Ok(())
    }
}

pub(super) struct Threads {
    reactor: JoinHandle<io::Result<(ShutdownReport, bool)>>,
    resolvers: Vec<JoinHandle<()>>,
}

impl Threads {
    pub(super) fn is_finished(&self) -> bool {
        self.reactor.is_finished() && self.resolvers.iter().all(JoinHandle::is_finished)
    }

    pub(super) fn join(self) -> io::Result<ShutdownReport> {
        let (report, drained) = self
            .reactor
            .join()
            .map_err(|_| io::Error::other("stratum reactor panicked during shutdown"))??;
        for worker in self.resolvers {
            if (drained || worker.is_finished()) && worker.join().is_err() {
                return Err(io::Error::other(
                    "stratum resolver panicked during shutdown",
                ));
            }
        }
        Ok(report)
    }
}

pub(super) fn spawn(
    listener: std::net::TcpListener,
    shared: Arc<Shared>,
    accounts: Arc<dyn AccountResolver>,
) -> io::Result<Threads> {
    listener.set_nonblocking(true)?;
    let mut listener = TcpListener::from_std(listener);
    let poll = Poll::new()?;
    poll.registry()
        .register(&mut listener, LISTENER, Interest::READABLE)?;
    let wake = Arc::new(Waker::new(poll.registry(), WAKE)?);
    let workers = shared.config.max_connections.min(MAX_WORKERS);
    let (done, results) = bounded(workers * 2);
    let (auth_jobs, auth_tasks) = bounded(workers);
    let mut resolvers = Vec::with_capacity(workers);
    for index in 0..workers {
        let tasks = auth_tasks.clone();
        let done = done.clone();
        let wake = Arc::downgrade(&wake);
        let cancel = shared.cancel.clone();
        let accounts = Arc::clone(&accounts);
        resolvers.push(
            thread::Builder::new()
                .name(format!("sv1-auth-{index}"))
                .stack_size(shared.config.thread_stack_bytes)
                .spawn(move || resolve(&tasks, &done, &wake, &cancel, accounts.as_ref()))?,
        );
    }
    let mut reactor = Reactor {
        shared,
        poll,
        clients: HashMap::new(),
        deadlines: BTreeSet::new(),
        ready: VecDeque::new(),
        pending: VecDeque::new(),
        running: 0,
        auth_pending: VecDeque::new(),
        resolving: Vec::with_capacity(workers),
        next_token: 1,
        report: ShutdownReport::default(),
    };
    let (started, ready) = bounded(1);
    let handle = thread::Builder::new()
        .name("sv1-reactor".into())
        .spawn(move || {
            let cancel = Arc::clone(&wake);
            let _guard = reactor.shared.cancel.on_cancel(move || {
                let _ = cancel.wake();
            });
            let outcome = thread::scope(|scope| -> io::Result<()> {
                let (jobs, tasks) = bounded(workers);
                for index in 0..workers {
                    let tasks = tasks.clone();
                    let done = done.clone();
                    let wake = Arc::clone(&wake);
                    let _worker = thread::Builder::new()
                        .name(format!("sv1-worker-{index}"))
                        .stack_size(reactor.shared.config.thread_stack_bytes)
                        .spawn_scoped(scope, move || work(&tasks, &done, &wake))?;
                }
                let _ = started.send(());
                let result = reactor.run(&listener, &jobs, &auth_jobs, &results, workers);
                drop(auth_jobs);
                drop(listener);
                for client in reactor.clients.values() {
                    let _ = client.stream.shutdown(Shutdown::Both);
                }
                drop(jobs);
                result
            });
            for result in results.try_iter() {
                reactor.complete(result);
            }
            let end = outcome
                .as_ref()
                .err()
                .map_or(SessionEnd::Cancelled, |error| SessionEnd::Io(error.kind()));
            for client in std::mem::take(&mut reactor.clients).into_values() {
                reactor.close(client, Some(end.clone()));
            }
            outcome.map(|()| (reactor.report, reactor.resolving.is_empty()))
        })?;
    if ready.recv().is_err() {
        return match handle.join() {
            Ok(Err(error)) => Err(error),
            _ => Err(io::Error::other("stratum worker startup failed")),
        };
    }
    Ok(Threads {
        reactor: handle,
        resolvers,
    })
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "fixture setup must fail loudly")]
mod tests {
    use super::*;

    #[test]
    fn a_failed_nodelay_does_not_close_the_session() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let mut client =
            std::net::TcpStream::connect(listener.local_addr().expect("address")).expect("client");
        let (server, _) = listener.accept().expect("accept");
        server.set_nonblocking(true).expect("nonblocking");
        let mut stream = TcpStream::from_std(server);
        let mut poll = Poll::new().expect("poll");
        let mut events = Events::with_capacity(2);
        register(poll.registry(), &mut stream, Token(2), |_| {
            Err(io::Error::other("test-injected nodelay failure"))
        })
        .expect("mandatory registration");
        client.write_all(b"a").expect("send");
        poll.poll(&mut events, Some(Duration::from_secs(2)))
            .expect("poll");
        assert!(
            events
                .iter()
                .any(|event| event.token() == Token(2) && event.is_readable())
        );
    }

    struct Blocked;
    impl Write for Blocked {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn short_write_resumes_at_the_first_unsent_byte_after_backpressure() {
        let bytes = b"first\nsecond\n";
        let mut sent = 0;
        let mut head = [0; 3];
        let mut tail = [0; 10];
        write_chunk(&mut &mut head[..], bytes, &mut sent).expect("short write");
        assert_eq!(&head, b"fir");
        assert!(matches!(
            write_chunk(&mut Blocked, bytes, &mut sent),
            Ok(Step::Park)
        ));
        write_chunk(&mut &mut tail[..], bytes, &mut sent).expect("resume");
        assert_eq!(&tail, b"st\nsecond\n");
        assert_eq!(sent, bytes.len());
    }
}
