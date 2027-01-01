mod reactor;

use bitcoin_rs_consensus::latch::{LatchReader, LatchWriter};
use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, ToSocketAddrs};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::mining::pool::core::{CreditVerdict, Credited, Lease, ShareRequest, SubmitFailure};
use crate::mining::pool::{
    BlockOutcome, JobId, PoolCore, SessionId, SessionOpenError, ShareClass, ShareError,
    StaleReason, WorkerIdentity,
};
use bitcoin_rs_consensus::primitives::BlockHash;

use super::vardiff::VarDiff;
use super::{
    AccountResolver, AuthDenied, Authorize, ClientRequest, Configure, Difficulty, DifficultyPolicy,
    Incoming, Request, RequestId, Submit, Subscribe, decode_line, encode_error, encode_hex,
    encode_notify, encode_reject, encode_result, encode_set_difficulty, errors, json_string,
    parse_wire_job_id,
};

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub type Observer = Arc<dyn Fn(&ServerEvent) + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    ConnectionLimit,
    PerIpLimit,
    SpawnFailed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEnd {
    ClientClosed,
    Cancelled,
    HandshakeTimeout,
    IdleTimeout,
    FrameTimeout,
    FrameTooLong,
    WriteTimeout,
    Io(io::ErrorKind),
    TooManyViolations,
    TooManyAuthFailures,
    TooManyRejects,
    PoolRefused,
    PoolFault(&'static str),
    ConsensusQuarantine,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerEvent {
    Accepted {
        peer: SocketAddr,
    },
    Refused {
        peer: SocketAddr,
        reason: RefusalReason,
    },
    Subscribed {
        peer: SocketAddr,
        session: SessionId,
        user_agent: Option<String>,
    },
    ShareAccepted {
        session: SessionId,
        hash: BlockHash,
        class: ShareClass,
        delivered: bool,
    },
    BlockSubmitted {
        hash: BlockHash,
        outcome: BlockOutcome,
    },
    SessionEnded {
        peer: SocketAddr,
        end: SessionEnd,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub field: &'static str,
    pub reason: &'static str,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid server config `{}`: {}", self.field, self.reason)
    }
}

impl Error for ConfigError {}

fn require(ok: bool, field: &'static str, reason: &'static str) -> Result<(), ConfigError> {
    if ok {
        Ok(())
    } else {
        Err(ConfigError { field, reason })
    }
}

const WORKER_STACK_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub max_frame_bytes: usize,
    pub max_notify_bytes: usize,
    pub poll_interval: Duration,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    pub frame_timeout: Duration,
    pub write_timeout: Duration,
    pub max_workers_per_session: usize,
    pub max_auth_failures: u32,
    pub max_consecutive_violations: u32,
    pub max_consecutive_share_rejects: u32,
    pub retarget_grace: Duration,
    pub thread_stack_bytes: usize,
    pub difficulty: DifficultyPolicy,
}

impl ServerConfig {
    #[must_use]
    pub fn new(difficulty: DifficultyPolicy) -> Self {
        Self {
            max_connections: 1024,
            max_connections_per_ip: 64,
            max_frame_bytes: super::DEFAULT_MAX_FRAME_BYTES,
            max_notify_bytes: 1024 * 1024,
            poll_interval: Duration::from_millis(100),
            handshake_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(300),
            frame_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(10),
            max_workers_per_session: 8,
            max_auth_failures: 3,
            max_consecutive_violations: 16,
            max_consecutive_share_rejects: 512,
            retarget_grace: Duration::from_secs(10),
            thread_stack_bytes: WORKER_STACK_BYTES,
            difficulty,
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_connection_limits()?;
        self.validate_timeouts()
    }

    fn validate_connection_limits(&self) -> Result<(), ConfigError> {
        require(
            self.max_connections > 0,
            "max_connections",
            "must be at least 1",
        )?;
        require(
            self.max_connections_per_ip > 0,
            "max_connections_per_ip",
            "must be at least 1",
        )?;
        require(
            (256..=1 << 20).contains(&self.max_frame_bytes),
            "max_frame_bytes",
            "must be within 256 bytes and 1 MiB",
        )?;
        require(
            (1024..=16 << 20).contains(&self.max_notify_bytes),
            "max_notify_bytes",
            "must be within 1 KiB and 16 MiB",
        )?;
        require(
            !self.poll_interval.is_zero() && self.poll_interval <= self.frame_timeout,
            "poll_interval",
            "must be nonzero and at most frame_timeout",
        )
    }

    fn validate_timeouts(&self) -> Result<(), ConfigError> {
        let day = Duration::new(86_400, 0);
        require(
            !self.handshake_timeout.is_zero() && self.handshake_timeout <= day,
            "handshake_timeout",
            "must be within 1 ns and one day",
        )?;
        require(
            !self.idle_timeout.is_zero() && self.idle_timeout <= day,
            "idle_timeout",
            "must be within 1 ns and one day",
        )?;
        require(
            !self.frame_timeout.is_zero() && self.frame_timeout <= day,
            "frame_timeout",
            "must be within 1 ns and one day",
        )?;
        require(
            !self.write_timeout.is_zero() && self.write_timeout <= day,
            "write_timeout",
            "must be within 1 ns and one day",
        )?;
        require(
            self.max_workers_per_session > 0,
            "max_workers_per_session",
            "must be at least 1",
        )?;
        require(
            self.max_auth_failures > 0,
            "max_auth_failures",
            "must be at least 1",
        )?;
        require(
            self.max_consecutive_violations > 0,
            "max_consecutive_violations",
            "must be at least 1",
        )?;
        require(
            self.max_consecutive_share_rejects > 0,
            "max_consecutive_share_rejects",
            "must be at least 1",
        )?;
        require(
            self.retarget_grace <= Duration::from_secs(3600),
            "retarget_grace",
            "must be at most one hour",
        )?;
        require(
            self.thread_stack_bytes >= WORKER_STACK_BYTES,
            "thread_stack_bytes",
            "must be at least 2 MiB",
        )
    }
}

struct DeferredResponse {
    id: Option<RequestId>,
    credited: Credited,
}

fn share_error_wire(error: &ShareError) -> super::WireError {
    match error {
        ShareError::UnknownSession(_) | ShareError::SessionPrefixLength { .. } => errors::INTERNAL,
        ShareError::UnknownJob(_)
        | ShareError::Stale {
            reason: StaleReason::Retired,
            ..
        } => errors::JOB_NOT_FOUND_ERROR,
        ShareError::Stale { .. } => errors::STALE_SHARE,
        ShareError::ExtranonceLength { .. } => errors::INVALID_EXTRANONCE2_LENGTH,
        ShareError::VersionOutsideMask { .. } => errors::VERSION_BITS_OUTSIDE_MASK,
        ShareError::TimeTooEarly { .. } | ShareError::TimeTooLate { .. } => errors::INVALID_NTIME,
        ShareError::Duplicate { .. } => errors::DUPLICATE_SHARE_ERROR,
        ShareError::BelowTarget { .. } => errors::LOW_DIFFICULTY_SHARE,
        ShareError::JobShareCapacity { .. } => errors::JOB_SHARE_CAPACITY,
    }
}

pub struct ServerDeps {
    pub pool: Arc<PoolCore>,
    pub accounts: Arc<dyn AccountResolver>,
    pub observer: Option<Observer>,
}

pub struct ConnectionLimiter {
    max_connections: usize,
    max_connections_per_ip: usize,
    state: Mutex<AdmissionState>,
}

struct AdmissionState {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

pub struct ConnectionPermit {
    limiter: Arc<ConnectionLimiter>,
    ip: IpAddr,
}

impl ConnectionLimiter {
    pub fn new(max_connections: usize, max_connections_per_ip: usize) -> Result<Self, ConfigError> {
        require(max_connections > 0, "max_connections", "must be at least 1")?;
        require(
            max_connections_per_ip > 0,
            "max_connections_per_ip",
            "must be at least 1",
        )?;
        Ok(Self {
            max_connections,
            max_connections_per_ip,
            state: Mutex::new(AdmissionState {
                total: 0,
                per_ip: HashMap::new(),
            }),
        })
    }

    pub fn try_admit(self: &Arc<Self>, ip: IpAddr) -> Result<ConnectionPermit, RefusalReason> {
        let mut state = locked(&self.state);
        if state.total >= self.max_connections {
            return Err(RefusalReason::ConnectionLimit);
        }
        let current = state.per_ip.get(&ip).copied().unwrap_or(0);
        if current >= self.max_connections_per_ip {
            return Err(RefusalReason::PerIpLimit);
        }
        state.total += 1;
        state.per_ip.insert(ip, current + 1);
        Ok(ConnectionPermit {
            limiter: Arc::clone(self),
            ip,
        })
    }

    #[must_use]
    pub fn active(&self) -> usize {
        locked(&self.state).total
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let mut state = locked(&self.limiter.state);
        state.total = state.total.saturating_sub(1);
        if let Some(current) = state.per_ip.get_mut(&self.ip) {
            *current = current.saturating_sub(1);
            if *current == 0 {
                state.per_ip.remove(&self.ip);
            }
        }
    }
}

struct Shared {
    config: ServerConfig,
    pool: Arc<PoolCore>,
    observer: Option<Observer>,
    cancel: LatchReader,
    limiter: Arc<ConnectionLimiter>,
    max_jobs: usize,
}

impl Shared {
    fn emit(&self, event: &ServerEvent) {
        if let Some(observer) = &self.observer {
            observer(event);
        }
    }
}

enum Flow {
    Continue,
    Close(SessionEnd),
}

enum Verdict {
    Good,
    Accepted,
    Ignored,
    Violation,
    Rejected,
    Fatal(SessionEnd),
}

type Authorization = (Option<RequestId>, Authorize);

struct SessionState {
    shared: Arc<Shared>,
    ordinal: usize,
    peer: SocketAddr,
    lease: Option<Lease>,
    workers: Vec<(String, WorkerIdentity)>,
    version_rolling: Option<u32>,
    work_started: bool,
    vardiff: VarDiff,
    seq: u64,
    poll_hint: bool,
    authorization: Option<Authorization>,
    auth_failures: u32,
    violations: u32,
    rejects: u32,
    deferred: Option<DeferredResponse>,
}

fn emit_line(out: &mut Vec<u8>, line: &str) {
    out.extend_from_slice(line.as_bytes());
}

fn emit_reply(request: &Request, out: &mut Vec<u8>, line: &str) {
    if request.has_id {
        emit_line(out, line);
    }
}

impl SessionState {
    fn new(shared: Arc<Shared>, ordinal: usize, peer: SocketAddr) -> Self {
        let vardiff = VarDiff::new(&shared.config.difficulty, shared.max_jobs);
        Self {
            shared,
            ordinal,
            peer,
            lease: None,
            workers: Vec::new(),
            version_rolling: None,
            work_started: false,
            vardiff,
            seq: 0,
            poll_hint: false,
            authorization: None,
            auth_failures: 0,
            violations: 0,
            rejects: 0,
            deferred: None,
        }
    }

    fn is_ready(&self) -> bool {
        self.lease.is_some() && !self.workers.is_empty()
    }

    fn handle_frame(&mut self, frame: &[u8], out: &mut Vec<u8>) -> Flow {
        let verdict = match decode_line(frame) {
            Err(failure) => {
                if failure.has_id {
                    emit_line(out, &encode_error(&failure.id, &failure.error));
                }
                Verdict::Violation
            }
            Ok(Incoming::Response) => Verdict::Ignored,
            Ok(Incoming::Request(request)) => self.dispatch(request, out),
        };
        self.apply(verdict)
    }

    fn apply(&mut self, verdict: Verdict) -> Flow {
        let config = &self.shared.config;
        match verdict {
            Verdict::Ignored => Flow::Continue,
            Verdict::Good => {
                self.violations = 0;
                Flow::Continue
            }
            Verdict::Accepted => {
                self.violations = 0;
                self.rejects = 0;
                Flow::Continue
            }
            Verdict::Violation => {
                self.violations = self.violations.saturating_add(1);
                if self.violations >= config.max_consecutive_violations {
                    Flow::Close(SessionEnd::TooManyViolations)
                } else {
                    Flow::Continue
                }
            }
            Verdict::Rejected => {
                self.rejects = self.rejects.saturating_add(1);
                if self.rejects >= config.max_consecutive_share_rejects {
                    Flow::Close(SessionEnd::TooManyRejects)
                } else {
                    Flow::Continue
                }
            }
            Verdict::Fatal(end) => Flow::Close(end),
        }
    }

    fn dispatch(&mut self, request: Request, out: &mut Vec<u8>) -> Verdict {
        let parsed = match ClientRequest::parse(&request) {
            Ok(parsed) => parsed,
            Err(error) => {
                emit_reply(&request, out, &encode_error(&request.id, &error));
                return Verdict::Violation;
            }
        };
        match parsed {
            ClientRequest::Configure(configure) => self.on_configure(&request, &configure, out),
            ClientRequest::Subscribe(subscribe) => self.on_subscribe(&request, subscribe, out),
            ClientRequest::Authorize(authorize) => {
                self.authorization = Some((request.has_id.then_some(request.id), authorize));
                Verdict::Ignored
            }
            ClientRequest::Submit(submit) => self.on_submit(&request, &submit, out),
            ClientRequest::ExtranonceSubscribe => {
                emit_reply(
                    &request,
                    out,
                    &encode_reject(&request.id, &errors::EXTRANONCE_SUBSCRIPTION_UNSUPPORTED),
                );
                Verdict::Ignored
            }
            ClientRequest::SuggestDifficulty(difficulty) => {
                self.on_suggest(&request, difficulty, out)
            }
            ClientRequest::Unknown => {
                emit_reply(
                    &request,
                    out,
                    &encode_error(&request.id, &errors::METHOD_NOT_FOUND),
                );
                Verdict::Violation
            }
        }
    }

    fn on_configure(
        &mut self,
        request: &Request,
        configure: &Configure,
        out: &mut Vec<u8>,
    ) -> Verdict {
        if self.work_started {
            emit_reply(
                request,
                out,
                &encode_error(&request.id, &errors::CONFIGURE_TOO_LATE),
            );
            return Verdict::Violation;
        }
        let mut members: Vec<String> = Vec::new();
        let mut answered: Vec<&str> = Vec::new();
        for name in &configure.extensions {
            if answered.contains(&name.as_str()) {
                continue;
            }
            answered.push(name);
            if name == "version-rolling" {
                let mask =
                    self.shared.pool.version_mask() & configure.version_rolling_mask.unwrap_or(0);
                if mask != 0 && mask.count_ones() >= configure.version_rolling_min_bits {
                    self.version_rolling = Some(mask);
                    members.push(String::from("\"version-rolling\":true"));
                    members.push(format!("\"version-rolling.mask\":\"{mask:08x}\""));
                } else {
                    self.version_rolling = None;
                    members.push(String::from("\"version-rolling\":false"));
                }
            } else {
                members.push(format!("{}:false", json_string(name)));
            }
        }
        emit_reply(
            request,
            out,
            &encode_result(&request.id, &format!("{{{}}}", members.join(","))),
        );
        Verdict::Good
    }

    fn on_subscribe(
        &mut self,
        request: &Request,
        subscribe: Subscribe,
        out: &mut Vec<u8>,
    ) -> Verdict {
        if self.lease.is_some() {
            emit_reply(
                request,
                out,
                &encode_error(&request.id, &errors::ALREADY_SUBSCRIBED),
            );
            return Verdict::Violation;
        }
        let lease = match self.shared.pool.open_lease() {
            Ok(lease) => lease,
            Err(SessionOpenError::Capacity { .. } | SessionOpenError::IdsExhausted) => {
                emit_reply(
                    request,
                    out,
                    &encode_error(&request.id, &errors::POOL_AT_CAPACITY),
                );
                return Verdict::Fatal(SessionEnd::PoolRefused);
            }
        };
        let extranonce1 = encode_hex(lease.session.extranonce_prefix());
        let extranonce2_size = self.shared.pool.layout().rolled_len();
        let tag = format!("{:x}", self.ordinal);
        let result = format!(
            "[[[\"mining.set_difficulty\",\"d{tag}\"],[\"mining.notify\",\"n{tag}\"]],\"{extranonce1}\",{extranonce2_size}]"
        );
        emit_reply(request, out, &encode_result(&request.id, &result));
        self.shared.emit(&ServerEvent::Subscribed {
            peer: self.peer,
            session: lease.session.id(),
            user_agent: subscribe.user_agent,
        });
        self.lease = Some(lease);
        if self.is_ready() {
            self.poll_hint = true;
        }
        Verdict::Good
    }

    fn on_authorize(
        &mut self,
        id: Option<RequestId>,
        login: String,
        identity: Result<WorkerIdentity, AuthDenied>,
        out: &mut Vec<u8>,
    ) -> Verdict {
        let Ok(identity) = identity else {
            self.auth_failures = self.auth_failures.saturating_add(1);
            if let Some(id) = id {
                emit_line(out, &encode_reject(&id, &errors::UNAUTHORIZED_WORKER_ERROR));
            }
            return if self.auth_failures >= self.shared.config.max_auth_failures {
                Verdict::Fatal(SessionEnd::TooManyAuthFailures)
            } else {
                Verdict::Ignored
            };
        };

        if !self.workers.iter().any(|(worker, _)| *worker == login) {
            if self.workers.len() >= self.shared.config.max_workers_per_session {
                if let Some(id) = id {
                    emit_line(out, &encode_error(&id, &errors::TOO_MANY_WORKERS));
                }
                return Verdict::Violation;
            }
            self.workers.push((login, identity));
        }
        if let Some(id) = id {
            emit_line(out, &encode_result(&id, "true"));
        }
        if self.is_ready() {
            self.poll_hint = true;
        }
        Verdict::Good
    }

    fn on_suggest(
        &mut self,
        request: &Request,
        difficulty: Difficulty,
        out: &mut Vec<u8>,
    ) -> Verdict {
        if !self
            .vardiff
            .suggest(&self.shared.config.difficulty, difficulty)
        {
            emit_reply(
                request,
                out,
                &encode_reject(&request.id, &errors::DIFFICULTY_OUT_OF_RANGE),
            );
            return Verdict::Ignored;
        }
        emit_reply(request, out, &encode_result(&request.id, "true"));
        if self.is_ready() {
            self.poll_hint = true;
        }
        Verdict::Good
    }

    fn on_submit(&mut self, request: &Request, submit: &Submit, out: &mut Vec<u8>) -> Verdict {
        let Some(lease) = self.lease.as_ref() else {
            emit_reply(
                request,
                out,
                &encode_error(&request.id, &errors::NOT_SUBSCRIBED_ERROR),
            );
            return Verdict::Violation;
        };
        let Some(identity) = self
            .workers
            .iter()
            .find(|(login, _)| *login == submit.login)
            .map(|(_, identity)| identity.clone())
        else {
            emit_reply(
                request,
                out,
                &encode_error(&request.id, &errors::UNAUTHORIZED_WORKER_ERROR),
            );
            return Verdict::Violation;
        };
        if let Some(bits) = submit.version_bits {
            let Some(mask) = self.version_rolling else {
                emit_reply(
                    request,
                    out,
                    &encode_error(&request.id, &errors::UNEXPECTED_VERSION_BITS),
                );
                return Verdict::Violation;
            };
            if bits & !mask != 0 {
                emit_reply(
                    request,
                    out,
                    &encode_reject(&request.id, &errors::VERSION_BITS_OUTSIDE_MASK),
                );
                return Verdict::Rejected;
            }
        }
        let Some(job) = parse_wire_job_id(&submit.job_id) else {
            emit_reply(
                request,
                out,
                &encode_reject(&request.id, &errors::JOB_NOT_FOUND_ERROR),
            );
            return Verdict::Rejected;
        };
        if self.deferred.is_some() {
            emit_reply(
                request,
                out,
                &encode_reject(&request.id, &errors::ACCOUNTING_UNAVAILABLE),
            );
            return Verdict::Ignored;
        }
        let Some(target) = self.vardiff.target(job, Instant::now()) else {
            emit_reply(
                request,
                out,
                &encode_reject(&request.id, &errors::JOB_NOT_FOUND_ERROR),
            );
            return Verdict::Rejected;
        };
        let version = match self.normalized_version(job, submit) {
            Ok(version) => version,
            Err(failure) => return Self::submit_failure_verdict(request, &failure, out),
        };
        let share_request = ShareRequest {
            session: lease.session.id(),
            job,
            rolled: &submit.extranonce2,
            ntime: submit.ntime,
            nonce: submit.nonce,
            version,
        };
        let session = share_request.session;
        match self.shared.pool.submit(&identity, &share_request, &target) {
            Ok(credited) => self.admit_credited(request, session, credited, out),
            Err(failure) => Self::submit_failure_verdict(request, &failure, out),
        }
    }

    fn normalized_version(&self, job: JobId, submit: &Submit) -> Result<u32, SubmitFailure> {
        match self.shared.pool.with_job_book(|book| {
            let job_ref = book.job(job)?;
            Some(match submit.version_bits {
                Some(bits) => job_ref.version_from_rolled_bits(bits),
                None => Ok(job_ref.version()),
            })
        }) {
            Some(result) => result.map_err(SubmitFailure::Share),
            None => Err(SubmitFailure::Share(ShareError::UnknownJob(job))),
        }
    }

    fn admit_credited(
        &mut self,
        request: &Request,
        session: SessionId,
        credited: Credited,
        out: &mut Vec<u8>,
    ) -> Verdict {
        let reply = request.has_id.then_some(&request.id);
        if credited.completion.is_complete() {
            return self.finish_credit(reply, session, credited, out);
        }
        let verdict = match credited.verdict {
            CreditVerdict::StaleParent => Verdict::Ignored,
            CreditVerdict::Accepted { .. } => Verdict::Accepted,
        };
        self.deferred = Some(DeferredResponse {
            id: reply.cloned(),
            credited,
        });
        self.poll_hint = true;
        verdict
    }

    fn submit_failure_verdict(
        request: &Request,
        failure: &SubmitFailure,
        out: &mut Vec<u8>,
    ) -> Verdict {
        match failure {
            SubmitFailure::Share(error) => {
                let wire = share_error_wire(error);
                if matches!(error, ShareError::ExtranonceLength { .. }) {
                    emit_reply(request, out, &encode_error(&request.id, &wire));
                    Verdict::Violation
                } else {
                    emit_reply(request, out, &encode_reject(&request.id, &wire));
                    Verdict::Rejected
                }
            }
            SubmitFailure::Duplicate => {
                emit_reply(
                    request,
                    out,
                    &encode_reject(&request.id, &errors::DUPLICATE_SHARE_ERROR),
                );
                Verdict::Rejected
            }
            SubmitFailure::OutboxFull => {
                emit_reply(
                    request,
                    out,
                    &encode_reject(&request.id, &errors::ACCOUNTING_UNAVAILABLE),
                );
                Verdict::Ignored
            }
        }
    }

    fn finish_credit(
        &mut self,
        id: Option<&RequestId>,
        session: SessionId,
        credited: Credited,
        out: &mut Vec<u8>,
    ) -> Verdict {
        if credited.completion.is_rejected() {
            if let Some(id) = id {
                emit_line(out, &encode_reject(id, &errors::DUPLICATE_SHARE_ERROR));
            }
            return Verdict::Rejected;
        }
        let CreditVerdict::Accepted { hash, class, block } = credited.verdict else {
            if let Some(id) = id {
                emit_line(out, &encode_reject(id, &errors::STALE_SHARE));
            }
            return Verdict::Rejected;
        };
        self.vardiff.accepted();
        self.shared.emit(&ServerEvent::ShareAccepted {
            session,
            hash,
            class,
            delivered: true,
        });
        if let Some(outcome) = block {
            self.shared
                .emit(&ServerEvent::BlockSubmitted { hash, outcome });
        }
        if let Some(id) = id {
            emit_line(out, &encode_result(id, "true"));
        }
        Verdict::Accepted
    }

    fn poll(&mut self, out: &mut Vec<u8>) -> Flow {
        self.poll_hint = false;
        self.work_started = true;
        self.shared
            .pool
            .drain_outbox_until(&|| self.shared.cancel.is_triggered());
        if let Some(response) = self
            .deferred
            .take_if(|r| r.credited.completion.is_complete())
            && let Some(lease) = &self.lease
        {
            let stale = matches!(response.credited.verdict, CreditVerdict::StaleParent);
            let verdict = self.finish_credit(
                response.id.as_ref(),
                lease.session.id(),
                response.credited,
                out,
            );
            if stale && let Flow::Close(end) = self.apply(verdict) {
                return Flow::Close(end);
            }
        }
        self.publish(out)
    }

    fn publish(&mut self, out: &mut Vec<u8>) -> Flow {
        let latest = self.shared.pool.latest();
        if latest.quarantined {
            return Flow::Close(SessionEnd::ConsensusQuarantine);
        }
        let job = latest.job.filter(|_| latest.seq > self.seq);
        let config = &self.shared.config;
        if let Some(difficulty) = self.vardiff.poll(
            &config.difficulty,
            Instant::now(),
            config.retarget_grace,
            job.as_ref().map(|job| job.id()),
        ) {
            emit_line(out, &encode_set_difficulty(difficulty));
        }
        if let Some(job) = job {
            let line = encode_notify(&job, latest.clean_seq > self.seq);
            if line.len() > config.max_notify_bytes {
                return Flow::Close(SessionEnd::PoolFault("notify exceeds the configured limit"));
            }
            emit_line(out, &line);
            self.seq = latest.seq;
        }
        Flow::Continue
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShutdownReport {
    pub sessions_joined: usize,
    pub sessions_panicked: usize,
}

pub struct Server {
    local_addr: SocketAddr,
    limiter: Arc<ConnectionLimiter>,
    cancel: LatchWriter,
    reactor: Option<reactor::Threads>,
}

impl Server {
    pub fn bind<A: ToSocketAddrs>(
        addr: A,
        config: ServerConfig,
        deps: ServerDeps,
    ) -> io::Result<Self> {
        config
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let limiter = Arc::new(
            ConnectionLimiter::new(config.max_connections, config.max_connections_per_ip)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
        );
        Self::bind_with_limiter(addr, config, deps, limiter)
    }

    pub fn bind_with_limiter<A: ToSocketAddrs>(
        addr: A,
        config: ServerConfig,
        deps: ServerDeps,
        limiter: Arc<ConnectionLimiter>,
    ) -> io::Result<Self> {
        config
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let listener = TcpListener::bind(addr)?;
        Self::bind_with_limiter_on_listener(listener, config, deps, limiter)
    }

    pub fn bind_with_limiter_on_listener(
        listener: TcpListener,
        config: ServerConfig,
        deps: ServerDeps,
        limiter: Arc<ConnectionLimiter>,
    ) -> io::Result<Self> {
        config
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let local_addr = listener.local_addr()?;
        let cancel = LatchWriter::new();
        let max_jobs = deps.pool.with_job_book(|book| book.config().max_jobs);
        let shared = Arc::new(Shared {
            config,
            pool: deps.pool,
            observer: deps.observer,
            cancel: cancel.reader(),
            limiter: Arc::clone(&limiter),
            max_jobs,
        });
        let reactor = reactor::spawn(listener, shared, deps.accounts)?;
        Ok(Self {
            local_addr,
            limiter,
            cancel,
            reactor: Some(reactor),
        })
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub fn active_sessions(&self) -> usize {
        self.limiter.active()
    }

    pub fn shutdown(mut self) -> ShutdownReport {
        self.stop()
    }

    pub fn shutdown_until(&mut self, deadline: Instant) -> io::Result<ShutdownReport> {
        self.cancel.trigger();
        while self
            .reactor
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
        {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "stratum server shutdown deadline expired",
                ));
            }
            thread::sleep(remaining.min(Duration::from_millis(5)));
        }
        self.join()
    }

    fn join(&mut self) -> io::Result<ShutdownReport> {
        let Some(handle) = self.reactor.take() else {
            return Ok(ShutdownReport::default());
        };
        handle.join()
    }

    fn stop(&mut self) -> ShutdownReport {
        self.cancel.trigger();
        self.join().unwrap_or(ShutdownReport {
            sessions_panicked: 1,
            ..ShutdownReport::default()
        })
    }

    #[must_use]
    pub fn cancel_writer(&self) -> &LatchWriter {
        &self.cancel
    }

    #[must_use]
    pub fn cancel_token(&self) -> LatchReader {
        self.cancel.reader()
    }

    pub fn abandon(&mut self) {
        self.cancel.trigger();
        drop(self.reactor.take());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
#[expect(clippy::expect_used, reason = "fixture setup must fail loudly")]
mod tests {
    use super::*;
    use crate::mining::pool::stratum::sv1::{Password, StaticAccountResolver};
    use crate::mining::pool::{
        AcceptedShare, BlockReceipt, Extranonce, ExtranonceLayout, FoundBlock, JobBookConfig,
        LedgerUnavailable, RecordOutcome, ShareLedger,
    };
    use crate::mining::{
        Candidate, CandidateContext, CoinbaseBudget, CoinbaseReserve, FakeMiningControl,
        MiningControlError, assemble_candidate,
    };
    use bitcoin_rs_chain::chain::compact_is_met_by;
    use bitcoin_rs_consensus::primitives::{CompactTarget, Hash256, Network};
    use bitcoin_rs_mempool::{Mempool, MempoolLimits};
    use std::collections::HashSet;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    const WAIT: Duration = Duration::from_secs(3);

    fn config() -> ServerConfig {
        ServerConfig::new(DifficultyPolicy::new("1", "1", "1").expect("policy"))
    }

    fn book_config() -> JobBookConfig {
        JobBookConfig {
            budget: CoinbaseBudget {
                additional_size: 100,
                additional_sigops: 0,
            },
            extranonce: ExtranonceLayout::new(4, 4),
            coinbase_tag: Vec::new(),
            version_mask: 0,
            ntime_forward_secs: 60,
            max_jobs: 4,
            max_sessions: 32,
            max_shares_per_job: 16,
        }
    }

    fn server(
        config: ServerConfig,
        accounts: Arc<dyn AccountResolver>,
        observer: Observer,
    ) -> Server {
        let book = book_config();
        let mut script = vec![0, 20];
        script.extend_from_slice(&[1; 20]);
        let pool = PoolCore::solo(book, Arc::new(FakeMiningControl::default()), script)
            .expect("test pool");
        Server::bind(
            "127.0.0.1:0",
            config,
            ServerDeps {
                pool: Arc::new(pool),
                accounts,
                observer: Some(observer),
            },
        )
        .expect("server")
    }

    fn client(server: &Server) -> BufReader<TcpStream> {
        let stream = TcpStream::connect(server.local_addr()).expect("connect");
        stream.set_read_timeout(Some(WAIT)).expect("read timeout");
        stream.set_write_timeout(Some(WAIT)).expect("write timeout");
        BufReader::new(stream)
    }

    fn reply(client: &mut BufReader<TcpStream>) -> String {
        let mut line = String::new();
        client.read_line(&mut line).expect("read response");
        line
    }

    #[derive(Default)]
    struct GatedLedger {
        open: AtomicBool,
        shares: Mutex<Vec<BlockHash>>,
        blocks: Mutex<Vec<BlockHash>>,
    }

    impl ShareLedger for GatedLedger {
        fn record_share(
            &self,
            _worker: &WorkerIdentity,
            share: &AcceptedShare,
        ) -> Result<RecordOutcome, LedgerUnavailable> {
            locked(&self.shares).push(share.hash);
            Ok(RecordOutcome::Recorded)
        }

        fn record_block(
            &self,
            _worker: &WorkerIdentity,
            block: &FoundBlock,
            _submission: &Result<BlockReceipt, MiningControlError>,
        ) -> Result<(), LedgerUnavailable> {
            if !self.open.load(Ordering::Acquire) {
                return Err(LedgerUnavailable);
            }
            locked(&self.blocks).push(block.share.hash);
            Ok(())
        }
    }

    fn regtest_candidate() -> Arc<Candidate> {
        let context = CandidateContext {
            previous_block_hash: Hash256::from_le_bytes(&[0x33; 32]),
            height: 100,
            version: 0x2000_0000,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            min_time: 1_700_000_001,
            current_time: 1_700_000_600,
            locktime_cutoff: 1_700_000_000,
            staged_parent_mtp: 1_700_000_000,
            coinbase_reserve: CoinbaseReserve::EXACT,
            network: Network::Regtest,
            csv_active: true,
            segwit_active: true,
            max_weight: 4_000_000,
            max_size: 4_000_000,
            max_sigops: 80_000,
        };
        let mempool = Mempool::new(MempoolLimits::default());
        Arc::new(assemble_candidate(&context, &mempool, &[0x51]).expect("regtest candidate"))
    }

    // POOL-05
    #[test]
    fn stale_share_reply_waits_for_the_durable_record() {
        use crate::mining::{BlockValidationResult, STALE_PARENT_REASON};

        let control = Arc::new(FakeMiningControl::default());
        *control.submit.lock() = BlockValidationResult::Rejected(STALE_PARENT_REASON.into());
        let ledger = Arc::new(GatedLedger::default());
        let pool = Arc::new(
            PoolCore::new(book_config(), control.clone(), ledger.clone())
                .expect("pooled job")
                .with_ledger_retry(1, Duration::ZERO),
        );
        let job = pool
            .install(regtest_candidate(), Vec::new())
            .expect("installed job")
            .job;
        let cancel = LatchWriter::new();
        let shared = Arc::new(Shared {
            config: config(),
            pool: Arc::clone(&pool),
            observer: None,
            cancel: cancel.reader(),
            limiter: Arc::new(ConnectionLimiter::new(16, 16).expect("limiter")),
            max_jobs: 16,
        });
        let mut state = SessionState::new(shared, 0, "127.0.0.1:9".parse().expect("peer"));
        let mut out = Vec::new();
        let subscribe = br#"{"id":1,"method":"mining.subscribe","params":[]}"#;
        assert!(matches!(
            state.handle_frame(subscribe, &mut out),
            Flow::Continue
        ));
        let worker = WorkerIdentity {
            account: "42".to_owned(),
            worker: "rig".to_owned(),
        };
        assert!(matches!(
            state.on_authorize(None, "42.rig".to_owned(), Ok(worker), &mut out),
            Verdict::Good
        ));
        assert!(matches!(state.poll(&mut out), Flow::Continue));
        out.clear();
        let prefix = state
            .lease
            .as_ref()
            .expect("subscription")
            .session
            .extranonce_prefix();
        let extranonce = Extranonce {
            session: prefix,
            rolled: &[0; 4],
        };
        let mut winners = (0..512).filter_map(|nonce| {
            let header = job
                .header(extranonce, job.ntime(), job.version(), nonce)
                .expect("block header");
            let hash = header.compute_hash();
            compact_is_met_by(job.bits(), Hash256::from(hash)).then_some((nonce, hash))
        });
        let (first, hash) = winners.next().expect("first block nonce");
        let (next, _) = winners.next().expect("second block nonce");
        let submit = |id: u32, nonce: u32| {
            format!(
                r#"{{"id":{id},"method":"mining.submit","params":["42.rig","{:08x}","00000000","{:08x}","{nonce:08x}"]}}"#,
                job.id().get(),
                job.ntime()
            )
        };
        assert!(matches!(
            state.handle_frame(submit(9, first).as_bytes(), &mut out),
            Flow::Continue
        ));
        assert_eq!(*locked(&ledger.shares), [hash]);
        assert!(locked(&ledger.blocks).is_empty());
        assert!(
            out.is_empty(),
            "premature reply: {}",
            String::from_utf8_lossy(&out)
        );
        assert!(matches!(state.poll(&mut out), Flow::Continue));
        assert!(out.is_empty());
        assert_eq!(pool.pending_ledger_writes(), 1);

        ledger.open.store(true, Ordering::Release);
        assert!(matches!(state.poll(&mut out), Flow::Continue));
        assert!(matches!(state.poll(&mut out), Flow::Continue));
        assert_eq!(
            out,
            encode_reject(&RequestId("9".into()), &errors::STALE_SHARE).as_bytes()
        );
        assert_eq!(*locked(&ledger.shares), [hash]);
        assert_eq!(*locked(&ledger.blocks), [hash]);
        assert_eq!(pool.pending_ledger_writes(), 0);
        assert_eq!(control.submit_calls.load(Ordering::Relaxed), 1);

        out.clear();
        *control.submit.lock() = BlockValidationResult::Accepted;
        assert!(matches!(
            state.handle_frame(submit(10, next).as_bytes(), &mut out),
            Flow::Continue
        ));
        assert_eq!(
            out,
            encode_result(&RequestId("10".into()), "true").as_bytes()
        );
    }

    #[test]
    fn fragmented_sessions_share_bounded_workers_and_drain_pipelines_in_order() {
        let threads = Arc::new(Mutex::new(HashSet::new()));
        let observed = Arc::clone(&threads);
        let accounts = StaticAccountResolver::new()
            .with_account("user", "secret")
            .expect("account");
        let mut server = server(
            config(),
            Arc::new(accounts),
            Arc::new(move |event| {
                if matches!(event, ServerEvent::Subscribed { .. }) {
                    locked(&observed).insert(thread::current().id());
                }
            }),
        );
        let mut clients = Vec::new();
        for _ in 0..12 {
            let mut miner = client(&server);
            miner
                .get_mut()
                .write_all(b"{\"id\":1,\"method\":\"mining.subscribe\"}\n{\"id\":2,\"meth")
                .expect("first fragment");
            assert!(reply(&mut miner).contains("\"id\":1"));
            clients.push(miner);
        }
        assert!(locked(&threads).len() <= 4, "one thread per miner");
        for miner in clients.iter_mut().rev() {
            miner
                .get_mut()
                .write_all(b"od\":\"mining.authorize\",\"params\":[\"user\",\"secret\"]}\n")
                .expect("second fragment");
            assert!(reply(miner).contains("\"result\":true"));
            assert!(reply(miner).contains("\"method\":\"mining.set_difficulty\""));
        }
        let pipeline: String = (3..203)
            .map(|id| {
                format!("{{\"id\":{id},\"method\":\"mining.suggest_difficulty\",\"params\":[1]}}\n")
            })
            .collect();
        clients[0]
            .get_mut()
            .write_all(pipeline.as_bytes())
            .expect("pipeline");
        for id in 3..203 {
            assert!(reply(&mut clients[0]).contains(&format!("\"id\":{id},")));
        }
        assert_eq!(server.active_sessions(), clients.len());
        let report = server
            .shutdown_until(Instant::now() + WAIT)
            .expect("shutdown");
        assert_eq!(report.sessions_joined, clients.len());
        assert_eq!(report.sessions_panicked, 0);
        assert_eq!(server.active_sessions(), 0);
    }

    // POOL-03, POOL-09
    #[cfg(panic = "unwind")]
    #[test]
    fn a_panicking_refusal_preserves_admitted_sessions_and_is_reported() {
        let mut config = config();
        config.max_connections = 1;
        let server = server(
            config,
            Arc::new(StaticAccountResolver::new()),
            Arc::new(|event| {
                if matches!(event, ServerEvent::Refused { .. }) {
                    panic!("refusal observer");
                }
            }),
        );
        let mut admitted = client(&server);
        admitted
            .get_mut()
            .write_all(b"{\"id\":1,\"method\":\"mining.subscribe\"}\n")
            .expect("subscribe");
        assert!(reply(&mut admitted).contains("\"id\":1"));
        let mut excess = client(&server);
        assert!(reply(&mut excess).is_empty());
        admitted
            .get_mut()
            .write_all(b"{\"id\":2,\"method\":\"mining.suggest_difficulty\",\"params\":[1]}\n")
            .expect("request after refusal");
        assert!(reply(&mut admitted).contains("\"result\":true"));
        let report = server.shutdown();
        assert_eq!(report.sessions_joined, 1);
        assert_eq!(report.sessions_panicked, 1);
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn a_panicking_session_releases_its_only_slot_without_losing_the_worker() {
        let mut config = config();
        config.max_connections = 1;
        let server = server(
            config,
            Arc::new(StaticAccountResolver::new()),
            Arc::new(|event| {
                if let ServerEvent::Subscribed { user_agent, .. } = event {
                    assert_ne!(user_agent.as_deref(), Some("panic"));
                }
            }),
        );
        let mut first = client(&server);
        first
            .get_mut()
            .write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"panic\"]}\n")
            .expect("subscribe");
        assert!(reply(&mut first).is_empty());
        let mut next = client(&server);
        next.get_mut()
            .write_all(b"{\"id\":2,\"method\":\"mining.subscribe\"}\n")
            .expect("subscribe after panic");
        assert!(reply(&mut next).contains("\"error\":null"));
        let report = server.shutdown();
        assert_eq!(report.sessions_panicked, 1);
        assert_eq!(report.sessions_joined, 1);
    }

    #[test]
    fn incomplete_frame_expires_without_another_readiness_edge() {
        let mut config = config();
        config.frame_timeout = Duration::from_millis(60);
        config.poll_interval = config.frame_timeout;
        let (send, recv) = mpsc::sync_channel(1);
        let server = server(
            config,
            Arc::new(StaticAccountResolver::new()),
            Arc::new(move |event| {
                if let ServerEvent::SessionEnded { end, .. } = event {
                    let _ = send.send(end.clone());
                }
            }),
        );
        let mut miner = client(&server);
        miner.get_mut().write_all(b"{").expect("partial frame");
        assert_eq!(
            recv.recv_timeout(WAIT).expect("end"),
            SessionEnd::FrameTimeout
        );
        assert!(reply(&mut miner).is_empty());
        assert_eq!(server.shutdown().sessions_joined, 1);
    }

    struct SlowResolver {
        entered: mpsc::SyncSender<()>,
        release: crossbeam_channel::Receiver<()>,
    }

    impl AccountResolver for SlowResolver {
        fn resolve(&self, _: &str, _: &Password) -> Result<WorkerIdentity, AuthDenied> {
            self.entered.send(()).expect("entered");
            let _ = self.release.recv_timeout(WAIT);
            Err(AuthDenied)
        }
    }

    #[test]
    fn a_full_worker_pool_cannot_suspend_the_frame_deadline() {
        let (entered, waiting) = mpsc::sync_channel(4);
        let (release, resume) = crossbeam_channel::bounded(0);
        let (expired, observed) = mpsc::sync_channel(1);
        let mut config = config();
        config.frame_timeout = Duration::from_millis(100);
        let server = server(
            config,
            Arc::new(SlowResolver {
                entered,
                release: resume,
            }),
            Arc::new(move |event| {
                if let ServerEvent::SessionEnded {
                    peer,
                    end: SessionEnd::FrameTimeout,
                } = event
                {
                    let _ = expired.try_send(*peer);
                }
            }),
        );
        let mut stalled = Vec::new();
        for _ in 0..4 {
            let mut miner = client(&server);
            miner
                .get_mut()
                .write_all(b"{\"id\":1,\"method\":\"mining.authorize\",\"params\":[\"x\",\"p\"]}\n")
                .expect("authorize");
            waiting.recv_timeout(WAIT).expect("occupied a worker");
            stalled.push(miner);
        }
        let mut partial = client(&server);
        partial.get_mut().write_all(b"{").expect("partial frame");
        assert_eq!(
            observed.recv_timeout(WAIT).expect("frame deadline"),
            partial.get_ref().local_addr().expect("partial peer")
        );
        let mut other = client(&server);
        other
            .get_mut()
            .write_all(b"{\"id\":2,\"method\":\"mining.subscribe\"}\n")
            .expect("subscribe while all resolvers are blocked");
        assert!(reply(&mut other).contains("\"id\":2"));
        for _ in &stalled {
            release
                .send_timeout((), WAIT)
                .expect("worker still waiting");
        }
        assert_eq!(server.shutdown().sessions_joined, 6);
    }

    fn stalled_auth() -> (Server, BufReader<TcpStream>, crossbeam_channel::Sender<()>) {
        let (entered, waiting) = mpsc::sync_channel(1);
        let (release, resume) = crossbeam_channel::bounded(0);
        let mut config = config();
        config.max_auth_failures = 1;
        let server = server(
            config,
            Arc::new(SlowResolver {
                entered,
                release: resume,
            }),
            Arc::new(|_| {}),
        );
        let mut slow = client(&server);
        slow.get_mut()
            .write_all(b"{\"id\":1,\"method\":\"mining.authorize\",\"params\":[\"x\",\"p\"]}\n")
            .expect("authorize");
        waiting.recv_timeout(WAIT).expect("auth started");
        (server, slow, release)
    }

    // POOL-03, POOL-09
    #[test]
    fn a_pending_resolution_cannot_extend_the_handshake_or_hold_its_permit() {
        let (entered, waiting) = mpsc::sync_channel(1);
        let (release, resume) = crossbeam_channel::bounded(0);
        let (ended, observed) = mpsc::sync_channel(1);
        let mut config = config();
        config.max_connections = 1;
        config.handshake_timeout = Duration::from_millis(250);
        let server = server(
            config,
            Arc::new(SlowResolver {
                entered,
                release: resume,
            }),
            Arc::new(move |event| {
                if let ServerEvent::SessionEnded { end, .. } = event {
                    let _ = ended.try_send(end.clone());
                }
            }),
        );
        let mut slow = client(&server);
        slow.get_mut()
            .write_all(b"{\"id\":1,\"method\":\"mining.authorize\",\"params\":[\"x\",\"p\"]}\n")
            .expect("authorize");
        waiting.recv_timeout(WAIT).expect("resolver entered");
        assert_eq!(
            observed.recv_timeout(WAIT).expect("handshake deadline"),
            SessionEnd::HandshakeTimeout
        );
        assert!(reply(&mut slow).is_empty());
        assert_eq!(server.active_sessions(), 0);
        let mut next = client(&server);
        next.get_mut()
            .write_all(b"{\"id\":2,\"method\":\"mining.subscribe\"}\n")
            .expect("subscribe after expiry");
        assert!(reply(&mut next).contains("\"id\":2"));
        release
            .send_timeout((), WAIT)
            .expect("resolver still blocked");
        assert_eq!(server.shutdown().sessions_joined, 2);
    }

    // POOL-09
    #[test]
    fn ordinary_shutdown_closes_sessions_without_waiting_for_a_stalled_resolver() {
        let (server, mut slow, release) = stalled_auth();
        let report = server.shutdown();
        assert!(reply(&mut slow).is_empty());
        assert_eq!(report.sessions_joined, 1);
        release
            .send_timeout((), WAIT)
            .expect("resolver still blocked");
    }

    #[test]
    fn shutdown_disconnects_sockets_before_joining_and_can_resume_after_a_deadline() {
        let (mut server, mut slow, release) = stalled_auth();
        let error = server
            .shutdown_until(Instant::now())
            .expect_err("outstanding resolver");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(reply(&mut slow).is_empty());
        release.send_timeout((), WAIT).expect("still waiting");
        let report = server
            .shutdown_until(Instant::now() + WAIT)
            .expect("join after release");
        assert_eq!(report.sessions_joined, 1);
        assert_eq!(server.active_sessions(), 0);
    }

    #[test]
    fn stalled_auth_does_not_block_another_miner_or_lose_the_final_reject() {
        let (server, mut slow, release) = stalled_auth();
        let mut other = client(&server);
        other
            .get_mut()
            .write_all(b"{\"id\":2,\"method\":\"mining.subscribe\"}\n")
            .expect("subscribe");
        assert!(reply(&mut other).contains("\"id\":2"));
        release.send_timeout((), WAIT).expect("still waiting");
        assert!(reply(&mut slow).contains("\"result\":false"));
        assert!(reply(&mut slow).is_empty());
        assert_eq!(server.shutdown().sessions_joined, 2);
    }
}
