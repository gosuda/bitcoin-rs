use super::{
    AcceptedShare, BlockReceipt, BlockStatus, ExtranonceLayout, FoundBlock, Installed, Job,
    JobBook, JobBookConfig, JobError, JobId, Session as BookSession, SessionId, SessionOpenError,
    ShareClass, ShareError, ShareOutcome, ShareSubmission, ShareTarget, StaleReason,
    fetch_template,
};
use crate::mining::{Candidate, CoinbaseBudget, MiningControl, MiningControlError};
use bitcoin_rs_consensus::primitives::{BlockHash, Hash256, TxOut};
use std::collections::VecDeque;
use std::error::Error;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WorkerIdentity {
    pub account: String,
    pub worker: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("ledger unavailable")]
pub struct LedgerUnavailable;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordOutcome {
    Recorded,
    AlreadyRecorded,
    Rejected,
}

pub trait ShareLedger: Send + Sync {
    fn record_share(
        &self,
        worker: &WorkerIdentity,
        share: &AcceptedShare,
    ) -> Result<RecordOutcome, LedgerUnavailable>;

    fn record_block(
        &self,
        worker: &WorkerIdentity,
        block: &FoundBlock,
        submission: &Result<BlockReceipt, MiningControlError>,
    ) -> Result<(), LedgerUnavailable>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockOutcome {
    Applied,
    Rejected,
    Undetermined,
    NodeError,
}

#[derive(Default)]
struct Published {
    seq: u64,
    clean_seq: u64,
    job: Option<Arc<Job>>,
    quarantined: bool,
}

pub(super) struct Latest {
    pub(super) seq: u64,
    pub(super) clean_seq: u64,
    pub(super) job: Option<Arc<Job>>,
    pub(super) quarantined: bool,
}

pub(super) struct Lease {
    pub(super) pool: Arc<PoolCore>,
    pub(super) session: BookSession,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = locked(&self.pool.book).close_session(self.session.id());
    }
}

#[derive(Clone, Debug)]
enum Pending {
    Share {
        worker: WorkerIdentity,
        share: AcceptedShare,
        completion: Arc<Completion>,
    },
    BlockRecord {
        worker: WorkerIdentity,
        block: Box<FoundBlock>,
        submission: Result<BlockReceipt, MiningControlError>,
        completion: Arc<Completion>,
    },
}

pub(super) struct Completion {
    remaining: AtomicUsize,
    rejected: AtomicBool,
}

impl fmt::Debug for Completion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Completion")
            .field("remaining", &self.remaining.load(Ordering::Acquire))
            .field("rejected", &self.rejected.load(Ordering::Acquire))
            .finish()
    }
}

impl Completion {
    fn new(items: usize) -> Self {
        Self {
            remaining: AtomicUsize::new(items),
            rejected: AtomicBool::new(false),
        }
    }
    fn record(&self) {
        let recorded =
            self.remaining
                .try_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                    remaining.checked_sub(1)
                });
        debug_assert!(
            recorded.is_ok(),
            "completion recorded more times than it has items"
        );
    }

    fn record_rejected(&self) {
        self.rejected.store(true, Ordering::Release);
        self.record();
    }

    pub(super) fn is_complete(&self) -> bool {
        self.remaining.load(Ordering::Acquire) == 0
    }

    pub(super) fn is_rejected(&self) -> bool {
        self.rejected.load(Ordering::Acquire)
    }
}

impl Pending {
    fn hash(&self) -> BlockHash {
        match self {
            Self::Share { share, .. } => share.hash,
            Self::BlockRecord { block, .. } => block.share.hash,
        }
    }

    fn completion(&self) -> &Completion {
        match self {
            Self::Share { completion, .. } | Self::BlockRecord { completion, .. } => completion,
        }
    }

    fn bytes_cost(&self) -> usize {
        match self {
            Self::Share { .. } => SHARE_RECORD_BYTES,
            Self::BlockRecord { block, .. } => BLOCK_RECORD_FRAMING_BYTES + block.raw.len(),
        }
    }
}

pub(super) enum SubmitFailure {
    Share(ShareError),
    Duplicate,
    OutboxFull,
}

pub(super) enum CreditVerdict {
    Accepted {
        hash: BlockHash,
        class: ShareClass,
        block: Option<BlockOutcome>,
    },
    StaleParent,
}

pub(super) struct Credited {
    pub(super) completion: Arc<Completion>,
    pub(super) verdict: CreditVerdict,
}

#[derive(Default)]
struct Outbox {
    items: VecDeque<Pending>,
    total_bytes: usize,
    in_flight: usize,
    reserved_items: usize,
    reserved_bytes: usize,
}

const SHARE_RECORD_BYTES: usize = 256;
const BLOCK_RECORD_FRAMING_BYTES: usize = 512;
const MAX_BLOCK_BYTES: usize = 4_000_000;

struct OutboxReservation<'a> {
    pool: &'a PoolCore,
    ledger: &'a dyn ShareLedger,
    items: usize,
    bytes: usize,
    active: bool,
}
struct DrainGuard<'a>(&'a AtomicBool);

impl Drop for DrainGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl OutboxReservation<'_> {
    fn commit_reserved(&mut self, item: Pending) -> bool {
        let cost = item.bytes_cost();
        debug_assert!(
            cost <= self.bytes,
            "outbox reservation underflow: cost {cost} exceeds {bytes}",
            bytes = self.bytes
        );
        let mut outbox = locked(&self.pool.outbox);
        if cost > self.bytes
            || outbox.reserved_items == 0
            || outbox.total_bytes.saturating_add(cost) > self.pool.outbox_max_bytes
        {
            return false;
        }
        outbox.reserved_items -= 1;
        outbox.reserved_bytes = outbox.reserved_bytes.saturating_sub(cost);
        outbox.total_bytes += cost;
        outbox.items.push_back(item);
        let total = outbox.items.len() + outbox.in_flight;
        self.pool.pending_count.store(total, Ordering::Release);
        self.items = self.items.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(cost);
        true
    }
}

impl Drop for OutboxReservation<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut outbox = locked(&self.pool.outbox);
            outbox.reserved_items = outbox.reserved_items.saturating_sub(self.items);
            outbox.reserved_bytes = outbox.reserved_bytes.saturating_sub(self.bytes);
            self.active = false;
        }
    }
}

pub(super) struct ShareRequest<'a> {
    pub(super) session: SessionId,
    pub(super) job: JobId,
    pub(super) rolled: &'a [u8],
    pub(super) ntime: u32,
    pub(super) nonce: u32,
    pub(super) version: u32,
}

enum Settlement {
    Pooled(Arc<dyn ShareLedger>),
    Solo(Arc<Completion>),
}

pub struct PoolCore {
    book: Mutex<JobBook>,
    published: Mutex<Published>,
    control: Arc<dyn MiningControl>,
    settlement: Settlement,
    layout: ExtranonceLayout,
    version_mask: u32,
    budget: CoinbaseBudget,
    ledger_attempts: u32,
    ledger_backoff: Duration,
    outbox: Mutex<Outbox>,
    outbox_max_items: usize,
    outbox_max_bytes: usize,
    pending_count: AtomicUsize,
    draining: AtomicBool,
}

#[derive(Debug)]
pub struct Refreshed {
    pub installed: Installed,
    pub long_poll_id: String,
    pub submit_old: Option<bool>,
}

#[derive(Debug)]
pub enum RefreshError {
    Template(MiningControlError),
    Install(JobError),
}

impl fmt::Display for RefreshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Template(error) => write!(f, "template fetch failed: {error}"),
            Self::Install(error) => write!(f, "job install failed: {error}"),
        }
    }
}

impl Error for RefreshError {}

impl PoolCore {
    pub fn new(
        config: JobBookConfig,
        control: Arc<dyn MiningControl>,
        ledger: Arc<dyn ShareLedger>,
    ) -> Result<Self, JobError> {
        Ok(Self::from_book(
            JobBook::new(config)?,
            control,
            Settlement::Pooled(ledger),
        ))
    }

    /// The node must build templates with the network-checked address script.
    pub fn solo(
        config: JobBookConfig,
        control: Arc<dyn MiningControl>,
        destination: Vec<u8>,
    ) -> Result<Self, JobError> {
        Ok(Self::from_book(
            JobBook::solo(config, destination)?,
            control,
            Settlement::Solo(Arc::new(Completion::new(0))),
        ))
    }

    fn from_book(book: JobBook, control: Arc<dyn MiningControl>, settlement: Settlement) -> Self {
        let config = book.config();
        let layout = config.extranonce;
        let version_mask = config.version_mask;
        let budget = config.budget;
        Self {
            book: Mutex::new(book),
            published: Mutex::new(Published::default()),
            control,
            settlement,
            layout,
            version_mask,
            budget,
            ledger_attempts: 3,
            ledger_backoff: Duration::from_millis(5),
            outbox: Mutex::new(Outbox::default()),
            outbox_max_items: 4096,
            outbox_max_bytes: 32 * 1024 * 1024,
            pending_count: AtomicUsize::new(0),
            draining: AtomicBool::new(false),
        }
    }

    #[must_use]
    pub fn with_ledger_retry(mut self, attempts: u32, backoff: Duration) -> Self {
        self.ledger_attempts = attempts.max(1);
        self.ledger_backoff = backoff;
        self
    }

    #[must_use]
    pub fn with_outbox(mut self, max_items: usize, max_bytes: usize) -> Self {
        self.outbox_max_items = max_items;
        self.outbox_max_bytes = max_bytes;
        self
    }

    #[must_use]
    pub fn pending_ledger_writes(&self) -> usize {
        self.pending_count.load(Ordering::Acquire)
    }

    #[cfg(feature = "test-seam")]
    #[must_use]
    pub fn seed_pending_share_for_test(
        &self,
        worker: WorkerIdentity,
        share: AcceptedShare,
    ) -> bool {
        let Settlement::Pooled(ledger) = &self.settlement else {
            return false;
        };
        let Some(mut reservation) = self.reserve_outbox_space(ledger.as_ref()) else {
            return false;
        };
        reservation.commit_reserved(Pending::Share {
            worker,
            share,
            completion: Arc::new(Completion::new(1)),
        })
    }

    #[must_use]
    pub fn layout(&self) -> ExtranonceLayout {
        self.layout
    }

    #[must_use]
    pub fn version_mask(&self) -> u32 {
        self.version_mask
    }

    #[must_use]
    pub fn session_count(&self) -> usize {
        locked(&self.book).session_count()
    }

    pub fn with_job_book<R>(&self, operation: impl FnOnce(&mut JobBook) -> R) -> R {
        let mut book = locked(&self.book);
        operation(&mut book)
    }

    #[must_use]
    pub fn current_job(&self) -> Option<Arc<Job>> {
        self.with_job_book(|book| book.current().cloned())
    }

    #[must_use]
    pub fn current_installed(&self) -> Option<Installed> {
        self.with_job_book(|book| book.current_installed().cloned())
    }

    pub fn install(
        &self,
        candidate: Arc<Candidate>,
        extra_outputs: Vec<TxOut>,
    ) -> Result<Installed, JobError> {
        self.install_with(false, candidate, extra_outputs)
    }

    #[must_use]
    pub fn is_quarantined(&self) -> bool {
        locked(&self.published).quarantined
    }

    pub fn invalidate_active(&self) -> Vec<JobId> {
        let mut book = locked(&self.book);
        let stale = book.invalidate_active();
        let mut published = locked(&self.published);
        published.job = None;
        stale
    }

    pub fn refresh(
        &self,
        long_poll_id: Option<&str>,
        extra_outputs: Vec<TxOut>,
    ) -> Result<Refreshed, RefreshError> {
        let template = match fetch_template(&*self.control, self.budget, long_poll_id) {
            Ok(template) => template,
            Err(MiningControlError::Quarantined) => {
                self.invalidate_active();
                locked(&self.published).quarantined = true;
                return Err(RefreshError::Template(MiningControlError::Quarantined));
            }
            Err(error) => return Err(RefreshError::Template(error)),
        };
        let next = template.candidate.template_id.as_str().to_owned();
        let invalidate = template.submit_old == Some(false);
        let installed = self
            .install_with(invalidate, Arc::clone(&template.candidate), extra_outputs)
            .map_err(RefreshError::Install)?;
        locked(&self.published).quarantined = false;
        Ok(Refreshed {
            installed,
            long_poll_id: next,
            submit_old: template.submit_old,
        })
    }

    fn install_with(
        &self,
        invalidate: bool,
        candidate: Arc<Candidate>,
        extra_outputs: Vec<TxOut>,
    ) -> Result<Installed, JobError> {
        let mut book = locked(&self.book);
        if invalidate && !book.invalidate_active().is_empty() {
            locked(&self.published).job = None;
        }
        let installed = book.install(candidate, extra_outputs)?;
        if installed.fresh {
            let mut published = locked(&self.published);
            published.seq = published.seq.saturating_add(1);
            published.job = Some(Arc::clone(&installed.job));
            if installed.clean_jobs {
                published.clean_seq = published.seq;
            }
        }
        Ok(installed)
    }

    pub(super) fn open_lease(self: &Arc<Self>) -> Result<Lease, SessionOpenError> {
        let session = locked(&self.book).open_session()?;
        Ok(Lease {
            pool: Arc::clone(self),
            session,
        })
    }

    pub(super) fn latest(&self) -> Latest {
        let published = locked(&self.published);
        Latest {
            seq: published.seq,
            clean_seq: published.clean_seq,
            job: published.job.clone(),
            quarantined: published.quarantined,
        }
    }

    fn retry_pause(&self, attempt: u32, hash: BlockHash) {
        let jitter = u64::from(Hash256::from(hash).to_le_bytes()[0]) * 10;
        thread::sleep(self.ledger_backoff * (attempt + 1) + Duration::from_micros(jitter));
    }

    fn submit_block_to_node(&self, found: &FoundBlock) -> Result<BlockReceipt, MiningControlError> {
        const ATTEMPTS: u32 = 5;
        let mut attempt = 0;
        loop {
            match found.submit(&*self.control) {
                Ok(receipt) => {
                    if receipt.status() == BlockStatus::Applied {
                        self.invalidate_active();
                        return Ok(receipt);
                    }
                    if receipt.status() != BlockStatus::Undetermined {
                        return Ok(receipt);
                    }
                    attempt += 1;
                    if attempt >= ATTEMPTS {
                        return Ok(receipt);
                    }
                    self.retry_pause(attempt - 1, found.share.hash);
                }
                Err(
                    MiningControlError::Unavailable(message) | MiningControlError::Failed(message),
                ) => {
                    attempt += 1;
                    if attempt == ATTEMPTS {
                        return Err(MiningControlError::Failed(message));
                    }
                    self.retry_pause(attempt - 1, found.share.hash);
                }
                Err(non_retriable) => return Err(non_retriable),
            }
        }
    }

    fn attempt_item(
        ledger: &dyn ShareLedger,
        item: &Pending,
    ) -> Result<RecordOutcome, LedgerUnavailable> {
        match item {
            Pending::Share { worker, share, .. } => ledger.record_share(worker, share),
            Pending::BlockRecord {
                worker,
                block,
                submission,
                ..
            } => ledger
                .record_block(worker, block, submission)
                .map(|()| RecordOutcome::Recorded),
        }
    }

    fn deliver_inline(
        &self,
        ledger: &dyn ShareLedger,
        item: &Pending,
    ) -> Result<RecordOutcome, LedgerUnavailable> {
        self.drain_outbox();
        if self.pending_count.load(Ordering::Acquire) > 0 {
            return Err(LedgerUnavailable);
        }
        let hash = item.hash();
        for attempt in 0..self.ledger_attempts {
            match Self::attempt_item(ledger, item) {
                Ok(outcome) => return Ok(outcome),
                Err(LedgerUnavailable) => {
                    if attempt + 1 < self.ledger_attempts {
                        self.retry_pause(attempt, hash);
                    }
                }
            }
        }
        Err(LedgerUnavailable)
    }

    pub fn drain_outbox(&self) {
        self.drain_outbox_until(&|| false);
    }

    pub fn drain_outbox_until(&self, interrupted: &dyn Fn() -> bool) {
        let Settlement::Pooled(ledger) = &self.settlement else {
            return;
        };
        if interrupted() || self.pending_count.load(Ordering::Acquire) == 0 {
            return;
        }
        if self
            .draining
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let _guard = DrainGuard(&self.draining);

        loop {
            if interrupted() {
                break;
            }
            let item = {
                let mut outbox = locked(&self.outbox);
                let Some(item) = outbox.items.pop_front() else {
                    outbox.in_flight = 0;
                    self.pending_count.store(0, Ordering::Release);
                    break;
                };
                outbox.in_flight = 1;
                self.pending_count
                    .store(outbox.items.len() + 1, Ordering::Release);
                item
            };

            let mut succeeded = false;
            for attempt in 0..self.ledger_attempts {
                if interrupted() {
                    break;
                }
                match Self::attempt_item(ledger.as_ref(), &item) {
                    Ok(RecordOutcome::Recorded | RecordOutcome::AlreadyRecorded) => {
                        item.completion().record();
                        succeeded = true;
                        break;
                    }
                    Ok(RecordOutcome::Rejected) => {
                        item.completion().record_rejected();
                        succeeded = true;
                        break;
                    }
                    Err(LedgerUnavailable) => {
                        if attempt + 1 < self.ledger_attempts {
                            if interrupted() {
                                break;
                            }
                            self.retry_pause(attempt, item.hash());
                        }
                    }
                }
            }

            let mut outbox = locked(&self.outbox);
            outbox.in_flight = 0;
            if succeeded {
                outbox.total_bytes -= item.bytes_cost();
                self.pending_count
                    .store(outbox.items.len(), Ordering::Release);
            } else {
                outbox.items.push_front(item);
                self.pending_count
                    .store(outbox.items.len(), Ordering::Release);
                break;
            }
        }
    }

    fn reserve_outbox_space<'a>(
        &'a self,
        ledger: &'a dyn ShareLedger,
    ) -> Option<OutboxReservation<'a>> {
        self.drain_outbox();
        let reserve_items = 2_usize;
        let reserve_bytes = SHARE_RECORD_BYTES + BLOCK_RECORD_FRAMING_BYTES + MAX_BLOCK_BYTES;
        let mut outbox = locked(&self.outbox);
        let committed_items = outbox.items.len() + outbox.in_flight + outbox.reserved_items;
        let committed_bytes = outbox.total_bytes + outbox.reserved_bytes;
        if self.outbox_max_items.saturating_sub(committed_items) < reserve_items
            || self.outbox_max_bytes.saturating_sub(committed_bytes) < reserve_bytes
        {
            None
        } else {
            outbox.reserved_items += reserve_items;
            outbox.reserved_bytes += reserve_bytes;
            Some(OutboxReservation {
                pool: self,
                ledger,
                items: reserve_items,
                bytes: reserve_bytes,
                active: true,
            })
        }
    }

    pub(super) fn submit(
        &self,
        worker: &WorkerIdentity,
        request: &ShareRequest<'_>,
        target: &ShareTarget,
    ) -> Result<Credited, SubmitFailure> {
        let mut reservation = match &self.settlement {
            Settlement::Pooled(ledger) => self
                .reserve_outbox_space(ledger.as_ref())
                .ok_or(SubmitFailure::OutboxFull)?,
            Settlement::Solo(completion) => {
                let outcome = self.validate(request, target)?;
                let block = match &outcome {
                    ShareOutcome::Share(_) => None,
                    ShareOutcome::Block(found) => {
                        Some(Self::block_outcome(&self.submit_block_to_node(found))?)
                    }
                };
                return Ok(Credited {
                    completion: Arc::clone(completion),
                    verdict: CreditVerdict::Accepted {
                        hash: outcome.share().hash,
                        class: outcome.share().class,
                        block,
                    },
                });
            }
        };

        match self.validate(request, target)? {
            ShareOutcome::Share(accepted) => self.credit_share(worker, accepted, &mut reservation),
            ShareOutcome::Block(found) => self.credit_block(worker, found, &mut reservation),
        }
    }

    fn validate(
        &self,
        request: &ShareRequest<'_>,
        target: &ShareTarget,
    ) -> Result<ShareOutcome, SubmitFailure> {
        let submission = ShareSubmission {
            session: request.session,
            job: request.job,
            rolled_extranonce: request.rolled,
            ntime: request.ntime,
            nonce: request.nonce,
            version: request.version,
        };
        locked(&self.book)
            .validate(&submission, target)
            .map_err(SubmitFailure::Share)
    }

    fn block_outcome(
        submission: &Result<BlockReceipt, MiningControlError>,
    ) -> Result<BlockOutcome, SubmitFailure> {
        match submission {
            Ok(receipt) if receipt.is_stale_parent() => {
                Err(SubmitFailure::Share(ShareError::Stale {
                    job: receipt.job,
                    reason: StaleReason::Invalidated,
                }))
            }
            Ok(receipt) => Ok(match receipt.status() {
                BlockStatus::Applied => BlockOutcome::Applied,
                BlockStatus::Rejected => BlockOutcome::Rejected,
                BlockStatus::Undetermined => BlockOutcome::Undetermined,
            }),
            Err(_) => Ok(BlockOutcome::NodeError),
        }
    }

    fn credit_share(
        &self,
        worker: &WorkerIdentity,
        accepted: Box<AcceptedShare>,
        reservation: &mut OutboxReservation<'_>,
    ) -> Result<Credited, SubmitFailure> {
        let hash = accepted.hash;
        let completion = Arc::new(Completion::new(1));
        let item = Pending::Share {
            worker: worker.clone(),
            share: *accepted,
            completion: Arc::clone(&completion),
        };
        match self.deliver_inline(reservation.ledger, &item) {
            Ok(RecordOutcome::Recorded) => completion.record(),
            Ok(RecordOutcome::AlreadyRecorded | RecordOutcome::Rejected) => {
                return Err(SubmitFailure::Duplicate);
            }
            Err(LedgerUnavailable) => {
                if !reservation.commit_reserved(item) {
                    return Err(SubmitFailure::OutboxFull);
                }
            }
        }
        Ok(Credited {
            completion,
            verdict: CreditVerdict::Accepted {
                hash,
                class: ShareClass::Share,
                block: None,
            },
        })
    }

    fn credit_block(
        &self,
        worker: &WorkerIdentity,
        found: Box<FoundBlock>,
        reservation: &mut OutboxReservation<'_>,
    ) -> Result<Credited, SubmitFailure> {
        let submission = self.submit_block_to_node(&found);
        let block_outcome = Self::block_outcome(&submission);
        let hash = found.share.hash;
        let completion = Arc::new(Completion::new(2));
        let share_item = Pending::Share {
            worker: worker.clone(),
            share: found.share.clone(),
            completion: Arc::clone(&completion),
        };
        let block_item = Pending::BlockRecord {
            worker: worker.clone(),
            block: found,
            submission,
            completion: Arc::clone(&completion),
        };

        let mut share_settled = false;
        match self.deliver_inline(reservation.ledger, &share_item) {
            Ok(RecordOutcome::Recorded) => completion.record(),
            Ok(RecordOutcome::AlreadyRecorded | RecordOutcome::Rejected) => {
                completion.record();
                share_settled = true;
            }
            Err(LedgerUnavailable) => {
                if !reservation.commit_reserved(share_item) {
                    return Err(SubmitFailure::OutboxFull);
                }
            }
        }

        if self
            .deliver_inline(reservation.ledger, &block_item)
            .is_err()
        {
            if !reservation.commit_reserved(block_item) {
                return Err(SubmitFailure::OutboxFull);
            }
        } else {
            completion.record();
        }

        let verdict = match block_outcome {
            Err(SubmitFailure::Share(ShareError::Stale { .. })) if !completion.is_complete() => {
                CreditVerdict::StaleParent
            }
            Err(failure) => return Err(failure),
            Ok(_) if share_settled => return Err(SubmitFailure::Duplicate),
            Ok(outcome) => CreditVerdict::Accepted {
                hash,
                class: ShareClass::Block,
                block: Some(outcome),
            },
        };
        Ok(Credited {
            completion,
            verdict,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mining::{FakeMiningControl, TemplateId};
    use bitcoin_rs_consensus::primitives::{
        Amount, CompactTarget, LockTime, OutPoint, Script, Sequence, Tx, TxIn, Witness,
    };

    use std::sync::mpsc;

    const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

    struct WritePause {
        entered: mpsc::SyncSender<BlockHash>,
        resume: mpsc::Receiver<()>,
    }

    struct ScriptedLedger {
        pause_next_share: Mutex<Option<WritePause>>,
        failures_left: AtomicUsize,
        interrupt_after_answer: AtomicBool,
        abandoned: Arc<AtomicBool>,
        recorded: Mutex<Vec<BlockHash>>,
    }

    impl ScriptedLedger {
        fn answer_may_interrupt(&self) {
            if self.interrupt_after_answer.swap(false, Ordering::AcqRel) {
                self.abandoned.store(true, Ordering::Release);
            }
        }
    }

    impl ShareLedger for ScriptedLedger {
        fn record_share(
            &self,
            _worker: &WorkerIdentity,
            share: &AcceptedShare,
        ) -> Result<RecordOutcome, LedgerUnavailable> {
            let pause = locked(&self.pause_next_share).take();
            if let Some(pause) = pause {
                pause
                    .entered
                    .send(share.hash)
                    .unwrap_or_else(|error| panic!("signal write: {error}"));
                pause
                    .resume
                    .recv_timeout(WRITE_TIMEOUT)
                    .unwrap_or_else(|error| panic!("resume write: {error}"));
            }
            if self.failures_left.load(Ordering::Acquire) != 0 {
                self.failures_left.fetch_sub(1, Ordering::AcqRel);
                self.answer_may_interrupt();
                return Err(LedgerUnavailable);
            }
            locked(&self.recorded).push(share.hash);
            self.answer_may_interrupt();
            Ok(RecordOutcome::Recorded)
        }

        fn record_block(
            &self,
            _worker: &WorkerIdentity,
            _block: &FoundBlock,
            _submission: &Result<BlockReceipt, MiningControlError>,
        ) -> Result<(), LedgerUnavailable> {
            Err(LedgerUnavailable)
        }
    }

    fn scripted_ledger(abandoned: &Arc<AtomicBool>) -> Arc<ScriptedLedger> {
        Arc::new(ScriptedLedger {
            pause_next_share: Mutex::new(None),
            failures_left: AtomicUsize::new(usize::MAX),
            interrupt_after_answer: AtomicBool::new(false),
            abandoned: Arc::clone(abandoned),
            recorded: Mutex::new(Vec::new()),
        })
    }

    fn book_config() -> JobBookConfig {
        JobBookConfig {
            budget: CoinbaseBudget {
                additional_size: 0,
                additional_sigops: 0,
            },
            extranonce: ExtranonceLayout::new(4, 4),
            coinbase_tag: b"/btcrs/".to_vec(),
            version_mask: crate::mining::pool::BIP320_VERSION_MASK,
            ntime_forward_secs: crate::mining::pool::MAX_NTIME_FORWARD_SECS,
            max_jobs: 16,
            max_sessions: 16,
            max_shares_per_job: 1024,
        }
    }

    fn candidate() -> Candidate {
        let prev = Hash256::from_le_bytes(&[0x33; 32]);
        Candidate {
            template_id: TemplateId::new(&prev, 1),
            previous_block_hash: prev,
            height: 2,
            version: 0x2000_0000,
            bits: CompactTarget::from_consensus(0x1d00_ffff),
            min_time: 1_700_000_000,
            current_time: 1_700_000_000,
            csv_active: true,
            segwit_active: true,
            max_weight: 4_000_000,
            max_size: 4_000_000,
            max_sigops: 80_000,
            mempool_sequence: 1,
            coinbase: Tx {
                version: 1,
                lock_time: LockTime::ZERO,
                inputs: vec![TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: Script::from_bytes(vec![0x03, 0x02, 0x00, 0x00]),
                    sequence: Sequence::ZERO,
                    witness: Witness::default(),
                }],
                outputs: vec![TxOut {
                    value: Amount::from_sat(50_0000_0000),
                    script_pubkey: Script::new(),
                }],
            },
            coinbase_value: 50_0000_0000,
            weight: 1000,
            transactions: Vec::new(),
            witness_commitment: None,
        }
    }

    fn solo_candidate() -> Candidate {
        let mut candidate = candidate();
        candidate.bits = CompactTarget::from_consensus(0x207f_ffff);
        let commitment = Hash256::from_le_bytes(&[0xab; 32]);
        candidate.witness_commitment = Some(commitment);
        candidate.coinbase.inputs[0].witness.push(&[0; 32]);
        candidate.coinbase.outputs[0].script_pubkey = Script::from_bytes(solo_destination());
        candidate.coinbase.outputs.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: crate::mining::witness_commitment_script(&commitment).into(),
        });
        candidate
    }

    fn solo_destination() -> Vec<u8> {
        let mut script = vec![0, 20];
        script.extend_from_slice(&[0x42; 20]);
        script
    }

    #[test]
    fn solo_rejects_scripts_that_cannot_encode_an_address() {
        for script in [Vec::new(), vec![0x51], vec![0x6a], vec![0, 2, 1, 2]] {
            assert!(matches!(
                PoolCore::solo(
                    book_config(),
                    Arc::new(FakeMiningControl::default()),
                    script
                ),
                Err(JobError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn solo_jobs_pin_the_full_reward_even_when_template_ids_repeat() -> Result<(), JobError> {
        let control = Arc::new(FakeMiningControl::default());
        let mut config = book_config();
        config.budget.additional_size = 100;
        let pool = PoolCore::solo(config, control, solo_destination())?;
        let installed = pool.install(Arc::new(solo_candidate()), Vec::new())?;
        let job = installed.job;
        let mut bytes = job.coinbase_prefix().to_vec();
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(job.coinbase_suffix());
        let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes)
            .unwrap_or_else(|error| panic!("invalid SV1 coinbase: {error}"));
        assert_eq!(tx.output.len(), 2);
        assert_eq!(tx.output[0].value.to_sat(), 5_000_000_000);
        assert_eq!(tx.output[0].script_pubkey.as_bytes(), solo_destination());
        assert_eq!(tx.output[1].value.to_sat(), 0);
        assert_eq!(
            tx.output[1].script_pubkey.as_bytes(),
            crate::mining::witness_commitment_script(&Hash256::from_le_bytes(&[0xab; 32]))
        );

        let diversion = TxOut {
            value: Amount::from_sat(1),
            script_pubkey: Script::from_bytes(vec![0x51]),
        };
        let mut redirected = solo_candidate();
        redirected.coinbase.outputs[0].script_pubkey = diversion.script_pubkey.clone();
        let mut split = solo_candidate();
        split.coinbase.outputs[0].value = Amount::from_sat(4_999_999_999);
        split.coinbase.outputs.push(diversion.clone());
        let mut reduced = solo_candidate();
        reduced.coinbase.outputs[0].value = Amount::from_sat(4_999_999_999);
        let mut extra_reward = solo_candidate();
        extra_reward.coinbase.outputs.push(diversion.clone());
        for (template, extras) in [
            (redirected, Vec::new()),
            (split, Vec::new()),
            (reduced, Vec::new()),
            (extra_reward, Vec::new()),
            (solo_candidate(), vec![diversion]),
        ] {
            assert!(matches!(
                pool.install(Arc::new(template), extras),
                Err(JobError::SoloPayout)
            ));
        }
        Ok(())
    }

    #[test]
    fn solo_submits_blocks_and_rejects_replays_without_an_accounting_outbox() -> Result<(), JobError>
    {
        use crate::mining::pool::Extranonce;
        use bitcoin_rs_chain::chain::compact_is_met_by;

        let control = Arc::new(FakeMiningControl::default());
        let pool = Arc::new(
            PoolCore::solo(book_config(), control.clone(), solo_destination())?.with_outbox(0, 0),
        );
        let job = pool.install(Arc::new(solo_candidate()), Vec::new())?.job;
        let lease = pool
            .open_lease()
            .unwrap_or_else(|error| panic!("open solo session: {error}"));
        let worker = WorkerIdentity {
            account: "unregistered".to_owned(),
            worker: "rig".to_owned(),
        };
        let target = ShareTarget::from_le_bytes([0xff; 32])?;
        let rolled = [0; 4];
        let extranonce = Extranonce {
            session: lease.session.extranonce_prefix(),
            rolled: &rolled,
        };
        for class in [ShareClass::Share, ShareClass::Block] {
            let nonce = (0..128)
                .find(|&nonce| {
                    let header = job
                        .header(extranonce, job.ntime(), job.version(), nonce)
                        .unwrap_or_else(|error| panic!("construct solo header: {error}"));
                    compact_is_met_by(job.bits(), Hash256::from(header.compute_hash()))
                        == (class == ShareClass::Block)
                })
                .unwrap_or_else(|| panic!("missing deterministic {class:?} nonce"));
            let request = ShareRequest {
                session: lease.session.id(),
                job: job.id(),
                rolled: &rolled,
                ntime: job.ntime(),
                nonce,
                version: job.version(),
            };
            let accepted = pool
                .submit(&worker, &request, &target)
                .unwrap_or_else(|_| panic!("solo {class:?} needs no ledger capacity"));
            let CreditVerdict::Accepted {
                class: credited_class,
                block,
                ..
            } = accepted.verdict
            else {
                panic!("solo submission unexpectedly stale");
            };
            assert_eq!(credited_class, class);
            assert!(accepted.completion.is_complete());
            assert_eq!(
                block,
                (class == ShareClass::Block).then_some(BlockOutcome::Applied)
            );
            assert_eq!(pool.pending_ledger_writes(), 0);
            assert!(matches!(
                pool.submit(&worker, &request, &target),
                Err(SubmitFailure::Share(ShareError::Duplicate { .. }))
            ));
            assert_eq!(pool.current_job().is_some(), class == ShareClass::Share);
        }
        assert_eq!(control.submit_calls.load(Ordering::Relaxed), 1);
        Ok(())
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

    fn gated_pool(
        control: Arc<FakeMiningControl>,
        ledger: Arc<GatedLedger>,
    ) -> Result<Arc<PoolCore>, JobError> {
        let pool =
            PoolCore::new(book_config(), control, ledger)?.with_ledger_retry(1, Duration::ZERO);
        let mut template = candidate();
        template.bits = CompactTarget::from_consensus(0x207f_ffff);
        pool.install(Arc::new(template), Vec::new())?;
        Ok(Arc::new(pool))
    }

    fn block_nonce(job: &Job, prefix: &[u8], start: u32) -> (u32, BlockHash) {
        use crate::mining::pool::Extranonce;
        use bitcoin_rs_chain::chain::compact_is_met_by;

        let extranonce = Extranonce {
            session: prefix,
            rolled: &[0; 4],
        };
        (start..start + 512)
            .find_map(|nonce| {
                let header = job
                    .header(extranonce, job.ntime(), job.version(), nonce)
                    .unwrap_or_else(|error| panic!("construct block header: {error}"));
                let hash = header.compute_hash();
                compact_is_met_by(job.bits(), Hash256::from(hash)).then_some((nonce, hash))
            })
            .unwrap_or_else(|| panic!("missing deterministic block nonce"))
    }

    fn settle_gated_rejection(
        reason: &'static str,
    ) -> Result<(CreditVerdict, BlockHash), JobError> {
        use crate::mining::BlockValidationResult;

        let control = Arc::new(FakeMiningControl::default());
        *control.submit.lock() = BlockValidationResult::Rejected(reason.into());
        let ledger = Arc::new(GatedLedger::default());
        let pool = gated_pool(control, Arc::clone(&ledger))?;
        let lease = pool
            .open_lease()
            .unwrap_or_else(|error| panic!("open session: {error}"));
        let job = pool
            .current_job()
            .unwrap_or_else(|| panic!("installed job"));
        let (nonce, hash) = block_nonce(&job, lease.session.extranonce_prefix(), 0);
        let request = ShareRequest {
            session: lease.session.id(),
            job: job.id(),
            rolled: &[0; 4],
            ntime: job.ntime(),
            nonce,
            version: job.version(),
        };
        let worker = WorkerIdentity {
            account: "42".to_owned(),
            worker: "rig".to_owned(),
        };
        let target = ShareTarget::from_le_bytes([0xff; 32])?;
        let credit = pool
            .submit(&worker, &request, &target)
            .unwrap_or_else(|_| panic!("block verdict escaped before the round was recorded"));
        assert!(!credit.completion.is_complete());
        assert_eq!(*locked(&ledger.shares), [hash]);
        assert!(locked(&ledger.blocks).is_empty());
        ledger.open.store(true, Ordering::Release);
        pool.drain_outbox();
        assert!(credit.completion.is_complete());
        assert!(!credit.completion.is_rejected());
        assert_eq!(*locked(&ledger.shares), [hash]);
        assert_eq!(*locked(&ledger.blocks), [hash]);
        assert_eq!(pool.pending_ledger_writes(), 0);
        Ok((credit.verdict, hash))
    }

    // POOL-05
    #[test]
    fn stale_parent_verdict_waits_for_durable_accounting() -> Result<(), JobError> {
        let (verdict, _) = settle_gated_rejection(crate::mining::STALE_PARENT_REASON)?;
        assert!(matches!(verdict, CreditVerdict::StaleParent));
        Ok(())
    }

    // POOL-05
    #[test]
    fn non_stale_block_rejection_is_not_carried_as_stale() -> Result<(), JobError> {
        let (verdict, hash) = settle_gated_rejection("bad-blk-time")?;
        assert!(matches!(
            verdict,
            CreditVerdict::Accepted {
                hash: credited_hash,
                class: ShareClass::Block,
                block: Some(BlockOutcome::Rejected),
            } if credited_hash == hash
        ));
        Ok(())
    }

    fn scripted_pool(ledger: Arc<ScriptedLedger>, attempts: u32) -> PoolCore {
        PoolCore::new(
            book_config(),
            Arc::new(FakeMiningControl::default()),
            ledger,
        )
        .unwrap_or_else(|error| panic!("test operation failed: {error}"))
        .with_ledger_retry(attempts, Duration::ZERO)
    }

    fn share_submitter(
        pool: &Arc<PoolCore>,
    ) -> impl Fn(u32) -> Result<Credited, SubmitFailure> + use<> {
        let installed = pool
            .install(Arc::new(candidate()), Vec::new())
            .unwrap_or_else(|error| panic!("test operation failed: {error}"));
        let lease = pool
            .open_lease()
            .unwrap_or_else(|error| panic!("test operation failed: {error}"));
        let target = ShareTarget::from_le_bytes([0xff; 32])
            .unwrap_or_else(|error| panic!("test operation failed: {error}"));
        let worker = WorkerIdentity {
            account: "42".to_owned(),
            worker: "rig".to_owned(),
        };
        let job = installed.job.id();
        let ntime = installed.job.ntime();
        let version = installed.job.version();
        move |nonce| {
            let request = ShareRequest {
                session: lease.session.id(),
                job,
                rolled: &[0, 0, 0, 1],
                ntime,
                nonce,
                version,
            };
            lease.pool.submit(&worker, &request, &target)
        }
    }

    fn pool_with_deferred_shares(
        ledger: Arc<ScriptedLedger>,
        attempts: u32,
        shares: usize,
    ) -> Arc<PoolCore> {
        let pool = Arc::new(scripted_pool(ledger, attempts));
        let submit = share_submitter(&pool);
        for nonce in 1..=shares {
            let nonce = u32::try_from(nonce)
                .unwrap_or_else(|error| panic!("test operation failed: {error}"));
            assert!(
                submit(nonce).is_ok(),
                "a share must stay deferred while the ledger fails"
            );
        }
        assert_eq!(
            pool.pending_ledger_writes(),
            shares,
            "every share must wait in the outbox while the ledger fails"
        );
        pool
    }

    // POOL-09
    #[test]
    fn outbox_drain_stops_before_the_next_item_once_interrupted() {
        let abandoned = Arc::new(AtomicBool::new(false));
        let ledger = scripted_ledger(&abandoned);
        let pool = pool_with_deferred_shares(Arc::clone(&ledger), 1, 3);
        ledger.failures_left.store(0, Ordering::Release);
        ledger.interrupt_after_answer.store(true, Ordering::Release);
        pool.drain_outbox_until(&|| abandoned.load(Ordering::Acquire));
        assert!(abandoned.load(Ordering::Acquire));
        assert_eq!(
            locked(&ledger.recorded).len(),
            1,
            "only the item in flight when abandonment landed may reach the ledger"
        );
        assert_eq!(
            pool.pending_ledger_writes(),
            2,
            "the items behind the interrupted one must stay queued"
        );
        abandoned.store(false, Ordering::Release);
        pool.drain_outbox_until(&|| abandoned.load(Ordering::Acquire));
        assert_eq!(locked(&ledger.recorded).len(), 3);
        assert_eq!(
            pool.pending_ledger_writes(),
            0,
            "queued items drain once nothing interrupts"
        );
    }

    // POOL-09
    #[test]
    fn outbox_drain_stops_before_the_next_retry_once_interrupted() {
        let abandoned = Arc::new(AtomicBool::new(false));
        let ledger = scripted_ledger(&abandoned);
        let pool = pool_with_deferred_shares(Arc::clone(&ledger), 3, 1);
        ledger.failures_left.store(1, Ordering::Release);
        ledger.interrupt_after_answer.store(true, Ordering::Release);
        pool.drain_outbox_until(&|| abandoned.load(Ordering::Acquire));
        assert!(abandoned.load(Ordering::Acquire));
        assert!(
            locked(&ledger.recorded).is_empty(),
            "no retry may reach the ledger after abandonment"
        );
        assert_eq!(
            pool.pending_ledger_writes(),
            1,
            "the interrupted item must stay queued"
        );
    }

    fn paused_share_blocks_new_reservation(max_items: usize, max_bytes: usize) {
        let ledger = scripted_ledger(&Arc::new(AtomicBool::new(false)));
        let pool =
            Arc::new(scripted_pool(Arc::clone(&ledger), 1).with_outbox(max_items, max_bytes));
        let submit = share_submitter(&pool);
        let first = submit(1).unwrap_or_else(|_| panic!("the first share must queue"));
        let CreditVerdict::Accepted {
            hash: first_hash,
            class: first_class,
            ..
        } = first.verdict
        else {
            panic!("the first share must be accepted");
        };
        assert_eq!(first_class, ShareClass::Share);
        assert_eq!(pool.pending_ledger_writes(), 1);

        thread::scope(|scope| {
            let (entered, writing) = mpsc::sync_channel(1);
            let (release, resume) = mpsc::sync_channel(1);
            *locked(&ledger.pause_next_share) = Some(WritePause { entered, resume });
            scope.spawn(|| pool.drain_outbox());
            let hash = writing
                .recv_timeout(WRITE_TIMEOUT)
                .unwrap_or_else(|error| panic!("wait for ledger write: {error}"));
            assert_eq!(hash, first_hash);
            assert_eq!(pool.pending_ledger_writes(), 1);
            assert!(
                matches!(submit(2), Err(SubmitFailure::OutboxFull)),
                "the in-flight share must keep its charge"
            );
            release
                .send(())
                .unwrap_or_else(|error| panic!("release write: {error}"));
        });

        assert_eq!(pool.pending_ledger_writes(), 1);
        assert!(!first.completion.is_complete());
        assert!(
            matches!(submit(2), Err(SubmitFailure::OutboxFull)),
            "the requeued share must keep its charge"
        );

        ledger.failures_left.store(0, Ordering::Release);
        pool.drain_outbox();
        assert!(first.completion.is_complete());
        assert_eq!(pool.pending_ledger_writes(), 0);
        let second = submit(2).unwrap_or_else(|_| panic!("confirmation must restore admission"));
        let CreditVerdict::Accepted {
            hash: second_hash, ..
        } = second.verdict
        else {
            panic!("the second share must be accepted");
        };
        assert_eq!(*locked(&ledger.recorded), [first_hash, second_hash]);
    }

    // POOL-03
    #[test]
    fn in_flight_share_counts_against_the_item_limit_until_its_write_is_final() {
        paused_share_blocks_new_reservation(2, usize::MAX);
    }

    // POOL-03
    #[test]
    fn in_flight_share_counts_against_the_byte_limit_until_its_write_is_final() {
        paused_share_blocks_new_reservation(usize::MAX, 4_000_768);
    }
}
