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

pub(super) struct Credited {
    pub(super) hash: BlockHash,
    pub(super) class: ShareClass,
    pub(super) completion: Arc<Completion>,
    pub(super) block: Option<BlockOutcome>,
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

pub struct PoolCore {
    book: Mutex<JobBook>,
    published: Mutex<Published>,
    control: Arc<dyn MiningControl>,
    ledger: Arc<dyn ShareLedger>,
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
        let layout = config.extranonce;
        let version_mask = config.version_mask;
        let budget = config.budget;
        let book = JobBook::new(config)?;
        Ok(Self {
            book: Mutex::new(book),
            published: Mutex::new(Published::default()),
            control,
            ledger,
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
        })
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

    fn attempt_item(&self, item: &Pending) -> Result<RecordOutcome, LedgerUnavailable> {
        match item {
            Pending::Share { worker, share, .. } => self.ledger.record_share(worker, share),
            Pending::BlockRecord {
                worker,
                block,
                submission,
                ..
            } => self
                .ledger
                .record_block(worker, block, submission)
                .map(|()| RecordOutcome::Recorded),
        }
    }

    fn deliver_inline(&self, item: &Pending) -> Result<RecordOutcome, LedgerUnavailable> {
        self.drain_outbox();
        if self.pending_count.load(Ordering::Acquire) > 0 {
            return Err(LedgerUnavailable);
        }
        let hash = item.hash();
        for attempt in 0..self.ledger_attempts {
            match self.attempt_item(item) {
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
                outbox.total_bytes = outbox.total_bytes.saturating_sub(item.bytes_cost());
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
                match self.attempt_item(&item) {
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
                self.pending_count
                    .store(outbox.items.len(), Ordering::Release);
            } else {
                outbox.total_bytes += item.bytes_cost();
                outbox.items.push_front(item);
                self.pending_count
                    .store(outbox.items.len(), Ordering::Release);
                break;
            }
        }
    }

    fn reserve_outbox_space(&self) -> Option<OutboxReservation<'_>> {
        self.drain_outbox();
        let reserve_items = 2_usize;
        let reserve_bytes = SHARE_RECORD_BYTES + BLOCK_RECORD_FRAMING_BYTES + MAX_BLOCK_BYTES;
        let mut outbox = locked(&self.outbox);
        let committed_items = outbox.items.len() + outbox.reserved_items;
        let committed_bytes = outbox.total_bytes.saturating_add(outbox.reserved_bytes);
        if committed_items.saturating_add(reserve_items) > self.outbox_max_items
            || committed_bytes.saturating_add(reserve_bytes) > self.outbox_max_bytes
        {
            None
        } else {
            outbox.reserved_items += reserve_items;
            outbox.reserved_bytes += reserve_bytes;
            Some(OutboxReservation {
                pool: self,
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
        let mut reservation = self
            .reserve_outbox_space()
            .ok_or(SubmitFailure::OutboxFull)?;

        let outcome = {
            let mut book = locked(&self.book);
            let submission = ShareSubmission {
                session: request.session,
                job: request.job,
                rolled_extranonce: request.rolled,
                ntime: request.ntime,
                nonce: request.nonce,
                version: request.version,
            };
            book.validate(&submission, target)
                .map_err(SubmitFailure::Share)?
        };

        match outcome {
            ShareOutcome::Share(accepted) => self.credit_share(worker, accepted, &mut reservation),
            ShareOutcome::Block(found) => self.credit_block(worker, found, &mut reservation),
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
        match self.deliver_inline(&item) {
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
            hash,
            class: ShareClass::Share,
            completion,
            block: None,
        })
    }

    fn credit_block(
        &self,
        worker: &WorkerIdentity,
        found: Box<FoundBlock>,
        reservation: &mut OutboxReservation<'_>,
    ) -> Result<Credited, SubmitFailure> {
        let submission = self.submit_block_to_node(&found);
        let block_outcome = match &submission {
            Ok(receipt) => match receipt.status() {
                BlockStatus::Applied => BlockOutcome::Applied,
                BlockStatus::Rejected => BlockOutcome::Rejected,
                BlockStatus::Undetermined => BlockOutcome::Undetermined,
            },
            Err(_) => BlockOutcome::NodeError,
        };
        let hash = found.share.hash;
        let job = found.share.job;
        let stale_parent = submission.as_ref().is_ok_and(BlockReceipt::is_stale_parent);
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
        match self.deliver_inline(&share_item) {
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

        if self.deliver_inline(&block_item).is_err() {
            if !reservation.commit_reserved(block_item) {
                return Err(SubmitFailure::OutboxFull);
            }
        } else {
            completion.record();
        }

        if stale_parent {
            return Err(SubmitFailure::Share(ShareError::Stale {
                job,
                reason: StaleReason::Invalidated,
            }));
        }

        if share_settled {
            return Err(SubmitFailure::Duplicate);
        }

        Ok(Credited {
            hash,
            class: ShareClass::Block,
            completion,
            block: Some(block_outcome),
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

    struct ScriptedLedger {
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
            failures_left: AtomicUsize::new(usize::MAX),
            interrupt_after_answer: AtomicBool::new(false),
            abandoned: Arc::clone(abandoned),
            recorded: Mutex::new(Vec::new()),
        })
    }

    fn pool_with_deferred_shares(
        ledger: Arc<ScriptedLedger>,
        attempts: u32,
        shares: usize,
    ) -> Arc<PoolCore> {
        let config = JobBookConfig {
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
        };
        let control: Arc<dyn MiningControl> = Arc::new(FakeMiningControl::default());
        let pool = Arc::new(
            PoolCore::new(config, control, ledger)
                .unwrap_or_else(|error| panic!("test operation failed: {error}"))
                .with_ledger_retry(attempts, Duration::ZERO),
        );
        let prev = Hash256::from_le_bytes(&[0x33; 32]);
        let candidate = Arc::new(Candidate {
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
        });
        let installed = pool
            .install(candidate, Vec::new())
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
        for nonce in 1..=shares {
            let request = ShareRequest {
                session: lease.session.id(),
                job,
                rolled: &[0, 0, 0, 1],
                ntime,
                nonce: u32::try_from(nonce)
                    .unwrap_or_else(|error| panic!("test operation failed: {error}")),
                version,
            };
            assert!(
                pool.submit(&worker, &request, &target).is_ok(),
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
}
