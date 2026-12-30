use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use bitcoin_rs_consensus::primitives::{Hash256, Network};
use bitcoin_rs_storage::recovery_evidence::{
    ConsensusQuarantineEvidence, ConsensusQuarantineRead, ConsensusQuarantineRecord, EvidenceError,
    QUARANTINE_REASON_MAX_BYTES, clear_consensus_quarantine, read_consensus_quarantine,
    write_consensus_quarantine,
};
use parking_lot::{Mutex, RecursiveRwLock, RecursiveRwLockReadGuard};

pub const QUARANTINE_GAUGE: &str = "chain.consensus_quarantine";
pub const VERDICT_REJECTIONS_LIMIT: usize = 64;
pub const OPERATIONAL_REJECTIONS_LIMIT: usize = 32;
pub const REJECTION_REASON_MAX_BYTES: usize = 256;
#[cfg(any(test, feature = "test-seam"))]
struct GateBlockedHook {
    thread: std::thread::ThreadId,
    sender: crossbeam_channel::Sender<()>,
}

#[cfg(any(test, feature = "test-seam"))]
static GATE_BLOCKED_HOOK: Mutex<Option<GateBlockedHook>> = Mutex::new(None);

#[cfg(any(test, feature = "test-seam"))]
pub fn set_gate_blocked_hook_for_test(hook: Option<crossbeam_channel::Sender<()>>) {
    *GATE_BLOCKED_HOOK.lock() = hook.map(|sender| GateBlockedHook {
        thread: std::thread::current().id(),
        sender,
    });
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuarantineState {
    Clear,
    Set(ConsensusQuarantineRecord),
    UnsavedRecord {
        record: ConsensusQuarantineRecord,
        error: String,
    },
    UnreadableRecord(String),
}

impl QuarantineState {
    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        !matches!(self, Self::Clear)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineTransition {
    pub changed: bool,
    pub state: QuarantineState,
}

#[derive(Debug, thiserror::Error)]
pub enum QuarantineError {
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    #[error(
        "the clear reason is empty, longer than {QUARANTINE_REASON_MAX_BYTES} bytes, or contains a control character"
    )]
    InvalidClearReason,
    #[error(
        "the consensus quarantine is set in memory, but its record could not be written, so a restart would lose it; the node writes it again, and so does the next set: {0}"
    )]
    Unsaved(#[source] EvidenceError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectionCategory {
    ConsensusInvalid,
    OperatorInvalidated,
    OperationalFailure,
}

impl RejectionCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConsensusInvalid => "consensus-invalid",
            Self::OperatorInvalidated => "operator-invalidated",
            Self::OperationalFailure => "operational-failure",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRejection {
    pub hash: Hash256,
    pub height: Option<u32>,
    pub parent: Option<Hash256>,
    pub category: RejectionCategory,
    /// Diagnostic text of at most [`REJECTION_REASON_MAX_BYTES`]; not a stable code.
    pub reason: String,
    pub time: u64,
}

#[derive(Default)]
struct Rejections {
    verdicts: VecDeque<BlockRejection>,
    operational: VecDeque<BlockRejection>,
}

struct WriteFailure {
    error: EvidenceError,
    on_disk: Option<Box<ConsensusQuarantineRecord>>,
}

enum Persisted {
    Written,
    Adopted {
        on_disk: Box<ConsensusQuarantineRecord>,
        error: EvidenceError,
    },
    Unsaved(EvidenceError),
}

impl WriteFailure {
    fn classify(self, held: &ConsensusQuarantineRecord) -> Persisted {
        match self.on_disk {
            Some(on_disk) if *on_disk != *held => Persisted::Adopted {
                on_disk,
                error: self.error,
            },
            _ => Persisted::Unsaved(self.error),
        }
    }
}

struct Shared {
    dir: Option<PathBuf>,
    genesis_hash: String,
    state: ArcSwap<QuarantineState>,
    transition: Mutex<()>,
    gate: RecursiveRwLock<()>,
    rejections: Mutex<Rejections>,
}

pub struct ConsensusQuarantine {
    shared: Arc<Shared>,
}

#[must_use]
pub struct ClearGuard<'a> {
    _gate: RecursiveRwLockReadGuard<'a, ()>,
}

#[derive(Clone)]
pub struct ConsensusQuarantineReader {
    shared: Arc<Shared>,
}

impl ConsensusQuarantine {
    #[must_use]
    pub fn open(data_dir: &Path, network: Network) -> Self {
        let genesis_hash = network.genesis_block_hash().to_string_be();
        let state = match read_consensus_quarantine(data_dir, &genesis_hash) {
            ConsensusQuarantineRead::Clear => QuarantineState::Clear,
            ConsensusQuarantineRead::Set(record) => {
                log::warn!("consensus quarantine is set from the durable record: {record}");
                QuarantineState::Set(record)
            }
            ConsensusQuarantineRead::Unreadable(detail) => {
                log::error!("consensus quarantine is set because {detail}");
                QuarantineState::UnreadableRecord(detail)
            }
        };
        Self::with_state(Some(data_dir.to_path_buf()), genesis_hash, state)
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub fn detached(network: Network) -> Self {
        Self::with_state(
            None,
            network.genesis_block_hash().to_string_be(),
            QuarantineState::Clear,
        )
    }

    fn with_state(dir: Option<PathBuf>, genesis_hash: String, state: QuarantineState) -> Self {
        let quarantine = Self {
            shared: Arc::new(Shared {
                dir,
                genesis_hash,
                state: ArcSwap::from_pointee(state),
                transition: Mutex::new(()),
                gate: RecursiveRwLock::new(()),
                rejections: Mutex::new(Rejections::default()),
            }),
        };
        quarantine.reader().publish_gauge();
        quarantine
    }

    #[must_use]
    pub fn reader(&self) -> ConsensusQuarantineReader {
        ConsensusQuarantineReader {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Returns only after every `ClearGuard` is dropped. A caller must hold no guard and no lock that a guard holder waits for.
    pub fn set(
        &self,
        evidence: ConsensusQuarantineEvidence,
        set_at: u64,
    ) -> Result<QuarantineTransition, QuarantineError> {
        let record =
            ConsensusQuarantineRecord::new(&self.shared.genesis_hash, set_at, evidence.cleaned())?;
        let outcome = self.set_record(record);
        #[cfg(any(test, feature = "test-seam"))]
        let gate_blocked_sender = GATE_BLOCKED_HOOK
            .lock()
            .as_ref()
            .filter(|hook| hook.thread == std::thread::current().id())
            .map(|hook| hook.sender.clone());
        #[cfg(any(test, feature = "test-seam"))]
        if let Some(sender) = gate_blocked_sender
            && self.shared.gate.try_write().is_none()
        {
            let _ = sender.send(());
        }
        drop(self.shared.gate.write());
        outcome
    }

    fn set_record(
        &self,
        record: ConsensusQuarantineRecord,
    ) -> Result<QuarantineTransition, QuarantineError> {
        let _transition = self.shared.transition.lock();
        let current = self.shared.state.load_full();
        let (held, changed) = match &*current {
            QuarantineState::Clear => (record, true),
            QuarantineState::UnsavedRecord { record: held, .. } => {
                log_unrecorded_report(&record);
                (held.clone(), false)
            }
            QuarantineState::Set(_) | QuarantineState::UnreadableRecord(_) => {
                log_unrecorded_report(&record);
                return Ok(QuarantineTransition {
                    changed: false,
                    state: (*current).clone(),
                });
            }
        };
        if changed {
            self.store(QuarantineState::Set(held.clone()));
        }
        match self.persist(&held) {
            Persisted::Written => {
                log::warn!("consensus quarantine set: {held}");
                Ok(QuarantineTransition {
                    changed,
                    state: QuarantineState::Set(held),
                })
            }
            Persisted::Adopted { on_disk, error } => {
                log::error!(
                    "consensus quarantine write refused by the record on disk: {error}; this report is not recorded: {held}"
                );
                if changed {
                    Err(error.into())
                } else {
                    Ok(QuarantineTransition {
                        changed,
                        state: QuarantineState::Set(*on_disk),
                    })
                }
            }
            Persisted::Unsaved(error) => {
                log::error!(
                    "consensus quarantine is set in memory only; its record could not be written and a restart would lose it: {error}; evidence: {held}"
                );
                Err(QuarantineError::Unsaved(error))
            }
        }
    }

    pub fn retry_unsaved(&self) {
        if !matches!(
            **self.shared.state.load(),
            QuarantineState::UnsavedRecord { .. }
        ) {
            return;
        }
        let _transition = self.shared.transition.lock();
        let current = self.shared.state.load_full();
        let QuarantineState::UnsavedRecord { record: held, .. } = &*current else {
            return;
        };
        match self.persist(held) {
            Persisted::Written => {
                log::warn!("consensus quarantine record written after an earlier failure: {held}");
            }
            Persisted::Adopted { on_disk, error } => {
                log::error!(
                    "consensus quarantine write refused by the record on disk: {error}; kept record: {on_disk}; this report is not recorded: {held}"
                );
            }
            Persisted::Unsaved(error) => {
                log::debug!("consensus quarantine record is still not written: {error}");
            }
        }
    }

    pub fn settle_at_shutdown(&self) {
        self.retry_unsaved();
        if let QuarantineState::UnsavedRecord { record, error } = &**self.shared.state.load() {
            log::error!(
                "the node stops with its consensus quarantine held in memory only; the next start opens clear unless the operator sets the quarantine again: {record}; write error: {error}"
            );
        }
    }

    fn store(&self, state: QuarantineState) {
        self.shared.state.store(Arc::new(state));
        self.reader().publish_gauge();
    }

    fn persist(&self, held: &ConsensusQuarantineRecord) -> Persisted {
        let persisted = match self.write_record(held) {
            Ok(()) => Persisted::Written,
            Err(failure) => failure.classify(held),
        };
        self.store(match &persisted {
            Persisted::Written => QuarantineState::Set(held.clone()),
            Persisted::Adopted { on_disk, .. } => QuarantineState::Set((**on_disk).clone()),
            Persisted::Unsaved(error) => QuarantineState::UnsavedRecord {
                record: held.clone(),
                error: error.to_string(),
            },
        });
        persisted
    }

    fn write_record(&self, record: &ConsensusQuarantineRecord) -> Result<(), WriteFailure> {
        let Some(dir) = &self.shared.dir else {
            return Ok(());
        };
        let Err(error) = write_consensus_quarantine(dir, record) else {
            return Ok(());
        };
        let on_disk = match read_consensus_quarantine(dir, &self.shared.genesis_hash) {
            ConsensusQuarantineRead::Set(on_disk) => Some(Box::new(on_disk)),
            ConsensusQuarantineRead::Clear | ConsensusQuarantineRead::Unreadable(_) => None,
        };
        Err(WriteFailure { error, on_disk })
    }

    pub fn clear(&self, reason: &str) -> Result<QuarantineTransition, QuarantineError> {
        if reason.is_empty()
            || reason.len() > QUARANTINE_REASON_MAX_BYTES
            || reason.chars().any(char::is_control)
        {
            return Err(QuarantineError::InvalidClearReason);
        }
        let _transition = self.shared.transition.lock();
        let current = self.shared.state.load_full();
        if !current.is_quarantined() {
            return Ok(QuarantineTransition {
                changed: false,
                state: QuarantineState::Clear,
            });
        }
        if let Some(dir) = &self.shared.dir {
            clear_consensus_quarantine(dir)?;
        }
        log::warn!(
            "consensus quarantine cleared by operator: reason={reason} previous={current:?}"
        );
        self.store(QuarantineState::Clear);
        Ok(QuarantineTransition {
            changed: true,
            state: QuarantineState::Clear,
        })
    }

    pub(crate) fn record_rejection(&self, mut rejection: BlockRejection) {
        if rejection.reason.len() > REJECTION_REASON_MAX_BYTES {
            let mut end = REJECTION_REASON_MAX_BYTES;
            while !rejection.reason.is_char_boundary(end) {
                end -= 1;
            }
            rejection.reason.truncate(end);
        }
        let mut rejections = self.shared.rejections.lock();
        let (ring, limit) = match rejection.category {
            RejectionCategory::ConsensusInvalid | RejectionCategory::OperatorInvalidated => {
                (&mut rejections.verdicts, VERDICT_REJECTIONS_LIMIT)
            }
            RejectionCategory::OperationalFailure => {
                (&mut rejections.operational, OPERATIONAL_REJECTIONS_LIMIT)
            }
        };
        ring.retain(|entry| entry.hash != rejection.hash || entry.category != rejection.category);
        if ring.len() == limit {
            ring.pop_front();
        }
        ring.push_back(rejection);
    }
}

fn log_unrecorded_report(record: &ConsensusQuarantineRecord) {
    log::warn!("consensus quarantine is already set; a later report is not recorded: {record}");
}

impl ConsensusQuarantineReader {
    #[must_use]
    pub fn state(&self) -> Arc<QuarantineState> {
        self.shared.state.load_full()
    }

    #[must_use]
    pub fn is_quarantined(&self) -> bool {
        self.shared.state.load().is_quarantined()
    }

    /// While the guard lives, a `set` that accepts its evidence does not return.
    #[must_use = "the guard protects only while it lives"]
    pub fn clear_guard(&self) -> Option<ClearGuard<'_>> {
        let gate = self.shared.gate.read();
        (!self.is_quarantined()).then_some(ClearGuard { _gate: gate })
    }

    #[must_use]
    pub fn rejections(&self) -> Vec<BlockRejection> {
        let rejections = self.shared.rejections.lock();
        rejections
            .verdicts
            .iter()
            .rev()
            .chain(rejections.operational.iter().rev())
            .cloned()
            .collect()
    }

    pub fn publish_gauge(&self) {
        let level = match **self.shared.state.load() {
            QuarantineState::Clear => 0.0,
            QuarantineState::Set(_) | QuarantineState::UnreadableRecord(_) => 1.0,
            QuarantineState::UnsavedRecord { .. } => 2.0,
        };
        metrics::gauge!(QUARANTINE_GAUGE).set(level);
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use bitcoin_rs_storage::recovery_evidence::{
        QUARANTINE_DETAIL_MAX_BYTES, fail_next_consensus_quarantine_dir_syncs,
    };

    use super::*;

    fn evidence(reason: &str) -> ConsensusQuarantineEvidence {
        ConsensusQuarantineEvidence {
            source: "operator".to_owned(),
            reason: reason.to_owned(),
            block_hash: None,
            block_height: None,
            detail: String::new(),
        }
    }

    fn rejection(index: u8, category: RejectionCategory) -> BlockRejection {
        BlockRejection {
            hash: Hash256::from_le_bytes(&[index; 32]),
            height: Some(u32::from(index)),
            parent: None,
            category,
            reason: "r".repeat(REJECTION_REASON_MAX_BYTES + 8),
            time: 0,
        }
    }

    // ARCH-09, RCV-16
    #[test]
    fn quarantine_keeps_the_first_record_until_an_operator_clears_it_across_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let owner = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        let reader = owner.reader();
        assert_eq!(*reader.state(), QuarantineState::Clear);

        let first = owner.set(evidence("first"), 10).expect("set");
        assert!(first.changed);
        let QuarantineState::Set(record) = first.state.clone() else {
            panic!("a set must report the record: {first:?}");
        };
        assert!(reader.is_quarantined());
        let again = owner.set(evidence("second"), 20).expect("second set");
        assert_eq!(
            again,
            QuarantineTransition {
                changed: false,
                state: QuarantineState::Set(record.clone()),
            }
        );
        drop(owner);

        let reopened = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        assert_eq!(*reopened.reader().state(), QuarantineState::Set(record));
        assert!(matches!(
            reopened.clear(""),
            Err(QuarantineError::InvalidClearReason)
        ));
        assert!(reopened.reader().is_quarantined());
        assert!(reopened.clear("fixed and verified").expect("clear").changed);
        assert!(!reopened.clear("again").expect("clear when clear").changed);
        drop(reopened);

        let cleared = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        assert_eq!(*cleared.reader().state(), QuarantineState::Clear);
    }

    // ARCH-09, RCV-16
    #[test]
    fn an_unreadable_record_opens_quarantined_and_set_keeps_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("consensus-quarantine.json"), b"\x00\x01").expect("plant");
        let owner = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        assert!(matches!(
            *owner.reader().state(),
            QuarantineState::UnreadableRecord(_)
        ));
        let kept = owner
            .set(evidence("monitor"), 1)
            .expect("set over unreadable");
        assert!(!kept.changed);
        assert!(matches!(kept.state, QuarantineState::UnreadableRecord(_)));
        assert!(
            owner
                .clear("operator inspected the record")
                .expect("clear")
                .changed
        );
        drop(owner);
        assert_eq!(
            *ConsensusQuarantine::open(dir.path(), Network::Regtest)
                .reader()
                .state(),
            QuarantineState::Clear
        );
    }

    // RCV-16
    #[test]
    fn a_set_refused_by_a_record_already_on_disk_publishes_that_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let owner = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        let planted = ConsensusQuarantineRecord::new(
            Network::Regtest.genesis_block_hash().to_string_be(),
            5,
            evidence("record written by an earlier set"),
        )
        .expect("record");
        write_consensus_quarantine(dir.path(), &planted).expect("plant");
        assert_eq!(*owner.reader().state(), QuarantineState::Clear);

        assert!(matches!(
            owner.set(evidence("later set"), 9),
            Err(QuarantineError::Evidence(
                EvidenceError::QuarantineRecordPresent
            ))
        ));
        assert_eq!(*owner.reader().state(), QuarantineState::Set(planted));
    }

    fn block_record_writes(dir: &Path) -> PathBuf {
        let staging = dir.join("consensus-quarantine.json.tmp");
        std::fs::create_dir(&staging).expect("block the staging path");
        staging
    }

    // ARCH-09, RCV-16
    #[test]
    fn a_set_whose_record_cannot_be_written_still_quarantines_the_node() {
        let dir = tempfile::tempdir().expect("tempdir");
        let owner = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        let reader = owner.reader();
        block_record_writes(dir.path());

        assert!(matches!(
            owner.set(evidence("monitor"), 1),
            Err(QuarantineError::Unsaved(_))
        ));
        assert!(
            reader.is_quarantined(),
            "a failed durable write must not leave the gates open"
        );
        let state = reader.state();
        let QuarantineState::UnsavedRecord { record, .. } = &*state else {
            panic!("the held record must be reported as unsaved: {state:?}");
        };
        assert_eq!(record.reason, "monitor");
        assert_eq!(
            read_consensus_quarantine(dir.path(), &record.genesis_hash),
            ConsensusQuarantineRead::Clear
        );
    }

    // ARCH-09, RCV-16
    #[test]
    fn the_next_set_writes_the_held_record_and_keeps_its_evidence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let owner = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        let staging = block_record_writes(dir.path());
        assert!(owner.set(evidence("first"), 1).is_err());
        assert!(
            owner.set(evidence("second"), 2).is_err(),
            "a retry against the same fault fails again"
        );
        std::fs::remove_dir(&staging).expect("unblock the staging path");

        let healed = owner.set(evidence("third"), 3).expect("retry");
        assert!(!healed.changed);
        let QuarantineState::Set(record) = healed.state else {
            panic!("a written record must be reported as set: {healed:?}");
        };
        assert_eq!((record.reason.as_str(), record.set_at), ("first", 1));
        drop(owner);

        let reopened = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        assert_eq!(*reopened.reader().state(), QuarantineState::Set(record));
    }

    // ARCH-09, RCV-16
    #[test]
    fn retry_unsaved_keeps_the_quarantine_until_the_fault_clears_and_then_writes_the_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let owner = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        let reader = owner.reader();
        let staging = block_record_writes(dir.path());
        assert!(owner.set(evidence("monitor"), 1).is_err());

        owner.retry_unsaved();
        let state = reader.state();
        let QuarantineState::UnsavedRecord { record, .. } = &*state else {
            panic!("a retry against the same fault must keep the record unsaved: {state:?}");
        };
        assert_eq!((record.reason.as_str(), record.set_at), ("monitor", 1));

        std::fs::remove_dir(&staging).expect("the fault clears");
        owner.retry_unsaved();
        let state = reader.state();
        let QuarantineState::Set(record) = &*state else {
            panic!("a retry after the fault clears must write the record: {state:?}");
        };
        assert_eq!((record.reason.as_str(), record.set_at), ("monitor", 1));
        let written = record.clone();
        drop(owner);

        assert_eq!(
            *ConsensusQuarantine::open(dir.path(), Network::Regtest)
                .reader()
                .state(),
            QuarantineState::Set(written),
            "the retried record survives a restart"
        );
    }

    // RCV-16
    #[test]
    fn a_failed_write_adopts_a_different_record_on_disk_but_not_its_own_unsynced_record() {
        let record = |reason: &str| {
            ConsensusQuarantineRecord::new(
                Network::Regtest.genesis_block_hash().to_string_be(),
                1,
                evidence(reason),
            )
            .expect("record")
        };
        let held = record("held");
        let sync_failed = || EvidenceError::Io(std::io::Error::other("directory sync failed"));
        let failure = |error, on_disk: Option<ConsensusQuarantineRecord>| WriteFailure {
            error,
            on_disk: on_disk.map(Box::new),
        };

        assert!(
            matches!(
                failure(sync_failed(), Some(held.clone())).classify(&held),
                Persisted::Unsaved(_)
            ),
            "a record whose directory sync failed is not known to be durable"
        );
        assert!(matches!(
            failure(sync_failed(), None).classify(&held),
            Persisted::Unsaved(_)
        ));
        assert!(matches!(
            failure(
                EvidenceError::QuarantineRecordPresent,
                Some(record("other"))
            )
            .classify(&held),
            Persisted::Adopted { .. }
        ));
    }

    // ARCH-09, RCV-16
    #[test]
    fn a_clear_ends_a_quarantine_whose_record_was_never_written() {
        let dir = tempfile::tempdir().expect("tempdir");
        let owner = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        block_record_writes(dir.path());
        assert!(owner.set(evidence("monitor"), 1).is_err());

        assert!(
            owner
                .clear("operator inspected the node")
                .expect("clear")
                .changed
        );
        assert_eq!(*owner.reader().state(), QuarantineState::Clear);
    }

    // ARCH-09, API-39, POOL-10
    #[test]
    fn a_set_returns_only_after_every_clear_guard_is_dropped() {
        let owner = ConsensusQuarantine::detached(Network::Regtest);
        let reader = owner.reader();
        let order = Mutex::new(Vec::new());
        let guard = reader.clear_guard().expect("a clear node grants a guard");
        std::thread::scope(|scope| {
            scope.spawn(|| {
                owner.set(evidence("split"), 1).expect("set");
                order.lock().push("set returned");
            });
            while !reader.is_quarantined() {
                std::thread::yield_now();
            }
            assert!(reader.clear_guard().is_none());
            std::thread::sleep(std::time::Duration::from_millis(50));
            order.lock().push("guarded commit");
            drop(guard);
        });
        assert_eq!(*order.lock(), ["guarded commit", "set returned"]);
        assert!(reader.clear_guard().is_none());
        owner.clear("verified").expect("clear");
        assert!(reader.clear_guard().is_some());
    }

    // ARCH-09, API-39
    #[test]
    fn a_set_that_finds_the_node_quarantined_waits_for_every_clear_guard() {
        let owner = ConsensusQuarantine::detached(Network::Regtest);
        let reader = owner.reader();
        let order = Mutex::new(Vec::new());
        let guard = reader.clear_guard().expect("a clear node grants a guard");
        std::thread::scope(|scope| {
            scope.spawn(|| {
                owner.set(evidence("first"), 1).expect("first set");
                order.lock().push("first set returned");
            });
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !reader.is_quarantined() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the first set did not start"
                );
                std::thread::yield_now();
            }
            scope.spawn(|| {
                let again = owner.set(evidence("second"), 2).expect("second set");
                assert!(!again.changed);
                order.lock().push("second set returned");
            });
            std::thread::sleep(std::time::Duration::from_millis(50));
            order.lock().push("guarded commit");
            drop(guard);
        });
        let order = order.lock();
        assert_eq!(order.first(), Some(&"guarded commit"));
        assert_eq!(order.len(), 3);
    }

    // ARCH-09
    #[test]
    fn a_repeated_rejection_of_one_block_keeps_one_entry_per_category() {
        let owner = ConsensusQuarantine::detached(Network::Regtest);
        owner.record_rejection(rejection(1, RejectionCategory::ConsensusInvalid));
        owner.record_rejection(rejection(2, RejectionCategory::ConsensusInvalid));
        for _ in 0..VERDICT_REJECTIONS_LIMIT {
            owner.record_rejection(rejection(1, RejectionCategory::OperatorInvalidated));
        }
        let summary: Vec<_> = owner
            .reader()
            .rejections()
            .into_iter()
            .map(|entry| (entry.height, entry.category))
            .collect();
        assert_eq!(
            summary,
            [
                (Some(1), RejectionCategory::OperatorInvalidated),
                (Some(2), RejectionCategory::ConsensusInvalid),
                (Some(1), RejectionCategory::ConsensusInvalid),
            ]
        );
    }

    // ARCH-09
    #[test]
    fn operational_failures_never_evict_verdicts_and_reasons_are_bounded() {
        let owner = ConsensusQuarantine::detached(Network::Regtest);
        for index in 0..=u8::try_from(VERDICT_REJECTIONS_LIMIT).expect("limit fits") {
            owner.record_rejection(rejection(index, RejectionCategory::ConsensusInvalid));
        }
        for index in 0..u8::try_from(2 * OPERATIONAL_REJECTIONS_LIMIT).expect("limit fits") {
            owner.record_rejection(rejection(index, RejectionCategory::OperationalFailure));
        }
        let rejections = owner.reader().rejections();
        let verdicts = rejections
            .iter()
            .filter(|entry| entry.category == RejectionCategory::ConsensusInvalid)
            .count();
        let operational = rejections.len() - verdicts;
        assert_eq!(verdicts, VERDICT_REJECTIONS_LIMIT);
        assert_eq!(operational, OPERATIONAL_REJECTIONS_LIMIT);
        assert_eq!(
            rejections.first().map(|entry| entry.height),
            Some(Some(
                u32::try_from(VERDICT_REJECTIONS_LIMIT).expect("limit fits")
            )),
            "the newest verdict is listed first"
        );
        assert!(
            rejections
                .iter()
                .all(|entry| entry.reason.len() <= REJECTION_REASON_MAX_BYTES)
        );
    }

    // ARCH-09, RCV-16
    #[test]
    fn a_set_with_unclean_text_still_quarantines_with_cleaned_evidence() {
        let dir = tempfile::tempdir().expect("tempdir");
        let owner = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        let unclean = ConsensusQuarantineEvidence {
            source: String::new(),
            reason: "€".repeat(QUARANTINE_REASON_MAX_BYTES),
            block_hash: None,
            block_height: Some(7),
            detail: format!(
                "line one\nline two{}",
                "x".repeat(2 * QUARANTINE_DETAIL_MAX_BYTES)
            ),
        };

        let transition = owner
            .set(unclean, 5)
            .expect("a report with unclean text still quarantines");

        assert!(transition.changed);
        assert!(owner.reader().is_quarantined());
        let QuarantineState::Set(record) = transition.state else {
            panic!("a set must report the record: {transition:?}");
        };
        assert_eq!(record.source, "unspecified");
        assert_eq!(
            record.reason,
            "€".repeat(QUARANTINE_REASON_MAX_BYTES / '€'.len_utf8()),
            "the reason is cut at the limit on a character boundary"
        );
        assert!(record.detail.starts_with("line one line two"));
        assert_eq!(record.detail.len(), QUARANTINE_DETAIL_MAX_BYTES);
        assert_eq!(record.block_height, Some(7));
        assert_eq!(
            read_consensus_quarantine(dir.path(), &record.genesis_hash),
            ConsensusQuarantineRead::Set(record),
            "the cleaned record is the durable record"
        );
    }

    // ARCH-09, RCV-16
    #[test]
    fn a_set_whose_directory_sync_fails_after_the_rename_is_unsaved_and_retry_keeps_the_first_record()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let owner = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        let reader = owner.reader();
        fail_next_consensus_quarantine_dir_syncs(1);

        assert!(matches!(
            owner.set(evidence("first"), 1),
            Err(QuarantineError::Unsaved(_))
        ));
        let state = reader.state();
        let QuarantineState::UnsavedRecord { record, .. } = &*state else {
            panic!("a failed directory sync must leave the held record unsaved: {state:?}");
        };
        assert_eq!(record.reason, "first");
        assert_eq!(record.set_at, 1);
        let first = record.clone();

        let retried = owner.set(evidence("second"), 2).expect("retry");
        assert_eq!(
            retried,
            QuarantineTransition {
                changed: false,
                state: QuarantineState::Set(first.clone()),
            }
        );
        drop(owner);

        let reopened = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        assert_eq!(*reopened.reader().state(), QuarantineState::Set(first));
    }

    // ARCH-09, RCV-16
    #[test]
    fn a_clear_whose_directory_sync_fails_after_the_rename_stays_quarantined_until_a_retry_syncs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let owner = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        let reader = owner.reader();
        let set = owner.set(evidence("first"), 1).expect("set");
        assert!(set.changed);
        let QuarantineState::Set(record) = set.state else {
            panic!("a set must report the record: {set:?}");
        };
        fail_next_consensus_quarantine_dir_syncs(1);

        assert!(matches!(
            owner.clear("operator inspected the record"),
            Err(QuarantineError::Evidence(EvidenceError::Io(_)))
        ));
        assert!(
            reader.is_quarantined(),
            "a failed directory sync must not open the gates"
        );
        assert_eq!(
            read_consensus_quarantine(dir.path(), &record.genesis_hash),
            ConsensusQuarantineRead::Clear,
            "the record is already removed on disk after the rename"
        );

        let retried = owner
            .clear("operator inspected the record")
            .expect("retry clear");
        assert!(retried.changed);
        assert_eq!(retried.state, QuarantineState::Clear);
        assert!(!reader.is_quarantined());
        drop(owner);

        let reopened = ConsensusQuarantine::open(dir.path(), Network::Regtest);
        assert_eq!(*reopened.reader().state(), QuarantineState::Clear);
    }
}
