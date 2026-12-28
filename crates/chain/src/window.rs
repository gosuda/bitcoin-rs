use super::connect::{ApplyScope, apply_block_admitted};
use super::durable::{stored_body_row, sync_appended_blocks};
use super::prepare::{parse_block_for_apply, plan_block_transactions, resolve_block_prevouts};
use super::{
    ApplyIntent, BlockProvenance, BlockValidationContext, BlockValidationProof, Chainstate,
    ConnectOutcome, PreparedApply, ProvenApply, ResolvedUtxoView, WindowApplyDisposition,
    WindowApplyError,
};
use crate::chain::{NodeStatus, TipSnapshot};
use crate::error::ApplyError;
use crate::quarantine::RejectionCategory;
use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Txid};
use rayon::prelude::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub(super) enum PublishMode<'a> {
    Now,
    Epoch(&'a mut EpochState),
    Replay {
        receipt: super::durable::DurableReceipt,
        certify_head: bool,
    },
}

pub(super) struct PendingBlockCommit {
    pub outcome: ConnectOutcome,
    pub payload_digest: Option<[u8; 32]>,
    pub undo_record: bitcoin_rs_storage::utxo::contract::UndoRecord,
    pub prev_hash: Hash256,
    pub attestation: Option<bitcoin_rs_storage::ScriptAttestation>,
}

/// The verified blocks above the durable head (RCV-02). Their coin changes
/// are the dirty records of the coin store; one batch commits them all.
#[derive(Default)]
pub(super) struct EpochState {
    pending: Vec<PendingBlockCommit>,
    undo_bytes: usize,
    opened: Option<quanta::Instant>,
    newest: Option<BlockImage>,
    charge: Option<bitcoin_rs_storage::budget::ChargeHandle>,
    charged: u64,
    refused: bool,
}

impl EpochState {
    pub(super) fn new(handles: &Chainstate) -> Self {
        let mut state = Self::default();
        state.charge = handles.prevout_charge.clone();
        state
    }

    pub(super) fn tip(&self) -> Option<&TipSnapshot> {
        self.pending.last().map(|pending| &pending.outcome.tip)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.pending.len()
    }

    pub(super) fn matches_prefix(&self, payloads: &[&BlockImage]) -> bool {
        payloads.len() >= self.len()
            && self.pending.iter().zip(payloads).all(|(pending, image)| {
                pending.payload_digest.as_ref() == Some(image.wire_digest())
            })
    }

    pub(super) fn bind_held_suffix(&mut self, added: &[&BlockImage]) {
        for (pending, image) in self.pending.iter_mut().rev().zip(added.iter().rev()) {
            pending.payload_digest = Some(*image.wire_digest());
        }
    }

    pub(super) fn predecessor(
        &self,
        prev_hash: Hash256,
    ) -> core::result::Result<Option<(Arc<TipSnapshot>, u32)>, ApplyError> {
        let Some(last) = self.pending.last() else {
            return Ok(None);
        };
        if last.outcome.hash != prev_hash {
            return Err(ApplyError::PrevHashMismatch {
                tip: last.outcome.hash,
                prev: prev_hash,
            });
        }
        let height = last
            .outcome
            .height
            .checked_add(1)
            .ok_or(ApplyError::HeightOverflow(last.outcome.height))?;
        Ok(Some((Arc::new(last.outcome.tip.clone()), height)))
    }

    pub(super) fn stage(&mut self, pending: PendingBlockCommit) {
        self.opened.get_or_insert_with(quanta::Instant::now);
        self.undo_bytes = self
            .undo_bytes
            .saturating_add(pending.undo_record.retained_heap_bytes());
        self.pending.push(pending);
    }

    fn must_close(&mut self, handles: &Chainstate) -> bool {
        let retained = self.undo_bytes.saturating_add(handles.coins.dirty_bytes());
        self.charge_retained(retained);
        let newest = self.newest.as_ref().map_or(0, |image| {
            image
                .bytes()
                .len()
                .saturating_add(image.retained_heap_bytes())
        });
        let limits = handles.epoch_limits;
        self.refused
            || retained.saturating_add(newest) >= limits.max_bytes
            || self
                .opened
                .is_some_and(|opened| opened.elapsed() >= limits.max_age)
    }

    fn charge_retained(&mut self, retained: usize) {
        let Some(charge) = self.charge.as_ref() else {
            return;
        };
        let wanted = u64::try_from(retained).unwrap_or(u64::MAX);
        if wanted > self.charged {
            if charge.charge(wanted - self.charged).is_err() {
                self.refused = true;
                return;
            }
        } else {
            charge.release(self.charged - wanted);
        }
        self.charged = wanted;
    }

    fn release_charge(&mut self) {
        if let Some(charge) = self.charge.as_ref() {
            charge.release(self.charged);
        }
        self.charged = 0;
        self.refused = false;
    }

    /// Commits the epoch: block files and directory entries sync first, then
    /// one atomic batch names the new head, then the dirty records become
    /// clean, then the head publishes block by block (CMT-02).
    pub(super) fn commit(
        &mut self,
        handles: &Chainstate,
    ) -> core::result::Result<Vec<ConnectOutcome>, ApplyError> {
        let (first, last) = match (self.pending.first(), self.pending.last()) {
            (Some(first), Some(last)) => (first, last),
            _ => return Ok(Vec::new()),
        };
        let first_prev = first.prev_hash;
        if let (Some(newest), Some(hook)) = (self.newest.as_ref(), handles.tip_staged.get()) {
            hook(&last.outcome.tip, newest);
        }
        let sync_started = quanta::Instant::now();
        let body_extent = sync_appended_blocks(handles)?;
        let sync_us = sync_started.elapsed().as_micros();

        let mut body_rows = Vec::with_capacity(self.pending.len());
        for pending in &self.pending {
            if let Some(row) =
                stored_body_row(handles, pending.outcome.height, pending.outcome.hash)?
            {
                body_rows.push(row);
            }
        }

        let prior = handles
            .durable_head
            .load()
            .map_err(ApplyError::DurableHeadCommit)?;
        if let Some(head) = prior.as_ref() {
            if head.tip != first_prev {
                return Err(ApplyError::DurableHeadLineage {
                    head: head.tip,
                    prev: first_prev,
                });
            }
        }
        let next_head = bitcoin_rs_storage::DurableHead {
            commit_id: prior.as_ref().map_or(1, |head| head.commit_id + 1),
            height: last.outcome.height,
            tip: last.outcome.hash,
            chain_tx_count: last.outcome.tip.chain_tx_count.to_wire(),
            body_extent,
            undo_extent: Some((last.outcome.height, last.outcome.hash)),
        };
        let attestation = self
            .pending
            .iter()
            .filter_map(|pending| pending.attestation)
            .min();
        let undo_rows = self
            .pending
            .iter_mut()
            .map(|pending| {
                let undo_record = core::mem::replace(
                    &mut pending.undo_record,
                    bitcoin_rs_storage::utxo::contract::UndoRecord::new(Vec::new()),
                );
                (
                    pending.outcome.height,
                    pending.outcome.hash,
                    bytes::Bytes::from(undo_record.into_bytes()),
                )
            })
            .collect();

        let commit_started = quanta::Instant::now();
        let receipt = handles
            .commit_authority
            .commit_prefix(bitcoin_rs_storage::AcceptedPrefix {
                expected_head: prior,
                next_head,
                undo_rows,
                body_rows,
                attestation,
            })
            .map_err(|error| match error {
                bitcoin_rs_storage::CommitError::Storage(source) => {
                    ApplyError::DurableHeadCommit(source)
                }
                source @ (bitcoin_rs_storage::CommitError::AdmissionClosed
                | bitcoin_rs_storage::CommitError::PreconditionFailed
                | bitcoin_rs_storage::CommitError::EpochOpen) => ApplyError::DurableHeadCommit(
                    bitcoin_rs_storage::StorageError::backend(source.to_string()),
                ),
            })?;
        log::debug!(
            "durable_head: epoch commit blocks={} sync_us={sync_us} commit_us={}",
            self.pending.len(),
            commit_started.elapsed().as_micros()
        );
        Ok(self.publish(handles, receipt.commit_id()))
    }

    fn publish(&mut self, handles: &Chainstate, commit_id: u64) -> Vec<ConnectOutcome> {
        for pending in &mut self.pending {
            pending.outcome.commit_id = commit_id;
            if let Some(facts) = &mut pending.outcome.committed_facts {
                if let Some(facts_mut) = std::sync::Arc::get_mut(facts) {
                    facts_mut.commit_id = commit_id;
                }
            }
        }
        let published = self
            .pending
            .drain(..)
            .map(|pending| {
                handles.publish_applied(&pending.outcome.tip, crate::events::HintKind::Connected);
                pending.outcome
            })
            .collect();
        self.reset();
        metrics::counter!("node.durable_head.epoch_commits").increment(1);
        published
    }

    pub(super) fn connect(
        &mut self,
        handles: &Chainstate,
        payloads: &[&BlockImage],
    ) -> core::result::Result<Vec<ConnectOutcome>, WindowApplyError> {
        let _cpu = handles
            .validation_cpu
            .as_ref()
            .map(|cpu| cpu.acquire_foreground());
        let held = !self.is_empty();
        let result = apply_window_admitted(handles, self, payloads);
        match self.settle(handles, result) {
            Err(error)
                if held
                    && error.disposition == WindowApplyDisposition::Operational
                    && matches!(*error.source, ApplyError::StagedBudgetExhausted) =>
            {
                let mut committed = error.committed;
                let retried = apply_window_admitted(handles, self, &payloads[error.applied..]);
                match self.settle(handles, retried) {
                    Ok(outcomes) => {
                        committed.extend(outcomes);
                        Ok(committed)
                    }
                    Err(mut retry_error) => {
                        committed.append(&mut retry_error.committed);
                        retry_error.committed = committed;
                        retry_error.applied += error.applied;
                        Err(retry_error)
                    }
                }
            }
            result => result,
        }
    }

    pub(super) fn close(
        &mut self,
        handles: &Chainstate,
    ) -> core::result::Result<Vec<ConnectOutcome>, WindowApplyError> {
        let result = self.commit(handles).map_err(|source| {
            self.abandon(handles);
            WindowApplyError {
                applied: 0,
                committed: Vec::new(),
                source: Box::new(source),
                disposition: WindowApplyDisposition::Fatal,
                invalidated: Box::default(),
            }
        });
        self.settle(handles, result)
    }

    fn settle(
        &mut self,
        handles: &Chainstate,
        mut result: core::result::Result<Vec<ConnectOutcome>, WindowApplyError>,
    ) -> core::result::Result<Vec<ConnectOutcome>, WindowApplyError> {
        if let Err(error) = &mut result {
            if error.disposition != WindowApplyDisposition::Fatal
                && classify_apply_error(&error.source) != WindowApplyDisposition::Fatal
            {
                match self.commit(handles) {
                    Ok(mut earlier) => {
                        earlier.append(&mut error.committed);
                        error.committed = earlier;
                    }
                    Err(source) => {
                        self.abandon(handles);
                        *error.source = source;
                        error.disposition = WindowApplyDisposition::Fatal;
                    }
                }
            }
            if error.disposition == WindowApplyDisposition::Fatal
                || classify_apply_error(&error.source) == WindowApplyDisposition::Fatal
            {
                error.disposition = WindowApplyDisposition::Fatal;
                self.abandon(handles);
                handles.fail_closed_for_recovery();
            }
        }
        result
    }

    pub(super) fn drop_open(&mut self, handles: &Chainstate) {
        if !self.is_empty() {
            log::error!(
                "an epoch with verified blocks ended without a commit; closing for recovery"
            );
            self.abandon(handles);
            handles.fail_closed_for_recovery();
        }
    }

    /// Drops the verified blocks above the durable head and the dirty coin
    /// records. The node keeps the state at the durable head.
    pub(super) fn abandon(&mut self, handles: &Chainstate) {
        self.pending.clear();
        self.reset();
        handles.coins.discard_dirty();
    }

    fn reset(&mut self) {
        self.undo_bytes = 0;
        self.opened = None;
        self.newest = None;
        self.release_charge();
    }
}

impl Drop for EpochState {
    fn drop(&mut self) {
        self.release_charge();
    }
}

pub(crate) struct WindowPrevouts {
    charge: Option<bitcoin_rs_storage::budget::ChargeHandle>,
    bytes: AtomicU64,
}

impl WindowPrevouts {
    fn new(charge: Option<bitcoin_rs_storage::budget::ChargeHandle>) -> Self {
        Self {
            charge,
            bytes: AtomicU64::new(0),
        }
    }

    pub(crate) fn admit(&self, bytes: u64) -> bool {
        let Some(charge) = self.charge.as_ref() else {
            return true;
        };
        if charge.charge(bytes).is_err() {
            return false;
        }
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        true
    }

    pub(crate) fn release(&self, bytes: u64) {
        if let Some(charge) = self.charge.as_ref() {
            charge.release(bytes);
        }
        let mut current = self.bytes.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_sub(bytes);
            match self.bytes.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for WindowPrevouts {
    fn drop(&mut self) {
        if let Some(charge) = self.charge.as_ref() {
            charge.release(self.bytes.load(Ordering::Relaxed));
        }
    }
}

#[derive(Default)]
struct ProvenWindow<'a, 'h> {
    proven: Vec<ProvenApply<'a>>,
    takes: Option<bitcoin_rs_consensus::WindowCacheTakes<'h>>,
    take_starts: Vec<usize>,
    workspace: Option<super::workspace::WindowWorkspace>,
    prevouts: Option<WindowPrevouts>,
}

fn restore_uncommitted_takes(
    takes: Option<bitcoin_rs_consensus::WindowCacheTakes<'_>>,
    take_starts: &[usize],
    applied: usize,
) {
    if let Some(takes) = takes {
        takes.rollback_to(take_starts.get(applied).copied().unwrap_or(0));
    }
}

fn admit_window_headers(handles: &Chainstate, payloads: &[&BlockImage]) {
    let mut tree = handles.block_tree.write();
    for payload in payloads {
        let header = payload.header();
        let hash = payload.block_hash().0;
        if tree.lookup(hash).is_some() {
            continue;
        }
        if tree
            .insert_header_with_hash(header, hash, NodeStatus::HeaderValid)
            .is_err()
        {
            break;
        }
    }
    handles.retire_stale_reorg_preflight();
}

fn proved_window<'a, 'h>(
    handles: &'h Chainstate,
    epoch: &EpochState,
    payloads: &[&'a BlockImage],
) -> core::result::Result<ProvenWindow<'a, 'h>, WindowApplyError> {
    prove_window(handles, epoch, payloads).map_err(|source| WindowApplyError {
        applied: 0,
        committed: Vec::new(),
        disposition: classify_apply_error(&source),
        source: Box::new(source),
        invalidated: Box::default(),
    })
}

fn apply_window_admitted(
    handles: &Chainstate,
    epoch: &mut EpochState,
    payloads: &[&BlockImage],
) -> core::result::Result<Vec<ConnectOutcome>, WindowApplyError> {
    if payloads.len() > 1
        && epoch.is_empty()
        && handles.applied_tip.load_full().is_none()
        && payloads[0].block_hash().0 == handles.network.genesis_block_hash()
    {
        let mut committed = apply_window_admitted(handles, epoch, &payloads[..1])?;
        return match apply_window_admitted(handles, epoch, &payloads[1..]) {
            Ok(outcomes) => {
                committed.extend(outcomes);
                Ok(committed)
            }
            Err(mut error) => {
                committed.append(&mut error.committed);
                error.applied += 1;
                error.committed = committed;
                Err(error)
            }
        };
    }
    let mut window = proved_window(handles, epoch, payloads)?;
    if window.workspace.is_none() && !payloads.is_empty() {
        admit_window_headers(handles, payloads);
        window = proved_window(handles, epoch, payloads)?;
    }
    let covered = window.proven.len();
    let mut proven = window.proven.into_iter();
    let mut takes = window.takes;
    let take_starts = window.take_starts;
    let mut workspace = window.workspace;
    let window_prevouts = window.prevouts;
    let mut staged = 0_usize;
    for (index, &payload) in payloads.iter().enumerate() {
        if workspace.is_some() && index >= covered {
            restore_uncommitted_takes(takes.take(), &take_starts, staged);
            if let Err(source) = merge_window(handles, epoch, workspace.as_mut(), payloads, staged)
            {
                epoch.abandon(handles);
                return Err(fatal_window_error(staged, source));
            }
            drop(proven);
            drop(window_prevouts);
            drop(workspace);
            return apply_window_admitted(handles, epoch, &payloads[index..]).map_err(
                |mut error| {
                    error.applied += index;
                    error
                },
            );
        }
        let block_hash = payload.block_hash().0;
        if let Err(source) = apply_block_admitted(
            handles,
            payload,
            proven.next(),
            ApplyScope {
                provenance: BlockProvenance::Network,
                staged: workspace.as_ref(),
                proposal: None,
            },
            ApplyIntent::Commit,
            PublishMode::Epoch(epoch),
        ) {
            restore_uncommitted_takes(takes.take(), &take_starts, staged);
            let disposition = classify_apply_error(&source);
            let record_rejection = |category: RejectionCategory| {
                handles.record_block_rejection(
                    block_hash,
                    Some(payload.header().prev_blockhash.into()),
                    category,
                    source.to_string(),
                );
            };
            if disposition == WindowApplyDisposition::Fatal {
                record_rejection(RejectionCategory::OperationalFailure);
                epoch.abandon(handles);
                return Err(fatal_window_error(staged, source));
            }
            let committed = match merge_window(handles, epoch, workspace.as_mut(), payloads, staged)
                .and_then(|()| epoch.commit(handles))
            {
                Ok(committed) => committed,
                Err(commit_error) => {
                    record_rejection(RejectionCategory::OperationalFailure);
                    epoch.abandon(handles);
                    return Err(fatal_window_error(staged, commit_error));
                }
            };
            let (invalidated, disposition) = if disposition == WindowApplyDisposition::Permanent {
                invalidate_permanent_failure(handles, block_hash)
            } else {
                (Box::default(), disposition)
            };
            let category = if disposition == WindowApplyDisposition::Permanent {
                RejectionCategory::ConsensusInvalid
            } else {
                RejectionCategory::OperationalFailure
            };
            record_rejection(category);
            return Err(WindowApplyError {
                applied: staged,
                committed,
                source: Box::new(source),
                disposition,
                invalidated,
            });
        }
        staged += 1;
    }
    let merged = merge_window(handles, epoch, workspace.as_mut(), payloads, staged);
    drop(window_prevouts);
    drop(workspace);
    let closed = merged.and_then(|()| {
        if epoch.must_close(handles) {
            epoch.commit(handles)
        } else {
            Ok(Vec::new())
        }
    });
    closed.map_err(|source| {
        epoch.abandon(handles);
        fatal_window_error(staged, source)
    })
}

fn merge_window(
    handles: &Chainstate,
    epoch: &mut EpochState,
    workspace: Option<&mut super::workspace::WindowWorkspace>,
    payloads: &[&BlockImage],
    staged: usize,
) -> core::result::Result<(), ApplyError> {
    let Some(newest) = staged.checked_sub(1).and_then(|last| payloads.get(last)) else {
        return Ok(());
    };
    match workspace {
        Some(workspace) => {
            workspace
                .stage_prefix(&handles.coins, staged)
                .map_err(ApplyError::UtxoCommit)?;
        }
        None if payloads[..staged]
            .iter()
            .all(|payload| payload.block_hash().0 == handles.network.genesis_block_hash()) => {}
        None => {
            return Err(ApplyError::WindowWorkspaceIncomplete { staged, covered: 0 });
        }
    }
    epoch.newest = Some((*newest).clone());
    Ok(())
}

fn fatal_window_error(applied: usize, source: ApplyError) -> WindowApplyError {
    WindowApplyError {
        applied,
        committed: Vec::new(),
        source: Box::new(source),
        disposition: WindowApplyDisposition::Fatal,
        invalidated: Box::default(),
    }
}

fn invalidate_permanent_failure(
    handles: &Chainstate,
    hash: Hash256,
) -> (Box<[Hash256]>, WindowApplyDisposition) {
    #[cfg(not(test))]
    let result = crate::reorg::invalidate_and_republish(handles, hash);
    #[cfg(test)]
    let result = if invalidation_fault::armed() {
        Err(crate::reorg::InvalidationError::NoValidTip)
    } else {
        crate::reorg::invalidate_and_republish(handles, hash)
    };
    match result {
        Ok(outcome) => (
            outcome.invalid.into_boxed_slice(),
            WindowApplyDisposition::Permanent,
        ),
        Err(crate::reorg::InvalidationError::UnknownBlock(_)) => {
            (Box::default(), WindowApplyDisposition::Permanent)
        }
        Err(invalidation) => {
            tracing::error!(
                %invalidation,
                "window subtree invalidation failed; requiring recovery"
            );
            let tree = handles.block_tree.read();
            handles.chain_tip.store(tree.tip());
            handles.reevaluate_assume_valid_with(&tree);
            drop(tree);
            (Box::default(), WindowApplyDisposition::Fatal)
        }
    }
}

pub fn classify_apply_error(error: &ApplyError) -> WindowApplyDisposition {
    use WindowApplyDisposition::{Fatal, Operational, Permanent};
    match error {
        ApplyError::UtxoCommit(_)
        | ApplyError::DurableHeadCommit(_)
        | ApplyError::DurableHeadLineage { .. }
        | ApplyError::DurableHeadGapUnrecoverable { .. }
        | ApplyError::BlockBodyPersistence(_)
        | ApplyError::UndoPersistence(_)
        | ApplyError::WindowWorkspaceIncomplete { .. }
        | ApplyError::EpochPrefixMismatch
        | ApplyError::CoinStoreRead(_)
        | ApplyError::RecoveryCoinStats(_)
        | ApplyError::RecoveryPublication(_) => Fatal,
        ApplyError::ProofOfWork { .. }
        | ApplyError::BlockValueOverflow
        | ApplyError::BlockOutputsExceedInputs => Permanent,
        ApplyError::Chain(error) => classify_chain_error(error),
        ApplyError::Consensus(error) => classify_consensus_error(error),
        ApplyError::Shutdown
        | ApplyError::ConcurrentChainChange
        | ApplyError::ChainChangeGenerationOverflow
        | ApplyError::PrevHashMismatch { .. }
        | ApplyError::HeightOverflow(_)
        | ApplyError::VoutOverflow { .. }
        | ApplyError::TxidCountMismatch { .. }
        | ApplyError::UndoPrevoutMissing { .. }
        | ApplyError::UndoLoad(_)
        | ApplyError::DisconnectNotTip { .. }
        | ApplyError::DisconnectBodyMismatch { .. }
        | ApplyError::DisconnectOffDurableHead { .. }
        | ApplyError::CoinStatsRewind(_)
        | ApplyError::StagedBudgetExhausted => Operational,
    }
}

fn classify_chain_error(error: &crate::chain::ChainError) -> WindowApplyDisposition {
    use WindowApplyDisposition::{Operational, Permanent};
    match error {
        crate::chain::ChainError::BadVersion { .. }
        | crate::chain::ChainError::TimewarpAttack { .. }
        | crate::chain::ChainError::TimestampTooEarly { .. }
        | crate::chain::ChainError::NbitsMismatch { .. } => Permanent,
        crate::chain::ChainError::NodeIdOverflow { .. }
        | crate::chain::ChainError::UnknownNode { .. }
        | crate::chain::ChainError::DuplicateHeader { .. }
        | crate::chain::ChainError::KnownInvalidHeader { .. }
        | crate::chain::ChainError::MissingParent { .. }
        | crate::chain::ChainError::InvalidParent { .. }
        | crate::chain::ChainError::NonContinuousHeader { .. }
        | crate::chain::ChainError::ZeroTarget { .. }
        | crate::chain::ChainError::TargetExceedsLimit { .. }
        | crate::chain::ChainError::TargetBitsOverflow { .. }
        | crate::chain::ChainError::InvalidPow { .. }
        | crate::chain::ChainError::ChainworkOverflow { .. }
        | crate::chain::ChainError::HeightOverflow { .. }
        | crate::chain::ChainError::NoCommonAncestor { .. }
        | crate::chain::ChainError::TimestampTooFarAhead { .. } => Operational,
    }
}

fn classify_consensus_error(
    error: &bitcoin_rs_consensus::ConsensusError,
) -> WindowApplyDisposition {
    use WindowApplyDisposition::{BodyMutated, Operational, Permanent};
    use bitcoin_rs_consensus::ConsensusError;
    match error {
        ConsensusError::MerkleRoot
        | ConsensusError::MerkleMutation
        | ConsensusError::SixtyFourByteMutation
        | ConsensusError::WitnessNonceSize
        | ConsensusError::WitnessCommitment
        | ConsensusError::UnexpectedWitness => BodyMutated,
        ConsensusError::Encoding(_)
        | ConsensusError::PrevoutMatrixSize { .. }
        | ConsensusError::PrevoutCount { .. }
        | ConsensusError::PrevoutMismatch { .. }
        | ConsensusError::UnsupportedEngine { .. }
        | ConsensusError::Kernel(_) => Operational,
        ConsensusError::EmptyInputs
        | ConsensusError::EmptyOutputs
        | ConsensusError::CoinbaseScriptSigSize { .. }
        | ConsensusError::NullPrevout { .. }
        | ConsensusError::DuplicateInput { .. }
        | ConsensusError::MissingPrevout { .. }
        | ConsensusError::OutputValueOverflow
        | ConsensusError::InputsLessThanOutputs { .. }
        | ConsensusError::Script { .. }
        | ConsensusError::SigopsLimit { .. }
        | ConsensusError::EmptyBlock
        | ConsensusError::MissingCoinbase
        | ConsensusError::ExtraCoinbase { .. }
        | ConsensusError::CoinbaseAmount { .. }
        | ConsensusError::BlockValueOverflow
        | ConsensusError::BlockWeight { .. }
        | ConsensusError::BlockBaseSize { .. }
        | ConsensusError::SignetSolution
        | ConsensusError::Bip { .. } => Permanent,
    }
}

fn window_contexts(
    handles: &Chainstate,
    applied: &crate::chain::TipSnapshot,
    payloads: &[&BlockImage],
) -> Vec<BlockValidationContext> {
    let tree = handles.block_tree.read();
    let mut contexts = Vec::with_capacity(payloads.len());
    let mut parent_id = applied.tip_id;
    let mut parent_hash = applied.hash;
    for (index, &payload) in payloads.iter().enumerate() {
        let header = payload.header();
        let hash = payload.block_hash().0;
        if header.prev_blockhash.0 != parent_hash {
            break;
        }
        let Some(height) = u32::try_from(index)
            .ok()
            .and_then(|offset| applied.height.checked_add(offset))
            .and_then(|height| height.checked_add(1))
        else {
            break;
        };
        let softfork =
            crate::chain::softfork_state(&tree, handles.network, Some(parent_id), height);
        let locktime_rule =
            bitcoin_rs_consensus::LocktimeRule::from_csv_active(softfork.csv_active);
        let cutoff = bitcoin_rs_consensus::locktime_cutoff(
            locktime_rule,
            tree.median_time_past_at(parent_id).unwrap_or(0),
            header.time,
        );
        let Some(node_id) = tree.lookup(hash) else {
            break;
        };
        contexts.push(BlockValidationContext {
            hash,
            parent: parent_hash,
            height,
            flags: bitcoin_rs_consensus::verify_flags(
                handles.network,
                handles.rule_profile,
                height,
                hash,
                softfork,
            ),
            locktime_cutoff: cutoff,
        });
        parent_id = node_id;
        parent_hash = hash;
    }
    contexts
}

fn prepare_window<'a>(
    handles: &Chainstate,
    payloads: &[&'a BlockImage],
    contexts: &[BlockValidationContext],
) -> core::result::Result<
    Option<(Vec<PreparedApply<'a>>, super::workspace::WindowWorkspace)>,
    ApplyError,
> {
    #[cfg(test)]
    if prepare_fault::armed() {
        return Ok(None);
    }
    let parse_started = quanta::Instant::now();
    let parsed: Vec<core::result::Result<_, ApplyError>> = payloads
        .par_iter()
        .copied()
        .map(|payload| {
            parse_block_for_apply(payload, handles.validation_engine).map(|(source, facts)| {
                let facts = facts.with_witness_merkle_root();
                let legacy_sigop_cost =
                    bitcoin_rs_consensus::verify_block::block_image_legacy_sigop_cost(payload);
                (source, facts, legacy_sigop_cost)
            })
        })
        .collect();
    metrics::histogram!("node.window.parse_seconds").record(parse_started.elapsed().as_secs_f64());

    let prepare_started = quanta::Instant::now();
    let mut workspace =
        super::workspace::WindowWorkspace::new(bitcoin_rs_consensus::MAX_SCRIPT_SIZE);
    let scan_required: Vec<bool> = {
        let tree = handles.block_tree.read();
        contexts
            .iter()
            .map(|context| {
                crate::chain::bip30_duplicate_scan_required(
                    &tree,
                    handles.network,
                    context.height,
                    tree.lookup(context.parent),
                )
            })
            .collect()
    };
    let mut window_txids: Vec<Txid> = parsed
        .iter()
        .zip(&scan_required)
        .filter(|(_, required)| **required)
        .filter_map(|(parsed, _)| parsed.as_ref().ok())
        .flat_map(|(_, facts, _)| facts.txids().iter().copied())
        .collect();
    window_txids.sort_unstable();
    window_txids.dedup();
    workspace
        .resolve_engine_presence(handles.coins.as_ref(), &window_txids)
        .map_err(ApplyError::CoinStoreRead)?;
    #[cfg(all(test, feature = "prevout-prefetch"))]
    {
        let started = quanta::Instant::now();
        prefetch_coins(handles, &payloads[..contexts.len()], &window_txids);
        measure_prevout_time(started);
    }
    let mut prepared = Vec::with_capacity(payloads.len());
    for (index, (((&payload, parsed), context), scan_required)) in payloads
        .iter()
        .zip(parsed)
        .zip(contexts)
        .zip(scan_required)
        .enumerate()
    {
        let Ok((script_source, facts, legacy_sigop_cost)) = parsed else {
            return Ok(None);
        };
        let tx_plan = plan_block_transactions(payload, facts.txids());
        let view = bitcoin_rs_consensus::BlockView::from_image(payload, facts);
        let mut duplicates_visible = false;
        for txid in view.txids() {
            let present = workspace.has_live_outputs(*txid)
                || (scan_required
                    && match workspace.resolved_engine_presence(*txid) {
                        Some(present) => present,
                        None => handles
                            .coins
                            .get(&bitcoin_rs_storage::CoinKey(txid.0.to_le_bytes()))
                            .map_err(ApplyError::CoinStoreRead)?
                            .is_some(),
                    });
            if present {
                duplicates_visible = true;
                break;
            }
        }
        let bip30_duplicate_visible = scan_required.then_some(duplicates_visible);
        if index > 0
            && duplicates_visible
            && !bitcoin_rs_consensus::bip30::is_bip30_exception(context.height, context.hash)
        {
            break;
        }
        let mut external = Vec::new();
        for tx in (0..payload.tx_count()).map(|index| payload.tx(index)) {
            if tx.is_coinbase() {
                continue;
            }
            for input_index in 0..tx.input_count() {
                let previous_output = tx.input_outpoint(input_index);
                let is_same_block_spent = tx_plan
                    .same_block_spent
                    .as_ref()
                    .is_some_and(|set| set.contains(&previous_output));
                if !is_same_block_spent {
                    external.push(previous_output);
                }
            }
        }
        let map_read_error = |source| match source {
            super::workspace::WindowReadError::Storage(source) => ApplyError::CoinStoreRead(source),
            super::workspace::WindowReadError::Record(source) => ApplyError::UtxoCommit(source),
        };
        if bitcoin_rs_consensus::bip30::is_bip30_exception(context.height, context.hash) {
            workspace
                .resolve_overwritten_records(handles.coins.as_ref(), view.txids())
                .map_err(map_read_error)?;
        }
        #[cfg(all(test, feature = "prevout-prefetch"))]
        let started = quanta::Instant::now();
        workspace
            .resolve_external_batch(handles.coins.as_ref(), &external)
            .map_err(map_read_error)?;
        #[cfg(all(test, feature = "prevout-prefetch"))]
        measure_prevout_time(started);
        let resolved = Arc::new(ResolvedUtxoView::resolve_charged(
            &workspace,
            payload,
            &tx_plan,
            handles.prevout_charge.clone(),
        )?);
        if workspace
            .advance(
                payload,
                view.txids(),
                context.height,
                if scan_required {
                    super::workspace::Bip30Scan::Required
                } else {
                    super::workspace::Bip30Scan::Skipped
                },
                tx_plan.same_block_spent_set(),
            )
            .is_err()
        {
            return Ok(None);
        }
        prepared.push(PreparedApply {
            script_source,
            legacy_sigop_cost: Some(legacy_sigop_cost),
            view,
            tx_plan,
            resolved,
            bip30_duplicate_visible,
        });
    }
    metrics::histogram!("node.window.prepare_seconds")
        .record(prepare_started.elapsed().as_secs_f64());
    Ok(Some((prepared, workspace)))
}

#[cfg(all(test, feature = "prevout-prefetch"))]
fn measure_prevout_time(started: quanta::Instant) {
    metrics::counter!("node.window.external_prevout_nanoseconds")
        .increment(u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX));
}

#[cfg(all(test, feature = "prevout-prefetch"))]
fn prefetch_coins(handles: &Chainstate, payloads: &[&BlockImage], window_txids: &[Txid]) {
    use bitcoin_rs_storage::CoinKey;

    const MAX_KEYS: usize = 4096;
    const COPY_BYTES: usize = 1024 * 1024;
    const MAX_IN_FLIGHT_KEYS: usize = 128;
    const ADMISSION_HEADROOM_BYTES: usize = 8 * 1024 * 1024;
    const ADMISSION_BYTES: usize = COPY_BYTES
        + MAX_KEYS * size_of::<CoinKey>()
        + MAX_IN_FLIGHT_KEYS * 256
        + ADMISSION_HEADROOM_BYTES;

    let lanes = handles.prevout_prefetch_lanes.min(4);
    if payloads.len() < 2 || lanes == 0 || handles.coins.cache().budget_bytes() == 0 {
        return;
    }
    let admission_bytes = u64::try_from(ADMISSION_BYTES).unwrap_or(u64::MAX);
    if handles
        .prevout_charge
        .as_ref()
        .is_some_and(|charge| charge.available() < admission_bytes.saturating_mul(2))
    {
        return;
    }
    let mut scratch = WindowPrevouts::new(handles.prevout_charge.clone());
    if !scratch.admit(admission_bytes) {
        return;
    }
    let mut keys = Vec::with_capacity(MAX_KEYS);
    let per_block = MAX_KEYS / payloads.len();
    for payload in payloads.iter().take(MAX_KEYS) {
        let mut remaining = per_block;
        for index in 1..payload.tx_count() {
            let tx = payload.tx(index);
            let examined = remaining.min(tx.input_count());
            for input in 0..examined {
                let txid = tx.input_outpoint(input).txid;
                if window_txids.binary_search(&txid).is_err() {
                    keys.push(CoinKey(txid.0.to_le_bytes()));
                }
            }
            remaining -= examined;
            if remaining == 0 {
                break;
            }
        }
    }
    keys.sort_unstable();
    keys.dedup();
    if !keys.is_empty() {
        let groups = lanes.min(keys.len());
        let group_len = keys.len().div_ceil(groups);
        keys.par_chunks(group_len).for_each(|group| {
            for batch in group.chunks(MAX_IN_FLIGHT_KEYS / groups) {
                handles.coins.prefetch_bounded(batch, COPY_BYTES / groups);
            }
        });
    }
}

fn window_commitments_match(payloads: &[&BlockImage], prepared: &mut [PreparedApply<'_>]) -> bool {
    for (&payload, unit) in payloads.iter().zip(prepared.iter_mut()) {
        if !unit.view.merkle_root_matches(payload.header().merkle_root) {
            return false;
        }
        if unit.view.facts().has_witness() {
            let commitment_matches = match unit.view.facts().witness_merkle_root() {
                Some(root) => bitcoin_rs_consensus::block_image_witness_commitment_matches_root(
                    payload, &root,
                ),
                None => {
                    let wtxids = unit.view.witness_ids();
                    bitcoin_rs_consensus::block_image_witness_commitment_matches(payload, wtxids)
                }
            };
            if !commitment_matches {
                return false;
            }
        }
    }
    true
}

type WindowScriptProof<'h> = (
    Option<bitcoin_rs_consensus::WindowCacheTakes<'h>>,
    Vec<usize>,
    Vec<bool>,
    WindowPrevouts,
);

fn prove_window_scripts<'a, 'h>(
    handles: &'h Chainstate,
    payloads: &[&'a BlockImage],
    prepared: &mut [PreparedApply<'a>],
    contexts: &[BlockValidationContext],
) -> Option<WindowScriptProof<'h>> {
    let prevouts = WindowPrevouts::new(handles.prevout_charge.clone());
    let mut takes = handles
        .script_cache
        .as_deref()
        .map(bitcoin_rs_consensus::WindowCacheTakes::new);
    let mut take_starts = Vec::with_capacity(prepared.len());
    let mut skipped = vec![false; prepared.len()];
    let checks_started = quanta::Instant::now();
    let prepared_len = prepared.len();
    let mut take_decisions: Vec<Option<bitcoin_rs_consensus::WindowCacheDecisions>> =
        Vec::with_capacity(prepared_len);
    for (index, ((_, unit), context)) in payloads
        .iter()
        .zip(prepared.iter_mut())
        .zip(contexts)
        .enumerate()
    {
        if let Some(takes) = takes.as_ref() {
            take_starts.push(takes.checkpoint());
        }
        if handles.scripts_verified_upstream(BlockProvenance::Network, context.height, context.hash)
        {
            skipped[index] = true;
            take_decisions.push(None);
            continue;
        }
        take_decisions.push(
            takes
                .as_mut()
                .map(|takes| takes.decide(unit.view.order_wtxids(), context.flags)),
        );
    }
    let outcomes: Vec<Option<Result<bitcoin_rs_consensus::verify_tx::BlockScriptChecks<'_>, ()>>> =
        payloads
            .par_iter()
            .zip(prepared.par_iter_mut())
            .zip(contexts.par_iter())
            .zip(take_decisions.par_iter())
            .enumerate()
            .map(|(index, (((payload, unit), context), decisions))| {
                if skipped[index] {
                    return None;
                }
                let resolved = match resolve_block_prevouts(
                    Arc::clone(&unit.resolved),
                    payload,
                    &unit.tx_plan,
                    context.height,
                    unit.view.txids(),
                    Some(&prevouts),
                ) {
                    Ok(resolved) => resolved,
                    Err(_) => return Some(Err(())),
                };
                unit.view.set_resolved(resolved);
                let prepared_checks = match decisions {
                    Some(decisions) => {
                        bitcoin_rs_consensus::verify_tx::prepare_block_script_checks_decided(
                            &mut unit.view,
                            context.height,
                            context.locktime_cutoff,
                            context.flags,
                            &unit.script_source,
                            decisions,
                        )
                    }
                    None => bitcoin_rs_consensus::verify_tx::prepare_block_script_checks(
                        &mut unit.view,
                        context.height,
                        context.locktime_cutoff,
                        context.flags,
                        &unit.script_source,
                        None,
                    ),
                };
                match prepared_checks {
                    Ok(checks) => Some(Ok(checks)),
                    Err(_) => Some(Err(())),
                }
            })
            .collect();
    let mut units = Vec::with_capacity(prepared_len);
    for outcome in outcomes {
        let Some(result) = outcome else {
            continue;
        };
        match result {
            Ok(checks) => units.push(checks),
            Err(()) => {
                if let Some(takes) = takes.take() {
                    takes.rollback();
                }
                for unit in prepared.iter_mut() {
                    unit.view.set_resolved(Vec::new());
                }
                return None;
            }
        }
    }
    let checks_us = checks_started.elapsed().as_micros();
    let verify_started = quanta::Instant::now();
    let verdict = bitcoin_rs_consensus::verify_tx::verify_prepared_units(&units);
    let verify_us = verify_started.elapsed();
    metrics::histogram!("node.window.verify_seconds").record(verify_us.as_secs_f64());
    tracing::debug!(
        checks_us,
        verify_us = verify_us.as_micros(),
        units = units.len(),
        "prove_window: profile"
    );
    if verdict.is_err() {
        if let Some(takes) = takes.take() {
            takes.rollback();
        }
        for unit in prepared.iter_mut() {
            unit.view.set_resolved(Vec::new());
        }
        return None;
    }
    if !units.is_empty() {
        metrics::counter!("node.window.verify_success_total").increment(1);
    }
    Some((takes, take_starts, skipped, prevouts))
}

fn prove_window<'a, 'h>(
    handles: &'h Chainstate,
    epoch: &EpochState,
    payloads: &[&'a BlockImage],
) -> core::result::Result<ProvenWindow<'a, 'h>, ApplyError> {
    if payloads.is_empty() {
        return Ok(ProvenWindow::default());
    }
    let Some(applied) = epoch
        .tip()
        .cloned()
        .map(Arc::new)
        .or_else(|| handles.applied_tip.load_full())
    else {
        return Ok(ProvenWindow::default());
    };

    let context_started = quanta::Instant::now();
    let contexts = window_contexts(handles, &applied, payloads);
    if contexts.is_empty() {
        return Ok(ProvenWindow::default());
    }
    metrics::histogram!("node.window.context_seconds")
        .record(context_started.elapsed().as_secs_f64());

    let Some((mut prepared, workspace)) = prepare_window(handles, payloads, &contexts)? else {
        return Ok(ProvenWindow::default());
    };
    let (proven, takes, take_starts, prevouts) =
        if window_commitments_match(payloads, &mut prepared) {
            match prove_window_scripts(handles, payloads, &mut prepared, &contexts) {
                Some((takes, take_starts, skipped, prevouts)) => {
                    let proven = prepared
                        .into_iter()
                        .zip(contexts)
                        .zip(skipped)
                        .map(|((prepared, context), skipped)| {
                            if skipped {
                                ProvenApply::AssumeValidSkipped(prepared)
                            } else {
                                ProvenApply::Proven(BlockValidationProof { prepared, context })
                            }
                        })
                        .collect();
                    (proven, takes, take_starts, Some(prevouts))
                }
                None => (
                    prepared.into_iter().map(ProvenApply::Unproven).collect(),
                    None,
                    Vec::new(),
                    None,
                ),
            }
        } else {
            (
                prepared.into_iter().map(ProvenApply::Unproven).collect(),
                None,
                Vec::new(),
                None,
            )
        };
    Ok(ProvenWindow {
        proven,
        takes,
        take_starts,
        workspace: Some(workspace),
        prevouts,
    })
}

#[cfg(test)]
mod cache_tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use crate::chain::NodeStatus;
    use crate::chain::regtest_fixture::{
        coinbase, mined_block_with_prev_hash, mined_regtest_child_at as mined_child,
    };
    use bitcoin_rs_consensus::primitives::{
        Amount, BlockHash, BlockImage, Hash256, LockTime, Network, OutPoint, Sequence, Tx, TxIn,
        TxOut, Witness,
    };
    use bitcoin_rs_consensus::script::VerifyFlags;
    use bitcoin_rs_consensus::verify_block::RuleProfile;
    use bitcoin_rs_consensus::{ScriptExecutionCache, UtxoView, ValidationEngine};
    use bitcoin_rs_storage::utxo::UtxoSet;

    use crate::Chainstate;
    use crate::test_fixtures::{TestError, TestResult, handles, seed_genesis};

    struct PrevoutMap<'a>(&'a [(OutPoint, TxOut)]);

    impl UtxoView for PrevoutMap<'_> {
        fn lookup(&self, outpoint: &OutPoint) -> Option<TxOut> {
            self.0
                .iter()
                .find(|(candidate, _)| candidate == outpoint)
                .map(|(_, txout)| txout.clone())
        }
    }
    fn matured_funding(handles: &Chainstate) -> TestResult<(Tx, Tx, BlockHash)> {
        let network = Network::Regtest;
        let mut parent = network.genesis_block().block_hash();
        let mut funded: Option<Tx> = None;
        let mut funded_next: Option<Tx> = None;
        for height in 1..=101 {
            let block = mined_child(parent, height)?;
            handles.apply_block(&BlockImage::from_local(block.clone()))?;
            if height == 1 {
                funded = Some(block.txs[0].clone());
            }
            if height == 2 {
                funded_next = Some(block.txs[0].clone());
            }
            parent = block.block_hash();
        }
        Ok((
            funded.ok_or(TestError::Missing("height-1 coinbase missing"))?,
            funded_next.ok_or(TestError::Missing("height-2 coinbase missing"))?,
            parent,
        ))
    }

    fn spend_tx(funded: &Tx, script_sig: Vec<u8>) -> Tx {
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(funded.txid(), 0),
                script_sig: script_sig.into(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(funded.outputs[0].value.to_sat() - 1_000),
                script_pubkey: vec![0x51].into(),
            }],
        }
    }

    #[test]
    fn window_contexts_carry_p2mr_only_under_the_bip360_profile() -> TestResult {
        let network = Network::Regtest;
        let Ok(experiment) = RuleProfile::bip360_p2mr(network) else {
            return Err(TestError::Missing(
                "regtest must accept the P2MR experiment",
            ));
        };
        let window_flags = |profile: RuleProfile| -> TestResult<VerifyFlags> {
            let mut handles: Chainstate = handles(network, Arc::new(UtxoSet::new()));
            handles.rule_profile = profile;
            let applied = seed_genesis(&handles)?;
            let block = mined_child(network.genesis_block().block_hash(), 1)?;
            handles
                .block_tree
                .write()
                .insert_header(block.header, NodeStatus::HeaderValid)
                .map_err(TestError::Chain)?;
            let payload = BlockImage::from_local(block);
            let contexts = super::window_contexts(&handles, &applied, &[&payload]);
            assert_eq!(contexts.len(), 1, "the window must build one context");
            Ok(contexts[0].flags)
        };
        let bitcoin = window_flags(RuleProfile::BITCOIN)?;
        let enforced = window_flags(experiment)?;
        assert!(bitcoin.contains(VerifyFlags::WITNESS));
        assert!(!bitcoin.contains(VerifyFlags::P2MR));
        assert_eq!(
            enforced,
            bitcoin
                .union(VerifyFlags::P2MR)
                .union(VerifyFlags::P2MR_PQSIG)
        );
        Ok(())
    }

    #[test]
    fn window_commit_consumes_verified_script_cache_entry() -> TestResult {
        let network = Network::Regtest;
        let mut handles: Chainstate = handles(network, Arc::new(UtxoSet::new()));
        seed_genesis(&handles)?;

        let (funded, _, parent) = matured_funding(&handles)?;

        let cache = Arc::new(ScriptExecutionCache::new());
        handles.script_cache = Some(Arc::clone(&cache));

        let prevout = OutPoint::new(funded.txid(), 0);
        let good = spend_tx(&funded, vec![0x51]);
        let wtxid = good.wtxid();
        let block = mined_block_with_prev_hash(parent, 102, vec![coinbase(102), good])?;
        handles
            .block_tree
            .write()
            .insert_header(block.header, NodeStatus::HeaderValid)
            .map_err(TestError::Chain)?;

        let block_hash = Hash256::from(block.block_hash());
        let applied = handles
            .applied_tip
            .load_full()
            .ok_or(TestError::Missing("window test needs an applied tip"))?;
        let next_height = applied.height + 1;
        let softfork = {
            let tree = handles.block_tree.read();
            crate::chain::softfork_state(&tree, network, Some(applied.tip_id), next_height)
        };
        let flags = bitcoin_rs_consensus::verify_block::verify_flags(
            network,
            handles.rule_profile,
            next_height,
            block_hash,
            softfork,
        );
        let prevouts = [(prevout, funded.outputs[0].clone())];
        bitcoin_rs_consensus::verify_tx::verify_transaction(
            &block.txs[1],
            &PrevoutMap(&prevouts),
            next_height,
            0,
            flags,
            ValidationEngine::Native,
            None,
        )?;
        cache.insert(wtxid, flags);

        let payload = BlockImage::from_local(block);
        let outcomes = handles.apply_window(&[&payload])?;
        assert_eq!(outcomes.len(), 1, "window must commit its one block");
        assert_eq!(outcomes[0].tip.height, next_height);
        assert_eq!(outcomes[0].hash, block_hash);
        assert!(
            !cache.take(wtxid, flags),
            "the window take must have consumed the entry exactly once"
        );
        Ok(())
    }

    #[test]
    fn a_failed_window_restores_the_script_cache_entries_it_took() -> TestResult {
        let network = Network::Regtest;
        let mut handles: Chainstate = handles(network, Arc::new(UtxoSet::new()));
        seed_genesis(&handles)?;

        let (funded, funded_next, parent) = matured_funding(&handles)?;

        let cache = Arc::new(ScriptExecutionCache::new());
        handles.script_cache = Some(Arc::clone(&cache));

        let good = spend_tx(&funded, vec![0x51]);
        let bad = spend_tx(&funded_next, vec![0x00]);
        let good_wtxid = good.wtxid();

        let first = mined_block_with_prev_hash(parent, 102, vec![coinbase(102), good])?;
        let second = mined_block_with_prev_hash(first.block_hash(), 103, vec![coinbase(103), bad])?;
        for block in [&first, &second] {
            handles
                .block_tree
                .write()
                .insert_header(block.header, NodeStatus::HeaderValid)
                .map_err(TestError::Chain)?;
        }

        let applied = handles
            .applied_tip
            .load_full()
            .ok_or(TestError::Missing("window test needs an applied tip"))?;
        let softfork = {
            let tree = handles.block_tree.read();
            crate::chain::softfork_state(&tree, network, Some(applied.tip_id), 102)
        };
        let flags = bitcoin_rs_consensus::verify_block::verify_flags(
            network,
            handles.rule_profile,
            102,
            Hash256::from(first.block_hash()),
            softfork,
        );
        let prevouts = [(OutPoint::new(funded.txid(), 0), funded.outputs[0].clone())];
        bitcoin_rs_consensus::verify_tx::verify_transaction(
            &first.txs[1],
            &PrevoutMap(&prevouts),
            102,
            0,
            flags,
            ValidationEngine::Native,
            None,
        )?;
        cache.insert(good_wtxid, flags);

        let first_payload = BlockImage::from_local(first);
        let second_payload = BlockImage::from_local(second);
        let payloads = [&first_payload, &second_payload];
        let proven = super::prove_window(&handles, &super::EpochState::default(), &payloads)
            .expect("coin reads succeed")
            .proven;
        assert!(
            proven
                .iter()
                .all(|apply| matches!(apply, crate::ProvenApply::Unproven(_))),
            "bad script at 103 must fail the pre-proof"
        );
        assert!(
            cache.take(good_wtxid, flags),
            "failed pre-proof must restore taken entries"
        );

        cache.insert(good_wtxid, flags);
        let err = handles
            .apply_window(&payloads)
            .err()
            .ok_or(TestError::Missing(
                "the invalid second block must fail the window apply",
            ))?;
        assert_eq!(err.applied, 1, "one block committed before the failure");
        assert_eq!(err.committed.len(), 1);
        assert_eq!(err.committed[0].tip.height, 102);
        assert_eq!(
            err.committed[0].hash,
            Hash256::from(first_payload.block_hash())
        );
        assert!(
            matches!(
                *err.source,
                crate::ApplyError::Consensus(bitcoin_rs_consensus::ConsensusError::Script { .. })
            ),
            "failure must be the second block's script verdict"
        );
        let tip = handles
            .applied_tip
            .load_full()
            .ok_or(TestError::Missing("window test needs an applied tip"))?;
        assert_eq!(tip.height, 102, "the valid prefix stays committed");
        assert!(
            !cache.take(good_wtxid, flags),
            "fallback commit consumed the restored entry"
        );
        Ok(())
    }
    #[test]
    fn a_window_refused_after_proof_restores_only_uncommitted_takes() -> TestResult {
        let network = Network::Regtest;
        let mut handles: Chainstate = handles(network, Arc::new(UtxoSet::new()));
        seed_genesis(&handles)?;

        let (funded, funded_next, parent) = matured_funding(&handles)?;

        let cache = Arc::new(ScriptExecutionCache::new());
        handles.script_cache = Some(Arc::clone(&cache));

        let first_spend = spend_tx(&funded, vec![0x51]);
        let second_spend = spend_tx(&funded_next, vec![0x51]);
        let first_wtxid = first_spend.wtxid();
        let second_wtxid = second_spend.wtxid();

        let first = mined_block_with_prev_hash(parent, 102, vec![coinbase(102), first_spend])?;
        let mut rich_coinbase = coinbase(103);
        rich_coinbase.outputs[0].value =
            Amount::from_sat(rich_coinbase.outputs[0].value.to_sat() + 1_000_000);
        let second =
            mined_block_with_prev_hash(first.block_hash(), 103, vec![rich_coinbase, second_spend])
                .map_err(TestError::RegtestFixture)?;
        for block in [&first, &second] {
            handles
                .block_tree
                .write()
                .insert_header(block.header, NodeStatus::HeaderValid)
                .map_err(TestError::Chain)?;
        }

        let first_hash = Hash256::from(first.block_hash());
        let second_hash = Hash256::from(second.block_hash());
        let (flags_first, flags_second) = {
            let applied = handles
                .applied_tip
                .load_full()
                .ok_or(TestError::Missing("window test needs an applied tip"))?;
            let tree = handles.block_tree.read();
            let softfork_first =
                crate::chain::softfork_state(&tree, network, Some(applied.tip_id), 102);
            let flags_first = bitcoin_rs_consensus::verify_block::verify_flags(
                network,
                handles.rule_profile,
                102,
                first_hash,
                softfork_first,
            );
            let first_id = tree
                .lookup(first_hash)
                .ok_or(TestError::Missing("first header must be in the tree"))?;
            let softfork_second = crate::chain::softfork_state(&tree, network, Some(first_id), 103);
            let flags_second = bitcoin_rs_consensus::verify_block::verify_flags(
                network,
                handles.rule_profile,
                103,
                second_hash,
                softfork_second,
            );
            (flags_first, flags_second)
        };
        let first_prevouts = [(OutPoint::new(funded.txid(), 0), funded.outputs[0].clone())];
        bitcoin_rs_consensus::verify_tx::verify_transaction(
            &first.txs[1],
            &PrevoutMap(&first_prevouts),
            102,
            0,
            flags_first,
            ValidationEngine::Native,
            None,
        )
        .map_err(TestError::Consensus)?;
        cache.insert(first_wtxid, flags_first);
        let second_prevouts = [(
            OutPoint::new(funded_next.txid(), 0),
            funded_next.outputs[0].clone(),
        )];
        bitcoin_rs_consensus::verify_tx::verify_transaction(
            &second.txs[1],
            &PrevoutMap(&second_prevouts),
            103,
            0,
            flags_second,
            ValidationEngine::Native,
            None,
        )
        .map_err(TestError::Consensus)?;
        cache.insert(second_wtxid, flags_second);

        let first_payload = BlockImage::from_local(first);
        let second_payload = BlockImage::from_local(second);
        let payloads = [&first_payload, &second_payload];
        let err = handles
            .apply_window(&payloads)
            .err()
            .ok_or(TestError::Missing(
                "the inflated coinbase must fail the window apply",
            ))?;
        assert_eq!(err.applied, 1, "one block committed before the failure");
        assert_eq!(err.committed.len(), 1);
        assert_eq!(err.committed[0].tip.height, 102);
        assert_eq!(err.committed[0].hash, first_hash);
        assert!(
            matches!(
                *err.source,
                crate::ApplyError::Consensus(
                    bitcoin_rs_consensus::ConsensusError::CoinbaseAmount { .. }
                )
            ),
            "failure must be the second block's coinbase amount"
        );
        assert!(
            !cache.take(first_wtxid, flags_first),
            "committed prefix stays consumed"
        );
        assert!(
            cache.take(second_wtxid, flags_second),
            "refused block restores the takes it never committed"
        );
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod prepare_fault {
    use std::cell::Cell;

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
    }

    pub(crate) fn armed() -> bool {
        ARMED.with(Cell::get)
    }

    pub(crate) struct Armed(());

    impl Drop for Armed {
        fn drop(&mut self) {
            ARMED.with(|armed| armed.set(false));
        }
    }

    pub(crate) fn arm() -> Armed {
        ARMED.with(|armed| armed.set(true));
        Armed(())
    }
}

#[cfg(test)]
mod invalidation_fault {
    use std::cell::Cell;

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn armed() -> bool {
        ARMED.with(|slot| slot.replace(false))
    }

    pub(super) struct Armed(());

    impl Drop for Armed {
        fn drop(&mut self) {
            ARMED.with(|armed| armed.set(false));
        }
    }

    pub(super) fn arm() -> Armed {
        ARMED.with(|armed| armed.set(true));
        Armed(())
    }
}

#[cfg(test)]
mod workspace_guard_tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use crate::chain::NodeStatus;
    use crate::chain::regtest_fixture::mined_regtest_child_at;
    use crate::quarantine::RejectionCategory;
    use bitcoin_rs_consensus::primitives::Block;
    use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Network};
    use bitcoin_rs_storage::ColumnFamily;
    use bitcoin_rs_storage::commit::AcceptedPrefix;
    use bitcoin_rs_storage::durable_head::DurableHead;
    use bitcoin_rs_storage::utxo::UtxoSet;
    use bitcoin_rs_storage::utxo::contract::UndoRecord;

    use super::{EpochState, PendingBlockCommit};
    use crate::test_fixtures::{handles, seed_genesis};
    use crate::{ApplyError, Chainstate, ConnectOutcome, WindowApplyDisposition};

    fn commit_genesis_head(chain: &Chainstate) {
        let genesis = Network::Regtest.genesis_block();
        chain
            .commit_authority
            .commit_prefix(AcceptedPrefix {
                expected_head: None,
                next_head: DurableHead {
                    commit_id: 1,
                    height: 0,
                    tip: Hash256::from(genesis.block_hash()),
                    chain_tx_count: 1,
                    body_extent: None,
                    undo_extent: None,
                },
                undo_rows: Vec::new(),
                body_rows: Vec::new(),
                attestation: None,
            })
            .expect("genesis head");
    }

    fn node_status(chain: &Chainstate, hash: Hash256) -> Option<NodeStatus> {
        let tree = chain.block_tree.read();
        tree.lookup(hash)
            .and_then(|id| tree.node(id).ok())
            .map(|node| node.status)
    }

    fn durable_tuple(chain: &Chainstate) -> (u64, u32, Hash256) {
        let head = chain
            .durable_head
            .load()
            .expect("head read")
            .expect("head present");
        (head.commit_id, head.height, head.tip)
    }

    fn rejection_summary(
        chain: &Chainstate,
    ) -> Vec<(Hash256, Option<u32>, Option<Hash256>, RejectionCategory)> {
        chain
            .consensus_quarantine_reader()
            .rejections()
            .into_iter()
            .map(|entry| (entry.hash, entry.height, entry.parent, entry.category))
            .collect()
    }

    fn overspent_child(parent: bitcoin_rs_consensus::primitives::BlockHash, height: u32) -> Block {
        let mut block = mined_regtest_child_at(parent, height).expect("mine child");
        block.txs[0].outputs[0].value =
            bitcoin_rs_consensus::primitives::Amount::from_sat(500_000_000_000);
        block.header.merkle_root =
            crate::chain::regtest_fixture::merkle_root(&block.txs).expect("merkle root");
        crate::chain::regtest_fixture::mine_block_to_declared_target(&mut block)
            .expect("remine overspent child");
        block
    }

    struct PermanentFailureSetup {
        chain: Chainstate,
        second: Block,
        invalid: Block,
        trailing: Block,
        prior_head: (u64, u32, Hash256),
    }

    fn permanent_failure_setup() -> PermanentFailureSetup {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        seed_genesis(&chain).expect("genesis tip");
        commit_genesis_head(&chain);
        let genesis_hash = Network::Regtest.genesis_block().block_hash();
        let first = mined_regtest_child_at(genesis_hash, 1).expect("mine first");
        let second = mined_regtest_child_at(first.block_hash(), 2).expect("mine second");
        for block in [&first, &second] {
            let payload = BlockImage::from_local(block.clone());
            chain
                .apply_window(&[&payload])
                .expect("valid prefix commits");
        }
        let prior_head = durable_tuple(&chain);
        let invalid = overspent_child(second.block_hash(), 3);
        let trailing = mined_regtest_child_at(invalid.block_hash(), 4).expect("mine trailing");
        chain
            .admit_headers(&[invalid.header, trailing.header])
            .expect("admit invalid subtree");
        PermanentFailureSetup {
            chain,
            second,
            invalid,
            trailing,
            prior_head,
        }
    }

    // BUD-07
    #[test]
    fn epoch_byte_limit_counts_retained_undo_capacity() {
        let mut chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let tip = seed_genesis(&chain).expect("genesis tip");
        let mut raw = Vec::with_capacity(128);
        raw.extend_from_slice(&[0x51, 0x87]);
        let capacity = raw.capacity();
        chain.epoch_limits.max_bytes = capacity + 1;
        chain.epoch_limits.max_age = std::time::Duration::MAX;
        let mut epoch = EpochState::new(&chain);
        epoch.stage(PendingBlockCommit {
            outcome: ConnectOutcome {
                commit_id: 0,
                height: tip.height,
                hash: tip.hash,
                tip,
                txids: Vec::new(),
                block_bytes: bytes::Bytes::new(),
                raw_txs: None,
                committed_facts: None,
            },
            payload_digest: None,
            undo_record: UndoRecord::new(raw),
            prev_hash: Hash256::from_le_bytes(&[0; 32]),
            attestation: None,
        });
        assert!(!epoch.must_close(&chain));
        chain.epoch_limits.max_bytes = capacity;
        assert!(epoch.must_close(&chain));
    }

    // BUD-06, BUD-07, RCV-02
    #[test]
    fn epoch_byte_limit_counts_only_the_newest_image() -> crate::test_fixtures::TestResult {
        let mut chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        chain.block_body_store = Some(Arc::new(crate::test_support::MemoryBodies::default()));
        chain.epoch_limits.max_age = std::time::Duration::MAX;
        let genesis = Network::Regtest.genesis_block();
        let first = mined_regtest_child_at(genesis.block_hash(), 1)?;
        let second = mined_regtest_child_at(first.block_hash(), 2)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        let first = BlockImage::from_local(first);
        let second = BlockImage::from_local(second);
        let mut epoch = EpochState::new(&chain);
        for image in [&first, &second] {
            assert!(epoch.connect(&chain, &[image])?.is_empty());
        }
        let dirty = chain.coins.dirty_bytes();
        assert!(dirty > 0);
        let undo: usize = epoch
            .pending
            .iter()
            .map(|pending| pending.undo_record.retained_heap_bytes())
            .sum();
        let retained = dirty + undo + second.bytes().len() + second.retained_heap_bytes();
        chain.epoch_limits.max_bytes = retained + 1;
        assert!(!epoch.must_close(&chain));
        chain.epoch_limits.max_bytes = retained;
        assert!(epoch.must_close(&chain));
        assert_eq!(epoch.connect(&chain, &[])?.len(), 2);
        assert!(epoch.is_empty());
        assert_eq!(chain.coins.dirty_bytes(), 0);
        assert!(!epoch.must_close(&chain));
        Ok(())
    }

    // CMT-02, CMT-03, SYNC-05, WIN-03
    #[test]
    fn cold_genesis_window_commits_child_with_its_coin() {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let genesis = Network::Regtest.genesis_block();
        let child = mined_regtest_child_at(genesis.block_hash(), 1).expect("mine child");
        let child_hash = child.block_hash().0;
        let child_key = bitcoin_rs_storage::CoinKey(child.txs[0].txid().0.to_le_bytes());
        let payloads = [
            BlockImage::from_local(genesis),
            BlockImage::from_local(child),
        ];

        let outcomes = chain
            .apply_window(&[&payloads[0], &payloads[1]])
            .expect("cold genesis window");

        assert_eq!(outcomes.len(), 2);
        assert_eq!(outcomes[0].height, 0);
        assert_eq!(outcomes[0].hash, Network::Regtest.genesis_block_hash());
        assert_eq!(outcomes[1].height, 1);
        assert_eq!(outcomes[1].hash, child_hash);
        assert_eq!(
            outcomes[0].commit_id, outcomes[1].commit_id,
            "one window commits as one epoch batch"
        );
        let head = chain.durable_head.load().expect("head read").expect("head");
        assert_eq!(head.height, 1);
        assert_eq!(head.tip, child_hash);
        assert_eq!(head.commit_id, outcomes[1].commit_id);
        let applied = chain.applied_tip.load_full().expect("applied tip");
        assert_eq!(applied.height, 1);
        assert_eq!(applied.hash, child_hash);
        assert!(chain.coins.get(&child_key).expect("child coin").is_some());
        assert!(
            chain
                .commit_authority
                .store()
                .get(ColumnFamily::Coins, child_key.as_bytes())
                .expect("durable child coin")
                .is_some()
        );
    }

    // WIN-08, SYNC-04, CMT-03
    #[test]
    fn cold_genesis_window_reports_bootstrap_once_when_child_is_invalid() {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let genesis = Network::Regtest.genesis_block();
        let genesis_hash = genesis.block_hash().0;
        let mut child = mined_regtest_child_at(genesis.block_hash(), 1).expect("mine child");
        child.txs[0].outputs[0].value =
            bitcoin_rs_consensus::primitives::Amount::from_sat(500_000_000_000);
        child.header.merkle_root =
            crate::chain::regtest_fixture::merkle_root(&child.txs).expect("merkle root");
        crate::chain::regtest_fixture::mine_block_to_declared_target(&mut child)
            .expect("remine invalid child");
        let child_key = bitcoin_rs_storage::CoinKey(child.txs[0].txid().0.to_le_bytes());
        let payloads = [
            BlockImage::from_local(genesis),
            BlockImage::from_local(child),
        ];

        let error = chain
            .apply_window(&[&payloads[0], &payloads[1]])
            .expect_err("invalid child");

        assert_eq!(error.disposition, WindowApplyDisposition::Permanent);
        assert_eq!(error.applied, 1);
        assert_eq!(error.committed.len(), 1);
        assert_eq!(error.committed[0].height, 0);
        assert_eq!(error.committed[0].hash, genesis_hash);
        let head = chain.durable_head.load().expect("head read").expect("head");
        assert_eq!(head.height, 0);
        assert_eq!(head.tip, genesis_hash);
        assert_eq!(head.commit_id, error.committed[0].commit_id);
        let applied = chain.applied_tip.load_full().expect("applied tip");
        assert_eq!(applied.height, 0);
        assert_eq!(applied.hash, genesis_hash);
        assert!(chain.coins.get(&child_key).expect("child coin").is_none());
    }

    // ARCH-09
    #[test]
    fn failed_subtree_invalidation_records_operational_failure_not_consensus_verdict() {
        let setup = permanent_failure_setup();
        let invalid_hash = Hash256::from(setup.invalid.block_hash());
        let trailing_hash = Hash256::from(setup.trailing.block_hash());
        let second_hash = Hash256::from(setup.second.block_hash());
        let payload = BlockImage::from_local(setup.invalid.clone());
        let error = {
            let _fault = super::invalidation_fault::arm();
            setup
                .chain
                .apply_window(&[&payload])
                .expect_err("overspent block must fail")
        };
        assert_eq!(error.disposition, WindowApplyDisposition::Fatal);
        assert!(
            error.invalidated.is_empty(),
            "failed invalidation invalidates nothing"
        );
        assert_eq!(error.applied, 0);
        assert_eq!(
            rejection_summary(&setup.chain),
            vec![(
                invalid_hash,
                Some(3),
                Some(second_hash),
                RejectionCategory::OperationalFailure,
            )],
            "a failed invalidation is an operational failure, not a consensus verdict",
        );
        assert_ne!(
            node_status(&setup.chain, invalid_hash),
            Some(NodeStatus::Invalid)
        );
        assert_ne!(
            node_status(&setup.chain, trailing_hash),
            Some(NodeStatus::Invalid)
        );
        assert_eq!(durable_tuple(&setup.chain), setup.prior_head);
    }

    // ARCH-09
    #[test]
    fn successful_subtree_invalidation_records_the_original_block_once() {
        let setup = permanent_failure_setup();
        let invalid_hash = Hash256::from(setup.invalid.block_hash());
        let trailing_hash = Hash256::from(setup.trailing.block_hash());
        let second_hash = Hash256::from(setup.second.block_hash());
        let payload = BlockImage::from_local(setup.invalid.clone());
        let error = setup
            .chain
            .apply_window(&[&payload])
            .expect_err("overspent block must fail");
        assert_eq!(error.disposition, WindowApplyDisposition::Permanent);
        assert!(error.invalidated.contains(&invalid_hash));
        assert!(error.invalidated.contains(&trailing_hash));
        assert_eq!(
            rejection_summary(&setup.chain),
            vec![(
                invalid_hash,
                Some(3),
                Some(second_hash),
                RejectionCategory::ConsensusInvalid,
            )],
            "only the failing block is recorded, exactly once",
        );
        assert_eq!(
            node_status(&setup.chain, invalid_hash),
            Some(NodeStatus::Invalid)
        );
        assert_eq!(
            node_status(&setup.chain, trailing_hash),
            Some(NodeStatus::Invalid)
        );
        assert_eq!(durable_tuple(&setup.chain), setup.prior_head);
    }

    // CMT-02
    #[test]
    fn window_without_a_workspace_refuses_a_coin_less_commit() {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        seed_genesis(&chain).expect("genesis tip");
        let genesis = Network::Regtest.genesis_block();
        commit_genesis_head(&chain);

        let b1 = mined_regtest_child_at(genesis.block_hash(), 1).expect("mine block 1");
        let b2 = mined_regtest_child_at(b1.block_hash(), 2).expect("mine block 2");
        let headers = [b1.header, b2.header];
        chain.admit_headers(&headers).expect("headers");
        let payloads = [BlockImage::from_local(b1), BlockImage::from_local(b2)];
        let payload_refs: Vec<&BlockImage> = payloads.iter().collect();

        let error = {
            let _fault = super::prepare_fault::arm();
            match chain.apply_window(&payload_refs) {
                Ok(outcomes) => panic!(
                    "a window with no coin workspace committed head at height {}",
                    outcomes.last().map_or(0, |outcome| outcome.height)
                ),
                Err(error) => error,
            }
        };
        assert!(
            matches!(
                error.source.as_ref(),
                ApplyError::WindowWorkspaceIncomplete { .. }
            ),
            "expected the missing-workspace refusal, got: {error}"
        );
        assert_eq!(error.disposition, WindowApplyDisposition::Fatal);

        let head = chain
            .durable_head
            .load()
            .expect("head read")
            .expect("head row");
        assert_eq!(head.height, 0, "the refused prefix must not commit");
        let mut rows = chain
            .commit_authority
            .store()
            .iter_prefix(ColumnFamily::Coins, &[])
            .expect("coins scan");
        assert!(
            rows.next().is_none(),
            "no coin row of the refused prefix may reach the engine"
        );
    }
}

#[cfg(test)]
mod bip30_presence_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bitcoin_rs_consensus::primitives::{
        Amount, BlockHash, BlockImage, CompactTarget, Hash256, Header, Network, OutPoint, Tx, TxOut,
    };
    use bitcoin_rs_consensus::script::VerifyFlags;
    use bitcoin_rs_storage::memory_kv::MemoryKvStore;
    use bitcoin_rs_storage::utxo::UtxoSet;
    use bitcoin_rs_storage::utxo::record::{OwnedUtxoOut, UtxoRecord};
    use bitcoin_rs_storage::utxo::stats::scan_coin_stats;
    use bitcoin_rs_storage::{
        BoundedReadError, BufferedWriteBatch, CoinKey, ColumnFamily, KvIter, KvSnapshot, KvStore,
        PersistFault, PrefixScan, PrefixScanLimit, StorageError, WriteCondition,
    };
    use parking_lot::Mutex;

    use crate::chain::NodeStatus;
    use crate::chain::regtest_fixture::{coinbase, mined_block_with_prev_hash};
    use crate::test_fixtures::{TestError, TestResult, handles_with_store};
    use crate::workspace::{Bip30Scan, WindowWorkspace};
    use crate::{BlockValidationContext, Chainstate};
    use bitcoin_rs_consensus::primitives::{Block, Txid};
    use bitcoin_rs_storage::utxo::contract::UtxoAdd;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct CountingStore {
        inner: MemoryKvStore,
        coin_get_keys: Mutex<Vec<Vec<u8>>>,
        coin_multi_get_keys: AtomicUsize,
    }

    impl CountingStore {
        fn coin_reads(&self) -> usize {
            self.coin_get_keys.lock().len() + self.coin_multi_get_keys.load(Ordering::SeqCst)
        }
    }

    impl KvStore for CountingStore {
        fn get(&self, cf: ColumnFamily, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            if cf == ColumnFamily::Coins {
                self.coin_get_keys.lock().push(key.to_vec());
            }
            self.inner.get(cf, key)
        }

        fn get_bounded(
            &self,
            cf: ColumnFamily,
            key: &[u8],
            max_bytes: usize,
        ) -> Result<Option<Vec<u8>>, BoundedReadError> {
            if cf == ColumnFamily::Coins {
                self.coin_get_keys.lock().push(key.to_vec());
            }
            self.inner.get_bounded(cf, key, max_bytes)
        }

        fn iter_prefix<'a>(
            &'a self,
            cf: ColumnFamily,
            prefix: &[u8],
        ) -> Result<KvIter<'a>, StorageError> {
            self.inner.iter_prefix(cf, prefix)
        }

        fn scan_prefix_from_bounded(
            &self,
            cf: ColumnFamily,
            prefix: &[u8],
            start: &[u8],
            limit: PrefixScanLimit,
        ) -> Result<PrefixScan, StorageError> {
            self.inner
                .scan_prefix_from_bounded(cf, prefix, start, limit)
        }

        fn new_batch(&self) -> BufferedWriteBatch {
            self.inner.new_batch()
        }

        fn write(&self, batch: BufferedWriteBatch) -> Result<(), StorageError> {
            self.inner.write(batch)
        }

        fn write_durable_if(
            &self,
            conditions: &[WriteCondition<'_>],
            batch: BufferedWriteBatch,
        ) -> Result<bool, StorageError> {
            self.inner.write_durable_if(conditions, batch)
        }

        fn flush(&self) -> Result<(), StorageError> {
            self.inner.flush()
        }

        fn snapshot(&self) -> Result<Box<dyn KvSnapshot + '_>, StorageError> {
            self.inner.snapshot()
        }

        fn multi_get(
            &self,
            cf: ColumnFamily,
            keys: &[&[u8]],
        ) -> Result<Vec<Option<bitcoin_rs_storage::Bytes>>, StorageError> {
            if cf == ColumnFamily::Coins {
                self.coin_multi_get_keys
                    .fetch_add(keys.len(), Ordering::SeqCst);
            }
            self.inner.multi_get(cf, keys)
        }

        fn ingest_sorted(
            &self,
            cf: ColumnFamily,
            rows: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
            scratch: &std::path::Path,
        ) -> Result<u64, StorageError> {
            self.inner.ingest_sorted(cf, rows, scratch)
        }

        fn delete_range(
            &self,
            cf: ColumnFamily,
            start: &[u8],
            end: &[u8],
        ) -> Result<(), StorageError> {
            self.inner.delete_range(cf, start, end)
        }

        fn checkpoint(&self, dir: &std::path::Path) -> Result<(), StorageError> {
            self.inner.checkpoint(dir)
        }

        fn engine_cache_bytes(&self) -> u64 {
            self.inner.engine_cache_bytes()
        }

        #[cfg(any(test, feature = "test-seam"))]
        fn arm_persist_fault(&self, fault: PersistFault) {
            self.inner.arm_persist_fault(fault);
        }
    }

    fn counted_chain(network: Network) -> (Chainstate, Arc<CountingStore>) {
        let store = Arc::new(CountingStore::default());
        let chain = handles_with_store(network, Arc::new(UtxoSet::new()), Arc::clone(&store));
        (chain, store)
    }

    fn seed_headers(
        chain: &Chainstate,
        network: Network,
        through: u32,
        known_activation: bool,
    ) -> TestResult<BlockHash> {
        let activation_height = network.bip34_activation_height();
        let activation_hash = network.bip34_activation_hash().filter(|_| known_activation);
        let mut tree = chain.block_tree.write();
        let mut prev_blockhash = BlockHash::default();
        for height in 0..=through {
            let header = Header {
                version: 1,
                prev_blockhash,
                merkle_root: Hash256::default(),
                time: height,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: height,
            };
            let id = match activation_hash {
                Some(hash) if height == activation_height => {
                    tree.insert_header_with_hash(header, hash, NodeStatus::HeaderValid)?
                        .id
                }
                _ => tree.insert_header(header, NodeStatus::HeaderValid)?,
            };
            prev_blockhash = BlockHash::from(tree.node(id)?.hash);
        }
        Ok(prev_blockhash)
    }

    fn window(
        chain: &Chainstate,
        parent: BlockHash,
        first_height: u32,
        blocks: Vec<Vec<Tx>>,
    ) -> TestResult<(Vec<BlockImage>, Vec<BlockValidationContext>)> {
        let mut prev = parent;
        let mut images = Vec::new();
        let mut contexts = Vec::new();
        for (height, txs) in (first_height..).zip(blocks) {
            let block = mined_block_with_prev_hash(prev, height, txs)?;
            chain
                .block_tree
                .write()
                .insert_header(block.header, NodeStatus::HeaderValid)?;
            contexts.push(BlockValidationContext {
                hash: block.block_hash().0,
                parent: prev.0,
                height,
                flags: VerifyFlags::NONE,
                locktime_cutoff: 0,
            });
            prev = block.block_hash();
            images.push(BlockImage::from_local(block));
        }
        Ok((images, contexts))
    }

    fn prepared_blocks(
        chain: &Chainstate,
        images: &[BlockImage],
        contexts: &[BlockValidationContext],
    ) -> TestResult<(usize, WindowWorkspace)> {
        let payloads: Vec<&BlockImage> = images.iter().collect();
        let (prepared, workspace) = super::prepare_window(chain, &payloads, contexts)?
            .ok_or(TestError::Missing("the window must prepare"))?;
        Ok((prepared.len(), workspace))
    }

    fn coinbase_blocks(first_height: u32, count: u32) -> Vec<Vec<Tx>> {
        (first_height..first_height + count)
            .map(|height| vec![coinbase(height)])
            .collect()
    }

    fn put_engine_coin(chain: &Chainstate, tx: &Tx) -> TestResult {
        let txid = tx.txid();
        let record = UtxoRecord::from_owned_outputs(
            txid.0,
            &[OwnedUtxoOut {
                vout: 0,
                value: 50_000,
                script_pubkey: vec![0x51],
                coinbase: true,
                height: 1,
            }],
        )?;
        chain.commit_authority.store().put(
            ColumnFamily::Coins,
            CoinKey(txid.0.to_le_bytes()).as_bytes(),
            record.bytes(),
        )?;
        Ok(())
    }

    // WIN-07
    #[test]
    fn windows_after_the_known_bip34_activation_read_no_engine_presence() -> TestResult {
        let network = Network::Testnet3;
        let (chain, store) = counted_chain(network);
        let parent = seed_headers(&chain, network, network.bip34_activation_height() + 1, true)?;
        let first = network.bip34_activation_height() + 2;

        let (images, contexts) = window(&chain, parent, first, coinbase_blocks(first, 3))?;
        assert_eq!(prepared_blocks(&chain, &images, &contexts)?.0, 3);
        assert_eq!(
            store.coin_reads(),
            0,
            "Core skips the BIP30 coin scan above a known BIP34 activation"
        );

        let tail = images
            .last()
            .ok_or(TestError::Missing("window tail"))?
            .block_hash();
        let next = first + 3;
        let repeated = coinbase(next);
        let (images, contexts) = window(
            &chain,
            tail,
            next,
            vec![vec![repeated.clone()], vec![repeated]],
        )?;
        assert_eq!(
            prepared_blocks(&chain, &images, &contexts)?.0,
            1,
            "a txid that is live inside the window still splits the window"
        );
        assert_eq!(store.coin_reads(), 0);
        Ok(())
    }

    // WIN-07
    #[test]
    fn windows_without_the_known_bip34_activation_ancestor_read_presence_once_per_txid()
    -> TestResult {
        let network = Network::Testnet3;
        let activation = network.bip34_activation_height();
        for (parent_height, known_activation, blocks) in [
            (100, true, 3),
            (activation - 1, true, 1),
            (activation + 1, false, 3),
        ] {
            let (chain, store) = counted_chain(network);
            let parent = seed_headers(&chain, network, parent_height, known_activation)?;
            let first = parent_height + 1;
            let (images, contexts) = window(&chain, parent, first, coinbase_blocks(first, blocks))?;
            assert_eq!(
                prepared_blocks(&chain, &images, &contexts)?.0,
                usize::try_from(blocks)?
            );
            assert_eq!(
                store.coin_reads(),
                usize::try_from(blocks)?,
                "Core scans every txid for BIP30 when the parent of the block at height \
                 {first} has no ancestor at the BIP34 height with the BIP34 hash"
            );
        }
        Ok(())
    }

    // WIN-07
    #[test]
    fn mainnet_bip30_exception_blocks_keep_their_duplicate_split() -> TestResult {
        let exceptions = [
            (
                91_842,
                "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec",
            ),
            (
                91_880,
                "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721",
            ),
        ];
        for (height, exception_hex) in exceptions {
            let exception_hash = Hash256::from_str_be(exception_hex)
                .map_err(|_| TestError::Missing("exception block hash"))?;
            for exempt in [true, false] {
                let expected_blocks = if exempt { 2 } else { 1 };

                let (chain, store) = counted_chain(Network::Mainnet);
                let parent = seed_headers(&chain, Network::Mainnet, 0, true)?;
                let repeated = coinbase(height - 1);
                let (images, mut contexts) = window(
                    &chain,
                    parent,
                    height - 1,
                    vec![vec![repeated.clone()], vec![repeated]],
                )?;
                if exempt {
                    contexts[1].hash = exception_hash;
                }
                assert_eq!(
                    prepared_blocks(&chain, &images, &contexts)?.0,
                    expected_blocks
                );
                assert_eq!(store.coin_reads(), 1);

                let (chain, store) = counted_chain(Network::Mainnet);
                let parent = seed_headers(&chain, Network::Mainnet, 0, true)?;
                let engine_tx = coinbase(height);
                put_engine_coin(&chain, &engine_tx)?;
                let (images, mut contexts) = window(
                    &chain,
                    parent,
                    height - 1,
                    vec![vec![coinbase(height - 1)], vec![engine_tx]],
                )?;
                if exempt {
                    contexts[1].hash = exception_hash;
                }
                assert_eq!(
                    prepared_blocks(&chain, &images, &contexts)?.0,
                    expected_blocks
                );
                assert_eq!(store.coin_reads(), 2);
            }
        }
        Ok(())
    }

    // RCV-22
    #[test]
    fn coin_stats_scan_rejects_malformed_engine_keys() -> TestResult {
        let record = UtxoRecord::from_owned_outputs(
            Hash256::from_le_bytes(&[0x42; 32]),
            &[OwnedUtxoOut::new(0, 50_000, vec![0x51], true, 1)],
        )?;
        for len in [31, 32, 33] {
            let (chain, _) = counted_chain(Network::Regtest);
            chain.commit_authority.store().put(
                ColumnFamily::Coins,
                &[0x42; 33][..len],
                record.bytes(),
            )?;
            let scan = chain
                .utxo_reader()
                .with_stable_view(|view| scan_coin_stats(view, 1, false));
            if len == 32 {
                assert_eq!(scan??.utxo_count, 1);
            } else {
                assert!(scan.is_err(), "accepted a {len}-byte coin key");
            }
        }
        Ok(())
    }

    // WIN-04, RCV-22
    #[test]
    fn a_fresh_spend_creation_commits_a_row_equal_to_a_full_scan() -> TestResult {
        let network = Network::Testnet3;
        let (chain, store) = counted_chain(network);
        chain.coins.track_coin_stats((*chain.coin_stats).clone());
        let funding = coinbase(1);
        put_engine_coin(&chain, &funding)?;
        let first = network.bip34_activation_height() + 2;
        let scan = |height| {
            chain
                .utxo_reader()
                .with_stable_view(|view| scan_coin_stats(view, height, true))
        };
        chain.coin_stats.reset(scan(first + 1)??);

        let mut created = coinbase(2);
        created.inputs[0].previous_output = OutPoint::new(funding.txid(), 0);
        created.outputs.push(created.outputs[0].clone());
        let mut spender = coinbase(3);
        spender.inputs[0].previous_output = OutPoint::new(created.txid(), 0);
        let mut prev = BlockHash::default();
        for (height, tx) in [(first, created.clone()), (first + 1, spender)] {
            let spent = vec![tx.inputs[0].previous_output];
            let txs = vec![coinbase(height), tx];
            let txids: Vec<Txid> = txs.iter().map(Tx::txid).collect();
            let block = mined_block_with_prev_hash(prev, height, txs)?;
            prev = block.block_hash();
            let mut workspace = WindowWorkspace::new(bitcoin_rs_consensus::MAX_SCRIPT_SIZE);
            workspace
                .resolve_external_batch(&chain.coins, &spent)
                .map_err(|_| TestError::Missing("prevout read"))?;
            workspace
                .advance(
                    &BlockImage::from_local(block),
                    &txids,
                    height,
                    Bip30Scan::Skipped,
                    &hashbrown::HashSet::new(),
                )
                .map_err(|_| TestError::Missing("window advance"))?;
            workspace.stage_prefix(&chain.coins, 1)?;
        }
        assert_eq!(
            store.coin_reads(),
            1,
            "only the funding prevout reaches the engine: no presence read above the known BIP34 activation"
        );

        let listener = chain.coin_stats.snapshot();
        let head = bitcoin_rs_storage::DurableHead {
            commit_id: 1,
            height: listener.height,
            tip: Hash256::from(prev),
            chain_tx_count: listener.tx_count,
            body_extent: None,
            undo_extent: None,
        };
        chain
            .commit_authority
            .commit_prefix(bitcoin_rs_storage::AcceptedPrefix {
                expected_head: None,
                next_head: head,
                undo_rows: Vec::new(),
                body_rows: Vec::new(),
                attestation: None,
            })
            .map_err(|_| TestError::Missing("epoch commit"))?;

        let key = CoinKey(created.txid().0.to_le_bytes());
        let row = chain
            .commit_authority
            .store()
            .get(ColumnFamily::Coins, key.as_bytes())?
            .ok_or(TestError::Missing("row of the partly spent transaction"))?;
        let record = UtxoRecord::from_encoded(&key, row.into_boxed_slice())?;
        assert_eq!(
            record.outputs().map(|out| out.vout).collect::<Vec<_>>(),
            vec![1]
        );
        let scanned = scan(listener.height)??;
        for stats in [
            chain.coin_stats.snapshot(),
            chain
                .coins
                .committed_stats(&head)?
                .ok_or(TestError::Missing("coin statistics row of the head"))?,
        ] {
            assert_eq!(
                (stats.utxo_count, stats.total_amount, stats.bogo_size),
                (scanned.utxo_count, scanned.total_amount, scanned.bogo_size)
            );
            assert_eq!(stats.muhash.finalize_hash(), scanned.muhash.finalize_hash());
        }
        Ok(())
    }

    // SYNC-05, WIN-03
    #[test]
    fn window_commit_feeds_coin_stats_without_reading_new_coin_keys() -> TestResult {
        use crate::test_fixtures::{
            Corpus, CorpusBlockPlan, CorpusSpend, CorpusSpendPlan, apply_headers,
            commit_genesis_head, seed_genesis,
        };

        let corpus = Corpus::build(&[
            CorpusBlockPlan {
                spends: vec![CorpusSpendPlan {
                    spend: CorpusSpend::MatureCoinbase { height: 1 },
                }],
            },
            CorpusBlockPlan {
                spends: vec![
                    CorpusSpendPlan {
                        spend: CorpusSpend::EarlierBlock { block: 0, tx: 0 },
                    },
                    CorpusSpendPlan {
                        spend: CorpusSpend::MatureCoinbase { height: 2 },
                    },
                ],
            },
            CorpusBlockPlan::default(),
        ])?;
        let (chain, store) = counted_chain(Network::Regtest);
        chain.coins.track_coin_stats((*chain.coin_stats).clone());
        seed_genesis(&chain)?;
        chain.coin_stats.finish_block(0, 1);
        commit_genesis_head(&chain)?;
        for block in &corpus.prefix {
            chain.apply_block(&BlockImage::from_local(block.clone()))?;
        }
        apply_headers(&chain, &corpus.blocks.iter().collect::<Vec<_>>())?;
        let created: Vec<CoinKey> = corpus
            .blocks
            .iter()
            .flat_map(|block| &block.txs)
            .map(|tx| CoinKey(tx.txid().0.to_le_bytes()))
            .collect();
        let images = corpus.payloads();
        store.coin_get_keys.lock().clear();
        let outcomes = chain.apply_window(&images.iter().collect::<Vec<_>>())?;
        assert_eq!(outcomes.len(), 3);
        assert_eq!(
            store
                .coin_get_keys
                .lock()
                .iter()
                .filter(|key| {
                    created
                        .iter()
                        .any(|coin| coin.as_bytes().as_slice() == key.as_slice())
                })
                .count(),
            0,
            "a coin created in the window has no prior engine row to read"
        );

        let head = chain
            .durable_head
            .load()?
            .ok_or(TestError::Missing("durable window head"))?;
        assert_eq!(
            (head.commit_id, head.height, head.tip),
            (outcomes[2].commit_id, outcomes[2].height, outcomes[2].hash)
        );
        let scanned = chain
            .utxo_reader()
            .with_stable_view(|view| scan_coin_stats(view, head.height, true))??;
        for stats in [
            chain.coin_stats.snapshot(),
            chain
                .coins
                .committed_stats(&head)?
                .ok_or(TestError::Missing("coin statistics row of the head"))?,
        ] {
            assert_eq!(stats.muhash.finalize_hash(), scanned.muhash.finalize_hash());
            assert_eq!(
                (stats.total_amount, stats.utxo_count, stats.bogo_size),
                (scanned.total_amount, scanned.utxo_count, scanned.bogo_size)
            );
        }
        Ok(())
    }

    fn mainnet_block(bytes: &[u8]) -> TestResult<Block> {
        bitcoin_rs_consensus::primitives::deserialize(bytes)
            .map_err(|_| TestError::Missing("mainnet block fixture"))
    }

    fn put_engine_coins(chain: &Chainstate, coins: &[UtxoAdd]) -> TestResult {
        let mut by_txid: BTreeMap<Txid, Vec<OwnedUtxoOut>> = BTreeMap::new();
        for coin in coins {
            by_txid
                .entry(coin.outpoint.txid)
                .or_default()
                .push(OwnedUtxoOut::new(
                    coin.outpoint.vout,
                    coin.txout.value.to_sat(),
                    coin.txout.script_pubkey.to_vec(),
                    coin.coinbase,
                    coin.height,
                ));
        }
        for (txid, outputs) in by_txid {
            let record = UtxoRecord::from_owned_outputs(txid.0, &outputs)?;
            chain.commit_authority.store().put(
                ColumnFamily::Coins,
                CoinKey(txid.0.to_le_bytes()).as_bytes(),
                record.bytes(),
            )?;
        }
        Ok(())
    }

    fn spent_prevouts(block: &Block) -> Vec<UtxoAdd> {
        block
            .txs
            .iter()
            .filter(|tx| !tx.is_coinbase())
            .flat_map(|tx| tx.inputs.iter())
            .zip(1_000_u64..)
            .map(|(input, value)| UtxoAdd {
                outpoint: input.previous_output,
                txout: TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: vec![0x51].into(),
                },
                coinbase: false,
                height: 1,
            })
            .collect()
    }

    fn coinbase_coins(block: &Block, height: u32) -> Vec<UtxoAdd> {
        let coinbase = &block.txs[0];
        let txid = coinbase.txid();
        (0_u32..)
            .zip(&coinbase.outputs)
            .map(|(vout, txout)| UtxoAdd {
                outpoint: OutPoint::new(txid, vout),
                txout: txout.clone(),
                coinbase: true,
                height,
            })
            .collect()
    }

    enum Duplicate {
        Engine,
        Dirty,
        SameWindow,
    }

    // WIN-07, RCV-22
    #[test]
    fn exception_blocks_drop_the_overwritten_coin_from_the_window_statistics() -> TestResult {
        let fixtures = [
            (
                91_812,
                &include_bytes!("../../../testdata/consensus/blocks/91812.bin")[..],
                91_842,
                &include_bytes!("../../../testdata/consensus/blocks/91842.bin")[..],
            ),
            (
                91_722,
                &include_bytes!("../../../testdata/consensus/blocks/91722.bin")[..],
                91_880,
                &include_bytes!("../../../testdata/consensus/blocks/91880.bin")[..],
            ),
        ];
        for (duplicate_height, duplicate_bytes, exception_height, exception_bytes) in fixtures {
            let duplicate = mainnet_block(duplicate_bytes)?;
            let exception = mainnet_block(exception_bytes)?;
            let overwritten_coins = coinbase_coins(&duplicate, duplicate_height);
            for duplicate_at in [Duplicate::Engine, Duplicate::Dirty, Duplicate::SameWindow] {
                let (chain, _) = counted_chain(Network::Mainnet);
                let mut window = vec![(exception_height, &exception)];
                let mut engine = spent_prevouts(&exception);
                match duplicate_at {
                    Duplicate::Engine => engine.extend(overwritten_coins.iter().cloned()),
                    Duplicate::Dirty => {
                        let outputs: Vec<OwnedUtxoOut> = overwritten_coins
                            .iter()
                            .map(|coin| {
                                OwnedUtxoOut::new(
                                    coin.outpoint.vout,
                                    coin.txout.value.to_sat(),
                                    coin.txout.script_pubkey.to_vec(),
                                    coin.coinbase,
                                    coin.height,
                                )
                            })
                            .collect();
                        let txid = duplicate.txs[0].txid();
                        let record = UtxoRecord::from_owned_outputs(txid.0, &outputs)?;
                        chain.coins.stage(
                            CoinKey(txid.0.to_le_bytes()),
                            Some(bitcoin_rs_storage::Bytes::copy_from_slice(record.bytes())),
                            bitcoin_rs_storage::PriorCoin::Absent,
                        );
                    }
                    Duplicate::SameWindow => {
                        window.insert(0, (duplicate_height, &duplicate));
                        engine.extend(spent_prevouts(&duplicate));
                    }
                }
                put_engine_coins(&chain, &engine)?;
                let images: Vec<BlockImage> = window
                    .iter()
                    .map(|(_, block)| BlockImage::from_local((*block).clone()))
                    .collect();
                let contexts: Vec<BlockValidationContext> = window
                    .iter()
                    .map(|&(height, block)| BlockValidationContext {
                        hash: block.block_hash().0,
                        parent: block.header.prev_blockhash.0,
                        height,
                        flags: VerifyFlags::NONE,
                        locktime_cutoff: 0,
                    })
                    .collect();
                let (prepared, mut workspace) = prepared_blocks(&chain, &images, &contexts)?;
                assert_eq!(prepared, window.len());
                let transitions = workspace.unflushed(window.len());
                let overwritten: Vec<OutPoint> = transitions
                    .last()
                    .ok_or(TestError::Missing("exception block transition"))?
                    .bip30_overwrites
                    .iter()
                    .map(|coin| coin.outpoint)
                    .collect();
                let expected: Vec<OutPoint> =
                    overwritten_coins.iter().map(|coin| coin.outpoint).collect();
                assert_eq!(overwritten, expected);

                let scan = || {
                    chain
                        .utxo_reader()
                        .with_stable_view(|view| scan_coin_stats(view, 0, true))
                };
                let before = scan()??;
                let delta = workspace.build_flush_delta(window.len())?;
                let folded = chain.coins.stats_change(&delta)?;
                let store = chain.commit_authority.store();
                let mut batch = store.new_batch();
                chain.coins.append_window(&mut batch, &delta)?;
                store.write_durable(batch)?;
                chain.coins.install_committed(&delta, None);
                chain.coins.discard_dirty();
                let (rolled, after) = (before.with_delta(&folded), scan()??);
                assert_eq!(rolled.muhash.finalize_hash(), after.muhash.finalize_hash());
                assert_eq!(
                    (rolled.total_amount, rolled.utxo_count, rolled.bogo_size),
                    (after.total_amount, after.utxo_count, after.bogo_size)
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod coin_stats_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bitcoin_rs_consensus::primitives::{
        Block, BlockImage, Hash256, LockTime, Network, OutPoint, Sequence, Tx, TxIn, Txid, Witness,
    };
    use bitcoin_rs_storage::commit::CommitFault;
    use bitcoin_rs_storage::memory_kv::MemoryKvStore;
    use bitcoin_rs_storage::utxo::stats::{
        CoinStats, CoinStatsListener, StatsDelta, scan_coin_stats,
    };
    use bitcoin_rs_storage::utxo::{UtxoReader, UtxoSet};
    use bitcoin_rs_storage::{
        AcceptedPrefix, CoinStore, CommitError, DurableHead, DurableReceipt, KvStore, PersistFault,
        StorageError,
    };
    use parking_lot::Mutex;
    use proptest::prelude::*;

    use crate::Chainstate;
    use crate::chain::regtest_fixture::{
        merkle_root, mine_block_to_declared_target, mined_regtest_child_at,
    };
    use crate::test_fixtures::{
        Corpus, CorpusBlockPlan, CorpusSpend, CorpusSpendPlan, TestError, TestResult,
        apply_headers, commit_genesis_head, handles_with_store, seed_genesis,
    };
    use crate::window_limits::EpochLimits;
    use std::time::Duration;

    fn scan_engine(store: &Arc<MemoryKvStore>, height: u32) -> TestResult<CoinStats> {
        let engine: Arc<dyn KvStore> = Arc::<MemoryKvStore>::clone(store);
        let coins = Arc::new(CoinStore::open(engine, 1 << 20));
        Ok(UtxoReader::with_coin_store(Arc::new(UtxoSet::new()), coins)
            .with_stable_view(|view| scan_coin_stats(view, height, true))??)
    }

    fn same_coins(left: &CoinStats, right: &CoinStats) -> bool {
        left.muhash.finalize_hash() == right.muhash.finalize_hash()
            && (left.total_amount, left.utxo_count, left.bogo_size)
                == (right.total_amount, right.utxo_count, right.bogo_size)
    }

    fn durable_head(chain: &Chainstate) -> TestResult<DurableHead> {
        chain
            .durable_head
            .load()?
            .ok_or(TestError::Missing("durable head"))
    }

    fn tracked_chain(store: &Arc<MemoryKvStore>) -> Chainstate {
        let chain = handles_with_store(
            Network::Regtest,
            Arc::new(UtxoSet::new()),
            Arc::clone(store),
        );
        chain.coins.track_coin_stats((*chain.coin_stats).clone());
        chain
    }

    fn reopened_stats(
        store: &Arc<MemoryKvStore>,
        chain: &Chainstate,
        head: &DurableHead,
    ) -> TestResult<CoinStats> {
        let reopened = tracked_chain(store);
        reopened.applied_tip.store(chain.applied_tip.load_full());
        crate::recovery::settle_restored_coin_stats(&reopened, None)
            .map_err(|_| TestError::Missing("coin statistics seed"))?;
        assert!(
            reopened.coins.committed_stats(head)?.is_some(),
            "the coin statistics row names the durable head"
        );
        Ok(reopened.coin_stats.snapshot())
    }

    fn funded_chain(store: &Arc<MemoryKvStore>, corpus: &Corpus) -> TestResult<Chainstate> {
        let chain = tracked_chain(store);
        seed_genesis(&chain)?;
        chain.coin_stats.finish_block(0, 1);
        commit_genesis_head(&chain)?;
        for block in &corpus.prefix {
            chain.apply_block(&BlockImage::from_local(block.clone()))?;
        }
        Ok(chain)
    }

    struct KillBeforeBatch;

    impl CommitFault for KillBeforeBatch {
        fn before_commit(&self, _prefix: &AcceptedPrefix) -> Result<(), CommitError> {
            Err(CommitError::Storage(StorageError::Backend(
                "process killed before the batch".to_owned(),
            )))
        }
    }

    // RCV-22, SYNC-05
    #[test]
    fn reopened_coin_stats_equal_a_full_scan_at_the_durable_head() -> TestResult {
        let corpus = Corpus::build(&[
            CorpusBlockPlan {
                spends: vec![CorpusSpendPlan {
                    spend: CorpusSpend::MatureCoinbase { height: 1 },
                }],
            },
            CorpusBlockPlan {
                spends: vec![CorpusSpendPlan {
                    spend: CorpusSpend::EarlierBlock { block: 0, tx: 0 },
                }],
            },
        ])?;
        for killed_before_batch in [true, false] {
            let store = Arc::new(MemoryKvStore::new());
            let chain = funded_chain(&store, &corpus)?;
            let prior = durable_head(&chain)?;
            let blocks: Vec<&Block> = corpus.blocks.iter().collect();
            apply_headers(&chain, &blocks)?;
            if killed_before_batch {
                chain.commit_authority.set_fault(Arc::new(KillBeforeBatch));
            }
            let images = corpus.payloads();
            let applied = chain.apply_window(&images.iter().collect::<Vec<_>>());
            assert_eq!(applied.is_err(), killed_before_batch);
            let head = durable_head(&chain)?;
            assert_eq!(
                head.height,
                prior.height + if killed_before_batch { 0 } else { 2 }
            );
            let scanned = scan_engine(&store, head.height)?;
            if killed_before_batch {
                assert!(
                    same_coins(&chain.coin_stats.snapshot(), &scanned),
                    "a batch that fails leaves the listener at the old head"
                );
            }
            let seeded = reopened_stats(&store, &chain, &head)?;
            assert!(same_coins(&seeded, &scanned));
            assert_eq!(
                (seeded.height, seeded.tx_count),
                (head.height, head.chain_tx_count)
            );
            if !killed_before_batch {
                let tip = corpus
                    .blocks
                    .last()
                    .ok_or(TestError::Missing("corpus tip"))?;
                chain
                    .disconnect_block(tip)
                    .map_err(|_| TestError::Missing("disconnect of the tip"))?;
                let head = durable_head(&chain)?;
                assert_eq!(head.height, prior.height + 1);
                let scanned = scan_engine(&store, head.height)?;
                assert!(
                    same_coins(&chain.coin_stats.snapshot(), &scanned),
                    "a disconnect moves the listener with its coin rows"
                );
                assert!(
                    same_coins(&reopened_stats(&store, &chain, &head)?, &scanned),
                    "the disconnect batch writes the coin statistics row of its head"
                );
            }
        }
        Ok(())
    }

    // RCV-22
    #[test]
    fn failed_disconnect_batch_leaves_the_listener_at_the_old_head() -> TestResult {
        let corpus = Corpus::build(&[
            CorpusBlockPlan {
                spends: vec![CorpusSpendPlan {
                    spend: CorpusSpend::MatureCoinbase { height: 1 },
                }],
            },
            CorpusBlockPlan {
                spends: vec![CorpusSpendPlan {
                    spend: CorpusSpend::EarlierBlock { block: 0, tx: 0 },
                }],
            },
        ])?;
        let store = Arc::new(MemoryKvStore::new());
        let chain = funded_chain(&store, &corpus)?;
        let blocks: Vec<&Block> = corpus.blocks.iter().collect();
        apply_headers(&chain, &blocks)?;
        let images = corpus.payloads();
        chain.apply_window(&images.iter().collect::<Vec<_>>())?;
        let before_stats = chain.coin_stats.snapshot();
        let before_tip = chain.applied_tip_snapshot().map(|tip| tip.hash);
        let before_head = durable_head(&chain)?;
        store.arm_persist_fault(PersistFault::FailApply);
        let tip = corpus
            .blocks
            .last()
            .ok_or(TestError::Missing("corpus tip"))?;
        assert!(
            matches!(
                chain.disconnect_block(tip),
                Err(crate::DisconnectError::Fatal { .. })
            ),
            "a faulted disconnect batch fails"
        );
        let after_stats = chain.coin_stats.snapshot();
        assert_eq!(
            (after_stats.height, after_stats.tx_count),
            (before_stats.height, before_stats.tx_count)
        );
        assert_eq!(
            after_stats.muhash.finalize_hash(),
            before_stats.muhash.finalize_hash()
        );
        assert_eq!(
            (
                after_stats.total_amount,
                after_stats.utxo_count,
                after_stats.bogo_size
            ),
            (
                before_stats.total_amount,
                before_stats.utxo_count,
                before_stats.bogo_size
            )
        );
        assert_eq!(chain.applied_tip_snapshot().map(|tip| tip.hash), before_tip);
        assert_eq!(durable_head(&chain)?.tip, before_head.tip);
        let fresh_store = Arc::new(MemoryKvStore::new());
        let fresh = funded_chain(&fresh_store, &corpus)?;
        apply_headers(&fresh, &blocks)?;
        fresh.apply_window(&images.iter().collect::<Vec<_>>())?;
        fresh
            .disconnect_block(tip)
            .map_err(|_| TestError::Missing("disconnect of the tip"))?;
        let head = durable_head(&fresh)?;
        let snap = fresh.coin_stats.snapshot();
        assert_eq!(
            (snap.height, snap.tx_count),
            (head.height, head.chain_tx_count)
        );
        let reopened = reopened_stats(&fresh_store, &fresh, &head)?;
        assert_eq!(
            (reopened.height, reopened.tx_count),
            (head.height, head.chain_tx_count)
        );
        Ok(())
    }

    // RCV-22
    #[test]
    fn a_row_that_names_an_older_commit_falls_back_to_a_full_scan() -> TestResult {
        let corpus = Corpus::build(&[CorpusBlockPlan {
            spends: vec![CorpusSpendPlan {
                spend: CorpusSpend::MatureCoinbase { height: 1 },
            }],
        }])?;
        let store = Arc::new(MemoryKvStore::new());
        let chain = funded_chain(&store, &corpus)?;
        let older_head = durable_head(&chain)?;
        let older_stats = chain.coin_stats.snapshot();
        apply_headers(&chain, &corpus.blocks.iter().collect::<Vec<_>>())?;
        let images = corpus.payloads();
        chain.apply_window(&images.iter().collect::<Vec<_>>())?;
        let head = durable_head(&chain)?;
        assert!(head.commit_id > older_head.commit_id);

        let engine: Arc<dyn KvStore> = Arc::<MemoryKvStore>::clone(&store);
        let older_binary = CoinStore::open(Arc::clone(&engine), 1 << 20);
        older_binary.track_coin_stats(CoinStatsListener::new(older_stats));
        let mut batch = engine.new_batch();
        older_binary.append_stats(&mut batch, &StatsDelta::default(), &older_head);
        engine.write(batch)?;

        let reopened = tracked_chain(&store);
        reopened.applied_tip.store(chain.applied_tip.load_full());
        assert!(reopened.coins.committed_stats(&head)?.is_none());
        crate::recovery::settle_restored_coin_stats(&reopened, None)
            .map_err(|_| TestError::Missing("coin statistics seed"))?;
        assert!(
            same_coins(
                &reopened.coin_stats.snapshot(),
                &scan_engine(&store, head.height)?
            ),
            "a row of an older commit is rejected and recovery scans the coins"
        );
        Ok(())
    }

    struct RowAtEveryCommit {
        store: Arc<MemoryKvStore>,
        commits: AtomicUsize,
        mismatches: Mutex<Vec<String>>,
    }

    impl RowAtEveryCommit {
        fn check(&self, head: &DurableHead) -> TestResult<bool> {
            let engine: Arc<dyn KvStore> = Arc::<MemoryKvStore>::clone(&self.store);
            let row = CoinStore::open(engine, 1 << 20)
                .committed_stats(head)?
                .ok_or(TestError::Missing("coin statistics row of the head"))?;
            Ok(same_coins(&row, &scan_engine(&self.store, head.height)?))
        }
    }

    impl CommitFault for RowAtEveryCommit {
        fn after_commit(&self, prefix: &AcceptedPrefix, _receipt: &DurableReceipt) {
            self.commits.fetch_add(1, Ordering::SeqCst);
            let checked = self.check(&prefix.next_head);
            if !matches!(checked, Ok(true)) {
                self.mismatches.lock().push(format!(
                    "commit {}: {checked:?}",
                    prefix.next_head.commit_id
                ));
            }
        }
    }

    fn plans(picks: &[Vec<(u8, u8)>]) -> TestResult<Vec<CorpusBlockPlan>> {
        let mut plans = Vec::with_capacity(picks.len());
        let mut earlier: Vec<(usize, usize)> = Vec::new();
        let mut next_coinbase = 1_u32;
        for (block, block_picks) in picks.iter().enumerate() {
            let mature_through = u32::try_from(block)? + 1;
            let mut unspent: Vec<usize> = Vec::new();
            let mut spends = Vec::new();
            for &(kind, index) in block_picks {
                let index = usize::from(index);
                let spend = match kind {
                    0 if next_coinbase <= mature_through => {
                        next_coinbase += 1;
                        CorpusSpend::MatureCoinbase {
                            height: next_coinbase - 1,
                        }
                    }
                    1 if !earlier.is_empty() => {
                        let (block, tx) = earlier.swap_remove(index % earlier.len());
                        CorpusSpend::EarlierBlock { block, tx }
                    }
                    2 if !unspent.is_empty() => CorpusSpend::SameBlock {
                        tx: unspent.swap_remove(index % unspent.len()),
                    },
                    _ => continue,
                };
                unspent.push(spends.len());
                spends.push(CorpusSpendPlan { spend });
            }
            earlier.extend(unspent.into_iter().map(|tx| (block, tx)));
            plans.push(CorpusBlockPlan { spends });
        }
        Ok(plans)
    }

    fn missing_input_child(parent: &Block, height: u32) -> TestResult<Block> {
        let mut block = mined_regtest_child_at(parent.block_hash(), height)?;
        block.txs.push(Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid(Hash256::from_le_bytes(&[0xee; 32])), 0),
                script_sig: vec![0x51].into(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: block.txs[0].outputs.clone(),
            lock_time: LockTime::ZERO,
        });
        block.header.merkle_root =
            merkle_root(&block.txs).ok_or(TestError::Missing("merkle root"))?;
        mine_block_to_declared_target(&mut block)?;
        Ok(block)
    }

    fn run_windows(
        picks: &[Vec<(u8, u8)>],
        epoch_bytes: usize,
        window_lens: &[usize],
        missing_input_tail: bool,
    ) -> TestResult {
        let corpus = Corpus::build(&plans(picks)?)?;
        let mut blocks = corpus.blocks.clone();
        if missing_input_tail {
            let last = blocks.last().ok_or(TestError::Missing("corpus tail"))?;
            let height =
                crate::test_fixtures::CORPUS_MATURITY_BLOCKS + u32::try_from(blocks.len())? + 1;
            blocks.push(missing_input_child(last, height)?);
        }
        let store = Arc::new(MemoryKvStore::new());
        let mut chain = funded_chain(&store, &corpus)?;
        chain.epoch_limits = EpochLimits {
            max_bytes: epoch_bytes,
            max_age: Duration::MAX,
        };
        let rows = Arc::new(RowAtEveryCommit {
            store: Arc::clone(&store),
            commits: AtomicUsize::new(0),
            mismatches: Mutex::new(Vec::new()),
        });
        chain
            .commit_authority
            .set_fault(Arc::<RowAtEveryCommit>::clone(&rows));
        apply_headers(&chain, &blocks.iter().collect::<Vec<_>>())?;
        let images: Vec<BlockImage> = blocks
            .iter()
            .map(|block| BlockImage::from_local(block.clone()))
            .collect();
        let check_committed = || -> TestResult {
            let head = durable_head(&chain)?;
            let scanned = scan_engine(&store, head.height)?;
            assert!(
                same_coins(&chain.coin_stats.snapshot(), &scanned),
                "the listener equals a full scan at height {}",
                head.height
            );
            assert!(same_coins(
                &reopened_stats(&store, &chain, &head)?,
                &scanned
            ));
            Ok(())
        };
        let mut transition = chain.begin_transition()?;
        let mut epoch = transition.open_epoch();
        let mut start = 0;
        for len in window_lens
            .iter()
            .copied()
            .chain(std::iter::once(images.len()))
        {
            let end = (start + len).min(images.len());
            if end == start {
                continue;
            }
            let applied = epoch.connect_window(&images[start..end].iter().collect::<Vec<_>>());
            assert_eq!(applied.is_err(), missing_input_tail && end == images.len());
            check_committed()?;
            start = end;
        }
        epoch.close()?;
        drop(transition);
        check_committed()?;
        assert!(rows.commits.load(Ordering::SeqCst) > 0);
        let mismatches = rows.mismatches.lock();
        assert!(mismatches.is_empty(), "{mismatches:?}");
        Ok(())
    }

    // RCV-22, SYNC-05
    proptest! {
        #![proptest_config(ProptestConfig {
            cases: std::env::var("PROPTEST_CASES")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(12),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]
        #[test]
        fn listener_and_row_equal_a_full_scan_after_every_epoch_commit(
            picks in proptest::collection::vec(
                proptest::collection::vec((0_u8..3, any::<u8>()), 0..4),
                1..7,
            ),
            epoch_bytes in prop_oneof![Just(0_usize), 1_usize..40_000, Just(usize::MAX)],
            window_lens in proptest::collection::vec(1_usize..4, 0..4),
            missing_input_tail in any::<bool>(),
        ) {
            run_windows(&picks, epoch_bytes, &window_lens, missing_input_tail)
                .map_err(|error| TestCaseError::fail(format!("{error:?}")))?;
        }
    }
}
