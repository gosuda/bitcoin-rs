use super::connect::{ApplyScope, apply_committed_block_admitted};
use super::durable::{stored_body_row, sync_appended_blocks};
use super::prepare::{parse_block_for_apply, plan_block_transactions, resolve_block_prevouts};
use super::{
    BlockProvenance, BlockValidationContext, BlockValidationProof, Chainstate, ConnectOutcome,
    PreparedApply, ProvenApply, ResolvedUtxoView, WindowApplyDisposition, WindowApplyError,
};
use crate::chain::NodeStatus;
use crate::error::ApplyError;
use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Txid};
use rayon::prelude::*;
use std::sync::Arc;

pub(super) enum PublishMode<'a> {
    Now,
    Grouped(&'a mut WindowGroup),
    Replay {
        receipt: super::durable::DurableReceipt,
        certify_head: bool,
    },
}

pub(super) struct PendingBlockCommit {
    pub outcome: ConnectOutcome,
    pub undo: bitcoin_rs_storage::utxo::contract::UndoBatch,
    pub undo_record: bitcoin_rs_storage::utxo::contract::UndoRecord,
    pub prev_hash: Hash256,
    pub attestation: Option<bitcoin_rs_storage::ScriptAttestation>,
}

pub(super) struct WindowGroup {
    limits: crate::window_limits::WindowLimits,
    pending: Vec<PendingBlockCommit>,
    staged_bytes: usize,
}

impl WindowGroup {
    pub(super) fn new(limits: crate::window_limits::WindowLimits) -> Self {
        Self {
            limits,
            pending: Vec::new(),
            staged_bytes: 0,
        }
    }

    pub(super) fn predecessor(
        &self,
        prev_hash: Hash256,
    ) -> core::result::Result<Option<(Arc<crate::chain::TipSnapshot>, u32)>, ApplyError> {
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
        self.staged_bytes += pending.outcome.block_bytes.len()
            + pending.undo_record.as_bytes().len()
            + pending.undo.heap_bytes();
        self.pending.push(pending);
    }

    fn should_flush(
        &self,
        workspace: Option<&mut super::workspace::WindowWorkspace>,
    ) -> core::result::Result<bool, ApplyError> {
        if self.pending.len() >= self.limits.max_blocks
            || self.staged_bytes >= self.limits.max_bytes
        {
            return Ok(true);
        }
        let coin_bytes = match workspace {
            Some(workspace) => workspace
                .staged_total_flush_bytes(self.pending.len())
                .map_err(ApplyError::UtxoCommit)?,
            None => 0,
        };
        Ok(self.staged_bytes.saturating_add(coin_bytes) >= self.limits.max_bytes)
    }

    fn flush(
        &mut self,
        handles: &Chainstate,
        workspace: Option<&mut super::workspace::WindowWorkspace>,
        staged_block: Option<&BlockImage>,
    ) -> core::result::Result<Vec<ConnectOutcome>, ApplyError> {
        let (first, last) = match (self.pending.first(), self.pending.last()) {
            (Some(first), Some(last)) => (first, last),
            _ => return Ok(Vec::new()),
        };
        let first_prev = first.prev_hash;
        if let (Some(staged), Some(hook)) = (staged_block, handles.tip_staged.get()) {
            hook(&last.outcome.tip, staged);
        }
        if let Some(workspace) = workspace.as_deref() {
            if !workspace.covers(self.pending.len()) {
                return Err(ApplyError::WindowWorkspaceIncomplete {
                    staged: self.pending.len(),
                    covered: workspace.unflushed_transitions(),
                });
            }
        }
        let transitions = workspace
            .as_deref()
            .map(|workspace| workspace.unflushed(self.pending.len()));
        let pending = &self.pending;
        let mut stats = Ok(bitcoin_rs_storage::utxo::stats::StatsDelta::default());
        let mut group_sync_us = 0;
        let scope_started = quanta::Instant::now();
        let synced = rayon::in_place_scope(|scope| {
            if let Some(transitions) = transitions {
                scope.spawn(|_| stats = group_stats_delta(pending, transitions));
            }
            let sync_started = quanta::Instant::now();
            let synced = sync_appended_blocks(handles);
            group_sync_us = sync_started.elapsed().as_micros();
            synced
        });
        let stats_wait_us = scope_started
            .elapsed()
            .as_micros()
            .saturating_sub(group_sync_us);
        synced?;
        let stats = stats?;

        let coin_delta = if let Some(workspace) = workspace {
            workspace
                .build_flush_delta(self.pending.len())
                .map_err(ApplyError::UtxoCommit)?
        } else if self
            .pending
            .iter()
            .all(|pending| pending.outcome.height == 0)
        {
            bitcoin_rs_storage::WindowDelta::default()
        } else {
            return Err(ApplyError::WindowWorkspaceIncomplete {
                staged: self.pending.len(),
                covered: 0,
            });
        };

        let mut undo_rows = Vec::with_capacity(self.pending.len());
        let mut body_rows = Vec::with_capacity(self.pending.len());
        for pending in &self.pending {
            undo_rows.push((
                pending.outcome.height,
                pending.outcome.hash,
                bytes::Bytes::copy_from_slice(pending.undo_record.as_bytes()),
            ));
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
            body_extent: handles
                .block_body_store
                .as_ref()
                .and_then(|store| store.append_cursor()),
            undo_extent: Some((last.outcome.height, last.outcome.hash)),
        };

        let commit_started = quanta::Instant::now();
        let receipt = handles
            .commit_authority
            .commit_prefix(bitcoin_rs_storage::AcceptedPrefix {
                expected_head: prior,
                next_head,
                undo_rows,
                body_rows,
                attestation: self
                    .pending
                    .iter()
                    .filter_map(|pending| pending.attestation)
                    .min(),
                coin_delta,
                stats,
            })
            .map_err(|error| match error {
                bitcoin_rs_storage::CommitError::Storage(source) => {
                    ApplyError::DurableHeadCommit(source)
                }
                source @ (bitcoin_rs_storage::CommitError::AdmissionClosed
                | bitcoin_rs_storage::CommitError::PreconditionFailed) => {
                    ApplyError::DurableHeadCommit(bitcoin_rs_storage::StorageError::backend(
                        source.to_string(),
                    ))
                }
            })?;
        debug_assert!(
            self.pending.last().is_some_and(
                |last| last.outcome.tip.chain_tx_count.to_wire() == receipt.chain_tx_count()
            ),
            "the batch certifies the last staged prefix count"
        );
        let group_blocks = self.pending.len();
        tracing::debug!(
            blocks = group_blocks,
            sync_us = group_sync_us,
            stats_wait_us,
            commit_us = commit_started.elapsed().as_micros(),
            "durable_head: group commit"
        );
        Ok(self.finish_commit(handles, receipt.commit_id()))
    }

    fn finish_commit(&mut self, handles: &Chainstate, commit_id: u64) -> Vec<ConnectOutcome> {
        for pending in &mut self.pending {
            pending.outcome.commit_id = commit_id;
            if let Some(facts) = &mut pending.outcome.committed_facts {
                if let Some(facts_mut) = std::sync::Arc::get_mut(facts) {
                    facts_mut.commit_id = commit_id;
                }
            }
        }
        self.staged_bytes = 0;
        let published = self
            .pending
            .drain(..)
            .map(|pending| {
                handles.publish_applied(&pending.outcome.tip, crate::events::HintKind::Connected);
                pending.outcome
            })
            .collect();
        metrics::counter!("node.durable_head.group_flushes").increment(1);
        published
    }

    fn abandon(&mut self) {
        self.pending.clear();
        self.staged_bytes = 0;
    }
}

fn group_stats_delta(
    pending: &[PendingBlockCommit],
    transitions: &[super::workspace::BlockTransition],
) -> core::result::Result<bitcoin_rs_storage::utxo::stats::StatsDelta, ApplyError> {
    if transitions.len() != pending.len()
        || transitions
            .iter()
            .zip(pending)
            .any(|(transition, pending)| transition.hash != pending.outcome.hash)
    {
        return Err(ApplyError::WindowWorkspaceIncomplete {
            staged: pending.len(),
            covered: transitions.len(),
        });
    }
    Ok(transitions
        .par_iter()
        .zip(pending)
        .map(|(transition, pending)| transition.stats_delta(pending.undo.restores()))
        .reduce(
            bitcoin_rs_storage::utxo::stats::StatsDelta::default,
            |mut folded, block| {
                folded.combine(&block);
                folded
            },
        ))
}

pub(crate) struct WindowPrevouts {
    charge: Option<bitcoin_rs_storage::budget::ChargeHandle>,
    bytes: u64,
}

impl WindowPrevouts {
    fn new(charge: Option<bitcoin_rs_storage::budget::ChargeHandle>) -> Self {
        Self { charge, bytes: 0 }
    }

    pub(crate) fn admit(&mut self, bytes: u64) -> bool {
        let Some(charge) = self.charge.as_ref() else {
            return true;
        };
        if charge.charge(bytes).is_err() {
            return false;
        }
        self.bytes += bytes;
        true
    }

    pub(crate) fn release(&mut self, bytes: u64) {
        if let Some(charge) = self.charge.as_ref() {
            charge.release(bytes);
        }
        self.bytes = self.bytes.saturating_sub(bytes);
    }
}

impl Drop for WindowPrevouts {
    fn drop(&mut self) {
        if let Some(charge) = self.charge.as_ref() {
            charge.release(self.bytes);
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
        if tree.insert_header(header, NodeStatus::HeaderValid).is_err() {
            return;
        }
    }
}

fn proved_window<'a, 'h>(
    handles: &'h Chainstate,
    payloads: &[&'a BlockImage],
) -> core::result::Result<ProvenWindow<'a, 'h>, WindowApplyError> {
    prove_window(handles, payloads).map_err(|source| WindowApplyError {
        applied: 0,
        committed: Vec::new(),
        disposition: classify_apply_error(&source),
        source: Box::new(source),
        invalidated: Box::default(),
    })
}

pub(super) fn apply_window_admitted(
    handles: &Chainstate,
    payloads: &[&BlockImage],
) -> core::result::Result<Vec<ConnectOutcome>, WindowApplyError> {
    if payloads.len() > 1
        && handles.applied_tip.load_full().is_none()
        && payloads[0].block_hash().0 == handles.network.genesis_block_hash()
    {
        let mut committed = apply_window_admitted(handles, &payloads[..1])?;
        return match apply_window_admitted(handles, &payloads[1..]) {
            Ok(outcomes) => {
                committed.extend(outcomes);
                Ok(committed)
            }
            Err(mut error) => {
                committed.append(&mut error.committed);
                error.applied = committed.len();
                error.committed = committed;
                Err(error)
            }
        };
    }
    let mut window = proved_window(handles, payloads)?;
    if window.workspace.is_none() && !payloads.is_empty() {
        admit_window_headers(handles, payloads);
        window = proved_window(handles, payloads)?;
    }
    let covered = window.proven.len();
    let mut proven = window.proven.into_iter();
    let mut takes = window.takes;
    let take_starts = window.take_starts;
    let mut workspace = window.workspace;
    let _window_prevouts = window.prevouts;
    let mut group = WindowGroup::new((handles.window_limits)());
    let mut committed: Vec<ConnectOutcome> = Vec::with_capacity(payloads.len());
    for (index, &payload) in payloads.iter().enumerate() {
        if workspace.is_some() && index >= covered {
            if let Err(error) = flush_group(
                &mut group,
                handles,
                workspace.as_mut(),
                &mut committed,
                payloads,
            ) {
                restore_uncommitted_takes(takes.take(), &take_starts, error.applied);
                return Err(error);
            }
            restore_uncommitted_takes(takes.take(), &take_starts, committed.len());
            drop(proven);
            drop(_window_prevouts);
            drop(workspace);
            drop(group);
            return match apply_window_admitted(handles, &payloads[index..]) {
                Ok(outcomes) => {
                    committed.extend(outcomes);
                    Ok(committed)
                }
                Err(mut error) => {
                    committed.append(&mut error.committed);
                    error.applied = committed.len();
                    error.committed = committed;
                    Err(error)
                }
            };
        }
        let block_hash = payload.block_hash().0;
        match apply_committed_block_admitted(
            handles,
            payload,
            proven.next(),
            ApplyScope {
                provenance: BlockProvenance::Network,
                staged: workspace.as_ref(),
            },
            PublishMode::Grouped(&mut group),
        ) {
            Ok(_) => {}
            Err(source) => {
                let disposition = classify_apply_error(&source);
                if disposition == WindowApplyDisposition::Fatal {
                    restore_uncommitted_takes(takes.take(), &take_starts, committed.len());
                    group.abandon();
                    return Err(WindowApplyError {
                        applied: committed.len(),
                        committed,
                        source: Box::new(source),
                        disposition: WindowApplyDisposition::Fatal,
                        invalidated: Box::default(),
                    });
                }
                let (invalidated, disposition) = if disposition == WindowApplyDisposition::Permanent
                {
                    invalidate_permanent_failure(handles, block_hash)
                } else {
                    (Box::default(), disposition)
                };
                if disposition == WindowApplyDisposition::Fatal {
                    restore_uncommitted_takes(takes.take(), &take_starts, committed.len());
                    group.abandon();
                    return Err(WindowApplyError {
                        applied: committed.len(),
                        committed,
                        source: Box::new(source),
                        disposition: WindowApplyDisposition::Fatal,
                        invalidated,
                    });
                }
                if let Err(error) = flush_group(
                    &mut group,
                    handles,
                    workspace.as_mut(),
                    &mut committed,
                    payloads,
                ) {
                    restore_uncommitted_takes(takes.take(), &take_starts, error.applied);
                    return Err(error);
                }
                restore_uncommitted_takes(takes.take(), &take_starts, committed.len());
                return Err(WindowApplyError {
                    applied: committed.len(),
                    committed,
                    source: Box::new(source),
                    disposition,
                    invalidated,
                });
            }
        }
        let flush_now = match group.should_flush(workspace.as_mut()) {
            Ok(flush_now) => flush_now,
            Err(source) => {
                restore_uncommitted_takes(takes.take(), &take_starts, committed.len());
                group.abandon();
                return Err(WindowApplyError {
                    applied: committed.len(),
                    committed,
                    source: Box::new(source),
                    disposition: WindowApplyDisposition::Fatal,
                    invalidated: Box::default(),
                });
            }
        };
        if flush_now {
            if let Err(error) = flush_group(
                &mut group,
                handles,
                workspace.as_mut(),
                &mut committed,
                payloads,
            ) {
                restore_uncommitted_takes(takes.take(), &take_starts, error.applied);
                return Err(error);
            }
        }
    }
    if let Err(error) = flush_group(
        &mut group,
        handles,
        workspace.as_mut(),
        &mut committed,
        payloads,
    ) {
        restore_uncommitted_takes(takes.take(), &take_starts, error.applied);
        return Err(error);
    }
    Ok(committed)
}

/// Flushes the group's staged prefix into `committed`.
///
/// A flush failure is the ambiguous-batch case — the durable head may or may not name
/// it — so the group is abandoned and the error is fatal, never retried.
fn flush_group(
    group: &mut WindowGroup,
    handles: &Chainstate,
    workspace: Option<&mut super::workspace::WindowWorkspace>,
    committed: &mut Vec<ConnectOutcome>,
    payloads: &[&BlockImage],
) -> core::result::Result<(), WindowApplyError> {
    if group.pending.is_empty() {
        return Ok(());
    }

    let flush_started = quanta::Instant::now();
    let pending_blocks = group.pending.len();
    let staged_block = (committed.len() + pending_blocks)
        .checked_sub(1)
        .and_then(|idx| payloads.get(idx))
        .copied();
    match group.flush(handles, workspace, staged_block) {
        Ok(flushed) => {
            let flush_wait_us = flush_started.elapsed().as_micros();
            tracing::debug!(blocks = flushed.len(), flush_wait_us, "window: group flush");
            committed.extend(flushed);
            Ok(())
        }
        Err(flush_error) => {
            let flush_wait_us = flush_started.elapsed().as_micros();
            tracing::debug!(
                blocks = pending_blocks,
                flush_wait_us,
                %flush_error,
                "window: group flush failed"
            );
            group.abandon();
            Err(WindowApplyError {
                applied: committed.len(),
                committed: std::mem::take(committed),
                source: Box::new(flush_error),
                disposition: WindowApplyDisposition::Fatal,
                invalidated: Box::default(),
            })
        }
    }
}

fn invalidate_permanent_failure(
    handles: &Chainstate,
    hash: Hash256,
) -> (Box<[Hash256]>, WindowApplyDisposition) {
    match crate::reorg::invalidate_and_republish(handles, hash) {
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
            flags: bitcoin_rs_consensus::verify_flags(handles.network, height, hash, softfork),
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
        .map(|payload| parse_block_for_apply(payload, handles.validation_engine))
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
        .flat_map(|(_, facts)| facts.txids().iter().copied())
        .collect();
    window_txids.sort_unstable();
    window_txids.dedup();
    workspace
        .resolve_engine_presence(handles.coins.as_ref(), &window_txids)
        .map_err(ApplyError::CoinStoreRead)?;
    let mut prepared = Vec::with_capacity(payloads.len());
    for (index, (((&payload, parsed), context), scan_required)) in payloads
        .iter()
        .zip(parsed)
        .zip(contexts)
        .zip(scan_required)
        .enumerate()
    {
        let Ok((script_source, facts)) = parsed else {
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
        let resolved_records =
            if bitcoin_rs_consensus::bip30::is_bip30_exception(context.height, context.hash) {
                workspace.resolve_overwritten_records(handles.coins.as_ref(), view.txids())
            } else {
                Ok(())
            }
            .and_then(|()| workspace.resolve_external_batch(handles.coins.as_ref(), &external));
        if let Err(source) = resolved_records {
            return Err(match source {
                super::workspace::WindowReadError::Storage(source) => {
                    ApplyError::CoinStoreRead(source)
                }
                super::workspace::WindowReadError::Record(source) => ApplyError::UtxoCommit(source),
            });
        }
        let resolved = Arc::new(ResolvedUtxoView::resolve_charged(
            &workspace,
            payload,
            &tx_plan,
            handles.prevout_charge.clone(),
        )?);
        if workspace
            .advance(
                &payload.materialize(),
                view.txids(),
                context.height,
                tx_plan.same_block_spent_set(),
            )
            .is_err()
        {
            return Ok(None);
        }
        prepared.push(PreparedApply {
            script_source,
            view,
            tx_plan,
            resolved,
        });
    }
    metrics::histogram!("node.window.prepare_seconds")
        .record(prepare_started.elapsed().as_secs_f64());
    Ok(Some((prepared, workspace)))
}

fn window_commitments_match(
    payloads: &[&BlockImage],
    prepared: &mut [PreparedApply<'_>],
    contexts: &[BlockValidationContext],
) -> bool {
    for ((&payload, unit), context) in payloads.iter().zip(prepared.iter_mut()).zip(contexts) {
        if !unit.view.merkle_root_matches(payload.header().merkle_root) {
            return false;
        }
        if context
            .flags
            .contains(bitcoin_rs_consensus::script::VerifyFlags::WITNESS)
            && unit.view.facts().has_witness()
        {
            let commitment_matches = {
                let wtxids = unit.view.witness_ids();
                bitcoin_rs_consensus::block_image_witness_commitment_matches(payload, wtxids)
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
    let mut prevouts = WindowPrevouts::new(handles.prevout_charge.clone());
    let mut takes = handles
        .script_cache
        .as_deref()
        .map(bitcoin_rs_consensus::WindowCacheTakes::new);
    let mut take_starts = Vec::with_capacity(prepared.len());
    let mut skipped = vec![false; prepared.len()];
    let checks_started = quanta::Instant::now();
    let mut units = Vec::with_capacity(prepared.len());
    for (index, ((&payload, unit), context)) in payloads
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
            continue;
        }
        let Ok(resolved) = resolve_block_prevouts(
            Arc::clone(&unit.resolved),
            payload,
            &unit.tx_plan,
            context.height,
            unit.view.txids(),
            Some(&mut prevouts),
        ) else {
            if let Some(takes) = takes.take() {
                takes.rollback();
            }
            for unit in prepared.iter_mut() {
                unit.view.set_resolved(Vec::new());
            }
            return None;
        };
        unit.view.set_resolved(resolved);
        if let Ok(checks) = bitcoin_rs_consensus::verify_tx::prepare_block_script_checks(
            &mut unit.view,
            context.height,
            context.locktime_cutoff,
            context.flags,
            &unit.script_source,
            takes.as_mut(),
        ) {
            units.push(checks);
        } else {
            if let Some(takes) = takes.take() {
                takes.rollback();
            }
            for unit in prepared.iter_mut() {
                unit.view.set_resolved(Vec::new());
            }
            return None;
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
    payloads: &[&'a BlockImage],
) -> core::result::Result<ProvenWindow<'a, 'h>, ApplyError> {
    if payloads.is_empty() {
        return Ok(ProvenWindow::default());
    }
    let Some(applied) = handles.applied_tip.load_full() else {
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
        if window_commitments_match(payloads, &mut prepared, &contexts) {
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
        let proven = super::prove_window(&handles, &payloads)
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
mod workspace_guard_tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use crate::chain::regtest_fixture::mined_regtest_child_at;
    use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Network};
    use bitcoin_rs_storage::commit::AcceptedPrefix;
    use bitcoin_rs_storage::durable_head::DurableHead;
    use bitcoin_rs_storage::utxo::UtxoSet;
    use bitcoin_rs_storage::utxo::contract::UndoRecord;
    use bitcoin_rs_storage::{ColumnFamily, WindowDelta};

    use super::{PendingBlockCommit, WindowGroup};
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
                coin_delta: WindowDelta::default(),
                stats: bitcoin_rs_storage::utxo::stats::StatsDelta::default(),
            })
            .expect("genesis head");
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
        assert!(outcomes[0].commit_id < outcomes[1].commit_id);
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

    // CMT-02
    #[test]
    fn flush_refuses_a_staged_prefix_without_a_workspace() {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        seed_genesis(&chain).expect("genesis tip");
        let genesis = Network::Regtest.genesis_block();
        commit_genesis_head(&chain);

        let b1 = mined_regtest_child_at(genesis.block_hash(), 1).expect("mine block 1");
        let b1_image = BlockImage::from_local(b1.clone());
        let tip = crate::connect::applied_header_tip(
            &chain,
            Hash256::from(b1.block_hash()),
            &b1_image,
            1,
        )
        .expect("header tip");

        let mut group = WindowGroup::new(crate::window_limits::default_window_limits_source()());
        group.stage(PendingBlockCommit {
            outcome: ConnectOutcome {
                tip: tip.clone(),
                commit_id: 0,
                height: 1,
                hash: tip.hash,
                txids: b1.txs.iter().map(|tx| tx.txid()).collect(),
                block_bytes: Default::default(),
                raw_txs: None,
                committed_facts: None,
            },
            undo: bitcoin_rs_storage::utxo::contract::UndoBatch::from_parts(Vec::new(), Vec::new()),
            undo_record: UndoRecord::new(Vec::new()),
            prev_hash: Hash256::from(genesis.block_hash()),
            attestation: None,
        });

        match group.flush(&chain, None, None) {
            Err(ApplyError::WindowWorkspaceIncomplete { .. }) => {}
            Err(other) => panic!("expected the missing-workspace refusal, got: {other}"),
            Ok(_) => {
                let head = chain
                    .durable_head
                    .load()
                    .expect("head read")
                    .expect("head row");
                panic!(
                    "a staged prefix with no window workspace committed head at height {} \
                     with an empty coin delta; the block's created coins never reached the engine",
                    head.height
                );
            }
        }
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
    use bitcoin_rs_storage::utxo::stats::{StatsDelta, scan_coin_stats};
    use bitcoin_rs_storage::{
        BufferedWriteBatch, CoinKey, ColumnFamily, KvIter, KvSnapshot, KvStore, PersistFault,
        PrefixScan, PrefixScanLimit, StorageError, WriteCondition,
    };
    use parking_lot::Mutex;

    use crate::chain::NodeStatus;
    use crate::chain::regtest_fixture::{coinbase, mined_block_with_prev_hash};
    use crate::test_fixtures::{TestError, TestResult, handles_with_store};
    use crate::workspace::WindowWorkspace;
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

    // WIN-07, RCV-19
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
            for split_before_exception in [true, false] {
                let (chain, _) = counted_chain(Network::Mainnet);
                let mut window = vec![(exception_height, &exception)];
                let mut engine = spent_prevouts(&exception);
                if split_before_exception {
                    engine.extend(overwritten_coins.iter().cloned());
                } else {
                    window.insert(0, (duplicate_height, &duplicate));
                    engine.extend(spent_prevouts(&duplicate));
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
                let mut folded = StatsDelta::default();
                for (transition, (_, block)) in transitions.iter().zip(&window) {
                    folded.combine(&transition.stats_delta(&spent_prevouts(block)));
                }
                let delta = workspace.build_flush_delta(window.len())?;
                let store = chain.commit_authority.store();
                let mut batch = store.new_batch();
                chain.coins.append_window(&mut batch, &delta)?;
                store.write_durable(batch)?;
                chain.coins.install_committed(&delta, None);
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
    use bitcoin_rs_storage::utxo::stats::{CoinStats, scan_coin_stats};
    use bitcoin_rs_storage::utxo::{UtxoReader, UtxoSet};
    use bitcoin_rs_storage::{
        AcceptedPrefix, CoinStore, CommitError, DurableHead, DurableReceipt, KvStore, StorageError,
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
    use crate::window_limits::WindowLimits;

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

    // RCV-19, SYNC-05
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
        }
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
        max_blocks: usize,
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
        chain.window_limits = Arc::new(move || WindowLimits {
            max_blocks,
            max_bytes: usize::MAX,
        });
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
            let applied = chain.apply_window(&images[start..end].iter().collect::<Vec<_>>());
            assert_eq!(applied.is_err(), missing_input_tail && end == images.len());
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
            start = end;
        }
        assert!(rows.commits.load(Ordering::SeqCst) > 0);
        let mismatches = rows.mismatches.lock();
        assert!(mismatches.is_empty(), "{mismatches:?}");
        Ok(())
    }

    // WIN-03, RCV-19, SYNC-05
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
        fn listener_and_row_equal_a_full_scan_after_every_flush(
            picks in proptest::collection::vec(
                proptest::collection::vec((0_u8..3, any::<u8>()), 0..4),
                1..7,
            ),
            max_blocks in 1_usize..4,
            window_lens in proptest::collection::vec(1_usize..4, 0..3),
            missing_input_tail in any::<bool>(),
        ) {
            run_windows(&picks, max_blocks, &window_lens, missing_input_tail)
                .map_err(|error| TestCaseError::fail(format!("{error:?}")))?;
        }
    }
}
