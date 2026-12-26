use super::CursorCommit;
use super::DerivedIndexWorkerError;
use super::ForwardLeg;
use super::PendingForward;
use super::ReconcileAction;
use super::Worker;
use super::catch_up::BatchWait;
use crate::IndexCapabilities;
use crate::IndexCapability;
use crate::IndexError;
use crate::IndexWatermark;
use crate::IndexWatermarks;
use crate::IndexWriteFence;
use crate::index::BuildCredit;
use crate::reconcile::ReconcileLeg;
use crate::reconcile::ReconcilePhase;
use bitcoin_rs_chain::chain::TipSnapshot;
use bitcoin_rs_consensus::primitives::Hash256;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Instant;
fn forward_start(watermark: Option<IndexWatermark>) -> u32 {
    watermark.map_or(0, |watermark| watermark.height.saturating_add(1))
}

impl Worker {
    pub(super) fn run(self) -> Result<(), DerivedIndexWorkerError> {
        let mut quiet_armed = false;
        let mut pending = None;
        loop {
            if self.runtime.should_stop() {
                break;
            }
            if quiet_armed {
                quiet_armed = false;
                if !self.wait_quiet_period() {
                    break;
                }
            }

            let revision_before = self.runtime.revision();
            let action = match self.reconcile_once(&mut pending) {
                Ok(action) => action,
                Err(DerivedIndexWorkerError::Stopped) => break,
                Err(DerivedIndexWorkerError::Index(
                    IndexError::ResetInProgress | IndexError::StaleIndexState,
                )) => {
                    pending = None;
                    ReconcileAction::Stalled
                }
                Err(error) => return Err(error),
            };
            if self.runtime.should_stop() {
                break;
            }

            match action {
                ReconcileAction::Progressed => continue,
                ReconcileAction::CaughtUp => {
                    if self.runtime.revision() != revision_before {
                        continue;
                    }
                    if self.runtime.capability_outages().tail_undo_gap().is_some() {
                        quiet_armed = true;
                        continue;
                    }
                    if !self.enabled.is_empty()
                        && matches!(
                            self.persist_chain_cursor()?,
                            CursorCommit::ResetRejected | CursorCommit::NotAligned
                        )
                    {
                        quiet_armed = true;
                        continue;
                    }
                    crossbeam_channel::select! {
                        recv(self.shutdown.closed()) -> _ => break,
                        recv(self.wake_rx) -> msg => match msg {
                            Ok(()) => {}
                            Err(_) => break,
                        },
                    }
                }
                ReconcileAction::Buffered => {
                    let Some(deadline) = pending.as_ref().map(|state| state.deadline) else {
                        unreachable!("buffered action has a pending batch");
                    };
                    match self.wait_for_batch_deadline(deadline) {
                        BatchWait::Woken => continue,
                        BatchWait::Deadline => {
                            if !self.commit_pending(&mut pending)? {
                                if self.runtime.should_stop() {
                                    break;
                                }
                                quiet_armed = true;
                                continue;
                            }
                        }
                        BatchWait::Stopped => break,
                    }
                }
                ReconcileAction::Stalled => {
                    quiet_armed = true;
                }
            }
        }
        Ok(())
    }

    pub(super) fn reconcile_once(
        &self,
        pending: &mut Option<PendingForward>,
    ) -> Result<ReconcileAction, DerivedIndexWorkerError> {
        let (target, fence, watermarks) = self.capture_target_watermarks()?;
        let undo_retry = self.retry_undo_gap(target.as_deref(), pending.as_ref())?;
        let action = self.reconcile_pass(target, fence, watermarks, pending)?;
        #[cfg(feature = "silent-payments")]
        let action = if let Some(network) = self.silent_payments
            && pending.is_none()
            && !self.runtime.tweaks_failed()
        {
            match (action, self.reconcile_tweaks(network)) {
                (action, Err(DerivedIndexWorkerError::Tweaks(error))) => {
                    self.runtime
                        .tweaks_failed
                        .store(true, std::sync::atomic::Ordering::Release);
                    self.buffered_facts.lock().tweaks = super::catch_up::FactsQueue::default();
                    log::error!("silent payment index unavailable until restart: {error}");
                    action
                }
                (_, Err(error)) => return Err(error),
                (ReconcileAction::Progressed, _) | (_, Ok(ReconcileAction::Progressed)) => {
                    ReconcileAction::Progressed
                }
                (_, Ok(ReconcileAction::Stalled)) => ReconcileAction::Stalled,
                (action, _) => action,
            }
        } else {
            action
        };
        #[cfg(feature = "silent-payments")]
        if self.enabled.is_empty() && self.runtime.tweaks_failed() {
            self.clear_buffered_facts();
        }
        if !matches!(action, ReconcileAction::CaughtUp) {
            return Ok(action);
        }
        let (target, fence, watermarks) = self.capture_target_watermarks()?;
        if self
            .rollback_selection(watermarks, target.as_deref())
            .is_some()
            || target
                .as_deref()
                .is_some_and(|target| self.forward_selection(watermarks, target, None).is_some())
        {
            return Ok(ReconcileAction::Progressed);
        }
        if undo_retry.is_break() {
            return Ok(ReconcileAction::Stalled);
        }
        if let Some(target) = target
            && fence.covers_filter_tip(&target)
            && let Some(action) = self.retain_next_disconnect(fence)?
        {
            return Ok(action);
        }
        self.runtime.publish_phase(ReconcilePhase::FORWARD);
        if self.has_facts_gap() {
            if let Some(gap) = &self.facts_gap {
                gap.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        #[cfg(any(test, feature = "test-seam"))]
        self.runtime
            .fixture_index_work(super::FixtureIndexWork::CaughtUp(watermarks));
        Ok(ReconcileAction::CaughtUp)
    }

    fn reconcile_pass(
        &self,
        target: Option<Arc<TipSnapshot>>,
        fence: IndexWriteFence,
        watermarks: IndexWatermarks,
        pending: &mut Option<PendingForward>,
    ) -> Result<ReconcileAction, DerivedIndexWorkerError> {
        if self.has_facts_gap() {
            self.clear_buffered_facts();
        }
        let leftover = self.enabled.leftover(watermarks);
        if !leftover.is_empty() {
            self.writer
                .reset_capabilities(leftover)
                .map_err(DerivedIndexWorkerError::Index)?;
            return Ok(ReconcileAction::Progressed);
        }
        #[cfg(feature = "silent-payments")]
        if self.enabled.is_empty() && self.silent_payments.is_some() {
            return Ok(ReconcileAction::CaughtUp);
        }

        if pending.is_some() {
            return self.reconcile_pending(pending, fence, watermarks, target.as_deref());
        }

        let (fence, watermarks) =
            match self.drain_rollbacks(fence, watermarks, target.as_deref())? {
                ControlFlow::Break(action) => return Ok(action),
                ControlFlow::Continue(pair) => pair,
            };
        self.finish_reconcile_pass(target, fence, watermarks, pending)
    }

    fn finish_reconcile_pass(
        &self,
        target: Option<Arc<TipSnapshot>>,
        mut fence: IndexWriteFence,
        mut watermarks: IndexWatermarks,
        pending: &mut Option<PendingForward>,
    ) -> Result<ReconcileAction, DerivedIndexWorkerError> {
        self.runtime
            .publish_phase(self.runtime.phase().rollbacks_finished());
        let Some(target) = target else {
            return Ok(ReconcileAction::CaughtUp);
        };
        self.reset_failed_live_index(&mut fence, &mut watermarks)?;
        self.execute_forward_pass(&target, fence, watermarks, pending)
    }

    pub(super) fn reconcile_pending(
        &self,
        pending: &mut Option<PendingForward>,
        fence: IndexWriteFence,
        watermarks: IndexWatermarks,
        target: Option<&TipSnapshot>,
    ) -> Result<ReconcileAction, DerivedIndexWorkerError> {
        let Some(state) = pending.as_ref() else {
            return Err(DerivedIndexWorkerError::PendingDurableChanged);
        };
        if fence != state.fence {
            *pending = None;
            return Ok(ReconcileAction::Stalled);
        }
        if watermarks.selected(state.capabilities).ok() != Some(state.durable) {
            return Err(DerivedIndexWorkerError::PendingDurableChanged);
        }
        let endpoint = state.endpoint();
        let Some(target) = target else {
            *pending = None;
            return Ok(ReconcileAction::Progressed);
        };

        if endpoint.height == target.height && endpoint.hash == target.hash.to_le_bytes() {
            if Instant::now() < state.deadline {
                return Ok(ReconcileAction::Buffered);
            }
            return if self.commit_pending_and_clear(pending)? {
                Ok(ReconcileAction::CaughtUp)
            } else {
                Ok(ReconcileAction::Stalled)
            };
        }
        if endpoint.height < target.height && self.watermark_is_on_target_chain(endpoint, target) {
            if Instant::now() >= state.deadline {
                return if self.commit_pending_and_clear(pending)? {
                    Ok(ReconcileAction::Progressed)
                } else {
                    Ok(ReconcileAction::Stalled)
                };
            }
            let leg = self.catch_up_to(
                target,
                state.fence,
                state.watermarks,
                state.durable,
                state.capabilities,
                pending,
            )?;
            return Ok(match leg {
                ForwardLeg::Settled(action) => action,
                ForwardLeg::BodyAbsent => ReconcileAction::Stalled,
            });
        }

        *pending = None;
        Ok(ReconcileAction::Progressed)
    }

    pub(super) fn capture_target_watermarks(
        &self,
    ) -> Result<(Option<Arc<TipSnapshot>>, IndexWriteFence, IndexWatermarks), DerivedIndexWorkerError>
    {
        let (fence, watermarks) = self
            .writer
            .fenced_watermarks()
            .map_err(DerivedIndexWorkerError::Index)?;
        let target = self.applied_tip.load_full();
        Ok((target, fence, watermarks))
    }

    pub(super) fn forward_enabled(&self) -> IndexCapabilities {
        let outages = self.runtime.capability_outages();
        self.enabled
            .iter()
            .filter(|&capability| {
                outages.forward_gap_for(capability).is_none() && !outages.has_own_outage(capability)
            })
            .collect()
    }

    fn commit_pending_and_clear(
        &self,
        pending: &mut Option<PendingForward>,
    ) -> Result<bool, DerivedIndexWorkerError> {
        let capabilities = pending
            .as_ref()
            .map(|state| state.capabilities)
            .ok_or(DerivedIndexWorkerError::PendingDurableChanged)?;
        let committed = self.commit_pending(pending)?;
        if committed && capabilities.contains(IndexCapability::ScriptLive) {
            self.runtime.clear_script_live();
        }
        Ok(committed)
    }

    pub(super) fn rollback_selection(
        &self,
        watermarks: IndexWatermarks,
        target: Option<&TipSnapshot>,
    ) -> Option<(IndexCapabilities, IndexWatermark)> {
        let enabled: IndexCapabilities = {
            let outages = self.runtime.capability_outages();
            self.enabled
                .iter()
                .filter(|&capability| !outages.has_own_outage(capability))
                .collect()
        };
        let enabled_watermark = |capability: IndexCapability| {
            enabled
                .contains(capability)
                .then_some(watermarks.get(capability))
                .flatten()
        };
        let needs_rollback = |watermark: IndexWatermark| {
            target.is_none_or(|target| !self.watermark_is_on_target_chain(watermark, target))
        };
        let selected = IndexCapability::ALL
            .into_iter()
            .filter_map(&enabled_watermark)
            .filter(|watermark| needs_rollback(*watermark))
            .max_by_key(|watermark| watermark.height)?;
        let selection = IndexCapability::ALL
            .into_iter()
            .filter(|&capability| enabled_watermark(capability) == Some(selected))
            .collect();
        Some((selection, selected))
    }

    pub(super) fn forward_selection(
        &self,
        watermarks: IndexWatermarks,
        target: &TipSnapshot,
        after_start: Option<u32>,
    ) -> Option<(IndexCapabilities, Option<IndexWatermark>)> {
        let enabled = self.forward_enabled();
        let enabled_watermark = |capability: IndexCapability| {
            enabled
                .contains(capability)
                .then_some(watermarks.get(capability))
        };
        let needs_forward = |watermark: Option<IndexWatermark>| {
            watermark.is_none_or(|watermark| watermark.height < target.height)
        };
        let selected_start = IndexCapability::ALL
            .into_iter()
            .filter_map(&enabled_watermark)
            .filter(|watermark| needs_forward(*watermark))
            .map(forward_start)
            .filter(|start| after_start.is_none_or(|after| *start > after))
            .min()?;
        let selected_watermark = if selected_start == 0 {
            None
        } else {
            let height = selected_start - 1;
            IndexCapability::ALL
                .into_iter()
                .filter_map(&enabled_watermark)
                .flatten()
                .find(|watermark| watermark.height == height)
        };
        let selection = IndexCapability::ALL
            .into_iter()
            .filter(|&capability| {
                enabled_watermark(capability).is_some_and(|watermark| {
                    needs_forward(watermark) && forward_start(watermark) == selected_start
                })
            })
            .collect();
        Some((selection, selected_watermark))
    }

    pub(super) fn watermark_is_on_target_chain(
        &self,
        watermark: IndexWatermark,
        target: &TipSnapshot,
    ) -> bool {
        let tree = self.block_tree.read();
        crate::reconcile::block_tree::position_on_active_chain(
            &tree,
            Hash256::from_le_bytes(&watermark.hash),
            watermark.height,
            target.tip_id,
        )
    }
}
impl Worker {
    fn drain_rollbacks(
        &self,
        mut fence: IndexWriteFence,
        mut watermarks: IndexWatermarks,
        target: Option<&TipSnapshot>,
    ) -> Result<
        ControlFlow<ReconcileAction, (IndexWriteFence, IndexWatermarks)>,
        DerivedIndexWorkerError,
    > {
        let mut reported_ahead = false;
        let empty_identities = crate::writer::RollbackIdentities::new();
        let mut witness_cache: Option<crate::reconcile::RollbackWitness> = None;
        while let Some((capabilities, watermark)) = self.rollback_selection(watermarks, target) {
            if self.runtime.should_stop() {
                return Ok(ControlFlow::Break(ReconcileAction::Stalled));
            }
            if let Some(target) = target
                && !reported_ahead
                && watermark.height > target.height
            {
                reported_ahead = true;
                self.report_index_ahead(capabilities, watermark, target)?;
            }
            if witness_cache.as_ref().is_none_or(|witness| {
                witness.identities.get(&watermark.height) != Some(&watermark.hash)
            }) {
                witness_cache = target.and_then(|t| {
                    crate::reconcile::block_tree::rollback_witness(
                        &self.block_tree.read(),
                        Hash256::from_le_bytes(&watermark.hash),
                        watermark.height,
                        t.tip_id,
                        self.rollback_rebuild_cutover,
                    )
                });
            }
            let witness = witness_cache.as_ref();
            let depth =
                witness.map(|witness| watermark.height.saturating_sub(witness.ancestor_height));
            if depth.is_some_and(|depth| depth > self.rollback_rebuild_cutover) {
                tracing::warn!(
                    depth,
                    cutover = self.rollback_rebuild_cutover,
                    tx_lookup = capabilities.contains(IndexCapability::TxLookup),
                    script_history = capabilities.contains(IndexCapability::ScriptHistory),
                    script_live = capabilities.contains(IndexCapability::ScriptLive),
                    "stale index watermark exceeds the rollback cutover; rebuilding selected capabilities"
                );
                (fence, watermarks) = self.reset_for_rebuild(capabilities)?;
                continue;
            }
            self.runtime.publish_leg(
                capabilities,
                ReconcileLeg::RollingBack {
                    from_height: watermark.height,
                    to_height: depth.map_or(0, |depth| watermark.height.saturating_sub(depth)),
                },
            );
            let retain_from = depth.map_or(0, |depth| {
                watermark.height.saturating_sub(depth).saturating_add(1)
            });
            match self.handle_rollback_step(
                fence.for_rollback(retain_from),
                watermarks,
                capabilities,
                watermark,
                witness.map_or(&empty_identities, |witness| &witness.identities),
            )? {
                ControlFlow::Break(action) => return Ok(ControlFlow::Break(action)),
                ControlFlow::Continue((next_f, next_w)) => {
                    fence = next_f;
                    watermarks = next_w;
                }
            }
        }
        Ok(ControlFlow::Continue((fence, watermarks)))
    }

    fn handle_rollback_step(
        &self,
        fence: IndexWriteFence,
        watermarks: IndexWatermarks,
        capabilities: IndexCapabilities,
        watermark: IndexWatermark,
        disconnected_identities: &crate::writer::RollbackIdentities,
    ) -> Result<
        ControlFlow<ReconcileAction, (IndexWriteFence, IndexWatermarks)>,
        DerivedIndexWorkerError,
    > {
        let Some(credit) = BuildCredit::acquire(
            self.build_charge.as_ref(),
            super::REPLAY_BUILD_CAPACITY_BYTES,
        ) else {
            return Ok(ControlFlow::Break(ReconcileAction::Stalled));
        };
        let result = self.rollback_one(
            fence,
            watermarks,
            capabilities,
            watermark,
            disconnected_identities,
        );
        drop(credit);
        match result {
            Ok(_) => {
                let (next_fence, next_watermarks) = self
                    .writer
                    .fenced_watermarks()
                    .map_err(DerivedIndexWorkerError::Index)?;
                Ok(ControlFlow::Continue((next_fence, next_watermarks)))
            }
            Err(error @ DerivedIndexWorkerError::UndoUnavailable { .. }) => {
                if capabilities.contains(IndexCapability::CompactFilters) {
                    self.runtime.fail_compact_filters(&error);
                }
                if capabilities.contains(IndexCapability::ScriptHistory) {
                    self.runtime.fail_script_history(&error);
                }
                let rebuild = capabilities
                    .without(IndexCapability::CompactFilters)
                    .without(IndexCapability::ScriptHistory);
                if !rebuild.contains(IndexCapability::ScriptLive) {
                    return Ok(ControlFlow::Continue((fence, watermarks)));
                }
                tracing::warn!(
                    error = %error,
                    "index cursor cannot restore ScriptLive without undo; rebuilding ScriptLive"
                );
                let next = self.reset_for_rebuild(IndexCapabilities::SCRIPT_LIVE)?;
                Ok(ControlFlow::Continue(next))
            }
            Err(error @ DerivedIndexWorkerError::HistoryUnavailable(_)) => {
                if matches!(
                    error,
                    DerivedIndexWorkerError::HistoryUnavailable(
                        bitcoin_rs_storage::pruning::HistoryUnavailable::Pruned { .. }
                    )
                ) && capabilities.contains(IndexCapability::CompactFilters)
                {
                    self.runtime.fail_compact_filters(&error);
                    return Ok(ControlFlow::Continue((fence, watermarks)));
                }
                tracing::debug!(
                    error = %error,
                    "index rollback waits on a provisional history answer"
                );
                Ok(ControlFlow::Break(ReconcileAction::Stalled))
            }
            Err(error) if error.requires_capability_rebuild() => {
                if matches!(error, DerivedIndexWorkerError::MissingBody { .. })
                    && capabilities.contains(IndexCapability::ScriptLive)
                {
                    tracing::warn!(
                        error = %error,
                        "ScriptLive rollback history pruned; marking unavailable"
                    );
                    self.runtime
                        .fail_script_live(&DerivedIndexWorkerError::ScriptLiveHistoryPruned);
                    return Ok(ControlFlow::Continue((fence, watermarks)));
                }
                tracing::warn!(
                    error = %error,
                    tx_lookup = capabilities.contains(IndexCapability::TxLookup),
                    script_history = capabilities.contains(IndexCapability::ScriptHistory),
                    script_live = capabilities.contains(IndexCapability::ScriptLive),
                    "index cursor cannot be rolled back; rebuilding selected capabilities"
                );
                let next = self.reset_for_rebuild(capabilities)?;
                Ok(ControlFlow::Continue(next))
            }
            Err(DerivedIndexWorkerError::Index(
                IndexError::ResetInProgress | IndexError::StaleIndexState,
            )) => Ok(ControlFlow::Break(ReconcileAction::Stalled)),
            Err(error) => Err(error),
        }
    }

    fn execute_forward_pass(
        &self,
        target: &TipSnapshot,
        fence: IndexWriteFence,
        watermarks: IndexWatermarks,
        pending: &mut Option<PendingForward>,
    ) -> Result<ReconcileAction, DerivedIndexWorkerError> {
        let mut after_start = None;
        loop {
            let Some((capabilities, watermark)) =
                self.forward_selection(watermarks, target, after_start)
            else {
                let action = if after_start.is_some() {
                    ReconcileAction::Stalled
                } else {
                    ReconcileAction::CaughtUp
                };
                return Ok(action);
            };
            let leg =
                self.catch_up_to(target, fence, watermarks, watermark, capabilities, pending)?;
            match leg {
                ForwardLeg::Settled(action) => {
                    return Ok(action);
                }
                ForwardLeg::BodyAbsent => after_start = Some(forward_start(watermark)),
            }
        }
    }
}
