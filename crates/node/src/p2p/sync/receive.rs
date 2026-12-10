use super::BlockSync;
use super::SchedulerState;
use super::chain::HeaderAdmission;
use super::chain::SyncChainError;
use super::peers::is_peer_fault;
use crate::p2p::block_stager::StagedBlock;
use crate::p2p::download_window::HedgeBodyRequest;
use crate::p2p::download_window::INBOUND_BLOCK_STAGE_CHUNK;
use crate::p2p::download_window::RejectDelivery;
use bitcoin_rs_chain::chain::BlockTree;
use bitcoin_rs_chain::chain::ChainError;
use bitcoin_rs_chain::chain::NodeId;
use bitcoin_rs_chain::chain::TipSnapshot;
use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_consensus::primitives::Header;
use bitcoin_rs_consensus::primitives::chain_constants::CORE_REORG_SAFETY_MARGIN;
use bitcoin_rs_p2p::connection::PeerSource;
use bitcoin_rs_p2p::inbound::InboundBlock;
use bitcoin_rs_storage::budget::BudgetReclaimer;
use std::sync::{Arc, Weak};
use std::time::Instant;
use std::vec::Vec;

enum DeliveryOutcome {
    Ignored,
    Processed,
    RejectedOwner(Hash256),
}

struct DeliveryContext<'a> {
    tree: &'a BlockTree,
    chain_tip: Option<&'a TipSnapshot>,
    applied_tip: Option<&'a TipSnapshot>,
    minimum_chain_work: [u8; 32],
    next_expected_hash: Option<Hash256>,
    now: Instant,
}

const MAX_UNRESOLVED_STAGED_BODIES: usize = 64;

impl BlockSync {
    pub(super) fn drain_inbound_blocks(&self) {
        let mut apply_head_check = None;
        let mut next_expected_hash = None;
        let mut blocks = Vec::with_capacity(INBOUND_BLOCK_STAGE_CHUNK);
        let mut received = 0_usize;
        let mut receiver_empty = false;
        let mut saw_block = false;
        let mut historical_reply = None;
        while !receiver_empty {
            receiver_empty = self.fill_inbound_block_chunk(
                &mut blocks,
                &mut saw_block,
                &mut next_expected_hash,
                &mut apply_head_check,
                &mut historical_reply,
            );
            if !blocks.is_empty() {
                received = received.saturating_add(
                    self.buffer_received_block_chunk(&mut blocks, next_expected_hash),
                );
            }
            if let Some(inbound) = historical_reply
                .take()
                .and_then(|inbound| self.receive_historical(inbound))
            {
                if !saw_block {
                    next_expected_hash = self.next_expected_block_hash();
                    apply_head_check = next_expected_hash
                        .filter(|hash| *hash != Hash256::from(inbound.payload().block_hash()));
                    saw_block = true;
                }
                blocks.push(inbound);
            }
        }
        if received == 0 && self.scheduler.lock().stager.received_len() == 0 {
            return;
        }

        self.admit_staged_headers();

        let now = Instant::now();
        let dropped = self.scheduler.lock().stager.prune_expired(now);
        let pruned = !dropped.is_empty();
        if pruned {
            let requeues: Vec<(Hash256, Option<u32>)> = {
                let tree = self.chain.block_tree();
                dropped
                    .iter()
                    .map(|hash| {
                        let height = tree
                            .lookup(*hash)
                            .and_then(|node_id| tree.node(node_id).ok())
                            .map(|node| node.height);
                        (*hash, height)
                    })
                    .collect()
            };
            let mut scheduler = self.scheduler.lock();
            for (hash, height) in requeues {
                scheduler.window.requeue_for_retry(&hash, height, now);
            }
        }

        if let Some(demoted_tip) = self.switch_branch_if_outweighed() {
            self.record_demoted_tip(demoted_tip);
        }
        self.recheck_staged_gates();
        let (applied, failed) = self.apply_buffered_blocks(apply_head_check);
        if received > 0 || applied > 0 || failed > 0 {
            tracing::debug!(
                received,
                applied,
                failed,
                "block sync: drained inbound blocks"
            );
        }
        if received > 0 || pruned || applied > 0 || failed > 0 {
            self.record_sync_metrics();
        }
    }

    fn fill_inbound_block_chunk(
        &self,
        blocks: &mut Vec<InboundBlock>,
        saw_block: &mut bool,
        next_expected_hash: &mut Option<Hash256>,
        apply_head_check: &mut Option<Hash256>,
        historical_reply: &mut Option<InboundBlock>,
    ) -> bool {
        while blocks.len() < INBOUND_BLOCK_STAGE_CHUNK {
            let Ok(inbound) = self.inbound_blocks_rx.try_recv() else {
                return true;
            };
            if inbound
                .source
                .is_some_and(|source| !self.peer_table.is_current(source))
            {
                continue;
            }
            if self.is_historical_reply(&inbound) {
                *historical_reply = Some(inbound);
                return false;
            }
            if !*saw_block {
                *next_expected_hash = self.next_expected_block_hash();
                *apply_head_check = next_expected_hash
                    .as_ref()
                    .copied()
                    .filter(|hash| *hash != Hash256::from(inbound.payload().block_hash()));
            }
            blocks.push(inbound);
            *saw_block = true;
        }
        false
    }

    fn is_historical_reply(&self, inbound: &InboundBlock) -> bool {
        inbound.source.is_some_and(|source| {
            self.historical
                .lock()
                .window
                .pending_owner(&inbound.payload().block_hash().0)
                == Some(source)
        })
    }

    pub(super) fn indexed_applied_ancestry_tip(
        tree: &BlockTree,
        applied_tip: &TipSnapshot,
    ) -> Option<NodeId> {
        let active_tip = tree.tip()?;
        Self::is_ancestor_at_height(
            tree,
            applied_tip.tip_id,
            applied_tip.height,
            active_tip.tip_id,
        )
        .then_some(active_tip.tip_id)
    }

    fn discard_inadmissible_header_bodies(
        &self,
        invalid: &[(Hash256, Option<bitcoin_rs_p2p::connection::PeerSource>)],
    ) {
        let blamed: Vec<bitcoin_rs_p2p::connection::PeerSource> = invalid
            .iter()
            .filter_map(|(_, source)| *source)
            .filter(|source| {
                if self.peer_table.disconnect_source(*source) {
                    self.clear_header_request_for(*source);
                    true
                } else {
                    false
                }
            })
            .collect();
        let mut scheduler = self.scheduler.lock();
        for (hash, _) in invalid {
            scheduler.stager.discard(hash);
        }
        for source in &blamed {
            scheduler
                .window
                .mark_peer_unresponsive(*source, Instant::now());
        }
        tracing::debug!(
            discarded = invalid.len(),
            "block sync: discarded bodies with inadmissible headers"
        );
    }

    fn admit_staged_headers(&self) {
        let unadmitted: Vec<(
            Hash256,
            Header,
            Option<bitcoin_rs_p2p::connection::PeerSource>,
        )> = {
            let tree = self.chain.block_tree();
            let scheduler = self.scheduler.lock();
            scheduler
                .stager
                .staged_headers()
                .filter(|(hash, _, _)| tree.lookup(*hash).is_none())
                .collect()
        };
        let mut missing_parent = false;
        let mut credit_refresh_needed = false;
        let mut invalid: Vec<(Hash256, Option<bitcoin_rs_p2p::connection::PeerSource>)> =
            Vec::new();
        for (hash, header, source) in unadmitted {
            let Some(admission) = self.route_headers_batch(&[header], source, false, 1) else {
                continue;
            };
            match admission {
                HeaderAdmission::Accepted {
                    announced_tip: Some(tip_hash),
                    active_height,
                    demoted_tip,
                    ..
                } => {
                    self.record_admitted_tips(demoted_tip, Some(tip_hash), source);
                    if let Some(source) =
                        source.filter(|source| self.peer_table.is_current(*source))
                    {
                        self.peer_table
                            .note_announced_tip(source, tip_hash, active_height);
                        credit_refresh_needed = true;
                    }
                }
                HeaderAdmission::Rejected(
                    ChainError::MissingParent { .. } | ChainError::NoCommonAncestor { .. },
                ) => {
                    missing_parent = true;
                }
                HeaderAdmission::Rejected(error) if is_peer_fault(&error) => {
                    invalid.push((hash, source));
                }
                _ => {}
            }
        }
        if !invalid.is_empty() {
            self.discard_inadmissible_header_bodies(&invalid);
        }
        self.resolve_owned_body_fetches();
        if credit_refresh_needed {
            self.refresh_active_peer_credit();
        }
        if missing_parent {
            self.request_headers_from_eligible();
        }
    }

    fn recheck_staged_gates(&self) {
        let resolved: Vec<Hash256> = {
            let tree = self.chain.block_tree();
            let scheduler = self.scheduler.lock();
            scheduler
                .stager
                .gate_pending_hashes()
                .filter(|hash| tree.lookup(*hash).is_some())
                .collect()
        };
        if resolved.is_empty() {
            return;
        }
        let chain_tip = self.chain.chain_tip();
        let applied_tip = self.chain.applied_tip();
        let minimum_chain_work = self.chain.network().minimum_chain_work();
        let tree = self.chain.block_tree();
        let switch_pending = match (chain_tip.as_deref(), applied_tip.as_deref()) {
            (Some(tip), Some(applied)) => tree
                .lookup(applied.hash)
                .is_none_or(|id| tree.node_at_height_from(tip.tip_id, applied.height) != Some(id)),
            _ => false,
        };
        let mut scheduler = self.scheduler.lock();
        let mut discarded = 0_usize;
        for hash in resolved {
            if scheduler.window.contains_pending(&hash)
                || unrequested_body_admissible(
                    &tree,
                    hash,
                    chain_tip.as_deref(),
                    applied_tip.as_deref(),
                    minimum_chain_work,
                )
            {
                scheduler.stager.clear_gate_pending(&hash);
                continue;
            }
            let on_tip_branch = chain_tip.as_deref().is_some_and(|tip| {
                tree.lookup(hash)
                    .and_then(|id| tree.node(id).ok().map(|node| (id, node.height)))
                    .is_some_and(|(id, height)| {
                        tree.node_at_height_from(tip.tip_id, height) == Some(id)
                    })
            });
            if switch_pending && on_tip_branch {
                continue;
            }
            scheduler.stager.discard(&hash);
            discarded = discarded.saturating_add(1);
        }
        if discarded > 0 {
            tracing::debug!(
                discarded,
                "block sync: discarded staged bodies that resolved inadmissible"
            );
        }
    }

    pub(super) fn buffer_received_block_chunk(
        &self,
        blocks: &mut Vec<InboundBlock>,
        next_expected_hash: Option<Hash256>,
    ) -> usize {
        let chain_tip = self.chain.chain_tip();
        let applied_tip = self.chain.applied_tip();
        let minimum_chain_work = self.chain.network().minimum_chain_work();
        {
            let tree = self.chain.block_tree();
            let scheduler = self.scheduler.lock();
            blocks.retain(|inbound| {
                let hash = Hash256::from(inbound.payload().block_hash());
                if scheduler.window.contains_pending(&hash)
                    || inbound.source.is_some_and(|source| {
                        scheduler
                            .window
                            .hedge_body_request(source, hash)
                            .is_some_and(HedgeBodyRequest::is_warm)
                            || scheduler.deferred_body_fetch_index(source, hash).is_some()
                    })
                {
                    return true;
                }
                if is_behind_applied(&tree, hash, applied_tip.as_deref()) {
                    return scheduler.stager.contains(&hash)
                        || scheduler.window.has_live_front_hedge(&hash);
                }
                scheduler.stager.contains(&hash)
                    || unrequested_body_admissible(
                        &tree,
                        hash,
                        chain_tip.as_deref(),
                        applied_tip.as_deref(),
                        minimum_chain_work,
                    )
            });
        }
        let bindings: Vec<_> = blocks
            .iter()
            .map(|inbound| self.chain.check_body_binding(inbound.payload()))
            .collect();
        let now = Instant::now();
        let mut processed = 0;
        let mut retry_count = 0_u64;
        for (inbound, binding) in blocks.drain(..).zip(bindings) {
            let original_source = inbound.source;
            let outcome = {
                let tree = self.chain.block_tree();
                let chain_tip = self.chain.chain_tip();
                let applied_tip = self.chain.applied_tip();
                let context = DeliveryContext {
                    tree: &tree,
                    chain_tip: chain_tip.as_deref(),
                    applied_tip: applied_tip.as_deref(),
                    minimum_chain_work,
                    next_expected_hash,
                    now,
                };
                let mut inbound = Some(inbound);
                let mut outcome = DeliveryOutcome::Ignored;
                let mut apply = |source| {
                    if let Some(inbound) = inbound.take() {
                        outcome = Self::apply_block_delivery(
                            &mut self.scheduler.lock(),
                            inbound,
                            source,
                            &binding,
                            &context,
                            &mut retry_count,
                        );
                    }
                };
                if !original_source.is_some_and(|source| {
                    self.peer_table.with_current(source, || apply(Some(source)))
                }) {
                    apply(None);
                }
                outcome
            };
            match outcome {
                DeliveryOutcome::Ignored => {}
                DeliveryOutcome::Processed => processed += 1,
                DeliveryOutcome::RejectedOwner(hash) => {
                    processed += 1;
                    retry_count = retry_count.saturating_add(1);
                    if let Some(source) = original_source
                        && self.peer_table.disconnect_source(source)
                    {
                        self.scheduler
                            .lock()
                            .window
                            .mark_peer_unresponsive(source, now);
                        tracing::warn!(peer_addr = ?source.endpoint, %hash, "block sync: peer served mutated block body; disconnecting");
                    }
                }
            }
        }
        if retry_count > 0 {
            metrics::counter!("node.sync.retry_count").increment(retry_count);
        }
        processed
    }

    fn apply_block_delivery(
        scheduler: &mut SchedulerState,
        mut inbound: InboundBlock,
        source: Option<PeerSource>,
        binding: &Result<(), SyncChainError>,
        context: &DeliveryContext<'_>,
        retry_count: &mut u64,
    ) -> DeliveryOutcome {
        let payload = inbound.payload();
        let hash = Hash256::from(payload.block_hash());
        let deferred = source.and_then(|source| scheduler.deferred_body_fetch_index(source, hash));
        let SchedulerState {
            window,
            stager,
            body_unavailable,
            owned_body_fetches,
            ..
        } = scheduler;
        window.reconcile_warm_hedge_branch(
            context.chain_tip,
            context.applied_tip,
            context.tree,
            source
                .filter(|_| binding.is_ok())
                .map(|source| (source, hash)),
            context.now,
        );
        let pending_owner = window.pending_owner(&hash);
        let hedge_request = source.and_then(|source| window.hedge_body_request(source, hash));
        let answer = source.filter(|source| {
            pending_owner == Some(*source) || hedge_request.is_some() || deferred.is_some()
        });
        let live_hedge = window.has_live_front_hedge(&hash);
        let warm_request = hedge_request.is_some_and(HedgeBodyRequest::is_warm);
        let needed = pending_owner.is_some() || deferred.is_some() || (warm_request && live_hedge);
        let already_staged = stager.contains(&hash);
        let applied = is_behind_applied(context.tree, hash, context.applied_tip);
        if !needed
            && !warm_request
            && !already_staged
            && (applied
                || !unrequested_body_admissible(
                    context.tree,
                    hash,
                    context.chain_tip,
                    context.applied_tip,
                    context.minimum_chain_work,
                ))
        {
            return DeliveryOutcome::Ignored;
        }
        if let Err(error) = binding {
            if already_staged && answer.is_none() {
                metrics::counter!("node.sync.duplicate_deliveries").increment(1);
                return DeliveryOutcome::Processed;
            }
            metrics::counter!("node.sync.body_binding_drops").increment(1);
            let witness_items = if payload.tx_count() > 0 && payload.tx(0).input_count() > 0 {
                payload.tx(0).witness_item_count(0)
            } else {
                0
            };
            let witness_first_bytes = if witness_items > 0 {
                payload.tx(0).witness_item(0, 0).len()
            } else {
                0
            };
            tracing::warn!(
                %hash, %error, ?source,
                serialized_bytes = payload.bytes().len(),
                transactions = payload.tx_count(),
                coinbase_witness_items = witness_items,
                coinbase_witness_first_bytes = witness_first_bytes,
                "block sync: body/header binding failed; rejecting delivery"
            );
            return match window.reject_delivery(hash, source, context.now) {
                RejectDelivery::ReleasedPending => DeliveryOutcome::RejectedOwner(hash),
                RejectDelivery::DiscardedUnsolicited => DeliveryOutcome::Processed,
            };
        }
        if let Some(index) = deferred {
            owned_body_fetches.remove(index);
        }
        if let Some(source) = answer {
            window.note_request_answered(source, hash, context.now);
        }
        if applied {
            window.retire_applied_delivery(hash, source, context.now);
            stager.retire_applied(&hash);
            if let Some(source) = source {
                body_unavailable.clear(source, hash);
            }
            return DeliveryOutcome::Ignored;
        }
        if warm_request && !needed {
            return DeliveryOutcome::Ignored;
        }

        let gate_pending = !needed && !already_staged && context.tree.lookup(hash).is_none();
        let staged = if already_staged {
            StagedBlock::AlreadyStaged
        } else {
            if !needed && stager.count_headroom() == 0 {
                tracing::debug!("block sync: refused unrequested body at the staging count budget");
                return DeliveryOutcome::Ignored;
            }
            if gate_pending && stager.gate_pending_count() >= MAX_UNRESOLVED_STAGED_BODIES {
                tracing::debug!("block sync: refused unresolved body at the gate-pending quota");
                return DeliveryOutcome::Ignored;
            }
            let memory_credit = inbound.memory_credit.take();
            stager.insert_with_credit(
                hash,
                context.next_expected_hash,
                inbound.into_payload(),
                source,
                context.now,
                memory_credit,
            )
        };
        match staged {
            StagedBlock::AlreadyStaged => {
                metrics::counter!("node.sync.duplicate_deliveries").increment(1);
                if pending_owner.is_some() {
                    window.release_pending(&hash, context.now);
                }
                if let Some(source) = source {
                    body_unavailable.clear(source, hash);
                    window.credit_duplicate_delivery(hash, source);
                }
            }
            StagedBlock::Memory { bytes, dropped } => {
                if gate_pending {
                    stager.set_gate_pending(&hash);
                }
                window.mark_received_from(hash, bytes, source, context.now);
                if let Some(source) = source {
                    body_unavailable.clear(source, hash);
                }
                for dropped_hash in dropped {
                    let height = context
                        .tree
                        .lookup(dropped_hash)
                        .and_then(|node_id| context.tree.node(node_id).ok())
                        .map(|node| node.height);
                    window.requeue_for_retry(&dropped_hash, height, context.now);
                    *retry_count = retry_count.saturating_add(1);
                }
            }
            StagedBlock::DroppedForRetry { hash } => {
                window.requeue_for_retry(&hash, None, context.now);
                *retry_count = retry_count.saturating_add(1);
                tracing::warn!(%hash, "block sync: received block buffer full; dropping block for retry");
            }
        }
        DeliveryOutcome::Processed
    }

    pub(crate) fn staged_image_reclaimer(
        self: &Arc<Self>,
        budget: &Arc<crate::budget::NodeBudget>,
    ) -> Arc<dyn BudgetReclaimer> {
        Arc::new(StagedImageReclaimer {
            sync: Arc::downgrade(self),
            budget: Arc::downgrade(budget),
        })
    }

    /// The current frontier remains staged, and evicted known-header bodies remain requestable.
    pub(super) fn reclaim_staged_for_ingress(
        &self,
        bytes: u64,
        budget: &crate::budget::NodeBudget,
    ) -> u64 {
        let expected = self.next_expected_block_hash();
        let target = usize::try_from(bytes).unwrap_or(usize::MAX);
        let charged =
            || budget.charged_bytes(bitcoin_rs_storage::budget::BudgetOwner::StagedImages);
        let (evicted, progress) = {
            let mut scheduler = self.scheduler.lock();
            scheduler
                .stager
                .evict_for_reclaim(expected, target, charged)
        };
        let tree = self.chain.block_tree();
        let now = Instant::now();
        if !evicted.is_empty() {
            let mut scheduler = self.scheduler.lock();
            for hash in &evicted {
                let height = tree
                    .lookup(*hash)
                    .and_then(|node_id| tree.node(node_id).ok())
                    .map(|node| node.height);
                scheduler.window.requeue_for_retry(hash, height, now);
            }
        }
        let mut freed = progress.released_bytes;
        let consumed = freed.max(progress.evicted_bytes);
        if consumed < bytes {
            let remaining = usize::try_from(bytes - consumed).unwrap_or(usize::MAX);
            let mut historical = self.historical.lock();
            freed =
                freed.saturating_add(historical.evict_for_reclaim(remaining, now, &tree, charged));
        }
        freed
    }
}

struct StagedImageReclaimer {
    sync: Weak<BlockSync>,
    budget: Weak<crate::budget::NodeBudget>,
}

impl BudgetReclaimer for StagedImageReclaimer {
    fn reclaim(&self, bytes: u64) -> u64 {
        let (Some(sync), Some(budget)) = (self.sync.upgrade(), self.budget.upgrade()) else {
            return 0;
        };
        sync.reclaim_staged_for_ingress(bytes, &budget)
    }
}

fn is_behind_applied(tree: &BlockTree, hash: Hash256, applied_tip: Option<&TipSnapshot>) -> bool {
    let Some(applied) = applied_tip else {
        return false;
    };
    let Some(node_id) = tree.lookup(hash) else {
        return false;
    };
    let Ok(node) = tree.node(node_id) else {
        return false;
    };
    if node.height > applied.height {
        return false;
    }
    BlockSync::indexed_applied_ancestry_tip(tree, applied)
        .or_else(|| tree.lookup(applied.hash))
        .is_some_and(|tip_id| tree.node_at_height_from(tip_id, node.height) == Some(node_id))
}

/// Whether a body that no connection has in flight may stage: Core's `AcceptBlock`
/// acceptance for `fRequested == false` (validation.cpp), plus an
/// active-branch clause.
///
/// INVARIANT: reads only the tree and the two tip snapshots.
pub(super) fn unrequested_body_admissible(
    tree: &BlockTree,
    hash: Hash256,
    chain_tip: Option<&TipSnapshot>,
    applied_tip: Option<&TipSnapshot>,
    minimum_chain_work: [u8; 32],
) -> bool {
    let Some(node_id) = tree.lookup(hash) else {
        return true;
    };
    let Ok(node) = tree.node(node_id) else {
        return true;
    };
    let Some(chain_tip) = chain_tip else {
        return false;
    };
    let max_height = applied_tip.map_or(CORE_REORG_SAFETY_MARGIN - 1, |tip| {
        tip.height.saturating_add(CORE_REORG_SAFETY_MARGIN)
    });
    let node_work: [u8; 32] = node.chainwork.to_be_bytes();
    tree.node_at_height_from(chain_tip.tip_id, node.height) == Some(node_id)
        && applied_tip.is_none_or(|tip| node.chainwork >= tip.chainwork)
        && node_work >= minimum_chain_work
        && node.height <= max_height
}
