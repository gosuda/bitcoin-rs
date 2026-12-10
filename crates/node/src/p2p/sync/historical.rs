use std::time::Instant;

use bitcoin::hashes::Hash as _;
use bitcoin::p2p::message_blockdata::Inventory;
use bitcoin_rs_chain::chain::{BlockTree, TipSnapshot};
use bitcoin_rs_consensus::primitives::Hash256;

use super::BlockSync;
use super::chain::HistoricalAdvance;
use crate::p2p::block_stager::StagedBlock;
use crate::p2p::download_window::{
    BlockDownloadPolicy, DownloadWindow, RefusalFilter, SyncBudget, servable_floor,
    serves_requested_height,
};
use crate::p2p::{BlockStager, InboundBlock, Message};

pub(super) struct HistoricalDownload {
    pub(super) window: DownloadWindow,
    pub(super) stager: BlockStager,
    budget: SyncBudget,
    next_expected: Option<Hash256>,
}

impl HistoricalDownload {
    pub(super) fn new(mut budget: SyncBudget) -> Self {
        budget.max_pending_blocks = budget.max_pending_blocks.min(32);
        budget.max_received_blocks = budget.max_received_blocks.min(32);
        budget.max_pending_bytes = budget.max_pending_bytes.min(64 * 1024 * 1024);
        budget.max_received_bytes = budget.max_received_bytes.min(64 * 1024 * 1024);
        budget.max_peer_inflight = budget.max_peer_inflight.min(16);
        budget.fanout_peer_inflight = budget.fanout_peer_inflight.min(16);
        Self {
            window: DownloadWindow::new(budget),
            stager: BlockStager::new(budget),
            budget,
            next_expected: None,
        }
    }

    fn clear(&mut self) {
        if self.next_expected.is_some() {
            *self = Self::new(self.budget);
        }
    }

    /// Evict staged bodies the frontier does not protect and requeue them.
    pub(super) fn evict_for_reclaim(
        &mut self,
        bytes: usize,
        now: Instant,
        tree: &BlockTree,
        charged: impl Fn() -> u64,
    ) -> u64 {
        let (evicted, progress) = self
            .stager
            .evict_for_reclaim(self.next_expected, bytes, charged);
        for hash in &evicted {
            let height = tree
                .lookup(*hash)
                .and_then(|node_id| tree.node(node_id).ok())
                .map(|node| node.height);
            self.window.requeue_for_retry(hash, height, now);
        }
        progress.released_bytes
    }
}

impl BlockSync {
    pub(super) fn advance_historical(&self) {
        let _work = self.historical_work.lock();
        for connected in 0..=8 {
            let required = match self.chain.advance_historical() {
                Ok(required) => required,
                Err(error) => {
                    tracing::error!(%error, "historical validation stopped");
                    self.historical.lock().clear();
                    return;
                }
            };
            let (height, hash) = match required {
                HistoricalAdvance::Complete => {
                    self.historical.lock().clear();
                    return;
                }
                HistoricalAdvance::ReplayPending => return,
                HistoricalAdvance::MissingBody { height, hash } => (height, hash),
            };
            let staged = {
                let tree = self.chain.block_tree();
                let mut historical = self.historical.lock();
                historical.next_expected = Some(hash);
                let HistoricalDownload { window, stager, .. } = &mut *historical;
                window.retire_before(stager, height, &tree, Instant::now());
                if connected == 8 {
                    None
                } else {
                    stager.drain_expected_prefix(&[hash]).pop()
                }
            };
            let Some(staged) = staged else {
                self.request_historical(height, Instant::now());
                return;
            };
            if let Err(error) = self.chain.connect_historical(staged.payload()) {
                tracing::warn!(%error, "historical validation stopped");
                self.historical.lock().clear();
                return;
            }
        }
    }

    pub(super) fn request_historical(&self, height: u32, now: Instant) {
        let Some(base_hash) = self.chain.historical_base() else {
            return;
        };
        let policy = BlockDownloadPolicy {
            ibd: self.ibd.clone(),
            network: self.chain.network(),
            requested_height: height,
        };
        let live = self
            .peer_table
            .usable_peers()
            .into_iter()
            .filter_map(|session| {
                let info = session.info?;
                Some((session.lease.source(session.endpoint), info))
            })
            .collect::<Vec<_>>();
        let mut peers = live
            .iter()
            .filter(|(_, info)| serves_requested_height(info, &policy))
            .collect::<Vec<_>>();
        {
            let mut historical = self.historical.lock();
            let HistoricalDownload { window, stager, .. } = &mut *historical;
            window.retain_owned_by(|owner| live.iter().any(|(source, _)| source == owner));
            for hash in stager.prune_expired(now) {
                window.requeue_for_retry(&hash, Some(height), now);
            }
            window.set_fanout_eligible_peers(peers.len(), now);
            peers.sort_by_key(|(source, _)| window.peer_has_expired_pending(*source, now));
        }
        for (source, info) in peers {
            let tree = self.chain.block_tree();
            let Some(base_id) = tree.lookup(base_hash) else {
                return;
            };
            let Ok(base) = tree.node(base_id) else {
                return;
            };
            let tip = TipSnapshot {
                tip_id: base_id,
                hash: base.hash,
                height: base.height,
                chainwork: base.chainwork,
                chain_tx_count: base.chain_tx_count,
            };
            let refused = self
                .scheduler
                .lock()
                .body_unavailable
                .refused_hashes(*source, now);
            let request = {
                let mut historical = self.historical.lock();
                let HistoricalDownload { window, stager, .. } = &mut *historical;
                if window.peer_in_staller_cooldown(*source, now) {
                    continue;
                }
                let is_refused = |hash| refused.contains(&hash);
                let mut refusals = RefusalFilter::new(&is_refused);
                window.next_peer_request_allowing_retry(
                    stager,
                    *source,
                    &tip,
                    height,
                    u32::try_from(info.best_known_height).unwrap_or(0),
                    servable_floor(info, &policy),
                    &tree,
                    now,
                    &mut refusals,
                )
            };
            drop(tree);
            let Some(request) = request else {
                continue;
            };

            let inventory = request
                .entries()
                .map(|(_, hash)| {
                    Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array(hash.to_le_bytes()))
                })
                .collect();
            let _receiver_gone =
                self.peer_table
                    .send_then(*source, Message::GetData(inventory), || {
                        let mut historical = self.historical.lock();
                        let HistoricalDownload { window, stager, .. } = &mut *historical;
                        window.mark_requested(stager, &request, *source, now);
                    });
        }
    }

    pub(super) fn receive_historical(&self, inbound: InboundBlock) -> Option<InboundBlock> {
        let _work = self.historical_work.lock();
        let hash = inbound.payload().block_hash().0;
        let Some(source) = inbound.source else {
            return Some(inbound);
        };
        if self.historical.lock().window.pending_owner(&hash) != Some(source) {
            return Some(inbound);
        }
        let binding = self.chain.check_body_binding(inbound.payload());
        let tree = self.chain.block_tree();
        let chain_tip = self.chain.chain_tip();
        let applied_tip = self.chain.applied_tip();
        let now = Instant::now();
        let mut inbound = Some(inbound);
        let current = self.peer_table.with_current(source, || {
            let mut historical = self.historical.lock();
            let HistoricalDownload {
                window,
                stager,
                next_expected,
                ..
            } = &mut *historical;
            if window.pending_owner(&hash) != Some(source) {
                return;
            }
            let Some(mut inbound) = inbound.take() else {
                return;
            };
            if let Err(error) = binding {
                tracing::warn!(%error, "historical body rejected");
                window.reject_delivery(hash, Some(source), now);
                window.mark_peer_unresponsive(source, now);
                return;
            }
            {
                let mut scheduler = self.scheduler.lock();
                scheduler.window.reconcile_warm_hedge_branch(
                    chain_tip.as_deref(),
                    applied_tip.as_deref(),
                    &tree,
                    None,
                    now,
                );
                if let Some(index) = scheduler.deferred_body_fetch_index(source, hash) {
                    scheduler.owned_body_fetches.remove(index);
                }
                if scheduler.window.pending_owner(&hash) == Some(source) {
                    scheduler.window.credit_duplicate_delivery(hash, source);
                    if scheduler.stager.contains(&hash) {
                        scheduler.window.release_pending(&hash, now);
                    } else {
                        scheduler.window.requeue_for_retry(&hash, None, now);
                    }
                }
                scheduler.body_unavailable.clear(source, hash);
                scheduler.window.note_request_answered(source, hash, now);
            }
            let memory_credit = inbound.memory_credit.take();
            match stager.insert_with_credit(
                hash,
                *next_expected,
                inbound.into_payload(),
                Some(source),
                now,
                memory_credit,
            ) {
                StagedBlock::Memory { bytes, dropped } => {
                    window.mark_received_from(hash, bytes, Some(source), now);
                    for hash in dropped {
                        window.requeue_for_retry(&hash, None, now);
                    }
                }
                StagedBlock::AlreadyStaged => {
                    window.release_pending(&hash, now);
                }
                StagedBlock::DroppedForRetry { hash } => {
                    window.requeue_for_retry(&hash, None, now);
                }
            }
        });
        if current { inbound } else { None }
    }
}
