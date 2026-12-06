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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoricalDownloadLimits {
    pub max_pending_blocks: usize,
    pub max_received_blocks: usize,
    pub max_pending_bytes: usize,
    pub max_received_bytes: usize,
    pub max_peer_inflight: usize,
    pub connect_batch: usize,
}

impl Default for HistoricalDownloadLimits {
    fn default() -> Self {
        Self {
            max_pending_blocks: 32,
            max_received_blocks: 32,
            max_pending_bytes: 64 * 1024 * 1024,
            max_received_bytes: 64 * 1024 * 1024,
            max_peer_inflight: 16,
            connect_batch: 8,
        }
    }
}

pub(super) struct HistoricalDownload {
    pub(super) window: DownloadWindow,
    pub(super) stager: BlockStager,
    budget: SyncBudget,
    connect_batch: usize,
    next_expected: Option<Hash256>,
}

impl HistoricalDownload {
    pub(super) fn new(mut budget: SyncBudget) -> Self {
        let defaults = HistoricalDownloadLimits::default();
        budget.max_pending_blocks = budget.max_pending_blocks.min(defaults.max_pending_blocks);
        budget.max_received_blocks = budget.max_received_blocks.min(defaults.max_received_blocks);
        budget.max_pending_bytes = budget.max_pending_bytes.min(defaults.max_pending_bytes);
        budget.max_received_bytes = budget.max_received_bytes.min(defaults.max_received_bytes);
        budget.max_peer_inflight = budget.max_peer_inflight.min(defaults.max_peer_inflight);
        budget.fanout_peer_inflight = budget.fanout_peer_inflight.min(defaults.max_peer_inflight);
        Self {
            window: DownloadWindow::new(budget),
            stager: BlockStager::new(budget),
            budget,
            connect_batch: defaults.connect_batch,
            next_expected: None,
        }
    }

    pub(super) fn with_limits(
        mut budget: SyncBudget,
        byte_ceiling: usize,
        limits: HistoricalDownloadLimits,
    ) -> Self {
        let connect_batch = limits.connect_batch.max(1);
        budget.max_pending_blocks = limits.max_pending_blocks.max(1);
        budget.max_received_blocks = limits.max_received_blocks.max(1);
        budget.max_pending_bytes = limits.max_pending_bytes.max(1024 * 1024);
        budget.max_received_bytes = limits.max_received_bytes.max(1024 * 1024);
        budget.max_peer_inflight = limits.max_peer_inflight.max(1);
        budget.fanout_peer_inflight = limits.max_peer_inflight.max(1);
        budget = budget.with_byte_ceiling(byte_ceiling);
        Self {
            window: DownloadWindow::new(budget),
            stager: BlockStager::new(budget),
            budget,
            connect_batch,
            next_expected: None,
        }
    }

    fn clear(&mut self) {
        if self.next_expected.is_some() {
            *self = Self {
                window: DownloadWindow::new(self.budget),
                stager: BlockStager::new(self.budget),
                budget: self.budget,
                connect_batch: self.connect_batch,
                next_expected: None,
            };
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
        let connect_limit = self.historical.lock().connect_batch.max(1);
        for connected in 0..=connect_limit {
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
                if connected == connect_limit {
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

    pub(super) fn receive_historical(&self, mut inbound: InboundBlock) -> Option<InboundBlock> {
        let _work = self.historical_work.lock();
        let hash = inbound.payload().block_hash().0;
        let Some(source) = inbound.source else {
            return Some(inbound);
        };
        if self.historical.lock().window.pending_owner(&hash) != Some(source) {
            return Some(inbound);
        }
        if !self.peer_table.is_current(source) {
            return None;
        }
        let now = Instant::now();
        if let Err(error) = self.chain.check_body_binding(inbound.payload()) {
            tracing::warn!(%error, "historical body rejected");
            let mut historical = self.historical.lock();
            historical.window.reject_delivery(hash, Some(source), now);
            historical.window.mark_peer_unresponsive(source, now);
            return None;
        }
        {
            let mut historical = self.historical.lock();
            let HistoricalDownload {
                window,
                stager,
                next_expected,
                ..
            } = &mut *historical;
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
        }
        self.scheduler.lock().body_unavailable.clear(source, hash);
        None
    }
}
