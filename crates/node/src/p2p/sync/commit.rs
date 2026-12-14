use super::BlockSync;
use super::EPOCH_IDLE_CLOSE;
use super::ExpectedApplyCache;
use super::ExpectedBlockHashes;
use super::OpenEpoch;
use super::SchedulerState;
use bitcoin_rs_chain::WindowApplyDisposition;
use bitcoin_rs_consensus::primitives::{BlockImage, Hash256};
use core::sync::atomic::Ordering;
use std::time::Instant;
use std::vec::Vec;

use crate::p2p::block_stager::DrainedBlock;
use crate::sync::WindowStop;

pub(super) fn restore_split(stopped: usize, chunk_len: usize) -> usize {
    if stopped < chunk_len {
        stopped.saturating_add(1)
    } else {
        stopped
    }
}

struct CommitWindowErrorOutcome {
    stopped: usize,
    failed_hash: Option<Hash256>,
    restore_from: usize,
    failed_delivery: Option<(Option<bitcoin_rs_p2p::connection::PeerSource>, Hash256)>,
}

impl BlockSync {
    pub(super) fn punish_permanent_delivery_source(
        &self,
        source: Option<bitcoin_rs_p2p::connection::PeerSource>,
        hash: bitcoin_rs_consensus::primitives::Hash256,
    ) {
        let Some(source) = source else {
            return;
        };
        if !self.peer_table.disconnect_source(source) {
            return;
        }
        self.clear_header_request_for(source);
        self.scheduler
            .lock()
            .window
            .mark_peer_unresponsive(source, Instant::now());
        metrics::counter!("node.sync.invalid_block_disconnects").increment(1);
        tracing::warn!(
            peer_addr = ?source.endpoint,
            %hash,
            "block sync: disconnected the connection that delivered a consensus-invalid block"
        );
    }

    pub(super) fn note_fatal_settlement(
        &self,
        stopped: usize,
        source: &(dyn core::error::Error + Send + Sync),
    ) {
        tracing::error!(
            applied = stopped,
            error = %source,
            "block sync: chain transition could not be settled; \
             chainstate is closed for recovery and node shutdown was requested"
        );
    }

    pub(super) fn apply_buffered_blocks(
        &self,
        next_expected_hash: Option<Hash256>,
    ) -> (usize, usize) {
        let mut open = self.open_epoch.lock();
        if self.chain.closed_for_recovery() {
            metrics::counter!("node.sync.apply_halted_ticks").increment(1);
            return (0, 0);
        }
        if !self.applied_is_chain_ancestor() {
            return (0, 0);
        }
        let Some(staged_count) = self
            .scheduler
            .lock()
            .stager
            .ready_received_len(next_expected_hash)
        else {
            return (0, 0);
        };
        let started = Instant::now();
        let (drained, expected_len) = self.drain_blocks_for_apply(staged_count);
        if drained.is_empty() {
            return (0, 0);
        }
        let mut applied_hashes = ExpectedBlockHashes::with_capacity(expected_len);
        let held = open.blocks.len();
        if held == 0 {
            self.epoch_close_wanted.store(false, Ordering::Release);
        }
        open.blocks.extend(drained);
        let connected = {
            let payloads: Vec<&BlockImage> =
                open.blocks.iter().map(DrainedBlock::payload).collect();
            self.chain.connect_window(&payloads)
        };
        let (applied, failed, failed_hash, failed_disposition, evicted) = match connected {
            Ok(durable) => {
                applied_hashes.extend(open.blocks[held..].iter().map(|block| block.hash));
                let total = open.blocks.len();
                let durable = durable.min(total);
                self.credit_committed_blocks(&open.blocks[..durable]);
                open.blocks.drain(..durable);
                open.last_connect = Some(Instant::now());
                (total - held, 0, None, None, Vec::new())
            }
            Err(error) => {
                let outcome = self.handle_commit_window_error(
                    &error,
                    &open.blocks,
                    held,
                    &mut applied_hashes,
                );
                let evicted = self.scheduler.lock().stager.restore_many(
                    next_expected_hash,
                    open.blocks.drain(outcome.restore_from..),
                );
                open.blocks.clear();
                if error.disposition == WindowApplyDisposition::Permanent {
                    self.purge_invalidated(&error.invalidated);
                    metrics::counter!("node.sync.invalidated_blocks")
                        .increment(u64::try_from(error.invalidated.len()).unwrap_or(u64::MAX));
                    if let Some((source, hash)) = outcome.failed_delivery {
                        self.punish_permanent_delivery_source(source, hash);
                    }
                }
                (
                    outcome.stopped.saturating_sub(held),
                    1,
                    outcome.failed_hash,
                    Some(error.disposition),
                    evicted,
                )
            }
        };
        if failed == 0
            && let Some(reason) = self.epoch_close_reason(&open)
        {
            self.close_open_epoch(&mut open, reason);
        }
        drop(open);
        self.finish_apply_buffered_blocks(
            &applied_hashes,
            failed_hash,
            failed_disposition,
            &evicted,
            started,
        );
        (applied, failed)
    }

    fn epoch_close_reason(&self, open: &OpenEpoch) -> Option<&'static str> {
        if !self.in_initial_block_download() {
            Some("initial block download ended")
        } else if self.epoch_close_wanted.swap(false, Ordering::AcqRel) {
            Some("staged-image reclaim")
        } else if open.blocks.is_empty() {
            None
        } else if self.chain.epoch_contended() {
            Some("transition waiter")
        } else if self.chain.connected_tip()?.hash == self.chain.chain_tip()?.hash {
            Some("verified header frontier")
        } else {
            None
        }
    }

    pub(crate) fn close_idle_epoch(&self, now: Instant) {
        let mut open = self.open_epoch.lock();
        let idle = open
            .last_connect
            .is_some_and(|last| now.saturating_duration_since(last) >= EPOCH_IDLE_CLOSE);
        if let Some(reason) = idle
            .then_some("idle")
            .or_else(|| self.epoch_close_reason(&open))
        {
            self.close_open_epoch(&mut open, reason);
        }
    }

    pub fn close_epoch_now(&self, reason: &'static str) {
        self.close_open_epoch(&mut self.open_epoch.lock(), reason);
    }

    pub(super) fn close_open_epoch(&self, open: &mut OpenEpoch, reason: &'static str) -> bool {
        open.last_connect = None;
        if open.blocks.is_empty() {
            return true;
        }
        log::debug!(
            "block sync: closing the live epoch of {} blocks: {reason}",
            open.blocks.len()
        );
        let payloads: Vec<&BlockImage> = open.blocks.iter().map(DrainedBlock::payload).collect();
        match self.chain.close_epoch(&payloads) {
            Ok(committed) => {
                self.credit_committed_blocks(&open.blocks[..committed]);
                open.blocks.clear();
                true
            }
            Err(error) if error.disposition == WindowApplyDisposition::Fatal => {
                self.note_fatal_settlement(error.applied, &error.source);
                open.blocks.clear();
                false
            }
            Err(error) => {
                open.last_connect = Some(Instant::now());
                log::warn!(
                    "block sync: the live epoch of {} blocks could not close yet: {}",
                    open.blocks.len(),
                    error.source
                );
                false
            }
        }
    }

    fn drain_blocks_for_apply(&self, staged_count: usize) -> (Vec<DrainedBlock>, usize) {
        self.drain_cached_expected_blocks(staged_count)
            .unwrap_or_else(|| {
                let horizon = self.expected_apply_horizon(staged_count);
                let cache = self.expected_block_hashes(horizon);
                let expected_len = cache.as_ref().map_or(0, |c| c.hashes.len());
                let mut scheduler = self.scheduler.lock();
                let drained = match cache.as_ref() {
                    Some(c) => scheduler.stager.drain_expected_prefix(&c.hashes),
                    None => Vec::new(),
                };
                if let Some(c) = cache {
                    scheduler.populate_expected_apply_cache(c);
                }
                (drained, expected_len)
            })
    }

    fn credit_committed_blocks(&self, committed: &[DrainedBlock]) {
        for source in committed.iter().filter_map(DrainedBlock::source) {
            self.peer_table.note_useful_block(source);
        }
    }

    fn handle_commit_window_error(
        &self,
        error: &WindowStop,
        chunk: &[DrainedBlock],
        held: usize,
        applied_hashes: &mut ExpectedBlockHashes,
    ) -> CommitWindowErrorOutcome {
        let stopped = error.applied.min(chunk.len());
        let blocker = chunk.get(stopped);
        let failed_delivery = blocker.map(|block| (block.source(), block.hash));
        let failed_hash = blocker.map(|b| b.hash);
        if error.disposition == WindowApplyDisposition::Fatal {
            self.note_fatal_settlement(stopped, &error.source);
        } else if let Some(blocker) = blocker {
            tracing::warn!(
                hash = %blocker.hash,
                error = %error.source,
                "block sync: failed to apply buffered block"
            );
        }
        self.credit_committed_blocks(&chunk[..stopped]);
        applied_hashes.extend(
            chunk
                .iter()
                .take(stopped)
                .skip(held)
                .map(|block| block.hash),
        );
        let restore_from = restore_split(stopped, chunk.len());
        CommitWindowErrorOutcome {
            stopped,
            failed_hash,
            restore_from,
            failed_delivery,
        }
    }
    fn finish_apply_buffered_blocks(
        &self,
        applied_hashes: &[Hash256],
        failed_hash: Option<Hash256>,
        failed_disposition: Option<WindowApplyDisposition>,
        evicted: &[Hash256],
        started: Instant,
    ) {
        if !applied_hashes.is_empty() || failed_hash.is_some() {
            let retryable = failed_disposition.is_some_and(|disposition| {
                disposition != WindowApplyDisposition::Permanent
                    && disposition != WindowApplyDisposition::Fatal
            });
            for hash in failed_hash
                .into_iter()
                .chain(evicted.iter().copied())
                .filter(|_| retryable)
            {
                let height = {
                    let tree = self.chain.block_tree();
                    tree.height_of_hash(hash)
                };
                self.scheduler
                    .lock()
                    .window
                    .requeue_for_retry(&hash, height, Instant::now());
            }
            self.advance_expected_apply_cache(applied_hashes, failed_hash.is_some());
            metrics::histogram!("node.sync.apply_buffered_blocks_seconds")
                .record(started.elapsed().as_secs_f64());
        }
    }

    pub(super) fn expected_apply_horizon(&self, staged_count: usize) -> usize {
        let max_pending_blocks = self.scheduler.lock().window.max_pending_blocks();
        staged_count.max(max_pending_blocks)
    }

    fn expected_block_hashes(&self, max_count: usize) -> Option<ExpectedApplyCache> {
        if max_count == 0 {
            return None;
        }
        let chain_tip = self.chain.chain_tip()?;
        let applied_tip = self.chain.connected_tip()?;
        let start_height = applied_tip.height.checked_add(1)?;
        if start_height > chain_tip.height {
            return None;
        }

        let max_offset = u32::try_from(max_count.saturating_sub(1)).unwrap_or(u32::MAX);
        let end_height = start_height
            .saturating_add(max_offset)
            .min(chain_tip.height);
        let capacity = usize::try_from(end_height.saturating_sub(start_height).saturating_add(1))
            .unwrap_or(max_count);
        let tree = self.chain.block_tree();
        let mut cursor = tree.node_at_height_from(chain_tip.tip_id, end_height)?;
        let mut hashes = ExpectedBlockHashes::with_capacity(capacity);
        let mut reached_start = false;
        while let Ok(node) = tree.node(cursor) {
            if node.height < start_height {
                break;
            }
            hashes.push(node.hash);
            if node.height == start_height {
                reached_start = true;
                break;
            }
            let Some(parent) = node.parent else {
                break;
            };
            cursor = parent;
        }
        if !reached_start {
            return None;
        }
        hashes.reverse();
        Some(ExpectedApplyCache {
            chain_tip_hash: chain_tip.hash,
            applied_tip_hash: applied_tip.hash,
            applied_tip_height: applied_tip.height,
            offset: 0,
            hashes,
        })
    }

    pub(super) fn drain_cached_expected_blocks(
        &self,
        max_count: usize,
    ) -> Option<(Vec<DrainedBlock>, usize)> {
        let chain_tip = self.chain.chain_tip()?;
        let applied_tip = self.chain.connected_tip()?;
        let mut scheduler = self.scheduler.lock();
        let SchedulerState {
            stager,
            expected_apply_cache,
            ..
        } = &mut *scheduler;
        let cache = expected_apply_cache.as_ref()?;
        if cache.chain_tip_hash != chain_tip.hash
            || cache.applied_tip_hash != applied_tip.hash
            || cache.applied_tip_height != applied_tip.height
        {
            *expected_apply_cache = None;
            return None;
        }
        let remaining = cache.hashes.len().saturating_sub(cache.offset);
        let expected_len = remaining.min(max_count);
        if expected_len == 0 {
            return None;
        }
        let expected_end = cache.offset.saturating_add(expected_len);
        let drained = stager.drain_expected_prefix(&cache.hashes[cache.offset..expected_end]);
        Some((drained, expected_len))
    }

    fn advance_expected_apply_cache(&self, applied_hashes: &[Hash256], failed: bool) {
        let mut scheduler = self.scheduler.lock();
        if failed || applied_hashes.is_empty() {
            if failed {
                scheduler.expected_apply_cache = None;
            }
            return;
        }
        if scheduler.expected_apply_cache.is_none() {
            return;
        }
        let Some(chain_tip) = self.chain.chain_tip() else {
            scheduler.expected_apply_cache = None;
            return;
        };
        let Some(applied_tip) = self.chain.connected_tip() else {
            scheduler.expected_apply_cache = None;
            return;
        };
        let Some(cache) = scheduler.expected_apply_cache.as_mut() else {
            return;
        };
        let applied_count = applied_hashes.len();
        let Some(expected_applied_height) = u32::try_from(applied_count)
            .ok()
            .and_then(|count| cache.applied_tip_height.checked_add(count))
        else {
            scheduler.expected_apply_cache = None;
            return;
        };
        if cache.chain_tip_hash != chain_tip.hash
            || cache.hashes.len().saturating_sub(cache.offset) < applied_count
            || cache.hashes[cache.offset..cache.offset.saturating_add(applied_count)]
                != *applied_hashes
            || applied_tip.height != expected_applied_height
            || applied_tip.hash != applied_hashes[applied_count - 1]
        {
            scheduler.expected_apply_cache = None;
            return;
        }
        cache.applied_tip_hash = applied_tip.hash;
        cache.applied_tip_height = applied_tip.height;
        cache.offset = cache.offset.saturating_add(applied_count);
        if cache.offset >= cache.hashes.len() {
            scheduler.expected_apply_cache = None;
        }
    }

    fn applied_is_chain_ancestor(&self) -> bool {
        let (Some(chain_tip), Some(applied_tip)) =
            (self.chain.chain_tip(), self.chain.connected_tip())
        else {
            return false;
        };
        let tree = self.chain.block_tree();
        Self::is_ancestor_at_height(
            &tree,
            applied_tip.tip_id,
            applied_tip.height,
            chain_tip.tip_id,
        )
    }

    pub(super) fn next_expected_block(&self) -> Option<(u32, Hash256)> {
        self.next_required_body()
            .map(|body| (body.height, body.hash))
    }

    pub(super) fn next_expected_block_hash(&self) -> Option<Hash256> {
        self.next_expected_block().map(|(_, hash)| hash)
    }
}
