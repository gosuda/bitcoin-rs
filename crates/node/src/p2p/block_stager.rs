use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Header};
use hashbrown::{HashMap, hash_map::Entry};

use crate::p2p::download_window::{StagedDelivery, SyncBudget};
use bitcoin_rs_p2p::connection::PeerSource;
use bitcoin_rs_p2p::inbound::block_memory::BlockMemoryCredit;

#[derive(Debug)]
pub(crate) struct BlockStager {
    budget: SyncBudget,
    received: HashMap<Hash256, ReceivedBlock>,
    received_order: VecDeque<Hash256>,
    received_bytes: usize,
    decoded_bytes: usize,
    retained_bytes_per_block: usize,
    next_received_deadline: Option<Instant>,
    received_blocks_high_water: usize,
    received_bytes_high_water: usize,
    retained_bytes_high_water: usize,
    gate_pending_count: usize,
}

#[derive(Debug, Default)]
pub(crate) struct ReclaimProgress {
    pub(crate) released_bytes: u64,
    pub(crate) evicted_bytes: u64,
}

#[derive(Debug)]
struct ReceivedBlock {
    payload: BlockImage,
    received_at: Instant,
    bytes: usize,
    decoded_bytes: usize,
    source: Option<PeerSource>,
    gate_pending: bool,
    credit: Option<BlockMemoryCredit>,
}

#[derive(Debug)]
pub(crate) struct DrainedBlock {
    pub hash: Hash256,
    payload: BlockImage,
    received_at: Instant,
    bytes: usize,
    source: Option<PeerSource>,
    gate_pending: bool,
    credit: Option<BlockMemoryCredit>,
}

impl DrainedBlock {
    #[must_use]
    pub(crate) const fn source(&self) -> Option<PeerSource> {
        self.source
    }

    #[must_use]
    pub(crate) const fn payload(&self) -> &BlockImage {
        &self.payload
    }
}

#[derive(Clone, Debug)]
pub(crate) enum StagedBlock {
    AlreadyStaged,
    Memory { bytes: usize, dropped: Vec<Hash256> },
    DroppedForRetry { hash: Hash256 },
}

impl BlockStager {
    #[must_use]
    pub(crate) fn new(budget: SyncBudget) -> Self {
        Self {
            budget,
            received: HashMap::with_capacity(budget.max_received_blocks),
            received_order: VecDeque::with_capacity(budget.max_received_blocks),
            received_bytes: 0,
            decoded_bytes: 0,
            retained_bytes_per_block: 0,
            next_received_deadline: None,
            received_blocks_high_water: 0,
            received_bytes_high_water: 0,
            retained_bytes_high_water: 0,
            gate_pending_count: 0,
        }
    }

    #[must_use]
    pub(crate) fn received_len(&self) -> usize {
        self.received.len()
    }

    #[must_use]
    pub(crate) fn received_bytes(&self) -> usize {
        self.received_bytes
    }

    #[must_use]
    pub(crate) const fn decoded_bytes(&self) -> usize {
        self.decoded_bytes
    }

    #[must_use]
    pub(crate) const fn retained_attributed_bytes(&self) -> usize {
        self.decoded_bytes.saturating_add(self.received_bytes)
    }

    #[must_use]
    pub(crate) const fn retained_attributed_bytes_high_water(&self) -> usize {
        self.retained_bytes_high_water
    }

    #[must_use]
    pub(crate) const fn received_high_water(&self) -> usize {
        self.received_blocks_high_water
    }

    #[must_use]
    pub(crate) const fn received_bytes_high_water(&self) -> usize {
        self.received_bytes_high_water
    }

    #[must_use]
    pub(crate) fn ready_received_len(&self, next_expected_hash: Option<Hash256>) -> Option<usize> {
        let received_len = self.received.len();
        if received_len == 0 {
            return None;
        }
        if let Some(next_expected_hash) = next_expected_hash
            && !self.received.contains_key(&next_expected_hash)
        {
            return None;
        }
        Some(received_len)
    }

    pub(crate) fn staged_hashes(&self) -> impl Iterator<Item = Hash256> + '_ {
        self.received.keys().copied()
    }

    #[cfg(test)]
    pub(crate) fn insert(
        &mut self,
        hash: Hash256,
        next_expected_hash: Option<Hash256>,
        payload: BlockImage,
        source: Option<PeerSource>,
        now: Instant,
    ) -> StagedBlock {
        self.insert_with_credit(hash, next_expected_hash, payload, source, now, None)
    }

    #[cfg(test)]
    pub(crate) fn insert_with_credit(
        &mut self,
        hash: Hash256,
        next_expected_hash: Option<Hash256>,
        payload: BlockImage,
        source: Option<PeerSource>,
        now: Instant,
        credit: Option<BlockMemoryCredit>,
    ) -> StagedBlock {
        self.insert_delivery(
            StagedDelivery {
                hash,
                next_expected_hash,
                payload,
                source,
                now,
                credit,
            },
            0,
        )
    }

    pub(super) fn insert_delivery(
        &mut self,
        delivery: StagedDelivery,
        reserved_bytes: usize,
    ) -> StagedBlock {
        let StagedDelivery {
            hash,
            next_expected_hash,
            payload,
            source,
            now,
            credit,
        } = delivery;
        let (wire_limit, retained_limit) = if Some(hash) == next_expected_hash {
            (
                self.budget.max_received_bytes,
                self.budget.max_retained_bytes,
            )
        } else {
            self.available_bytes()
        };
        let entry = match self.received.entry(hash) {
            Entry::Occupied(_) => return StagedBlock::AlreadyStaged,
            Entry::Vacant(entry) => entry,
        };
        let bytes = payload.bytes().len();
        if self.budget.max_received_blocks == 0 || bytes > wire_limit.saturating_sub(reserved_bytes)
        {
            return StagedBlock::DroppedForRetry { hash };
        }
        let decoded_bytes = payload.retained_heap_bytes();
        if bytes.saturating_add(decoded_bytes) > retained_limit.saturating_sub(reserved_bytes) {
            return StagedBlock::DroppedForRetry { hash };
        }

        entry.insert(ReceivedBlock {
            payload,
            received_at: now,
            bytes,
            decoded_bytes,
            source,
            gate_pending: false,
            credit,
        });
        self.received_order.push_back(hash);
        self.count_staged(bytes, decoded_bytes);
        self.received_blocks_high_water = self.received_blocks_high_water.max(self.received.len());
        self.received_bytes_high_water = self.received_bytes_high_water.max(self.received_bytes);
        self.track_received_deadline(now);

        let dropped = self.evict_if_over_budget(next_expected_hash);
        self.maybe_compact_received_order();

        StagedBlock::Memory { bytes, dropped }
    }

    #[must_use]
    pub(crate) fn contains(&self, hash: &Hash256) -> bool {
        self.received.contains_key(hash)
    }

    pub(crate) fn staged_source(&self, hash: &Hash256) -> Option<PeerSource> {
        self.received.get(hash).and_then(|entry| entry.source)
    }

    pub(crate) fn gate_pending_count(&self) -> usize {
        self.gate_pending_count
    }

    pub(crate) fn staged_headers(
        &self,
    ) -> impl Iterator<Item = (Hash256, Header, Option<PeerSource>)> + '_ {
        self.received
            .iter()
            .map(|(hash, entry)| (*hash, entry.payload.header(), entry.source))
    }

    #[must_use]
    pub(crate) fn staged_body(&self, hash: Hash256) -> Option<BlockImage> {
        self.received.get(&hash).map(|entry| entry.payload.clone())
    }

    pub(crate) fn retire_applied(&mut self, hash: &Hash256) -> bool {
        let removed = self.take_entry(hash).is_some();
        if self.received.is_empty() {
            self.received_order.clear();
            self.next_received_deadline = None;
        }
        removed
    }

    pub(crate) fn drain_expected_prefix(
        &mut self,
        expected_hashes: &[Hash256],
    ) -> Vec<DrainedBlock> {
        let mut drained = Vec::with_capacity(expected_hashes.len());
        for hash in expected_hashes {
            let Some(block) = self.take_entry(hash) else {
                break;
            };
            drained.push(block);
        }
        if self.received.is_empty() {
            self.received_order.clear();
            self.next_received_deadline = None;
        }
        drained
    }

    /// Returns the unprotected bodies evicted to keep the restored set within budget.
    pub(crate) fn restore_many(
        &mut self,
        next_expected_hash: Option<Hash256>,
        drained: impl IntoIterator<Item = DrainedBlock>,
    ) -> Vec<Hash256> {
        for drained in drained {
            let gate_pending = drained.gate_pending;
            let decoded_bytes = drained.payload.retained_heap_bytes();
            let previous = self.received.insert(
                drained.hash,
                ReceivedBlock {
                    payload: drained.payload,
                    received_at: drained.received_at,
                    bytes: drained.bytes,
                    decoded_bytes,
                    source: drained.source,
                    gate_pending,
                    credit: drained.credit,
                },
            );
            if let Some(previous) = previous {
                self.release(&previous);
            } else if !self.received_order_contains(&drained.hash) {
                self.received_order.push_back(drained.hash);
            }
            if gate_pending {
                self.gate_pending_count += 1;
            }
            self.count_staged(drained.bytes, decoded_bytes);
            self.track_received_deadline(drained.received_at);
        }
        let dropped = self.evict_if_over_budget(next_expected_hash);
        self.maybe_compact_received_order();
        dropped
    }

    fn take_entry(&mut self, hash: &Hash256) -> Option<DrainedBlock> {
        let entry = self.received.remove(hash)?;
        self.release(&entry);
        Some(DrainedBlock {
            hash: *hash,
            payload: entry.payload,
            received_at: entry.received_at,
            bytes: entry.bytes,
            source: entry.source,
            gate_pending: entry.gate_pending,
            credit: entry.credit,
        })
    }

    pub(crate) fn prune_expired(&mut self, now: Instant) -> Vec<Hash256> {
        if self.received.is_empty() {
            self.next_received_deadline = None;
            return Vec::new();
        }
        if self
            .next_received_deadline
            .is_none_or(|deadline| now < deadline)
        {
            return Vec::new();
        }

        let mut dropped = Vec::new();
        let mut received_bytes = self.received_bytes;
        let mut decoded_bytes = self.decoded_bytes;
        let mut gate_pending_dropped = 0_usize;
        let mut next_received_deadline = None;
        let timeout = self.budget.received_timeout;
        self.received.retain(|hash, entry| {
            let deadline = received_deadline(entry.received_at, timeout);
            if now < deadline {
                next_received_deadline = Some(
                    next_received_deadline
                        .map_or(deadline, |current: Instant| current.min(deadline)),
                );
                return true;
            }
            received_bytes = received_bytes.saturating_sub(entry.bytes);
            decoded_bytes = decoded_bytes.saturating_sub(entry.decoded_bytes);
            gate_pending_dropped += usize::from(entry.gate_pending);
            dropped.push(*hash);
            false
        });
        self.gate_pending_count = self.gate_pending_count.saturating_sub(gate_pending_dropped);
        self.received_bytes = received_bytes;
        self.decoded_bytes = decoded_bytes;
        self.refresh_retained_estimate();
        self.next_received_deadline = next_received_deadline;
        self.maybe_compact_received_order();
        dropped
    }

    fn evict_over_budget(&mut self, next_expected_hash: Option<Hash256>) -> Vec<Hash256> {
        let mut dropped = Vec::new();
        while self.is_over_budget() {
            let Some(hash) = self.oldest_unprotected_candidate(next_expected_hash) else {
                break;
            };
            if let Some(evicted) = self.remove(&hash) {
                dropped.push(evicted);
            }
        }
        dropped
    }

    fn oldest_unprotected_candidate(
        &mut self,
        next_expected_hash: Option<Hash256>,
    ) -> Option<Hash256> {
        while let Some(hash) = self.received_order.pop_front() {
            if !self.received.contains_key(&hash) {
                continue;
            }
            if Some(hash) == next_expected_hash {
                self.received_order.push_front(hash);
                break;
            }
            return Some(hash);
        }
        let candidate_index = self.received_order.iter().position(|hash| {
            Some(*hash) != next_expected_hash && self.received.contains_key(hash)
        })?;
        self.received_order.remove(candidate_index)
    }

    fn evict_if_over_budget(&mut self, next_expected_hash: Option<Hash256>) -> Vec<Hash256> {
        let dropped = if self.is_over_budget() {
            self.evict_over_budget(next_expected_hash)
        } else {
            Vec::new()
        };
        if !dropped.is_empty() {
            self.refresh_next_received_deadline();
        }
        dropped
    }

    fn is_over_budget(&self) -> bool {
        self.received.len() > self.budget.max_received_blocks
            || self.retained_attributed_bytes() > self.budget.max_retained_bytes
    }

    fn remove(&mut self, hash: &Hash256) -> Option<Hash256> {
        let entry = self.received.remove(hash)?;
        self.release(&entry);
        Some(*hash)
    }

    /// The protected frontier stays staged. Ledger release or attributed
    /// eviction work ends the pass at the requested target. Attribution only
    /// caps evictions when concurrent admissions or shared backing mask release.
    pub(crate) fn evict_for_reclaim(
        &mut self,
        protected: Option<Hash256>,
        bytes: usize,
        charged: impl Fn() -> u64,
    ) -> (Vec<Hash256>, ReclaimProgress) {
        let mut evicted = Vec::new();
        let mut progress = ReclaimProgress::default();
        let before = charged();
        let target = u64::try_from(bytes).unwrap_or(u64::MAX);
        while progress.released_bytes.max(progress.evicted_bytes) < target {
            let Some(hash) = self.oldest_unprotected_candidate(protected) else {
                break;
            };
            let Some(entry) = self.received.remove(&hash) else {
                break;
            };
            progress.evicted_bytes = progress.evicted_bytes.saturating_add(
                u64::try_from(entry.bytes.saturating_add(entry.decoded_bytes)).unwrap_or(u64::MAX),
            );
            self.release(&entry);
            drop(entry);
            progress.released_bytes = before.saturating_sub(charged());
            evicted.push(hash);
        }
        (evicted, progress)
    }

    pub(crate) fn discard(&mut self, hash: &Hash256) -> bool {
        self.remove(hash).is_some()
    }

    pub(crate) fn set_gate_pending(&mut self, hash: &Hash256) {
        if let Some(entry) = self.received.get_mut(hash)
            && !entry.gate_pending
        {
            entry.gate_pending = true;
            self.gate_pending_count += 1;
        }
    }

    pub(crate) fn gate_pending_hashes(&self) -> impl Iterator<Item = Hash256> + '_ {
        self.received
            .iter()
            .filter(|(_, entry)| entry.gate_pending)
            .map(|(hash, _)| *hash)
    }

    pub(crate) fn clear_gate_pending(&mut self, hash: &Hash256) {
        if let Some(entry) = self.received.get_mut(hash)
            && entry.gate_pending
        {
            entry.gate_pending = false;
            self.gate_pending_count = self.gate_pending_count.saturating_sub(1);
        }
    }

    #[must_use]
    pub(crate) fn count_headroom(&self) -> usize {
        self.budget
            .max_received_blocks
            .saturating_sub(self.received.len())
    }

    #[must_use]
    pub(super) fn request_headroom(
        &self,
        pending_blocks: usize,
        pending_bytes: usize,
        estimated_wire_bytes: usize,
        ledger_charge: usize,
    ) -> (usize, usize) {
        let (wire, retained) = self.available_bytes();
        let estimate = self.retained_bytes_per_block;
        let reserved = pending_bytes.max(estimate.saturating_mul(pending_blocks));
        let held_by_ledger = ledger_charge.saturating_sub(self.retained_attributed_bytes());
        let retained_slots = retained
            .saturating_sub(held_by_ledger)
            .saturating_sub(reserved)
            / estimate.max(estimated_wire_bytes).max(1);
        let frontier_slot = self.received.is_empty()
            && pending_blocks == 0
            && pending_bytes == 0
            && wire > 0
            && retained > 0;
        let count_slots = self.count_headroom().saturating_sub(pending_blocks);
        (
            count_slots.min(retained_slots.max(usize::from(frontier_slot))),
            wire.saturating_sub(pending_bytes),
        )
    }

    #[must_use]
    pub(super) fn byte_headroom(&self) -> usize {
        let (wire, retained) = self.available_bytes();
        wire.min(retained)
    }

    fn available_bytes(&self) -> (usize, usize) {
        let wire = self
            .budget
            .max_received_bytes
            .saturating_sub(self.received_bytes);
        let retained = self
            .budget
            .max_retained_bytes
            .saturating_sub(self.retained_attributed_bytes());
        (wire, retained)
    }

    fn track_received_deadline(&mut self, received_at: Instant) {
        let deadline = received_deadline(received_at, self.budget.received_timeout);
        self.next_received_deadline = Some(
            self.next_received_deadline
                .map_or(deadline, |current| current.min(deadline)),
        );
    }

    fn refresh_next_received_deadline(&mut self) {
        self.next_received_deadline = self
            .received
            .values()
            .map(|entry| received_deadline(entry.received_at, self.budget.received_timeout))
            .min();
    }

    fn maybe_compact_received_order(&mut self) {
        let live = self.received.len();
        let compact_after = self
            .budget
            .max_received_blocks
            .max(live)
            .max(16)
            .saturating_mul(2);
        if self.received_order.len() <= compact_after {
            return;
        }
        let received = &self.received;
        self.received_order
            .retain(|hash| received.contains_key(hash));
    }

    fn count_staged(&mut self, bytes: usize, decoded_bytes: usize) {
        self.received_bytes = self.received_bytes.saturating_add(bytes);
        self.decoded_bytes = self.decoded_bytes.saturating_add(decoded_bytes);
        let retained = self.retained_attributed_bytes();
        self.refresh_retained_estimate();
        self.retained_bytes_high_water = self.retained_bytes_high_water.max(retained);
    }

    fn release(&mut self, entry: &ReceivedBlock) {
        if entry.gate_pending {
            self.gate_pending_count = self.gate_pending_count.saturating_sub(1);
        }
        self.received_bytes = self.received_bytes.saturating_sub(entry.bytes);
        self.decoded_bytes = self.decoded_bytes.saturating_sub(entry.decoded_bytes);
        self.refresh_retained_estimate();
    }

    fn refresh_retained_estimate(&mut self) {
        if !self.received.is_empty() {
            self.retained_bytes_per_block = self
                .retained_attributed_bytes()
                .div_ceil(self.received.len());
        }
    }

    fn received_order_contains(&self, hash: &Hash256) -> bool {
        self.received_order.contains(hash)
    }

    #[cfg(test)]
    fn received_order_len(&self) -> usize {
        self.received_order.len()
    }
}

fn received_deadline(received_at: Instant, timeout: Duration) -> Instant {
    received_at + timeout
}

#[cfg(test)]
mod tests {
    use bitcoin_rs_consensus::primitives::{
        Amount, Block, BlockImage, Hash256, LockTime, Network, OutPoint, Script, Sequence, Tx,
        TxIn, TxOut, Witness, consensus_bytes,
    };
    use std::time::{Duration, Instant};

    use super::BlockStager;
    use crate::p2p::download_window::SyncBudget;
    use crate::p2p::download_window::policy::default_sync_budget;

    #[test]
    fn drain_expected_prefix_stops_at_first_missing_hash() {
        let block = Network::Regtest.genesis_block();
        let block_bytes = block.total_size();
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let now = std::time::Instant::now();
        let first = Hash256::from_le_bytes(&[0x01; 32]);
        let missing = Hash256::from_le_bytes(&[0x02; 32]);
        let third = Hash256::from_le_bytes(&[0x03; 32]);
        let fourth = Hash256::from_le_bytes(&[0x04; 32]);

        stager.insert(
            first,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(
            third,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(fourth, None, BlockImage::from_local(block), None, now);

        let drained = stager.drain_expected_prefix(&[first, missing, third, fourth]);

        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].hash, first);
        assert_eq!(stager.received_len(), 2);
        assert_eq!(stager.received_bytes(), block_bytes.saturating_mul(2));
        assert!(stager.contains(&third));
        assert!(stager.contains(&fourth));
    }

    #[test]
    fn staged_body_lookup_preserves_the_entry() {
        let block = Network::Regtest.genesis_block();
        let serialized = bytes::Bytes::from(consensus_bytes(&block));
        let hash = Hash256::from_le_bytes(&[0x05; 32]);
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        stager.insert(
            hash,
            None,
            BlockImage::from_local(block.clone()),
            None,
            Instant::now(),
        );

        let Some(loaded) = stager.staged_body(hash) else {
            panic!("inserted body must remain readable");
        };

        assert_eq!(&loaded.materialize(), &block);
        assert_eq!(loaded.bytes(), &serialized);
        assert_eq!(stager.received_len(), 1);
        assert!(stager.contains(&hash));
    }

    #[test]
    fn restore_many_restores_tail_byte_accounting() {
        let block = Network::Regtest.genesis_block();
        let block_bytes = block.total_size();
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let now = std::time::Instant::now();
        let first = Hash256::from_le_bytes(&[0x11; 32]);
        let second = Hash256::from_le_bytes(&[0x22; 32]);
        let third = Hash256::from_le_bytes(&[0x33; 32]);

        stager.insert(
            first,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(
            second,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(third, None, BlockImage::from_local(block), None, now);
        let mut drained = stager.drain_expected_prefix(&[first, second, third]);
        assert_eq!(stager.received_order_len(), 0);
        assert_eq!(stager.next_received_deadline, None);
        let restored_tail = drained.split_off(1);

        stager.restore_many(None, restored_tail);

        assert_eq!(stager.received_len(), 2);
        assert_eq!(stager.received_order_len(), 2);
        assert_eq!(stager.received_bytes(), block_bytes.saturating_mul(2));
        assert!(!stager.contains(&first));
        assert!(stager.contains(&second));
        assert!(stager.contains(&third));
    }

    #[test]
    fn ready_received_len_requires_next_expected_hash_when_provided() {
        let block = Network::Regtest.genesis_block();
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let now = std::time::Instant::now();
        let staged = Hash256::from_le_bytes(&[0x31; 32]);
        let missing = Hash256::from_le_bytes(&[0x32; 32]);

        assert_eq!(stager.ready_received_len(None), None);

        stager.insert(staged, None, BlockImage::from_local(block), None, now);

        assert_eq!(stager.ready_received_len(None), Some(1));
        assert_eq!(stager.ready_received_len(Some(staged)), Some(1));
        assert_eq!(stager.ready_received_len(Some(missing)), None);
    }

    #[test]
    fn prune_expired_recomputes_deadline_after_dropping_oldest() {
        let block = Network::Regtest.genesis_block();
        let mut budget = default_sync_budget(Network::Regtest);
        budget.received_timeout = Duration::from_secs(10);
        let mut stager = BlockStager::new(budget);
        let now = Instant::now();
        let old_received_at = now
            .checked_sub(Duration::from_secs(11))
            .unwrap_or_else(|| panic!("test instant underflow"));
        let fresh_received_at = now
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(|| panic!("test instant underflow"));
        let old = Hash256::from_le_bytes(&[0x41; 32]);
        let fresh = Hash256::from_le_bytes(&[0x42; 32]);

        stager.insert(
            old,
            None,
            BlockImage::from_local(block.clone()),
            None,
            old_received_at,
        );
        stager.insert(
            fresh,
            None,
            BlockImage::from_local(block),
            None,
            fresh_received_at,
        );

        let first_drop = stager.prune_expired(now);

        assert_eq!(first_drop.len(), 1);
        assert_eq!(first_drop[0], old);
        assert_eq!(stager.received_len(), 1);
        assert!(stager.contains(&fresh));

        let second_drop = stager.prune_expired(now + Duration::from_secs(1));

        assert_eq!(second_drop, Vec::<Hash256>::new());
        assert!(stager.contains(&fresh));

        let final_drop = stager.prune_expired(now + Duration::from_secs(10));

        assert_eq!(final_drop.len(), 1);
        assert_eq!(final_drop[0], fresh);
        assert_eq!(stager.received_len(), 0);
    }

    #[test]
    fn prune_expired_releases_gate_pending_count() {
        let block = Network::Regtest.genesis_block();
        let mut budget = default_sync_budget(Network::Regtest);
        budget.received_timeout = Duration::from_secs(10);
        let mut stager = BlockStager::new(budget);
        let now = Instant::now();
        let stale_received_at = now
            .checked_sub(Duration::from_secs(11))
            .unwrap_or_else(|| panic!("test instant underflow"));
        let hash = Hash256::from_le_bytes(&[0x43; 32]);

        stager.insert(
            hash,
            None,
            BlockImage::from_local(block),
            None,
            stale_received_at,
        );
        stager.set_gate_pending(&hash);
        assert_eq!(stager.gate_pending_count(), 1);

        let dropped = stager.prune_expired(now);

        assert_eq!(dropped.len(), 1);
        assert_eq!(stager.gate_pending_count(), 0);
        assert_eq!(stager.received_len(), 0);
    }

    #[test]
    fn duplicate_insert_keeps_original_staged_deadline() {
        let block = Network::Regtest.genesis_block();
        let block_bytes = block.total_size();
        let mut budget = default_sync_budget(Network::Regtest);
        budget.received_timeout = Duration::from_secs(10);
        let mut stager = BlockStager::new(budget);
        let now = Instant::now();
        let hash = Hash256::from_le_bytes(&[0x43; 32]);

        stager.insert(hash, None, BlockImage::from_local(block.clone()), None, now);
        stager.insert(
            hash,
            None,
            BlockImage::from_local(block),
            None,
            now + Duration::from_secs(5),
        );

        assert_eq!(stager.received_len(), 1);
        assert_eq!(stager.received_bytes(), block_bytes);

        let dropped = stager.prune_expired(now + Duration::from_secs(10));

        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0], hash);
        assert_eq!(stager.received_len(), 0);
        assert_eq!(stager.received_bytes(), 0);
    }

    #[test]
    fn insert_eviction_drops_oldest_unprotected_until_budget_fits() {
        let block = Network::Regtest.genesis_block();
        let block_bytes = block.total_size();
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let now = Instant::now();
        let protected = Hash256::from_le_bytes(&[0x51; 32]);
        let first = Hash256::from_le_bytes(&[0x52; 32]);
        let second = Hash256::from_le_bytes(&[0x53; 32]);
        let third = Hash256::from_le_bytes(&[0x54; 32]);
        let incoming = Hash256::from_le_bytes(&[0x55; 32]);

        stager.insert(
            protected,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(
            first,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now + Duration::from_secs(1),
        );
        stager.insert(
            second,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now + Duration::from_secs(2),
        );
        stager.insert(
            third,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now + Duration::from_secs(3),
        );
        stager.budget.max_received_blocks = 2;

        let dropped = match stager.insert(
            incoming,
            Some(protected),
            BlockImage::from_local(block),
            None,
            now + Duration::from_secs(4),
        ) {
            super::StagedBlock::AlreadyStaged => {
                panic!("incoming block should not already be staged")
            }
            super::StagedBlock::Memory { dropped, .. } => dropped,
            super::StagedBlock::DroppedForRetry { .. } => {
                panic!("incoming block should fit after evicting staged blocks")
            }
        };

        assert_eq!(dropped.len(), 3);
        assert_eq!(dropped[0], first);
        assert_eq!(dropped[1], second);
        assert_eq!(dropped[2], third);
        assert!(stager.contains(&protected));
        assert!(stager.contains(&incoming));
        assert_eq!(stager.received_len(), 2);
        assert_eq!(stager.received_bytes(), block_bytes.saturating_mul(2));
    }

    #[test]
    fn insert_eviction_uses_fifo_order_for_same_instant_blocks() {
        let block = Network::Regtest.genesis_block();
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let now = Instant::now();
        let first = Hash256::from_le_bytes(&[0x61; 32]);
        let second = Hash256::from_le_bytes(&[0x62; 32]);
        let third = Hash256::from_le_bytes(&[0x63; 32]);
        let incoming = Hash256::from_le_bytes(&[0x64; 32]);

        stager.insert(
            first,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(
            second,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(
            third,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.budget.max_received_blocks = 2;

        let dropped = match stager.insert(incoming, None, BlockImage::from_local(block), None, now)
        {
            super::StagedBlock::AlreadyStaged => {
                panic!("incoming block should not already be staged")
            }
            super::StagedBlock::Memory { dropped, .. } => dropped,
            super::StagedBlock::DroppedForRetry { .. } => {
                panic!("incoming block should fit after evicting staged blocks")
            }
        };
        assert_eq!(dropped.len(), 2);
        assert_eq!(dropped[0], first);
        assert_eq!(dropped[1], second);
        assert!(!stager.contains(&first));
        assert!(!stager.contains(&second));
        assert!(stager.contains(&third));
        assert!(stager.contains(&incoming));
    }

    #[test]
    fn insert_eviction_refreshes_received_deadline() {
        let block = Network::Regtest.genesis_block();
        let mut budget = default_sync_budget(Network::Regtest);
        budget.max_received_blocks = 1;
        budget.received_timeout = Duration::from_secs(10);
        let mut stager = BlockStager::new(budget);
        let now = Instant::now();
        let old = Hash256::from_le_bytes(&[0x65; 32]);
        let fresh = Hash256::from_le_bytes(&[0x66; 32]);

        stager.insert(old, None, BlockImage::from_local(block.clone()), None, now);
        stager.insert(
            fresh,
            None,
            BlockImage::from_local(block),
            None,
            now + Duration::from_secs(5),
        );

        assert_eq!(
            stager.next_received_deadline,
            Some(now + Duration::from_secs(15))
        );
        let dropped = stager.prune_expired(now + Duration::from_secs(10));

        assert_eq!(dropped, Vec::<Hash256>::new());
        assert!(stager.contains(&fresh));
    }

    #[test]
    fn insert_eviction_skips_stale_order_entries_after_drain() {
        let block = Network::Regtest.genesis_block();
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let now = Instant::now();
        let first = Hash256::from_le_bytes(&[0x71; 32]);
        let second = Hash256::from_le_bytes(&[0x72; 32]);
        let third = Hash256::from_le_bytes(&[0x73; 32]);
        let incoming = Hash256::from_le_bytes(&[0x74; 32]);

        stager.insert(
            first,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(
            second,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(
            third,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        let drained = stager.drain_expected_prefix(&[first]);
        assert_eq!(drained.len(), 1);
        stager.budget.max_received_blocks = 2;

        let dropped = match stager.insert(incoming, None, BlockImage::from_local(block), None, now)
        {
            super::StagedBlock::AlreadyStaged => {
                panic!("incoming block should not already be staged")
            }
            super::StagedBlock::Memory { dropped, .. } => dropped,
            super::StagedBlock::DroppedForRetry { .. } => {
                panic!("incoming block should fit after evicting staged blocks")
            }
        };

        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0], second);
        assert!(!stager.contains(&first));
        assert!(!stager.contains(&second));
        assert!(stager.contains(&third));
        assert!(stager.contains(&incoming));
    }

    #[test]
    fn restore_evicts_oldest_unprotected_until_budget_fits() {
        let block = Network::Regtest.genesis_block();
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let now = Instant::now();
        let parked = Hash256::from_le_bytes(&[0x75; 32]);
        let expected = Hash256::from_le_bytes(&[0x76; 32]);
        let first = Hash256::from_le_bytes(&[0x77; 32]);
        let second = Hash256::from_le_bytes(&[0x78; 32]);

        stager.insert(
            first,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(
            expected,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(
            second,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        let drained = stager.drain_expected_prefix(&[first, expected, second]);
        assert_eq!(drained.len(), 3);
        stager.budget.max_received_blocks = 2;
        stager.insert(parked, None, BlockImage::from_local(block), None, now);

        let dropped = stager.restore_many(Some(expected), drained);

        assert_eq!(dropped, vec![parked, first]);
        assert_eq!(stager.received_len(), 2);
        assert!(stager.contains(&expected));
        assert!(stager.contains(&second));
    }

    fn block_with_total_size(target: usize) -> Block {
        let probe = padded_block(target);
        let probe_size = probe.total_size();
        let padding = target.saturating_mul(2).saturating_sub(probe_size);
        let block = padded_block(padding);
        assert_eq!(block.total_size(), target);
        block
    }

    fn padded_block(script_len: usize) -> Block {
        Block {
            header: Network::Regtest.genesis_block().header,
            txs: vec![Tx {
                version: 2,
                inputs: vec![TxIn {
                    previous_output: OutPoint::default(),
                    script_sig: vec![0_u8; script_len].into(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                outputs: vec![TxOut {
                    value: Amount::from_sat(0),
                    script_pubkey: Script::new(),
                }],
                lock_time: LockTime::ZERO,
            }],
        }
    }

    #[test]
    fn estimate_sized_blocks_stop_at_the_retained_budget_without_eviction() {
        let budget = default_sync_budget(Network::Regtest);
        assert_eq!(budget.max_received_bytes, 512 * 1024 * 1024);
        let payload = BlockImage::from_local(block_with_total_size(
            crate::p2p::download_window::PENDING_BLOCK_BYTE_ESTIMATE,
        ));
        let mut stager = BlockStager::new(budget);
        let now = Instant::now();
        let retained_per_block = payload.bytes().len() + payload.retained_heap_bytes();
        let window_slots = budget
            .max_received_blocks
            .min(budget.max_retained_bytes / retained_per_block);
        assert!(window_slots > 0);

        for index in 0..window_slots {
            let mut raw = [0xee; 32];
            let index_bytes = u32::try_from(index).unwrap_or(u32::MAX).to_le_bytes();
            raw[..index_bytes.len()].copy_from_slice(&index_bytes);
            let hash = Hash256::from_le_bytes(&raw);
            match stager.insert(hash, None, payload.clone(), None, now) {
                super::StagedBlock::Memory { dropped, .. } => {
                    assert!(
                        dropped.is_empty(),
                        "blocks within both budgets must stage without eviction"
                    );
                }
                other => panic!("estimate-sized block should stage in memory: {other:?}"),
            }
        }

        assert_eq!(stager.received_len(), window_slots);
        assert_eq!(
            stager.received_bytes(),
            window_slots * payload.bytes().len()
        );
        assert!(stager.retained_attributed_bytes() <= budget.max_retained_bytes);
        assert!(matches!(
            stager.insert(
                Hash256::from_le_bytes(&[0xff; 32]),
                None,
                payload,
                None,
                now
            ),
            super::StagedBlock::DroppedForRetry { .. }
        ));
        assert_eq!(stager.received_len(), window_slots);
    }

    #[test]
    fn byte_budget_exhaustion_rejects_incoming_without_evicting_staged() {
        let block = Network::Regtest.genesis_block();
        let block_bytes = block.total_size();
        let mut budget = default_sync_budget(Network::Regtest);
        budget.max_received_bytes = block_bytes.saturating_mul(2);
        let mut stager = BlockStager::new(budget);
        let now = Instant::now();
        let expected = Hash256::from_le_bytes(&[0x01; 32]);
        let successor = Hash256::from_le_bytes(&[0x02; 32]);

        stager.insert(
            expected,
            Some(expected),
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(
            successor,
            Some(expected),
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        assert_eq!(stager.received_bytes(), budget.max_received_bytes);

        for byte in [0x03_u8, 0x04] {
            let incoming = Hash256::from_le_bytes(&[byte; 32]);
            match stager.insert(
                incoming,
                Some(expected),
                BlockImage::from_local(block.clone()),
                None,
                now,
            ) {
                super::StagedBlock::DroppedForRetry { hash } => {
                    assert_eq!(hash, incoming);
                }
                other => panic!("exhausted stager should refuse incoming block: {other:?}"),
            }
            assert_eq!(stager.received_len(), 2);
            assert!(stager.contains(&expected));
            assert!(stager.contains(&successor));
            assert_eq!(stager.received_bytes(), budget.max_received_bytes);
        }
    }

    #[test]
    fn byte_budget_exhaustion_still_accepts_next_expected_block() {
        let block = Network::Regtest.genesis_block();
        let block_bytes = block.total_size();
        let mut budget = default_sync_budget(Network::Regtest);
        budget.max_received_bytes = block_bytes.saturating_mul(2);
        let mut stager = BlockStager::new(budget);
        let now = Instant::now();
        let expected = Hash256::from_le_bytes(&[0x0a; 32]);
        let successor_one = Hash256::from_le_bytes(&[0x0b; 32]);
        let successor_two = Hash256::from_le_bytes(&[0x0c; 32]);

        stager.insert(
            successor_one,
            Some(expected),
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        stager.insert(
            successor_two,
            Some(expected),
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        assert_eq!(stager.received_bytes(), budget.max_received_bytes);

        match stager.insert(
            expected,
            Some(expected),
            BlockImage::from_local(block),
            None,
            now,
        ) {
            super::StagedBlock::Memory { dropped, .. } => {
                assert!(
                    dropped.is_empty(),
                    "expected block must not evict staged successors"
                );
            }
            other => panic!("next expected block should stage at exhaustion: {other:?}"),
        }
        assert_eq!(stager.received_len(), 3);
        assert!(stager.contains(&expected));
        assert!(stager.contains(&successor_one));
        assert!(stager.contains(&successor_two));
    }

    #[test]
    fn received_order_compaction_bounds_stale_applied_entries() {
        let block = Network::Regtest.genesis_block();
        let mut budget = default_sync_budget(Network::Regtest);
        budget.max_received_blocks = 1;
        let mut stager = BlockStager::new(budget);
        let now = Instant::now();

        for byte in 0x01_u8..0x60 {
            let hash = Hash256::from_le_bytes(&[byte; 32]);
            stager.insert(hash, None, BlockImage::from_local(block.clone()), None, now);
            let drained = stager.drain_expected_prefix(&[hash]);
            assert_eq!(drained.len(), 1);
        }

        assert_eq!(stager.received_len(), 0);
        assert!(stager.received_order_len() <= 32);

        let first = Hash256::from_le_bytes(&[0xa1; 32]);
        let second = Hash256::from_le_bytes(&[0xa2; 32]);
        stager.insert(
            first,
            None,
            BlockImage::from_local(block.clone()),
            None,
            now,
        );
        let dropped = match stager.insert(second, None, BlockImage::from_local(block), None, now) {
            super::StagedBlock::AlreadyStaged => {
                panic!("incoming block should not already be staged")
            }
            super::StagedBlock::Memory { dropped, .. } => dropped,
            super::StagedBlock::DroppedForRetry { .. } => {
                panic!("incoming block should fit after evicting staged blocks")
            }
        };
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0], first);
        assert!(stager.contains(&second));
    }

    #[test]
    fn insert_evicts_same_height_fork_before_expected_hash() {
        let expected_hash = Hash256::from_le_bytes(&[0x11; 32]);
        let fork_hash = Hash256::from_le_bytes(&[0x22; 32]);
        let mut stager = BlockStager::new(SyncBudget {
            max_received_blocks: 1,
            max_received_bytes: usize::MAX,
            ..default_sync_budget(Network::Regtest)
        });
        let now = Instant::now();
        let block = Network::Regtest.genesis_block();

        let super::StagedBlock::Memory { dropped, .. } = stager.insert(
            fork_hash,
            Some(expected_hash),
            BlockImage::from_local(block.clone()),
            None,
            now,
        ) else {
            panic!("fork block should stage");
        };
        assert_eq!(dropped, Vec::<Hash256>::new());

        let super::StagedBlock::Memory { dropped, .. } = stager.insert(
            expected_hash,
            Some(expected_hash),
            BlockImage::from_local(block),
            None,
            now,
        ) else {
            panic!("expected block should stage");
        };
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0], fork_hash);
        assert_eq!(stager.received_len(), 1);
        assert!(stager.contains(&expected_hash));
    }

    fn lean_and_fat_blocks() -> (BlockImage, BlockImage, bytes::Bytes) {
        let genesis = Network::Regtest.genesis_block();
        let mut lean_block = genesis.clone();
        lean_block.txs[0].outputs = vec![TxOut {
            value: Amount::from_sat(50 * 100_000_000),
            script_pubkey: Script::from_bytes(vec![0x61; 9]),
        }];
        let mut fat_block = genesis;
        fat_block.txs[0].outputs = vec![
            TxOut {
                value: Amount::from_sat(25 * 100_000_000),
                script_pubkey: Script::new(),
            },
            TxOut {
                value: Amount::from_sat(25 * 100_000_000),
                script_pubkey: Script::new(),
            },
        ];
        let lean_bytes = consensus_bytes(&lean_block);
        let fat_bytes = consensus_bytes(&fat_block);
        assert_eq!(lean_bytes.len(), fat_bytes.len());
        let serialized = bytes::Bytes::from(lean_bytes);
        let lean = BlockImage::from_raw(serialized.clone())
            .unwrap_or_else(|_| unreachable!("valid lean block"));
        let fat = BlockImage::from_raw(bytes::Bytes::from(fat_bytes))
            .unwrap_or_else(|_| unreachable!("valid fat block"));
        assert!(fat.retained_heap_bytes() > lean.retained_heap_bytes());
        (lean, fat, serialized)
    }

    // SYNC-03
    #[test]
    fn request_slots_follow_the_surviving_body_after_release_or_expiry() {
        let (lean, fat, serialized) = lean_and_fat_blocks();
        let wire = serialized.len();
        let lean_cost = wire + lean.retained_heap_bytes();
        let fat_cost = wire + fat.retained_heap_bytes();
        let first = Hash256::from_le_bytes(&[0x71; 32]);
        let second = Hash256::from_le_bytes(&[0x72; 32]);
        let now = Instant::now();
        for prune in [false, true] {
            for (removed, survivor, limit, slots) in [
                (fat.clone(), lean.clone(), 3 * lean_cost, 2),
                (lean.clone(), fat.clone(), 2 * fat_cost - 1, 0),
            ] {
                let budget = SyncBudget {
                    max_retained_bytes: limit,
                    ..default_sync_budget(Network::Regtest)
                };
                let mut stager = BlockStager::new(budget);
                stager.insert(first, None, removed, None, now);
                stager.insert(second, None, survivor, None, now + Duration::from_secs(1));
                assert_eq!(stager.received_len(), 2);
                if prune {
                    assert_eq!(stager.prune_expired(now + budget.received_timeout), [first]);
                } else {
                    assert!(stager.retire_applied(&first));
                }
                assert_eq!(stager.request_headroom(0, 0, wire, 0).0, slots);
                assert!(stager.retire_applied(&second));
                assert_eq!(stager.request_headroom(0, 0, wire, 0).0, slots + 1);
            }
        }
    }

    #[test]
    fn decoded_heap_limits_staging_and_expected_frontier_can_evict_a_fat_tail() {
        let (lean, fat, _) = lean_and_fat_blocks();
        let lean_cost = lean.bytes().len() + lean.retained_heap_bytes();
        let fat_cost = fat.bytes().len() + fat.retained_heap_bytes();
        let mut budget = default_sync_budget(Network::Regtest);
        budget.max_retained_bytes = fat_cost.max(lean_cost);
        let mut stager = BlockStager::new(budget);
        let tail = Hash256::from_le_bytes(&[0x31; 32]);
        let expected = Hash256::from_le_bytes(&[0x32; 32]);
        let now = Instant::now();
        assert!(matches!(
            stager.insert(tail, Some(expected), fat, None, now),
            super::StagedBlock::Memory { .. }
        ));
        assert!(matches!(
            stager.insert(expected, None, lean.clone(), None, now),
            super::StagedBlock::DroppedForRetry { .. }
        ));
        let super::StagedBlock::Memory { dropped, .. } =
            stager.insert(expected, Some(expected), lean, None, now)
        else {
            panic!("frontier should displace fat tail");
        };
        assert_eq!(dropped, vec![tail]);
        assert!(stager.contains(&expected));
        assert!(stager.retained_attributed_bytes() <= budget.max_retained_bytes);
        let drained = stager.drain_expected_prefix(&[expected]);
        assert_eq!(stager.retained_attributed_bytes(), 0);
        stager.restore_many(None, drained);
        assert!(stager.retained_attributed_bytes() <= budget.max_retained_bytes);
    }

    #[expect(clippy::expect_used)]
    #[test]
    fn decoded_attribution_follows_insert_drain_and_restore_apart_from_serialized_bytes() {
        let (lean, fat, serialized) = lean_and_fat_blocks();
        let wire = serialized.len();
        let lean_bytes = lean.retained_heap_bytes();
        let fat_bytes = fat.retained_heap_bytes();
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let now = Instant::now();
        let first = Hash256::from_le_bytes(&[0x81; 32]);
        let second = Hash256::from_le_bytes(&[0x82; 32]);
        assert_eq!(stager.decoded_bytes(), 0);
        assert_eq!(stager.retained_attributed_bytes(), 0);
        assert_eq!(stager.retained_attributed_bytes_high_water(), 0);

        stager.insert(first, None, lean, None, now);
        stager.insert(second, None, fat, None, now);

        let peak = lean_bytes + fat_bytes + 2 * wire;
        assert_eq!(stager.received_bytes(), 2 * wire);
        assert_eq!(stager.decoded_bytes(), lean_bytes + fat_bytes);
        assert_eq!(stager.retained_attributed_bytes(), peak);
        assert_eq!(stager.retained_attributed_bytes_high_water(), peak);

        let mut drained = stager.drain_expected_prefix(&[first, second]);
        assert_eq!(drained.len(), 2);
        assert_eq!(stager.received_len(), 0);
        assert_eq!(stager.received_bytes(), 0);
        assert_eq!(stager.decoded_bytes(), 0);
        assert_eq!(stager.retained_attributed_bytes(), 0);
        assert_eq!(stager.retained_attributed_bytes_high_water(), peak);

        let fat_tail = drained.pop().expect("fat tail");
        let clone_bytes = fat_tail.payload().retained_heap_bytes();
        assert_eq!(fat_tail.payload().retained_heap_bytes(), fat_bytes);
        stager.restore_many(None, [fat_tail]);
        assert_eq!(stager.received_len(), 1);
        assert_eq!(stager.received_bytes(), wire);
        assert_eq!(stager.decoded_bytes(), clone_bytes);
        assert_eq!(stager.retained_attributed_bytes(), clone_bytes + wire);
        assert_eq!(stager.retained_attributed_bytes_high_water(), peak);

        stager.restore_many(None, drained);
        assert_eq!(stager.received_len(), 2);
        assert_eq!(stager.received_bytes(), 2 * wire);
        assert_eq!(stager.decoded_bytes(), clone_bytes + lean_bytes);
        assert_eq!(
            stager.retained_attributed_bytes(),
            clone_bytes + lean_bytes + 2 * wire
        );
        assert_eq!(stager.retained_attributed_bytes_high_water(), peak);

        let drained = stager.drain_expected_prefix(&[first, second]);
        assert_eq!(drained.len(), 2);
        assert_eq!(stager.received_bytes(), 0);
        assert_eq!(stager.decoded_bytes(), 0);
        assert_eq!(stager.retained_attributed_bytes(), 0);
        assert_eq!(stager.retained_attributed_bytes_high_water(), peak);
    }

    #[test]
    fn restore_refilling_past_the_earlier_peak_advances_only_the_retained_high_water_mark() {
        let (lean, fat, serialized) = lean_and_fat_blocks();
        let wire = serialized.len();
        let lean_bytes = lean.retained_heap_bytes();
        let fat_bytes = fat.retained_heap_bytes();
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let now = Instant::now();
        let parked = Hash256::from_le_bytes(&[0x91; 32]);
        let refill = Hash256::from_le_bytes(&[0x92; 32]);

        stager.insert(parked, None, lean, None, now);
        let drained = stager.drain_expected_prefix(&[parked]);
        stager.insert(refill, None, fat, None, now);
        assert_eq!(stager.received_high_water(), 1);
        assert_eq!(stager.received_bytes_high_water(), wire);
        assert_eq!(
            stager.retained_attributed_bytes_high_water(),
            fat_bytes + wire
        );

        stager.restore_many(None, drained);

        let combined = lean_bytes + fat_bytes + 2 * wire;
        assert_eq!(stager.retained_attributed_bytes(), combined);
        assert_eq!(stager.retained_attributed_bytes_high_water(), combined);
        assert_eq!(stager.received_bytes(), 2 * wire);
        assert_eq!(stager.received_bytes_high_water(), wire);
        assert_eq!(stager.received_high_water(), 1);
    }

    #[test]
    fn restore_replacing_a_staged_entry_swaps_its_attribution() {
        let (lean, fat, serialized) = lean_and_fat_blocks();
        let wire = serialized.len();
        let lean_bytes = lean.retained_heap_bytes();
        let fat_bytes = fat.retained_heap_bytes();
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let now = Instant::now();
        let hash = Hash256::from_le_bytes(&[0xa1; 32]);

        stager.insert(hash, None, fat, None, now);
        let drained = stager.drain_expected_prefix(&[hash]);
        stager.insert(hash, None, lean, None, now);
        assert_eq!(stager.decoded_bytes(), lean_bytes);

        stager.restore_many(None, drained);

        assert_eq!(stager.received_len(), 1);
        assert_eq!(stager.received_bytes(), wire);
        assert_eq!(stager.decoded_bytes(), fat_bytes);
        assert_eq!(stager.retained_attributed_bytes(), fat_bytes + wire);
        assert_eq!(
            stager.retained_attributed_bytes_high_water(),
            fat_bytes + wire
        );

        let drained = stager.drain_expected_prefix(&[hash]);
        assert_eq!(drained.len(), 1);
        assert_eq!(stager.received_bytes(), 0);
        assert_eq!(stager.decoded_bytes(), 0);
        assert_eq!(stager.retained_attributed_bytes(), 0);
    }

    #[test]
    fn prune_expired_releases_decoded_and_serialized_attribution() {
        let (lean, fat, serialized) = lean_and_fat_blocks();
        let wire = serialized.len();
        let lean_bytes = lean.retained_heap_bytes();
        let fat_bytes = fat.retained_heap_bytes();
        let mut budget = default_sync_budget(Network::Regtest);
        budget.received_timeout = Duration::from_secs(10);
        let mut stager = BlockStager::new(budget);
        let now = Instant::now();
        let stale_at = now
            .checked_sub(Duration::from_secs(11))
            .unwrap_or_else(|| panic!("test instant underflow"));
        let stale = Hash256::from_le_bytes(&[0xb1; 32]);
        let fresh = Hash256::from_le_bytes(&[0xb2; 32]);

        stager.insert(stale, None, fat, None, stale_at);
        stager.insert(fresh, None, lean, None, now);
        let peak = fat_bytes + lean_bytes + 2 * wire;
        assert_eq!(stager.retained_attributed_bytes_high_water(), peak);

        assert_eq!(stager.prune_expired(now), [stale]);
        assert_eq!(stager.received_bytes(), wire);
        assert_eq!(stager.decoded_bytes(), lean_bytes);
        assert_eq!(stager.retained_attributed_bytes(), lean_bytes + wire);

        assert_eq!(stager.prune_expired(now + Duration::from_secs(10)), [fresh]);
        assert_eq!(stager.received_bytes(), 0);
        assert_eq!(stager.decoded_bytes(), 0);
        assert_eq!(stager.retained_attributed_bytes(), 0);
        assert_eq!(stager.retained_attributed_bytes_high_water(), peak);
    }

    #[test]
    fn eviction_discard_and_retire_release_attribution() {
        let (lean, fat, serialized) = lean_and_fat_blocks();
        let wire = serialized.len();
        let lean_bytes = lean.retained_heap_bytes();
        let fat_bytes = fat.retained_heap_bytes();
        let mut budget = default_sync_budget(Network::Regtest);
        budget.max_received_blocks = 1;
        let mut stager = BlockStager::new(budget);
        let now = Instant::now();
        let evicted = Hash256::from_le_bytes(&[0xc1; 32]);
        let kept = Hash256::from_le_bytes(&[0xc2; 32]);
        let retired = Hash256::from_le_bytes(&[0xc3; 32]);

        stager.insert(evicted, None, fat, None, now);
        let super::StagedBlock::Memory { dropped, .. } =
            stager.insert(kept, None, lean.clone(), None, now)
        else {
            panic!("incoming block should stage after evicting the older one");
        };
        assert_eq!(dropped, [evicted]);
        assert_eq!(
            stager.retained_attributed_bytes_high_water(),
            fat_bytes + lean_bytes + 2 * wire
        );
        assert_eq!(stager.received_bytes(), wire);
        assert_eq!(stager.decoded_bytes(), lean_bytes);
        assert_eq!(stager.retained_attributed_bytes(), lean_bytes + wire);

        assert!(stager.discard(&kept));
        assert_eq!(stager.received_bytes(), 0);
        assert_eq!(stager.decoded_bytes(), 0);
        assert_eq!(stager.retained_attributed_bytes(), 0);

        stager.insert(retired, None, lean, None, now);
        assert_eq!(stager.decoded_bytes(), lean_bytes);
        assert!(stager.retire_applied(&retired));
        assert_eq!(stager.received_bytes(), 0);
        assert_eq!(stager.decoded_bytes(), 0);
        assert_eq!(stager.retained_attributed_bytes(), 0);
    }

    #[test]
    fn duplicate_and_refused_inserts_leave_attribution_untouched() {
        let (lean, fat, serialized) = lean_and_fat_blocks();
        let wire = serialized.len();
        let lean_bytes = lean.retained_heap_bytes();
        let mut budget = default_sync_budget(Network::Regtest);
        budget.max_received_bytes = wire;
        let mut stager = BlockStager::new(budget);
        let now = Instant::now();
        let staged = Hash256::from_le_bytes(&[0xd1; 32]);
        let refused = Hash256::from_le_bytes(&[0xd2; 32]);

        stager.insert(staged, None, lean, None, now);
        let settled = (
            stager.decoded_bytes(),
            stager.retained_attributed_bytes(),
            stager.retained_attributed_bytes_high_water(),
        );
        assert_eq!(settled, (lean_bytes, lean_bytes + wire, lean_bytes + wire));

        assert!(matches!(
            stager.insert(staged, None, fat.clone(), None, now,),
            super::StagedBlock::AlreadyStaged
        ));
        assert!(matches!(
            stager.insert(refused, Some(staged), fat, None, now,),
            super::StagedBlock::DroppedForRetry { .. }
        ));
        assert_eq!(
            (
                stager.decoded_bytes(),
                stager.retained_attributed_bytes(),
                stager.retained_attributed_bytes_high_water(),
            ),
            settled
        );
        assert_eq!(stager.received_bytes(), wire);
    }

    // BUD-07, SYNC-03
    #[test]
    fn reclaim_work_stays_bounded_when_admissions_replace_released_credit() {
        use bitcoin_rs_p2p::test_support::OrFail;
        use std::cell::{Cell, RefCell};

        let payload = BlockImage::from_local(Network::Regtest.genesis_block());
        let retained = payload.bytes().len() + payload.retained_heap_bytes();
        let budget = std::sync::Arc::new(crate::budget::NodeBudget::from_chainstate_cache_budget(
            bitcoin_rs_storage::split_chainstate_cache_budget(64 * 1024 * 1024),
            4,
        ));
        let memory = std::sync::Arc::new(bitcoin_rs_p2p::inbound::block_memory::BlockMemory::new(
            std::sync::Arc::new(crate::budget::BudgetedIngressLedger::new(budget.clone())),
        ));
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let hashes = [0x61_u8, 0x62, 0x63].map(|seed| Hash256::from_le_bytes(&[seed; 32]));
        for hash in hashes {
            stager.insert_with_credit(
                hash,
                None,
                payload.clone(),
                None,
                Instant::now(),
                Some(memory.reserve(retained, || false).or_fail("staged credit")),
            );
        }
        let (evicted, progress) = stager.evict_for_reclaim(None, 0, || {
            budget.charged_bytes(bitcoin_rs_storage::budget::BudgetOwner::StagedImages)
        });
        assert!(evicted.is_empty());
        assert_eq!(progress.released_bytes, 0);
        assert_eq!(progress.evicted_bytes, 0);
        assert_eq!(stager.received_len(), 3);

        let first_observation = Cell::new(true);
        let replacement_credits = RefCell::new(Vec::new());
        let charged = || {
            if !first_observation.replace(false) {
                replacement_credits.borrow_mut().push(
                    memory
                        .reserve(retained, || false)
                        .or_fail("concurrent ingress credit"),
                );
            }
            budget.charged_bytes(bitcoin_rs_storage::budget::BudgetOwner::StagedImages)
        };
        let (evicted, progress) = stager.evict_for_reclaim(None, retained, charged);
        assert_eq!(evicted, vec![hashes[0]]);
        assert_eq!(progress.released_bytes, 0);
        assert_eq!(
            progress.evicted_bytes,
            u64::try_from(retained).or_fail("retained byte count")
        );
        assert_eq!(replacement_credits.borrow().len(), 1);
        assert!(stager.contains(&hashes[1]));
        assert!(stager.contains(&hashes[2]));
        assert_eq!(stager.received_len(), 2);
    }

    // BUD-07
    #[test]
    fn reclaim_eviction_protects_frontier_and_frees_retained() {
        use bitcoin_rs_p2p::test_support::OrFail;
        let block = Network::Regtest.genesis_block();
        let payload = BlockImage::from_local(block.clone());
        let retained_per_block = payload.bytes().len() + payload.retained_heap_bytes();
        let budget = std::sync::Arc::new(crate::budget::NodeBudget::from_chainstate_cache_budget(
            bitcoin_rs_storage::split_chainstate_cache_budget(64 * 1024 * 1024),
            4,
        ));
        let memory = std::sync::Arc::new(bitcoin_rs_p2p::inbound::block_memory::BlockMemory::new(
            std::sync::Arc::new(crate::budget::BudgetedIngressLedger::new(budget.clone())),
        ));
        let charged =
            || budget.charged_bytes(bitcoin_rs_storage::budget::BudgetOwner::StagedImages);
        let credit = || {
            memory
                .reserve(retained_per_block, || false)
                .or_fail("staged credit")
        };
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let now = Instant::now();
        let frontier = Hash256::from_le_bytes(&[0x41; 32]);
        stager.insert_with_credit(
            frontier,
            Some(frontier),
            BlockImage::from_local(block.clone()),
            None,
            now,
            Some(credit()),
        );
        let mut successors = Vec::new();
        for seed in [0x42_u8, 0x43, 0x44] {
            let hash = Hash256::from_le_bytes(&[seed; 32]);
            stager.insert_with_credit(
                hash,
                Some(frontier),
                BlockImage::from_local(block.clone()),
                None,
                now,
                Some(credit()),
            );
            successors.push(hash);
        }
        assert_eq!(stager.received_len(), 4);
        let two_blocks = retained_per_block.saturating_mul(2);
        let (evicted, progress) = stager.evict_for_reclaim(Some(frontier), two_blocks, charged);
        assert_eq!(evicted, successors[..2].to_vec());
        assert_eq!(
            progress.released_bytes,
            u64::try_from(two_blocks).unwrap_or(u64::MAX)
        );
        assert!(stager.contains(&frontier));
        assert!(stager.contains(&successors[2]));
        assert_eq!(stager.received_len(), 2);
        assert_eq!(stager.received_bytes(), 2 * payload.bytes().len());
        let (evicted_all, _) = stager.evict_for_reclaim(Some(frontier), usize::MAX, charged);
        assert_eq!(evicted_all, vec![successors[2]]);
        assert!(stager.contains(&frontier));
        assert_eq!(stager.received_len(), 1);
        drop(stager);
        let mut stager = BlockStager::new(default_sync_budget(Network::Regtest));
        let mut staged = Vec::new();
        for seed in [0x51_u8, 0x52, 0x53] {
            let hash = Hash256::from_le_bytes(&[seed; 32]);
            stager.insert_with_credit(
                hash,
                Some(frontier),
                BlockImage::from_local(block.clone()),
                None,
                now,
                Some(credit()),
            );
            staged.push(hash);
        }
        let (evicted, _) = stager.evict_for_reclaim(Some(frontier), two_blocks, charged);
        assert_eq!(evicted, staged[..2].to_vec());
        let (rest, _) = stager.evict_for_reclaim(None, usize::MAX, charged);
        assert_eq!(rest, vec![staged[2]]);
        assert_eq!(stager.received_len(), 0);
    }
}
