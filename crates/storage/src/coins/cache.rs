use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use hashbrown::HashTable;
use parking_lot::Mutex;

use super::CoinKey;

const SHARD_COUNT: usize = 256;

struct Admission<'a> {
    key: &'a CoinKey,
    hash: u64,
    value: Bytes,
}

struct ClockEntry {
    key: CoinKey,
    value: Bytes,
    referenced: bool,
}

struct ShardState {
    entries: Vec<ClockEntry>,
    index: HashTable<usize>,
    hand: usize,
}

impl ShardState {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            index: HashTable::new(),
            hand: 0,
        }
    }

    fn entry_bytes(&self) -> u64 {
        self.entries
            .iter()
            .map(|entry| u64::try_from(entry.value.len()).unwrap_or(u64::MAX))
            .sum()
    }

    fn backing_bytes(&self) -> u64 {
        u64::try_from(self.entries.capacity())
            .unwrap_or(u64::MAX)
            .saturating_mul(u64::try_from(size_of::<ClockEntry>()).unwrap_or(u64::MAX))
            .saturating_add(u64::try_from(self.index.allocation_size()).unwrap_or(u64::MAX))
    }

    fn position(&self, key: &CoinKey, hash: u64) -> Option<usize> {
        self.index
            .find(hash, |&slot| self.entries[slot].key == *key)
            .copied()
    }

    fn remove(&mut self, position: usize, hasher: &RandomState) -> u64 {
        let hash = hasher.hash_one(self.entries[position].key.0);
        if let Ok(entry) = self.index.find_entry(hash, |&slot| slot == position) {
            entry.remove();
        }
        let removed = self.entries.swap_remove(position);
        let old_last = self.entries.len();
        if position != old_last {
            let moved_hash = hasher.hash_one(self.entries[position].key.0);
            if let Some(slot) = self.index.find_mut(moved_hash, |&slot| slot == old_last) {
                *slot = position;
            }
        }
        if self.entries.is_empty() {
            self.hand = 0;
        } else if self.hand == old_last {
            self.hand = position % self.entries.len();
        } else {
            self.hand %= self.entries.len();
        }
        u64::try_from(removed.value.len()).unwrap_or(u64::MAX)
    }

    fn evict(&mut self, hasher: &RandomState) -> u64 {
        loop {
            if self.entries.is_empty() {
                return 0;
            }
            let hand = self.hand;
            if self.entries[hand].referenced {
                self.entries[hand].referenced = false;
                self.hand = (hand + 1) % self.entries.len();
            } else {
                return self.remove(hand, hasher);
            }
        }
    }

    fn evict_bytes(&mut self, needed: u64, hasher: &RandomState) -> u64 {
        let mut freed = 0;
        while freed < needed && !self.entries.is_empty() {
            freed += self.evict(hasher);
        }
        freed
    }
}

/// Resident clock cache in front of the `coins` keyspace.
///
/// The budget charges value lengths, actual vector and hash-table backing
/// allocations, and explicit `note_bytes` charges. It does not measure allocator
/// metadata, RSS, shared `Bytes` backing capacity, or the fixed shard directory.
/// Growth reserves room for old and new backing together before allocating,
/// using the hashbrown 0.17 layout bound below. `Vec::try_reserve_exact` may
/// overallocate; its reported capacity is checked before allocating the index.
/// Such allocator over-allocation can transiently exceed the reservation and
/// is rejected rather than retained.
///
/// Invariant: resident bytes (values, overhead, and retained backing) never
/// exceed the budget. Only `install` (called after a durable receipt) and
/// `fill_after_read_guarded` (engine-returned committed bytes) may introduce or
/// change values; `lookup` never returns bytes that did not enter through those
/// two paths.
///
/// Each mutation owns one shard. The atomic claim includes retained bytes
/// and outstanding reservations for growth. A shard can reuse the bytes it
/// just freed; only a positive shortfall competes for the shared budget.
/// Relaxed operations suffice for this numeric limit: the shard mutexes
/// publish entries and protect the lifetime of every reservation. Clear and
/// exact accounting snapshots take all shards in ascending order.
///
/// The node ledger is never called under a shard lock. It charges values and
/// `note_bytes`, not retained backing. Evicted or refused charges are released
/// after unlocking, before any retry.
pub struct CoinCache {
    budget_bytes: u64,
    claimed: AtomicU64,
    shards: Box<[ShardLock]>,
    hasher: RandomState,
    charge: Option<super::super::budget::ChargeHandle>,
}

struct Reservation<'a> {
    cache: &'a CoinCache,
    available: u64,
}

impl Reservation<'_> {
    fn reserve(&mut self, bytes: u64) -> bool {
        if bytes <= self.available {
            return true;
        }
        let extra = bytes - self.available;
        let claimed = self
            .cache
            .claimed
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(extra)
                    .filter(|&total| total <= self.cache.budget_bytes)
            });
        if claimed.is_err() {
            return false;
        }
        self.available = bytes;
        true
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.cache.refund(self.available);
    }
}

#[repr(align(64))]
struct ShardLock {
    epoch: AtomicU64,
    state: Mutex<ShardState>,
}

impl ShardLock {
    fn lock(&self) -> parking_lot::MutexGuard<'_, ShardState> {
        self.state.lock()
    }

    fn vacant(
        &self,
        admission: &Admission<'_>,
        expected_epoch: u64,
    ) -> Option<parking_lot::MutexGuard<'_, ShardState>> {
        let mut shard = self.lock();
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return None;
        }
        if let Some(position) = shard.position(admission.key, admission.hash) {
            shard.entries[position].referenced = true;
            return None;
        }
        Some(shard)
    }
}

/// Conservative bound for hashbrown 0.17 `HashTable<usize>` reservations.
/// Small tables use at most 16 buckets; larger tables round capacity * 8 / 7
/// up to a power of two. Alignment padding and trailing controls add at most 32.
fn table_reservation_bound(capacity: usize) -> Option<usize> {
    let buckets = (capacity.checked_mul(8)? / 7)
        .max(16)
        .checked_next_power_of_two()?;
    buckets
        .checked_mul(size_of::<usize>().checked_add(1)?)?
        .checked_add(32)
}

impl CoinCache {
    #[cfg(test)]
    #[must_use]
    pub fn new(budget_bytes: u64) -> Self {
        Self::with_charge(budget_bytes, None)
    }

    #[must_use]
    pub fn with_charge(
        budget_bytes: u64,
        charge: Option<super::super::budget::ChargeHandle>,
    ) -> Self {
        Self {
            budget_bytes,
            claimed: AtomicU64::new(0),
            shards: (0..SHARD_COUNT)
                .map(|_| ShardLock {
                    epoch: AtomicU64::new(0),
                    state: Mutex::new(ShardState::new()),
                })
                .collect(),
            hasher: RandomState::new(),
            charge,
        }
    }

    fn charge_delta(&self, bytes: u64) -> bool {
        match self.charge.as_ref() {
            Some(handle) => handle.charge(bytes).is_ok(),
            None => true,
        }
    }

    fn release_delta(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        if let Some(handle) = self.charge.as_ref() {
            handle.release(bytes);
        }
    }

    #[must_use]
    pub fn epoch(&self, shard: u8) -> u64 {
        self.shards[usize::from(shard)]
            .epoch
            .load(Ordering::Acquire)
    }

    #[must_use]
    pub const fn budget_bytes(&self) -> u64 {
        self.budget_bytes
    }

    #[must_use]
    pub fn resident_bytes(&self) -> u64 {
        let _shards = self.lock_all();
        self.claimed.load(Ordering::Relaxed)
    }

    fn lock_all(&self) -> [parking_lot::MutexGuard<'_, ShardState>; SHARD_COUNT] {
        std::array::from_fn(|index| self.shards[index].lock())
    }

    fn refund(&self, bytes: u64) {
        if bytes != 0 {
            self.claimed.fetch_sub(bytes, Ordering::Relaxed);
        }
    }

    #[must_use]
    pub fn lookup(&self, key: &CoinKey) -> Option<Bytes> {
        let hash = self.hasher.hash_one(key.0);
        let mut shard = self.shards[usize::from(key.shard())].lock();
        let position = shard.position(key, hash)?;
        let entry = &mut shard.entries[position];
        entry.referenced = true;
        Some(entry.value.clone())
    }

    #[cfg(test)]
    pub fn fill_after_read(&self, key: &CoinKey, value: Bytes) {
        self.fill_after_read_guarded(key, value, self.epoch(key.shard()));
    }

    pub fn fill_after_read_guarded(&self, key: &CoinKey, value: Bytes, expected_epoch: u64) {
        let shard_lock = &self.shards[usize::from(key.shard())];
        let bytes = u64::try_from(value.len()).unwrap_or(u64::MAX);
        let admission = Admission {
            key,
            hash: self.hasher.hash_one(key.0),
            value,
        };
        let vacant = || shard_lock.vacant(&admission, expected_epoch);
        if vacant().is_none() {
            return;
        }
        if self.charge_with_eviction(bytes, vacant) {
            self.insert_charged(shard_lock, admission, expected_epoch);
        }
    }

    fn insert_charged(
        &self,
        shard_lock: &ShardLock,
        admission: Admission<'_>,
        expected_epoch: u64,
    ) {
        let bytes = u64::try_from(admission.value.len()).unwrap_or(u64::MAX);
        let (inserted, evicted) = match shard_lock.vacant(&admission, expected_epoch) {
            Some(mut shard) => self.admit_locked(&mut shard, 0, admission),
            None => (false, 0),
        };
        self.release_delta(evicted);
        if !inserted {
            self.release_delta(bytes);
        }
    }

    /// Replaces the entry for `key`. The old entry always leaves the cache
    /// and the shard epoch always advances, even when the new value is
    /// refused, so a stale read can never survive an install.
    pub fn install(&self, key: &CoinKey, record: Option<Bytes>) {
        let shard_lock = &self.shards[usize::from(key.shard())];
        let hash = self.hasher.hash_one(key.0);
        let bytes = record
            .as_ref()
            .map_or(0, |value| u64::try_from(value.len()).unwrap_or(u64::MAX));
        let record = record.filter(|_| bytes <= self.budget_bytes);
        let retry = record.is_some() && !self.charge_delta(bytes);
        let needed = if retry { self.shortfall(bytes) } else { 0 };

        let mut shard = shard_lock.lock();
        let removed = shard
            .position(key, hash)
            .map_or(0, |position| shard.remove(position, &self.hasher));
        let epoch = shard_lock
            .epoch
            .fetch_add(1, Ordering::Release)
            .wrapping_add(1);
        let Some(value) = record else {
            self.refund(removed);
            drop(shard);
            self.release_delta(removed);
            return;
        };
        let admission = Admission { key, hash, value };
        if retry {
            let freed = removed + shard.evict_bytes(needed.saturating_sub(removed), &self.hasher);
            self.refund(freed);
            drop(shard);
            self.release_delta(freed);
            if self.charge_delta(bytes) {
                self.insert_charged(shard_lock, admission, epoch);
            }
            return;
        }
        let (inserted, evicted) = self.admit_locked(&mut shard, removed, admission);
        drop(shard);
        self.release_delta(removed + evicted);
        if !inserted {
            self.release_delta(bytes);
        }
    }

    fn shortfall(&self, bytes: u64) -> u64 {
        bytes.saturating_sub(self.charge.as_ref().map_or(0, |handle| handle.available()))
    }

    fn charge_with_eviction<'a>(
        &self,
        bytes: u64,
        lock_for_eviction: impl FnOnce() -> Option<parking_lot::MutexGuard<'a, ShardState>>,
    ) -> bool {
        if bytes > self.budget_bytes {
            return false;
        }
        if self.charge_delta(bytes) {
            return true;
        }
        let needed = self.shortfall(bytes);
        let freed = {
            let Some(mut shard) = lock_for_eviction() else {
                return false;
            };
            let freed = shard.evict_bytes(needed, &self.hasher);
            self.refund(freed);
            freed
        };
        self.release_delta(freed);
        self.charge_delta(bytes)
    }

    pub fn note_bytes(&self, shard_index: u8, bytes: usize) {
        let charge = u64::try_from(bytes).unwrap_or(u64::MAX);
        let shard_lock = &self.shards[usize::from(shard_index)];
        if !self.charge_with_eviction(charge, || Some(shard_lock.lock())) {
            return;
        }
        let (admitted, freed) = self.note_locked(shard_lock, charge);
        self.release_delta(freed);
        if !admitted {
            self.release_delta(charge);
        }
    }

    fn note_locked(&self, shard_lock: &ShardLock, charge: u64) -> (bool, u64) {
        let mut shard = shard_lock.lock();
        let mut room = Reservation {
            cache: self,
            available: 0,
        };
        let mut freed = 0;
        while !room.reserve(charge) {
            if shard.entries.is_empty() {
                return (false, freed);
            }
            let evicted = shard.evict(&self.hasher);
            freed += evicted;
            room.available += evicted;
        }
        room.available -= charge;
        (true, freed)
    }

    fn grow(&self, shard: &mut ShardState, room: &mut Reservation<'_>, value_bytes: u64) {
        let Some(capacity) = shard.entries.capacity().max(1).checked_mul(2) else {
            return;
        };
        let Some(table_bound) = table_reservation_bound(capacity) else {
            return;
        };
        let Some(peak) = capacity
            .checked_mul(size_of::<ClockEntry>())
            .and_then(|vector| vector.checked_add(table_bound))
            .and_then(|backing| u64::try_from(backing).ok())
            .and_then(|backing| backing.checked_add(value_bytes))
        else {
            return;
        };
        if !room.reserve(peak) {
            return;
        }
        let mut entries = Vec::new();
        if entries.try_reserve_exact(capacity).is_err() || entries.capacity() > capacity {
            return;
        }
        let mut index = HashTable::new();
        if index.try_reserve(capacity, |_| 0).is_err() || index.allocation_size() > table_bound {
            return;
        }
        for (slot, entry) in shard.entries.iter().enumerate() {
            index.insert_unique(self.hasher.hash_one(entry.key.0), slot, |&slot| {
                self.hasher.hash_one(shard.entries[slot].key.0)
            });
        }
        let old_backing = shard.backing_bytes();
        entries.append(&mut shard.entries);
        shard.entries = entries;
        shard.index = index;
        room.available += old_backing;
        room.available -= shard.backing_bytes();
    }

    fn reindex(&self, shard: &mut ShardState, room: &mut Reservation<'_>, value_bytes: u64) -> u64 {
        let Some(needed) = shard.entries.len().checked_add(1) else {
            return 0;
        };
        let Some(bound) = table_reservation_bound(needed) else {
            return 0;
        };
        let Some(peak) = u64::try_from(bound)
            .ok()
            .and_then(|bytes| bytes.checked_add(value_bytes))
        else {
            return 0;
        };
        let old_index_bytes = u64::try_from(shard.index.allocation_size()).unwrap_or(u64::MAX);
        if !room.reserve(peak.saturating_sub(old_index_bytes)) {
            return 0;
        }
        shard.index = HashTable::new();
        room.available += old_index_bytes;
        if shard.index.try_reserve(needed, |_| 0).is_err() || shard.index.allocation_size() > bound
        {
            shard.index = HashTable::new();
            let mut released = 0;
            for entry in shard.entries.drain(..) {
                let bytes = u64::try_from(entry.value.len()).unwrap_or(u64::MAX);
                room.available += bytes;
                released += bytes;
            }
            shard.hand = 0;
            return released;
        }
        room.available -= u64::try_from(shard.index.allocation_size()).unwrap_or(u64::MAX);
        for (slot, entry) in shard.entries.iter().enumerate() {
            shard
                .index
                .insert_unique(self.hasher.hash_one(entry.key.0), slot, |&slot| {
                    self.hasher.hash_one(shard.entries[slot].key.0)
                });
        }
        0
    }

    fn admit_locked(
        &self,
        shard: &mut ShardState,
        removed: u64,
        admission: Admission<'_>,
    ) -> (bool, u64) {
        let Admission { key, hash, value } = admission;
        let mut room = Reservation {
            cache: self,
            available: removed,
        };
        let value_bytes = u64::try_from(value.len()).unwrap_or(u64::MAX);
        if shard.entries.len() == shard.entries.capacity()
            || shard.index.capacity() == shard.entries.len()
        {
            self.grow(shard, &mut room, value_bytes);
        }
        let mut freed = 0_u64;
        while !shard.entries.is_empty()
            && (shard.entries.len() == shard.entries.capacity() || !room.reserve(value_bytes))
        {
            let evicted = shard.evict(&self.hasher);
            freed += evicted;
            room.available += evicted;
        }
        if shard.entries.len() < shard.entries.capacity()
            && shard.index.capacity() <= shard.entries.len()
        {
            freed += self.reindex(shard, &mut room, value_bytes);
        }
        if shard.entries.len() == shard.entries.capacity()
            || shard.index.capacity() <= shard.entries.len()
            || !room.reserve(value_bytes)
        {
            return (false, freed);
        }
        let slot = shard.entries.len();
        shard.entries.push(ClockEntry {
            key: *key,
            value,
            referenced: true,
        });
        shard.index.insert_unique(hash, slot, |&slot| {
            self.hasher.hash_one(shard.entries[slot].key.0)
        });
        room.available -= value_bytes;
        (true, freed)
    }

    pub fn evict_to_budget(&self) {
        if self.claimed.load(Ordering::Relaxed) <= self.budget_bytes {
            return;
        }
        let mut shards = self.lock_all();
        let mut resident = self.claimed.load(Ordering::Relaxed);
        let mut freed = 0;
        while resident > self.budget_bytes {
            let Some(shard) = shards.iter_mut().max_by_key(|shard| shard.entry_bytes()) else {
                break;
            };
            if shard.entry_bytes() == 0 {
                break;
            }
            let evicted = shard.evict(&self.hasher);
            freed += evicted;
            resident -= evicted;
        }
        for shard in &mut shards {
            if resident <= self.budget_bytes {
                break;
            }
            resident -= shard.backing_bytes();
            **shard = ShardState::new();
        }
        self.claimed.store(resident, Ordering::Relaxed);
        drop(shards);
        self.release_delta(freed);
    }

    pub fn clear(&self) {
        let mut shards = self.lock_all();
        let mut backing = 0;
        for (shard, lock) in shards.iter_mut().zip(&self.shards) {
            backing += shard.backing_bytes();
            **shard = ShardState::new();
            lock.epoch.fetch_add(1, Ordering::Release);
        }
        let charged = self.claimed.swap(0, Ordering::Relaxed) - backing;
        drop(shards);
        self.release_delta(charged);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StorageError;
    use crate::budget::{BudgetCharge, BudgetError, BudgetOwner, ChargeHandle};
    use proptest::prelude::*;
    use std::collections::{BTreeMap, HashSet};
    use std::sync::Arc;

    fn key(shard: u8, tail: u8) -> CoinKey {
        CoinKey([
            shard, tail, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0,
        ])
    }

    fn value(len: usize) -> Bytes {
        Bytes::from(vec![0xa5_u8; len])
    }

    fn backing_of(cache: &CoinCache, shard: u8) -> u64 {
        cache.shards[usize::from(shard)].lock().backing_bytes()
    }

    #[test]
    fn engine_fill_is_readable_but_does_not_replace_existing_commit() {
        let cache = CoinCache::new(8_192);
        let k = key(7, 0);
        cache.fill_after_read(&k, Bytes::from_static(b"engine"));
        assert_eq!(cache.lookup(&k).as_deref(), Some(b"engine".as_slice()));
        cache.install(&k, Some(Bytes::from_static(b"commit")));
        cache.fill_after_read(&k, Bytes::from_static(b"older"));
        assert_eq!(cache.lookup(&k).as_deref(), Some(b"commit".as_slice()));
        cache.install(&k, Some(Bytes::from(vec![0; 8_193])));
        assert_eq!(cache.lookup(&k), None);
        assert!(cache.resident_bytes() <= cache.budget_bytes());
    }

    #[test]
    fn turnover_replacement_and_delete_return_only_current_values() {
        let cache = CoinCache::new(8_192);
        for tail in 0..8_u8 {
            cache.install(&key(7, tail), Some(Bytes::from(vec![tail])));
        }
        for tail in 0..8_u8 {
            assert_eq!(cache.lookup(&key(7, tail)), Some(Bytes::from(vec![tail])));
        }
        cache.install(&key(7, 1), None);
        assert_eq!(cache.lookup(&key(7, 1)), None);
        for tail in (0..8_u8).filter(|&tail| tail != 1) {
            assert_eq!(cache.lookup(&key(7, tail)), Some(Bytes::from(vec![tail])));
        }
        cache.clear();
        for generation in 0..12_u8 {
            for tail in 0..64_u8 {
                let k = key(7, tail);
                let value = Bytes::from(vec![generation, tail]);
                cache.install(&k, Some(value.clone()));
                assert_eq!(cache.lookup(&k), Some(value));
                if tail % 3 == 0 {
                    cache.install(&k, None);
                    assert_eq!(cache.lookup(&k), None);
                }
            }
            for tail in 0..64_u8 {
                if let Some(value) = cache.lookup(&key(7, tail)) {
                    assert_ne!(tail % 3, 0);
                    assert_eq!(value.as_ref(), &[generation, tail]);
                }
            }
        }
    }

    #[test]
    fn empty_values_still_consume_budget_and_clear_releases_backing() -> Result<(), StorageError> {
        let cache = CoinCache::new(8_192);
        for tail in 0..=255 {
            cache.install(&key(7, tail), Some(Bytes::new()));
        }
        let hits = (0..=255)
            .filter(|&tail| cache.lookup(&key(7, tail)).is_some())
            .count();
        assert!(hits > 0 && hits < 256);
        let hit_key_bytes = u64::try_from(hits * size_of::<CoinKey>())
            .map_err(|_| StorageError::InvalidOperation("cache key bytes overflow"))?;
        assert!(cache.resident_bytes() >= hit_key_bytes);
        assert!(cache.resident_bytes() <= cache.budget_bytes());
        for tail in 0..=255 {
            cache.install(&key(7, tail), None);
        }
        assert!(cache.resident_bytes() > 0);
        cache.note_bytes(7, 8_192);
        assert!(cache.resident_bytes() <= cache.budget_bytes());
        cache.clear();
        assert_eq!(cache.resident_bytes(), 0);
        cache.note_bytes(7, 8_192);
        assert_eq!(cache.resident_bytes(), 8_192);
        cache.install(&key(7, 0), Some(Bytes::new()));
        assert_eq!(cache.lookup(&key(7, 0)), None);
        Ok(())
    }

    #[test]
    fn fill_after_read_then_lookup_returns_value() {
        let cache = CoinCache::new(1_000);
        let k = key(3, 7);
        cache.fill_after_read(&k, value(120));
        assert_eq!(
            cache.resident_bytes(),
            120 + backing_of(&cache, 3),
            "resident tracks value bytes plus retained backing"
        );
        assert_eq!(cache.lookup(&k).as_deref(), Some(&[0xa5_u8; 120][..]));
        assert_eq!(cache.resident_bytes(), 120 + backing_of(&cache, 3));
    }

    #[test]
    fn eviction_under_pressure_prefers_unreferenced_entries() {
        let cache = CoinCache::new(4_000);
        let k1 = key(1, 1);
        let k2 = key(1, 2);
        let k3 = key(1, 3);
        let k4 = key(1, 4);
        let k5 = key(1, 5);
        cache.fill_after_read(&k1, value(1_000));
        cache.fill_after_read(&k2, value(1_000));
        cache.fill_after_read(&k3, value(1_000));
        assert_eq!(
            cache.resident_bytes(),
            3_000 + backing_of(&cache, 1),
            "three fills land exactly once each"
        );

        cache.fill_after_read(&k4, value(1_000));
        assert!(cache.resident_bytes() <= 4_000);
        assert!(
            cache.lookup(&k1).is_none(),
            "one pass clears every armed bit and evicts at the hand"
        );

        assert!(
            cache.lookup(&k2).is_some(),
            "a lookup re-arms the entry for a second chance"
        );
        cache.fill_after_read(&k5, value(1_000));
        assert!(cache.resident_bytes() <= 4_000);
        assert_eq!(cache.resident_bytes(), 3_000 + backing_of(&cache, 1));
        assert!(cache.lookup(&k2).is_some(), "armed entry survives one pass");
        assert!(
            cache.lookup(&k3).is_none(),
            "unreferenced entry evicted before the armed one"
        );
        assert!(cache.lookup(&k4).is_some());
        assert!(cache.lookup(&k5).is_some());
    }

    #[test]
    fn delete_fences_old_reads_but_keeps_reads_started_after_charge_release() {
        let (cache, ledger) = equal_cap_cache();
        let cache = Arc::new(cache);
        let cold = key(9, 9);
        let stale = cache.epoch(cold.shard());
        cache.install(&cold, None);
        cache.fill_after_read_guarded(&cold, value(200), stale);
        assert!(cache.lookup(&cold).is_none());
        assert_eq!(cache.resident_bytes(), 0);

        let hot = key(9, 10);
        let peer = key(9, 11);
        let prior = Bytes::from_static(b"prior");
        let stale = cache.epoch(hot.shard());
        cache.fill_after_read_guarded(&hot, prior.clone(), stale);
        assert_eq!(cache.lookup(&hot), Some(prior.clone()));

        let guard = Arc::new(std::sync::OnceLock::new());
        let started = Arc::clone(&guard);
        let reader = Arc::downgrade(&cache);
        *ledger.on_release.lock() = Some(Box::new(move || {
            if let Some(reader) = reader.upgrade() {
                assert!(reader.lookup(&hot).is_none());
                assert!(reader.lookup(&peer).is_none());
                started.get_or_init(|| reader.epoch(peer.shard()));
            }
        }));

        cache.install(&hot, None);
        cache.fill_after_read_guarded(&hot, prior, stale);
        assert!(cache.lookup(&hot).is_none());
        assert_eq!(ledger_outstanding(&ledger), 0);

        let Some(&fresh) = guard.get() else {
            panic!("deleting the resident coin did not release its charge");
        };
        let committed = Bytes::from_static(b"peer");
        cache.fill_after_read_guarded(&peer, committed.clone(), fresh);
        assert_eq!(cache.lookup(&peer), Some(committed));
    }

    #[test]
    fn install_delete_removes_resident_entry() {
        let cache = CoinCache::new(1_000);
        let k = key(9, 9);
        cache.install(&k, Some(value(200)));
        assert_eq!(cache.resident_bytes(), 200 + backing_of(&cache, 9));
        cache.install(&k, None);
        assert_eq!(
            cache.resident_bytes(),
            backing_of(&cache, 9),
            "only the charged value bytes leave; backing is retained"
        );
        assert!(cache.lookup(&k).is_none());
    }

    #[test]
    fn install_replaces_value_and_byte_count() {
        let cache = CoinCache::new(1_000);
        let k = key(2, 2);
        cache.install(&k, Some(value(100)));
        cache.install(&k, Some(value(400)));
        assert_eq!(cache.resident_bytes(), 400 + backing_of(&cache, 2));
        assert_eq!(cache.lookup(&k).map(|v| v.len()), Some(400));
    }

    #[test]
    fn note_bytes_respects_budget_and_evicts() {
        let cache = CoinCache::new(1_000);
        let k = key(4, 4);
        cache.fill_after_read(&k, value(200));
        cache.note_bytes(4, 750);
        assert!(
            cache.lookup(&k).is_none(),
            "overhead pressure evicts entries"
        );
        assert!(cache.resident_bytes() <= 1_000);
        let before_oversize = cache.resident_bytes();
        cache.note_bytes(4, 2_000);
        assert_eq!(
            cache.resident_bytes(),
            before_oversize,
            "oversized charge is ignored"
        );

        let cache = CoinCache::new(1_000);
        cache.fill_after_read(&k, value(100));
        cache.note_bytes(4, 100);
        assert_eq!(cache.resident_bytes(), 200 + backing_of(&cache, 4));
    }

    #[test]
    fn evict_to_budget_is_noop_within_budget() {
        let cache = CoinCache::new(4_000);
        let k1 = key(5, 1);
        let k2 = key(6, 2);
        cache.fill_after_read(&k1, value(1_000));
        cache.fill_after_read(&k2, value(1_000));
        assert!(cache.lookup(&k1).is_some());
        cache.evict_to_budget();
        assert!(cache.resident_bytes() <= 4_000);
        assert!(cache.lookup(&k1).is_some());
        assert!(cache.lookup(&k2).is_some());
    }

    #[test]
    fn clear_drops_every_entry() {
        let cache = CoinCache::new(1_000);
        let k1 = key(7, 1);
        let k2 = key(8, 2);
        cache.install(&k1, Some(value(100)));
        cache.install(&k2, Some(value(200)));
        cache.note_bytes(7, 50);
        cache.clear();
        assert_eq!(cache.resident_bytes(), 0);
        assert!(cache.lookup(&k1).is_none());
        assert!(cache.lookup(&k2).is_none());
    }

    #[test]
    fn oversized_entries_never_reside() {
        let cache = CoinCache::new(100);
        let k = key(1, 1);
        cache.fill_after_read(&k, value(101));
        assert_eq!(cache.resident_bytes(), 0);
        assert!(cache.lookup(&k).is_none());
    }

    #[test]
    fn oversized_committed_replacement_evicts_old_resident_entry() {
        let cache = CoinCache::new(1_200);
        let k = key(1, 1);
        cache.install(&k, Some(value(100)));
        assert_eq!(cache.resident_bytes(), 100 + backing_of(&cache, 1));
        assert!(cache.lookup(&k).is_some());
        cache.install(&k, Some(value(300)));
        assert_eq!(cache.resident_bytes(), 300 + backing_of(&cache, 1));
        assert_eq!(cache.lookup(&k).map(|v| v.len()), Some(300));
        cache.install(&k, Some(value(1_300)));
        assert_eq!(cache.resident_bytes(), backing_of(&cache, 1));
        assert!(
            cache.lookup(&k).is_none(),
            "oversized replacement purges the old entry"
        );
    }

    #[test]
    fn stale_read_fill_does_not_overwrite_newer_commit() {
        let cache = CoinCache::new(1_000);
        let k = key(2, 5);
        let epoch = cache.epoch(k.shard());
        let v_new = Bytes::from_static(b"new-committed-value");
        cache.install(&k, Some(v_new.clone()));
        assert_eq!(cache.lookup(&k), Some(v_new.clone()));

        let v_stale = Bytes::from_static(b"old-stale-value");
        cache.fill_after_read_guarded(&k, v_stale.clone(), epoch);
        assert_eq!(
            cache.lookup(&k),
            Some(v_new),
            "stale read fill must not overwrite newer commit"
        );

        let epoch_before_delete = cache.epoch(k.shard());
        cache.install(&k, None);
        assert!(cache.lookup(&k).is_none());
        cache.fill_after_read_guarded(&k, v_stale, epoch_before_delete);
        assert!(
            cache.lookup(&k).is_none(),
            "stale read fill must not resurrect deleted coin"
        );
    }

    #[derive(Default)]
    struct CappedLedger {
        outstanding: Mutex<u64>,
        on_reserve: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        on_release: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    const LEDGER_CAP: u64 = 301_024;

    impl BudgetCharge for CappedLedger {
        fn reserve_bytes(&self, _owner: BudgetOwner, bytes: u64) -> Result<(), BudgetError> {
            let on_reserve = self.on_reserve.lock().take();
            if let Some(publish) = on_reserve {
                publish();
            }
            let mut outstanding = self.outstanding.lock();
            let next = outstanding.saturating_add(bytes);
            if next > LEDGER_CAP {
                return Err(BudgetError::BudgetExhausted);
            }
            *outstanding = next;
            Ok(())
        }

        fn allocate_bytes(&self, _owner: BudgetOwner, _bytes: u64) -> Result<(), BudgetError> {
            Ok(())
        }

        fn release_bytes(&self, _owner: BudgetOwner, bytes: u64) {
            let mut outstanding = self.outstanding.lock();
            *outstanding = outstanding.saturating_sub(bytes);
            drop(outstanding);
            let on_release = self.on_release.lock().take();
            if let Some(on_release) = on_release {
                on_release();
            }
        }

        fn available_bytes(&self, _owner: BudgetOwner) -> u64 {
            LEDGER_CAP - *self.outstanding.lock()
        }
    }

    fn equal_cap_cache() -> (CoinCache, Arc<CappedLedger>) {
        let ledger = Arc::new(CappedLedger::default());
        let cache = CoinCache::with_charge(
            LEDGER_CAP,
            Some(ChargeHandle::new(ledger.clone(), BudgetOwner::CoinCache)),
        );
        (cache, ledger)
    }

    fn ledger_outstanding(ledger: &CappedLedger) -> u64 {
        *ledger.outstanding.lock()
    }

    // BUD-07
    #[test]
    fn equal_cap_fill_evicts_charged_bytes_to_admit_new_key() {
        let (cache, ledger) = equal_cap_cache();
        let k1 = key(1, 1);
        let k2 = key(1, 2);
        let k3 = key(1, 3);
        let k4 = key(1, 4);
        cache.fill_after_read(&k1, value(100_000));
        cache.fill_after_read(&k2, value(100_000));
        cache.fill_after_read(&k3, value(100_000));
        assert_eq!(ledger_outstanding(&ledger), 300_000);
        assert_eq!(cache.resident_bytes(), 300_000 + backing_of(&cache, 1));

        cache.fill_after_read(&k4, value(100_000));
        assert_eq!(
            ledger_outstanding(&ledger) + backing_of(&cache, 1),
            cache.resident_bytes(),
            "ledger mirrors exactly the charged value bytes, no leak"
        );
        assert_eq!(cache.resident_bytes(), 300_000 + backing_of(&cache, 1));
        assert!(
            cache.lookup(&k4).is_some(),
            "a full ledger must not stall turnover the clock can fund"
        );
        assert!(cache.lookup(&k1).is_none());
        assert!(cache.lookup(&k2).is_some());
        assert!(cache.lookup(&k3).is_some());
    }

    #[test]
    fn superseded_reads_do_not_evict_residents_to_retry_a_charge() {
        let publications: [fn(&CoinCache); 3] = [
            |cache| cache.install(&key(1, 1), Some(value(60_000))),
            |cache| cache.install(&key(1, 4), Some(value(60_000))),
            |cache| cache.fill_after_read(&key(1, 1), value(60_000)),
        ];
        for publish in publications {
            let (cache, ledger) = equal_cap_cache();
            let cache = Arc::new(cache);
            let retained = [key(1, 2), key(1, 3)];
            for key in retained {
                cache.fill_after_read(&key, value(100_000));
            }
            let writer = Arc::clone(&cache);
            *ledger.on_reserve.lock() = Some(Box::new(move || publish(&writer)));
            cache.fill_after_read(&key(1, 1), value(100_000));

            for key in retained {
                assert!(cache.lookup(&key).is_some());
            }
            assert_eq!(ledger_outstanding(&ledger), 260_000);
            assert_eq!(cache.resident_bytes(), 260_000 + backing_of(&cache, 1));
            cache.clear();
            assert_eq!(ledger_outstanding(&ledger), 0);
        }
    }

    #[test]
    fn duplicate_resident_fill_with_saturated_ledger_does_not_evict_or_change_balance() {
        let (cache, ledger) = equal_cap_cache();
        let k1 = key(1, 1);
        let k2 = key(1, 2);
        let k3 = key(1, 3);
        let v1_orig = Bytes::from(vec![0x11_u8; 100_000]);
        let v2_orig = Bytes::from(vec![0x22_u8; 100_000]);
        let v3_orig = Bytes::from(vec![0x33_u8; 100_000]);
        cache.fill_after_read(&k1, v1_orig.clone());
        cache.fill_after_read(&k2, v2_orig.clone());
        cache.fill_after_read(&k3, v3_orig.clone());

        let baseline_ledger = ledger_outstanding(&ledger);
        let baseline_resident = cache.resident_bytes();
        assert_eq!(baseline_ledger, 300_000);
        assert_eq!(baseline_resident, 300_000 + backing_of(&cache, 1));

        let v1_dup = Bytes::from(vec![0xaa_u8; 100_000]);
        let v2_dup = Bytes::from(vec![0xbb_u8; 100_000]);
        let v3_dup = Bytes::from(vec![0xcc_u8; 100_000]);
        cache.fill_after_read(&k1, v1_dup);
        cache.fill_after_read(&k2, v2_dup);
        cache.fill_after_read(&k3, v3_dup);

        assert_eq!(
            ledger_outstanding(&ledger),
            baseline_ledger,
            "charged balance must remain unchanged on duplicate resident fill"
        );
        assert_eq!(
            cache.resident_bytes(),
            baseline_resident,
            "resident balance must remain unchanged on duplicate resident fill"
        );
        assert_eq!(cache.lookup(&k1).as_ref(), Some(&v1_orig));
        assert_eq!(cache.lookup(&k2).as_ref(), Some(&v2_orig));
        assert_eq!(cache.lookup(&k3).as_ref(), Some(&v3_orig));
    }

    // BUD-07
    #[test]
    fn equal_cap_install_releases_old_charge_and_turns_over() {
        let (cache, ledger) = equal_cap_cache();
        let k1 = key(1, 1);
        let k2 = key(1, 2);
        let k3 = key(1, 3);
        cache.fill_after_read(&k1, value(100_000));
        cache.fill_after_read(&k2, value(100_000));
        cache.fill_after_read(&k3, value(100_000));
        assert_eq!(ledger_outstanding(&ledger), 300_000);
        assert_eq!(cache.resident_bytes(), 300_000 + backing_of(&cache, 1));

        cache.install(&k1, Some(value(150_000)));
        assert_eq!(cache.lookup(&k1).map(|entry| entry.len()), Some(150_000));
        let survivors = [&k2, &k3]
            .into_iter()
            .filter(|k| cache.lookup(k).is_some())
            .count();
        assert_eq!(survivors, 1, "clock eviction funds the larger replacement");
        let resident = cache.resident_bytes();
        assert_eq!(resident, 250_000 + backing_of(&cache, 1));
        assert_eq!(
            ledger_outstanding(&ledger) + backing_of(&cache, 1),
            resident,
            "old charge released before the replacement is charged, no leak"
        );

        let k9 = key(1, 9);
        let Ok(overlarge) = usize::try_from(LEDGER_CAP + 1) else {
            panic!("ledger cap does not fit usize");
        };
        cache.install(&k9, Some(value(overlarge)));
        assert!(cache.lookup(&k9).is_none(), "overlarge items stay rejected");
        assert_eq!(cache.lookup(&k1).map(|entry| entry.len()), Some(150_000));
        assert_eq!(cache.resident_bytes(), 250_000 + backing_of(&cache, 1));
        assert_eq!(ledger_outstanding(&ledger), 250_000);
    }

    #[test]
    fn replacing_one_shard_does_not_block_an_unrelated_install() {
        use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
        use std::time::Duration;

        struct PausedDrop {
            entered: SyncSender<()>,
            resume: Receiver<()>,
        }

        impl AsRef<[u8]> for PausedDrop {
            fn as_ref(&self) -> &[u8] {
                b"prior"
            }
        }

        impl Drop for PausedDrop {
            fn drop(&mut self) {
                let _ = self.entered.send(());
                let _ = self.resume.recv_timeout(Duration::from_secs(5));
            }
        }

        let cache = CoinCache::new(4_096);
        let (entered, paused) = sync_channel(1);
        let (release, resume) = sync_channel(1);
        let (installed, finished) = sync_channel(1);
        let prior = Bytes::from_owner(PausedDrop { entered, resume });
        cache.install(&key(1, 0), Some(prior));
        std::thread::scope(|scope| {
            scope.spawn(|| cache.install(&key(1, 0), Some(value(32))));
            assert!(paused.recv_timeout(Duration::from_secs(2)).is_ok());
            scope.spawn(|| {
                cache.install(&key(2, 0), Some(value(64)));
                let _ = installed.send(());
            });
            let progressed = finished.recv_timeout(Duration::from_secs(2));
            let _ = release.send(());
            assert!(progressed.is_ok());
        });
        assert_eq!(cache.lookup(&key(1, 0)), Some(value(32)));
        assert_eq!(cache.lookup(&key(2, 0)), Some(value(64)));
    }

    // BUD-06, BUD-07
    #[test]
    fn notes_release_evicted_values_but_not_retained_backing() {
        let (cache, ledger) = equal_cap_cache();
        let k = key(1, 0);
        cache.install(&k, Some(value(100_000)));
        cache.note_bytes(1, 201_024);
        assert_eq!(cache.lookup(&k), None);
        assert_eq!(ledger_outstanding(&ledger), 201_024);
        cache.note_bytes(2, 100_000);
        assert_eq!(ledger_outstanding(&ledger), 201_024);
        assert_eq!(cache.resident_bytes(), 201_024 + backing_of(&cache, 1));
        cache.clear();
        assert_eq!(ledger_outstanding(&ledger), 0);
    }

    // BUD-06
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn notes_cannot_wrap_past_the_shared_byte_limit() {
        let cache = CoinCache::new(u64::MAX);
        cache.note_bytes(1, usize::MAX - 1);
        cache.note_bytes(2, 2);
        assert_eq!(cache.resident_bytes(), u64::MAX - 1);
        cache.note_bytes(2, 1);
        assert_eq!(cache.resident_bytes(), u64::MAX);
        cache.clear();
        assert_eq!(cache.resident_bytes(), 0);
    }

    // BUD-06, BUD-07
    #[test]
    fn concurrent_shards_cannot_both_spend_the_last_slot() {
        let cache = CoinCache::new(1_000);
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for shard in [1, 2] {
                let cache = &cache;
                let start = &start;
                scope.spawn(move || {
                    let record = value(600);
                    start.wait();
                    cache.install(&key(shard, 0), Some(record));
                });
            }
        });
        let admitted = [1, 2]
            .into_iter()
            .filter(|&shard| cache.lookup(&key(shard, 0)).is_some())
            .count();
        assert_eq!(admitted, 1);
        assert_eq!(
            cache.resident_bytes(),
            600 + backing_of(&cache, 1) + backing_of(&cache, 2)
        );
        assert!(cache.resident_bytes() <= cache.budget_bytes());
    }

    // BUD-06, BUD-07
    #[test]
    fn concurrent_replacements_evictions_and_clear_balance_the_ledger() {
        let (cache, ledger) = equal_cap_cache();
        let start = std::sync::Barrier::new(5);
        std::thread::scope(|scope| {
            for worker in 0..4_u8 {
                let cache = &cache;
                let start = &start;
                scope.spawn(move || {
                    let record = value(60_000 + usize::from(worker) * 10_000);
                    start.wait();
                    for round in 0..32 {
                        let k = key(worker % 2, round % 3);
                        cache.install(&k, Some(record.clone()));
                        if round % 5 == 0 {
                            cache.install(&k, None);
                        }
                    }
                });
            }
            start.wait();
            for _ in 0..8 {
                cache.clear();
            }
        });
        let mut live = 0_u64;
        for shard in 0..2 {
            for tail in 0..3 {
                if let Some(record) = cache.lookup(&key(shard, tail)) {
                    live += u64::try_from(record.len()).unwrap_or(u64::MAX);
                }
            }
        }
        assert_eq!(ledger_outstanding(&ledger), live);
        assert_eq!(
            cache.resident_bytes(),
            live + backing_of(&cache, 0) + backing_of(&cache, 1)
        );
        assert!(cache.resident_bytes() <= LEDGER_CAP);
        cache.clear();
        assert_eq!(ledger_outstanding(&ledger), 0);
        assert_eq!(cache.resident_bytes(), 0);
    }

    #[derive(Clone, Debug)]
    enum Action {
        Fill(CoinKey, usize),
        InstallSome(CoinKey, usize),
        InstallNone(CoinKey),
        Note(u8, usize),
        Evict,
        Clear,
    }

    fn coin_key_strategy() -> impl Strategy<Value = CoinKey> {
        (0_u8..8, proptest::array::uniform32(any::<u8>())).prop_map(|(shard, mut bytes)| {
            bytes[0] = shard;
            CoinKey(bytes)
        })
    }

    fn action_strategy() -> impl Strategy<Value = Action> {
        prop_oneof![
            6 => (coin_key_strategy(), 1_usize..=600_usize).prop_map(|(key, len)| Action::Fill(key, len)),
            3 => (coin_key_strategy(), 1_usize..=600_usize).prop_map(|(key, len)| Action::InstallSome(key, len)),
            2 => coin_key_strategy().prop_map(Action::InstallNone),
            1 => (0_u8..8_u8, 1_usize..=600_usize).prop_map(|(shard, len)| Action::Note(shard, len)),
            1 => Just(Action::Evict),
            1 => Just(Action::Clear),
        ]
    }

    proptest! {
    #![proptest_config(proptest::test_runner::Config {
        failure_persistence: Some(std::boxed::Box::new(
            proptest::test_runner::FileFailurePersistence::Direct(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../testdata/storage/regressions/coins/cache.txt"
            )),
        )),
        ..(ProptestConfig {
            cases: std::env::var("PROPTEST_CASES")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(256),
            ..ProptestConfig::default()
        })
    })]
        #[test]
        fn full_key_turnover_preserves_latest_values(
            budget in 2_000_u64..16_000_u64,
            actions in prop::collection::vec(action_strategy(), 1..400),
        ) {
            let cache = CoinCache::new(budget);
            let mut latest: BTreeMap<CoinKey, Bytes> = BTreeMap::new();
            let mut filled_since_commit: HashSet<CoinKey> = HashSet::new();
            for (step_index, action) in actions.iter().enumerate() {
                match action {
                    Action::Fill(key, len) => {
                        cache.fill_after_read(key, Bytes::from(vec![0xa5_u8; *len]));
                        filled_since_commit.insert(*key);
                    }
                    Action::InstallSome(key, len) => {
                        let value = Bytes::from(vec![0xa5_u8; *len]);
                        cache.install(key, Some(value.clone()));
                        latest.insert(*key, value);
                        filled_since_commit.remove(key);
                    }
                    Action::InstallNone(key) => {
                        cache.install(key, None);
                        latest.remove(key);
                        filled_since_commit.remove(key);
                    }
                    Action::Note(shard_index, len) => {
                        cache.note_bytes(*shard_index, *len);
                    }
                    Action::Evict => {
                        cache.evict_to_budget();
                    }
                    Action::Clear => {
                        cache.clear();
                        latest.clear();
                        filled_since_commit.clear();
                    }
                }
                for (key, committed) in &latest {
                    if filled_since_commit.contains(key) {
                        continue;
                    }
                    if let Some(hit) = cache.lookup(key) {
                        prop_assert_eq!(
                            &hit,
                            committed,
                            "step {}: resident value diverges from the latest commit",
                            step_index
                        );
                    }
                }
                let resident = cache.resident_bytes();
                prop_assert!(resident <= budget, "step {step_index} BUD-06");
            }
        }
    }
}
