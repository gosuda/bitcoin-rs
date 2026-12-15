use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use hashbrown::HashTable;
use parking_lot::Mutex;
use sha2::{Digest as _, Sha256};

use crate::primitives::Wtxid;
use crate::script::VerifyFlags;

/// Maximum live `(wtxid, flag-bits)` entries retained.
pub const SCRIPT_EXECUTION_CACHE_ENTRIES: usize = 1 << 18;

const SHARD_COUNT: usize = 32;
const STALE_PER_SHARD: usize = SCRIPT_EXECUTION_CACHE_ENTRIES / (4 * SHARD_COUNT);
const EMPTY: u64 = u64::MAX;

type CacheKey = (Wtxid, u32);

struct Entry {
    key: CacheKey,
    generation: u64,
    live: bool,
}

#[derive(Default)]
struct ShardState {
    live: HashTable<usize>,
    queue: VecDeque<Entry>,
    start: usize,
}

impl ShardState {
    fn contains(&self, key: CacheKey, hash: u64) -> bool {
        self.live
            .find(hash, |&slot| {
                self.queue[slot.wrapping_sub(self.start)].key == key
            })
            .is_some()
    }

    fn insert(&mut self, key: CacheKey, hash: u64, generation: u64, hasher: &RandomState) {
        let slot = self.start.wrapping_add(self.queue.len());
        self.queue.push_back(Entry {
            key,
            generation,
            live: true,
        });
        self.live.insert_unique(hash, slot, |&slot| {
            hasher.hash_one(self.queue[slot.wrapping_sub(self.start)].key)
        });
    }

    fn remove(&mut self, key: CacheKey, hash: u64, hasher: &RandomState) -> bool {
        let Ok(entry) = self.live.find_entry(hash, |&slot| {
            self.queue[slot.wrapping_sub(self.start)].key == key
        }) else {
            return false;
        };
        let (slot, _) = entry.remove();
        self.queue[slot.wrapping_sub(self.start)].live = false;
        while self.queue.front().is_some_and(|entry| !entry.live) {
            self.queue.pop_front();
            self.start = self.start.wrapping_add(1);
        }
        let limit = self.live.len() + STALE_PER_SHARD;
        let sparse = self.queue.capacity() > 2 * limit || self.live.capacity() > 4 * limit;
        if self.queue.len() > limit || sparse {
            self.queue.retain(|entry| entry.live);
            self.start = 0;
            if sparse {
                self.queue.shrink_to(limit);
                self.live = HashTable::with_capacity(limit);
            } else {
                self.live.clear();
            }
            for (slot, entry) in self.queue.iter().enumerate() {
                self.live
                    .insert_unique(hasher.hash_one(entry.key), slot, |&i| {
                        hasher.hash_one(self.queue[i].key)
                    });
            }
        }
        true
    }

    fn oldest(&self) -> u64 {
        self.queue.front().map_or(EMPTY, |entry| entry.generation)
    }
}

#[repr(align(64))]
struct Shard {
    state: Mutex<ShardState>,
    oldest: AtomicU64,
}

/// Each exact key is serialized by its shard. A full-cache insert locks
/// the destination and the oldest live entry's shard in ascending order.
/// The published heads are hints; eviction rechecks the generation under lock.
pub struct ScriptExecutionCache {
    shards: [Shard; SHARD_COUNT],
    hasher: RandomState,
    live: AtomicUsize,
    next_generation: AtomicU64,
    head_publication: Mutex<()>,
}

impl ScriptExecutionCache {
    #[must_use]
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Shard {
                state: Mutex::default(),
                oldest: AtomicU64::new(EMPTY),
            }),
            hasher: RandomState::new(),
            live: AtomicUsize::new(0),
            next_generation: AtomicU64::new(0),
            head_publication: Mutex::new(()),
        }
    }

    fn location(&self, key: CacheKey) -> (usize, u64) {
        let hash = self.hasher.hash_one(key);
        (usize::from(hash.to_le_bytes()[4]) % SHARD_COUNT, hash)
    }

    fn oldest(&self) -> Option<(u64, usize)> {
        self.shards
            .iter()
            .enumerate()
            .map(|(i, shard)| (shard.oldest.load(Ordering::Acquire), i))
            .min()
    }

    pub fn insert(&self, wtxid: Wtxid, flags: VerifyFlags) {
        let key = (wtxid, flags.bits());
        let (index, hash) = self.location(key);
        let shard = &self.shards[index];
        loop {
            let victim = if self.live.load(Ordering::Acquire) == SCRIPT_EXECUTION_CACHE_ENTRIES {
                self.oldest()
            } else {
                None
            };
            let (mut state, mut other) = match victim {
                Some((_, i)) if i < index => {
                    let other = self.shards[i].state.lock();
                    (shard.state.lock(), Some(other))
                }
                Some((_, i)) if i > index => {
                    (shard.state.lock(), Some(self.shards[i].state.lock()))
                }
                _ => (shard.state.lock(), None),
            };
            if state.contains(key, hash) {
                return;
            }
            let reserved = self
                .live
                .try_update(Ordering::AcqRel, Ordering::Acquire, |live| {
                    (live < SCRIPT_EXECUTION_CACHE_ENTRIES).then_some(live + 1)
                });
            let mut evicted = None;
            if reserved.is_err() {
                let Some((generation, i)) = victim else {
                    continue;
                };
                let source = other.as_deref_mut().unwrap_or(&mut state);
                let Some(front) = source.queue.front() else {
                    continue;
                };
                if front.generation != generation {
                    continue;
                }
                {
                    let _publication = self.head_publication.lock();
                    if self.oldest() != victim {
                        continue;
                    }
                }
                let old_key = front.key;
                let removed = source.remove(old_key, self.hasher.hash_one(old_key), &self.hasher);
                debug_assert!(removed);
                evicted = Some(i);
            }
            let _publication = state.live.is_empty().then(|| self.head_publication.lock());
            let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
            state.insert(key, hash, generation, &self.hasher);
            if let Some(i) = evicted {
                let source = other.as_deref().unwrap_or(&state);
                self.shards[i]
                    .oldest
                    .store(source.oldest(), Ordering::Release);
            }
            if state.live.len() == 1 && evicted != Some(index) {
                shard.oldest.store(generation, Ordering::Release);
            }
            return;
        }
    }

    pub(crate) fn contains(&self, wtxid: Wtxid, flags: VerifyFlags) -> bool {
        let key = (wtxid, flags.bits());
        let (index, hash) = self.location(key);
        self.shards[index].state.lock().contains(key, hash)
    }

    pub fn take(&self, wtxid: Wtxid, flags: VerifyFlags) -> bool {
        let key = (wtxid, flags.bits());
        let (index, hash) = self.location(key);
        let shard = &self.shards[index];
        let mut state = shard.state.lock();
        let oldest = state.oldest();
        if !state.remove(key, hash, &self.hasher) {
            return false;
        }
        if state.oldest() != oldest {
            shard.oldest.store(state.oldest(), Ordering::Release);
        }
        self.live.fetch_sub(1, Ordering::AcqRel);
        true
    }
}

pub struct WindowCacheTakes<'a> {
    cache: &'a ScriptExecutionCache,
    taken: Vec<(Wtxid, VerifyFlags)>,
}

impl<'a> WindowCacheTakes<'a> {
    pub fn new(cache: &'a ScriptExecutionCache) -> Self {
        Self {
            cache,
            taken: Vec::new(),
        }
    }

    pub fn take(&mut self, wtxid: Wtxid, flags: VerifyFlags) -> bool {
        let hit = self.cache.take(wtxid, flags);
        if hit {
            self.taken.push((wtxid, flags));
        }
        hit
    }

    pub fn decide(
        &mut self,
        wtxids: impl ExactSizeIterator<Item = Wtxid>,
        flags: VerifyFlags,
    ) -> WindowCacheDecisions {
        let wtxids: Vec<_> = wtxids.collect();
        let order = wtxid_order_hash(wtxids.iter().copied());
        let hits = wtxids
            .into_iter()
            .map(|wtxid| self.take(wtxid, flags))
            .collect();
        WindowCacheDecisions { order, flags, hits }
    }

    pub fn rollback(self) {
        self.rollback_to(0);
    }

    pub fn checkpoint(&self) -> usize {
        self.taken.len()
    }

    pub fn rollback_to(self, pos: usize) {
        for (wtxid, flags) in self.taken.into_iter().skip(pos) {
            self.cache.insert(wtxid, flags);
        }
    }
}

pub struct WindowCacheDecisions {
    order: [u8; 32],
    flags: VerifyFlags,
    hits: Vec<bool>,
}

impl WindowCacheDecisions {
    #[must_use]
    pub fn len(&self) -> usize {
        self.hits.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hits.is_empty()
    }

    pub(crate) fn hit(&self, index: usize) -> bool {
        self.hits[index]
    }

    pub(crate) fn order(&self) -> [u8; 32] {
        self.order
    }

    pub(crate) fn flags(&self) -> VerifyFlags {
        self.flags
    }
}

pub(crate) fn wtxid_order_hash(wtxids: impl IntoIterator<Item = Wtxid>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for wtxid in wtxids {
        hasher.update(wtxid.as_bytes());
    }
    hasher.finalize().into()
}

impl Default for ScriptExecutionCache {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for ScriptExecutionCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScriptExecutionCache")
            .field("live", &self.live.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::Hash256;

    fn key(i: usize) -> Wtxid {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&i.to_le_bytes()[..4]);
        Wtxid(Hash256::from_le_bytes(&bytes))
    }

    fn live_len(cache: &ScriptExecutionCache) -> usize {
        cache.shards.iter().map(|s| s.state.lock().live.len()).sum()
    }

    fn queue_len(cache: &ScriptExecutionCache) -> usize {
        cache
            .shards
            .iter()
            .map(|s| s.state.lock().queue.len())
            .sum()
    }

    // SCR-06
    #[test]
    fn competing_consumers_take_each_exact_key_once() {
        let cache = ScriptExecutionCache::new();
        let flags = VerifyFlags::MANDATORY;
        let start = std::sync::Barrier::new(4);
        let hits = std::sync::atomic::AtomicUsize::new(0);
        for i in 0..256 {
            cache.insert(key(i), flags);
            cache.insert(key(i), VerifyFlags::STANDARD);
        }
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    start.wait();
                    for i in 0..256 {
                        if cache.take(key(i), flags) {
                            hits.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_eq!(hits.into_inner(), 256);
        for i in 0..256 {
            assert!(!cache.contains(key(i), flags));
            assert!(cache.take(key(i), VerifyFlags::STANDARD));
        }
        assert_eq!(live_len(&cache), 0);
    }

    // SCR-06
    #[test]
    fn checkpoint_rollback_restores_only_consumed_suffix_in_order() {
        let cache = ScriptExecutionCache::new();
        let flags = VerifyFlags::MANDATORY;
        for i in 0..64 {
            cache.insert(key(i), flags);
        }
        let mut takes = WindowCacheTakes::new(&cache);
        assert!(takes.take(key(0), flags));
        assert!(!takes.take(key(1), VerifyFlags::STANDARD));
        let checkpoint = takes.checkpoint();
        let decisions = takes.decide((0..64).rev().map(key), flags);
        assert_eq!(decisions.order(), wtxid_order_hash((0..64).rev().map(key)));
        for i in 0..64 {
            assert_eq!(decisions.hit(i), i != 63);
        }
        takes.rollback_to(checkpoint);
        assert!(!cache.contains(key(0), flags));
        for i in 1..64 {
            assert!(cache.contains(key(i), flags));
            assert!(!cache.take(key(i), VerifyFlags::STANDARD));
            assert!(cache.take(key(i), flags));
            assert!(!cache.take(key(i), flags));
        }
    }

    #[test]
    fn a_locked_shard_does_not_block_other_keys_below_capacity() {
        let cache = ScriptExecutionCache::new();
        let flags = VerifyFlags::MANDATORY;
        let tx = key(17);
        let (index, _) = cache.location((tx, flags.bits()));
        let (send, receive) = crossbeam_channel::bounded(1);
        std::thread::scope(|scope| {
            let guard = cache.shards[(index + 1) % SHARD_COUNT].state.lock();
            scope.spawn(|| {
                cache.insert(tx, flags);
                let hit = cache.contains(tx, flags) && cache.take(tx, flags);
                assert!(send.send(hit).is_ok());
            });
            let result = receive.recv_timeout(std::time::Duration::from_secs(2));
            drop(guard);
            assert_eq!(result, Ok(true));
        });
    }

    #[test]
    fn repeated_takes_behind_a_live_head_keep_the_latest_entry_after_compaction() {
        let cache = ScriptExecutionCache::new();
        let flags = VerifyFlags::MANDATORY;
        let mut first = [None; SHARD_COUNT];
        for i in 0..=SHARD_COUNT {
            let next = key(i);
            let (index, _) = cache.location((next, flags.bits()));
            let Some(head) = first[index].replace(next) else {
                continue;
            };
            cache.insert(head, flags);
            for _ in 0..=STALE_PER_SHARD {
                cache.insert(next, flags);
                assert!(cache.take(next, flags));
            }
            cache.insert(next, flags);
            assert!(queue_len(&cache) <= 2 + STALE_PER_SHARD);
            assert!(cache.take(head, flags));
            assert!(cache.take(next, flags));
            assert!(!cache.take(next, flags));
            break;
        }
    }

    #[test]
    fn replacement_rechecks_an_older_head_published_after_the_scan() {
        let cache = ScriptExecutionCache::new();
        let flags = VerifyFlags::MANDATORY;
        let shard_of = |tx| cache.location((tx, flags.bits())).0;
        let [first, second, replacement] = std::array::from_fn(|index| {
            (0..4096)
                .map(key)
                .find(|&tx| shard_of(tx) == index)
                .unwrap_or_else(|| panic!("no key for shard {index}"))
        });
        cache.insert(first, flags);
        cache.insert(second, flags);
        for tx in (0..)
            .map(key)
            .filter(|&tx| shard_of(tx) > 2)
            .take(SCRIPT_EXECUTION_CACHE_ENTRIES - 2)
        {
            cache.insert(tx, flags);
        }

        std::thread::scope(|scope| {
            let pending = cache.shards[0].state.lock();
            cache.shards[0].oldest.store(EMPTY, Ordering::Release);
            let destination = cache.shards[2].state.lock();
            scope.spawn(|| cache.insert(replacement, flags));
            let start = std::time::Instant::now();
            while !cache.shards[1].state.is_locked() {
                assert!(start.elapsed() < std::time::Duration::from_secs(2));
                std::thread::yield_now();
            }
            cache.shards[0]
                .oldest
                .store(pending.oldest(), Ordering::Release);
            drop(pending);
            drop(destination);
        });

        assert_eq!(live_len(&cache), SCRIPT_EXECUTION_CACHE_ENTRIES);
        assert!(!cache.take(first, flags));
        assert!(cache.take(second, flags));
        assert!(cache.take(replacement, flags));
    }

    #[test]
    fn concurrent_replacement_keeps_the_global_fifo_and_capacity() {
        let cache = ScriptExecutionCache::new();
        let flags = VerifyFlags::MANDATORY;
        for i in 0..SCRIPT_EXECUTION_CACHE_ENTRIES {
            cache.insert(key(i), flags);
        }
        let start = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for worker in 0..4 {
                let cache = &cache;
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    for i in (worker..256).step_by(4) {
                        cache.insert(key(SCRIPT_EXECUTION_CACHE_ENTRIES + i), flags);
                    }
                });
            }
        });
        assert_eq!(live_len(&cache), SCRIPT_EXECUTION_CACHE_ENTRIES);
        for i in 0..256 {
            assert!(!cache.take(key(i), flags));
            assert!(cache.take(key(SCRIPT_EXECUTION_CACHE_ENTRIES + i), flags));
        }
        assert!(cache.take(key(256), flags));
    }

    // SCR-06
    #[test]
    fn insert_then_take_hits_exactly_once() {
        let cache = ScriptExecutionCache::new();
        cache.insert(key(1), VerifyFlags::MANDATORY);
        assert!(cache.take(key(1), VerifyFlags::MANDATORY));
        assert!(!cache.take(key(1), VerifyFlags::MANDATORY));
    }

    // SCR-06
    #[test]
    fn different_flags_miss_and_leave_the_entry_live() {
        let cache = ScriptExecutionCache::new();
        cache.insert(key(2), VerifyFlags::MANDATORY);
        assert!(!cache.take(key(2), VerifyFlags::P2SH));
        assert!(!cache.take(key(2), VerifyFlags::STANDARD));
        assert!(cache.take(key(2), VerifyFlags::MANDATORY));
    }

    #[test]
    fn reinserting_a_live_key_adds_no_second_queue_node() {
        let cache = ScriptExecutionCache::new();
        cache.insert(key(3), VerifyFlags::MANDATORY);
        cache.insert(key(3), VerifyFlags::MANDATORY);
        assert_eq!(live_len(&cache), 1);
        assert_eq!(queue_len(&cache), 1);
        assert!(cache.take(key(3), VerifyFlags::MANDATORY));
    }

    // SCR-06
    #[test]
    fn capacity_plus_one_evicts_the_oldest() {
        let cache = ScriptExecutionCache::new();
        for i in 0..SCRIPT_EXECUTION_CACHE_ENTRIES {
            cache.insert(key(i), VerifyFlags::MANDATORY);
        }
        assert_eq!(live_len(&cache), SCRIPT_EXECUTION_CACHE_ENTRIES);
        cache.insert(key(SCRIPT_EXECUTION_CACHE_ENTRIES), VerifyFlags::MANDATORY);
        assert_eq!(live_len(&cache), SCRIPT_EXECUTION_CACHE_ENTRIES);
        assert!(!cache.take(key(0), VerifyFlags::MANDATORY));
        assert!(cache.take(key(1), VerifyFlags::MANDATORY));
        assert!(cache.take(key(SCRIPT_EXECUTION_CACHE_ENTRIES), VerifyFlags::MANDATORY));
    }

    #[test]
    fn taken_keys_are_not_counted_toward_eviction() {
        let cache = ScriptExecutionCache::new();
        for i in 0..SCRIPT_EXECUTION_CACHE_ENTRIES {
            cache.insert(key(i), VerifyFlags::MANDATORY);
        }
        assert!(cache.take(key(0), VerifyFlags::MANDATORY));
        cache.insert(key(SCRIPT_EXECUTION_CACHE_ENTRIES), VerifyFlags::MANDATORY);
        assert_eq!(live_len(&cache), SCRIPT_EXECUTION_CACHE_ENTRIES);
        cache.insert(
            key(SCRIPT_EXECUTION_CACHE_ENTRIES + 1),
            VerifyFlags::MANDATORY,
        );
        assert_eq!(live_len(&cache), SCRIPT_EXECUTION_CACHE_ENTRIES);
        assert!(!cache.take(key(0), VerifyFlags::MANDATORY));
        assert!(!cache.take(key(1), VerifyFlags::MANDATORY));
        assert!(cache.take(key(2), VerifyFlags::MANDATORY));
        assert!(cache.take(key(SCRIPT_EXECUTION_CACHE_ENTRIES), VerifyFlags::MANDATORY));
        assert!(cache.take(
            key(SCRIPT_EXECUTION_CACHE_ENTRIES + 1),
            VerifyFlags::MANDATORY
        ));
    }

    #[test]
    fn insert_take_reinsert_cycles_keep_both_structures_bounded() {
        let cache = ScriptExecutionCache::new();
        let rounds = 3;
        for n in 0..rounds * SCRIPT_EXECUTION_CACHE_ENTRIES {
            let i = n % (SCRIPT_EXECUTION_CACHE_ENTRIES + 1);
            let flags = if i.is_multiple_of(2) {
                VerifyFlags::MANDATORY
            } else {
                VerifyFlags::P2SH
            };
            cache.insert(key(i), flags);
            if i.is_multiple_of(3) {
                cache.take(key(i), flags);
            }
        }
        assert!(live_len(&cache) <= SCRIPT_EXECUTION_CACHE_ENTRIES);
        assert!(queue_len(&cache) <= 2 * SCRIPT_EXECUTION_CACHE_ENTRIES);
    }

    // SCR-06
    #[test]
    fn decide_binds_hits_flags_and_wtxid_order() {
        let cache = ScriptExecutionCache::new();
        let flags = VerifyFlags::MANDATORY;
        let present = key(41);
        let other = key(42);
        let absent = key(43);
        cache.insert(present, flags);
        cache.insert(other, flags);

        let mut takes = WindowCacheTakes::new(&cache);
        let decisions = takes.decide([present, other, absent].into_iter(), flags);
        assert_eq!(decisions.len(), 3);
        assert!(!decisions.is_empty());
        assert_eq!(decisions.flags(), flags);
        assert!(decisions.hit(0));
        assert!(decisions.hit(1));
        assert!(!decisions.hit(2));

        let replay = takes.decide([present].into_iter(), flags);
        assert!(!replay.hit(0));

        let mut forward = WindowCacheTakes::new(&cache);
        let first = forward.decide([present, other].into_iter(), flags);
        let mut backward = WindowCacheTakes::new(&cache);
        let second = backward.decide([other, present].into_iter(), flags);
        assert_ne!(first.order(), second.order());
    }
}
