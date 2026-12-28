use std::collections::VecDeque;
use std::time::{Duration, Instant};

use bitcoin_rs_chain::chain::{BlockTree, TipSnapshot};
use bitcoin_rs_consensus::primitives::{BlockImage, Hash256};
use hashbrown::{HashMap, HashSet};
use smallvec::SmallVec;

use crate::p2p::BlockStager;
use crate::p2p::block_stager::StagedBlock;
use bitcoin_rs_p2p::connection::PeerSource;
use bitcoin_rs_p2p::dispatch::BlockFetchError;
use bitcoin_rs_p2p::inbound::block_memory::BlockMemoryCredit;

pub(crate) trait Clock {
    fn now(&self) -> Instant;
}

impl Clock for Instant {
    fn now(&self) -> Instant {
        *self
    }
}

pub(crate) mod policy;

pub use policy::*;

#[derive(Clone, Copy, Debug)]
#[expect(missing_docs)]
pub struct SyncBudget {
    pub max_pending_blocks: usize,
    pub max_pending_bytes: usize,
    pub max_received_blocks: usize,
    pub max_received_bytes: usize,
    pub max_retained_bytes: usize,
    pub max_peer_inflight: usize,
    pub fanout_peer_inflight: usize,
    pub min_peers_for_fanout: usize,
    pub getdata_batch_limit: usize,
    pub block_spacing: Duration,
    #[cfg(test)]
    pub(crate) pending_timeout_override: Option<Duration>,
    pub received_timeout: Duration,
    pub stall_timeout_initial: Duration,
    pub stall_timeout_max: Duration,
    pub staller_cooldown: Duration,
}

impl SyncBudget {
    #[must_use]
    pub fn with_byte_ceiling(mut self, ceiling: usize) -> Self {
        self.max_pending_bytes = self.max_pending_bytes.min(ceiling);
        self.max_received_bytes = self.max_received_bytes.min(ceiling);
        self.max_retained_bytes = self.max_retained_bytes.min(ceiling);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_pending_timeout_override(mut self, timeout: Duration) -> Self {
        self.pending_timeout_override = Some(timeout);
        self
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PeerRequest {
    owner: PeerSource,
    entries: Vec<PeerRequestEntry>,
    next_request_height: u32,
}

impl PeerRequest {
    pub(crate) fn owner(&self) -> PeerSource {
        self.owner
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = (u32, Hash256)> + '_ {
        self.entries.iter().map(|entry| (entry.height, entry.hash))
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

pub(crate) struct StagedDelivery {
    pub(crate) hash: Hash256,
    pub(crate) next_expected_hash: Option<Hash256>,
    pub(crate) payload: BlockImage,
    pub(crate) source: Option<PeerSource>,
    pub(crate) now: Instant,
    pub(crate) credit: Option<BlockMemoryCredit>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AnsweredRequest {
    owner: PeerSource,
    height: u32,
    order: u64,
    requested_at: Instant,
}

#[derive(Clone, Copy, Debug)]
struct PeerRate {
    bytes_per_sec: usize,
    last_delivery_at: Instant,
}

#[derive(Clone, Copy, Debug)]
struct OwnerAnswer {
    order: u64,
    at: Instant,
    quiet_release_at: Option<Instant>,
}

impl OwnerAnswer {
    fn quiet_since(&self) -> Instant {
        self.quiet_release_at
            .map_or(self.at, |released| released.max(self.at))
    }
}

pub(crate) struct RefusalFilter<'a> {
    is_refused: &'a dyn Fn(Hash256) -> bool,
    min_refused: Option<u32>,
}

impl<'a> RefusalFilter<'a> {
    pub(crate) fn new(is_refused: &'a dyn Fn(Hash256) -> bool) -> Self {
        Self {
            is_refused,
            min_refused: None,
        }
    }

    pub(crate) fn keep(&mut self, hash: Hash256, height: u32) -> bool {
        if (self.is_refused)(hash) {
            self.min_refused = Some(self.min_refused.map_or(height, |floor| floor.min(height)));
            false
        } else {
            true
        }
    }

    pub(crate) fn min_refused(&self) -> Option<u32> {
        self.min_refused
    }
}

#[derive(Clone, Copy, Debug)]
struct PeerRequestEntry {
    hash: Hash256,
    height: u32,
}

#[derive(Clone, Copy, Debug)]
struct RequestScan {
    height: u32,
    request_tip_height: u32,
    remaining_limit: usize,
    next_request_height: u32,
}

enum SelectedHashes {
    Inline(SmallVec<[Hash256; 4]>),
    Set(HashSet<Hash256>),
}

impl SelectedHashes {
    fn from_entries(entries: &[PeerRequestEntry]) -> Option<Self> {
        if entries.is_empty() {
            return None;
        }
        if entries.len() <= 4 {
            return Some(Self::Inline(
                entries.iter().map(|entry| entry.hash).collect(),
            ));
        }
        let mut selected_hashes = HashSet::with_capacity(entries.len());
        selected_hashes.extend(entries.iter().map(|entry| entry.hash));
        Some(Self::Set(selected_hashes))
    }

    fn len(&self) -> usize {
        match self {
            Self::Inline(hashes) => hashes.len(),
            Self::Set(hashes) => hashes.len(),
        }
    }

    fn contains(&self, hash: &Hash256) -> bool {
        match self {
            Self::Inline(hashes) => hashes.contains(hash),
            Self::Set(hashes) => hashes.contains(hash),
        }
    }
}

const EWMA_MIN_SAMPLE_MS: u64 = 50;

#[derive(Clone, Copy, Debug)]
struct PendingBlock {
    owner: PeerSource,
    requested_at: Instant,
    request_order: u64,
    height: u32,
    estimated_bytes: usize,
}

#[derive(Clone, Copy, Debug)]
struct PendingTimeoutObservation {
    owner: PeerSource,
    hash: Hash256,
    expired_release: bool,
}

#[derive(Clone, Copy, Debug)]
struct StallEpisode {
    owner: PeerSource,
    front_hash: Hash256,
    since: Instant,
    silence_since: Instant,
    info_logged: bool,
}

#[derive(Clone, Copy, Debug)]
struct ApplySideStuck {
    height: u32,
    frontier_hash: Hash256,
    since: Instant,
}
#[derive(Clone, Copy, Debug)]
enum ColdFrontState {
    Waiting {
        owner: PeerSource,
        hash: Hash256,
        since: Instant,
    },
    Racing {
        owner: PeerSource,
        alternate: PeerSource,
        hash: Hash256,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BlockedContext {
    pub next_apply_height: Option<u32>,
    pub frontier_hash: Option<Hash256>,
    pub apply_side_busy: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BlameReason {
    Staller,
    PendingTimeout,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BlockedDecision {
    Blame {
        owner: PeerSource,
        reason: BlameReason,
    },
    EvictStaged {
        height: u32,
        hash: Hash256,
        suppressed_for: Duration,
    },
    HedgeColdFront {
        owner: PeerSource,
        front_hash: Hash256,
    },
    None,
}
#[derive(Debug)]
struct PrefixProbe {
    owner: PeerSource,
    hashes: SmallVec<[Hash256; PREFIX_PROBE_BLOCK_LIMIT]>,
    racers: HashMap<PeerSource, u8>,
    accepted: u8,
    started_at: Instant,
}

const STALL_EPISODE_LOG_AGE: Duration = Duration::from_secs(1);
const MAX_COLD_FRONT_HEDGES: usize = 2;
const MAX_STALLED_FRONT_HEDGES_PER_EPISODE: u8 = 2;
const MAX_STALLER_STRIKES_TRACKED: usize = 1024;
const STALLER_STRIKE_DECAY_COOLDOWNS: u32 = 8;
const PREFIX_PROBE_BLOCK_LIMIT: usize = 8;
const PREFIX_PROBE_WIN_BLOCKS: usize = 4;
const _: () = assert!(PREFIX_PROBE_WIN_BLOCKS > 0);
const _: () = assert!(PREFIX_PROBE_WIN_BLOCKS <= PREFIX_PROBE_BLOCK_LIMIT);
const _: () = assert!(PREFIX_PROBE_BLOCK_LIMIT <= 8);
const PREFIX_PROBE_WIN_MASK: u8 = (1_u8 << PREFIX_PROBE_WIN_BLOCKS) - 1;
const PREFIX_PROBE_ESTIMATED_BYTES: usize = 2 * 1024 * 1024;
const MICROS_PER_SEC: usize = 1_000_000;

fn micros(duration: Duration) -> usize {
    usize::try_from(duration.as_micros()).unwrap_or(usize::MAX)
}

fn bytes_in(bytes_per_sec: usize, duration: Duration) -> usize {
    bytes_per_sec.saturating_mul(micros(duration)) / MICROS_PER_SEC
}

fn count_stall_episode_cleared(reason: &'static str) {
    metrics::counter!("node.sync.stall_episodes_cleared", "reason" => reason).increment(1);
}

#[derive(Debug)]
pub(crate) struct DownloadWindow {
    budget: SyncBudget,
    pending: HashMap<Hash256, PendingBlock>,
    pending_bytes: usize,
    pending_blocks_high_water: usize,
    pending_bytes_high_water: usize,
    apply_idle_since: Option<Instant>,
    download_blocked_by_apply_since: Option<Instant>,
    ewma_block_bytes: usize,
    staged_image_charge: usize,
    next_request_height: u32,
    next_request_order: u64,
    request_tip: Option<(Hash256, u32)>,
    owner_downloading_since: HashMap<PeerSource, Instant>,
    owner_answers: HashMap<PeerSource, OwnerAnswer>,
    peer_rates: HashMap<PeerSource, PeerRate>,
    completed_elsewhere: HashMap<Hash256, AnsweredRequest>,
    fanout_eligible_peers: usize,
    fanout_engaged: bool,
    stall: Option<StallEpisode>,
    apply_side_stuck: Option<ApplySideStuck>,
    stall_timeout: Duration,
    front_interval_ewma_ms: Option<u64>,
    last_front_advance: Option<Instant>,
    cold_front: Option<ColdFrontState>,
    cold_hedged_fronts: SmallVec<[Hash256; MAX_COLD_FRONT_HEDGES]>,
    stalled_front_hedge: Option<StalledFrontHedge>,
    preferred_peer: Option<PeerSource>,
    prefix_probe: Option<PrefixProbe>,
    prefix_probe_attempted_owner: Option<PeerSource>,
    pending_timeout_observation: Option<PendingTimeoutObservation>,
    recent_stallers: HashMap<StallerKey, Instant>,
    staller_strikes: HashMap<StallerKey, StallerStrikes>,
    unanswered_stalls: HashMap<(PeerSource, Hash256), UnansweredStall>,
    stored_bodies: HashMap<Hash256, Option<PeerSource>>,
}

#[derive(Clone, Copy, Debug)]
struct StallerStrikes {
    count: u32,
    last_at: Instant,
}

#[derive(Clone, Copy, Debug)]
struct UnansweredStall {
    since: Instant,
    observed: bool,
}

#[derive(Clone, Copy, Debug)]
struct StalledFrontHedge {
    owner: PeerSource,
    front_hash: Hash256,
    episode_since: Instant,
    confirmed_since: Option<Instant>,
    front_answered: bool,
    attempts: u8,
    last_attempt_at: Instant,
    owner_answered_at: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HedgeBodyRequest {
    ColdRace,
    WarmRace,
    WarmDebt,
}

impl HedgeBodyRequest {
    pub(super) const fn is_warm(self) -> bool {
        matches!(self, Self::WarmRace | Self::WarmDebt)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum StallerKey {
    Endpoint(bitcoin_rs_p2p::PeerEndpoint),
    Unidentified(bitcoin_rs_p2p::ConnectionId),
}

impl From<PeerSource> for StallerKey {
    fn from(source: PeerSource) -> Self {
        match source.endpoint() {
            Some(endpoint) => Self::Endpoint(endpoint),
            None => Self::Unidentified(source.connection_id()),
        }
    }
}

impl DownloadWindow {
    pub(crate) fn new(budget: SyncBudget) -> Self {
        Self {
            budget,
            pending: HashMap::with_capacity(budget.max_pending_blocks),
            pending_bytes: 0,
            pending_blocks_high_water: 0,
            pending_bytes_high_water: 0,
            apply_idle_since: None,
            download_blocked_by_apply_since: None,
            ewma_block_bytes: 256 * 1024,
            staged_image_charge: 0,
            next_request_height: 1,
            next_request_order: 0,
            request_tip: None,
            owner_downloading_since: HashMap::with_capacity(budget.max_pending_blocks),
            owner_answers: HashMap::with_capacity(budget.max_pending_blocks),
            peer_rates: HashMap::new(),
            completed_elsewhere: HashMap::new(),
            fanout_eligible_peers: 0,
            fanout_engaged: false,
            stall: None,
            apply_side_stuck: None,
            stall_timeout: budget.stall_timeout_initial,
            front_interval_ewma_ms: None,
            last_front_advance: None,
            cold_front: None,
            cold_hedged_fronts: SmallVec::new(),
            stalled_front_hedge: None,
            preferred_peer: None,
            prefix_probe: None,
            prefix_probe_attempted_owner: None,
            pending_timeout_observation: None,
            recent_stallers: HashMap::new(),
            staller_strikes: HashMap::new(),
            unanswered_stalls: HashMap::new(),
            stored_bodies: HashMap::new(),
        }
    }

    pub(crate) fn set_fanout_eligible_peers(&mut self, count: usize, now: Instant) {
        let was_engaged = self.fanout_engaged;
        self.fanout_eligible_peers = count;
        let would_engage = count >= self.budget.min_peers_for_fanout;
        let probe_young = self.prefix_probe.as_ref().is_some_and(|probe| {
            now.duration_since(probe.started_at) < self.budget.stall_timeout_initial
        });
        let engaging = would_engage && !probe_young;
        if engaging {
            self.fanout_engaged = true;
        } else if count < 2 || count.saturating_add(1) < self.budget.min_peers_for_fanout {
            self.fanout_engaged = false;
        }
        if self.fanout_engaged != was_engaged {
            tracing::info!(
                eligible = count,
                fanout_active = self.fanout_active(),
                min_peers_for_fanout = self.budget.min_peers_for_fanout,
                "fanout engagement changed"
            );
        }
        if self.fanout_engaged {
            self.prefix_probe = None;
        }
    }

    pub(crate) const fn fanout_active(&self) -> bool {
        self.fanout_engaged
    }

    fn effective_peer_inflight(&self) -> usize {
        if !self.fanout_active() {
            return self.budget.max_peer_inflight;
        }
        self.budget
            .max_pending_blocks
            .div_ceil(self.fanout_eligible_peers.max(1))
            .max(self.budget.fanout_peer_inflight)
            .min(self.budget.max_peer_inflight)
    }

    fn peer_rate(&self, source: PeerSource) -> usize {
        self.peer_rates.get(&source).map_or_else(
            || {
                self.median_peer_rate()
                    .unwrap_or(PEER_INITIAL_RATE_BYTES_PER_SEC)
            },
            |rate| rate.bytes_per_sec,
        )
    }

    fn median_peer_rate(&self) -> Option<usize> {
        let mut rates: SmallVec<[usize; 16]> = self
            .peer_rates
            .values()
            .map(|rate| rate.bytes_per_sec)
            .collect();
        if rates.is_empty() {
            return None;
        }
        let middle = rates.len() / 2;
        let (_, median, _) = rates.select_nth_unstable(middle);
        Some(*median)
    }

    fn peer_byte_budget(&self, source: PeerSource) -> usize {
        if !self.fanout_active() || self.peer_rates.is_empty() {
            return usize::MAX;
        }
        bytes_in(self.peer_rate(source), PEER_QUEUE_TARGET).max(self.ewma_block_bytes)
    }

    fn peer_queue_time(&self, source: PeerSource) -> Duration {
        let (_, owned_bytes) = self.pending_load_for(source);
        let rate = self.peer_rate(source).max(1);
        Duration::from_micros(
            u64::try_from(owned_bytes.saturating_mul(MICROS_PER_SEC) / rate).unwrap_or(u64::MAX),
        )
    }

    fn record_peer_rate(
        &mut self,
        source: PeerSource,
        bytes: usize,
        requested_at: Instant,
        now: Instant,
    ) {
        let previous = self.peer_rates.get(&source).copied();
        let busy_since =
            previous.map_or(requested_at, |rate| rate.last_delivery_at.max(requested_at));
        let busy = now.saturating_duration_since(busy_since);
        let prior = previous.map_or(PEER_INITIAL_RATE_BYTES_PER_SEC, |rate| rate.bytes_per_sec);
        let weight = micros(PEER_RATE_TIME_CONSTANT);
        let bytes_per_sec = prior
            .saturating_mul(weight)
            .saturating_add(bytes.saturating_mul(MICROS_PER_SEC))
            / weight.saturating_add(micros(busy)).max(1);
        self.peer_rates.insert(
            source,
            PeerRate {
                bytes_per_sec,
                last_delivery_at: now,
            },
        );
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub(crate) const fn max_pending_blocks(&self) -> usize {
        self.budget.max_pending_blocks
    }

    pub(crate) const fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    pub(crate) fn has_request_capacity(&self, stager: &BlockStager) -> bool {
        self.request_slots(stager, 0, 0) != 0
    }

    fn frontier_only(&self) -> bool {
        self.ewma_block_bytes > self.budget.max_retained_bytes
    }

    fn reservation_bytes(&self) -> usize {
        if self.frontier_only() {
            self.budget
                .max_retained_bytes
                .min(self.budget.max_received_bytes)
                .min(self.budget.max_pending_bytes)
        } else {
            self.ewma_block_bytes
        }
    }

    pub(crate) const fn observe_staged_image_charge(&mut self, bytes: usize) {
        self.staged_image_charge = bytes;
    }

    fn request_slots(
        &self,
        stager: &BlockStager,
        expired_blocks: usize,
        expired_bytes: usize,
    ) -> usize {
        let live_blocks = self.pending.len().saturating_sub(expired_blocks);
        let live_bytes = self.pending_bytes.saturating_sub(expired_bytes);
        let (slots, wire) = stager.request_headroom(
            live_blocks,
            live_bytes,
            self.ewma_block_bytes,
            self.staged_image_charge,
        );
        let blocks = self.budget.max_pending_blocks.saturating_sub(live_blocks);
        let pending = self.budget.max_pending_bytes.saturating_sub(live_bytes);
        let bytes = if stager.received_len() == 0 && self.budget.max_received_bytes > 0 {
            pending
        } else {
            pending.min(wire)
        };
        blocks
            .min(slots)
            .min(bytes.checked_div(self.reservation_bytes()).unwrap_or(0))
    }

    pub(crate) fn request_peer_scan_limit(&self, stager: &BlockStager, now: Instant) -> usize {
        if stager.byte_headroom() == 0 {
            return 0;
        }
        if self.ewma_block_bytes == 0 {
            return 0;
        }
        let per_peer = self
            .budget
            .getdata_batch_limit
            .min(self.effective_peer_inflight());
        if per_peer == 0 {
            return 0;
        }
        let per_peer = per_peer
            .min(self.smallest_peer_byte_budget() / self.ewma_block_bytes)
            .max(1);
        let (expired_blocks, expired_bytes) = self.expired_pending_capacity(now);
        let request_blocks = self.request_slots(stager, expired_blocks, expired_bytes);
        if request_blocks == 0 {
            return 0;
        }
        request_blocks
            .div_ceil(per_peer)
            .saturating_add(self.owner_address_count())
    }

    fn expired_pending_capacity(&self, now: Instant) -> (usize, usize) {
        let active = self.active_downloading_peers();
        self.pending
            .values()
            .fold((0_usize, 0_usize), |(blocks, bytes), pending| {
                if !self.owner_download_expired(pending.owner, active, now) {
                    return (blocks, bytes);
                }
                (
                    blocks.saturating_add(1),
                    bytes.saturating_add(pending.estimated_bytes),
                )
            })
    }

    pub(crate) fn peer_has_expired_pending(&self, source: PeerSource, now: Instant) -> bool {
        self.owner_download_expired(source, self.active_downloading_peers(), now)
    }

    pub(crate) fn observe_blocked(
        &mut self,
        ctx: BlockedContext,
        stager: &BlockStager,
        tree: &BlockTree,
        clock: impl Clock,
    ) -> BlockedDecision {
        let now = clock.now();
        let evicted = if let Some(next_apply_height) = ctx.next_apply_height {
            self.observe_intervals(ctx.apply_side_busy, now);
            self.advance_apply_side_stuck(
                next_apply_height,
                ctx.frontier_hash,
                ctx.apply_side_busy,
                now,
            )
        } else {
            None
        };
        if ctx.apply_side_busy {
            if self.stall.take().is_some() {
                count_stall_episode_cleared("apply_busy");
            }
            self.pending_timeout_observation = None;
            if !matches!(self.cold_front, Some(ColdFrontState::Racing { .. })) {
                self.cold_front = None;
            }
            return match (ctx.next_apply_height, evicted) {
                (Some(height), Some((hash, suppressed_for))) => BlockedDecision::EvictStaged {
                    height,
                    hash,
                    suppressed_for,
                },
                _ => BlockedDecision::None,
            };
        }
        if let Some(owner) = self.advance_unanswered_stall(now) {
            return BlockedDecision::Blame {
                owner,
                reason: BlameReason::Staller,
            };
        }
        let mut hedge = None;
        if let Some(next_apply_height) = ctx.next_apply_height {
            hedge = self.advance_cold_front(next_apply_height, now);
            if let Some(owner) =
                self.advance_stall(next_apply_height, ctx.frontier_hash, stager, tree, now)
            {
                return BlockedDecision::Blame {
                    owner,
                    reason: BlameReason::Staller,
                };
            }
            if hedge.is_none() {
                hedge = self.advance_stalled_front_hedge(now);
            }
        }
        if let Some(owner) = self.advance_pending_timeout(now, self.active_downloading_peers()) {
            return BlockedDecision::Blame {
                owner,
                reason: BlameReason::PendingTimeout,
            };
        }
        hedge.map_or(BlockedDecision::None, |(owner, front_hash)| {
            BlockedDecision::HedgeColdFront { owner, front_hash }
        })
    }

    fn advance_pending_timeout(
        &mut self,
        now: Instant,
        active_downloading_peers: usize,
    ) -> Option<PeerSource> {
        if let Some(observation) = self.pending_timeout_observation {
            self.pending_timeout_observation = None;
            let still_owned = self
                .pending
                .get(&observation.hash)
                .is_some_and(|pending| pending.owner == observation.owner);
            if observation.expired_release
                || (still_owned
                    && self.owner_download_expired(
                        observation.owner,
                        active_downloading_peers,
                        now,
                    ))
            {
                self.mark_peer_unresponsive(observation.owner, now);
                return Some(observation.owner);
            }
            return None;
        }
        self.pending_timeout_observation = self
            .pending
            .iter()
            .filter(|(_, pending)| {
                self.owner_download_expired(pending.owner, active_downloading_peers, now)
            })
            .min_by_key(|(_, pending)| pending.height)
            .map(|(hash, pending)| PendingTimeoutObservation {
                owner: pending.owner,
                hash: *hash,
                expired_release: false,
            });
        None
    }

    fn advance_apply_side_stuck(
        &mut self,
        next_apply_height: u32,
        frontier_hash: Option<Hash256>,
        apply_side_busy: bool,
        now: Instant,
    ) -> Option<(Hash256, Duration)> {
        let Some(frontier_hash) = frontier_hash else {
            self.apply_side_stuck = None;
            return None;
        };
        match self.apply_side_stuck {
            Some(stuck)
                if stuck.height == next_apply_height && stuck.frontier_hash == frontier_hash => {}
            _ if apply_side_busy => {
                self.apply_side_stuck = Some(ApplySideStuck {
                    height: next_apply_height,
                    frontier_hash,
                    since: now,
                });
            }
            _ => {
                self.apply_side_stuck = None;
            }
        }
        if !apply_side_busy {
            return None;
        }
        let suppressed_for = now.duration_since(self.apply_side_stuck.as_ref()?.since);
        let bound = self.budget.received_timeout.saturating_mul(2);
        if suppressed_for < bound {
            return None;
        }
        if let Some(stuck) = self.apply_side_stuck.as_mut() {
            stuck.since = now;
        }
        Some((frontier_hash, suppressed_for))
    }

    fn observe_intervals(&mut self, apply_side_busy: bool, now: Instant) {
        if apply_side_busy {
            if self.pending.is_empty() {
                self.close_download_blocked_by_apply(now);
            } else if self.download_blocked_by_apply_since.is_none() {
                self.download_blocked_by_apply_since = Some(now);
            }
            self.close_apply_idle(now);
        } else {
            self.close_download_blocked_by_apply(now);
            if self.pending.is_empty() {
                self.close_apply_idle(now);
            } else if self.apply_idle_since.is_none() {
                self.apply_idle_since = Some(now);
            }
        }
    }

    fn advance_stall(
        &mut self,
        next_apply_height: u32,
        frontier_hash: Option<Hash256>,
        stager: &BlockStager,
        tree: &BlockTree,
        now: Instant,
    ) -> Option<PeerSource> {
        let Some((owner, front_hash)) =
            self.window_blocked_on(stager, tree, next_apply_height, frontier_hash)
        else {
            if self.stall.take().is_some() {
                count_stall_episode_cleared("predicate");
            }
            return None;
        };
        let episode = match self.stall {
            Some(episode) if episode.owner == owner && episode.front_hash == front_hash => episode,
            previous => {
                if previous.is_some() {
                    count_stall_episode_cleared("front_moved");
                }
                metrics::counter!("node.sync.stall_episodes_started").increment(1);
                let episode = StallEpisode {
                    owner,
                    front_hash,
                    since: now,
                    silence_since: now,
                    info_logged: false,
                };
                self.stall = Some(episode);
                episode
            }
        };
        let effective_timeout = self.stall_timeout.max(self.stall_decay_floor());
        if !episode.info_logged && now.duration_since(episode.since) >= STALL_EPISODE_LOG_AGE {
            if let Some(stored) = self.stall.as_mut() {
                stored.info_logged = true;
            }
            tracing::info!(
                peer_addr = ?episode.owner.endpoint,
                front_hash = %episode.front_hash,
                front_height = next_apply_height,
                episode_age_ms = u64::try_from(now.duration_since(episode.since).as_millis())
                    .unwrap_or(u64::MAX),
                effective_timeout_ms = u64::try_from(effective_timeout.as_millis())
                    .unwrap_or(u64::MAX),
                front_interval_ewma_ms = ?self.front_interval_ewma_ms,
                "block sync: stall episode running"
            );
        }
        if now.duration_since(episode.silence_since) < effective_timeout {
            return None;
        }
        count_stall_episode_cleared("fired");
        self.stall = None;
        self.stall_timeout = effective_timeout
            .saturating_mul(2)
            .min(self.budget.stall_timeout_max);
        self.mark_peer_unresponsive(owner, now);
        Some(owner)
    }

    fn advance_unanswered_stall(&mut self, now: Instant) -> Option<PeerSource> {
        let effective_timeout = self.stall_timeout.max(self.stall_decay_floor());
        let mut conviction = None;
        for (&(owner, _), stall) in &mut self.unanswered_stalls {
            if stall.observed {
                if conviction.is_none_or(|(_, since)| stall.since < since) {
                    conviction = Some((owner, stall.since));
                }
            } else if now.duration_since(stall.since) >= effective_timeout {
                stall.observed = true;
            }
        }
        let (owner, _) = conviction?;
        self.unanswered_stalls
            .retain(|(debtor, _), _| *debtor != owner);
        self.stall_timeout = effective_timeout
            .saturating_mul(2)
            .min(self.budget.stall_timeout_max);
        Some(owner)
    }

    fn close_apply_idle(&mut self, now: Instant) {
        if let Some(since) = self.apply_idle_since.take() {
            metrics::histogram!("node.sync.apply_idle_seconds")
                .record(now.duration_since(since).as_secs_f64());
        }
    }

    fn close_download_blocked_by_apply(&mut self, now: Instant) {
        if let Some(since) = self.download_blocked_by_apply_since.take() {
            metrics::histogram!("node.sync.download_blocked_by_apply_seconds")
                .record(now.duration_since(since).as_secs_f64());
        }
    }

    pub(crate) const fn pending_high_water(&self) -> (usize, usize) {
        (
            self.pending_blocks_high_water,
            self.pending_bytes_high_water,
        )
    }

    fn stall_decay_floor(&self) -> Duration {
        self.front_interval_ewma_ms
            .map_or(Duration::ZERO, |ewma_ms| {
                Duration::from_millis(ewma_ms.saturating_mul(2))
            })
            .max(self.budget.stall_timeout_initial)
            .min(self.budget.stall_timeout_max)
    }

    fn window_blocked_on(
        &self,
        stager: &BlockStager,
        tree: &BlockTree,
        next_apply_height: u32,
        frontier_hash: Option<Hash256>,
    ) -> Option<(PeerSource, Hash256)> {
        let (front_hash, front) = match frontier_hash {
            Some(hash) => self.pending.get_key_value(&hash)?,
            None => self
                .pending
                .iter()
                .min_by_key(|(_, pending)| pending.height)?,
        };
        if front.height != next_apply_height {
            return None;
        }
        let cold_window = self
            .budget
            .max_pending_blocks
            .min(self.budget.max_received_blocks);
        if self.front_interval_ewma_ms.is_none()
            && stager.received_len() < cold_window / 2
            && stager.retained_attributed_bytes() < self.budget.max_retained_bytes / 2
        {
            return None;
        }
        let front_id = tree.lookup(*front_hash)?;
        let blocked = stager.staged_hashes().any(|hash| {
            if hash == *front_hash {
                return false;
            }
            let Some(id) = tree.lookup(hash) else {
                return false;
            };
            if let Ok(ancestor) = tree.node_at_height_from_bounded(id, front.height, &mut 0) {
                return ancestor == Some(front_id);
            }
            if let Ok(node) = tree.node(id)
                && let Some(parent_id) = node.parent
                && parent_id != front_id
                && let Ok(parent) = tree.node(parent_id)
                && parent.height > front.height
                && parent.height < node.height
                && stager.contains(&parent.hash)
            {
                return false;
            }
            let mut remaining = self.budget.max_received_blocks;
            matches!(
                tree.node_at_height_from_bounded(id, front.height, &mut remaining),
                Ok(Some(ancestor)) if ancestor == front_id
            )
        });
        blocked.then_some((front.owner, *front_hash))
    }

    pub(crate) fn stalling_peer(&self) -> Option<(Option<bitcoin_rs_p2p::PeerEndpoint>, Instant)> {
        self.stall
            .map(|episode| (episode.owner.endpoint, episode.since))
    }
    fn advance_cold_front(
        &mut self,
        next_apply_height: u32,
        now: Instant,
    ) -> Option<(PeerSource, Hash256)> {
        if matches!(self.cold_front, Some(ColdFrontState::Racing { .. })) {
            return None;
        }
        if self.front_interval_ewma_ms.is_some()
            || self.cold_hedged_fronts.len() >= MAX_COLD_FRONT_HEDGES
        {
            self.cold_front = None;
            return None;
        }
        let Some((&hash, pending)) = self
            .pending
            .iter()
            .find(|(_, pending)| pending.height == next_apply_height)
        else {
            self.cold_front = None;
            return None;
        };
        match self.cold_front {
            Some(ColdFrontState::Waiting {
                owner,
                hash: waiting_hash,
                since,
            }) if owner == pending.owner && waiting_hash == hash => {
                if now.duration_since(since) >= self.budget.stall_timeout_initial {
                    Some((owner, hash))
                } else {
                    None
                }
            }
            _ => {
                self.cold_front = Some(ColdFrontState::Waiting {
                    owner: pending.owner,
                    hash,
                    since: now,
                });
                None
            }
        }
    }

    pub(crate) fn confirm_cold_front_hedge(
        &mut self,
        owner: PeerSource,
        alternate: PeerSource,
        hash: Hash256,
    ) {
        if !matches!(
            self.cold_front,
            Some(ColdFrontState::Waiting {
                owner: waiting_owner,
                hash: waiting_hash,
                ..
            }) if waiting_owner == owner && waiting_hash == hash
        ) {
            return;
        }
        if self.front_interval_ewma_ms.is_none() {
            if !self.cold_hedged_fronts.contains(&hash) {
                if self.cold_hedged_fronts.len() >= MAX_COLD_FRONT_HEDGES {
                    return;
                }
                self.cold_hedged_fronts.push(hash);
            }
        }
        if let Some(hedge) = self
            .stalled_front_hedge
            .as_mut()
            .filter(|hedge| hedge.owner == owner && hedge.front_hash == hash)
        {
            hedge.confirmed_since.get_or_insert(hedge.episode_since);
        }
        self.cold_front = Some(ColdFrontState::Racing {
            owner,
            alternate,
            hash,
        });
    }

    fn advance_stalled_front_hedge(&mut self, now: Instant) -> Option<(PeerSource, Hash256)> {
        if self.front_interval_ewma_ms.is_none()
            || matches!(self.cold_front, Some(ColdFrontState::Racing { .. }))
        {
            return None;
        }
        if self
            .stalled_front_hedge
            .is_some_and(|hedge| hedge.front_answered)
        {
            self.stalled_front_hedge = None;
        }
        let episode = self.stall?;
        let same_front = |state: &StalledFrontHedge| {
            state.owner == episode.owner && state.front_hash == episode.front_hash
        };
        if self
            .stalled_front_hedge
            .is_some_and(|state| state.confirmed_since.is_some() && !same_front(&state))
        {
            return None;
        }
        if now.duration_since(episode.since) < self.budget.stall_timeout_initial {
            return None;
        }
        let can_attempt = match self.stalled_front_hedge {
            Some(state) if state.episode_since == episode.since && same_front(&state) => {
                state.attempts < MAX_STALLED_FRONT_HEDGES_PER_EPISODE
                    && now.duration_since(state.last_attempt_at)
                        >= self.budget.stall_timeout_initial
            }
            _ => true,
        };
        if !can_attempt {
            return None;
        }
        self.cold_front = Some(ColdFrontState::Waiting {
            owner: episode.owner,
            hash: episode.front_hash,
            since: episode.since,
        });
        match &mut self.stalled_front_hedge {
            Some(state) if state.episode_since == episode.since && same_front(state) => {
                state.attempts = state.attempts.saturating_add(1);
                state.last_attempt_at = now;
            }
            slot => {
                let prior = (*slot).filter(same_front);
                *slot = Some(StalledFrontHedge {
                    owner: episode.owner,
                    front_hash: episode.front_hash,
                    episode_since: episode.since,
                    confirmed_since: prior.and_then(|prior| prior.confirmed_since),
                    front_answered: false,
                    attempts: 1,
                    last_attempt_at: now,
                    owner_answered_at: prior
                        .and_then(|prior| prior.owner_answered_at)
                        .max(Some(episode.silence_since)),
                });
            }
        }
        Some((episode.owner, episode.front_hash))
    }

    pub(crate) const fn preferred_peer(&self) -> Option<PeerSource> {
        self.preferred_peer
    }

    pub(crate) const fn min_peers_for_fanout(&self) -> usize {
        self.budget.min_peers_for_fanout
    }

    pub(crate) fn clear_preferred_peer(&mut self) {
        self.preferred_peer = None;
    }

    pub(crate) fn probe_offered(&self, source: PeerSource, hash: &Hash256) -> bool {
        self.prefix_probe
            .as_ref()
            .is_some_and(|probe| probe.hashes.contains(hash) && probe.racers.contains_key(&source))
    }

    pub(crate) fn hedge_offered(&self, source: PeerSource, hash: &Hash256) -> bool {
        matches!(
            self.cold_front,
            Some(ColdFrontState::Racing {
                alternate,
                hash: front,
                owner: _,
            }) if alternate == source && front == *hash
        )
    }
    pub(crate) fn prefix_probe_plan(
        &self,
    ) -> Option<(
        PeerSource,
        SmallVec<[Hash256; PREFIX_PROBE_BLOCK_LIMIT]>,
        u32,
    )> {
        if self.preferred_peer.is_some() || self.prefix_probe.is_some() || self.fanout_active() {
            return None;
        }
        let owner = self
            .pending
            .values()
            .min_by_key(|pending| pending.height)?
            .owner;
        if self.prefix_probe_attempted_owner == Some(owner)
            || self.pending.values().any(|pending| pending.owner != owner)
        {
            return None;
        }
        let limit =
            (PREFIX_PROBE_ESTIMATED_BYTES / self.ewma_block_bytes).min(PREFIX_PROBE_BLOCK_LIMIT);
        if limit < PREFIX_PROBE_WIN_BLOCKS {
            return None;
        }
        let mut ordered: Vec<(u32, Hash256)> = self
            .pending
            .iter()
            .map(|(hash, pending)| (pending.height, *hash))
            .collect();
        ordered.sort_unstable_by_key(|(height, _)| *height);
        let mut hashes = SmallVec::new();
        let mut expected_height = ordered.first()?.0;
        for (height, hash) in ordered {
            if hashes.len() >= limit || height != expected_height {
                break;
            }
            hashes.push(hash);
            expected_height = expected_height.saturating_add(1);
        }
        (hashes.len() >= PREFIX_PROBE_WIN_BLOCKS).then_some((
            owner,
            hashes,
            expected_height.saturating_sub(1),
        ))
    }

    pub(crate) fn confirm_prefix_probe(
        &mut self,
        owner: PeerSource,
        hashes: SmallVec<[Hash256; PREFIX_PROBE_BLOCK_LIMIT]>,
        alternates: &[PeerSource],
        now: Instant,
    ) {
        if alternates.is_empty() {
            return;
        }
        let valid_plan =
            self.prefix_probe_plan()
                .is_some_and(|(planned_owner, planned_hashes, _)| {
                    planned_owner == owner && planned_hashes == hashes
                });
        if !valid_plan {
            return;
        }
        self.prefix_probe_attempted_owner = Some(owner);
        let mut racers = HashMap::with_capacity(alternates.len().saturating_add(1));
        racers.insert(owner, 0);
        racers.extend(alternates.iter().copied().map(|peer| (peer, 0)));
        self.prefix_probe = Some(PrefixProbe {
            owner,
            hashes,
            racers,
            accepted: 0,
            started_at: now,
        });
    }

    #[cfg(test)]
    pub(crate) const fn stall_timeout(&self) -> Duration {
        self.stall_timeout
    }

    pub(crate) fn mark_peer_unresponsive(&mut self, source: PeerSource, now: Instant) {
        let cooldown = self.budget.staller_cooldown;
        self.recent_stallers
            .retain(|_, fired_at| now.duration_since(*fired_at) < cooldown);
        let key = StallerKey::from(source);
        self.recent_stallers.insert(key, now);
        let decay = self.staller_strike_decay();
        self.staller_strikes
            .retain(|_, strikes| now.duration_since(strikes.last_at) < decay);
        if !self.staller_strikes.contains_key(&key)
            && self.staller_strikes.len() >= MAX_STALLER_STRIKES_TRACKED
            && let Some(weakest) = self
                .staller_strikes
                .iter()
                .min_by_key(|(_, strikes)| (strikes.count, strikes.last_at))
                .map(|(key, _)| *key)
        {
            self.staller_strikes.remove(&weakest);
        }
        let entry = self.staller_strikes.entry(key).or_insert(StallerStrikes {
            count: 0,
            last_at: now,
        });
        entry.count = entry.count.saturating_add(1);
        entry.last_at = now;
    }

    fn staller_strike_decay(&self) -> Duration {
        self.budget
            .staller_cooldown
            .saturating_mul(STALLER_STRIKE_DECAY_COOLDOWNS)
    }

    pub(crate) fn peer_priority_key(
        &self,
        source: PeerSource,
        now: Instant,
    ) -> (u32, usize, core::cmp::Reverse<Option<Instant>>) {
        let decay = self.staller_strike_decay();
        let strikes = self
            .staller_strikes
            .get(&StallerKey::from(source))
            .filter(|strikes| now.duration_since(strikes.last_at) < decay)
            .map_or(0, |strikes| strikes.count);
        let load = if self.fanout_active() {
            usize::try_from(self.peer_queue_time(source).as_micros()).unwrap_or(usize::MAX)
        } else {
            self.pending_count_for(source)
        };
        let last_body_at = self.owner_answers.get(&source).map(|answer| answer.at);
        (strikes, load, core::cmp::Reverse(last_body_at))
    }

    pub(crate) fn peer_in_staller_cooldown(&self, source: PeerSource, now: Instant) -> bool {
        self.recent_stallers
            .get(&StallerKey::from(source))
            .is_some_and(|fired_at| now.duration_since(*fired_at) < self.budget.staller_cooldown)
    }

    pub(crate) fn contains_pending(&self, hash: &Hash256) -> bool {
        self.pending.contains_key(hash)
    }

    pub(crate) fn pending_owner(&self, hash: &Hash256) -> Option<PeerSource> {
        self.pending.get(hash).map(|pending| pending.owner)
    }

    #[cfg(test)]
    pub(crate) fn active_prefix_probe_started_at(&self) -> Option<Instant> {
        self.prefix_probe.as_ref().map(|probe| probe.started_at)
    }

    fn active_downloading_peers(&self) -> usize {
        self.owner_downloading_since.len()
    }

    #[must_use]
    pub(crate) fn is_downloading(&self, owner: PeerSource) -> bool {
        self.owner_downloading_since.contains_key(&owner)
    }

    fn effective_owner_timeout(&self, active_downloading_peers: usize) -> Duration {
        #[cfg(test)]
        if let Some(timeout) = self.budget.pending_timeout_override {
            return timeout;
        }
        let other = u32::try_from(active_downloading_peers.saturating_sub(1)).unwrap_or(u32::MAX);
        let raw_factor = BLOCK_DOWNLOAD_TIMEOUT_BASE
            .saturating_add(BLOCK_DOWNLOAD_TIMEOUT_PER_PEER.saturating_mul(other));
        (self.budget.block_spacing.saturating_mul(raw_factor) / 2)
            .min(self.budget.block_spacing.max(Duration::from_mins(20)))
    }

    fn owner_download_expired(
        &self,
        owner: PeerSource,
        active_downloading_peers: usize,
        now: Instant,
    ) -> bool {
        self.owner_downloading_since
            .get(&owner)
            .is_some_and(|since| {
                now.duration_since(*since) >= self.effective_owner_timeout(active_downloading_peers)
            })
    }

    fn reset_owner_queue_start(
        &mut self,
        owner: PeerSource,
        removed_requested_at: Instant,
        now: Instant,
    ) {
        let oldest_remaining = self
            .pending
            .values()
            .filter(|pending| pending.owner == owner)
            .map(|pending| pending.requested_at)
            .min();
        match oldest_remaining {
            None => {
                self.owner_downloading_since.remove(&owner);
            }
            Some(oldest) if removed_requested_at < oldest => {
                self.owner_downloading_since.insert(owner, now);
            }
            Some(oldest) if removed_requested_at == oldest => {
                self.owner_downloading_since
                    .entry(owner)
                    .and_modify(|since| *since = (*since).max(oldest))
                    .or_insert(oldest);
            }
            Some(_) => {}
        }
    }

    pub(crate) fn retain_owned_by(&mut self, owns: impl Fn(&PeerSource) -> bool) {
        self.peer_rates.retain(|peer, _| owns(peer));
        let cold_front_owned = match self.cold_front {
            Some(ColdFrontState::Waiting { owner, .. }) => owns(&owner),
            Some(ColdFrontState::Racing {
                owner, alternate, ..
            }) => owns(&owner) && owns(&alternate),
            None => true,
        };
        if !cold_front_owned {
            self.cold_front = None;
        }
        if self
            .stalled_front_hedge
            .is_some_and(|state| !owns(&state.owner))
        {
            self.stalled_front_hedge = None;
        }
        if self.preferred_peer.is_some_and(|peer| !owns(&peer)) {
            self.preferred_peer = None;
        }
        if self
            .prefix_probe_attempted_owner
            .is_some_and(|owner| !owns(&owner))
        {
            self.prefix_probe_attempted_owner = None;
        }
        let cancel_probe = self.prefix_probe.as_mut().is_some_and(|probe| {
            let owner_alive = owns(&probe.owner);
            probe.racers.retain(|peer, _| owns(peer));
            !owner_alive || probe.racers.len() < 2
        });
        if cancel_probe {
            self.prefix_probe = None;
        }
        self.unanswered_stalls.retain(|(owner, _), _| owns(owner));
        self.retain_peer_assignments(owns);
    }

    fn retain_peer_assignments(&mut self, retain_owner: impl Fn(&PeerSource) -> bool) {
        if self
            .pending_timeout_observation
            .is_some_and(|observation| !retain_owner(&observation.owner))
        {
            self.pending_timeout_observation = None;
        }
        let mut retry_height = self.next_request_height;
        self.pending.retain(|_hash, pending| {
            if retain_owner(&pending.owner) {
                return true;
            }
            retry_height = retry_height.min(pending.height);
            self.pending_bytes = self.pending_bytes.saturating_sub(pending.estimated_bytes);
            false
        });
        self.owner_downloading_since
            .retain(|owner, _| retain_owner(owner));
        self.owner_answers.retain(|owner, _| retain_owner(owner));
        self.completed_elsewhere
            .retain(|_, completed| retain_owner(&completed.owner));
        self.next_request_height = retry_height;
    }

    pub(crate) fn next_peer_request(
        &mut self,
        stager: &mut BlockStager,
        source: PeerSource,
        chain_tip: &TipSnapshot,
        request_start_height: u32,
        peer_best_height: u32,
        servable_floor: u32,
        tree: &BlockTree,
        clock: impl Clock,
        refusals: &mut RefusalFilter,
    ) -> Option<PeerRequest> {
        let now = clock.now();
        if self.peer_has_expired_pending(source, now) || self.peer_in_staller_cooldown(source, now)
        {
            return None;
        }
        self.next_peer_request_allowing_retry(
            stager,
            source,
            chain_tip,
            request_start_height,
            peer_best_height,
            servable_floor,
            tree,
            now,
            refusals,
        )
    }

    pub(crate) fn next_peer_request_allowing_retry(
        &mut self,
        stager: &mut BlockStager,
        source: PeerSource,
        chain_tip: &TipSnapshot,
        request_start_height: u32,
        peer_best_height: u32,
        servable_floor: u32,
        tree: &BlockTree,
        clock: impl Clock,
        refusals: &mut RefusalFilter,
    ) -> Option<PeerRequest> {
        let now = clock.now();
        self.retarget_request_branch(stager, chain_tip, request_start_height, tree, now);
        if stager.byte_headroom() == 0 {
            return None;
        }
        let mut expired = self.expire_pending(now);
        let batch_limit = self.compute_request_capacity(stager, source);
        if batch_limit == 0 {
            return None;
        }
        let mut request_tip_height = chain_tip.height.min(peer_best_height);
        if self.frontier_only() {
            expired.clear();
            request_tip_height = request_tip_height.min(request_start_height);
        } else {
            expired.sort_by_key(|entry| entry.height);
        }

        let mut entries = self.expired_request_entries(
            stager,
            expired,
            batch_limit,
            servable_floor.max(request_start_height),
            refusals,
        );
        let selected_hashes = SelectedHashes::from_entries(&entries);

        self.maybe_rewind_request_frontier(request_start_height, chain_tip, stager, tree);
        let height = request_start_height
            .max(self.next_request_height)
            .max(servable_floor);
        let mut next_request_height = self.next_request_height;
        let remaining_limit = batch_limit.saturating_sub(entries.len());
        if height <= request_tip_height && remaining_limit > 0 {
            let scan = RequestScan {
                height,
                request_tip_height,
                remaining_limit,
                next_request_height,
            };
            if entries.is_empty()
                && let Some(request) = self
                    .clean_contiguous_peer_request(stager, source, chain_tip, tree, scan, refusals)
            {
                return Some(request);
            }

            next_request_height = self.extend_request_by_reverse_scan(
                stager,
                chain_tip,
                tree,
                scan,
                selected_hashes.as_ref(),
                &mut entries,
                refusals,
            );
        }
        if let Some(refused_height) = refusals.min_refused() {
            next_request_height = next_request_height
                .min(refused_height)
                .max(self.next_request_height);
        }
        non_empty_request(source, entries, next_request_height)
    }
    fn compute_request_capacity(&self, stager: &BlockStager, source: PeerSource) -> usize {
        let (owned, owned_bytes) = self.pending_load_for(source);
        let peer_capacity = self.effective_peer_inflight().saturating_sub(owned);
        let peer_byte_slots = self
            .peer_byte_budget(source)
            .saturating_sub(owned_bytes)
            .checked_div(self.reservation_bytes())
            .unwrap_or(0);
        self.budget
            .getdata_batch_limit
            .min(peer_capacity)
            .min(peer_byte_slots)
            .min(self.request_slots(stager, 0, 0))
    }

    fn maybe_rewind_request_frontier(
        &mut self,
        request_start_height: u32,
        chain_tip: &TipSnapshot,
        stager: &BlockStager,
        tree: &BlockTree,
    ) {
        if request_start_height < self.next_request_height
            && tree
                .node_at_height_from(chain_tip.tip_id, request_start_height)
                .and_then(|id| tree.node(id).ok())
                .is_some_and(|node| {
                    !self.pending.contains_key(&node.hash) && !stager.contains(&node.hash)
                })
        {
            let previous_height = self.next_request_height;
            self.next_request_height = request_start_height;
            tracing::debug!(
                previous_height,
                request_start_height,
                "block sync: rewound unowned request frontier"
            );
        }
    }

    pub(crate) fn retarget_request_branch(
        &mut self,
        stager: &mut BlockStager,
        chain_tip: &TipSnapshot,
        request_start_height: u32,
        tree: &BlockTree,
        now: Instant,
    ) {
        self.reconcile_warm_hedge_branch(Some(chain_tip), None, tree, None, now);
        let Some((previous_hash, previous_height)) =
            self.request_tip.replace((chain_tip.hash, chain_tip.height))
        else {
            return;
        };
        let extends_request_tip = previous_height <= chain_tip.height
            && tree.lookup(previous_hash)
                == tree.node_at_height_from(chain_tip.tip_id, previous_height);
        if extends_request_tip {
            return;
        }

        let is_on_request_branch = |hash: Hash256, height: u32| {
            height >= request_start_height
                && tree.lookup(hash) == tree.node_at_height_from(chain_tip.tip_id, height)
        };
        let stale_pending: Vec<Hash256> = self
            .pending
            .iter()
            .filter_map(|(hash, pending)| {
                (!is_on_request_branch(*hash, pending.height)).then_some(*hash)
            })
            .collect();
        for hash in stale_pending {
            self.remove_pending(&hash, now);
        }
        self.unanswered_stalls.retain(|(_, hash), _| {
            let Some(id) = tree.lookup(*hash) else {
                return false;
            };
            let Ok(node) = tree.node(id) else {
                return false;
            };
            tree.node_at_height_from(chain_tip.tip_id, node.height) == Some(id)
        });
        let stale_staged: Vec<Hash256> = stager
            .staged_hashes()
            .filter(|hash| {
                let on_branch = tree
                    .lookup(*hash)
                    .and_then(|node_id| tree.node(node_id).ok())
                    .map(|node| is_on_request_branch(node.hash, node.height));
                on_branch != Some(true)
            })
            .collect();
        for hash in stale_staged {
            stager.discard(&hash);
        }
        let stale_stored: Vec<Hash256> = self
            .stored_bodies
            .keys()
            .copied()
            .filter(|hash| {
                let on_branch = tree
                    .lookup(*hash)
                    .and_then(|node_id| tree.node(node_id).ok())
                    .map(|node| is_on_request_branch(node.hash, node.height));
                on_branch != Some(true)
            })
            .collect();
        self.forget_stored_bodies(&stale_stored);

        self.next_request_height = request_start_height;
        self.stall = None;
        if !self.has_confirmed_warm_race() {
            self.cold_front = None;
        }
        if self
            .stalled_front_hedge
            .is_some_and(|hedge| hedge.confirmed_since.is_none())
        {
            self.stalled_front_hedge = None;
        }
        self.cold_hedged_fronts.clear();
        self.prefix_probe = None;
        self.prefix_probe_attempted_owner = None;
        self.pending_timeout_observation = None;
    }

    pub(super) fn reconcile_warm_hedge_branch(
        &mut self,
        chain_tip: Option<&TipSnapshot>,
        applied_tip: Option<&TipSnapshot>,
        tree: &BlockTree,
        valid_reply: Option<(PeerSource, Hash256)>,
        now: Instant,
    ) {
        let Some((chain_tip, front_hash)) = chain_tip.zip(
            self.stalled_front_hedge
                .as_ref()
                .filter(|hedge| hedge.confirmed_since.is_some())
                .map(|hedge| hedge.front_hash),
        ) else {
            return;
        };
        let front = tree.lookup(front_hash).and_then(|id| {
            let height = tree.node(id).ok()?.height;
            (tree.node_at_height_from(chain_tip.tip_id, height) == Some(id)).then_some((id, height))
        });
        let Some((id, height)) = front else {
            if self.has_confirmed_warm_race() {
                self.cold_front = None;
            }
            self.stalled_front_hedge = None;
            return;
        };
        if applied_tip.is_some_and(|tip| {
            height <= tip.height && tree.node_at_height_from(tip.tip_id, height) == Some(id)
        }) && !valid_reply.is_some_and(|(source, hash)| {
            hash == front_hash
                && self.hedge_body_request(source, hash) == Some(HedgeBodyRequest::WarmRace)
        }) {
            self.retire_applied_delivery(front_hash, None, now);
        }
    }

    fn extend_request_by_reverse_scan(
        &self,
        stager: &BlockStager,
        chain_tip: &TipSnapshot,
        tree: &BlockTree,
        scan: RequestScan,
        selected_hashes: Option<&SelectedHashes>,
        entries: &mut Vec<PeerRequestEntry>,
        refusals: &mut RefusalFilter,
    ) -> u32 {
        if scan.remaining_limit == 0 {
            return scan.next_request_height;
        }
        let mut next_request_height = scan.next_request_height;
        let skipped_hashes = self
            .pending
            .len()
            .saturating_add(stager.received_len())
            .saturating_add(selected_hashes.map_or(0, SelectedHashes::len))
            .saturating_add(self.stored_bodies.len());
        let scan_limit = scan.remaining_limit.saturating_add(skipped_hashes);
        let scan_span = u32::try_from(scan_limit.saturating_sub(1)).unwrap_or(u32::MAX);
        let request_end_height = scan
            .height
            .saturating_add(scan_span)
            .min(scan.request_tip_height);
        let Some(mut cursor) = tree.node_at_height_from(chain_tip.tip_id, request_end_height)
        else {
            return scan.next_request_height;
        };
        let mut candidates: VecDeque<PeerRequestEntry> = VecDeque::new();
        let mut eligible_total = 0_usize;
        while let Ok(node) = tree.node(cursor) {
            if node.height < scan.height {
                break;
            }
            if !self.pending.contains_key(&node.hash)
                && !stager.contains(&node.hash)
                && selected_hashes.is_none_or(|hashes| !hashes.contains(&node.hash))
                && !self.stored_bodies.contains_key(&node.hash)
            {
                if refusals.keep(node.hash, node.height) {
                    eligible_total += 1;
                    if candidates.len() == scan.remaining_limit {
                        candidates.pop_front();
                    }
                    candidates.push_back(PeerRequestEntry {
                        hash: node.hash,
                        height: node.height,
                    });
                }
            }
            let Some(parent) = node.parent else {
                break;
            };
            cursor = parent;
        }
        let scanned_all_eligible = eligible_total < scan.remaining_limit;
        for entry in candidates.iter().rev().copied() {
            next_request_height = next_request_height.max(entry.height.saturating_add(1));
            entries.push(entry);
        }
        if scanned_all_eligible {
            next_request_height =
                next_request_height.max(scan.request_tip_height.saturating_add(1));
        }
        next_request_height
    }

    pub(crate) fn note_stored_bodies(
        &mut self,
        bodies: impl IntoIterator<Item = (Hash256, Option<PeerSource>)>,
    ) {
        self.stored_bodies.extend(bodies);
    }

    pub(crate) fn stored_source(&self, hash: &Hash256) -> Option<PeerSource> {
        self.stored_bodies.get(hash).copied().flatten()
    }

    pub(crate) fn forget_stored_bodies(&mut self, hashes: &[Hash256]) {
        for hash in hashes {
            self.stored_bodies.remove(hash);
        }
    }

    pub(crate) fn forget_stored_body(&mut self, hash: Hash256) {
        self.stored_bodies.remove(&hash);
    }

    pub(crate) fn clear_stored_bodies(&mut self) {
        self.stored_bodies.clear();
    }

    #[cfg(test)]
    pub(crate) fn stored_body_count(&self) -> usize {
        self.stored_bodies.len()
    }

    fn expired_request_entries(
        &self,
        stager: &BlockStager,
        expired: Vec<PeerRequestEntry>,
        batch_limit: usize,
        request_floor: u32,
        refusals: &mut RefusalFilter,
    ) -> Vec<PeerRequestEntry> {
        let mut entries = Vec::with_capacity(batch_limit);
        for entry in expired {
            if entries.len() >= batch_limit {
                break;
            }
            if !refusals.keep(entry.hash, entry.height) {
                continue;
            }
            if entry.height < request_floor
                || stager.contains(&entry.hash)
                || self.pending.contains_key(&entry.hash)
                || self.stored_bodies.contains_key(&entry.hash)
            {
                continue;
            }
            entries.push(entry);
        }
        entries
    }

    fn clean_contiguous_peer_request(
        &self,
        stager: &BlockStager,
        source: PeerSource,
        chain_tip: &TipSnapshot,
        tree: &BlockTree,
        scan: RequestScan,
        refusals: &mut RefusalFilter,
    ) -> Option<PeerRequest> {
        if !self.pending.is_empty() || stager.received_len() > 0 {
            return None;
        }
        let span = u32::try_from(scan.remaining_limit.saturating_sub(1)).unwrap_or(u32::MAX);
        let request_end_height = scan
            .height
            .saturating_add(span)
            .min(scan.request_tip_height);
        let entries =
            contiguous_request_entries(tree, chain_tip.tip_id, scan.height, request_end_height)?;
        let mut has_refused = false;
        for entry in &entries {
            has_refused |= !refusals.keep(entry.hash, entry.height);
        }
        if entries
            .iter()
            .any(|entry| self.stored_bodies.contains_key(&entry.hash))
        {
            return None;
        }
        if has_refused {
            return None;
        }
        let next_request_height = scan
            .next_request_height
            .max(request_end_height.saturating_add(1));
        non_empty_request(source, entries, next_request_height)
    }

    fn record_prefix_probe_delivery(
        &mut self,
        hash: Hash256,
        delivery_peer: Option<PeerSource>,
        now: Instant,
    ) {
        let Some(mut probe) = self.prefix_probe.take() else {
            return;
        };
        let Some(index) = probe.hashes.iter().position(|candidate| *candidate == hash) else {
            self.prefix_probe = Some(probe);
            return;
        };
        let Ok(shift) = u32::try_from(index) else {
            self.prefix_probe = Some(probe);
            return;
        };
        let bit = 1_u8 << shift;
        probe.accepted |= bit;
        if let Some(progress) = delivery_peer.and_then(|peer| probe.racers.get_mut(&peer)) {
            *progress |= bit;
        }
        let win_mask = PREFIX_PROBE_WIN_MASK;
        let winner = probe
            .racers
            .iter()
            .find_map(|(peer, progress)| ((*progress & win_mask) == win_mask).then_some(*peer));
        let Some(winner) = winner else {
            if probe.accepted & win_mask != win_mask {
                self.prefix_probe = Some(probe);
            }
            return;
        };
        let owner = probe.owner;
        if !self.has_confirmed_warm_race() {
            self.cold_front = None;
        }
        self.pending_timeout_observation = None;
        self.retain_peer_assignments(|peer| *peer == winner || !probe.racers.contains_key(peer));
        if winner != owner {
            self.mark_peer_unresponsive(owner, now);
        }
        self.preferred_peer = Some(winner);
        tracing::info!(
            owner = ?owner.endpoint,
            winner = ?winner.endpoint,
            winner_is_owner = winner == owner,
            blocks = probe.hashes.len(),
            elapsed_ms = u64::try_from(now.duration_since(probe.started_at).as_millis()).unwrap_or(u64::MAX),
            "block sync: prefix probe elected winner"
        );
    }

    fn finish_front_hedge(
        &mut self,
        hash: Hash256,
        delivery_peer: Option<PeerSource>,
    ) -> Option<(PeerSource, PeerSource)> {
        if let Some(hedge) = self
            .stalled_front_hedge
            .take_if(|hedge| hedge.front_hash == hash)
            && let Some(since) = hedge.confirmed_since
            && !hedge.front_answered
            && delivery_peer != Some(hedge.owner)
        {
            let since = hedge.owner_answered_at.map_or(since, |at| at.max(since));
            self.unanswered_stalls
                .entry((hedge.owner, hash))
                .or_insert(UnansweredStall {
                    since,
                    observed: false,
                });
        }
        match self.cold_front? {
            ColdFrontState::Waiting {
                hash: waiting_hash, ..
            } if waiting_hash == hash => {
                self.cold_front = None;
                None
            }
            ColdFrontState::Racing {
                owner,
                alternate,
                hash: racing_hash,
            } if racing_hash == hash => {
                self.cold_front = None;
                Some((owner, alternate))
            }
            _ => None,
        }
    }

    fn resolve_cold_front_delivery(
        &mut self,
        hash: Hash256,
        delivery_peer: Option<PeerSource>,
        now: Instant,
    ) {
        let Some((owner, alternate)) = self.finish_front_hedge(hash, delivery_peer) else {
            return;
        };
        if delivery_peer != Some(alternate) {
            return;
        }
        self.prefix_probe = None;
        self.retain_peer_assignments(|peer| *peer != owner);
        self.mark_peer_unresponsive(owner, now);
        if self.front_interval_ewma_ms.is_none() {
            self.preferred_peer = Some(alternate);
        }
        tracing::info!(
            owner = ?owner.endpoint,
            winner = ?alternate.endpoint,
            %hash,
            "block sync: cold-front hedge elected alternate"
        );
    }

    pub(crate) fn mark_requested(
        &mut self,
        stager: &BlockStager,
        request: &PeerRequest,
        owner: PeerSource,
        now: Instant,
    ) -> bool {
        if self.pending.is_empty() && !request.entries.is_empty() {
            self.prefix_probe_attempted_owner = None;
        }
        self.mark_entries(
            stager,
            &request.entries,
            owner,
            self.reservation_bytes(),
            now,
        );
        self.next_request_height = self.next_request_height.max(request.next_request_height);
        self.has_request_capacity(stager)
    }

    fn mark_entries(
        &mut self,
        stager: &BlockStager,
        entries: &[PeerRequestEntry],
        owner: PeerSource,
        estimated_bytes: usize,
        now: Instant,
    ) {
        for entry in entries {
            debug_assert!(!self.pending.contains_key(&entry.hash));
            debug_assert!(!stager.contains(&entry.hash));
            let request_order = match self.completed_elsewhere.get(&entry.hash) {
                Some(completed) if completed.owner == owner => {
                    let order = completed.order;
                    self.completed_elsewhere.remove(&entry.hash);
                    order
                }
                _ => {
                    let order = self.next_request_order;
                    self.next_request_order = order.saturating_add(1);
                    order
                }
            };
            let previous = self.pending.insert(
                entry.hash,
                PendingBlock {
                    owner,
                    requested_at: now,
                    request_order,
                    height: entry.height,
                    estimated_bytes,
                },
            );
            debug_assert!(previous.is_none());
            self.pending_bytes = self.pending_bytes.saturating_add(estimated_bytes);
        }
        self.pending_blocks_high_water = self.pending_blocks_high_water.max(self.pending.len());
        self.pending_bytes_high_water = self.pending_bytes_high_water.max(self.pending_bytes);
        if !entries.is_empty() {
            self.owner_downloading_since.entry(owner).or_insert(now);
        }
    }

    pub(crate) fn stage_delivery(
        &mut self,
        stager: &mut BlockStager,
        delivery: StagedDelivery,
    ) -> StagedBlock {
        if stager.contains(&delivery.hash) {
            return StagedBlock::AlreadyStaged;
        }
        let StagedDelivery {
            hash, source, now, ..
        } = delivery;
        let bytes = delivery.payload.bytes().len();
        let is_frontier = Some(hash) == delivery.next_expected_hash;
        let own_pending = self.pending.get(&hash).copied();
        let own_estimated = own_pending.map_or(0, |pending| pending.estimated_bytes);
        if !is_frontier && own_pending.is_none() && stager.count_headroom() <= self.pending.len() {
            return StagedBlock::DroppedForRetry { hash };
        }
        let reserved_bytes = if !is_frontier && bytes > own_estimated {
            self.protected_pending_bytes(hash, own_pending)
        } else {
            0
        };
        let staged = stager.insert_delivery(delivery, reserved_bytes);
        if let StagedBlock::Memory { bytes, .. } = &staged {
            let answered = self.mark_received_from(hash, *bytes, source, now);
            if *bytes > own_estimated || own_pending.is_none() {
                if is_frontier {
                    self.trim_overcommitted_pending(stager, None, now);
                } else if let Some(answered) = answered {
                    self.trim_overcommitted_pending(stager, Some(answered.height), now);
                }
            }
        } else if matches!(staged, StagedBlock::DroppedForRetry { .. })
            && !is_frontier
            && bytes > own_estimated
            && bytes <= self.budget.max_received_bytes
        {
            self.record_block_size_sample(bytes);
        }
        staged
    }

    fn protected_pending_bytes(&self, hash: Hash256, own_pending: Option<PendingBlock>) -> usize {
        let Some(own) = own_pending else {
            return self.pending_bytes;
        };
        self.pending
            .iter()
            .filter(|(pending_hash, pending)| {
                **pending_hash != hash && pending.height <= own.height
            })
            .fold(0_usize, |total, (_, pending)| {
                total.saturating_add(pending.estimated_bytes)
            })
    }

    fn trim_overcommitted_pending(
        &mut self,
        stager: &BlockStager,
        protected_through_height: Option<u32>,
        now: Instant,
    ) {
        let allowed_pending_bytes = stager.byte_headroom();
        let allowed_pending_blocks = stager.count_headroom();
        if self.pending_bytes <= allowed_pending_bytes
            && self.pending.len() <= allowed_pending_blocks
        {
            return;
        }
        let mut victims: Vec<(u32, u64, Hash256)> = self
            .pending
            .iter()
            .filter(|(_, pending)| {
                protected_through_height.is_none_or(|floor| pending.height > floor)
            })
            .map(|(hash, pending)| (pending.height, pending.request_order, *hash))
            .collect();
        victims.sort_by(|left, right| right.cmp(left));
        for (height, _, hash) in victims {
            if self.pending_bytes <= allowed_pending_bytes
                && self.pending.len() <= allowed_pending_blocks
            {
                break;
            }
            self.release_overcommitted_pending(hash, height, now);
        }
    }

    fn release_overcommitted_pending(&mut self, hash: Hash256, height: u32, now: Instant) {
        if self
            .pending_timeout_observation
            .is_some_and(|observation| observation.hash == hash)
        {
            self.pending_timeout_observation = None;
        }
        if self.stall.is_some_and(|episode| episode.front_hash == hash) {
            self.stall = None;
            count_stall_episode_cleared("budget_trim");
        }
        if self.remove_pending(&hash, now).is_some() {
            self.next_request_height = self.next_request_height.min(height);
        }
    }

    fn record_block_size_sample(&mut self, bytes: usize) {
        self.ewma_block_bytes = self
            .ewma_block_bytes
            .saturating_mul(7)
            .saturating_add(bytes)
            / 8;
        self.ewma_block_bytes = self.ewma_block_bytes.max(80);
    }

    pub(crate) fn mark_received_from(
        &mut self,
        hash: Hash256,
        bytes: usize,
        source_peer: Option<PeerSource>,
        now: Instant,
    ) -> Option<AnsweredRequest> {
        let answered = self.take_pending_request(hash, now);
        if let Some(source) = source_peer {
            if let Some(answered) = answered.filter(|answered| answered.owner == source) {
                self.record_peer_rate(source, bytes, answered.requested_at, now);
            }
            self.credit_delivery_from(hash, source, answered, now);
        } else if self.stalled_front_hedge.is_some() {
            let _ = self.finish_front_hedge(hash, None);
        }
        self.record_block_size_sample(bytes);
        answered
    }

    pub(crate) fn requeue_for_retry(&mut self, hash: &Hash256, height: Option<u32>, now: Instant) {
        let pending_height = self.remove_pending(hash, now).map(|pending| pending.height);
        let target = match (height, pending_height) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (known, None) | (None, known) => known,
        };
        if let Some(target) = target {
            self.next_request_height = self.next_request_height.min(target);
        }
    }

    #[cfg(test)]
    pub(crate) fn request_cursor(&self) -> u32 {
        self.next_request_height
    }

    #[cfg(test)]
    pub(crate) fn owner_queue_start_for_test(&self, owner: PeerSource) -> Option<Instant> {
        self.owner_downloading_since.get(&owner).copied()
    }

    #[cfg(test)]
    pub(crate) fn completed_elsewhere_len_for_test(&self) -> usize {
        self.completed_elsewhere.len()
    }

    pub(crate) fn credit_delivery_from(
        &mut self,
        hash: Hash256,
        source: PeerSource,
        answered: Option<AnsweredRequest>,
        now: Instant,
    ) {
        self.credit_request_order(hash, source, answered, now);
        if self
            .pending_timeout_observation
            .is_some_and(|observation| observation.hash == hash && observation.owner == source)
        {
            self.pending_timeout_observation = None;
        }
        self.resolve_cold_front_delivery(hash, Some(source), now);
        self.record_prefix_probe_delivery(hash, Some(source), now);
        if let Some(answered) = answered {
            self.record_delivery_progress(source, hash, answered.height, now);
        }
    }

    pub(crate) fn credit_duplicate_delivery(
        &mut self,
        hash: Hash256,
        source: PeerSource,
        now: Instant,
    ) {
        let answered = self.take_pending_request(hash, now);
        self.credit_request_order(hash, source, answered, now);
        if self
            .pending_timeout_observation
            .is_some_and(|observation| observation.hash == hash && observation.owner == source)
        {
            self.pending_timeout_observation = None;
        }
    }

    pub(super) fn has_live_front_hedge(&self, hash: &Hash256) -> bool {
        matches!(self.cold_front, Some(ColdFrontState::Racing { hash: front, .. }) if front == *hash)
            || self.confirmed_warm_hedge(*hash).is_some()
    }

    fn confirmed_warm_hedge(&self, hash: Hash256) -> Option<&StalledFrontHedge> {
        self.stalled_front_hedge
            .as_ref()
            .filter(|hedge| hedge.front_hash == hash && hedge.confirmed_since.is_some())
    }

    fn has_confirmed_warm_race(&self) -> bool {
        matches!(
            self.cold_front,
            Some(ColdFrontState::Racing { owner, hash, .. })
                if self.confirmed_warm_hedge(hash).is_some_and(|hedge| hedge.owner == owner)
        )
    }

    pub(super) fn hedge_body_request(
        &self,
        source: PeerSource,
        hash: Hash256,
    ) -> Option<HedgeBodyRequest> {
        let warm = self.confirmed_warm_hedge(hash);
        if warm.is_some_and(|hedge| hedge.owner == source && !hedge.front_answered) {
            return Some(HedgeBodyRequest::WarmRace);
        }
        if let Some(ColdFrontState::Racing {
            owner,
            alternate,
            hash: front,
        }) = self.cold_front
            && front == hash
            && (source == owner || source == alternate)
        {
            if !warm.is_some_and(|hedge| hedge.owner == owner) {
                return Some(HedgeBodyRequest::ColdRace);
            }
            if source == alternate {
                return Some(HedgeBodyRequest::WarmRace);
            }
        }
        self.unanswered_stalls
            .contains_key(&(source, hash))
            .then_some(HedgeBodyRequest::WarmDebt)
    }

    pub(crate) fn note_request_answered(
        &mut self,
        source: PeerSource,
        hash: Hash256,
        now: Instant,
    ) {
        self.unanswered_stalls
            .retain(|(owner, _), _| *owner != source);
        if self.front_interval_ewma_ms.is_some()
            && let Some(stall) = self.stall.as_mut().filter(|stall| stall.owner == source)
        {
            stall.silence_since = stall.silence_since.max(now);
        }
        if let Some(hedge) = self
            .stalled_front_hedge
            .as_mut()
            .filter(|hedge| hedge.owner == source)
        {
            hedge.owner_answered_at = hedge.owner_answered_at.max(Some(now));
            if hedge.front_hash == hash && hedge.confirmed_since.is_some() {
                hedge.front_answered = true;
            }
        }
    }

    pub(super) fn has_completed_request(&self, source: PeerSource, hash: Hash256) -> bool {
        self.completed_elsewhere
            .get(&hash)
            .is_some_and(|request| request.owner == source)
    }

    fn credit_request_order(
        &mut self,
        hash: Hash256,
        source: PeerSource,
        answered: Option<AnsweredRequest>,
        now: Instant,
    ) {
        self.credit_completed_elsewhere(hash, source, now);
        match answered {
            Some(answered) if answered.owner == source => {
                self.note_answered_order(source, answered.order, now);
            }
            Some(answered)
                if self
                    .owner_answers
                    .get(&answered.owner)
                    .is_none_or(|answer| answer.order < answered.order) =>
            {
                self.completed_elsewhere.insert(hash, answered);
            }
            _ => {}
        }
    }

    fn credit_completed_elsewhere(&mut self, hash: Hash256, source: PeerSource, now: Instant) {
        if let Some(completed) = self.completed_elsewhere.get(&hash).copied()
            && completed.owner == source
        {
            self.completed_elsewhere.remove(&hash);
            self.note_answered_order(source, completed.order, now);
        }
    }

    fn note_answered_order(&mut self, owner: PeerSource, order: u64, now: Instant) {
        let answered = self
            .owner_answers
            .entry(owner)
            .and_modify(|answer| {
                answer.order = answer.order.max(order);
                answer.at = now;
            })
            .or_insert(OwnerAnswer {
                order,
                at: now,
                quiet_release_at: None,
            })
            .order;
        self.completed_elsewhere
            .retain(|_, completed| completed.owner != owner || completed.order > answered);
    }

    fn record_delivery_progress(
        &mut self,
        source: PeerSource,
        hash: Hash256,
        height: u32,
        now: Instant,
    ) {
        if self
            .stall
            .is_some_and(|episode| episode.owner == source || episode.front_hash == hash)
        {
            self.stall = None;
            count_stall_episode_cleared("peer_delivery");
        }
        let was_front = self.pending.values().all(|pending| pending.height > height);
        if was_front {
            if let Some(previous) = self.last_front_advance {
                let sample_ms =
                    u64::try_from(now.duration_since(previous).as_millis()).unwrap_or(u64::MAX);
                if sample_ms >= EWMA_MIN_SAMPLE_MS {
                    self.front_interval_ewma_ms = Some(match self.front_interval_ewma_ms {
                        None => sample_ms,
                        Some(ewma_ms) if sample_ms >= ewma_ms => {
                            ewma_ms.saturating_add((sample_ms - ewma_ms) / 4)
                        }
                        Some(ewma_ms) => ewma_ms - (ewma_ms - sample_ms) / 4,
                    });
                }
            }
            self.last_front_advance = Some(now);
            self.stall_timeout =
                (self.stall_timeout.saturating_mul(85) / 100).max(self.stall_decay_floor());
        }
    }

    #[cfg(test)]
    pub(crate) const fn front_interval_ewma_ms(&self) -> Option<u64> {
        self.front_interval_ewma_ms
    }

    #[cfg(test)]
    pub(crate) const fn seed_front_cadence_for_test(&mut self, ewma_ms: u64, now: Instant) {
        self.front_interval_ewma_ms = Some(ewma_ms);
        self.last_front_advance = Some(now);
    }

    #[cfg(test)]
    pub(crate) fn backdate_stall_for_test(&mut self, elapsed: Duration) {
        if let Some(episode) = self.stall.as_mut() {
            episode.since = episode.since.checked_sub(elapsed).unwrap_or(episode.since);
            episode.silence_since = episode
                .silence_since
                .checked_sub(elapsed)
                .unwrap_or(episode.silence_since);
        }
        if let Some(ColdFrontState::Waiting { since, .. }) = self.cold_front.as_mut() {
            *since = since.checked_sub(elapsed).unwrap_or(*since);
        }
        for since in self.owner_downloading_since.values_mut() {
            *since = since.checked_sub(elapsed).unwrap_or(*since);
        }
        for stall in self.unanswered_stalls.values_mut() {
            stall.since = stall.since.checked_sub(elapsed).unwrap_or(stall.since);
        }
    }

    pub(super) fn release_locally_dropped_body(
        &mut self,
        source: PeerSource,
        hash: Hash256,
        now: Instant,
    ) -> bool {
        let cancelled_warm_hedge = self
            .stalled_front_hedge
            .as_mut()
            .filter(|hedge| {
                hedge.owner == source && hedge.front_hash == hash && !hedge.front_answered
            })
            .and_then(|hedge| hedge.confirmed_since.take())
            .is_some();
        let dropped_debt = self.unanswered_stalls.remove(&(source, hash)).is_some();
        let released = cancelled_warm_hedge
            || self.pending_owner(&hash) == Some(source)
            || self.hedge_offered(source, &hash)
            || dropped_debt;
        if released {
            self.reject_delivery(hash, Some(source), now);
        }
        released
    }

    pub(crate) fn reject_delivery(
        &mut self,
        hash: Hash256,
        source_peer: Option<PeerSource>,
        now: Instant,
    ) -> RejectDelivery {
        if self.pending_timeout_observation.is_some_and(|observation| {
            observation.hash == hash && Some(observation.owner) == source_peer
        }) {
            self.pending_timeout_observation = None;
        }

        if self.cold_front.is_some_and(|state| match state {
            ColdFrontState::Waiting {
                owner,
                hash: waiting_hash,
                ..
            } => waiting_hash == hash && Some(owner) == source_peer,
            ColdFrontState::Racing {
                owner,
                alternate,
                hash: racing_hash,
            } => {
                racing_hash == hash
                    && source_peer.is_some_and(|peer| peer == owner || peer == alternate)
            }
        }) {
            self.cold_front = None;
        }

        let is_owner = self
            .pending
            .get(&hash)
            .is_some_and(|pending| Some(pending.owner) == source_peer);
        if is_owner {
            if let Some(pending) = self.remove_pending(&hash, now) {
                self.next_request_height = self.next_request_height.min(pending.height);
            }
            RejectDelivery::ReleasedPending
        } else {
            RejectDelivery::DiscardedUnsolicited
        }
    }

    fn expire_pending(&mut self, now: Instant) -> Vec<PeerRequestEntry> {
        let timeout = self.effective_owner_timeout(self.active_downloading_peers());
        let expired_owners: HashSet<PeerSource> = self
            .owner_downloading_since
            .iter()
            .filter(|(_, since)| now.duration_since(**since) >= timeout)
            .map(|(owner, _)| *owner)
            .collect();
        let backoff = self.stall_timeout;
        let mut oldest_orders: HashMap<PeerSource, u64> = HashMap::new();
        for pending in self.pending.values() {
            oldest_orders
                .entry(pending.owner)
                .and_modify(|order| *order = (*order).min(pending.request_order))
                .or_insert(pending.request_order);
        }
        let quiet_owner_fronts: SmallVec<[(PeerSource, u64); 8]> = self
            .owner_answers
            .iter()
            .filter(|(_, answer)| now.saturating_duration_since(answer.quiet_since()) >= backoff)
            .filter_map(|(owner, _)| oldest_orders.get(owner).map(|order| (*owner, *order)))
            .collect();
        let answers = &self.owner_answers;
        let skipped = |pending: &PendingBlock| {
            now.saturating_duration_since(pending.requested_at) >= backoff
                && answers.get(&pending.owner).is_some_and(|answer| {
                    answer.order > pending.request_order
                        || (answer.at > pending.requested_at
                            && quiet_owner_fronts.contains(&(pending.owner, pending.request_order)))
                })
        };
        if expired_owners.is_empty() && !self.pending.values().any(&skipped) {
            return Vec::new();
        }
        let mut entries = Vec::new();
        let mut removed: Vec<(PeerSource, Instant, u64)> = Vec::new();
        let armed_observation = &mut self.pending_timeout_observation;
        {
            let pending_bytes = &mut self.pending_bytes;
            let next_request_height = &mut self.next_request_height;
            for (hash, pending) in self.pending.extract_if(|_hash, pending| {
                expired_owners.contains(&pending.owner) || skipped(pending)
            }) {
                if let Some(observation) = armed_observation
                    && observation.hash == hash
                    && observation.owner == pending.owner
                {
                    observation.expired_release = true;
                }
                *pending_bytes = pending_bytes.saturating_sub(pending.estimated_bytes);
                *next_request_height = (*next_request_height).min(pending.height);
                entries.push(PeerRequestEntry {
                    hash,
                    height: pending.height,
                });
                removed.push((pending.owner, pending.requested_at, pending.request_order));
            }
        }
        for (owner, requested_at, order) in removed {
            if quiet_owner_fronts.contains(&(owner, order))
                && let Some(answer) = self.owner_answers.get_mut(&owner)
            {
                answer.quiet_release_at = Some(now);
            }
            self.reset_owner_queue_start(owner, requested_at, now);
        }
        if !expired_owners.is_empty() {
            self.completed_elsewhere
                .retain(|_, completed| !expired_owners.contains(&completed.owner));
        }
        entries
    }

    /// The scheduler lock linearizes queue admission with ownership changes and replies.
    /// A replacement inherits the same slot and byte reservation, but a new request order.
    pub(super) fn enqueue_on_demand(
        &mut self,
        stager: &BlockStager,
        owner: PeerSource,
        target: &bitcoin_rs_chain::chain::BlockTreeNode,
        frontier: Hash256,
        enqueue: impl FnOnce() -> Result<(), BlockFetchError>,
    ) -> Result<(), BlockFetchError> {
        let hash = target.hash;
        if stager.contains(&hash) || self.stored_bodies.contains_key(&hash) {
            return Err(BlockFetchError::AlreadyDownloaded);
        }
        let previous = self.pending.get(&hash).copied();
        if previous.is_some_and(|pending| pending.owner == owner) {
            return Err(BlockFetchError::AlreadyRequested);
        }
        if self.has_live_front_hedge(&hash)
            || self.unanswered_stalls.contains_key(&(owner, hash))
            || self
                .prefix_probe
                .as_ref()
                .is_some_and(|probe| probe.hashes.contains(&hash))
        {
            return Err(BlockFetchError::Busy);
        }
        if previous.is_some() {
            if self.pending_count_for(owner) >= self.effective_peer_inflight() {
                return Err(BlockFetchError::Busy);
            }
        } else {
            if self.compute_request_capacity(stager, owner) == 0 {
                return Err(BlockFetchError::Busy);
            }
            let needs_frontier_slot = hash != frontier
                && !self.pending.contains_key(&frontier)
                && !stager.contains(&frontier);
            if needs_frontier_slot {
                let (slots, wire) = stager.request_headroom(
                    self.pending.len(),
                    self.pending_bytes,
                    self.ewma_block_bytes,
                    self.staged_image_charge,
                );
                if slots < 2 || wire < self.ewma_block_bytes.saturating_mul(2) {
                    return Err(BlockFetchError::Busy);
                }
            }
        }

        enqueue()?;
        let now = Instant::now();
        let estimated_bytes = if let Some(prior) = previous {
            self.reject_delivery(hash, Some(prior.owner), now);
            prior.estimated_bytes
        } else {
            self.reservation_bytes()
        };
        self.mark_entries(
            stager,
            &[PeerRequestEntry {
                hash,
                height: target.height,
            }],
            owner,
            estimated_bytes,
            now,
        );
        Ok(())
    }

    pub(crate) fn mark_owned_fetch(
        &mut self,
        stager: &mut BlockStager,
        owner: PeerSource,
        hash: Hash256,
        height: u32,
        now: Instant,
    ) -> bool {
        if self.pending.contains_key(&hash) {
            return true;
        }
        if stager.contains(&hash) {
            stager.clear_gate_pending(&hash);
            return true;
        }
        if self.frontier_only()
            || !self.has_request_capacity(stager)
            || self.pending_count_for(owner) >= self.effective_peer_inflight()
        {
            return false;
        }
        self.mark_entries(
            stager,
            &[PeerRequestEntry { hash, height }],
            owner,
            self.ewma_block_bytes,
            now,
        );
        true
    }

    pub(crate) fn release_pending(&mut self, hash: &Hash256, now: Instant) {
        let _ = self.remove_pending(hash, now);
    }

    pub(super) fn retire_applied_delivery(
        &mut self,
        hash: Hash256,
        source: Option<PeerSource>,
        now: Instant,
    ) {
        if let Some(source) = source {
            self.credit_duplicate_delivery(hash, source, now);
        } else {
            self.release_pending(&hash, now);
        }
        if self
            .pending_timeout_observation
            .is_some_and(|observation| observation.hash == hash)
        {
            self.pending_timeout_observation = None;
        }
        let _ = self.finish_front_hedge(hash, source);
    }

    fn take_pending_request(&mut self, hash: Hash256, now: Instant) -> Option<AnsweredRequest> {
        self.remove_pending(&hash, now)
            .map(|pending| AnsweredRequest {
                owner: pending.owner,
                height: pending.height,
                order: pending.request_order,
                requested_at: pending.requested_at,
            })
    }

    fn remove_pending(&mut self, hash: &Hash256, now: Instant) -> Option<PendingBlock> {
        let pending = self.pending.remove(hash)?;
        self.pending_bytes = self.pending_bytes.saturating_sub(pending.estimated_bytes);
        self.reset_owner_queue_start(pending.owner, pending.requested_at, now);
        Some(pending)
    }

    fn pending_count_for(&self, source: PeerSource) -> usize {
        self.pending_load_for(source).0
    }

    fn pending_load_for(&self, source: PeerSource) -> (usize, usize) {
        self.pending
            .values()
            .filter(|pending| pending.owner == source)
            .fold((0_usize, 0_usize), |(blocks, bytes), pending| {
                (
                    blocks.saturating_add(1),
                    bytes.saturating_add(pending.estimated_bytes),
                )
            })
    }

    fn smallest_peer_byte_budget(&self) -> usize {
        if !self.fanout_active() {
            return usize::MAX;
        }
        self.peer_rates
            .values()
            .map(|rate| rate.bytes_per_sec)
            .min()
            .map_or(usize::MAX, |rate| {
                bytes_in(rate, PEER_QUEUE_TARGET).max(self.ewma_block_bytes)
            })
    }

    fn owner_address_count(&self) -> usize {
        let mut owners: SmallVec<[Option<bitcoin_rs_p2p::PeerEndpoint>; 16]> = SmallVec::new();
        for pending in self.pending.values() {
            if !owners.contains(&pending.owner.endpoint) {
                owners.push(pending.owner.endpoint);
            }
        }
        owners.len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RejectDelivery {
    ReleasedPending,
    DiscardedUnsolicited,
}

fn non_empty_request(
    owner: PeerSource,
    entries: Vec<PeerRequestEntry>,
    next_request_height: u32,
) -> Option<PeerRequest> {
    (!entries.is_empty()).then_some(PeerRequest {
        owner,
        entries,
        next_request_height,
    })
}

fn contiguous_request_entries(
    tree: &BlockTree,
    tip_id: bitcoin_rs_chain::chain::NodeId,
    start_height: u32,
    end_height: u32,
) -> Option<Vec<PeerRequestEntry>> {
    let mut cursor = tree.node_at_height_from(tip_id, end_height)?;
    let capacity =
        usize::try_from(end_height.saturating_sub(start_height).saturating_add(1)).ok()?;
    let mut entries = Vec::with_capacity(capacity);
    while let Ok(node) = tree.node(cursor) {
        if node.height < start_height {
            break;
        }
        entries.push(PeerRequestEntry {
            hash: node.hash,
            height: node.height,
        });
        if node.height == start_height {
            entries.reverse();
            return Some(entries);
        }
        cursor = node.parent?;
    }
    None
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use bitcoin_rs_consensus::primitives::{
        Amount, Block, BlockImage, Hash256, LockTime, Network, OutPoint, Script, Sequence, Tx,
        TxIn, TxOut, Witness,
    };

    use super::{
        BlameReason, BlockStager, BlockedContext, BlockedDecision, DownloadWindow,
        FAST_BLOCKS_IN_TRANSIT_PER_PEER, FAST_OUTBOUND_PEER_TARGET, MIN_PEERS_FOR_FANOUT,
        PENDING_BUDGET, SyncBudget, fast_sync_budget,
    };
    use bitcoin_rs_p2p::connection::PeerSource;

    fn test_stager(window: &DownloadWindow) -> BlockStager {
        BlockStager::new(window.budget)
    }

    static TEST_CHAIN: std::sync::LazyLock<Vec<bitcoin_rs_consensus::primitives::Header>> =
        std::sync::LazyLock::new(|| {
            let genesis = Network::Regtest.genesis_block().header;
            std::iter::successors(Some(genesis), |prev| {
                let height = prev.time.saturating_sub(genesis.time).saturating_add(1);
                let mut merkle = [0_u8; 32];
                merkle[..4].copy_from_slice(&height.to_le_bytes());
                Some(bitcoin_rs_consensus::primitives::Header {
                    prev_blockhash: prev.compute_hash(),
                    merkle_root: Hash256::from_le_bytes(&merkle),
                    time: prev.time.saturating_add(1),
                    ..*prev
                })
            })
            .take(256)
            .collect()
        });

    fn test_tree() -> bitcoin_rs_chain::chain::BlockTree {
        let mut tree = bitcoin_rs_chain::chain::BlockTree::new();
        let mut parent = None;
        for header in TEST_CHAIN.iter() {
            let inserted = tree.insert_node(
                parent,
                *header,
                bitcoin_rs_chain::chain::NodeStatus::HeaderValid,
            );
            parent = Some(inserted.unwrap_or_else(|error| panic!("test chain header: {error}")));
        }
        tree
    }

    const SMALL_BODY: usize = 141;

    fn padded_regtest_block(total_bytes: usize) -> Block {
        let wanted = total_bytes.saturating_sub(padded_regtest_block_with_script(0).total_size());
        let script_len = match wanted {
            0..=252 => wanted,
            255..=65_537 => wanted - 2,
            _ => wanted.saturating_sub(4),
        };
        let block = padded_regtest_block_with_script(script_len);
        assert_eq!(block.total_size(), total_bytes);
        block
    }

    fn padded_regtest_block_with_script(script_len: usize) -> Block {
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

    fn stage_body(
        stager: &mut BlockStager,
        hash: Hash256,
        total_bytes: usize,
        source: Option<PeerSource>,
        now: Instant,
    ) {
        let block = padded_regtest_block(total_bytes);
        match stager.insert(hash, None, BlockImage::from_local(block), source, now) {
            crate::p2p::block_stager::StagedBlock::Memory { .. } => {}
            other => panic!("stage_body refused: {other:?}"),
        }
    }

    fn receive_staged(
        window: &mut DownloadWindow,
        stager: &mut BlockStager,
        hash: Hash256,
        total_bytes: usize,
        now: Instant,
    ) -> bool {
        let source = window.pending_owner(&hash);
        stage_body(stager, hash, total_bytes, source, now);
        window
            .mark_received_from(hash, total_bytes, source, now)
            .is_none()
    }

    fn apply_staged(stager: &mut BlockStager, hash: &Hash256) {
        stager.retire_applied(hash);
    }

    fn test_source(addr: bitcoin_rs_p2p::PeerEndpoint) -> PeerSource {
        PeerSource::for_test_endpoint(addr)
    }

    fn stall_owner(
        window: &mut DownloadWindow,
        stager: &BlockStager,
        tree: &bitcoin_rs_chain::chain::BlockTree,
        next_apply_height: u32,
        apply_side_busy: bool,
        now: Instant,
    ) -> Option<bitcoin_rs_p2p::PeerEndpoint> {
        if apply_side_busy {
            assert_eq!(observe_apply_busy(window, now), BlockedDecision::None);
            return None;
        }
        window
            .advance_stall(next_apply_height, None, stager, tree, now)
            .and_then(|owner| owner.endpoint)
    }

    fn timeout_owner(
        window: &mut DownloadWindow,
        apply_side_busy: bool,
        now: Instant,
    ) -> Option<bitcoin_rs_p2p::PeerEndpoint> {
        if apply_side_busy {
            assert_eq!(observe_apply_busy(window, now), BlockedDecision::None);
            return None;
        }
        let active = window.active_downloading_peers();
        window
            .advance_pending_timeout(now, active)
            .and_then(|owner| owner.endpoint)
    }

    fn cold_front_owner(
        window: &mut DownloadWindow,
        next_apply_height: u32,
        apply_side_busy: bool,
        now: Instant,
    ) -> Option<(bitcoin_rs_p2p::PeerEndpoint, Hash256)> {
        if apply_side_busy {
            assert_eq!(observe_apply_busy(window, now), BlockedDecision::None);
            return None;
        }
        window
            .advance_cold_front(next_apply_height, now)
            .and_then(|(owner, hash)| owner.endpoint.map(|endpoint| (endpoint, hash)))
    }

    fn observe_apply_busy(window: &mut DownloadWindow, now: Instant) -> BlockedDecision {
        window.observe_blocked(
            BlockedContext {
                next_apply_height: None,
                frontier_hash: None,
                apply_side_busy: true,
            },
            &test_stager(window),
            &test_tree(),
            now,
        )
    }

    fn apply_side_bound(
        window: &mut DownloadWindow,
        next_apply_height: u32,
        frontier_hash: Option<Hash256>,
        apply_side_busy: bool,
        now: Instant,
    ) -> Option<Duration> {
        window
            .advance_apply_side_stuck(next_apply_height, frontier_hash, apply_side_busy, now)
            .map(|(hash, suppressed_for)| {
                debug_assert_eq!(Some(hash), frontier_hash);
                suppressed_for
            })
    }

    #[test]
    fn request_peer_scan_limit_accounts_for_pending_bytes_and_inflight_peers() {
        let mut window = DownloadWindow::new(SyncBudget {
            max_pending_blocks: 8,
            max_pending_bytes: 4 * 256 * 1024,
            max_peer_inflight: 2,
            getdata_batch_limit: 4,
            ..test_budget()
        });
        let stager = test_stager(&window);
        let now = Instant::now();
        let owner = test_source(bitcoin_rs_p2p::PeerEndpoint::Ip(
            std::net::SocketAddr::from(([127, 0, 0, 1], 8333)),
        ));
        insert_pending(&mut window, owner, hash(1), 1, now);
        insert_pending(&mut window, owner, hash(2), 2, now);
        window.pending_bytes = 256 * 1024;

        assert_eq!(window.request_peer_scan_limit(&stager, now), 3);
    }

    #[test]
    fn request_peer_scan_limit_counts_expired_pending_capacity() {
        let mut window = DownloadWindow::new(
            SyncBudget {
                max_pending_blocks: 2,
                max_pending_bytes: 2 * 256 * 1024,
                max_peer_inflight: 2,
                getdata_batch_limit: 2,
                ..test_budget()
            }
            .with_pending_timeout_override(Duration::ZERO),
        );
        let stager = test_stager(&window);
        let now = Instant::now();
        let peer_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 8333)).into();
        let owner = test_source(peer_addr);
        for (byte, height) in [(1, 1_u32), (2, 2)] {
            window.pending.insert(
                hash(byte),
                super::PendingBlock {
                    owner,
                    requested_at: now,
                    request_order: u64::from(height),
                    height,
                    estimated_bytes: 256 * 1024,
                },
            );
            window.pending_bytes = window.pending_bytes.saturating_add(256 * 1024);
        }
        window.owner_downloading_since.insert(owner, now);

        assert_eq!(window.request_peer_scan_limit(&stager, now), 2);
    }

    #[test]
    fn pending_timeout_waits_for_second_delivery_drain() {
        let mut window = DownloadWindow::new(
            test_budget().with_pending_timeout_override(Duration::from_secs(10)),
        );
        let mut stager = test_stager(&window);
        let requested_at = Instant::now();
        let observed_at = requested_at + Duration::from_secs(10);
        let peer_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 8333)).into();
        let block_hash = hash(0x90);
        let owner = test_source(peer_addr);
        window.pending.insert(
            block_hash,
            super::PendingBlock {
                owner,
                requested_at,
                request_order: 1,
                height: 1,
                estimated_bytes: 80,
            },
        );
        window.owner_downloading_since.insert(owner, requested_at);
        assert_eq!(timeout_owner(&mut window, false, observed_at), None);
        receive_staged(
            &mut window,
            &mut stager,
            block_hash,
            SMALL_BODY,
            observed_at,
        );
        assert_eq!(timeout_owner(&mut window, false, observed_at), None);
        assert!(
            !window.peer_in_staller_cooldown(PeerSource::for_test_endpoint(peer_addr), observed_at)
        );
    }

    #[test]
    fn pending_timeout_apply_busy_clears_suspicion_without_blame() {
        let mut window = DownloadWindow::new(
            test_budget().with_pending_timeout_override(Duration::from_secs(10)),
        );
        let requested_at = Instant::now();
        let observed_at = requested_at + Duration::from_secs(10);
        let peer_addr = staller_addr();
        insert_pending(
            &mut window,
            test_source(peer_addr),
            hash(0x92),
            1,
            requested_at,
        );

        assert_eq!(timeout_owner(&mut window, false, observed_at), None);
        assert!(window.pending_timeout_observation.is_some());
        assert_eq!(timeout_owner(&mut window, true, observed_at), None);
        assert!(window.pending_timeout_observation.is_none());
        assert!(
            !window.peer_in_staller_cooldown(PeerSource::for_test_endpoint(peer_addr), observed_at)
        );
    }

    #[test]
    fn retry_delivery_resolves_original_peer_timeout_without_blame() {
        let mut window = DownloadWindow::new(
            test_budget().with_pending_timeout_override(Duration::from_secs(10)),
        );
        let requested_at = Instant::now();
        let observed_at = requested_at + Duration::from_secs(10);
        let original_peer = std::net::SocketAddr::from(([127, 0, 0, 1], 8333)).into();
        let retry_peer = std::net::SocketAddr::from(([127, 0, 0, 2], 8333)).into();
        let block_hash = hash(0x91);
        let original_owner = test_source(original_peer);
        window.pending.insert(
            block_hash,
            super::PendingBlock {
                owner: original_owner,
                requested_at,
                request_order: 1,
                height: 1,
                estimated_bytes: 80,
            },
        );
        window
            .owner_downloading_since
            .insert(original_owner, requested_at);

        assert_eq!(timeout_owner(&mut window, false, observed_at), None);
        assert!(window.pending_timeout_observation.is_some());

        window.mark_received_from(block_hash, 80, Some(test_source(retry_peer)), observed_at);
        assert_eq!(timeout_owner(&mut window, false, observed_at), None);
        assert!(window.pending_timeout_observation.is_none());
        assert!(
            !window.peer_in_staller_cooldown(
                PeerSource::for_test_endpoint(original_peer),
                observed_at
            )
        );
        assert!(
            !window
                .peer_in_staller_cooldown(PeerSource::for_test_endpoint(retry_peer), observed_at)
        );
    }

    #[test]
    fn batched_non_front_deliveries_do_not_postpone_the_owner_timeout() {
        let mut window = DownloadWindow::new(test_budget());
        let stager = test_stager(&window);
        let now = Instant::now();
        let owner = test_source(bitcoin_rs_p2p::PeerEndpoint::Ip(
            std::net::SocketAddr::from(([127, 0, 0, 1], 8333)),
        ));
        let front = hash(0xe5);
        let first = super::non_empty_request(
            owner,
            vec![
                super::PeerRequestEntry {
                    hash: front,
                    height: 1,
                },
                super::PeerRequestEntry {
                    hash: hash(0xe6),
                    height: 2,
                },
                super::PeerRequestEntry {
                    hash: hash(0xe7),
                    height: 3,
                },
            ],
            4,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        assert!(window.mark_requested(&stager, &first, owner, now));

        let second_at = now + Duration::from_secs(9);
        let second = super::non_empty_request(
            owner,
            vec![super::PeerRequestEntry {
                hash: hash(0xe8),
                height: 4,
            }],
            5,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        assert!(window.mark_requested(&stager, &second, owner, second_at));
        assert_eq!(window.owner_downloading_since.get(&owner), Some(&now));

        for byte in [0xe6, 0xe7] {
            window.mark_received_from(hash(byte), SMALL_BODY, Some(owner), second_at);
            assert_eq!(window.owner_downloading_since.get(&owner), Some(&now));
        }

        let front_removed_at = second_at + Duration::from_millis(1);
        window.mark_received_from(front, SMALL_BODY, Some(owner), front_removed_at);
        assert_eq!(
            window.owner_downloading_since.get(&owner),
            Some(&front_removed_at)
        );
    }

    #[test]
    fn tied_removal_never_rewinds_the_owner_queue_clock() {
        let mut window = DownloadWindow::new(test_budget());
        let stager = test_stager(&window);
        let t0 = Instant::now();
        let owner = test_source(bitcoin_rs_p2p::PeerEndpoint::Ip(
            std::net::SocketAddr::from(([127, 0, 0, 1], 8333)),
        ));
        let batch_a = super::non_empty_request(
            owner,
            vec![
                super::PeerRequestEntry {
                    hash: hash(0xf1),
                    height: 1,
                },
                super::PeerRequestEntry {
                    hash: hash(0xf2),
                    height: 2,
                },
            ],
            3,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        assert!(window.mark_requested(&stager, &batch_a, owner, t0));

        let t5 = t0 + Duration::from_secs(5);
        let batch_b = super::non_empty_request(
            owner,
            vec![
                super::PeerRequestEntry {
                    hash: hash(0xf3),
                    height: 3,
                },
                super::PeerRequestEntry {
                    hash: hash(0xf4),
                    height: 4,
                },
            ],
            5,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        assert!(window.mark_requested(&stager, &batch_b, owner, t5));

        window.mark_received_from(hash(0xf1), SMALL_BODY, Some(owner), t5);
        assert_eq!(window.owner_downloading_since.get(&owner), Some(&t0));
        let t9 = t5 + Duration::from_secs(4);
        window.mark_received_from(hash(0xf2), SMALL_BODY, Some(owner), t9);
        assert_eq!(window.owner_downloading_since.get(&owner), Some(&t9));

        window.mark_received_from(hash(0xf3), SMALL_BODY, Some(owner), t9);
        assert_eq!(window.owner_downloading_since.get(&owner), Some(&t9));
    }

    #[test]
    fn requeue_of_the_observed_block_clears_the_suspicion_without_blame() {
        let mut window = DownloadWindow::new(
            test_budget().with_pending_timeout_override(Duration::from_secs(10)),
        );
        let requested_at = Instant::now();
        let observed_at = requested_at + Duration::from_secs(10);
        let peer_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 8333)).into();
        let block_hash = hash(0x93);
        let owner = insert_pending(
            &mut window,
            test_source(peer_addr),
            block_hash,
            1,
            requested_at,
        );

        assert_eq!(timeout_owner(&mut window, false, observed_at), None);
        assert!(window.pending_timeout_observation.is_some());

        window.requeue_for_retry(&block_hash, Some(1), observed_at);
        assert_eq!(window.pending_owner(&block_hash), None);
        assert_eq!(window.owner_queue_start_for_test(owner), None);

        assert_eq!(timeout_owner(&mut window, false, observed_at), None);
        assert!(window.pending_timeout_observation.is_none());
        assert!(
            !window.peer_in_staller_cooldown(PeerSource::for_test_endpoint(peer_addr), observed_at)
        );
    }

    #[test]
    fn default_pending_byte_budget_keeps_full_request_window_for_large_blocks() {
        let mut window = DownloadWindow::new(SyncBudget {
            max_retained_bytes: usize::MAX,
            ..super::default_sync_budget(Network::Regtest)
        });
        let stager = test_stager(&window);
        window.ewma_block_bytes = 2 * 1024 * 1024;
        window.pending_bytes = window
            .budget
            .max_pending_blocks
            .saturating_sub(1)
            .saturating_mul(window.ewma_block_bytes);

        assert!(window.has_request_capacity(&stager));
    }

    fn retained_budget_window() -> DownloadWindow {
        let mut window = DownloadWindow::new(SyncBudget {
            max_retained_bytes: 64 * 1024 * 1024,
            ..test_budget()
        });
        window.ewma_block_bytes = 64 * 1024;
        window
    }

    // BUD-07
    #[test]
    fn requests_stop_while_the_staged_image_ledger_holds_the_retained_budget() {
        let mut window = retained_budget_window();
        let mut stager = test_stager(&window);
        stage_body(&mut stager, hash(0x02), 64 * 1024, None, Instant::now());
        assert!(window.has_request_capacity(&stager));

        window.observe_staged_image_charge(window.budget.max_retained_bytes);
        assert!(!window.has_request_capacity(&stager));

        window.observe_staged_image_charge(window.budget.max_retained_bytes / 2);
        assert!(window.has_request_capacity(&stager));
    }

    // BUD-07
    #[test]
    fn a_full_staged_image_ledger_leaves_the_frontier_requestable() {
        let mut window = retained_budget_window();
        let stager = test_stager(&window);
        window.observe_staged_image_charge(window.budget.max_retained_bytes);

        assert!(window.has_request_capacity(&stager));
    }

    fn fanout_window(now: Instant) -> DownloadWindow {
        let mut window = DownloadWindow::new(super::default_sync_budget(Network::Regtest));
        window.set_fanout_eligible_peers(8, now);
        assert!(window.fanout_active());
        window.ewma_block_bytes = 256 * 1024;
        window
    }

    fn deliver_every(
        window: &mut DownloadWindow,
        source: PeerSource,
        bytes: usize,
        interval: Duration,
        count: u32,
        start: Instant,
    ) -> Instant {
        let mut at = start;
        for _ in 0..count {
            let requested_at = at;
            at += interval;
            window.record_peer_rate(source, bytes, requested_at, at);
        }
        at
    }

    #[test]
    fn peer_rate_follows_the_bytes_a_peer_delivers_while_busy() {
        let start = Instant::now();
        let mut window = fanout_window(start);
        let fast = test_source(peer_addr(1));
        let slow = test_source(peer_addr(2));

        deliver_every(
            &mut window,
            fast,
            1024 * 1024,
            Duration::from_millis(125),
            400,
            start,
        );
        deliver_every(
            &mut window,
            slow,
            64 * 1024,
            Duration::from_millis(500),
            100,
            start,
        );

        let fast_rate = window.peer_rate(fast);
        let slow_rate = window.peer_rate(slow);
        assert!(
            (7 * 1024 * 1024..=9 * 1024 * 1024).contains(&fast_rate),
            "fast peer rate {fast_rate}"
        );
        assert!(
            (96 * 1024..=160 * 1024).contains(&slow_rate),
            "slow peer rate {slow_rate}"
        );
    }

    #[test]
    fn a_peer_idle_between_requests_is_not_charged_for_the_idle_time() {
        let start = Instant::now();
        let mut window = fanout_window(start);
        let peer = test_source(peer_addr(1));
        let mut at = start;
        for _ in 0..200 {
            let requested_at = at + Duration::from_secs(5);
            at = requested_at + Duration::from_millis(250);
            window.record_peer_rate(peer, 1024 * 1024, requested_at, at);
        }

        let rate = window.peer_rate(peer);
        assert!(
            (3 * 1024 * 1024..=5 * 1024 * 1024).contains(&rate),
            "rate {rate}"
        );
    }

    #[test]
    fn fanout_peer_byte_budget_holds_one_queue_target_of_the_peer_rate() {
        let start = Instant::now();
        let mut window = fanout_window(start);
        let fast = test_source(peer_addr(1));
        let slow = test_source(peer_addr(2));
        let unknown = test_source(peer_addr(3));
        deliver_every(
            &mut window,
            fast,
            1024 * 1024,
            Duration::from_millis(125),
            400,
            start,
        );
        deliver_every(
            &mut window,
            slow,
            16 * 1024,
            Duration::from_millis(500),
            100,
            start,
        );

        assert_eq!(
            window.peer_byte_budget(fast),
            super::bytes_in(window.peer_rate(fast), super::PEER_QUEUE_TARGET)
        );
        assert_eq!(window.peer_byte_budget(slow), window.ewma_block_bytes);
        let median = window.peer_rate(fast).max(window.peer_rate(slow));
        assert_eq!(window.peer_rate(unknown), median);
        assert_eq!(
            window.peer_byte_budget(unknown),
            super::bytes_in(median, super::PEER_QUEUE_TARGET)
        );

        let fresh = fanout_window(start);
        assert_eq!(fresh.peer_byte_budget(unknown), usize::MAX);

        let mut single = DownloadWindow::new(super::default_sync_budget(Network::Regtest));
        single.peer_rates = window.peer_rates.clone();
        assert!(!single.fanout_active());
        assert_eq!(single.peer_byte_budget(slow), usize::MAX);
    }

    // SYNC-06
    #[test]
    fn a_slow_peer_gets_a_shorter_request_than_a_fast_peer() {
        let start = Instant::now();
        let mut window = fanout_window(start);
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let tip = tip_at(&tree, 64);
        let fast = test_source(peer_addr(1));
        let slow = test_source(peer_addr(2));
        let now = deliver_every(
            &mut window,
            fast,
            1024 * 1024,
            Duration::from_millis(250),
            200,
            start,
        );
        deliver_every(
            &mut window,
            slow,
            128 * 1024,
            Duration::from_millis(500),
            100,
            start,
        );
        let never_refused = |_: Hash256| false;
        let mut request_len = |peer: PeerSource| {
            let mut refusals = super::RefusalFilter::new(&never_refused);
            let request = window
                .next_peer_request(&mut stager, peer, &tip, 1, 64, 0, &tree, now, &mut refusals)
                .unwrap_or_else(|| panic!("peer must get a request"));
            let len = request.entries().count();
            window.mark_requested(&stager, &request, peer, now);
            len
        };

        let slow_len = request_len(slow);
        let fast_len = request_len(fast);
        assert_eq!(slow_len, 1);
        assert!(fast_len >= 8 * slow_len, "fast {fast_len}, slow {slow_len}");
    }

    #[test]
    fn fanout_ranks_peers_by_the_time_their_queues_take_to_drain() {
        let start = Instant::now();
        let mut window = fanout_window(start);
        let fast = test_source(peer_addr(1));
        let slow = test_source(peer_addr(2));
        let now = deliver_every(
            &mut window,
            fast,
            1024 * 1024,
            Duration::from_millis(250),
            200,
            start,
        );
        deliver_every(
            &mut window,
            slow,
            128 * 1024,
            Duration::from_millis(500),
            100,
            start,
        );
        for (byte, owner) in [(0x01, fast), (0x02, fast), (0x03, fast), (0x04, slow)] {
            window.pending.insert(
                hash(byte),
                super::PendingBlock {
                    owner,
                    requested_at: now,
                    request_order: u64::from(byte),
                    height: u32::from(byte),
                    estimated_bytes: 256 * 1024,
                },
            );
        }

        assert!(window.peer_priority_key(fast, now) < window.peer_priority_key(slow, now));
    }

    #[test]
    fn releasing_a_dead_owner_drops_its_queue_start() {
        let mut window = DownloadWindow::new(
            test_budget().with_pending_timeout_override(Duration::from_secs(10)),
        );
        let now = Instant::now();
        let stale_owner = test_source(bitcoin_rs_p2p::PeerEndpoint::Ip(
            std::net::SocketAddr::from(([127, 0, 0, 1], 8333)),
        ));
        let live_owner = test_source(bitcoin_rs_p2p::PeerEndpoint::Ip(
            std::net::SocketAddr::from(([127, 0, 0, 2], 8333)),
        ));
        let stale_requested_at = now
            .checked_sub(Duration::from_secs(9))
            .unwrap_or_else(|| panic!("test instant underflow"));
        let estimated_bytes = 256 * 1024;
        for (owner, requested_at, height, byte) in [
            (stale_owner, stale_requested_at, 1_u32, 0x81),
            (live_owner, now, 2_u32, 0x82),
        ] {
            window.pending.insert(
                hash(byte),
                super::PendingBlock {
                    owner,
                    requested_at,
                    request_order: u64::from(height),
                    height,
                    estimated_bytes,
                },
            );
            window.pending_bytes = window.pending_bytes.saturating_add(estimated_bytes);
            window.owner_downloading_since.insert(owner, requested_at);
        }

        window.retain_owned_by(|p| p.endpoint == live_owner.endpoint);

        assert_eq!(window.pending_len(), 1);
        assert_eq!(window.pending_bytes(), estimated_bytes);
        assert_eq!(window.next_request_height, 1);
        assert_eq!(window.active_downloading_peers(), 1);
        assert_eq!(window.owner_downloading_since.get(&live_owner), Some(&now));
        assert!(!window.owner_download_expired(
            live_owner,
            window.active_downloading_peers(),
            now + Duration::from_secs(9)
        ));
    }

    #[test]
    fn receiving_the_oldest_pending_resets_the_owner_queue_start() {
        let mut window = DownloadWindow::new(
            test_budget().with_pending_timeout_override(Duration::from_secs(10)),
        );
        let mut stager = test_stager(&window);
        let now = Instant::now();
        let owner = test_source(bitcoin_rs_p2p::PeerEndpoint::Ip(
            std::net::SocketAddr::from(([127, 0, 0, 1], 8333)),
        ));
        let earliest = hash(0x91);
        let later = hash(0x92);
        let earliest_requested_at = now
            .checked_sub(Duration::from_secs(5))
            .unwrap_or_else(|| panic!("test instant underflow"));
        let estimated_bytes = 256 * 1024;
        for (hash, requested_at, height) in [
            (earliest, earliest_requested_at, 1_u32),
            (later, now, 2_u32),
        ] {
            window.pending.insert(
                hash,
                super::PendingBlock {
                    owner,
                    requested_at,
                    request_order: u64::from(height),
                    height,
                    estimated_bytes,
                },
            );
            window.pending_bytes = window.pending_bytes.saturating_add(estimated_bytes);
        }
        window
            .owner_downloading_since
            .insert(owner, earliest_requested_at);

        let unsolicited = receive_staged(&mut window, &mut stager, earliest, SMALL_BODY, now);

        assert!(!unsolicited);
        assert_eq!(window.pending_len(), 1);
        assert!(window.contains_pending(&later));
        assert_eq!(window.owner_downloading_since.get(&owner), Some(&now));
        assert_eq!(
            timeout_owner(&mut window, false, now + Duration::from_secs(9)),
            None
        );
        assert!(window.pending_timeout_observation.is_none());
        assert_eq!(
            timeout_owner(&mut window, false, now + Duration::from_secs(10)),
            None
        );
        assert!(window.pending_timeout_observation.is_some());
    }

    #[test]
    fn slow_peer_timeout_uses_spacing_and_other_downloaders() {
        let spacing = Duration::from_secs(10);
        let requested_at = Instant::now();

        let mut window = DownloadWindow::new(SyncBudget {
            block_spacing: spacing,
            pending_timeout_override: None,
            ..test_budget()
        });
        let solo = test_source(bitcoin_rs_p2p::PeerEndpoint::Ip(
            std::net::SocketAddr::from(([127, 0, 0, 1], 8333)),
        ));
        insert_pending(&mut window, solo, hash(0xb1), 1, requested_at);
        assert_eq!(
            timeout_owner(
                &mut window,
                false,
                requested_at + spacing.saturating_sub(Duration::from_millis(1)),
            ),
            None
        );
        assert!(window.pending_timeout_observation.is_none());
        assert_eq!(
            timeout_owner(&mut window, false, requested_at + spacing),
            None
        );
        assert!(window.pending_timeout_observation.is_some());
        assert_eq!(
            timeout_owner(&mut window, false, requested_at + spacing),
            solo.endpoint
        );

        let mut window = DownloadWindow::new(SyncBudget {
            block_spacing: spacing,
            pending_timeout_override: None,
            ..test_budget()
        });
        let owners: Vec<PeerSource> = (1..=3_u8)
            .map(|byte| {
                let owner = test_source(bitcoin_rs_p2p::PeerEndpoint::Ip(
                    std::net::SocketAddr::from(([127, 0, 0, 20 + byte], 8333)),
                ));
                insert_pending(
                    &mut window,
                    owner,
                    hash(0xc0 + byte),
                    u32::from(byte),
                    requested_at,
                );
                owner
            })
            .collect();
        assert_eq!(window.active_downloading_peers(), 3);
        assert_eq!(
            timeout_owner(&mut window, false, requested_at + spacing),
            None
        );
        assert!(
            window.pending_timeout_observation.is_none(),
            "one spacing must not convict while three owners share the queue"
        );
        assert_eq!(
            timeout_owner(&mut window, false, requested_at + 2 * spacing),
            None
        );
        assert!(window.pending_timeout_observation.is_some());
        assert_eq!(
            timeout_owner(&mut window, false, requested_at + 2 * spacing),
            owners[0].endpoint,
            "the second observation convicts the pinned owner"
        );
    }

    #[test]
    fn pending_timeout_override_wins_over_spacing_policy() {
        let mut window = DownloadWindow::new(
            SyncBudget {
                block_spacing: Duration::from_mins(10),
                ..test_budget()
            }
            .with_pending_timeout_override(Duration::from_secs(5)),
        );
        let requested_at = Instant::now();
        let owner = test_source(bitcoin_rs_p2p::PeerEndpoint::Ip(
            std::net::SocketAddr::from(([127, 0, 0, 1], 8333)),
        ));
        insert_pending(&mut window, owner, hash(0xd1), 1, requested_at);
        assert_eq!(
            timeout_owner(&mut window, false, requested_at + Duration::from_secs(5)),
            None
        );
        assert!(window.pending_timeout_observation.is_some());
    }

    #[test]
    fn retire_applied_leaves_pending_accounting_untouched() {
        let mut window = DownloadWindow::new(test_budget());
        let mut stager = test_stager(&window);
        let now = Instant::now();
        let peer_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 8333)).into();
        let applied = hash(0xa1);
        let pending = hash(0xa2);
        let pending_bytes = 256 * 1024;
        let received_bytes = SMALL_BODY;
        window.pending.insert(
            pending,
            super::PendingBlock {
                owner: test_source(peer_addr),
                requested_at: now,
                request_order: 2,
                height: 2,
                estimated_bytes: pending_bytes,
            },
        );
        window.pending_bytes = pending_bytes;
        stage_body(&mut stager, applied, received_bytes, None, now);

        apply_staged(&mut stager, &applied);

        assert_eq!(stager.received_len(), 0);
        assert_eq!(stager.received_bytes(), 0);
        assert_eq!(window.pending_len(), 1);
        assert!(window.contains_pending(&pending));
        assert_eq!(window.pending_bytes, pending_bytes);
    }

    #[test]
    fn staged_byte_exhaustion_stops_new_requests_until_applied() {
        let mut window = DownloadWindow::new(SyncBudget {
            max_received_bytes: SMALL_BODY,
            ..test_budget()
        });
        let mut stager = test_stager(&window);
        let staged = hash(0xb1);
        assert!(window.has_request_capacity(&stager));
        assert_ne!(window.request_peer_scan_limit(&stager, Instant::now()), 0);

        receive_staged(&mut window, &mut stager, staged, SMALL_BODY, Instant::now());

        assert!(!window.has_request_capacity(&stager));
        assert_eq!(window.request_peer_scan_limit(&stager, Instant::now()), 0);

        apply_staged(&mut stager, &staged);

        assert!(window.has_request_capacity(&stager));
        assert_ne!(window.request_peer_scan_limit(&stager, Instant::now()), 0);
    }

    #[test]
    fn fanout_threshold_switches_effective_peer_cap() {
        let mut window = DownloadWindow::new(SyncBudget {
            max_pending_blocks: 128,
            max_peer_inflight: 128,
            fanout_peer_inflight: 16,
            min_peers_for_fanout: 8,
            getdata_batch_limit: 128,
            ..test_budget()
        });
        let stager = test_stager(&window);
        let now = Instant::now();

        window.set_fanout_eligible_peers(7, now);
        assert!(!window.fanout_active());
        assert_eq!(window.request_peer_scan_limit(&stager, now), 1);

        window.set_fanout_eligible_peers(8, now);
        assert!(window.fanout_active());
        assert_eq!(window.request_peer_scan_limit(&stager, now), 8);
    }

    #[test]
    fn fast_sync_budget_stripes_window_across_fast_outbound_target() {
        let mut window = DownloadWindow::new(fast_sync_budget(Network::Regtest));
        let stager = test_stager(&window);
        let now = Instant::now();

        window.set_fanout_eligible_peers(1, now);
        assert!(!window.fanout_active());
        assert_eq!(window.request_peer_scan_limit(&stager, now), 1);

        window.set_fanout_eligible_peers(MIN_PEERS_FOR_FANOUT, now);
        assert!(window.fanout_active());
        assert_eq!(window.effective_peer_inflight(), PENDING_BUDGET / 2);

        window.set_fanout_eligible_peers(FAST_OUTBOUND_PEER_TARGET, now);
        assert_eq!(
            window.effective_peer_inflight(),
            FAST_BLOCKS_IN_TRANSIT_PER_PEER
        );
        assert_eq!(
            window.request_peer_scan_limit(&stager, now),
            FAST_OUTBOUND_PEER_TARGET
        );

        window.set_fanout_eligible_peers(1, now);
        assert!(!window.fanout_active());
        assert_eq!(window.effective_peer_inflight(), PENDING_BUDGET);
    }

    #[test]
    fn a_deeper_stager_still_stops_at_the_wire_and_retained_byte_limits() {
        let slot = 2 * 1024 * 1024;
        let now = Instant::now();
        let owner = test_source(healthy_addr());
        let fast = fast_sync_budget(Network::Regtest);
        let default = super::default_sync_budget(Network::Regtest);
        for (budget, extra, fits) in [(fast, 0, true), (fast, 1, false), (default, 0, false)] {
            let mut window = DownloadWindow::new(budget);
            let mut stager = test_stager(&window);
            window.ewma_block_bytes = slot;
            stage_body(&mut stager, hash(255), slot + extra, None, now);
            for height in 1..=254_u8 {
                assert!(window.mark_owned_fetch(
                    &mut stager,
                    owner,
                    hash(height),
                    u32::from(height),
                    now,
                ));
            }

            assert_eq!(window.has_request_capacity(&stager), fits);
            assert_eq!(window.request_peer_scan_limit(&stager, now) > 0, fits);
            assert_eq!(window.pending_owner(&hash(1)), Some(owner));
        }
    }

    // P2P-05, SYNC-03
    #[test]
    fn a_sub_estimate_reservation_is_exclusive_to_the_canonical_frontier() {
        let tree = test_tree();
        let tip = tip_at(&tree, 2);
        let owner = test_source(healthy_addr());
        let now = Instant::now();
        let tail = tree
            .node(tip.tip_id)
            .unwrap_or_else(|error| panic!("test tip: {error}"));
        let front = tree
            .node_by_hash(hash(1))
            .unwrap_or_else(|| panic!("test frontier"));
        let budget = SyncBudget {
            max_retained_bytes: 128 * 1024,
            ..test_budget()
        };
        let mut window = DownloadWindow::new(budget);
        let mut stager = test_stager(&window);
        assert!(!window.mark_owned_fetch(&mut stager, owner, tail.hash, tail.height, now));
        assert_eq!(
            window.enqueue_on_demand(&stager, owner, tail, front.hash, || Ok(())),
            Err(super::BlockFetchError::Busy)
        );
        for (floor, refused) in [(2, false), (1, true)] {
            assert!(
                window
                    .next_peer_request(
                        &mut stager,
                        owner,
                        &tip,
                        1,
                        tip.height,
                        floor,
                        &tree,
                        now,
                        &mut super::RefusalFilter::new(&|hash| refused && hash == front.hash),
                    )
                    .is_none()
            );
        }
        assert_eq!(
            window.enqueue_on_demand(&stager, owner, front, front.hash, || Ok(())),
            Ok(())
        );
        assert_eq!(window.pending_owner(&front.hash), Some(owner));
        assert_eq!(window.pending_bytes(), budget.max_retained_bytes);
        assert!(!window.has_request_capacity(&stager));

        for disabled in [
            SyncBudget {
                max_retained_bytes: 0,
                ..budget
            },
            SyncBudget {
                max_received_bytes: 0,
                ..budget
            },
            SyncBudget {
                max_pending_bytes: 0,
                ..budget
            },
            SyncBudget {
                max_received_blocks: 0,
                ..budget
            },
            SyncBudget {
                max_pending_blocks: 0,
                ..budget
            },
        ] {
            let mut window = DownloadWindow::new(disabled);
            let stager = test_stager(&window);
            assert!(!window.has_request_capacity(&stager));
            assert_eq!(window.request_peer_scan_limit(&stager, now), 0);
            assert_eq!(
                window.enqueue_on_demand(&stager, owner, front, front.hash, || Ok(())),
                Err(super::BlockFetchError::Busy)
            );
        }
    }

    // SYNC-03, SYNC-04
    #[test]
    fn expired_requests_release_staged_wire_and_retained_headroom_for_peer_selection() {
        let slot = 256 * 1024;
        let now = Instant::now();
        let timeout = Duration::from_secs(10);
        let owner = test_source(staller_addr());
        let payload = BlockImage::from_local(padded_regtest_block(SMALL_BODY));
        let retained = SMALL_BODY + payload.retained_heap_bytes();
        for (wire_limit, retained_limit) in [
            (SMALL_BODY + slot, usize::MAX),
            (usize::MAX, retained + slot),
        ] {
            let budget = SyncBudget {
                max_received_bytes: wire_limit,
                max_retained_bytes: retained_limit,
                ..test_budget()
            }
            .with_pending_timeout_override(timeout);
            let mut window = DownloadWindow::new(budget);
            let mut stager = test_stager(&window);
            stage_body(&mut stager, hash(2), SMALL_BODY, None, now);
            assert!(window.mark_owned_fetch(&mut stager, owner, hash(1), 1, now));
            assert!(!window.has_request_capacity(&stager));
            assert_eq!(window.request_peer_scan_limit(&stager, now), 0);
            assert_ne!(window.request_peer_scan_limit(&stager, now + timeout), 0);
            assert_eq!(window.pending_owner(&hash(1)), Some(owner));
            assert!(stager.contains(&hash(2)));
        }
    }

    // SYNC-03
    #[test]
    fn request_batches_budget_each_body_with_its_decoded_heap() {
        let mut block = padded_regtest_block_with_script(0);
        let output = block.txs[0].outputs[0].clone();
        block.txs[0].outputs.resize(256, output);
        let image = BlockImage::from_local(block);
        let wire = image.bytes().len();
        let retained = wire + image.retained_heap_bytes();
        let tree = test_tree();
        let tip = tip_at(&tree, 8);
        let owner = test_source(healthy_addr());
        let now = Instant::now();
        for (limit, first_batch) in [(3 * retained - 1, 1), (3 * retained, 2)] {
            let mut window = DownloadWindow::new(SyncBudget {
                max_retained_bytes: limit,
                ..test_budget()
            });
            window.ewma_block_bytes = wire;
            let mut stager = test_stager(&window);
            assert!(matches!(
                stager.insert(hash(1), None, image.clone(), None, now),
                crate::p2p::block_stager::StagedBlock::Memory { .. }
            ));
            if first_batch == 1 {
                let target = tree
                    .node(tip.tip_id)
                    .unwrap_or_else(|error| panic!("test tip: {error}"));
                assert_eq!(
                    window.enqueue_on_demand(&stager, owner, target, hash(2), || Ok(())),
                    Err(super::BlockFetchError::Busy)
                );
            }
            let request = window
                .next_peer_request(
                    &mut stager,
                    owner,
                    &tip,
                    2,
                    tip.height,
                    0,
                    &tree,
                    now,
                    &mut super::RefusalFilter::new(&|_| false),
                )
                .unwrap_or_else(|| panic!("at least one more body fits"));
            assert_eq!(request.len(), first_batch);
            window.mark_requested(&stager, &request, owner, now);
            assert!(!window.has_request_capacity(&stager));
            assert!(stager.retire_applied(&hash(1)));
            assert!(window.mark_owned_fetch(&mut stager, owner, hash(8), 8, now));
            assert!(!window.has_request_capacity(&stager));
        }
    }

    #[test]
    fn request_sizing_clamped_to_staged_byte_headroom() {
        let slot = 256 * 1024;
        let mut window = DownloadWindow::new(SyncBudget {
            max_received_bytes: 4 * slot,
            ..test_budget()
        });
        let mut stager = test_stager(&window);
        for byte in [0xc1, 0xc2, 0xc3] {
            receive_staged(&mut window, &mut stager, hash(byte), slot, Instant::now());
        }

        assert!(window.has_request_capacity(&stager));
        assert_eq!(window.request_peer_scan_limit(&stager, Instant::now()), 1);

        receive_staged(&mut window, &mut stager, hash(0xc4), slot, Instant::now());
        assert!(!window.has_request_capacity(&stager));
        assert_eq!(window.request_peer_scan_limit(&stager, Instant::now()), 0);
    }

    #[test]
    fn request_sizing_clamped_to_staged_count_headroom() {
        let mut window = DownloadWindow::new(SyncBudget {
            max_received_blocks: 4,
            ..test_budget()
        });
        let mut stager = test_stager(&window);
        for byte in [0xd1, 0xd2, 0xd3] {
            receive_staged(
                &mut window,
                &mut stager,
                hash(byte),
                SMALL_BODY,
                Instant::now(),
            );
        }

        assert!(window.has_request_capacity(&stager));
        assert_eq!(window.request_peer_scan_limit(&stager, Instant::now()), 1);

        receive_staged(
            &mut window,
            &mut stager,
            hash(0xd4),
            SMALL_BODY,
            Instant::now(),
        );
        assert!(!window.has_request_capacity(&stager));
        assert_eq!(window.request_peer_scan_limit(&stager, Instant::now()), 0);
    }

    #[test]
    fn expired_pendings_reopen_scan_limit_through_count_headroom() {
        let mut window = DownloadWindow::new(
            SyncBudget {
                max_pending_blocks: 4,
                max_received_blocks: 4,
                max_peer_inflight: 4,
                getdata_batch_limit: 4,
                ..test_budget()
            }
            .with_pending_timeout_override(Duration::from_secs(10)),
        );
        let mut stager = test_stager(&window);
        let now = Instant::now();
        let peer_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 8333)).into();
        let owner = test_source(peer_addr);
        for (byte, height) in [(0xe1, 1_u32), (0xe2, 2)] {
            window.pending.insert(
                hash(byte),
                super::PendingBlock {
                    owner,
                    requested_at: now,
                    request_order: u64::from(height),
                    height,
                    estimated_bytes: 256 * 1024,
                },
            );
            window.pending_bytes = window.pending_bytes.saturating_add(256 * 1024);
        }
        window.owner_downloading_since.insert(owner, now);
        for byte in [0xe3, 0xe4] {
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, now);
        }

        assert_eq!(window.request_peer_scan_limit(&stager, now), 0);

        let after_timeout = now + Duration::from_secs(10);
        assert_ne!(window.request_peer_scan_limit(&stager, after_timeout), 0);
    }

    #[test]
    fn fanout_engagement_has_one_peer_hysteresis() {
        let mut window = DownloadWindow::new(SyncBudget {
            min_peers_for_fanout: 8,
            ..test_budget()
        });
        let now = Instant::now();

        assert!(!window.fanout_active());
        window.set_fanout_eligible_peers(7, now);
        assert!(!window.fanout_active());
        window.set_fanout_eligible_peers(8, now);
        assert!(window.fanout_active());

        window.set_fanout_eligible_peers(7, now);
        assert!(window.fanout_active());
        window.set_fanout_eligible_peers(8, now);
        assert!(window.fanout_active());

        window.set_fanout_eligible_peers(6, now);
        assert!(!window.fanout_active());
        window.set_fanout_eligible_peers(7, now);
        assert!(!window.fanout_active());
        window.set_fanout_eligible_peers(8, now);
        assert!(window.fanout_active());
    }

    fn stall_budget() -> SyncBudget {
        SyncBudget {
            max_pending_blocks: 4,
            max_received_blocks: 4,
            max_peer_inflight: 4,
            getdata_batch_limit: 4,
            stall_timeout_initial: Duration::from_secs(2),
            stall_timeout_max: Duration::from_secs(8),
            staller_cooldown: Duration::from_secs(30),
            ..test_budget()
        }
    }

    fn insert_pending(
        window: &mut DownloadWindow,
        owner: PeerSource,
        block_hash: Hash256,
        height: u32,
        now: Instant,
    ) -> PeerSource {
        window.pending.insert(
            block_hash,
            super::PendingBlock {
                owner,
                requested_at: now,
                request_order: u64::from(height),
                height,
                estimated_bytes: 80,
            },
        );
        window.pending_bytes = window.pending_bytes.saturating_add(80);
        window.owner_downloading_since.entry(owner).or_insert(now);
        owner
    }

    fn seed_front_cadence(
        window: &mut DownloadWindow,
        peer: bitcoin_rs_p2p::PeerEndpoint,
        t0: Instant,
        gap: Duration,
    ) -> Instant {
        let mut stager = test_stager(window);
        insert_pending(window, test_source(peer), hash(0x01), 1, t0);
        receive_staged(window, &mut stager, hash(0x01), SMALL_BODY, t0);
        apply_staged(&mut stager, &hash(0x01));
        let t1 = t0 + gap;
        insert_pending(window, test_source(peer), hash(0x02), 2, t1);
        receive_staged(window, &mut stager, hash(0x02), SMALL_BODY, t1);
        apply_staged(&mut stager, &hash(0x02));
        t1
    }

    fn window_blocked_on_staller(
        staller: bitcoin_rs_p2p::PeerEndpoint,
        healthy: bitcoin_rs_p2p::PeerEndpoint,
        t0: Instant,
    ) -> (DownloadWindow, BlockStager, Instant) {
        let mut window = DownloadWindow::new(stall_budget());
        let t1 = seed_front_cadence(&mut window, healthy, t0, Duration::from_millis(100));
        assert_eq!(window.front_interval_ewma_ms(), Some(100));
        let mut stager = test_stager(&window);
        insert_pending(&mut window, test_source(staller), hash(0x03), 3, t1);
        for (byte, height) in [(0x04_u8, 4_u32), (0x05, 5), (0x06, 6)] {
            insert_pending(&mut window, test_source(healthy), hash(byte), height, t1);
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, t1);
        }
        (window, stager, t1)
    }

    fn staller_addr() -> bitcoin_rs_p2p::PeerEndpoint {
        bitcoin_rs_p2p::PeerEndpoint::Ip(std::net::SocketAddr::from(([127, 0, 0, 1], 8333)))
    }

    fn healthy_addr() -> bitcoin_rs_p2p::PeerEndpoint {
        bitcoin_rs_p2p::PeerEndpoint::Ip(std::net::SocketAddr::from(([127, 0, 0, 2], 8333)))
    }

    #[test]
    fn stall_clock_idle_without_staged_successors() {
        let now = Instant::now();
        let mut window = DownloadWindow::new(stall_budget());
        let stager = test_stager(&window);
        let tree = test_tree();
        insert_pending(&mut window, test_source(staller_addr()), hash(0x01), 1, now);

        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 1, false, now),
            None
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                1,
                false,
                now + Duration::from_mins(1)
            ),
            None
        );
        assert!(window.stalling_peer().is_none());
    }

    #[test]
    fn stall_clock_idle_when_frontier_block_is_not_in_flight() {
        let now = Instant::now();
        let mut window = DownloadWindow::new(stall_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        insert_pending(&mut window, test_source(staller_addr()), hash(0x02), 2, now);
        for (byte, height) in [(0x03_u8, 3_u32), (0x04, 4), (0x05, 5)] {
            insert_pending(
                &mut window,
                test_source(healthy_addr()),
                hash(byte),
                height,
                now,
            );
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, now);
        }

        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 1, false, now),
            None
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                1,
                false,
                now + Duration::from_mins(1)
            ),
            None
        );
        assert!(window.stalling_peer().is_none());
    }

    // SYNC-02, SYNC-04
    #[test]
    fn stall_clock_recovers_below_count_threshold_when_retained_bytes_fill_the_window() {
        let now = Instant::now();
        let mut window = DownloadWindow::new(SyncBudget {
            max_received_blocks: 256,
            max_retained_bytes: 3 * 1024 * 1024,
            ..stall_budget()
        });
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let staller = staller_addr();
        insert_pending(&mut window, test_source(staller), hash(1), 1, now);
        stage_body(&mut stager, hash(2), 2 * 1024 * 1024, None, now);
        assert_eq!(stager.received_len(), 1);

        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 1, false, now),
            None
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                1,
                false,
                now + Duration::from_secs(2)
            ),
            Some(staller)
        );
    }

    // SYNC-04
    #[test]
    fn owner_timeout_is_bounded_with_thirty_two_downloading_peers() {
        let window = DownloadWindow::new(fast_sync_budget(Network::Mainnet));
        assert_eq!(window.effective_owner_timeout(1), Duration::from_mins(10));
        assert_eq!(window.effective_owner_timeout(2), Duration::from_mins(15));
        assert_eq!(window.effective_owner_timeout(32), Duration::from_mins(20));
    }

    #[test]
    fn cold_stall_clock_idle_below_staged_backlog_fraction() {
        let now = Instant::now();
        let mut window = DownloadWindow::new(stall_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        insert_pending(&mut window, test_source(staller_addr()), hash(0x01), 1, now);
        insert_pending(&mut window, test_source(healthy_addr()), hash(0x02), 2, now);
        receive_staged(&mut window, &mut stager, hash(0x02), SMALL_BODY, now);
        assert!(window.has_request_capacity(&stager));

        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 1, false, now),
            None
        );
        assert!(window.stalling_peer().is_none());

        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                1,
                false,
                now + Duration::from_mins(1)
            ),
            None
        );
        assert!(window.stalling_peer().is_none());
    }

    #[test]
    fn warm_stall_arms_with_request_capacity_open() {
        let mut window = DownloadWindow::new(stall_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let now = seed_front_cadence(
            &mut window,
            healthy_addr(),
            Instant::now(),
            Duration::from_millis(100),
        );
        insert_pending(&mut window, test_source(staller_addr()), hash(0x03), 3, now);
        for (byte, height) in [(0x04_u8, 4_u32), (0x05, 5)] {
            insert_pending(
                &mut window,
                test_source(healthy_addr()),
                hash(byte),
                height,
                now,
            );
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, now);
        }
        assert!(
            window.has_request_capacity(&stager),
            "the construction must keep request capacity open: arming no longer reads it"
        );

        assert_eq!(stall_owner(&mut window, &stager, &tree, 3, true, now), None);
        assert!(window.stalling_peer().is_none());

        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, now),
            None
        );
        assert_eq!(window.stalling_peer(), Some((Some(staller_addr()), now)));
        assert!(window.has_request_capacity(&stager));
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                now + Duration::from_secs(2)
            ),
            Some(staller_addr())
        );
    }

    #[test]
    fn cold_arming_threshold_tracks_the_staging_limit() {
        for (depth, staged_limit) in [(128_usize, 128), (256, 256), (256, 1024)] {
            let mut window = DownloadWindow::new(SyncBudget {
                max_pending_blocks: depth,
                max_received_blocks: staged_limit,
                max_peer_inflight: depth,
                getdata_batch_limit: depth,
                ..stall_budget()
            });
            let mut stager = test_stager(&window);
            let tree = test_tree();
            let now = Instant::now();
            insert_pending(&mut window, test_source(staller_addr()), hash(0x03), 3, now);
            let half = depth / 2;
            for offset in 0..half - 1 {
                let byte = u8::try_from(4 + offset).unwrap_or_else(|_| panic!("height fits u8"));
                insert_pending(
                    &mut window,
                    test_source(healthy_addr()),
                    hash(byte),
                    u32::from(byte),
                    now,
                );
                receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, now);
            }
            assert!(window.has_request_capacity(&stager));
            assert_eq!(
                stall_owner(&mut window, &stager, &tree, 3, false, now),
                None
            );
            assert!(
                window.stalling_peer().is_none(),
                "one below half the window must not arm (depth {depth})"
            );

            let byte = u8::try_from(4 + half - 1).unwrap_or_else(|_| panic!("height fits u8"));
            insert_pending(
                &mut window,
                test_source(healthy_addr()),
                hash(byte),
                u32::from(byte),
                now,
            );
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, now);
            assert!(window.has_request_capacity(&stager));
            assert_eq!(
                stall_owner(&mut window, &stager, &tree, 3, false, now),
                None
            );
            assert_eq!(
                window.stalling_peer(),
                Some((Some(staller_addr()), now)),
                "half the window must arm (depth {depth})"
            );
        }
    }

    // P2P-05
    #[test]
    fn warm_stall_needs_one_descendant_and_a_full_silent_interval()
    -> crate::test_support::TestResult {
        let mut window = DownloadWindow::new(super::default_sync_budget(Network::Regtest));
        let mut stager = test_stager(&window);
        let mut tree = test_tree();
        let now = seed_front_cadence(
            &mut window,
            healthy_addr(),
            Instant::now(),
            Duration::from_secs(2),
        );
        let owner = test_source(staller_addr());
        insert_pending(&mut window, owner, hash(3), 3, now);
        let fork = bitcoin_rs_consensus::primitives::Header {
            nonce: 42,
            ..TEST_CHAIN[3]
        };
        let fork_id = tree.insert_node(
            tree.lookup(hash(2)),
            fork,
            bitcoin_rs_chain::chain::NodeStatus::HeaderValid,
        )?;
        let successor = bitcoin_rs_consensus::primitives::Header {
            prev_blockhash: fork.compute_hash(),
            ..TEST_CHAIN[4]
        };
        tree.insert_node(
            Some(fork_id),
            successor,
            bitcoin_rs_chain::chain::NodeStatus::HeaderValid,
        )?;
        let unrelated = Hash256::from(successor.compute_hash());
        stage_body(&mut stager, unrelated, SMALL_BODY, None, now);
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, now),
            None
        );
        assert!(window.stalling_peer().is_none());
        apply_staged(&mut stager, &unrelated);
        stage_body(&mut stager, hash(4), SMALL_BODY, None, now);
        let ctx = BlockedContext {
            next_apply_height: Some(3),
            frontier_hash: Some(hash(3)),
            apply_side_busy: false,
        };
        let retargeted = BlockedContext {
            frontier_hash: Some(Hash256::from(fork.compute_hash())),
            ..ctx
        };
        assert_eq!(
            window.observe_blocked(retargeted, &stager, &tree, now),
            BlockedDecision::None
        );
        assert!(window.stalling_peer().is_none());
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, now),
            BlockedDecision::None
        );
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, now + Duration::from_secs(2)),
            BlockedDecision::HedgeColdFront {
                owner,
                front_hash: hash(3)
            }
        );
        let deadline = now + Duration::from_secs(4);
        assert_eq!(
            window.observe_blocked(
                ctx,
                &stager,
                &tree,
                deadline
                    .checked_sub(Duration::from_nanos(1))
                    .ok_or("missing pre-deadline instant")?
            ),
            BlockedDecision::None
        );
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, deadline),
            BlockedDecision::Blame {
                owner,
                reason: BlameReason::Staller
            }
        );
        Ok(())
    }

    #[test]
    fn stall_fires_after_threshold_and_starts_cooldown() {
        let (mut window, stager, now) =
            window_blocked_on_staller(staller_addr(), healthy_addr(), Instant::now());
        let tree = test_tree();

        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, now),
            None
        );
        assert_eq!(window.stalling_peer(), Some((Some(staller_addr()), now)));
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                now + Duration::from_secs(1)
            ),
            None
        );

        let fired = stall_owner(
            &mut window,
            &stager,
            &tree,
            3,
            false,
            now + Duration::from_secs(2),
        );

        assert_eq!(fired, Some(staller_addr()));
        assert!(window.stalling_peer().is_none());
        assert!(window.peer_in_staller_cooldown(
            PeerSource::for_test_endpoint(staller_addr()),
            now + Duration::from_secs(2)
        ));
        assert!(!window.peer_in_staller_cooldown(
            PeerSource::for_test_endpoint(healthy_addr()),
            now + Duration::from_secs(2)
        ));
        assert!(!window.peer_in_staller_cooldown(
            PeerSource::for_test_endpoint(staller_addr()),
            now + Duration::from_secs(33)
        ));
    }

    #[test]
    fn stall_timeout_doubles_per_fire_caps_and_decays_on_front_arrival() {
        let (mut window, mut stager, now) =
            window_blocked_on_staller(staller_addr(), healthy_addr(), Instant::now());
        let tree = test_tree();
        assert_eq!(window.stall_timeout(), Duration::from_secs(2));

        stall_owner(&mut window, &stager, &tree, 3, false, now);
        let mut at = now + Duration::from_secs(2);
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, at),
            Some(staller_addr())
        );
        assert_eq!(window.stall_timeout(), Duration::from_secs(4));

        stall_owner(&mut window, &stager, &tree, 3, false, at);
        at += Duration::from_secs(4);
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, at),
            Some(staller_addr())
        );
        assert_eq!(window.stall_timeout(), Duration::from_secs(8));
        stall_owner(&mut window, &stager, &tree, 3, false, at);
        at += Duration::from_secs(8);
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, at),
            Some(staller_addr())
        );
        assert_eq!(window.stall_timeout(), Duration::from_secs(8));

        stall_owner(&mut window, &stager, &tree, 3, false, at);
        receive_staged(&mut window, &mut stager, hash(0x03), SMALL_BODY, at);
        assert_eq!(window.front_interval_ewma_ms(), Some(3575));
        assert_eq!(window.stall_timeout(), Duration::from_millis(7150));
        assert!(window.stalling_peer().is_none());
    }

    #[test]
    fn successor_arrival_does_not_reset_stall_clock() {
        let mut window = DownloadWindow::new(stall_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let now = seed_front_cadence(
            &mut window,
            healthy_addr(),
            Instant::now(),
            Duration::from_millis(100),
        );
        insert_pending(&mut window, test_source(staller_addr()), hash(0x03), 3, now);
        for (byte, height) in [(0x04_u8, 4_u32), (0x05, 5)] {
            insert_pending(
                &mut window,
                test_source(healthy_addr()),
                hash(byte),
                height,
                now,
            );
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, now);
        }
        insert_pending(&mut window, test_source(healthy_addr()), hash(0x06), 6, now);

        stall_owner(&mut window, &stager, &tree, 3, false, now);
        assert_eq!(window.stalling_peer(), Some((Some(staller_addr()), now)));

        receive_staged(
            &mut window,
            &mut stager,
            hash(0x06),
            SMALL_BODY,
            now + Duration::from_secs(1),
        );

        assert_eq!(window.stalling_peer(), Some((Some(staller_addr()), now)));
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                now + Duration::from_secs(2)
            ),
            Some(staller_addr())
        );
    }

    #[test]
    fn no_blame_guard_keeps_stall_clock_idle_while_apply_side_is_busy() {
        let (mut window, stager, now) =
            window_blocked_on_staller(staller_addr(), healthy_addr(), Instant::now());
        let tree = test_tree();

        assert_eq!(stall_owner(&mut window, &stager, &tree, 3, true, now), None);
        assert!(window.stalling_peer().is_none());
        let later = now + Duration::from_mins(1);
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, true, later),
            None
        );
        assert!(window.stalling_peer().is_none());

        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, later),
            None
        );
        assert_eq!(window.stalling_peer(), Some((Some(staller_addr()), later)));
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                later + Duration::from_secs(1)
            ),
            None
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                later + Duration::from_secs(2)
            ),
            Some(staller_addr())
        );
    }

    #[derive(Clone, Default)]
    struct CounterRecorder {
        counts: std::sync::Arc<parking_lot::Mutex<hashbrown::HashMap<String, u64>>>,
    }

    impl CounterRecorder {
        fn counter_key(key: &metrics::Key) -> String {
            use std::fmt::Write as _;
            let mut name = key.name().to_owned();
            for label in key.labels() {
                let _ = write!(name, "{{{}={}}}", label.key(), label.value());
            }
            name
        }

        fn count(&self, name: &str) -> u64 {
            self.counts.lock().get(name).copied().unwrap_or(0)
        }

        fn cleared(&self, reason: &str) -> u64 {
            self.count(&format!(
                "node.sync.stall_episodes_cleared{{reason={reason}}}"
            ))
        }

        fn started(&self) -> u64 {
            self.count("node.sync.stall_episodes_started")
        }
    }

    struct CounterHandle {
        key: String,
        recorder: CounterRecorder,
    }

    impl metrics::CounterFn for CounterHandle {
        fn increment(&self, value: u64) {
            let mut counts = self.recorder.counts.lock();
            let entry = counts.entry(self.key.clone()).or_insert(0);
            *entry = entry.saturating_add(value);
        }

        fn absolute(&self, value: u64) {
            self.recorder.counts.lock().insert(self.key.clone(), value);
        }
    }

    impl metrics::Recorder for CounterRecorder {
        fn describe_counter(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn describe_gauge(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn describe_histogram(
            &self,
            _key: metrics::KeyName,
            _unit: Option<metrics::Unit>,
            _description: metrics::SharedString,
        ) {
        }

        fn register_counter(
            &self,
            key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Counter {
            metrics::Counter::from_arc(std::sync::Arc::new(CounterHandle {
                key: Self::counter_key(key),
                recorder: self.clone(),
            }))
        }

        fn register_gauge(
            &self,
            _key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Gauge {
            metrics::Gauge::noop()
        }

        fn register_histogram(
            &self,
            _key: &metrics::Key,
            _metadata: &metrics::Metadata<'_>,
        ) -> metrics::Histogram {
            metrics::Histogram::noop()
        }
    }

    #[test]
    fn stall_episode_counters_cover_every_clear_path() {
        let recorder = CounterRecorder::default();
        metrics::with_local_recorder(&recorder, || {
            let (mut window, mut stager, now) =
                window_blocked_on_staller(staller_addr(), healthy_addr(), Instant::now());
            let tree = test_tree();

            assert_eq!(stall_owner(&mut window, &stager, &tree, 3, true, now), None);
            assert_eq!(
                stall_owner(&mut window, &stager, &tree, 4, false, now),
                None
            );
            assert_eq!(recorder.cleared("apply_busy"), 0);
            assert_eq!(recorder.cleared("predicate"), 0);
            assert_eq!(recorder.started(), 0);

            assert_eq!(
                stall_owner(&mut window, &stager, &tree, 3, false, now),
                None
            );
            assert_eq!(recorder.started(), 1);
            assert_eq!(stall_owner(&mut window, &stager, &tree, 3, true, now), None);
            assert_eq!(recorder.cleared("apply_busy"), 1);

            assert_eq!(
                stall_owner(&mut window, &stager, &tree, 3, false, now),
                None
            );
            assert_eq!(recorder.started(), 2);
            assert_eq!(
                stall_owner(&mut window, &stager, &tree, 4, false, now),
                None
            );
            assert_eq!(recorder.cleared("predicate"), 1);

            assert_eq!(
                stall_owner(&mut window, &stager, &tree, 3, false, now),
                None
            );
            assert_eq!(recorder.started(), 3);
            window.remove_pending(&hash(0x03), now);
            insert_pending(&mut window, test_source(healthy_addr()), hash(0x03), 3, now);
            assert_eq!(
                stall_owner(&mut window, &stager, &tree, 3, false, now),
                None
            );
            assert_eq!(recorder.cleared("front_moved"), 1);
            assert_eq!(recorder.started(), 4);

            receive_staged(
                &mut window,
                &mut stager,
                hash(0x03),
                SMALL_BODY,
                now + Duration::from_millis(100),
            );
            assert_eq!(recorder.cleared("peer_delivery"), 1);

            let (mut window, stager, now) =
                window_blocked_on_staller(staller_addr(), healthy_addr(), Instant::now());
            assert_eq!(
                stall_owner(&mut window, &stager, &tree, 3, false, now),
                None
            );
            assert_eq!(recorder.started(), 5);
            assert_eq!(
                stall_owner(
                    &mut window,
                    &stager,
                    &tree,
                    3,
                    false,
                    now + Duration::from_secs(2)
                ),
                Some(staller_addr())
            );
            assert_eq!(recorder.cleared("fired"), 1);

            for reason in [
                "apply_busy",
                "predicate",
                "front_moved",
                "peer_delivery",
                "fired",
            ] {
                assert_eq!(recorder.cleared(reason), 1, "reason {reason}");
            }
            assert_eq!(recorder.started(), 5);
        });
    }

    fn info_logged(window: &DownloadWindow) -> Option<bool> {
        window.stall.map(|episode| episode.info_logged)
    }

    #[test]
    fn stall_episode_logs_info_once_per_episode_after_one_second() {
        let (mut window, stager, now) =
            window_blocked_on_staller(staller_addr(), healthy_addr(), Instant::now());
        let tree = test_tree();

        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, now),
            None
        );
        assert_eq!(info_logged(&window), Some(false));
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                now + Duration::from_millis(500)
            ),
            None
        );
        assert_eq!(info_logged(&window), Some(false));

        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                now + Duration::from_secs(1)
            ),
            None
        );
        assert_eq!(info_logged(&window), Some(true));
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                now + Duration::from_millis(1500)
            ),
            None
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                now + Duration::from_millis(1900)
            ),
            None
        );
        assert_eq!(info_logged(&window), Some(true));

        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                now + Duration::from_secs(2)
            ),
            Some(staller_addr())
        );
        assert_eq!(info_logged(&window), None);
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                now + Duration::from_secs(2)
            ),
            None
        );
        assert_eq!(info_logged(&window), Some(false));
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                now + Duration::from_secs(4)
            ),
            None
        );
        assert_eq!(info_logged(&window), Some(true));
    }

    #[test]
    fn stall_convicts_at_initial_floor_before_ewma_is_seeded() {
        let now = Instant::now();
        let mut window = DownloadWindow::new(stall_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        insert_pending(&mut window, test_source(staller_addr()), hash(0x01), 1, now);
        for (byte, height) in [(0x02_u8, 2_u32), (0x03, 3), (0x04, 4)] {
            insert_pending(
                &mut window,
                test_source(healthy_addr()),
                hash(byte),
                height,
                now,
            );
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, now);
        }
        assert_eq!(window.front_interval_ewma_ms(), None);

        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 1, false, now),
            None
        );
        assert_eq!(info_logged(&window), Some(false));
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                1,
                false,
                now + Duration::from_secs(1)
            ),
            None
        );
        assert_eq!(info_logged(&window), Some(true));
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                1,
                false,
                now + Duration::from_millis(2100)
            ),
            Some(staller_addr())
        );
    }

    #[test]
    fn at_most_one_action_per_tick_blame_outranks_hedge() {
        let now = Instant::now();
        let mut window = DownloadWindow::new(stall_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let staller = test_source(staller_addr());
        insert_pending(&mut window, staller, hash(0x01), 1, now);
        for (byte, height) in [(0x02_u8, 2_u32), (0x03, 3), (0x04, 4)] {
            insert_pending(
                &mut window,
                test_source(healthy_addr()),
                hash(byte),
                height,
                now,
            );
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, now);
        }
        let ctx = BlockedContext {
            next_apply_height: Some(1),
            frontier_hash: None,
            apply_side_busy: false,
        };
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, now),
            BlockedDecision::None
        );
        let decision =
            window.observe_blocked(ctx, &stager, &tree, now + Duration::from_millis(2100));
        assert_eq!(
            decision,
            BlockedDecision::Blame {
                owner: staller,
                reason: BlameReason::Staller,
            }
        );
    }

    fn peer_addr(idx: u8) -> bitcoin_rs_p2p::PeerEndpoint {
        bitcoin_rs_p2p::PeerEndpoint::Ip(std::net::SocketAddr::from(([10, 0, 0, idx], 8333)))
    }

    // SYNC-04
    #[test]
    fn uniform_slow_streaming_saturated_fanout_never_fires() {
        let t0 = Instant::now();
        let budget = SyncBudget {
            max_pending_blocks: 24,
            max_received_blocks: 24,
            max_peer_inflight: 24,
            getdata_batch_limit: 24,
            ..stall_budget()
        };
        let mut window = DownloadWindow::new(budget);
        let mut stager = test_stager(&window);
        let tree = test_tree();

        insert_pending(&mut window, test_source(peer_addr(0)), hash(0x01), 1, t0);
        receive_staged(&mut window, &mut stager, hash(0x01), SMALL_BODY, t0);
        apply_staged(&mut stager, &hash(0x01));
        let t1 = t0 + Duration::from_secs(3);
        insert_pending(&mut window, test_source(peer_addr(0)), hash(0x02), 2, t1);
        receive_staged(&mut window, &mut stager, hash(0x02), SMALL_BODY, t1);
        apply_staged(&mut stager, &hash(0x02));
        assert_eq!(window.front_interval_ewma_ms(), Some(3000));
        assert_eq!(
            window.stall_timeout(),
            Duration::from_secs(6),
            "the second front advance must lift the threshold to the adaptive floor"
        );

        for peer in 0..8u8 {
            for slot in 0..3u8 {
                let height = peer * 3 + slot + 3;
                insert_pending(
                    &mut window,
                    test_source(peer_addr(peer)),
                    hash(height),
                    u32::from(height),
                    t1,
                );
            }
        }
        assert_eq!(stall_owner(&mut window, &stager, &tree, 3, false, t1), None);

        for round in 0..3u8 {
            let at = t1 + Duration::from_secs(3) * (u32::from(round) + 1);
            for peer in 0..8u8 {
                let height = peer * 3 + 5 - round;
                receive_staged(&mut window, &mut stager, hash(height), SMALL_BODY, at);
            }
            assert_eq!(
                stall_owner(&mut window, &stager, &tree, 3, false, at),
                None,
                "a streaming peer must never fire (round {round})"
            );
            assert_eq!(
                stall_owner(
                    &mut window,
                    &stager,
                    &tree,
                    3,
                    false,
                    at + Duration::from_secs(2)
                ),
                None,
                "a mid-gap observation must never fire on a streaming peer (round {round})"
            );
        }

        let end = t1 + Duration::from_secs(12);
        assert_eq!(window.front_interval_ewma_ms(), Some(4500));
        for peer in 0..8u8 {
            assert!(
                !window
                    .peer_in_staller_cooldown(PeerSource::for_test_endpoint(peer_addr(peer)), end),
                "no staller cooldown may exist after uniform-slow streaming"
            );
        }

        insert_pending(&mut window, test_source(peer_addr(0)), hash(27), 27, end);
        insert_pending(&mut window, test_source(peer_addr(1)), hash(28), 28, end);
        receive_staged(&mut window, &mut stager, hash(28), SMALL_BODY, end);
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 27, false, end),
            None
        );
        assert_eq!(
            window.stalling_peer().map(|(addr, _)| addr),
            Some(Some(peer_addr(0)))
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                27,
                false,
                end + Duration::from_secs(7)
            ),
            None,
            "a slow honest front owner must stay under the preserved adaptive floor"
        );
    }

    #[test]
    fn episode_peer_delivery_restarts_stall_clock() {
        let mut window = DownloadWindow::new(stall_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let now = seed_front_cadence(
            &mut window,
            healthy_addr(),
            Instant::now(),
            Duration::from_millis(100),
        );
        let staller = test_source(staller_addr());
        insert_pending(&mut window, staller, hash(0x03), 3, now);
        insert_pending(&mut window, staller, hash(0x06), 6, now);
        for (byte, height) in [(0x04_u8, 4_u32), (0x05, 5)] {
            insert_pending(
                &mut window,
                test_source(healthy_addr()),
                hash(byte),
                height,
                now,
            );
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, now);
        }

        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, now),
            None
        );
        assert_eq!(window.stalling_peer(), Some((Some(staller_addr()), now)));

        receive_staged(
            &mut window,
            &mut stager,
            hash(0x06),
            SMALL_BODY,
            now + Duration::from_millis(1500),
        );
        assert!(window.stalling_peer().is_none());
        assert_eq!(window.stall_timeout(), Duration::from_secs(2));

        let restarted = now + Duration::from_millis(2500);
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, restarted),
            None
        );
        assert_eq!(
            window.stalling_peer(),
            Some((Some(staller_addr()), restarted))
        );

        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                restarted + Duration::from_secs(2)
            ),
            Some(staller_addr())
        );
    }

    #[test]
    fn stall_timeout_decays_across_rotation_and_shields_slow_honest_peer() {
        let (mut window, mut stager, now) =
            window_blocked_on_staller(staller_addr(), healthy_addr(), Instant::now());
        let tree = test_tree();
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, now),
            None
        );
        let fired_at = now + Duration::from_secs(2);
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, fired_at),
            Some(staller_addr())
        );
        assert_eq!(window.stall_timeout(), Duration::from_secs(4));

        window.retain_owned_by(|p| p.endpoint != Some(staller_addr()));
        insert_pending(
            &mut window,
            test_source(healthy_addr()),
            hash(0x03),
            3,
            fired_at,
        );
        receive_staged(&mut window, &mut stager, hash(0x03), SMALL_BODY, fired_at);
        assert_eq!(window.front_interval_ewma_ms(), Some(575));
        assert_eq!(
            window.stall_timeout(),
            Duration::from_millis(3400),
            "front arrival after a fire must decay the threshold, not snap it to the floor"
        );

        let honest = peer_addr(3);
        insert_pending(&mut window, test_source(honest), hash(0x07), 7, fired_at);
        for (byte, height) in [(0x08_u8, 8_u32), (0x09, 9)] {
            insert_pending(
                &mut window,
                test_source(healthy_addr()),
                hash(byte),
                height,
                fired_at,
            );
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, fired_at);
        }
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 7, false, fired_at),
            None
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                7,
                false,
                fired_at + Duration::from_secs(3)
            ),
            None,
            "a ~3s honest front owner must not fire while the threshold is elevated"
        );
        receive_staged(&mut window, &mut stager, hash(0x07), SMALL_BODY, fired_at);

        assert_eq!(window.stall_timeout(), Duration::from_millis(2890));
        for (byte, expected) in [
            (0x0a_u8, Duration::from_micros(2_456_500)),
            (0x0b, Duration::from_micros(2_088_025)),
            (0x0c, Duration::from_secs(2)),
            (0x0d, Duration::from_secs(2)),
        ] {
            insert_pending(
                &mut window,
                test_source(honest),
                hash(byte),
                u32::from(byte),
                fired_at,
            );
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, fired_at);
            assert_eq!(window.stall_timeout(), expected);
        }
        assert_eq!(window.front_interval_ewma_ms(), Some(575));
    }

    #[test]
    fn stall_decay_limit_cycle_stops_at_adaptive_floor() {
        let (mut window, stager, front, at, _silent) = limit_cycle_window_state();
        let tree = test_tree();
        assert_eq!(window.front_interval_ewma_ms(), Some(3239));
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, u32::from(front), false, at),
            None
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                u32::from(front),
                false,
                at + Duration::from_secs(3)
            ),
            None,
            "honest front owner must not fire after limit cycle stops"
        );
    }

    #[test]
    fn adaptive_floor_still_convicts_true_staller_after_limit_cycle() {
        let (mut window, mut stager, front, at, silent) = limit_cycle_window_state();
        let tree = test_tree();

        assert_eq!(
            stall_owner(&mut window, &stager, &tree, u32::from(front), false, at),
            None
        );
        insert_pending(
            &mut window,
            test_source(healthy_addr()),
            hash(front + 4),
            u32::from(front) + 4,
            at,
        );
        receive_staged(
            &mut window,
            &mut stager,
            hash(front + 4),
            SMALL_BODY,
            at + Duration::from_secs(2),
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                u32::from(front),
                false,
                at + Duration::from_secs(3)
            ),
            None,
            "a true staller is judged at the adaptive floor, not the static 2s"
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                u32::from(front),
                false,
                at + Duration::from_millis(6478)
            ),
            Some(silent),
            "a silent front owner must still convict at the adaptive threshold"
        );
        assert_eq!(window.stall_timeout(), Duration::from_secs(8));
        let end = at + Duration::from_millis(6478);
        assert!(window.peer_in_staller_cooldown(PeerSource::for_test_endpoint(silent), end));
        assert!(
            !window.peer_in_staller_cooldown(PeerSource::for_test_endpoint(healthy_addr()), end)
        );
    }

    fn limit_cycle_window_state() -> (
        DownloadWindow,
        BlockStager,
        u8,
        Instant,
        bitcoin_rs_p2p::PeerEndpoint,
    ) {
        let mut window = DownloadWindow::new(stall_budget());
        let healthy = test_source(healthy_addr());
        let staller = test_source(staller_addr());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let t1 = seed_front_cadence(
            &mut window,
            healthy_addr(),
            Instant::now(),
            Duration::from_secs(3),
        );

        insert_pending(&mut window, staller, hash(0x03), 3, t1);
        for (byte, height) in [(0x04_u8, 4_u32), (0x05, 5), (0x06, 6)] {
            insert_pending(&mut window, healthy, hash(byte), height, t1);
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, t1);
        }
        assert_eq!(stall_owner(&mut window, &stager, &tree, 3, false, t1), None);
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                3,
                false,
                t1 + Duration::from_secs(3)
            ),
            None,
            "one honest-cadence gap of blame must stay under the adaptive floor"
        );
        let fired_at = t1 + Duration::from_secs(6);
        assert_eq!(
            stall_owner(&mut window, &stager, &tree, 3, false, fired_at),
            Some(staller_addr())
        );
        assert_eq!(window.stall_timeout(), Duration::from_secs(8));
        window.retain_owned_by(|p| p.endpoint != Some(staller_addr()));

        insert_pending(&mut window, healthy, hash(0x03), 3, fired_at);
        receive_staged(&mut window, &mut stager, hash(0x03), SMALL_BODY, fired_at);
        for offset in 0..4u8 {
            apply_staged(&mut stager, &hash(3 + offset));
        }
        let silent = peer_addr(9);
        insert_pending(&mut window, healthy, hash(0x07), 7, fired_at);
        for offset in 1..4u8 {
            insert_pending(
                &mut window,
                healthy,
                hash(7 + offset),
                u32::from(7 + offset),
                fired_at,
            );
            receive_staged(
                &mut window,
                &mut stager,
                hash(7 + offset),
                SMALL_BODY,
                fired_at,
            );
        }
        let mut front: u8 = 7;
        let mut at = fired_at;
        let expected = [
            Duration::from_millis(7126),
            Duration::from_millis(6846),
            Duration::from_millis(6636),
            Duration::from_millis(6478),
        ];
        for expected_timeout in expected {
            let arrive = at + Duration::from_secs(3);
            assert_eq!(
                stall_owner(&mut window, &stager, &tree, u32::from(front), false, at),
                None
            );
            assert_eq!(
                stall_owner(&mut window, &stager, &tree, u32::from(front), false, arrive),
                None
            );
            receive_staged(&mut window, &mut stager, hash(front), SMALL_BODY, arrive);
            assert_eq!(
                window.stall_timeout(),
                expected_timeout,
                "the decay must stop at the adaptive floor, never re-crossing the 3s cadence"
            );
            for offset in 0..4u8 {
                apply_staged(&mut stager, &hash(front + offset));
            }
            let next_front = front + 4;
            let owner = if next_front == 23 {
                silent
            } else {
                healthy_addr()
            };
            insert_pending(
                &mut window,
                test_source(owner),
                hash(next_front),
                u32::from(next_front),
                arrive,
            );
            for offset in 1..4u8 {
                let height = next_front + offset;
                insert_pending(
                    &mut window,
                    healthy,
                    hash(height),
                    u32::from(height),
                    arrive,
                );
                receive_staged(&mut window, &mut stager, hash(height), SMALL_BODY, arrive);
            }
            front = next_front;
            at = arrive;
        }
        assert_eq!(window.front_interval_ewma_ms(), Some(3239));
        (window, stager, front, at, silent)
    }

    // P2P-05, SYNC-04
    #[test]
    fn cold_front_third_party_completion_neither_elects_nor_convicts() {
        let t0 = Instant::now();
        let delivered_at = t0 + Duration::from_secs(2);
        let mut window = DownloadWindow::new(stall_budget());
        let owner = test_source(staller_addr());
        let alternate = test_source(healthy_addr());
        let third = test_source(peer_addr(3));
        let front = hash(0x01);
        insert_pending(&mut window, owner, front, 1, t0);
        assert_eq!(cold_front_owner(&mut window, 1, false, t0), None);
        assert_eq!(
            cold_front_owner(&mut window, 1, false, delivered_at),
            Some((staller_addr(), front))
        );
        window.confirm_cold_front_hedge(owner, alternate, front);
        window.mark_received_from(front, SMALL_BODY, Some(third), delivered_at);
        assert_eq!(window.pending_owner(&front), None);
        assert_eq!(window.preferred_peer(), None);
        assert!(!window.peer_in_staller_cooldown(owner, delivered_at));
        assert!(window.hedge_body_request(owner, front).is_none());
        assert_eq!(
            window.advance_unanswered_stall(t0 + Duration::from_secs(64)),
            None
        );
    }

    #[test]
    fn cold_start_hedges_front_without_convicting_owner() {
        let t0 = Instant::now();
        let mut window = DownloadWindow::new(stall_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        insert_pending(&mut window, test_source(staller_addr()), hash(0x01), 1, t0);
        for (byte, height) in [(0x02_u8, 2_u32), (0x03, 3), (0x04, 4)] {
            insert_pending(
                &mut window,
                test_source(healthy_addr()),
                hash(byte),
                height,
                t0,
            );
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, t0);
        }
        assert_eq!(window.front_interval_ewma_ms(), None);

        assert_eq!(cold_front_owner(&mut window, 1, false, t0), None);
        assert_eq!(
            cold_front_owner(&mut window, 1, false, t0 + Duration::from_secs(2)),
            Some((staller_addr(), hash(0x01)))
        );
        let owner = window
            .pending_owner(&hash(0x01))
            .unwrap_or_else(|| panic!("pending owner"));
        let alternate = test_source(healthy_addr());
        window.confirm_cold_front_hedge(owner, alternate, hash(0x01));
        assert_eq!(
            cold_front_owner(&mut window, 1, false, t0 + Duration::from_secs(30)),
            None
        );
        assert_eq!(window.stall_timeout(), Duration::from_secs(2));
        assert!(!window.peer_in_staller_cooldown(
            PeerSource::for_test_endpoint(staller_addr()),
            t0 + Duration::from_secs(30)
        ));

        let t1 = t0 + Duration::from_secs(30);
        window.pending_timeout_observation = Some(super::PendingTimeoutObservation {
            owner,
            hash: hash(0x01),
            expired_release: false,
        });
        window.mark_received_from(hash(0x01), 80, Some(alternate), t1);
        assert_eq!(window.preferred_peer(), Some(alternate));
        assert!(window.peer_in_staller_cooldown(PeerSource::for_test_endpoint(staller_addr()), t1));
        assert!(window.pending_timeout_observation.is_none());
        assert_eq!(window.front_interval_ewma_ms(), None);
        for byte in [0x01_u8, 0x02, 0x03, 0x04] {
            apply_staged(&mut stager, &hash(byte));
        }
        let t2 = t1 + Duration::from_secs(3);
        insert_pending(&mut window, test_source(healthy_addr()), hash(0x05), 5, t1);
        receive_staged(&mut window, &mut stager, hash(0x05), SMALL_BODY, t2);
        apply_staged(&mut stager, &hash(0x05));
        assert_eq!(window.front_interval_ewma_ms(), Some(3000));

        let silent = peer_addr(9);
        insert_pending(&mut window, test_source(silent), hash(0x06), 6, t2);
        for (byte, height) in [(0x07_u8, 7_u32), (0x08, 8), (0x09, 9)] {
            insert_pending(
                &mut window,
                test_source(healthy_addr()),
                hash(byte),
                height,
                t2,
            );
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, t2);
        }
        assert_eq!(stall_owner(&mut window, &stager, &tree, 6, false, t2), None);
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                6,
                false,
                t2 + Duration::from_secs(3)
            ),
            None
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                6,
                false,
                t2 + Duration::from_secs(6)
            ),
            Some(silent),
            "a seeded window must convict a true staller at the effective threshold"
        );
    }

    #[test]
    fn disconnected_alternate_rearms_same_cold_front() {
        let t0 = Instant::now();
        let mut window = DownloadWindow::new(stall_budget());
        insert_pending(&mut window, test_source(staller_addr()), hash(0x01), 1, t0);
        assert_eq!(cold_front_owner(&mut window, 1, false, t0), None);
        assert_eq!(
            cold_front_owner(&mut window, 1, false, t0 + Duration::from_secs(2)),
            Some((staller_addr(), hash(0x01)))
        );
        let owner = window
            .pending_owner(&hash(0x01))
            .unwrap_or_else(|| panic!("pending owner"));
        let alternate = test_source(healthy_addr());
        window.confirm_cold_front_hedge(owner, alternate, hash(0x01));

        window.retain_owned_by(|p| p.endpoint != Some(healthy_addr()));
        let retry_started = t0 + Duration::from_secs(3);
        assert_eq!(cold_front_owner(&mut window, 1, false, retry_started), None);
        assert_eq!(
            cold_front_owner(
                &mut window,
                1,
                false,
                retry_started + Duration::from_secs(2)
            ),
            Some((staller_addr(), hash(0x01)))
        );
        let owner = window
            .pending_owner(&hash(0x01))
            .unwrap_or_else(|| panic!("pending owner"));
        window.confirm_cold_front_hedge(owner, test_source(peer_addr(2)), hash(0x01));
        assert!(matches!(
            window.cold_front,
            Some(super::ColdFrontState::Racing { alternate, .. }) if alternate.endpoint == Some(peer_addr(2))
        ));
    }

    #[test]
    fn cold_front_distinct_hedge_cap_blocks_another_probe() {
        let now = Instant::now();
        let mut window = DownloadWindow::new(stall_budget());
        window.cold_hedged_fronts.extend([hash(0x01), hash(0x02)]);
        insert_pending(&mut window, test_source(staller_addr()), hash(0x03), 3, now);

        assert_eq!(
            cold_front_owner(&mut window, 3, false, now + Duration::from_secs(2)),
            None
        );
        assert!(window.cold_front.is_none());
        assert_eq!(
            window.cold_hedged_fronts.len(),
            super::MAX_COLD_FRONT_HEDGES
        );
    }
    #[derive(Debug, thiserror::Error)]
    enum TestError {
        #[error(transparent)]
        Io(#[from] std::io::Error),
        #[error(transparent)]
        TryFromInt(#[from] std::num::TryFromIntError),
    }
    type TestResult = Result<(), TestError>;

    #[test]
    fn mixed_prefix_sources_do_not_elect_a_winner() -> TestResult {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let first = test_source(healthy_addr());
        let second = test_source(peer_addr(2));
        let mut window = DownloadWindow::new(stall_budget());
        for height in 1..=8_u8 {
            insert_pending(&mut window, owner, hash(height), u32::from(height), now);
        }
        let (planned_owner, hashes, _) = window
            .prefix_probe_plan()
            .ok_or_else(|| std::io::Error::other("missing probe plan"))?;
        window.confirm_prefix_probe(planned_owner, hashes, &[first, second], now);

        for (byte, source) in [(1_u8, first), (2, second), (3, first), (4, second)] {
            window.mark_received_from(hash(byte), 80, Some(source), now);
        }

        assert_eq!(window.preferred_peer(), None);
        assert!(
            window.prefix_probe_plan().is_none(),
            "an inconclusive race must not probe the remaining suffix"
        );
        assert!(window.prefix_probe.is_none());
        Ok(())
    }

    #[test]
    fn prefix_probe_respects_estimated_byte_cutoff() -> TestResult {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let mut window = DownloadWindow::new(stall_budget());
        for height in 1..=8_u8 {
            insert_pending(&mut window, owner, hash(height), u32::from(height), now);
        }

        window.ewma_block_bytes = 512 * 1024 + 1;
        assert!(window.prefix_probe_plan().is_none());
        window.ewma_block_bytes = 512 * 1024;
        let (_, hashes, _) = window
            .prefix_probe_plan()
            .ok_or_else(|| std::io::Error::other("cutoff-sized probe must be planned"))?;
        assert_eq!(hashes.len(), super::PREFIX_PROBE_WIN_BLOCKS);
        Ok(())
    }

    #[test]
    fn fanout_cancels_prefix_probe_without_rearming_it() -> TestResult {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let alternate = test_source(healthy_addr());
        let budget = SyncBudget {
            min_peers_for_fanout: 2,
            ..stall_budget()
        };
        let stall_timeout_initial = budget.stall_timeout_initial;
        let mut window = DownloadWindow::new(budget);
        for height in 1..=8_u8 {
            insert_pending(&mut window, owner, hash(height), u32::from(height), now);
        }
        let (planned_owner, hashes, terminal_height) = window
            .prefix_probe_plan()
            .ok_or_else(|| std::io::Error::other("missing probe plan"))?;
        assert_eq!(terminal_height, 8);
        window.confirm_prefix_probe(planned_owner, hashes, &[alternate], now);
        assert!(window.prefix_probe.is_some());
        let now = now + stall_timeout_initial;

        window.set_fanout_eligible_peers(2, now);

        assert!(window.prefix_probe.is_none());
        window.set_fanout_eligible_peers(0, now);
        assert!(window.prefix_probe_plan().is_none());
        Ok(())
    }

    #[test]
    fn fanout_threshold_during_fresh_probe_defers_engagement() -> TestResult {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let alternate = test_source(healthy_addr());
        let mut window = DownloadWindow::new(SyncBudget {
            min_peers_for_fanout: 2,
            ..stall_budget()
        });
        for height in 1..=8_u8 {
            insert_pending(&mut window, owner, hash(height), u32::from(height), now);
        }
        let (planned_owner, hashes, _) = window
            .prefix_probe_plan()
            .ok_or_else(|| std::io::Error::other("missing probe plan"))?;
        window.confirm_prefix_probe(planned_owner, hashes, &[alternate], now);
        assert!(window.prefix_probe.is_some());

        window.set_fanout_eligible_peers(2, now);

        assert!(
            !window.fanout_active(),
            "fanout must stay deferred for a fresh probe"
        );
        assert!(
            window.prefix_probe.is_some(),
            "a fresh prefix probe must survive the threshold transition"
        );
        Ok(())
    }

    #[test]
    fn probe_resolution_before_deadline_allows_fanout_immediately() -> TestResult {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let alternate = test_source(healthy_addr());
        let mut window = DownloadWindow::new(SyncBudget {
            min_peers_for_fanout: 2,
            ..stall_budget()
        });
        for height in 1..=8_u8 {
            insert_pending(&mut window, owner, hash(height), u32::from(height), now);
        }
        let (planned_owner, hashes, _) = window
            .prefix_probe_plan()
            .ok_or_else(|| std::io::Error::other("missing probe plan"))?;
        window.confirm_prefix_probe(planned_owner, hashes, &[alternate], now);
        assert!(window.prefix_probe.is_some());

        window.set_fanout_eligible_peers(2, now);
        assert!(
            !window.fanout_active(),
            "a fresh live probe must defer the threshold transition"
        );
        assert!(
            window.prefix_probe.is_some(),
            "a fresh live probe must survive the threshold transition"
        );

        window.retain_owned_by(|p| p.endpoint != alternate.endpoint);
        assert!(window.prefix_probe.is_none(), "the probe must be cancelled");
        assert!(
            window.preferred_peer().is_none(),
            "cancellation must not elect a winner"
        );

        window.set_fanout_eligible_peers(2, now);
        assert!(
            window.fanout_active(),
            "fanout must engage once the probe is cancelled"
        );
        Ok(())
    }

    #[test]
    fn disconnected_prefix_racer_queued_deliveries_cannot_win() -> TestResult {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let disconnected = test_source(healthy_addr());
        let live_alternate = test_source(peer_addr(2));
        let mut window = DownloadWindow::new(stall_budget());
        for height in 1..=8_u8 {
            insert_pending(&mut window, owner, hash(height), u32::from(height), now);
        }
        let (planned_owner, hashes, _) = window
            .prefix_probe_plan()
            .ok_or_else(|| std::io::Error::other("missing probe plan"))?;
        window.confirm_prefix_probe(planned_owner, hashes, &[disconnected, live_alternate], now);
        window.retain_owned_by(|p| p.endpoint != disconnected.endpoint);

        for byte in 1..=4_u8 {
            window.mark_received_from(hash(byte), 80, Some(disconnected), now);
        }

        assert_eq!(window.preferred_peer(), None);
        assert!(window.prefix_probe.is_none());
        Ok(())
    }

    #[test]
    fn dead_owner_prefix_probe_is_released_even_with_live_alternates() -> TestResult {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let alternate_a = test_source(healthy_addr());
        let alternate_b = test_source(peer_addr(2));
        let mut window = DownloadWindow::new(stall_budget());
        for height in 1..=8_u8 {
            insert_pending(&mut window, owner, hash(height), u32::from(height), now);
        }
        let (planned_owner, hashes, _) = window
            .prefix_probe_plan()
            .ok_or_else(|| std::io::Error::other("missing probe plan"))?;
        window.confirm_prefix_probe(planned_owner, hashes, &[alternate_a, alternate_b], now);

        window.retain_owned_by(|p| p.endpoint != owner.endpoint);
        assert!(window.prefix_probe.is_none());

        for byte in 1..=4_u8 {
            window.mark_received_from(hash(byte), 80, Some(alternate_a), now);
        }

        assert!(window.prefix_probe.is_none());
        assert_eq!(window.preferred_peer(), None);
        assert!(!window.peer_in_staller_cooldown(owner, now));
        Ok(())
    }

    #[test]
    fn late_prefix_loser_cannot_replace_winner() -> TestResult {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let winner = test_source(healthy_addr());
        let mut window = DownloadWindow::new(stall_budget());
        for height in 1..=8_u8 {
            insert_pending(&mut window, owner, hash(height), u32::from(height), now);
        }
        let (planned_owner, hashes, _) = window
            .prefix_probe_plan()
            .ok_or_else(|| std::io::Error::other("missing probe plan"))?;
        let loser = test_source(peer_addr(2));
        window.confirm_prefix_probe(planned_owner, hashes, &[winner, loser], now);
        for byte in 1..=4_u8 {
            window.mark_received_from(hash(byte), 80, Some(winner), now);
        }
        assert_eq!(window.preferred_peer(), Some(winner));
        window.mark_received_from(hash(5), 80, Some(owner), now);
        assert_eq!(window.preferred_peer(), Some(winner));
        window.retain_owned_by(|p| p.endpoint != winner.endpoint);
        assert_eq!(window.preferred_peer(), None);
        assert!(!window.peer_in_staller_cooldown(loser, now));
        Ok(())
    }

    #[test]
    fn prefix_owner_win_keeps_unrelated_peer_requests() -> TestResult {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let loser = test_source(healthy_addr());
        let unrelated = test_source(peer_addr(2));
        let mut window = DownloadWindow::new(stall_budget());
        for height in 1..=8_u8 {
            insert_pending(&mut window, owner, hash(height), u32::from(height), now);
        }
        let (planned_owner, hashes, _) = window
            .prefix_probe_plan()
            .ok_or_else(|| std::io::Error::other("missing probe plan"))?;
        window.confirm_prefix_probe(planned_owner, hashes, &[loser], now);
        insert_pending(&mut window, unrelated, hash(9), 9, now);
        insert_pending(&mut window, loser, hash(10), 10, now);

        for byte in 1..=4_u8 {
            window.mark_received_from(hash(byte), 80, Some(owner), now);
        }

        assert_eq!(window.preferred_peer(), Some(owner));
        assert!(window.contains_pending(&hash(9)));
        assert!(window.pending_count_for(owner) > 0);
        assert!(window.pending_count_for(unrelated) > 0);
        assert!(!window.contains_pending(&hash(10)));
        assert_eq!(window.pending_count_for(loser), 0);
        assert!(!window.peer_in_staller_cooldown(owner, now));
        Ok(())
    }

    #[test]
    fn prefix_alternate_win_releases_only_probe_losers() -> TestResult {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let winner = test_source(healthy_addr());
        let loser = test_source(peer_addr(2));
        let unrelated = test_source(peer_addr(3));
        let mut window = DownloadWindow::new(stall_budget());
        for height in 1..=8_u8 {
            insert_pending(&mut window, owner, hash(height), u32::from(height), now);
        }
        let (planned_owner, hashes, _) = window
            .prefix_probe_plan()
            .ok_or_else(|| std::io::Error::other("missing probe plan"))?;
        window.confirm_prefix_probe(planned_owner, hashes, &[winner, loser], now);
        insert_pending(&mut window, unrelated, hash(9), 9, now);
        insert_pending(&mut window, loser, hash(10), 10, now);

        for byte in 1..=4_u8 {
            window.mark_received_from(hash(byte), 80, Some(winner), now);
        }

        assert_eq!(window.preferred_peer(), Some(winner));
        for byte in 5..=8_u8 {
            assert!(!window.contains_pending(&hash(byte)));
        }
        assert!(window.contains_pending(&hash(9)));
        assert!(!window.contains_pending(&hash(10)));
        assert_eq!(window.pending_count_for(owner), 0);
        assert_eq!(window.pending_count_for(loser), 0);
        assert!(window.pending_count_for(unrelated) > 0);
        assert_eq!(window.next_request_height, 1);
        assert!(window.owner_downloading_since.contains_key(&unrelated));
        assert!(window.peer_in_staller_cooldown(owner, now));
        Ok(())
    }

    #[test]
    fn stale_cold_hedge_confirmation_after_release_does_not_blame_replacement() {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let alternate = test_source(healthy_addr());
        let front = hash(0x51);
        let mut window = DownloadWindow::new(stall_budget());
        insert_pending(&mut window, owner, front, 1, now);
        assert_eq!(cold_front_owner(&mut window, 1, false, now), None);

        window.retain_owned_by(|p| *p != owner);
        window.confirm_cold_front_hedge(owner, alternate, front);
        window.mark_received_from(front, 80, Some(alternate), now);

        assert!(window.cold_front.is_none());
        assert!(window.cold_hedged_fronts.is_empty());
        assert_eq!(window.preferred_peer(), None);
        assert!(!window.peer_in_staller_cooldown(owner, now));
    }

    #[test]
    fn stale_prefix_confirmation_after_release_does_not_install_probe_or_gate() -> TestResult {
        let now = Instant::now();
        let owner = test_source(staller_addr());
        let mut window = DownloadWindow::new(test_budget());
        let win_blocks = u8::try_from(super::PREFIX_PROBE_WIN_BLOCKS)?;
        for byte in 1..=win_blocks {
            insert_pending(&mut window, owner, hash(byte), u32::from(byte), now);
        }
        let (planned_owner, hashes, _) = window.prefix_probe_plan().ok_or_else(|| {
            std::io::Error::other("contiguous owner should produce a prefix plan")
        })?;
        window.retain_owned_by(|p| *p != owner);
        window.confirm_prefix_probe(planned_owner, hashes, &[test_source(healthy_addr())], now);

        assert!(window.prefix_probe.is_none());
        assert!(window.prefix_probe_attempted_owner.is_none());
        Ok(())
    }

    // SYNC-04
    #[test]
    fn anonymous_staller_cools_down_per_connection_not_globally() {
        let mut window = DownloadWindow::new(test_budget());
        let now = Instant::now();
        let first = PeerSource::for_test_unidentified();
        let second = PeerSource::for_test_unidentified();
        window.mark_peer_unresponsive(first, now);
        assert!(window.peer_in_staller_cooldown(first, now));
        assert!(!window.peer_in_staller_cooldown(second, now));
        assert!(!window.peer_in_staller_cooldown(first, now + Duration::from_secs(3600)));
    }

    #[test]
    fn release_of_a_dead_connection_clears_state_but_preserves_cooldown() {
        let mut window = DownloadWindow::new(test_budget());
        let peer_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 8333)).into();
        let now = Instant::now();
        let source = test_source(peer_addr);
        insert_pending(&mut window, source, hash(1), 1, now);
        window.preferred_peer = Some(source);
        window.mark_peer_unresponsive(PeerSource::for_test_endpoint(peer_addr), now);

        window.retain_owned_by(|p| *p != source);

        assert_eq!(window.pending_count_for(source), 0);
        assert!(window.preferred_peer.is_none());
        assert!(window.peer_in_staller_cooldown(PeerSource::for_test_endpoint(peer_addr), now));
    }

    #[test]
    fn reject_delivery_releases_only_the_owners_pending() {
        let owner = test_source(peer_addr(1));
        let other = test_source(peer_addr(2));
        let cases = [
            (
                true,
                Some(owner),
                hash(0x42),
                super::RejectDelivery::ReleasedPending,
            ),
            (
                true,
                Some(other),
                hash(0x42),
                super::RejectDelivery::DiscardedUnsolicited,
            ),
            (
                true,
                None,
                hash(0x42),
                super::RejectDelivery::DiscardedUnsolicited,
            ),
            (
                false,
                Some(owner),
                hash(0x99),
                super::RejectDelivery::DiscardedUnsolicited,
            ),
        ];
        for (pending, deliverer, block_hash, expected) in cases {
            for cursor in [1, 150] {
                let now = Instant::now();
                let mut window = DownloadWindow::new(test_budget());
                if pending {
                    insert_pending(&mut window, owner, block_hash, 100, now);
                }
                window.next_request_height = cursor;
                assert_eq!(window.contains_pending(&block_hash), pending);
                assert_eq!(window.pending_len(), usize::from(pending));

                assert_eq!(window.reject_delivery(block_hash, deliverer, now), expected);

                let released = expected == super::RejectDelivery::ReleasedPending;
                assert_eq!(window.contains_pending(&block_hash), pending && !released);
                assert_eq!(window.pending_len(), usize::from(pending && !released));
                if released {
                    assert!(window.next_request_height <= 100);
                    assert_eq!(window.next_request_height, cursor.min(100));
                } else {
                    assert_eq!(window.next_request_height, cursor);
                }
            }
        }
    }

    #[test]
    fn reject_delivery_from_owner_clears_timeout_observation() {
        let now = Instant::now();
        let owner = test_source(peer_addr(1));
        let block_hash = hash(0x42);
        let mut window = DownloadWindow::new(test_budget());
        insert_pending(&mut window, owner, block_hash, 100, now);
        window.pending_timeout_observation = Some(super::PendingTimeoutObservation {
            owner,
            hash: block_hash,
            expired_release: false,
        });

        assert_eq!(
            window.reject_delivery(block_hash, Some(owner), now),
            super::RejectDelivery::ReleasedPending
        );
        assert!(window.pending_timeout_observation.is_none());
        assert_eq!(timeout_owner(&mut window, false, now), None);
        assert!(!window.peer_in_staller_cooldown(owner, now));
    }

    #[test]
    fn reject_delivery_cleans_cold_front_race_participants() {
        let now = Instant::now();
        let owner = test_source(peer_addr(1));
        let alternate = test_source(peer_addr(2));
        let block_hash = hash(0x42);
        let mut window = DownloadWindow::new(test_budget());
        insert_pending(&mut window, owner, block_hash, 100, now);
        window.cold_front = Some(super::ColdFrontState::Racing {
            owner,
            alternate,
            hash: block_hash,
        });

        assert_eq!(
            window.reject_delivery(block_hash, Some(alternate), now),
            super::RejectDelivery::DiscardedUnsolicited
        );
        assert!(window.cold_front.is_none());
        assert!(window.contains_pending(&block_hash));
        let retry_started = now + Duration::from_secs(3);
        assert_eq!(
            cold_front_owner(&mut window, 100, false, retry_started),
            None
        );
        assert_eq!(
            cold_front_owner(
                &mut window,
                100,
                false,
                retry_started + Duration::from_secs(2)
            ),
            owner.endpoint.map(|endpoint| (endpoint, block_hash))
        );

        assert_eq!(
            window.reject_delivery(block_hash, Some(owner), now),
            super::RejectDelivery::ReleasedPending
        );
        assert!(window.cold_front.is_none());
        assert!(!window.contains_pending(&block_hash));
    }

    #[test]
    fn reject_delivery_from_unrelated_peer_preserves_observations() {
        let now = Instant::now();
        let owner = test_source(peer_addr(1));
        let alternate = test_source(peer_addr(2));
        let unrelated = test_source(peer_addr(3));
        let block_hash = hash(0x42);
        let mut window = DownloadWindow::new(test_budget());
        insert_pending(&mut window, owner, block_hash, 100, now);
        window.pending_timeout_observation = Some(super::PendingTimeoutObservation {
            owner,
            hash: block_hash,
            expired_release: false,
        });
        window.cold_front = Some(super::ColdFrontState::Racing {
            owner,
            alternate,
            hash: block_hash,
        });

        assert_eq!(
            window.reject_delivery(block_hash, Some(unrelated), now),
            super::RejectDelivery::DiscardedUnsolicited
        );
        assert!(window.pending_timeout_observation.is_some());
        assert!(matches!(
            window.cold_front,
            Some(super::ColdFrontState::Racing { .. })
        ));
        assert!(window.contains_pending(&block_hash));
    }

    fn just_below(start: Instant, bound: Duration, secs: u64) -> Instant {
        let Some(delta) = bound.checked_sub(Duration::from_secs(secs)) else {
            unreachable!("test bounds always exceed the shaved amount");
        };
        start + delta
    }

    #[test]
    fn apply_side_bound_holds_below_two_received_timeouts() {
        let mut window = DownloadWindow::new(test_budget());
        let stager = test_stager(&window);
        let tree = test_tree();
        let start = Instant::now();
        let bound = test_budget().received_timeout.saturating_mul(2);
        let frontier = hash(0x07);

        assert_eq!(
            apply_side_bound(&mut window, 7, Some(frontier), true, start),
            None
        );
        assert_eq!(
            apply_side_bound(
                &mut window,
                7,
                Some(frontier),
                true,
                just_below(start, bound, 1)
            ),
            None
        );
        assert_eq!(
            stall_owner(
                &mut window,
                &stager,
                &tree,
                7,
                true,
                just_below(start, bound, 1)
            ),
            None
        );
    }

    #[test]
    fn apply_side_bound_fires_and_rearms_at_two_received_timeouts() {
        let mut window = DownloadWindow::new(test_budget());
        let start = Instant::now();
        let bound = test_budget().received_timeout.saturating_mul(2);
        let frontier = hash(0x07);
        let _ = apply_side_bound(&mut window, 7, Some(frontier), true, start);

        let fired = apply_side_bound(&mut window, 7, Some(frontier), true, start + bound);
        assert_eq!(fired, Some(bound));
        assert_eq!(
            apply_side_bound(
                &mut window,
                7,
                Some(frontier),
                true,
                start + bound + Duration::from_secs(1)
            ),
            None
        );
        assert_eq!(
            apply_side_bound(
                &mut window,
                7,
                Some(frontier),
                true,
                start + bound.saturating_mul(2) + Duration::from_secs(1)
            ),
            Some(bound + Duration::from_secs(1))
        );
    }

    #[test]
    fn apply_side_bound_survives_prune_refetch_seams() {
        let mut window = DownloadWindow::new(test_budget());
        let start = Instant::now();
        let bound = test_budget().received_timeout.saturating_mul(2);
        let frontier = hash(0x07);
        let _ = apply_side_bound(&mut window, 7, Some(frontier), true, start);

        assert_eq!(
            apply_side_bound(
                &mut window,
                7,
                Some(frontier),
                true,
                just_below(start, bound, 10)
            ),
            None
        );
        assert_eq!(
            apply_side_bound(
                &mut window,
                7,
                Some(frontier),
                false,
                just_below(start, bound, 9)
            ),
            None
        );
        assert_eq!(
            apply_side_bound(
                &mut window,
                7,
                Some(frontier),
                true,
                start + bound + Duration::from_secs(1)
            ),
            Some(bound + Duration::from_secs(1))
        );
    }

    #[test]
    fn apply_side_bound_resets_on_front_advance() {
        let mut window = DownloadWindow::new(test_budget());
        let start = Instant::now();
        let bound = test_budget().received_timeout.saturating_mul(2);
        let frontier = hash(0x07);
        let _ = apply_side_bound(&mut window, 7, Some(frontier), true, start);
        assert_eq!(
            apply_side_bound(
                &mut window,
                7,
                Some(frontier),
                true,
                just_below(start, bound, 1)
            ),
            None
        );

        let moved = start + bound + Duration::from_secs(1);
        let advanced = hash(0x08);
        assert_eq!(
            apply_side_bound(&mut window, 8, Some(advanced), true, moved),
            None
        );
        assert_eq!(
            apply_side_bound(
                &mut window,
                8,
                Some(advanced),
                true,
                just_below(moved, bound, 1)
            ),
            None
        );
        assert_eq!(
            apply_side_bound(&mut window, 8, Some(advanced), true, moved + bound),
            Some(bound)
        );
    }

    #[test]
    fn apply_side_bound_never_runs_on_idle_frontier_before_first_delivery() {
        let mut window = DownloadWindow::new(test_budget());
        let start = Instant::now();
        let bound = test_budget().received_timeout.saturating_mul(2);
        let frontier = hash(0x07);

        assert_eq!(
            apply_side_bound(&mut window, 7, Some(frontier), false, start),
            None
        );
        let delivered = start + bound + Duration::from_secs(10);
        assert_eq!(
            apply_side_bound(&mut window, 7, Some(frontier), false, delivered),
            None
        );

        assert_eq!(
            apply_side_bound(&mut window, 7, Some(frontier), true, delivered),
            None
        );
        assert_eq!(
            apply_side_bound(
                &mut window,
                7,
                Some(frontier),
                true,
                just_below(delivered, bound, 1)
            ),
            None
        );
        assert_eq!(
            apply_side_bound(&mut window, 7, Some(frontier), true, delivered + bound),
            Some(bound)
        );
    }

    #[test]
    fn apply_side_bound_resets_on_same_height_frontier_replacement() {
        let mut window = DownloadWindow::new(test_budget());
        let start = Instant::now();
        let bound = test_budget().received_timeout.saturating_mul(2);
        let branch_a = hash(0xA1);
        let branch_b = hash(0xB2);

        assert_eq!(
            apply_side_bound(&mut window, 7, Some(branch_a), true, start),
            None
        );
        assert_eq!(
            apply_side_bound(
                &mut window,
                7,
                Some(branch_a),
                true,
                just_below(start, bound, 1)
            ),
            None
        );

        let moved = start + bound + Duration::from_secs(1);
        assert_eq!(
            apply_side_bound(&mut window, 7, Some(branch_b), true, moved),
            None
        );
        assert_eq!(
            apply_side_bound(
                &mut window,
                7,
                Some(branch_b),
                true,
                just_below(moved, bound, 1)
            ),
            None
        );
        assert_eq!(
            apply_side_bound(&mut window, 7, Some(branch_b), true, moved + bound),
            Some(bound)
        );
    }

    fn test_budget() -> SyncBudget {
        SyncBudget {
            max_pending_blocks: 128,
            block_spacing: Duration::from_mins(10),
            max_pending_bytes: usize::MAX,
            max_received_blocks: 128,
            max_received_bytes: usize::MAX,
            max_retained_bytes: usize::MAX,
            max_peer_inflight: 128,
            fanout_peer_inflight: 128,
            min_peers_for_fanout: usize::MAX,
            getdata_batch_limit: 16,
            received_timeout: Duration::from_secs(30),
            stall_timeout_initial: Duration::from_secs(2),
            stall_timeout_max: Duration::from_secs(64),
            staller_cooldown: Duration::from_secs(64),
            pending_timeout_override: None,
        }
        .with_pending_timeout_override(Duration::from_secs(30))
    }

    fn hash(byte: u8) -> Hash256 {
        Hash256::from(TEST_CHAIN[usize::from(byte)].compute_hash())
    }

    #[test]
    fn owned_fetch_preserves_prefix_probe_attempted_owner() {
        let mut window = DownloadWindow::new(test_budget());
        let now = Instant::now();
        let stall_owner = super::PeerSource::for_test_endpoint(staller_addr());
        let compact_peer = super::PeerSource::for_test_endpoint(healthy_addr());
        window.prefix_probe_attempted_owner = Some(stall_owner);

        window.mark_owned_fetch(&mut test_stager(&window), compact_peer, hash(0xf1), 7, now);
        assert_eq!(window.prefix_probe_attempted_owner, Some(stall_owner));
        assert!(window.contains_pending(&hash(0xf1)));

        window.remove_pending(&hash(0xf1), now);
        let request = super::non_empty_request(
            compact_peer,
            vec![super::PeerRequestEntry {
                hash: hash(0xf2),
                height: 8,
            }],
            9,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        window.mark_requested(&test_stager(&window), &request, compact_peer, now);
        assert!(window.prefix_probe_attempted_owner.is_none());
    }

    #[test]
    fn owned_fetch_installs_active_height_below_cursor() {
        let mut window = DownloadWindow::new(SyncBudget {
            max_pending_blocks: 1,
            ..test_budget()
        });
        let now = Instant::now();
        let owner = super::PeerSource::for_test_endpoint(healthy_addr());

        window.mark_owned_fetch(&mut test_stager(&window), owner, hash(0xa1), 9, now);
        assert!(window.contains_pending(&hash(0xa1)));
        window.mark_owned_fetch(&mut test_stager(&window), owner, hash(0xa2), 10, now);
        assert!(!window.contains_pending(&hash(0xa2)));

        let mut window = DownloadWindow::new(test_budget());
        let request = super::non_empty_request(
            owner,
            vec![super::PeerRequestEntry {
                hash: hash(0xb0),
                height: 10,
            }],
            11,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        window.mark_requested(&test_stager(&window), &request, owner, now);
        window.mark_owned_fetch(&mut test_stager(&window), owner, hash(0xb1), 3, now);
        assert!(window.contains_pending(&hash(0xb1)));
        assert_eq!(window.next_request_height, 11);
    }

    #[test]
    fn skipped_item_reissued_after_later_delivery() {
        let mut window = DownloadWindow::new(test_budget());
        let now = Instant::now();
        let owner = test_source(healthy_addr());
        let request = super::non_empty_request(
            owner,
            vec![
                super::PeerRequestEntry {
                    hash: hash(0xd3),
                    height: 3,
                },
                super::PeerRequestEntry {
                    hash: hash(0xd4),
                    height: 4,
                },
                super::PeerRequestEntry {
                    hash: hash(0xd5),
                    height: 5,
                },
            ],
            6,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        window.mark_requested(&test_stager(&window), &request, owner, now);
        let delivered_at = now + Duration::from_secs(1);
        window.mark_received_from(hash(0xd4), 80, Some(owner), delivered_at);
        window.mark_received_from(hash(0xd5), 80, Some(owner), delivered_at);
        assert!(
            window.expire_pending(delivered_at).is_empty(),
            "the earlier item must stay pending before the backoff elapses"
        );
        assert!(window.contains_pending(&hash(0xd3)));
        let past_backoff = now + Duration::from_secs(3);
        assert!(
            !window.owner_download_expired(owner, window.active_downloading_peers(), past_backoff),
            "the 30 s owner override must still hold the owner live"
        );
        let expired = window.expire_pending(past_backoff);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].hash, hash(0xd3));
        assert!(!window.contains_pending(&hash(0xd3)));
    }

    #[test]
    fn silent_item_without_later_delivery_never_expires() {
        let mut window = DownloadWindow::new(test_budget());
        let now = Instant::now();
        let owner = test_source(healthy_addr());
        let request = super::non_empty_request(
            owner,
            vec![super::PeerRequestEntry {
                hash: hash(0xd3),
                height: 3,
            }],
            4,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        window.mark_requested(&test_stager(&window), &request, owner, now);
        let past_backoff = now + Duration::from_secs(3);
        assert!(
            window.expire_pending(past_backoff).is_empty(),
            "a peer busy sending this very block has no later delivery, so the item stays"
        );
        assert!(window.contains_pending(&hash(0xd3)));
    }

    // SYNC-04
    #[test]
    fn last_request_the_owner_left_unanswered_is_reissued_after_a_quiet_backoff() {
        let mut window = DownloadWindow::new(test_budget());
        let now = Instant::now();
        let owner = test_source(healthy_addr());
        let request = super::non_empty_request(
            owner,
            (1..=3)
                .map(|height| super::PeerRequestEntry {
                    hash: hash(height),
                    height: u32::from(height),
                })
                .collect(),
            4,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        window.mark_requested(&test_stager(&window), &request, owner, now);
        let answered_at = now + Duration::from_secs(1);
        window.mark_received_from(hash(1), SMALL_BODY, Some(owner), answered_at);
        window.mark_received_from(hash(2), SMALL_BODY, Some(owner), answered_at);
        assert!(
            window
                .expire_pending(answered_at + Duration::from_millis(1_500))
                .is_empty(),
            "the owner may still be sending its last block inside the backoff"
        );
        let quiet = answered_at + Duration::from_secs(2);
        assert!(
            !window.owner_download_expired(owner, window.active_downloading_peers(), quiet),
            "the 30 s owner override must still hold the owner live"
        );
        let released = window
            .expire_pending(quiet)
            .into_iter()
            .map(|entry| entry.height)
            .collect::<Vec<_>>();
        assert_eq!(released, vec![3]);
    }

    // SYNC-04
    #[test]
    fn trailing_requests_a_quiet_owner_skipped_are_reissued_one_backoff_apart() {
        let mut window = DownloadWindow::new(test_budget());
        let now = Instant::now();
        let owner = test_source(healthy_addr());
        let request = super::non_empty_request(
            owner,
            (1..=4)
                .map(|height| super::PeerRequestEntry {
                    hash: hash(height),
                    height: u32::from(height),
                })
                .collect(),
            5,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        window.mark_requested(&test_stager(&window), &request, owner, now);
        let answered_at = now + Duration::from_secs(1);
        window.mark_received_from(hash(1), SMALL_BODY, Some(owner), answered_at);
        window.mark_received_from(hash(2), SMALL_BODY, Some(owner), answered_at);
        let released_at = |window: &mut DownloadWindow, at: Instant| {
            window
                .expire_pending(at)
                .into_iter()
                .map(|entry| entry.height)
                .collect::<Vec<_>>()
        };
        assert!(released_at(&mut window, answered_at + Duration::from_millis(1_500)).is_empty());
        let first_quiet = answered_at + Duration::from_secs(2);
        assert!(
            !window.owner_download_expired(owner, window.active_downloading_peers(), first_quiet),
            "the 30 s owner override must still hold the owner live"
        );
        assert_eq!(released_at(&mut window, first_quiet), vec![3]);
        assert!(
            released_at(&mut window, first_quiet + Duration::from_secs(1)).is_empty(),
            "the next request waits one more backoff after the previous release"
        );
        assert_eq!(
            released_at(&mut window, first_quiet + Duration::from_secs(2)),
            vec![4]
        );
    }

    // SYNC-04
    #[test]
    fn owner_answer_from_an_older_getdata_does_not_release_its_later_requests() {
        let mut window = DownloadWindow::new(test_budget());
        let owner = test_source(staller_addr());
        let racer = test_source(healthy_addr());
        let now = Instant::now();
        let request = super::non_empty_request(
            owner,
            (1..=4)
                .map(|height| super::PeerRequestEntry {
                    hash: hash(height),
                    height: u32::from(height),
                })
                .collect(),
            5,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        window.mark_requested(&test_stager(&window), &request, owner, now);
        window.mark_received_from(hash(2), SMALL_BODY, Some(racer), now);
        window.requeue_for_retry(&hash(2), Some(2), now);
        let again = super::non_empty_request(
            owner,
            vec![super::PeerRequestEntry {
                hash: hash(2),
                height: 2,
            }],
            5,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        window.mark_requested(&test_stager(&window), &again, owner, now);
        let answered_at = now + Duration::from_secs(2);
        window.mark_received_from(hash(1), SMALL_BODY, Some(owner), answered_at);
        window.mark_received_from(hash(2), SMALL_BODY, Some(owner), answered_at);
        let past_backoff = now + Duration::from_secs(3);
        assert!(
            !window.owner_download_expired(owner, window.active_downloading_peers(), past_backoff),
            "the 30 s owner override must still hold the owner live"
        );
        assert!(
            window.expire_pending(past_backoff).is_empty(),
            "the owner answered its first getdata for height 2 and has not reached heights 3 and 4"
        );
        assert_eq!(window.pending_owner(&hash(3)), Some(owner));
        assert_eq!(window.pending_owner(&hash(4)), Some(owner));
    }

    fn tip_at(tree: &bitcoin_rs_chain::chain::BlockTree, height: u8) -> super::TipSnapshot {
        super::TipSnapshot {
            tip_id: tree
                .lookup(hash(height))
                .unwrap_or_else(|| panic!("test chain holds height {height}")),
            hash: hash(height),
            height: u32::from(height),
            chainwork: bitcoin_rs_consensus::header_rules::ChainWork::from(u64::from(height) + 1),
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        }
    }

    // SYNC-04
    #[test]
    fn in_order_peer_behind_a_deep_queue_gets_each_block_requested_once() {
        const TIP: u8 = 200;
        let mut window = DownloadWindow::new(super::default_sync_budget(Network::Regtest));
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let tip = tip_at(&tree, TIP);
        let owner = test_source(healthy_addr());
        let never_refused = |_: Hash256| false;
        let mut requests = std::collections::HashMap::<Hash256, usize>::new();
        let mut peer_queue = std::collections::VecDeque::new();
        let mut applied = 0_u8;
        let mut now = Instant::now();
        while applied < TIP {
            let mut refusals = super::RefusalFilter::new(&never_refused);
            if let Some(request) = window.next_peer_request(
                &mut stager,
                owner,
                &tip,
                u32::from(applied) + 1,
                u32::from(TIP),
                0,
                &tree,
                now,
                &mut refusals,
            ) {
                for (_, requested) in request.entries() {
                    *requests.entry(requested).or_default() += 1;
                    peer_queue.push_back(requested);
                }
                window.mark_requested(&stager, &request, owner, now);
            }
            let served = peer_queue
                .pop_front()
                .unwrap_or_else(|| panic!("height {} was never requested", applied + 1));
            now += Duration::from_millis(50);
            window.mark_received_from(served, SMALL_BODY, Some(owner), now);
            if served == hash(applied + 1) {
                applied += 1;
            }
        }
        let repeated = (1..=TIP)
            .filter(|height| requests.get(&hash(*height)) != Some(&1))
            .collect::<Vec<_>>();
        assert!(
            repeated.is_empty(),
            "heights requested more than once: {repeated:?}"
        );
    }

    // SYNC-06
    #[test]
    fn stored_prefix_is_skipped_so_the_missing_tail_is_requested() {
        let mut window = DownloadWindow::new(test_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let tip = tip_at(&tree, 12);
        let owner = test_source(healthy_addr());
        window.note_stored_bodies((1..=8u8).map(|height| (hash(height), None)));
        let never_refused = |_: Hash256| false;
        let mut refusals = super::RefusalFilter::new(&never_refused);
        let request = window
            .next_peer_request(
                &mut stager,
                owner,
                &tip,
                1,
                12,
                0,
                &tree,
                Instant::now(),
                &mut refusals,
            )
            .unwrap_or_else(|| panic!("the missing tail must be requested"));
        let heights: Vec<u32> = request.entries().map(|(height, _)| height).collect();
        assert!(
            heights.iter().all(|height| *height >= 9),
            "a stored prefix must not be requested again: {heights:?}"
        );
        assert!(
            heights.contains(&9),
            "the missing tail must be requested: {heights:?}"
        );
    }

    // SYNC-06
    #[test]
    fn forgotten_stored_body_is_requested_again() {
        let mut window = DownloadWindow::new(test_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let tip = tip_at(&tree, 9);
        let owner = test_source(healthy_addr());
        window.note_stored_bodies([(hash(9), None)]);
        window.forget_stored_body(hash(9));
        let never_refused = |_: Hash256| false;
        let mut refusals = super::RefusalFilter::new(&never_refused);
        let request = window
            .next_peer_request(
                &mut stager,
                owner,
                &tip,
                9,
                9,
                0,
                &tree,
                Instant::now(),
                &mut refusals,
            )
            .unwrap_or_else(|| panic!("a forgotten body must be requested"));
        let heights: Vec<u32> = request.entries().map(|(height, _)| height).collect();
        assert_eq!(heights, vec![9]);
    }

    #[test]
    fn retarget_drops_pins_off_the_request_branch() {
        let mut window = DownloadWindow::new(test_budget());
        let mut stager = test_stager(&window);
        let mut tree = test_tree();
        let fork_parent = tree
            .lookup(hash(100))
            .unwrap_or_else(|| panic!("main chain holds height 100"));
        let mut fork_header = TEST_CHAIN[101];
        fork_header.merkle_root = Hash256::from_le_bytes(&[7u8; 32]);
        let fork_id = tree
            .insert_node(
                Some(fork_parent),
                fork_header,
                bitcoin_rs_chain::chain::NodeStatus::HeaderValid,
            )
            .unwrap_or_else(|error| panic!("fork header: {error}"));
        let fork_hash = Hash256::from(fork_header.compute_hash());
        let tip_main = tip_at(&tree, 200);
        let tip_fork = super::TipSnapshot {
            tip_id: fork_id,
            hash: fork_hash,
            height: 101,
            chainwork: bitcoin_rs_consensus::header_rules::ChainWork::from(102u64),
            chain_tx_count: bitcoin_rs_chain::chain::ChainTxCount::UNKNOWN,
        };
        let now = Instant::now();
        window.retarget_request_branch(&mut stager, &tip_main, 90, &tree, now);
        window.note_stored_bodies([(hash(200), None), (fork_hash, None), (hash(95), None)]);
        assert_eq!(window.stored_body_count(), 3);
        window.retarget_request_branch(&mut stager, &tip_fork, 90, &tree, now);
        assert_eq!(window.stored_body_count(), 2);
    }

    // SYNC-06
    #[test]
    fn scan_spans_past_stored_prefix_to_the_missing_tail() {
        let mut window = DownloadWindow::new(test_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let tip = tip_at(&tree, 17);
        let owner = test_source(healthy_addr());
        window.note_stored_bodies((1..=16u8).map(|height| (hash(height), None)));
        let never_refused = |_: Hash256| false;
        let mut refusals = super::RefusalFilter::new(&never_refused);
        let request = window
            .next_peer_request(
                &mut stager,
                owner,
                &tip,
                1,
                17,
                0,
                &tree,
                Instant::now(),
                &mut refusals,
            )
            .unwrap_or_else(|| panic!("the scan must span past the stored prefix"));
        let heights: Vec<u32> = request.entries().map(|(height, _)| height).collect();
        assert_eq!(heights, vec![17]);
    }

    // SYNC-04
    #[test]
    fn timed_out_request_below_the_request_start_is_not_reissued() {
        let mut window = DownloadWindow::new(test_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let tip = tip_at(&tree, 3);
        let owner = test_source(staller_addr());
        let alternate = test_source(healthy_addr());
        let now = Instant::now();
        let request = super::non_empty_request(
            owner,
            (1..=3)
                .map(|height| super::PeerRequestEntry {
                    hash: hash(height),
                    height: u32::from(height),
                })
                .collect(),
            4,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        window.mark_requested(&stager, &request, owner, now);
        let never_refused = |_: Hash256| false;
        let mut refusals = super::RefusalFilter::new(&never_refused);
        let reissued = window
            .next_peer_request(
                &mut stager,
                alternate,
                &tip,
                3,
                3,
                0,
                &tree,
                now + Duration::from_secs(31),
                &mut refusals,
            )
            .map(|request| {
                request
                    .entries()
                    .map(|(height, _)| height)
                    .collect::<Vec<_>>()
            });
        assert_eq!(reissued, Some(vec![3]));
    }

    // SYNC-04
    #[test]
    fn owner_answer_to_a_block_another_peer_staged_releases_only_the_skipped_request() {
        let mut window = DownloadWindow::new(test_budget());
        let owner = test_source(staller_addr());
        let racer = test_source(healthy_addr());
        let now = Instant::now();
        let request = super::non_empty_request(
            owner,
            (1..=3)
                .map(|height| super::PeerRequestEntry {
                    hash: hash(height),
                    height: u32::from(height),
                })
                .collect(),
            4,
        )
        .unwrap_or_else(|| panic!("non-empty request"));
        window.mark_requested(&test_stager(&window), &request, owner, now);
        let staged_at = now + Duration::from_secs(1);
        let answered = window.mark_received_from(hash(2), SMALL_BODY, None, staged_at);
        window.credit_delivery_from(hash(2), racer, answered, staged_at);
        window.credit_duplicate_delivery(hash(2), racer, staged_at);
        let past_backoff = now + Duration::from_secs(3);
        assert!(
            window.expire_pending(past_backoff).is_empty(),
            "a body from the peer that staged the block proves nothing about the owner's queue"
        );
        window.credit_duplicate_delivery(hash(2), owner, past_backoff);
        assert!(
            !window.owner_download_expired(owner, window.active_downloading_peers(), past_backoff),
            "the 30 s owner override must still hold the owner live"
        );
        let released = window
            .expire_pending(past_backoff)
            .into_iter()
            .map(|entry| entry.height)
            .collect::<Vec<_>>();
        assert_eq!(
            released,
            vec![1],
            "the owner answered height 2, so it skipped height 1 and still queues height 3"
        );
        assert_eq!(window.pending_owner(&hash(3)), Some(owner));
    }

    #[test]
    fn fanout_eligibility_requires_block_service_flags() {
        use bitcoin_rs_p2p::{PeerCounters, PeerEndpoint, PeerInfo, PeerRemote};
        use std::net::{IpAddr, Ipv4Addr};

        fn peer(services: u64, inbound: bool) -> PeerInfo {
            let addr =
                PeerRemote::Endpoint(PeerEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8333));
            PeerInfo {
                addr,
                endpoint: addr.endpoint(),
                network: addr.network().into(),
                version: 70_016,
                wtxid_relay: false,
                relay_transactions: true,
                compact_block_relay: false,
                send_headers: false,
                services,
                user_agent: String::from("/test/"),
                start_height: 0,
                best_known_height: 0,
                conn_time: 0,
                inbound,
                addr_bind: bitcoin_rs_p2p::TransportRemote::new(
                    addr.endpoint()
                        .and_then(bitcoin_rs_p2p::PeerEndpoint::socket_addr)
                        .unwrap_or_else(|| panic!("expected IP fixture")),
                ),
                time_offset: 0,
                counters: std::sync::Arc::new(PeerCounters::default()),
                transport: bitcoin_rs_p2p::TransportProtocol::V1,
            }
        }

        fn policy(requested_height: u32) -> super::BlockDownloadPolicy {
            super::BlockDownloadPolicy {
                ibd: crate::p2p::sync::test_support::synced_ibd_latch(),
                requested_height,
                network: Network::Regtest,
            }
        }

        const WITNESS: u64 = 1_u64 << 3;
        const NETWORK: u64 = 1_u64;
        const LIMITED: u64 = 1_u64 << 10;
        assert!(!super::statically_fanout_eligible(
            &peer(WITNESS, false),
            &policy(0)
        ));
        assert!(super::statically_fanout_eligible(
            &peer(WITNESS | NETWORK, false),
            &policy(0)
        ));
        assert!(super::statically_fanout_eligible(
            &peer(WITNESS | LIMITED, false),
            &policy(0)
        ));
        assert!(!super::statically_fanout_eligible(
            &peer(WITNESS | NETWORK, true),
            &policy(0)
        ));
        assert!(!super::statically_fanout_eligible(
            &peer(NETWORK, false),
            &policy(0)
        ));
    }

    // SYNC-04
    #[test]
    fn stalled_seeded_front_hedges_and_demotes_slow_owner_when_alternate_wins() {
        let t0 = Instant::now();
        let mut budget = stall_budget();
        budget.stall_timeout_max = Duration::from_secs(64);
        let mut window = DownloadWindow::new(budget);
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let slow = test_source(staller_addr());
        let fast = test_source(healthy_addr());
        window.seed_front_cadence_for_test(20_000, t0);

        insert_pending(&mut window, slow, hash(0x01), 1, t0);
        for (byte, height) in [(0x02_u8, 2_u32), (0x03, 3), (0x04, 4)] {
            insert_pending(&mut window, fast, hash(byte), height, t0);
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, t0);
        }

        let ctx = super::BlockedContext {
            next_apply_height: Some(1),
            frontier_hash: Some(hash(0x01)),
            apply_side_busy: false,
        };
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, t0),
            super::BlockedDecision::None
        );
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, t0 + Duration::from_secs(2)),
            super::BlockedDecision::HedgeColdFront {
                owner: slow,
                front_hash: hash(0x01),
            }
        );
        window.confirm_cold_front_hedge(slow, fast, hash(0x01));
        let delivered_at = t0 + Duration::from_secs(10);
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, delivered_at),
            super::BlockedDecision::None
        );

        window.mark_received_from(hash(0x01), 80, Some(fast), delivered_at);
        assert!(window.peer_in_staller_cooldown(slow, delivered_at));
        assert_eq!(window.peer_priority_key(slow, delivered_at).0, 1);
        assert_eq!(window.peer_priority_key(fast, delivered_at).0, 0);
        assert_eq!(
            window.preferred_peer(),
            None,
            "a warm hedge win must not pin request selection to one peer"
        );
    }

    // SYNC-04
    #[test]
    fn locally_dropped_owner_late_body_clears_warm_debt_without_credit() {
        let t0 = Instant::now();
        let mut budget = stall_budget();
        budget.stall_timeout_max = Duration::from_secs(64);
        let mut window = DownloadWindow::new(budget);
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let slow = test_source(staller_addr());
        let fast = test_source(healthy_addr());
        window.seed_front_cadence_for_test(5_000, t0);

        insert_pending(&mut window, slow, hash(0x01), 1, t0);
        for (byte, height) in [(0x02_u8, 2_u32), (0x03, 3), (0x04, 4)] {
            insert_pending(&mut window, fast, hash(byte), height, t0);
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, t0);
        }
        let ctx = super::BlockedContext {
            next_apply_height: Some(1),
            frontier_hash: Some(hash(0x01)),
            apply_side_busy: false,
        };
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, t0),
            super::BlockedDecision::None
        );
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, t0 + Duration::from_secs(2)),
            super::BlockedDecision::HedgeColdFront {
                owner: slow,
                front_hash: hash(0x01),
            }
        );
        window.confirm_cold_front_hedge(slow, fast, hash(0x01));
        window.mark_received_from(hash(0x01), 80, Some(fast), t0 + Duration::from_secs(5));
        assert!(
            window.hedge_body_request(slow, hash(0x01)).is_some(),
            "the alternate win must record the original owner's unanswered debt"
        );
        assert_eq!(window.pending_owner(&hash(0x01)), None);

        let dropped_at = t0 + Duration::from_secs(6);
        assert!(
            window.release_locally_dropped_body(slow, hash(0x01), dropped_at),
            "a locally shed late reply from the debtor must release the matching debt"
        );
        assert!(window.hedge_body_request(slow, hash(0x01)).is_none());
        assert!(
            !window.owner_answers.contains_key(&slow),
            "the shed body must not earn delivery credit"
        );
        assert!(window.completed_elsewhere.get(&hash(0x01)).is_none());

        for secs in [10_u64, 11, 12] {
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, t0 + Duration::from_secs(secs)),
                super::BlockedDecision::None,
                "a shed reply must never convict its sender"
            );
        }
        assert!(
            window.peer_in_staller_cooldown(slow, dropped_at),
            "the hedge loss cooldown must survive the shed reply"
        );
    }

    // SYNC-04
    #[test]
    fn warm_hedge_win_convicts_silent_owner_at_the_stall_timeout() {
        let t0 = Instant::now();
        let mut budget = stall_budget();
        budget.stall_timeout_max = Duration::from_secs(64);
        let mut window = DownloadWindow::new(budget);
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let slow = test_source(staller_addr());
        let fast = test_source(healthy_addr());
        window.seed_front_cadence_for_test(5_000, t0);

        insert_pending(&mut window, slow, hash(0x01), 1, t0);
        for (byte, height) in [(0x02_u8, 2_u32), (0x03, 3), (0x04, 4)] {
            insert_pending(&mut window, fast, hash(byte), height, t0);
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, t0);
        }

        let ctx = super::BlockedContext {
            next_apply_height: Some(1),
            frontier_hash: Some(hash(0x01)),
            apply_side_busy: false,
        };
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, t0),
            super::BlockedDecision::None
        );
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, t0 + Duration::from_secs(2)),
            super::BlockedDecision::HedgeColdFront {
                owner: slow,
                front_hash: hash(0x01),
            }
        );
        window.confirm_cold_front_hedge(slow, fast, hash(0x01));
        window.mark_received_from(hash(0x01), 80, Some(fast), t0 + Duration::from_secs(5));

        for secs in [5_u64, 9] {
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, t0 + Duration::from_secs(secs)),
                super::BlockedDecision::None,
                "the hedge win must not convict before the stall timeout elapses"
            );
        }
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, t0 + Duration::from_secs(10)),
            super::BlockedDecision::None,
            "a due unanswered stall is observed once before it convicts"
        );
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, t0 + Duration::from_secs(11)),
            super::BlockedDecision::Blame {
                owner: slow,
                reason: super::BlameReason::Staller,
            }
        );
        assert_eq!(
            window.observe_blocked(ctx, &stager, &tree, t0 + Duration::from_secs(12)),
            super::BlockedDecision::None
        );
    }

    // P2P-05, SYNC-04
    #[test]
    fn warm_front_retarget_keeps_only_the_shared_request_and_its_current_offer()
    -> crate::test_support::TestResult {
        use super::TipSnapshot;
        use bitcoin_rs_chain::chain::NodeStatus;
        #[derive(Clone, Copy, Debug)]
        enum Retarget {
            Shared,
            LeftBranch,
            AlternateReplaced,
            AlreadyApplied,
        }

        let t0 = Instant::now();
        let front = hash(1);
        let owner = test_source(staller_addr());
        let alternate = test_source(healthy_addr());
        let third = test_source(peer_addr(3));
        for case in [
            Retarget::Shared,
            Retarget::LeftBranch,
            Retarget::AlternateReplaced,
            Retarget::AlreadyApplied,
        ] {
            let mut window = DownloadWindow::new(stall_budget());
            let mut stager = test_stager(&window);
            let mut tree = test_tree();
            let old_id = tree.lookup(hash(4)).ok_or("missing old target")?;
            let snapshot = |tree: &super::BlockTree,
                            tip_id|
             -> Result<TipSnapshot, crate::test_support::TestError> {
                let node = tree.node(tip_id)?;
                Ok(TipSnapshot {
                    tip_id,
                    hash: node.hash,
                    height: node.height,
                    chainwork: node.chainwork,
                    chain_tx_count: node.chain_tx_count,
                })
            };
            let old = snapshot(&tree, old_id)?;
            window.retarget_request_branch(&mut stager, &old, 1, &tree, t0);
            window.seed_front_cadence_for_test(5_000, t0);
            insert_pending(&mut window, owner, front, 1, t0);
            for height in 2..=4_u8 {
                let body = hash(height);
                insert_pending(&mut window, third, body, u32::from(height), t0);
                receive_staged(&mut window, &mut stager, body, SMALL_BODY, t0);
            }
            let ctx = BlockedContext {
                next_apply_height: Some(1),
                frontier_hash: Some(front),
                apply_side_busy: false,
            };
            let offered_at = t0 + Duration::from_secs(2);
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, t0),
                BlockedDecision::None
            );
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, offered_at),
                BlockedDecision::HedgeColdFront {
                    owner,
                    front_hash: front
                }
            );
            window.confirm_cold_front_hedge(owner, alternate, front);
            assert!(window.hedge_offered(alternate, &front));

            let shared_height = if matches!(case, Retarget::LeftBranch) {
                0_u8
            } else {
                1_u8
            };
            let mut parent = tree
                .lookup(hash(shared_height))
                .ok_or("missing fork point")?;
            let mut header = TEST_CHAIN[usize::from(shared_height)];
            for _ in shared_height..5 {
                header.prev_blockhash = header.compute_hash();
                header.time += 1;
                header.nonce = header.nonce.wrapping_add(1);
                parent = tree.insert_node(Some(parent), header, NodeStatus::HeaderValid)?;
            }
            let target = snapshot(&tree, parent)?;
            assert!(target.chainwork > old.chainwork);
            let replacement = if matches!(case, Retarget::AlternateReplaced) {
                let replacement = test_source(healthy_addr());
                window.retain_owned_by(|source| [owner, replacement, third].contains(source));
                Some(replacement)
            } else {
                None
            };

            let applied = matches!(case, Retarget::AlreadyApplied);
            let still_needed = !matches!(case, Retarget::LeftBranch | Retarget::AlreadyApplied);
            let at = t0 + Duration::from_secs(4);
            if applied {
                let applied_front =
                    snapshot(&tree, tree.lookup(front).ok_or("missing applied front")?)?;
                window.reconcile_warm_hedge_branch(
                    Some(&target),
                    Some(&applied_front),
                    &tree,
                    None,
                    at,
                );
            }
            window.retarget_request_branch(
                &mut stager,
                &target,
                if applied { 2 } else { 1 },
                &tree,
                at,
            );
            assert_eq!(window.pending_owner(&front), still_needed.then_some(owner));
            assert_eq!(
                window.hedge_offered(alternate, &front),
                matches!(case, Retarget::Shared),
                "a queued alternate offer must survive a retarget at a shared pending front ({case:?})"
            );
            if let Some(replacement) = replacement {
                assert!(!window.hedge_offered(replacement, &front));
            }
            if !applied {
                let sender = if matches!(case, Retarget::Shared) {
                    alternate
                } else {
                    third
                };
                window.mark_received_from(front, SMALL_BODY, Some(sender), at);
            }
            let ctx = BlockedContext {
                next_apply_height: None,
                frontier_hash: None,
                apply_side_busy: false,
            };
            let due = t0 + Duration::from_secs(12);
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, due),
                BlockedDecision::None
            );
            let expected = if matches!(case, Retarget::LeftBranch) {
                BlockedDecision::None
            } else {
                BlockedDecision::Blame {
                    owner,
                    reason: BlameReason::Staller,
                }
            };
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, due),
                expected,
                "retarget must preserve silence only for a confirmed front completed on the selected ancestry ({case:?})"
            );
        }
        Ok(())
    }

    // P2P-05, SYNC-04
    #[test]
    fn retarget_after_alternate_delivery_filters_debt_by_selected_ancestry()
    -> crate::test_support::TestResult {
        use super::TipSnapshot;
        use bitcoin_rs_chain::chain::NodeStatus;

        let t0 = Instant::now();
        for shared in [true, false] {
            let mut window = DownloadWindow::new(stall_budget());
            let mut stager = test_stager(&window);
            let mut tree = test_tree();
            let front = hash(1);
            let owner = test_source(staller_addr());
            let alternate = test_source(healthy_addr());
            let third = test_source(peer_addr(3));
            let old_id = tree.lookup(hash(4)).ok_or("missing old target")?;
            let snapshot = |tree: &super::BlockTree,
                            tip_id|
             -> Result<TipSnapshot, crate::test_support::TestError> {
                let node = tree.node(tip_id)?;
                Ok(TipSnapshot {
                    tip_id,
                    hash: node.hash,
                    height: node.height,
                    chainwork: node.chainwork,
                    chain_tx_count: node.chain_tx_count,
                })
            };
            let old = snapshot(&tree, old_id)?;
            window.retarget_request_branch(&mut stager, &old, 1, &tree, t0);
            window.seed_front_cadence_for_test(5_000, t0);
            insert_pending(&mut window, owner, front, 1, t0);
            for height in 2..=4_u8 {
                let body = hash(height);
                insert_pending(&mut window, third, body, u32::from(height), t0);
                receive_staged(&mut window, &mut stager, body, SMALL_BODY, t0);
            }
            let ctx = BlockedContext {
                next_apply_height: Some(1),
                frontier_hash: Some(front),
                apply_side_busy: false,
            };
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, t0),
                BlockedDecision::None
            );
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, t0 + Duration::from_secs(2)),
                BlockedDecision::HedgeColdFront {
                    owner,
                    front_hash: front
                }
            );
            window.confirm_cold_front_hedge(owner, alternate, front);
            let delivered_at = t0 + Duration::from_secs(4);
            window.mark_received_from(front, SMALL_BODY, Some(alternate), delivered_at);
            assert!(
                window.hedge_body_request(owner, front).is_some(),
                "the alternate win must record the debt before the retarget"
            );

            let shared_height = if shared { 1_u8 } else { 0_u8 };
            let mut parent = tree
                .lookup(hash(shared_height))
                .ok_or("missing fork point")?;
            let mut header = TEST_CHAIN[usize::from(shared_height)];
            for _ in shared_height..5 {
                header.prev_blockhash = header.compute_hash();
                header.time += 1;
                header.nonce = header.nonce.wrapping_add(1);
                parent = tree.insert_node(Some(parent), header, NodeStatus::HeaderValid)?;
            }
            let target = snapshot(&tree, parent)?;
            assert!(target.chainwork > old.chainwork);
            let retarget_at = t0 + Duration::from_secs(5);
            window.retarget_request_branch(&mut stager, &target, 1, &tree, retarget_at);
            assert_eq!(
                window.hedge_body_request(owner, front).is_some(),
                shared,
                "a retarget must keep debt only for a shared ancestor"
            );

            let idle = BlockedContext {
                next_apply_height: None,
                frontier_hash: None,
                apply_side_busy: false,
            };
            let due = t0 + Duration::from_secs(12);
            assert_eq!(
                window.observe_blocked(idle, &stager, &tree, due),
                BlockedDecision::None
            );
            let expected = if shared {
                BlockedDecision::Blame {
                    owner,
                    reason: BlameReason::Staller,
                }
            } else {
                BlockedDecision::None
            };
            assert_eq!(
                window.observe_blocked(idle, &stager, &tree, due),
                expected,
                "a retarget must not convict the owner for a block off the selected branch"
            );
        }
        Ok(())
    }

    // P2P-05, SYNC-04
    #[test]
    fn every_due_warm_debt_survives_backoff_from_the_first_conviction() {
        let t0 = Instant::now();
        let at = t0 + Duration::from_secs(11);
        let first = test_source(staller_addr());
        let second = test_source(peer_addr(3));
        for answered in [false, true] {
            let mut budget = stall_budget();
            budget.stall_timeout_max = Duration::from_secs(64);
            let mut window = DownloadWindow::new(budget);
            window.seed_front_cadence_for_test(5_000, t0);
            window.unanswered_stalls.insert(
                (first, hash(1)),
                super::UnansweredStall {
                    since: t0,
                    observed: false,
                },
            );
            window.unanswered_stalls.insert(
                (second, hash(2)),
                super::UnansweredStall {
                    since: t0 + Duration::from_secs(1),
                    observed: false,
                },
            );
            let stager = test_stager(&window);
            let tree = test_tree();
            let ctx = super::BlockedContext {
                next_apply_height: None,
                frontier_hash: None,
                apply_side_busy: false,
            };
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, at),
                super::BlockedDecision::None
            );
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, at),
                super::BlockedDecision::Blame {
                    owner: first,
                    reason: super::BlameReason::Staller
                }
            );
            assert!(window.stall_timeout() > at.duration_since(t0));
            if answered {
                window.note_request_answered(second, hash(2), at);
            }
            let expected = if answered {
                super::BlockedDecision::None
            } else {
                super::BlockedDecision::Blame {
                    owner: second,
                    reason: super::BlameReason::Staller,
                }
            };
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, at),
                expected,
                "a backoff raised by the first conviction cannot reopen another due debt"
            );
        }
    }

    // P2P-05, SYNC-04
    #[test]
    fn warm_hedge_observed_debt_survives_unrelated_cadence_growth() {
        let t0 = Instant::now();
        let winner_at = t0 + Duration::from_secs(2);
        let due_at = t0 + Duration::from_secs(10);
        let next_at = due_at + Duration::from_millis(100);
        let slow = test_source(staller_addr());
        let fast = test_source(healthy_addr());
        let tree = test_tree();
        let front = hash(0x01);
        for answered in [false, true] {
            let mut budget = stall_budget();
            budget.stall_timeout_max = Duration::from_secs(64);
            let mut window = DownloadWindow::new(budget);
            let mut stager = test_stager(&window);
            window.seed_front_cadence_for_test(5_000, t0);
            insert_pending(&mut window, slow, front, 1, t0);
            for (byte, height) in [(0x02_u8, 2_u32), (0x03, 3), (0x04, 4)] {
                insert_pending(&mut window, fast, hash(byte), height, t0);
                receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, t0);
            }
            let ctx = super::BlockedContext {
                next_apply_height: Some(1),
                frontier_hash: Some(front),
                apply_side_busy: false,
            };
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, t0),
                super::BlockedDecision::None
            );
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, winner_at),
                super::BlockedDecision::HedgeColdFront {
                    owner: slow,
                    front_hash: front
                }
            );
            window.confirm_cold_front_hedge(slow, fast, front);
            window.mark_received_from(front, 80, Some(fast), winner_at);
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, due_at),
                super::BlockedDecision::None
            );

            let following = hash(0x05);
            insert_pending(&mut window, fast, following, 5, winner_at);
            window.mark_received_from(following, 80, Some(fast), next_at);
            assert!(window.stall_decay_floor() > next_at.duration_since(t0));
            assert!(window.hedge_body_request(slow, front).is_some());
            if answered {
                window.note_request_answered(slow, front, next_at);
            }
            let expected = if answered {
                super::BlockedDecision::None
            } else {
                super::BlockedDecision::Blame {
                    owner: slow,
                    reason: super::BlameReason::Staller,
                }
            };
            assert_eq!(
                window.observe_blocked(ctx, &stager, &tree, next_at),
                expected,
                "only a qualifying answer cancels an armed debt"
            );
            assert!(window.hedge_body_request(slow, front).is_none());
        }
    }

    // SYNC-04
    #[test]
    fn owed_hedge_body_matches_every_unanswered_hedge_and_the_live_race() {
        let t0 = Instant::now();
        let mut window = DownloadWindow::new(stall_budget());
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let slow = test_source(staller_addr());
        let fast = test_source(healthy_addr());
        window.seed_front_cadence_for_test(20_000, t0);
        insert_pending(&mut window, slow, hash(0x01), 1, t0);
        for (byte, height) in [(0x02_u8, 2_u32), (0x03, 3), (0x04, 4)] {
            insert_pending(&mut window, fast, hash(byte), height, t0);
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, t0);
        }
        let front = |height| super::BlockedContext {
            next_apply_height: Some(height),
            frontier_hash: None,
            apply_side_busy: false,
        };

        let _ = window.observe_blocked(front(1), &stager, &tree, t0);
        assert_eq!(
            window.observe_blocked(front(1), &stager, &tree, t0 + Duration::from_secs(2)),
            super::BlockedDecision::HedgeColdFront {
                owner: slow,
                front_hash: hash(0x01),
            }
        );
        window.confirm_cold_front_hedge(slow, fast, hash(0x01));
        window.mark_received_from(hash(0x01), 80, Some(fast), t0 + Duration::from_secs(5));
        assert!(window.hedge_body_request(slow, hash(0x01)).is_some());
        assert!(window.hedge_body_request(fast, hash(0x01)).is_none());
        assert!(window.hedge_body_request(slow, hash(0x05)).is_none());

        let second = t0 + Duration::from_secs(6);
        insert_pending(&mut window, slow, hash(0x05), 5, second);
        insert_pending(&mut window, fast, hash(0x06), 6, second);
        receive_staged(&mut window, &mut stager, hash(0x06), SMALL_BODY, second);
        let _ = window.observe_blocked(front(5), &stager, &tree, second);
        assert_eq!(
            window.observe_blocked(front(5), &stager, &tree, second + Duration::from_secs(2)),
            super::BlockedDecision::HedgeColdFront {
                owner: slow,
                front_hash: hash(0x05),
            }
        );
        window.confirm_cold_front_hedge(slow, fast, hash(0x05));
        assert_eq!(
            window.hedge_body_request(slow, hash(0x05)),
            Some(super::HedgeBodyRequest::WarmRace),
            "a live race is owed beside an older unanswered hedge"
        );
        window.mark_received_from(hash(0x05), 80, Some(fast), second + Duration::from_secs(5));
        assert!(window.hedge_body_request(slow, hash(0x05)).is_some());
        assert!(window.hedge_body_request(slow, hash(0x01)).is_some());

        window.note_request_answered(slow, hash(0x01), second + Duration::from_secs(6));
        assert!(window.hedge_body_request(slow, hash(0x01)).is_none());
        assert!(window.hedge_body_request(slow, hash(0x05)).is_none());
    }

    #[test]
    fn staller_strikes_expire_after_decay_window() {
        let t0 = Instant::now();
        let budget = stall_budget();
        let mut window = DownloadWindow::new(budget);
        let struck = test_source(staller_addr());
        let clean = test_source(healthy_addr());
        window.mark_peer_unresponsive(struck, t0);
        assert!(window.peer_priority_key(clean, t0) < window.peer_priority_key(struck, t0));

        let decay = budget
            .staller_cooldown
            .saturating_mul(super::STALLER_STRIKE_DECAY_COOLDOWNS);
        let expired = t0 + decay;
        assert_eq!(
            window.peer_priority_key(struck, expired).0,
            0,
            "an old strike must not demote a peer for the whole process life"
        );
        window.mark_peer_unresponsive(clean, expired);
        assert!(
            !window
                .staller_strikes
                .contains_key(&super::StallerKey::from(struck)),
            "expired strikes are pruned on the next record"
        );
    }

    #[test]
    fn full_strike_table_records_new_staller_by_evicting_weakest() {
        let t0 = Instant::now();
        let mut window = DownloadWindow::new(stall_budget());
        let repeat = test_source(staller_addr());
        window.mark_peer_unresponsive(repeat, t0);
        window.mark_peer_unresponsive(repeat, t0);
        for idx in 1..super::MAX_STALLER_STRIKES_TRACKED {
            let port = u16::try_from(idx).unwrap_or(u16::MAX);
            let filler = test_source(bitcoin_rs_p2p::PeerEndpoint::Ip(
                std::net::SocketAddr::from(([10, 1, 0, 1], port)),
            ));
            window.mark_peer_unresponsive(filler, t0);
        }
        assert_eq!(
            window.staller_strikes.len(),
            super::MAX_STALLER_STRIKES_TRACKED
        );

        let newcomer = test_source(healthy_addr());
        let clean = test_source(peer_addr(3));
        window.mark_peer_unresponsive(newcomer, t0);
        assert_eq!(
            window.staller_strikes.len(),
            super::MAX_STALLER_STRIKES_TRACKED
        );
        assert_eq!(window.peer_priority_key(newcomer, t0).0, 1);
        assert_eq!(window.peer_priority_key(repeat, t0).0, 2);
        assert!(window.peer_priority_key(clean, t0) < window.peer_priority_key(newcomer, t0));
    }

    #[test]
    fn stalled_front_hedge_offers_stop_at_cap_without_confirmation() {
        let t0 = Instant::now();
        let mut budget = stall_budget();
        budget.stall_timeout_max = Duration::from_secs(64);
        let mut window = DownloadWindow::new(budget);
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let slow = test_source(staller_addr());
        let fast = test_source(healthy_addr());
        window.seed_front_cadence_for_test(20_000, t0);
        insert_pending(&mut window, slow, hash(0x01), 1, t0);
        for (byte, height) in [(0x02_u8, 2_u32), (0x03, 3), (0x04, 4)] {
            insert_pending(&mut window, fast, hash(byte), height, t0);
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, t0);
        }
        let ctx = super::BlockedContext {
            next_apply_height: Some(1),
            frontier_hash: Some(hash(0x01)),
            apply_side_busy: false,
        };
        let hedge = super::BlockedDecision::HedgeColdFront {
            owner: slow,
            front_hash: hash(0x01),
        };
        let mut offers = 0_usize;
        for secs in 0..=16_u64 {
            if window.observe_blocked(ctx, &stager, &tree, t0 + Duration::from_secs(secs)) == hedge
            {
                offers += 1;
            }
        }
        assert_eq!(
            usize::from(super::MAX_STALLED_FRONT_HEDGES_PER_EPISODE),
            offers,
            "offers without an alternate must still count against the cap"
        );
    }

    #[test]
    fn new_stall_episode_on_same_front_rearms_hedge_budget() {
        let t0 = Instant::now();
        let mut budget = stall_budget();
        budget.stall_timeout_max = Duration::from_secs(64);
        let mut window = DownloadWindow::new(budget);
        let mut stager = test_stager(&window);
        let tree = test_tree();
        let slow = test_source(staller_addr());
        let fast = test_source(healthy_addr());
        window.seed_front_cadence_for_test(20_000, t0);
        insert_pending(&mut window, slow, hash(0x01), 1, t0);
        for (byte, height) in [(0x02_u8, 2_u32), (0x03, 3), (0x04, 4)] {
            insert_pending(&mut window, fast, hash(byte), height, t0);
            receive_staged(&mut window, &mut stager, hash(byte), SMALL_BODY, t0);
        }
        let ctx = super::BlockedContext {
            next_apply_height: Some(1),
            frontier_hash: Some(hash(0x01)),
            apply_side_busy: false,
        };
        let busy = super::BlockedContext {
            apply_side_busy: true,
            ..ctx
        };
        let hedge = super::BlockedDecision::HedgeColdFront {
            owner: slow,
            front_hash: hash(0x01),
        };
        let count_offers = |window: &mut DownloadWindow, start: Instant| {
            (0..=12_u64)
                .filter(|secs| {
                    window.observe_blocked(ctx, &stager, &tree, start + Duration::from_secs(*secs))
                        == hedge
                })
                .count()
        };
        let cap = usize::from(super::MAX_STALLED_FRONT_HEDGES_PER_EPISODE);
        assert_eq!(count_offers(&mut window, t0), cap);

        let reset_at = t0 + Duration::from_secs(13);
        let _ = window.observe_blocked(busy, &stager, &tree, reset_at);
        assert_eq!(
            count_offers(&mut window, reset_at + Duration::from_secs(1)),
            cap,
            "a fresh stall episode must not inherit the previous episode's attempts"
        );
    }

    mod scripted {
        use super::{healthy_addr, staller_addr, test_budget, test_source};
        use crate::p2p::block_stager::StagedBlock;
        use crate::p2p::download_window::{
            BlockStager, BlockedContext, BlockedDecision, Clock, DownloadWindow, RefusalFilter,
            StagedDelivery, SyncBudget,
        };
        use bitcoin_rs_chain::chain::{
            BlockTree, NodeId, NodeStatus, TipSnapshot, regtest_fixture, validate_pow,
        };
        use bitcoin_rs_consensus::primitives::{
            Block, BlockImage, Hash256, Header, Network, Script,
        };
        use bitcoin_rs_consensus::{BlockRuleContext, check_image_body_binding};
        use bitcoin_rs_p2p::connection::PeerSource;
        use std::time::{Duration, Instant};

        const OWNER: usize = 0;
        const ALTERNATE: usize = 1;
        const TICK: Duration = Duration::from_secs(1);

        #[derive(Clone, Copy)]
        struct ManualClock(Instant);

        impl Clock for ManualClock {
            fn now(&self) -> Instant {
                self.0
            }
        }

        struct FakePeer {
            source: PeerSource,
            connected: bool,
            requests: Vec<Hash256>,
        }

        struct DownloadScript {
            clock: ManualClock,
            window: DownloadWindow,
            stager: BlockStager,
            tree: BlockTree,
            peers: [FakePeer; 2],
        }

        impl DownloadScript {
            fn new(budget: SyncBudget) -> Self {
                Self {
                    clock: ManualClock(Instant::now()),
                    window: DownloadWindow::new(budget),
                    stager: BlockStager::new(budget),
                    tree: BlockTree::new(),
                    peers: [staller_addr(), healthy_addr()].map(|addr| FakePeer {
                        source: test_source(addr),
                        connected: true,
                        requests: Vec::new(),
                    }),
                }
            }

            fn record_header(&mut self, parent: Option<NodeId>, header: Header) -> TipSnapshot {
                let hash = Hash256::from(header.compute_hash());
                validate_pow(&header, hash, Network::Regtest)
                    .unwrap_or_else(|err| panic!("fixture header pow: {err}"));
                let tip_id = self
                    .tree
                    .insert_node(parent, header, NodeStatus::HeaderValid)
                    .unwrap_or_else(|err| panic!("fixture header: {err}"));
                let node = self
                    .tree
                    .node(tip_id)
                    .unwrap_or_else(|err| panic!("fixture node: {err}"));
                TipSnapshot {
                    tip_id,
                    height: node.height,
                    chainwork: node.chainwork,
                    hash: node.hash,
                    chain_tx_count: node.chain_tx_count,
                }
            }

            fn append(&mut self, parent: &TipSnapshot, time_offset: u32) -> (TipSnapshot, Block) {
                let height = parent.height + 1;
                let block = regtest_fixture::mined_regtest_child_at_time(
                    parent.hash.into(),
                    regtest_fixture::genesis_time() + height + time_offset,
                    height,
                )
                .unwrap_or_else(|err| panic!("fixture block: {err}"));
                (self.record_header(Some(parent.tip_id), block.header), block)
            }

            fn append_padded(
                &mut self,
                parent: &TipSnapshot,
                pad_bytes: usize,
            ) -> (TipSnapshot, Block) {
                let height = parent.height + 1;
                let mut coinbase = regtest_fixture::coinbase(height);
                if pad_bytes > 0 {
                    coinbase.outputs[0].script_pubkey = Script::from_bytes(vec![0; pad_bytes]);
                }
                let block = regtest_fixture::mined_block_with_prev_hash(
                    parent.hash.into(),
                    height,
                    vec![coinbase],
                )
                .unwrap_or_else(|err| panic!("fixture block: {err}"));
                (self.record_header(Some(parent.tip_id), block.header), block)
            }

            fn request(&mut self, peer: usize, tip: &TipSnapshot, frontier: u32, peer_height: u32) {
                let peer = &mut self.peers[peer];
                assert!(peer.connected);
                let source = peer.source;
                if let Some(request) = self.window.next_peer_request(
                    &mut self.stager,
                    source,
                    tip,
                    frontier,
                    peer_height,
                    frontier,
                    &self.tree,
                    self.clock,
                    &mut RefusalFilter::new(&|_| false),
                ) {
                    self.window
                        .mark_requested(&self.stager, &request, source, self.clock.now());
                    peer.requests
                        .extend(request.entries().map(|(_, hash)| hash));
                }
            }

            fn answer(&mut self, peer: usize, hash: Hash256) -> PeerSource {
                let peer = &self.peers[peer];
                assert!(peer.connected);
                assert!(peer.requests.contains(&hash), "no request for {hash}");
                self.window
                    .note_request_answered(peer.source, hash, self.clock.now());
                peer.source
            }

            fn deliver(&mut self, peer: usize, block: Block, frontier: Hash256) {
                match self.try_deliver(peer, block, frontier) {
                    StagedBlock::Memory { dropped, .. } => {
                        assert!(dropped.is_empty());
                    }
                    other => panic!("fixture delivery could not stage: {other:?}"),
                }
            }

            fn try_deliver(&mut self, peer: usize, block: Block, frontier: Hash256) -> StagedBlock {
                let hash = Hash256::from(block.block_hash());
                let source = self.answer(peer, hash);
                self.try_deliver_image(block, Some(source), frontier)
            }

            fn try_deliver_deferred(
                &mut self,
                peer: usize,
                block: Block,
                frontier: Hash256,
            ) -> StagedBlock {
                let peer = &self.peers[peer];
                assert!(peer.connected);
                let source = peer.source;
                let hash = Hash256::from(block.block_hash());
                self.window
                    .note_request_answered(source, hash, self.clock.now());
                self.try_deliver_image(block, Some(source), frontier)
            }

            fn try_deliver_image(
                &mut self,
                block: Block,
                source: Option<PeerSource>,
                frontier: Hash256,
            ) -> StagedBlock {
                let hash = Hash256::from(block.block_hash());
                let payload = BlockImage::from_local(block);
                check_image_body_binding(
                    &payload,
                    BlockRuleContext {
                        segwit_active: true,
                    },
                )
                .unwrap_or_else(|err| panic!("fixture body binding: {err}"));
                let now = self.clock.now();
                let staged = self.window.stage_delivery(
                    &mut self.stager,
                    StagedDelivery {
                        hash,
                        next_expected_hash: Some(frontier),
                        payload,
                        source,
                        now,
                        credit: None,
                    },
                );
                if let StagedBlock::DroppedForRetry { hash } = staged {
                    let height = self
                        .tree
                        .lookup(hash)
                        .and_then(|node_id| self.tree.node(node_id).ok())
                        .map(|node| node.height);
                    self.window.requeue_for_retry(&hash, height, now);
                }
                staged
            }

            fn local_drop(&mut self, peer: usize, hash: Hash256) -> bool {
                let peer = &self.peers[peer];
                assert!(peer.connected && peer.requests.contains(&hash));
                self.window
                    .release_locally_dropped_body(peer.source, hash, self.clock.now())
            }

            fn disconnect(&mut self, peer: usize) {
                self.peers[peer].connected = false;
                self.window.retain_owned_by(|source| {
                    self.peers
                        .iter()
                        .any(|peer| peer.connected && peer.source == *source)
                });
            }

            fn tick(&mut self, frontier: Option<&TipSnapshot>) {
                self.clock.0 += TICK;
                let ctx = BlockedContext {
                    next_apply_height: frontier.map(|tip| tip.height),
                    frontier_hash: frontier.map(|tip| tip.hash),
                    apply_side_busy: frontier.is_some_and(|tip| self.stager.contains(&tip.hash)),
                };
                match self
                    .window
                    .observe_blocked(ctx, &self.stager, &self.tree, self.clock)
                {
                    BlockedDecision::None => {}
                    BlockedDecision::HedgeColdFront { owner, front_hash } => {
                        if let Some(peer) = self
                            .peers
                            .iter_mut()
                            .find(|peer| peer.connected && peer.source != owner)
                        {
                            self.window
                                .confirm_cold_front_hedge(owner, peer.source, front_hash);
                            peer.requests.push(front_hash);
                        }
                    }
                    BlockedDecision::Blame { owner, .. } => {
                        let peer = self
                            .peers
                            .iter()
                            .position(|peer| peer.source == owner)
                            .unwrap_or_else(|| panic!("blamed unregistered source: {owner:?}"));
                        self.disconnect(peer);
                    }
                    other => panic!("unexpected recovery action: {other:?}"),
                }
            }
        }

        // P2P-05
        #[test]
        fn frontier_reaches_a_servable_peer_after_silence_expiry_or_disconnect() {
            #[derive(Clone, Copy, Debug)]
            enum MissingOwner {
                Silent,
                Expired,
                Disconnected,
            }

            for case in [
                MissingOwner::Silent,
                MissingOwner::Expired,
                MissingOwner::Disconnected,
            ] {
                let (budget, tick_limit) = if matches!(case, MissingOwner::Expired) {
                    (test_budget().with_pending_timeout_override(2 * TICK), 2)
                } else {
                    (test_budget(), 4)
                };
                let mut script = DownloadScript::new(budget);
                let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
                let (front, block) = script.append(&genesis, 0);
                script.request(OWNER, &front, 1, 1);
                assert!(script.peers[OWNER].requests.contains(&front.hash));
                if matches!(case, MissingOwner::Disconnected) {
                    script.disconnect(OWNER);
                }
                for _ in 0..tick_limit {
                    script.tick(Some(&front));
                    if !script.peers[ALTERNATE].requests.contains(&front.hash) {
                        script.request(ALTERNATE, &front, 1, 1);
                    }
                    if script.peers[ALTERNATE].requests.contains(&front.hash) {
                        break;
                    }
                }
                assert!(
                    script.peers[ALTERNATE].requests.contains(&front.hash),
                    "{case:?} owner stranded the frontier for {tick_limit} ticks"
                );
                script.deliver(ALTERNATE, block, front.hash);
                assert_eq!(
                    script.stager.staged_source(&front.hash),
                    Some(script.peers[ALTERNATE].source)
                );
            }
        }

        // P2P-05, SYNC-04
        #[test]
        fn local_drop_releases_an_owned_frontier_without_penalizing_the_peer() {
            let mut script = DownloadScript::new(test_budget());
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let (front, block) = script.append(&genesis, 0);
            script.request(OWNER, &front, 1, 1);
            let owner = script.peers[OWNER].source;
            assert!(script.local_drop(OWNER, front.hash));
            script.request(ALTERNATE, &front, 1, 1);
            assert_eq!(
                script.window.pending_owner(&front.hash),
                Some(script.peers[ALTERNATE].source),
                "node-local drop must make the body requestable again"
            );
            script.deliver(ALTERNATE, block, front.hash);
            for _ in 0..35 {
                script.tick(None);
            }
            assert!(
                script.peers[OWNER].connected,
                "node-local drop must not disconnect the source"
            );
            assert_eq!(
                script.window.peer_priority_key(owner, script.clock.now()).0,
                0
            );
            assert!(
                script
                    .window
                    .hedge_body_request(owner, front.hash)
                    .is_none()
            );
        }

        struct WarmRace {
            script: DownloadScript,
            front: TipSnapshot,
            front_body: Block,
        }

        fn warm_race() -> WarmRace {
            let mut script = DownloadScript::new(SyncBudget {
                max_pending_blocks: 2,
                max_received_blocks: 2,
                getdata_batch_limit: 1,
                ..test_budget()
            });
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let (first, first_body) = script.append(&genesis, 0);
            let (prefix, second_body) = script.append(&first, 0);
            let (front, front_body) = script.append(&prefix, 0);
            let (tip, tail_body) = script.append(&front, 0);
            for (tip, body) in [(&first, first_body), (&prefix, second_body)] {
                script.request(OWNER, tip, tip.height, tip.height);
                script.deliver(OWNER, body, tip.hash);
                assert!(script.stager.retire_applied(&tip.hash));
                script.clock.0 += 3 * TICK;
            }
            script.request(OWNER, &tip, front.height, front.height);
            script.request(ALTERNATE, &tip, front.height, tip.height);
            script.deliver(ALTERNATE, tail_body, front.hash);
            for _ in 0..3 {
                script.tick(Some(&front));
            }
            assert!(script.peers[ALTERNATE].requests.contains(&front.hash));
            WarmRace {
                script,
                front,
                front_body,
            }
        }

        // SYNC-04
        #[test]
        fn late_frontier_delivery_is_not_convicted_after_the_hedge_completes() {
            let WarmRace {
                mut script,
                front,
                front_body,
            } = warm_race();
            script.deliver(ALTERNATE, front_body, front.hash);
            assert!(script.stager.retire_applied(&front.hash));
            let source = script.peers[OWNER].source;
            assert!(
                script
                    .window
                    .hedge_body_request(source, front.hash)
                    .is_some()
            );
            script.tick(None);
            script.answer(OWNER, front.hash);
            script
                .window
                .retire_applied_delivery(front.hash, Some(source), script.clock.now());
            for _ in 0..12 {
                script.tick(None);
            }
            assert!(
                script.peers[OWNER].connected,
                "valid late delivery was convicted"
            );
            assert!(
                script
                    .window
                    .hedge_body_request(source, front.hash)
                    .is_none()
            );
        }

        // P2P-05, SYNC-03, SYNC-04
        #[test]
        fn a_small_retained_budget_starts_retries_and_advances_one_frontier_at_a_time() {
            let timeout = Duration::from_secs(10);
            for limit in [1, 128 * 1024] {
                let budget = test_budget()
                    .with_byte_ceiling(limit)
                    .with_pending_timeout_override(timeout);
                let mut script = DownloadScript::new(budget);
                let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
                let (front, body) = script.append(&genesis, 0);
                let (tip, _) = script.append(&front, 0);
                assert!(script.window.has_request_capacity(&script.stager));
                script.request(OWNER, &tip, 1, tip.height);
                assert_eq!(script.peers[OWNER].requests, [front.hash]);
                assert_eq!(script.window.pending_bytes(), limit);
                assert_eq!(
                    script
                        .window
                        .request_peer_scan_limit(&script.stager, script.clock.now()),
                    0
                );
                script.clock.0 += timeout;
                assert_ne!(
                    script
                        .window
                        .request_peer_scan_limit(&script.stager, script.clock.now()),
                    0
                );
                script.request(ALTERNATE, &tip, 1, tip.height);
                assert_eq!(script.peers[ALTERNATE].requests, [front.hash]);
                assert_eq!(script.window.pending_bytes(), limit);
                if limit == 1 {
                    assert!(matches!(
                        script.try_deliver(ALTERNATE, body, front.hash),
                        StagedBlock::DroppedForRetry { .. }
                    ));
                    assert_eq!(script.stager.retained_attributed_bytes(), 0);
                } else {
                    script.deliver(ALTERNATE, body, front.hash);
                    assert!(script.stager.retained_attributed_bytes() <= limit);
                    assert!(!script.window.has_request_capacity(&script.stager));
                    assert!(script.stager.retire_applied(&front.hash));
                    script.request(OWNER, &tip, 2, tip.height);
                    assert_eq!(script.peers[OWNER].requests, [front.hash, tip.hash]);
                }
            }
        }

        // SYNC-03
        #[test]
        fn a_large_frontier_keeps_retained_bytes_and_pinned_requests_within_budget() {
            let budget = SyncBudget {
                max_pending_blocks: 2,
                max_received_blocks: 2,
                max_pending_bytes: 512 * 1024,
                max_retained_bytes: 512 * 1024,
                getdata_batch_limit: 1,
                ..test_budget()
            };
            let mut script = DownloadScript::new(budget);
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let mut coinbase = regtest_fixture::coinbase(1);
            coinbase.outputs[0].script_pubkey = Script::from_bytes(vec![0; 384 * 1024]);
            let first_body =
                regtest_fixture::mined_block_with_prev_hash(genesis.hash.into(), 1, vec![coinbase])
                    .unwrap_or_else(|err| panic!("fixture block: {err}"));
            let first = script.record_header(Some(genesis.tip_id), first_body.header);
            let (second, _) = script.append(&first, 0);
            script.request(OWNER, &second, first.height, first.height);
            script.request(ALTERNATE, &second, first.height, second.height);
            assert_eq!(
                script.window.pending_owner(&second.hash),
                Some(script.peers[ALTERNATE].source)
            );
            script.deliver(OWNER, first_body, first.hash);
            assert!(script.stager.contains(&first.hash));
            let bytes = script.stager.retained_attributed_bytes() + script.window.pending_bytes();
            assert!(
                bytes <= budget.max_retained_bytes,
                "{bytes} staged and pinned bytes exceed {}",
                budget.max_retained_bytes
            );
        }

        // SYNC-03, SYNC-04
        #[test]
        fn oversized_frontier_sheds_tail_request_without_blaming_its_peer() {
            let budget = SyncBudget {
                max_pending_blocks: 2,
                max_received_blocks: 2,
                max_pending_bytes: 512 * 1024,
                max_received_bytes: 512 * 1024,
                getdata_batch_limit: 1,
                ..test_budget()
            };
            let mut script = DownloadScript::new(budget);
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let (first, first_body) = script.append_padded(&genesis, 384 * 1024);
            let (second, second_body) = script.append_padded(&first, 0);
            script.request(OWNER, &second, first.height, first.height);
            script.request(ALTERNATE, &second, first.height, second.height);
            let alternate = script.peers[ALTERNATE].source;
            script.deliver(OWNER, first_body, first.hash);
            assert!(script.stager.contains(&first.hash));
            assert_eq!(script.window.pending_owner(&second.hash), None);
            let bytes = script.stager.received_bytes() + script.window.pending_bytes();
            assert!(
                bytes <= budget.max_received_bytes,
                "{bytes} staged and pinned bytes exceed {}",
                budget.max_received_bytes
            );
            assert_eq!(
                script
                    .window
                    .peer_priority_key(alternate, script.clock.now())
                    .0,
                0
            );
            assert!(
                !script
                    .window
                    .peer_in_staller_cooldown(alternate, script.clock.now())
            );
            for _ in 0..12 {
                script.tick(Some(&first));
            }
            assert!(
                script.peers[ALTERNATE].connected,
                "a shed request must not convict its peer"
            );
            assert!(script.stager.retire_applied(&first.hash));
            script.window.note_stored_bodies([(first.hash, None)]);
            assert!(script.window.has_request_capacity(&script.stager));
            script.request(ALTERNATE, &second, second.height, second.height);
            assert_eq!(script.window.pending_owner(&second.hash), Some(alternate));
            script.deliver(ALTERNATE, second_body, second.hash);
            assert!(script.stager.contains(&second.hash));
        }

        // SYNC-03, SYNC-04
        #[test]
        fn oversized_non_frontier_refuses_staging_and_keeps_pinned_frontier() {
            let budget = SyncBudget {
                max_pending_blocks: 2,
                max_received_blocks: 2,
                max_pending_bytes: 512 * 1024,
                max_received_bytes: 512 * 1024,
                getdata_batch_limit: 1,
                ..test_budget()
            };
            let mut script = DownloadScript::new(budget);
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let (first, first_body) = script.append_padded(&genesis, 0);
            let (second, second_body) = script.append_padded(&first, 384 * 1024);
            script.request(OWNER, &second, first.height, first.height);
            script.request(ALTERNATE, &second, first.height, second.height);
            let blocked = script.try_deliver(ALTERNATE, second_body.clone(), first.hash);
            assert!(matches!(blocked, StagedBlock::DroppedForRetry { .. }));
            assert!(!script.stager.contains(&second.hash));
            assert_eq!(
                script.window.pending_owner(&first.hash),
                Some(script.peers[OWNER].source)
            );
            assert_eq!(script.window.pending_owner(&second.hash), None);
            let bytes = script.stager.received_bytes() + script.window.pending_bytes();
            assert!(
                bytes <= budget.max_received_bytes,
                "{bytes} staged and pinned bytes exceed {}",
                budget.max_received_bytes
            );
            let alternate = script.peers[ALTERNATE].source;
            assert_eq!(
                script
                    .window
                    .peer_priority_key(alternate, script.clock.now())
                    .0,
                0
            );
            assert!(
                !script
                    .window
                    .peer_in_staller_cooldown(alternate, script.clock.now())
            );
            script.deliver(OWNER, first_body, first.hash);
            assert!(script.stager.contains(&first.hash));
            assert!(script.stager.retire_applied(&first.hash));
            script.request(ALTERNATE, &second, second.height, second.height);
            assert_eq!(script.window.pending_owner(&second.hash), Some(alternate));
            script.deliver(ALTERNATE, second_body, second.hash);
            assert!(script.stager.contains(&second.hash));
        }

        // SYNC-03, SYNC-04
        #[test]
        fn oversized_middle_delivery_sheds_only_higher_pending_and_keeps_frontier() {
            let budget = SyncBudget {
                max_pending_blocks: 3,
                max_received_blocks: 3,
                max_pending_bytes: 768 * 1024,
                max_received_bytes: 768 * 1024,
                getdata_batch_limit: 1,
                ..test_budget()
            };
            let mut script = DownloadScript::new(budget);
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let (first, _) = script.append_padded(&genesis, 0);
            let (second, second_body) = script.append_padded(&first, 384 * 1024);
            let (third, _) = script.append_padded(&second, 0);
            script.request(OWNER, &third, first.height, first.height);
            script.request(ALTERNATE, &third, first.height, second.height);
            script.request(ALTERNATE, &third, first.height, third.height);
            script.deliver(ALTERNATE, second_body, first.hash);
            assert!(script.stager.contains(&second.hash));
            assert_eq!(
                script.window.pending_owner(&first.hash),
                Some(script.peers[OWNER].source)
            );
            assert_eq!(script.window.pending_owner(&third.hash), None);
            let bytes = script.stager.received_bytes() + script.window.pending_bytes();
            assert!(
                bytes <= budget.max_received_bytes,
                "{bytes} staged and pinned bytes exceed {}",
                budget.max_received_bytes
            );
            assert!(script.window.request_cursor() <= third.height);
        }

        // SYNC-03
        #[test]
        fn an_empty_stager_reserves_a_slot_for_every_solicited_body() {
            let mut script = DownloadScript::new(SyncBudget {
                max_pending_blocks: 4,
                max_received_blocks: 2,
                ..test_budget()
            });
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let (front, front_body) = script.append(&genesis, 0);
            let (next, next_body) = script.append(&front, 0);
            let (tip, tail_body) = script.append(&next, 0);
            script.request(OWNER, &tip, 1, tip.height);
            assert_eq!(script.peers[OWNER].requests, [front.hash, next.hash]);
            assert!(!script.window.has_request_capacity(&script.stager));
            assert_eq!(
                script
                    .window
                    .request_peer_scan_limit(&script.stager, script.clock.now()),
                0
            );
            script.deliver(OWNER, next_body, front.hash);
            script.deliver(OWNER, front_body, front.hash);
            assert!(matches!(
                script.try_deliver_deferred(ALTERNATE, tail_body, front.hash),
                StagedBlock::DroppedForRetry { hash } if hash == tip.hash
            ));
            assert!(script.stager.contains(&front.hash));
            assert!(script.stager.contains(&next.hash));
            assert!(script.stager.retire_applied(&front.hash));
            script.request(ALTERNATE, &tip, 2, tip.height);
            assert_eq!(script.peers[ALTERNATE].requests, [tip.hash]);
        }

        // SYNC-03
        #[test]
        fn a_deferred_body_cannot_spend_frontier_headroom_on_decoded_metadata() {
            let mut script = DownloadScript::new(SyncBudget {
                max_retained_bytes: 256 * 1024 + 256,
                ..test_budget()
            });
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let (front, front_body) = script.append(&genesis, 0);
            let (tip, body) = script.append(&front, 0);
            let image = BlockImage::from_local(body.clone());
            assert!(image.bytes().len() <= 256);
            assert!(image.bytes().len() + image.retained_heap_bytes() > 256);
            script.request(OWNER, &tip, 1, 1);
            assert!(matches!(
                script.try_deliver_deferred(ALTERNATE, body, front.hash),
                StagedBlock::DroppedForRetry { hash } if hash == tip.hash
            ));
            assert_eq!(script.stager.retained_attributed_bytes(), 0);
            script.deliver(OWNER, front_body, front.hash);
            assert!(script.stager.contains(&front.hash));
        }

        // SYNC-03
        #[test]
        fn small_bodies_fill_the_shared_window_without_displacing_the_frontier() {
            let budget = SyncBudget {
                max_received_blocks: 1024,
                ..super::super::default_sync_budget(Network::Regtest)
            };
            let mut script = DownloadScript::new(budget);
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let (mut tip, front_body) = script.append(&genesis, 0);
            let front_hash = tip.hash;
            let mut tail = Vec::with_capacity(1023);
            for _ in 2..=1024 {
                let (next, body) = script.append(&tip, 0);
                tail.push(body);
                tip = next;
            }
            let (tip, overflow) = script.append(&tip, 0);
            script.request(OWNER, &tip, 1, 1);
            let mut tail = tail.into_iter();
            for batch in [255, 255, 255, 255, 3] {
                script.request(ALTERNATE, &tip, 1, tip.height);
                assert_eq!(script.window.pending_len(), batch + 1);
                for body in tail.by_ref().take(batch) {
                    script.deliver(ALTERNATE, body, front_hash);
                }
            }
            assert_eq!(script.stager.received_len(), 1023);
            assert!(!script.window.has_request_capacity(&script.stager));
            assert!(matches!(
                script.try_deliver_deferred(ALTERNATE, overflow, front_hash),
                StagedBlock::DroppedForRetry { hash } if hash == tip.hash
            ));
            assert_eq!(
                script.window.pending_owner(&front_hash),
                Some(script.peers[OWNER].source)
            );
            script.deliver(OWNER, front_body, front_hash);
            assert_eq!(script.stager.received_len(), 1024);
            assert!(script.stager.retire_applied(&front_hash));
            script.request(ALTERNATE, &tip, 2, tip.height);
            assert_eq!(
                script.window.pending_owner(&tip.hash),
                Some(script.peers[ALTERNATE].source)
            );
        }

        impl DownloadScript {
            fn assert_window_bounds(&self) {
                let budget = self.window.budget;
                let (peak_pending, peak_bytes) = self.window.pending_high_water();
                assert!(peak_pending <= budget.max_pending_blocks);
                assert!(peak_bytes <= budget.max_pending_bytes);
                assert!(self.stager.received_high_water() <= budget.max_received_blocks);
                assert!(self.stager.received_bytes_high_water() <= budget.max_received_bytes);
                assert!(
                    self.stager.retained_attributed_bytes_high_water() <= budget.max_retained_bytes
                );
                let pending = self.window.pending_bytes();
                assert!(
                    self.window.pending_len() + self.stager.received_len()
                        <= budget.max_received_blocks
                );
                assert!(pending + self.stager.received_bytes() <= budget.max_received_bytes);
                assert!(
                    pending + self.stager.retained_attributed_bytes() <= budget.max_retained_bytes
                );
            }

            fn report_window(&self, case: &str) {
                self.assert_window_bounds();
                let budget = self.window.budget;
                let (peak_pending, peak_bytes) = self.window.pending_high_water();
                eprintln!(
                    "{case}: staged={} pending={} combined_limit={} peak_pending={peak_pending}/{} \
                     peak_pending_bytes={peak_bytes}/{} peak_wire={}/{} peak_retained={}/{}",
                    self.stager.received_len(),
                    self.window.pending_len(),
                    budget.max_received_blocks,
                    budget.max_pending_blocks,
                    budget.max_pending_bytes,
                    self.stager.received_bytes_high_water(),
                    budget.max_received_bytes,
                    self.stager.retained_attributed_bytes_high_water(),
                    budget.max_retained_bytes,
                );
            }
        }

        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum Delay {
            None,
            LocalReadPause,
            PeerDelivery,
        }

        #[derive(Clone, Copy, Debug)]
        enum Accounting {
            Current,
            ExcludeConfirmedPause,
        }

        #[derive(Debug, Eq, PartialEq)]
        struct DeliveryTrace {
            rates: [usize; 2],
            queue: [usize; 2],
            depth: [usize; 2],
            repeated_bytes: usize,
            final_tip: Hash256,
        }

        fn sample_delivery_rates(
            script: &mut DownloadScript,
            blocks: &[Block],
            delay: Delay,
            accounting: Accounting,
        ) -> [usize; 2] {
            let start = script.clock.now();
            let front = Hash256::from(blocks[0].block_hash());
            let delay_ms = if delay == Delay::None { 0 } else { 4750 };
            let mut sample_start = start;
            if delay == Delay::LocalReadPause {
                let mut read_holds = 0;
                for (ms, change) in [(0, 1), (2000, 1), (3000, -1), (delay_ms, -1)] {
                    read_holds += change;
                    script.clock.0 = start + Duration::from_millis(ms);
                    let ctx = BlockedContext {
                        next_apply_height: Some(1),
                        frontier_hash: Some(front),
                        apply_side_busy: read_holds > 0,
                    };
                    assert_eq!(
                        script.window.observe_blocked(
                            ctx,
                            &script.stager,
                            &script.tree,
                            script.clock
                        ),
                        BlockedDecision::None
                    );
                    if read_holds == 0 {
                        sample_start = script.clock.now();
                    }
                }
            }

            let mut experiment = DownloadWindow::new(script.window.budget);
            for (peer, index, ms) in [(ALTERNATE, 1, 50), (ALTERNATE, 2, 150), (OWNER, 0, 250)] {
                script.clock.0 = start + Duration::from_millis(delay_ms + ms);
                let staged = script.try_deliver(peer, blocks[index].clone(), front);
                let StagedBlock::Memory { bytes, dropped } = staged else {
                    panic!("fixture delivery not staged: {staged:?}");
                };
                assert!(dropped.is_empty());
                experiment.record_peer_rate(
                    script.peers[peer].source,
                    bytes,
                    sample_start,
                    script.clock.now(),
                );
                script.assert_window_bounds();
            }
            assert_eq!(script.window.pending_len(), 0);
            let peers = [OWNER, ALTERNATE];
            let current = peers.map(|p| script.window.peer_rate(script.peers[p].source));
            let adjusted = peers.map(|p| experiment.peer_rate(script.peers[p].source));
            eprintln!(
                "D10 {delay:?} delay_ms={delay_ms} {accounting:?} \
                 current_Bps={current:?} experimental_Bps={adjusted:?}"
            );
            if let Accounting::ExcludeConfirmedPause = accounting {
                script.window.peer_rates = experiment.peer_rates;
            }
            peers.map(|p| script.window.peer_rate(script.peers[p].source))
        }

        fn serve_requested_bodies(
            script: &mut DownloadScript,
            blocks: &[Block],
            queue: [usize; 2],
            served: &mut [usize; 2],
        ) -> usize {
            let front = Hash256::from(blocks[0].block_hash());
            let mut repeated_bytes = 0;
            for peer in queue {
                while served[peer] < script.peers[peer].requests.len() {
                    let hash = script.peers[peer].requests[served[peer]];
                    served[peer] += 1;
                    let height = script
                        .tree
                        .lookup(hash)
                        .and_then(|id| script.tree.node(id).ok())
                        .unwrap_or_else(|| panic!("unknown request {hash}"))
                        .height;
                    let index = usize::try_from(height - 1)
                        .unwrap_or_else(|_| panic!("fixture height exceeds usize"));
                    let block = &blocks[index];
                    script.clock.0 += Duration::from_millis(25);
                    match script.try_deliver(peer, block.clone(), front) {
                        StagedBlock::Memory { dropped, .. } => assert!(dropped.is_empty()),
                        StagedBlock::AlreadyStaged => repeated_bytes += block.total_size(),
                        other => panic!("fixture delivery not staged: {other:?}"),
                    }
                    script.assert_window_bounds();
                }
            }
            repeated_bytes
        }

        fn replay_deliveries(
            blocks: &[Block],
            delay: Delay,
            accounting: Accounting,
        ) -> DeliveryTrace {
            let budget = super::super::default_sync_budget(Network::Regtest);
            let mut script = DownloadScript::new(budget);
            script
                .window
                .set_fanout_eligible_peers(2, script.clock.now());
            assert!(script.window.fanout_active());
            let mut tip = script.record_header(None, Network::Regtest.genesis_block().header);
            let mut hashes = Vec::with_capacity(blocks.len());
            for block in blocks {
                tip = script.record_header(Some(tip.tip_id), block.header);
                hashes.push(tip.hash);
            }
            script.request(OWNER, &tip, 1, 1);
            script.request(ALTERNATE, &tip, 1, 3);
            assert_eq!(script.peers[OWNER].requests, hashes[..1]);
            assert_eq!(script.peers[ALTERNATE].requests, hashes[1..3]);
            script.assert_window_bounds();
            let rates = sample_delivery_rates(&mut script, blocks, delay, accounting);

            script.request(OWNER, &tip, 4, 4);
            script.request(ALTERNATE, &tip, 4, 5);
            assert_eq!(script.window.pending_len(), 2);
            let peers = [OWNER, ALTERNATE];
            let mut queue = peers;
            queue.sort_by_key(|&p| {
                script
                    .window
                    .peer_priority_key(script.peers[p].source, script.clock.now())
            });
            let mut served = [1, 2];
            let mut repeated_bytes = 0;
            for peer in queue {
                script.request(peer, &tip, 4, tip.height);
                script.assert_window_bounds();
            }
            let depth = peers.map(|p| script.peers[p].requests.len() - served[p]);
            assert!(depth.iter().all(|&n| n > 0));
            for _ in blocks {
                let outstanding = peers.map(|p| script.peers[p].requests.len() - served[p]);
                assert_eq!(
                    outstanding.iter().sum::<usize>(),
                    script.window.pending_len()
                );
                assert!(outstanding.iter().all(|&n| n <= budget.max_peer_inflight));
                assert!(
                    script.window.pending_len() > 0,
                    "scheduler stopped before the tip"
                );
                repeated_bytes += serve_requested_bodies(&mut script, blocks, queue, &mut served);
                if script.stager.received_len() == blocks.len() {
                    break;
                }
                for peer in queue {
                    script.request(peer, &tip, 4, tip.height);
                    script.assert_window_bounds();
                }
            }
            assert_eq!(script.window.pending_len(), 0);
            let drained = script.stager.drain_expected_prefix(&hashes);
            assert_eq!(drained.len(), blocks.len());
            let final_tip = drained.last().unwrap_or_else(|| panic!("empty drain")).hash;
            assert_eq!(final_tip, tip.hash);
            assert_eq!(script.stager.received_len(), 0);
            assert_eq!(script.stager.retained_attributed_bytes(), 0);
            let trace = DeliveryTrace {
                rates,
                queue,
                depth,
                repeated_bytes,
                final_tip,
            };
            eprintln!(
                "D10 {delay:?} {accounting:?} height={} {trace:?}",
                drained.len()
            );
            script.report_window("D10");
            assert_eq!(repeated_bytes, 0);
            trace
        }

        #[test]
        fn confirmed_local_pause_does_not_reduce_peer_rate_but_real_delay_does() {
            use Accounting::{Current, ExcludeConfirmedPause};
            use Delay::{LocalReadPause, PeerDelivery};

            let mut fixture =
                DownloadScript::new(super::super::default_sync_budget(Network::Regtest));
            let genesis = fixture.record_header(None, Network::Regtest.genesis_block().header);
            let (mut tip, front) = fixture.append_padded(&genesis, 128 * 1024);
            let mut blocks = vec![front];
            for _ in 2..=23 {
                let (next, body) = fixture.append(&tip, 0);
                blocks.push(body);
                tip = next;
            }

            let baseline = replay_deliveries(&blocks, Delay::None, Current);
            let paused = replay_deliveries(&blocks, LocalReadPause, Current);
            let control = replay_deliveries(&blocks, Delay::None, ExcludeConfirmedPause);
            let adjusted = replay_deliveries(&blocks, LocalReadPause, ExcludeConfirmedPause);
            let late = replay_deliveries(&blocks, PeerDelivery, Current);
            let adjusted_late = replay_deliveries(&blocks, PeerDelivery, ExcludeConfirmedPause);
            assert_eq!(baseline, control);
            assert_eq!(baseline, adjusted);
            assert_eq!(paused, late);
            assert_eq!(late, adjusted_late);
            for peer in [OWNER, ALTERNATE] {
                assert!(late.rates[peer] > 0 && late.rates[peer] < baseline.rates[peer]);
                assert!(late.depth[peer] < baseline.depth[peer]);
            }
            assert_eq!(baseline.queue, [ALTERNATE, OWNER]);
            assert_eq!(late.queue, [OWNER, ALTERNATE]);
            assert_eq!(late.final_tip, baseline.final_tip);
        }

        // D11, SYNC-03, SYNC-04
        #[test]
        fn production_window_samples_model_horizon_and_combined_count_limit() {
            let budget = super::super::default_sync_budget(Network::Regtest);
            let limit = budget.max_received_blocks;
            assert_eq!(limit, 4096);
            assert_eq!(budget.max_pending_blocks, 256);
            let mut script = DownloadScript::new(budget);
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let (mut tip, front_body) = script.append(&genesis, 0);
            let front_hash = tip.hash;
            let mut hashes = vec![front_hash];
            let mut tail = Vec::with_capacity(limit - 1);
            for _ in 1..limit {
                let (next, body) = script.append(&tip, 0);
                hashes.push(next.hash);
                tail.push(body);
                tip = next;
            }
            let (tip, overflow) = script.append(&tip, 0);
            script.request(OWNER, &tip, 1, 1);
            let owner = script.peers[OWNER].source;
            assert_eq!(script.window.pending_owner(&front_hash), Some(owner));
            let mut samples = Vec::new();
            let mut bodies = tail.into_iter();
            for batch in hashes[1..].chunks(budget.max_pending_blocks - 1) {
                let before = script.stager.received_len();
                script.request(ALTERNATE, &tip, 1, tip.height);
                assert_eq!(script.window.pending_len(), batch.len() + 1);
                script.assert_window_bounds();
                let pending = batch.len() + 1;
                for (index, body) in bodies.by_ref().take(batch.len()).enumerate() {
                    script.deliver(ALTERNATE, body, front_hash);
                    let staged = script.stager.received_len();
                    assert_eq!(staged, before + index + 1);
                    assert_eq!(script.window.pending_len(), pending - index - 1);
                    script.assert_window_bounds();
                    if matches!(staged, 1023..=1025) || staged == limit - 1 {
                        assert_eq!(script.window.pending_owner(&front_hash), Some(owner));
                        assert_eq!(
                            script.window.has_request_capacity(&script.stager),
                            staged < limit - 1
                        );
                        samples.push(staged);
                        script.report_window("D11 delayed front");
                    }
                }
            }
            assert_eq!(samples, [1023, 1024, 1025, limit - 1]);
            assert_eq!(script.window.pending_len(), 1);
            assert_eq!(
                script.stager.received_len() + script.window.pending_len(),
                limit
            );
            assert!(matches!(
                script.try_deliver_deferred(ALTERNATE, overflow.clone(), front_hash),
                StagedBlock::DroppedForRetry { hash } if hash == tip.hash
            ));
            script.deliver(OWNER, front_body, front_hash);
            assert_eq!(script.window.pending_len(), 0);
            assert_eq!(script.stager.received_len(), limit);
            assert!(!script.window.has_request_capacity(&script.stager));
            script.report_window("D11 front delivered");
            assert!(script.stager.retire_applied(&front_hash));
            script.request(ALTERNATE, &tip, 2, tip.height);
            assert_eq!(
                script.window.pending_owner(&tip.hash),
                Some(script.peers[ALTERNATE].source)
            );
            script.assert_window_bounds();
            script.deliver(ALTERNATE, overflow, hashes[1]);
            assert_eq!(script.stager.received_len(), limit);
            script.assert_window_bounds();
            for hash in &hashes[1..] {
                assert!(script.stager.retire_applied(hash));
            }
            assert!(script.stager.retire_applied(&tip.hash));
            assert_eq!(script.window.pending_len(), 0);
            assert_eq!(script.window.pending_bytes(), 0);
            assert_eq!(script.stager.received_len(), 0);
            assert_eq!(script.stager.retained_attributed_bytes(), 0);
            script.report_window("D11 drained");
        }

        // D11, SYNC-03, SYNC-04
        #[test]
        fn production_count_window_hits_byte_ceiling_with_large_blocks() {
            let production = super::super::default_sync_budget(Network::Regtest);
            let estimate = super::super::PENDING_BLOCK_BYTE_ESTIMATE;
            assert_eq!(estimate, 2 * 1024 * 1024);
            for (budget, pinned, reservation) in [
                (production, production.max_pending_blocks - 1, estimate),
                (production.with_byte_ceiling(estimate), 1, 256 * 1024),
            ] {
                let mut script = DownloadScript::new(budget);
                script.window.ewma_block_bytes = reservation;
                let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
                let (mut tip, front_body) = script.append(&genesis, 0);
                let front_hash = tip.hash;
                for _ in 1..pinned {
                    (tip, _) = script.append(&tip, 0);
                }
                script.request(OWNER, &tip, 1, tip.height);
                assert_eq!(script.window.pending_len(), pinned);
                assert_eq!(script.window.pending_bytes(), pinned * reservation);
                assert!(script.window.has_request_capacity(&script.stager));
                script.assert_window_bounds();

                let mut rejected = false;
                for _ in 0..8 {
                    let (next, body) = script.append_padded(&tip, 384 * 1024);
                    tip = next;
                    let image = BlockImage::from_local(body.clone());
                    let wire = image.bytes().len();
                    let retained = wire + image.retained_heap_bytes();
                    let reserved = script.window.pending_bytes();
                    let exceeds_bytes = reserved + script.stager.received_bytes() + wire
                        > budget.max_received_bytes
                        || reserved + script.stager.retained_attributed_bytes() + retained
                            > budget.max_retained_bytes;
                    let staged = script.try_deliver_deferred(ALTERNATE, body, front_hash);
                    script.assert_window_bounds();
                    assert_eq!(script.window.pending_len(), pinned);
                    if exceeds_bytes {
                        assert!(
                            matches!(staged, StagedBlock::DroppedForRetry { hash } if hash == tip.hash)
                        );
                        rejected = true;
                        break;
                    }
                    assert!(
                        matches!(staged, StagedBlock::Memory { dropped, .. } if dropped.is_empty())
                    );
                }
                assert!(rejected, "large bodies did not reach the byte ceiling");
                assert!(script.stager.received_len() > 0);
                assert!(script.stager.received_len() + pinned < 1023);
                assert_eq!(
                    script.window.pending_owner(&front_hash),
                    Some(script.peers[OWNER].source)
                );
                script.report_window("D11 large body rejected");
                script.deliver(OWNER, front_body, front_hash);
                assert!(script.stager.contains(&front_hash));
                script.assert_window_bounds();
            }
        }

        // SYNC-03
        #[test]
        fn staged_bodies_and_pinned_requests_fit_count_and_byte_budgets() {
            for (count, bytes) in [(3, 2 * 1024 * 1024), (6, 512 * 1024)] {
                let budget = SyncBudget {
                    max_pending_blocks: count,
                    max_received_blocks: count,
                    max_pending_bytes: bytes,
                    max_received_bytes: bytes,
                    ..test_budget()
                };
                let mut script = DownloadScript::new(budget);
                let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
                let mut coinbase = regtest_fixture::coinbase(1);
                coinbase.outputs[0].script_pubkey = Script::from_bytes(vec![0; 96 * 1024]);
                let first_body = regtest_fixture::mined_block_with_prev_hash(
                    genesis.hash.into(),
                    1,
                    vec![coinbase],
                )
                .unwrap_or_else(|err| panic!("fixture block: {err}"));
                let first = script.record_header(Some(genesis.tip_id), first_body.header);
                let mut tip = first.clone();
                for _ in 0..6 {
                    (tip, _) = script.append(&tip, 0);
                }
                script.request(OWNER, &tip, 1, 1);
                script.deliver(OWNER, first_body, first.hash);
                for peer in [ALTERNATE, OWNER] {
                    script.request(peer, &tip, 1, tip.height);
                    let bodies = script.stager.received_len() + script.window.pending_len();
                    let bytes_used = script.stager.received_bytes() + script.window.pending_bytes();
                    assert!(
                        bodies <= count,
                        "{bodies} staged and pinned bodies exceed {count}"
                    );
                    assert!(
                        bytes_used <= bytes,
                        "{bytes_used} staged and pinned bytes exceed {bytes}"
                    );
                }
                assert!(script.stager.contains(&first.hash));
                assert!(
                    script.peers[ALTERNATE]
                        .requests
                        .iter()
                        .any(|hash| script.window.pending_owner(hash)
                            == Some(script.peers[ALTERNATE].source))
                );
            }
        }

        // SYNC-03
        #[test]
        fn deferred_non_frontier_without_pending_respects_combined_count_cap() {
            let budget = SyncBudget {
                max_pending_blocks: 2,
                max_received_blocks: 2,
                max_pending_bytes: 2 * 1024 * 1024,
                max_received_bytes: 2 * 1024 * 1024,
                getdata_batch_limit: 1,
                ..test_budget()
            };
            let mut script = DownloadScript::new(budget);
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let (first, first_body) = script.append(&genesis, 0);
            let (second, second_body) = script.append(&first, 0);
            let (third, third_body) = script.append(&second, 0);
            script.request(OWNER, &third, first.height, first.height);
            script.request(ALTERNATE, &third, first.height, second.height);
            assert_eq!(script.window.pending_len(), 2);
            assert_eq!(script.window.pending_owner(&third.hash), None);

            let blocked_all_pending =
                script.try_deliver_deferred(ALTERNATE, third_body.clone(), first.hash);
            assert!(matches!(
                blocked_all_pending,
                StagedBlock::DroppedForRetry { hash } if hash == third.hash
            ));
            assert!(!script.stager.contains(&third.hash));
            assert_eq!(
                script.stager.received_len() + script.window.pending_len(),
                2
            );
            assert_eq!(
                script.window.pending_owner(&first.hash),
                Some(script.peers[OWNER].source)
            );
            assert_eq!(
                script.window.pending_owner(&second.hash),
                Some(script.peers[ALTERNATE].source)
            );

            script.deliver(ALTERNATE, second_body, first.hash);
            assert_eq!(script.stager.received_len(), 1);
            assert_eq!(script.window.pending_len(), 1);

            let blocked_mixed =
                script.try_deliver_deferred(ALTERNATE, third_body.clone(), first.hash);
            assert!(matches!(
                blocked_mixed,
                StagedBlock::DroppedForRetry { hash } if hash == third.hash
            ));
            assert!(!script.stager.contains(&third.hash));
            assert_eq!(
                script.stager.received_len() + script.window.pending_len(),
                2
            );
            assert_eq!(
                script.window.pending_owner(&first.hash),
                Some(script.peers[OWNER].source)
            );

            script.deliver(OWNER, first_body, first.hash);
            assert!(script.stager.retire_applied(&first.hash));
            assert!(script.stager.retire_applied(&second.hash));
            script.request(ALTERNATE, &third, third.height, third.height);
            assert_eq!(
                script.window.pending_owner(&third.hash),
                Some(script.peers[ALTERNATE].source)
            );
            script.deliver(ALTERNATE, third_body, third.hash);
            assert!(script.stager.contains(&third.hash));
        }

        // SYNC-03, SYNC-04
        #[test]
        fn deferred_frontier_without_pending_sheds_tail_pending_for_count_cap() {
            let budget = SyncBudget {
                max_pending_blocks: 2,
                max_received_blocks: 2,
                max_pending_bytes: 2 * 1024 * 1024,
                max_received_bytes: 2 * 1024 * 1024,
                getdata_batch_limit: 1,
                ..test_budget()
            };
            let mut script = DownloadScript::new(budget);
            let genesis = script.record_header(None, Network::Regtest.genesis_block().header);
            let (first, first_body) = script.append(&genesis, 0);
            let (second, _) = script.append(&first, 0);
            let (third, third_body) = script.append(&second, 0);
            script.request(ALTERNATE, &third, second.height, second.height);
            script.request(OWNER, &third, second.height, third.height);
            assert_eq!(script.window.pending_owner(&first.hash), None);
            assert_eq!(script.window.pending_len(), 2);

            let owner = script.peers[OWNER].source;
            let staged = script.try_deliver_deferred(OWNER, first_body, first.hash);
            assert!(matches!(staged, StagedBlock::Memory { dropped, .. } if dropped.is_empty()));
            assert!(script.stager.contains(&first.hash));
            assert_eq!(
                script.window.pending_owner(&second.hash),
                Some(script.peers[ALTERNATE].source)
            );
            assert_eq!(script.window.pending_owner(&third.hash), None);
            assert!(
                script.stager.received_len() + script.window.pending_len()
                    <= budget.max_received_blocks
            );
            assert_eq!(
                script.window.peer_priority_key(owner, script.clock.now()).0,
                0
            );
            assert!(
                !script
                    .window
                    .peer_in_staller_cooldown(owner, script.clock.now())
            );
            for _ in 0..12 {
                script.tick(Some(&first));
            }
            assert!(
                script.peers[OWNER].connected,
                "shedding a tail request for a deferred frontier must not convict its peer"
            );
            assert!(script.stager.retire_applied(&first.hash));
            script.request(OWNER, &third, second.height, third.height);
            assert_eq!(script.window.pending_owner(&third.hash), Some(owner));
            script.deliver(OWNER, third_body, third.hash);
            assert!(script.stager.contains(&third.hash));
        }
    }
}
