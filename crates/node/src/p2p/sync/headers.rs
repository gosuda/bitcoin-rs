use super::GetdataRequestOutcome;
use super::GetheadersOutcome;
use super::HEADER_REQUEST_TIMEOUT;
use super::HeaderRequest;
use super::HeaderRequestKind;
use super::HeaderRequestState;
use super::LOCATOR_MAX_ENTRIES;
use super::chain::HeaderAdmission;
use super::frontier::{ChainFrontier, SyncFrontier, UsablePeer};
use super::headers_presync::HeaderAnchor;
use super::headers_presync::HeaderSyncError;
use super::headers_presync::HeadersSyncPhase;
use super::headers_presync::HeadersSyncState;
use super::peers::is_peer_fault;
use super::peers::outranks;
use super::peers::shared_active_height;
use super::peers::sync_peer_candidate;
use super::requests::COMPACT_RELAY_NEAR_TIP_BLOCKS;
use super::{BlockAnnouncement, BlockSync, SchedulerState};
use crate::p2p::download_window::SyncPeer;
use bitcoin::hashes::Hash;
use bitcoin::p2p::message_blockdata::GetHeadersMessage;
use bitcoin_rs_chain::chain::{BlockTree, ChainError, NodeId, NodeStatus, validate_pow};
use bitcoin_rs_consensus::header_rules::ChainWork;
use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_consensus::primitives::Header;
use bitcoin_rs_p2p::peer_info::PeerInfo;
use bitcoin_rs_p2p::{InboundHeaders, Message, OutboundRefusal, PeerSource};
use std::time::Instant;
use std::vec::Vec;

const MAX_UNRESOLVED_DEMONSTRATED_TIPS: usize = 8;

const NEAR_TIP_WORK_BLOCKS: u64 = 144;

const MAX_OFF_BEST_HEADERS: usize = bitcoin_rs_p2p::wire::MAX_HEADERS_MESSAGE_COUNT;

pub(super) const MAX_HEADER_BATCHES_PER_TICK: usize = 32;
/// Stop between whole batches, never in a download-twice response page.
/// A final protocol-bounded batch can exceed this by at most 1,999 headers.
pub(super) const MAX_HEADERS_PER_TICK: usize = 2 * bitcoin_rs_p2p::wire::MAX_HEADERS_MESSAGE_COUNT;

#[derive(Clone, Copy, Eq, PartialEq)]
enum TrackedGetheadersOutcome {
    Sent,
    Suppressed,
    Failed,
    Saturated,
}

impl TrackedGetheadersOutcome {
    fn outcome(self) -> GetheadersOutcome {
        match self {
            Self::Sent => GetheadersOutcome::Sent,
            Self::Suppressed => GetheadersOutcome::Suppressed,
            Self::Failed | Self::Saturated => GetheadersOutcome::Failed,
        }
    }
}

struct PresyncOutcome {
    failure: Option<HeaderSyncError>,
    request_more: bool,
    ready_headers: Vec<Header>,
    locator: Vec<Hash256>,
    height: u32,
    finished: bool,
}

impl BlockSync {
    pub(crate) fn note_header_response_received(&self, source: PeerSource) {
        let now = Instant::now();
        self.peer_table.with_current(source, || {
            let mut scheduler = self.scheduler.lock();
            if let Some(request) = scheduler
                .headers_sync
                .get_mut(&source)
                .and_then(|owned| owned.request.as_mut())
                && request.state == HeaderRequestState::AwaitingResponse
                && now >= request.requested_at
                && request.is_live(now)
            {
                request.state = HeaderRequestState::ResponseQueued;
            }
        });
    }

    pub(super) fn drain_inbound_headers(
        &self,
    ) -> smallvec::SmallVec<[PeerSource; MAX_HEADER_BATCHES_PER_TICK]> {
        let mut embedded = smallvec::SmallVec::new();
        let mut responses = smallvec::SmallVec::<[PeerSource; MAX_HEADER_BATCHES_PER_TICK]>::new();
        let mut total_headers = 0_usize;
        let mut credit_refresh_needed = false;
        let mut direct_fetch: Vec<(PeerSource, Hash256)> = Vec::new();
        for _ in 0..MAX_HEADER_BATCHES_PER_TICK {
            if total_headers >= MAX_HEADERS_PER_TICK {
                break;
            }
            let Ok(InboundHeaders {
                headers,
                source,
                wire_response,
            }) = self.inbound_headers_rx.try_recv()
            else {
                break;
            };
            if wire_response {
                responses.extend(source);
            } else {
                embedded.extend(source);
            }
            let batch_len = headers.len();
            total_headers = total_headers.saturating_add(batch_len);
            if source.is_some_and(|source| !self.peer_table.is_current(source)) {
                continue;
            }

            self.consume_header_request(source, wire_response, headers.is_empty());

            let feeds_live_sync = wire_response
                && source.is_some_and(|source| {
                    self.scheduler
                        .lock()
                        .headers_sync
                        .get(&source)
                        .is_some_and(|owned| owned.presync.is_some())
                });

            if !feeds_live_sync
                && let Some((tip_hash, active_height)) = self.known_batch_outcome(&headers)
            {
                self.record_admitted_tips(None, Some(tip_hash), source);
                if let Some(source) = source {
                    self.peer_table
                        .note_announced_tip(source, tip_hash, active_height);
                    credit_refresh_needed = true;
                    if wire_response && !self.owns_body_fetch(source, tip_hash) {
                        direct_fetch.push((source, tip_hash));
                    }
                }
                continue;
            }

            let pre_tip = self.chain.chain_tip().map(|tip| tip.hash);
            let Some(admission) =
                self.route_headers_batch(&headers, source, wire_response, batch_len)
            else {
                continue;
            };
            if matches!(&admission, HeaderAdmission::Rejected(_)) {
                let demoted = bitcoin_rs_chain::chain::header_sync::demoted_tip_after_rejection(
                    &self.chain.block_tree(),
                    pre_tip,
                );
                if let Some(demoted) = demoted {
                    self.record_demoted_tip(demoted);
                }
            }
            self.handle_header_admission(
                admission,
                source,
                wire_response,
                batch_len,
                &mut direct_fetch,
                &mut credit_refresh_needed,
            );
        }
        self.post_headers_drain(credit_refresh_needed, direct_fetch, total_headers);
        self.header_ingress.finish(&responses);
        embedded
    }

    pub(super) fn protected_cached_invalid(
        &self,
        error: &ChainError,
        source: Option<PeerSource>,
    ) -> bool {
        matches!(error, ChainError::KnownInvalidHeader { .. })
            && source.is_some_and(|source| self.peer_table.source_inbound_or_manual(source))
    }

    fn handle_header_admission(
        &self,
        admission: HeaderAdmission,
        source: Option<PeerSource>,
        wire_response: bool,
        batch_len: usize,
        direct_fetch: &mut Vec<(PeerSource, Hash256)>,
        credit_refresh_needed: &mut bool,
    ) {
        match admission {
            HeaderAdmission::Accepted {
                accepted,
                announced_tip,
                active_height,
                demoted_tip,
            } => {
                self.record_admitted_tips(demoted_tip, announced_tip, source);
                if let (Some(tip_hash), Some(source)) = (announced_tip, source) {
                    self.peer_table
                        .note_announced_tip(source, tip_hash, active_height);
                    if wire_response && !self.owns_body_fetch(source, tip_hash) {
                        direct_fetch.push((source, tip_hash));
                    }
                }
                *credit_refresh_needed = true;
                tracing::debug!(
                    accepted,
                    received = batch_len,
                    "block sync: accepted inbound headers batch",
                );
            }
            HeaderAdmission::Rejected(error)
                if is_peer_fault(&error) && !self.protected_cached_invalid(&error, source) =>
            {
                let mut blamed_peer = None;
                if let Some(source) = source {
                    let disconnected = self.peer_table.disconnect_source(source);
                    self.scheduler.lock().clear_headers_sync_for(source);
                    if disconnected {
                        self.scheduler
                            .lock()
                            .window
                            .mark_peer_unresponsive(source, Instant::now());
                        blamed_peer = Some(source.endpoint);
                    }
                }
                if let Some(peer_addr) = blamed_peer {
                    tracing::warn!(
                        peer_addr = ?peer_addr,
                        received = batch_len,
                        %error,
                        "block sync: peer served invalid headers; disconnecting",
                    );
                } else {
                    tracing::warn!(
                        received = batch_len,
                        %error,
                        "block sync: rejected source-less or stale headers batch",
                    );
                }
            }
            HeaderAdmission::Rejected(error) => {
                if matches!(
                    error,
                    ChainError::MissingParent { .. } | ChainError::NoCommonAncestor { .. }
                ) {
                    self.request_headers_from(source);
                }
                tracing::warn!(
                    received = batch_len,
                    %error,
                    "block sync: rejected inbound headers batch",
                );
            }
            HeaderAdmission::Refused(error) => {
                self.request_ancestry_after_refusal(source, &error);
            }
        }
    }

    fn post_headers_drain(
        &self,
        credit_refresh_needed: bool,
        direct_fetch: Vec<(PeerSource, Hash256)>,
        total_headers: usize,
    ) {
        if credit_refresh_needed {
            self.refresh_active_peer_credit();
        }
        self.resolve_owned_body_fetches();
        if !direct_fetch.is_empty() {
            let chain = self.observe_chain_frontier();
            for (source, announced_tip) in direct_fetch {
                self.direct_fetch_announced_tip(source, announced_tip, &chain);
            }
        }
        self.drain_block_announcements();
        if total_headers > 0 {
            tracing::debug!(total_headers, "block sync: drained inbound headers");
        }
    }

    fn credit_known_block(&self, source: PeerSource, hash: Hash256) -> bool {
        let active_height = {
            let tree = self.chain.block_tree();
            if tree.lookup(hash).is_none() {
                return false;
            }
            tree.tip()
                .and_then(|tip| shared_active_height(&tree, tip.tip_id, hash))
                .and_then(|height| i32::try_from(height).ok())
        };
        self.peer_table
            .note_announced_tip(source, hash, active_height);
        true
    }

    fn drain_block_announcements(&self) {
        let pending = std::mem::take(&mut *self.block_announcements.lock());
        self.process_block_announcements(pending);
    }

    fn process_block_announcements(
        &self,
        pending: hashbrown::HashMap<PeerSource, BlockAnnouncement>,
    ) {
        if pending.is_empty() {
            return;
        }
        let mut credit_refresh_needed = false;
        let mut deferred = Vec::new();
        for (source, mut announcement) in pending {
            if !self.peer_table.is_current(source) {
                continue;
            }
            if let BlockAnnouncement::Single(hash) | BlockAnnouncement::Multiple(hash) =
                announcement
                && self.credit_known_block(source, hash)
            {
                credit_refresh_needed = true;
                if matches!(announcement, BlockAnnouncement::Single(_)) {
                    continue;
                }
                announcement = BlockAnnouncement::HeadersOnly;
            }
            let pending = {
                let scheduler = self.scheduler.lock();
                let now = Instant::now();
                scheduler
                    .header_request()
                    .is_some_and(|request| request.is_live(now))
                    || scheduler
                        .headers_sync
                        .get(&source)
                        .and_then(|owned| owned.request)
                        .is_some_and(|request| request.is_live(now))
            };
            if pending
                || self.request_headers_from(Some(source)) == TrackedGetheadersOutcome::Saturated
            {
                deferred.push((source, announcement));
            }
        }
        deferred.retain(|(source, _)| self.peer_table.is_current(*source));
        if !deferred.is_empty() {
            let mut announcements = self.block_announcements.lock();
            for (source, earlier) in deferred {
                announcements
                    .entry(source)
                    .and_modify(|later| *later = earlier.followed_by(*later))
                    .or_insert(earlier);
            }
        }
        if credit_refresh_needed {
            self.refresh_active_peer_credit();
        }
    }

    fn direct_fetch_announced_tip(
        &self,
        source: PeerSource,
        announced_tip: Hash256,
        chain: &ChainFrontier,
    ) -> GetdataRequestOutcome {
        let (Some(chain_tip), Some(required)) = (chain.chain_tip.as_ref(), chain.next_required)
        else {
            return GetdataRequestOutcome::default();
        };
        if chain.closed_for_recovery {
            return GetdataRequestOutcome::default();
        }
        let Some(height) = self.tip_height_on_active_branch(chain_tip.tip_id, announced_tip) else {
            return GetdataRequestOutcome::default();
        };
        if chain_tip.height.saturating_sub(required.height) >= COMPACT_RELAY_NEAR_TIP_BLOCKS
            || height < required.height
        {
            return GetdataRequestOutcome::default();
        }
        self.send_getdata_for_pending_blocks(source, height, chain)
    }

    fn tip_height_on_active_branch(&self, tip: NodeId, hash: Hash256) -> Option<u32> {
        let tree = self.chain.block_tree();
        let node_id = tree.lookup(hash)?;
        let height = tree.node(node_id).ok()?.height;
        tree.node_at_height_from(tip, height)
            .is_some_and(|on_branch| on_branch == node_id)
            .then_some(height)
    }

    fn request_ancestry_after_refusal(
        &self,
        source: Option<PeerSource>,
        error: &bitcoin_rs_chain::chain::HeaderRefusal,
    ) {
        let now = Instant::now();
        let mut last = self.refused_rerequest_at.lock();
        if last.is_none_or(|last| now.duration_since(last) >= HEADER_REQUEST_TIMEOUT) {
            *last = Some(now);
            drop(last);
            self.request_headers_from(source);
            tracing::debug!(
                %error,
                "block sync: header admission refused; requesting ancestry",
            );
        } else {
            tracing::debug!(
                %error,
                "block sync: header admission refused; ancestry request already recent",
            );
        }
    }

    fn consume_header_request(
        &self,
        source: Option<PeerSource>,
        wire_response: bool,
        batch_empty: bool,
    ) {
        let Some(source) = source.filter(|_| wire_response) else {
            return;
        };
        if !batch_empty {
            self.clear_header_request_for(source);
            return;
        }
        let mut scheduler = self.scheduler.lock();
        if let Some(owned) = scheduler.headers_sync.get_mut(&source) {
            if let Some(request) = owned.request.as_mut() {
                request.state = HeaderRequestState::Answered;
            }
            owned.presync = None;
        }
        let prune = scheduler
            .headers_sync
            .get(&source)
            .is_some_and(|owned| owned.request.is_none() && owned.presync.is_none());
        if prune {
            scheduler.headers_sync.remove(&source);
        }
        if scheduler.header_request_owner == Some(source)
            && scheduler
                .headers_sync
                .get(&source)
                .is_none_or(|owned| owned.request.is_none())
        {
            scheduler.header_request_owner = None;
        }
    }

    pub(super) fn clear_header_request_for(&self, source: PeerSource) {
        let mut scheduler = self.scheduler.lock();
        if let Some(owned) = scheduler.headers_sync.get_mut(&source) {
            owned.request = None;
        }
        if scheduler
            .headers_sync
            .get(&source)
            .is_some_and(|owned| owned.presync.is_none())
        {
            scheduler.headers_sync.remove(&source);
        }
        if scheduler.header_request_owner == Some(source) {
            scheduler.header_request_owner = None;
        }
    }

    fn clear_presync_for(&self, source: PeerSource) -> Option<HeadersSyncState> {
        let mut scheduler = self.scheduler.lock();
        let state = scheduler
            .headers_sync
            .get_mut(&source)
            .and_then(|owned| owned.presync.take());
        if scheduler
            .headers_sync
            .get(&source)
            .is_some_and(|owned| owned.request.is_none() && owned.presync.is_none())
        {
            scheduler.headers_sync.remove(&source);
        }
        state
    }

    pub(super) fn retire_timed_out_header_syncs(&self, now: Instant) {
        for source in self.clear_timed_out_header_syncs(now) {
            self.peer_table.disconnect_source(source);
            tracing::debug!(peer_addr = ?source.endpoint, "block sync: header sync request timed out");
        }
    }

    fn clear_timed_out_header_syncs(&self, now: Instant) -> Vec<PeerSource> {
        let below_floor = self.below_header_work_floor();
        let mut scheduler = self.scheduler.lock();
        let expired: Vec<_> = scheduler
            .headers_sync
            .iter()
            .filter_map(|(source, owned)| {
                let request = owned.request?;
                (request.state == HeaderRequestState::AwaitingResponse
                    && (below_floor || owned.presync.is_some())
                    && now.saturating_duration_since(request.requested_at) >= request.timeout())
                .then_some(*source)
            })
            .collect();
        for source in &expired {
            scheduler.clear_headers_sync_for(*source);
        }
        expired
    }

    fn below_header_work_floor(&self) -> bool {
        let minimum_work = self.chain.minimum_chain_work();
        self.chain
            .chain_tip()
            .is_none_or(|tip| tip.chainwork < minimum_work)
    }

    pub(super) fn resolve_owned_body_fetches(&self) {
        let snapshot = {
            let scheduler = self.scheduler.lock();
            if scheduler.owned_body_fetches.is_empty() {
                return;
            }
            scheduler.owned_body_fetches.clone()
        };
        let mut dead = Vec::new();
        let mut resolved = Vec::with_capacity(snapshot.len());
        {
            let tree = self.chain.block_tree();
            for (source, hash) in snapshot {
                if !self.peer_table.is_current(source) {
                    dead.push((source, hash));
                    continue;
                }
                let height = tree
                    .lookup(hash)
                    .and_then(|id| tree.node(id).ok().map(|node| node.height));
                if let Some(height) = height {
                    resolved.push((source, hash, height));
                }
            }
        }
        self.scheduler
            .lock()
            .owned_body_fetches
            .retain(|mark| !dead.contains(mark));
        for (source, hash, height) in resolved {
            self.install_resolved_owned_body_fetch(source, hash, height);
        }
    }

    pub(super) fn install_resolved_owned_body_fetch(
        &self,
        source: PeerSource,
        hash: Hash256,
        height: u32,
    ) {
        let current = self.peer_table.with_current(source, || {
            let mut scheduler = self.scheduler.lock();
            let SchedulerState {
                window,
                stager,
                owned_body_fetches,
                ..
            } = &mut *scheduler;
            let Some(index) = owned_body_fetches
                .iter()
                .position(|mark| *mark == (source, hash))
            else {
                return;
            };
            let installed = window.mark_owned_fetch(stager, source, hash, height, Instant::now())
                && window
                    .pending_owner(&hash)
                    .is_none_or(|owner| owner == source);
            if installed {
                owned_body_fetches.remove(index);
            }
        });
        if !current {
            self.scheduler
                .lock()
                .owned_body_fetches
                .retain(|mark| *mark != (source, hash));
        }
    }

    fn known_batch_outcome(
        &self,
        headers: &[bitcoin_rs_consensus::primitives::Header],
    ) -> Option<(Hash256, Option<i32>)> {
        let tree = self.chain.block_tree();
        let last_hash = Hash256::from(headers.last()?.compute_hash());
        headers
            .iter()
            .all(|header| {
                tree.lookup(Hash256::from(header.compute_hash()))
                    .and_then(|id| tree.node(id).ok())
                    .is_some_and(|node| !matches!(node.status, NodeStatus::Invalid))
            })
            .then(|| {
                (
                    last_hash,
                    tree.tip()
                        .and_then(|tip| shared_active_height(&tree, tip.tip_id, last_hash))
                        .and_then(|height| i32::try_from(height).ok()),
                )
            })
    }

    fn request_headers_from(&self, source: Option<PeerSource>) -> TrackedGetheadersOutcome {
        let Some(source) = source else {
            return TrackedGetheadersOutcome::Failed;
        };
        let header_height = self.chain.chain_tip().map_or(0, |tip| tip.height);
        let target_height = self
            .peer_table
            .sessions()
            .iter()
            .find(|session| session.endpoint == source.endpoint)
            .map_or(i32::MAX, |session| {
                headers_target_height(session.headers_horizon, session.info.as_ref())
            });
        self.send_getheaders_tracked(
            source,
            header_height,
            target_height,
            self.build_locator(),
            HeaderRequestKind::Frontier,
        )
    }

    pub(super) fn request_ready_headers(
        &self,
        peer: &UsablePeer,
        header_height: u32,
    ) -> GetheadersOutcome {
        if !header_probe_eligible(&peer.info) {
            return GetheadersOutcome::Suppressed;
        }
        self.send_getheaders(
            peer.source,
            header_height,
            headers_target_height(peer.headers_horizon, Some(&peer.info)),
            self.build_locator(),
        )
    }

    pub(super) fn request_headers_from_eligible(&self) {
        let source = self
            .peer_table
            .usable_peers()
            .into_iter()
            .filter(|session| session.info.as_ref().is_some_and(header_probe_eligible))
            .min_by_key(|session| session.endpoint)
            .map(|session| session.lease.source(session.endpoint));
        self.request_headers_from(source);
    }

    pub(super) fn refresh_active_peer_credit(&self) {
        let sessions = self.peer_table.sessions();
        let updates: Vec<(PeerSource, Option<i32>, Vec<Hash256>)> = {
            let tree = self.chain.block_tree();
            let Some(active_tip) = tree.tip() else {
                return;
            };
            sessions
                .into_iter()
                .filter_map(|session| {
                    let pending = self
                        .peer_table
                        .take_pending_tips(session.lease.source(session.endpoint));
                    let drained = !pending.is_empty();
                    let mut candidates = session.demonstrated_tips;
                    candidates.extend(pending);
                    let mut argmax: Option<(u32, Hash256)> = None;
                    let mut unresolved: Vec<(NodeId, u32, Hash256)> = Vec::new();
                    for hash in &candidates {
                        let Some(node_id) = tree.lookup(*hash) else {
                            continue;
                        };
                        let Ok(node) = tree.node(node_id) else {
                            continue;
                        };
                        if tree.node_at_height_from(active_tip.tip_id, node.height) == Some(node_id)
                        {
                            if argmax.is_none_or(|(max, _)| node.height > max) {
                                argmax = Some((node.height, *hash));
                            }
                        } else {
                            unresolved.push((node_id, node.height, *hash));
                        }
                    }
                    unresolved.sort_by_key(|entry| std::cmp::Reverse(entry.1));
                    let mut branch_kept: Vec<NodeId> = Vec::new();
                    let mut keep = Vec::with_capacity(unresolved.len() + 1);
                    let mut best_shared = argmax.map_or(0, |(height, _)| height);
                    let unresolved_cap = MAX_UNRESOLVED_DEMONSTRATED_TIPS
                        .saturating_sub(usize::from(argmax.is_some()));
                    for (node_id, height, hash) in unresolved {
                        if keep.len() >= unresolved_cap {
                            break;
                        }
                        if branch_kept.iter().any(|&kept_id| {
                            tree.node_at_height_from(kept_id, height) == Some(node_id)
                        }) {
                            continue;
                        }
                        branch_kept.push(node_id);
                        best_shared = best_shared
                            .max(shared_active_height(&tree, active_tip.tip_id, hash).unwrap_or(0));
                        keep.push(hash);
                    }
                    if let Some((_, hash)) = argmax {
                        keep.push(hash);
                    }
                    let needs_prune = keep.len() < candidates.len();
                    let credit = i32::try_from(best_shared).ok().filter(|height| {
                        session
                            .info
                            .is_some_and(|info| *height > info.best_known_height)
                    });
                    (needs_prune || credit.is_some() || drained)
                        .then(|| (session.lease.source(session.endpoint), credit, keep))
                })
                .collect()
        };
        for (source, credit, keep) in updates {
            self.peer_table.set_demonstrated_tips(source, keep);
            if let Some(height) = credit {
                self.peer_table.note_announced_height(source, height);
            }
        }
    }

    pub(super) fn request_headers_from_best_peer(
        &self,
        frontier: &SyncFrontier,
        exclude: Option<PeerSource>,
    ) {
        let (applied_height, header_height) = frontier.heights();
        let mut header_peer: Option<(PeerSource, SyncPeer)> = None;
        for peer in &frontier.usable_peers {
            let Some(candidate) = sync_peer_candidate(
                peer.source,
                &peer.info,
                peer.headers_horizon,
                applied_height,
            ) else {
                continue;
            };
            if exclude.is_some_and(|excluded| excluded == peer.source) {
                continue;
            }
            if header_peer
                .as_ref()
                .is_none_or(|(_, current)| outranks(*current, candidate))
            {
                header_peer = Some((peer.source, candidate));
            }
        }
        if let Some((source, peer)) = header_peer {
            let peer_best_height = u32::try_from(peer.best_known_height).unwrap_or(0);
            if peer_best_height > header_height {
                self.send_getheaders(
                    source,
                    header_height,
                    peer.best_known_height,
                    self.build_locator(),
                );
            }
        }
    }

    pub(super) fn probe_frontier_peer(
        &self,
        frontier: &SyncFrontier,
        source: PeerSource,
    ) -> GetheadersOutcome {
        if frontier.chain.applied_tip.is_none() || frontier.chain.chain_tip.is_none() {
            return GetheadersOutcome::Failed;
        }
        let frontier_owned = frontier.chain.next_required.is_some_and(|required| {
            let scheduler = self.scheduler.lock();
            scheduler.window.contains_pending(&required.hash)
                || scheduler.stager.contains(&required.hash)
        });
        if frontier_owned {
            return GetheadersOutcome::FrontierOwned;
        }
        let Some((our_height, target_height, locator)) = self.applied_frontier_probe(frontier)
        else {
            return GetheadersOutcome::Failed;
        };
        let outcome = self.send_getheaders(source, our_height, target_height, locator);
        if outcome == GetheadersOutcome::Sent {
            tracing::debug!(
                peer_addr = ?source.endpoint,
                "block sync: sent idle-frontier capability probe"
            );
        }
        outcome
    }

    pub(super) fn send_chain_sync_probe(
        &self,
        frontier: &SyncFrontier,
        source: PeerSource,
    ) -> GetheadersOutcome {
        let has_presync = {
            let scheduler = self.scheduler.lock();
            scheduler
                .headers_sync
                .get(&source)
                .is_some_and(|owned| owned.presync.is_some())
        };
        if has_presync {
            return GetheadersOutcome::Suppressed;
        }
        let Some(headers) = frontier.chain.chain_tip.as_ref() else {
            return GetheadersOutcome::Failed;
        };
        let locator = {
            let tree = self.chain.block_tree();
            let anchor = tree
                .node(headers.tip_id)
                .ok()
                .and_then(|node| node.parent)
                .unwrap_or(headers.tip_id);
            tree.block_locator(anchor, LOCATOR_MAX_ENTRIES)
        };
        let our_height = headers.height.saturating_sub(1);
        let target_height = i32::try_from(headers.height).unwrap_or(i32::MAX);
        let outcome = self.send_getheaders_tracked(
            source,
            our_height,
            target_height,
            locator,
            HeaderRequestKind::ChainSyncProbe,
        );
        if outcome == TrackedGetheadersOutcome::Sent {
            tracing::debug!(
                peer_addr = ?source.endpoint,
                "block sync: sent chain-sync eviction probe"
            );
        }
        outcome.outcome()
    }

    fn applied_frontier_probe(&self, frontier: &SyncFrontier) -> Option<(u32, i32, Vec<Hash256>)> {
        let (applied, headers) = (
            frontier.chain.applied_tip.as_ref()?,
            frontier.chain.chain_tip.as_ref()?,
        );
        let tree = self.chain.block_tree();
        let active_anchor = tree.node_at_height_from(headers.tip_id, applied.height)?;
        Some((
            applied.height,
            i32::try_from(headers.height).unwrap_or(i32::MAX),
            tree.block_locator(active_anchor, LOCATOR_MAX_ENTRIES),
        ))
    }

    pub(super) fn send_getheaders(
        &self,
        source: PeerSource,
        our_height: u32,
        target_height: i32,
        locator: Vec<Hash256>,
    ) -> GetheadersOutcome {
        self.send_getheaders_tracked(
            source,
            our_height,
            target_height,
            locator,
            HeaderRequestKind::Frontier,
        )
        .outcome()
    }

    fn send_getheaders_tracked(
        &self,
        source: PeerSource,
        our_height: u32,
        target_height: i32,
        locator: Vec<Hash256>,
        kind: HeaderRequestKind,
    ) -> TrackedGetheadersOutcome {
        let Some(locator_tip_hash) = locator.first().copied() else {
            return TrackedGetheadersOutcome::Failed;
        };
        let target_height = u32::try_from(target_height).unwrap_or(0);
        let now = Instant::now();
        if self.has_pending_getheaders(source, locator_tip_hash, target_height, now) {
            tracing::trace!(
                peer_addr = ?source.endpoint,
                our_height,
                target_height,
                "block sync: getheaders already pending",
            );
            return TrackedGetheadersOutcome::Suppressed;
        }
        let locator_hashes: Vec<bitcoin::BlockHash> = locator
            .into_iter()
            .map(|hash| bitcoin::BlockHash::from_byte_array(*hash.as_byte_array()))
            .collect();
        let getheaders = GetHeadersMessage::new(locator_hashes, bitcoin::BlockHash::all_zeros());
        let getheaders_version = getheaders.version;
        let msg = Message::GetHeaders(getheaders);
        let sent = self.peer_table.send_then(source, msg, || {
            let mut scheduler = self.scheduler.lock();
            scheduler.headers_sync.entry(source).or_default().request = Some(HeaderRequest {
                source,
                kind,
                locator_tip_hash,
                target_height,
                requested_at: now,
                state: HeaderRequestState::AwaitingResponse,
            });
            if kind == HeaderRequestKind::Frontier {
                let can_claim_owner = scheduler.header_request_owner.is_none_or(|owner| {
                    owner == source
                        || scheduler
                            .headers_sync
                            .get(&owner)
                            .and_then(|owned| owned.request)
                            .is_none_or(|request| !request.is_live(now))
                });
                if can_claim_owner {
                    scheduler.header_request_owner = Some(source);
                }
            } else if scheduler.header_request_owner == Some(source) {
                scheduler.header_request_owner = None;
            }
        });
        match sent {
            Ok(()) => {}
            Err(OutboundRefusal::Saturated(_)) => {
                tracing::debug!(
                    peer_addr = ?source.endpoint,
                    "block sync: getheaders deferred; node outbound budget is full"
                );
                return TrackedGetheadersOutcome::Saturated;
            }
            Err(OutboundRefusal::Closed(_)) => {
                tracing::warn!(
                    peer_addr = ?source.endpoint,
                    "block sync: outbound channel disconnected"
                );
                self.peer_table.disconnect_source(source);
                self.scheduler.lock().clear_headers_sync_for(source);
                return TrackedGetheadersOutcome::Failed;
            }
        }
        tracing::debug!(
            peer_addr = ?source.endpoint,
            our_height,
            target_height,
            getheaders_version,
            "block sync: sent getheaders"
        );
        TrackedGetheadersOutcome::Sent
    }

    fn has_pending_getheaders(
        &self,
        source: PeerSource,
        locator_tip_hash: Hash256,
        target_height: u32,
        now: Instant,
    ) -> bool {
        let below_floor = self.below_header_work_floor();
        let scheduler = self.scheduler.lock();
        let Some(owned) = scheduler.headers_sync.get(&source) else {
            return false;
        };
        let Some(request) = owned.request else {
            return false;
        };
        let unexpired = now.saturating_duration_since(request.requested_at) < request.timeout();
        match request.state {
            HeaderRequestState::ResponseQueued => true,
            HeaderRequestState::AwaitingResponse
                if below_floor || owned.presync.is_some() || unexpired =>
            {
                true
            }
            HeaderRequestState::Answered
                if request.locator_tip_hash == locator_tip_hash
                    && request.target_height == target_height
                    && unexpired =>
            {
                true
            }
            HeaderRequestState::AwaitingResponse | HeaderRequestState::Answered => false,
        }
    }

    pub(super) fn route_headers_batch(
        &self,
        headers: &[Header],
        source: Option<PeerSource>,
        wire_response: bool,
        batch_len: usize,
    ) -> Option<HeaderAdmission> {
        if wire_response && source.is_some_and(|source| !self.peer_table.is_current(source)) {
            return None;
        }
        if headers.is_empty() {
            if wire_response && let Some(source) = source {
                self.clear_presync_for(source);
            }
            return Some(self.chain.admit_headers(headers));
        }
        let Some(source) = source else {
            return self.route_staged_page(headers);
        };
        if !wire_response {
            return self.route_staged_page(headers);
        }
        let outcome = {
            let parked = {
                let mut scheduler = self.scheduler.lock();
                scheduler
                    .headers_sync
                    .get_mut(&source)
                    .and_then(|owned| owned.presync.take())
            };
            let mut state = if let Some(state) = parked {
                state
            } else {
                let (fork_id, minimum_work) = match self.presync_fork(headers) {
                    Err(error) => return Some(HeaderAdmission::Rejected(error)),
                    Ok(None) => return Some(self.chain.admit_headers(headers)),
                    Ok(Some(fork)) => fork,
                };
                let anchor = match self.header_anchor(fork_id) {
                    Ok(anchor) => anchor,
                    Err(error) => return Some(HeaderAdmission::Rejected(error)),
                };
                let params = anchor.network.headers_sync_params();
                HeadersSyncState::new(anchor, minimum_work, params, presync_salt())
            };
            let outcome = Self::advance_presync_state(&mut state, headers, batch_len);
            if self.peer_table.is_current(source) {
                self.scheduler
                    .lock()
                    .headers_sync
                    .entry(source)
                    .or_default()
                    .presync = Some(state);
            }
            outcome
        };
        if outcome.finished {
            self.clear_presync_for(source);
        }
        if let Some(error) = outcome.failure {
            self.clear_presync_for(source);
            self.settle_presync_fault(source, error);
            return None;
        }
        if outcome.finished && !outcome.request_more && outcome.ready_headers.is_empty() {
            self.peer_table.note_headers_horizon(source, outcome.height);
        } else {
            self.peer_table
                .note_headers_progress(source, outcome.height);
        }
        if outcome.request_more {
            self.send_presync_getheaders(source, outcome.locator, outcome.height);
        }
        if !outcome.ready_headers.is_empty() {
            let admission = self.chain.admit_headers(&outcome.ready_headers);
            if let HeaderAdmission::Refused(error) = admission {
                let dropped = self.clear_presync_for(source);
                if let Some(mut state) = dropped {
                    state.finalize();
                }
                self.request_ancestry_after_refusal(Some(source), &error);
                return None;
            }
            return Some(admission);
        }
        None
    }
    fn route_staged_page(&self, headers: &[Header]) -> Option<HeaderAdmission> {
        match self.presync_fork(headers) {
            Err(error) => Some(HeaderAdmission::Rejected(error)),
            Ok(Some(_)) => self
                .first_header_in_context(headers)
                .err()
                .map(HeaderAdmission::Rejected),
            Ok(None) => Some(self.chain.admit_headers(headers)),
        }
    }
    fn first_header_in_context(&self, headers: &[Header]) -> Result<(), ChainError> {
        let Some(first) = headers.first() else {
            return Ok(());
        };
        let tree = self.chain.block_tree();
        let prev_hash = Hash256::from(first.prev_blockhash);
        let parent_id = tree
            .lookup(prev_hash)
            .ok_or(ChainError::MissingParent { prev_hash })?;
        bitcoin_rs_chain::chain::validate_contextual_header(
            &tree,
            parent_id,
            first,
            self.chain.network(),
            bitcoin_rs_chain::chain::current_unix_seconds(),
            bitcoin_rs_chain::chain::HeaderValidationMode::LiveAdmission,
        )
    }

    fn advance_presync_state(
        state: &mut HeadersSyncState,
        headers: &[Header],
        batch_len: usize,
    ) -> PresyncOutcome {
        let (failure, request_more, ready_headers, finished) = match state.process(
            headers,
            batch_len >= bitcoin_rs_p2p::wire::MAX_HEADERS_MESSAGE_COUNT,
        ) {
            Ok(result) => (
                None,
                result.request_more,
                result.ready_headers,
                result.phase == HeadersSyncPhase::Final,
            ),
            Err(error) => (Some(error), false, Vec::new(), true),
        };
        PresyncOutcome {
            failure,
            request_more,
            ready_headers,
            locator: state.next_locator(),
            height: state.sync_height(),
            finished,
        }
    }

    fn anti_dos_work_threshold(&self, tree: &BlockTree) -> ChainWork {
        static CAP_REACHED: std::sync::Once = std::sync::Once::new();
        let near_tip = self.near_tip_work_threshold(tree);
        let off_best = tree.off_best_node_count();
        if off_best < MAX_OFF_BEST_HEADERS {
            return near_tip;
        }
        let best = tree.tip().map_or(ChainWork::ZERO, |tip| tip.chainwork);
        let threshold = near_tip.max(best.saturating_add(ChainWork::from(1_u64)));
        CAP_REACHED.call_once(|| {
            log::warn!(
                "block sync: {off_best} retained side-branch headers reached the cap of {MAX_OFF_BEST_HEADERS}; new side-branch headers now need work above the best header tip (threshold {threshold:?})"
            );
        });
        threshold
    }

    fn near_tip_work_threshold(&self, tree: &BlockTree) -> ChainWork {
        let minimum_work = self.chain.minimum_chain_work();
        let Some(tip) = self.chain.connected_tip() else {
            return minimum_work;
        };
        let Ok(node) = tree.node(tip.tip_id) else {
            log::error!(
                "applied tip {:?} is missing from the block tree; fork headers need the full tip work",
                tip.tip_id,
            );
            return minimum_work.max(tip.chainwork);
        };
        let buffer = bitcoin_rs_chain::chain::block_work(&node.header)
            .saturating_mul(ChainWork::from(NEAR_TIP_WORK_BLOCKS));
        minimum_work.max(tip.chainwork.saturating_sub(buffer))
    }

    fn presync_fork(&self, headers: &[Header]) -> Result<Option<(NodeId, ChainWork)>, ChainError> {
        let Some(first) = headers.first() else {
            return Ok(None);
        };
        let network = self.chain.network();
        let tree = self.chain.block_tree();
        let prev_hash = Hash256::from(first.prev_blockhash);
        let Some(fork_id) = tree.lookup(prev_hash) else {
            validate_pow(first, Hash256::from(first.compute_hash()), network)?;
            return Err(ChainError::MissingParent { prev_hash });
        };
        let fork = tree.node(fork_id)?;
        if fork.status == NodeStatus::Invalid {
            return Ok(None);
        }
        let mut claimed = fork.chainwork;
        let mut expected_prev = fork.hash;
        for header in headers {
            let actual_prev = Hash256::from(header.prev_blockhash);
            if actual_prev != expected_prev {
                return Err(ChainError::NonContinuousHeader {
                    expected_prev,
                    actual_prev,
                });
            }
            let hash = Hash256::from(header.compute_hash());
            validate_pow(header, hash, network)?;
            claimed = claimed.saturating_add(bitcoin_rs_chain::chain::block_work(header));
            expected_prev = hash;
        }
        let minimum_work = self.anti_dos_work_threshold(&tree);
        if claimed >= minimum_work {
            return Ok(None);
        }
        Ok(Some((fork_id, minimum_work)))
    }

    fn header_anchor(&self, fork_id: NodeId) -> Result<HeaderAnchor, ChainError> {
        let tree = self.chain.block_tree();
        let fork = tree.node(fork_id)?;
        let median_time_past = tree
            .median_time_past_at(fork_id)
            .ok_or(ChainError::UnknownNode { id: fork_id })?;
        Ok(HeaderAnchor {
            network: self.chain.network(),
            height: fork.height,
            hash: fork.hash,
            header: fork.header,
            chain_work: fork.chainwork,
            median_time_past,
            locator: tree.block_locator(fork_id, LOCATOR_MAX_ENTRIES),
        })
    }

    fn send_presync_getheaders(
        &self,
        source: PeerSource,
        locator: Vec<Hash256>,
        height: u32,
    ) -> GetheadersOutcome {
        let target_height = self
            .peer_table
            .sessions()
            .iter()
            .find(|session| session.endpoint == source.endpoint)
            .map_or(i32::MAX, |session| {
                headers_target_height(session.headers_horizon, session.info.as_ref())
            });
        self.send_getheaders(source, height, target_height, locator)
    }

    fn settle_presync_fault(&self, source: PeerSource, error: HeaderSyncError) {
        if !error.is_peer_fault() {
            tracing::debug!(
                peer_addr = ?source.endpoint,
                %error,
                "block sync: header presync gave up on a possibly reorged continuation",
            );
            return;
        }
        let disconnected = self.peer_table.disconnect_source(source);
        self.scheduler.lock().clear_headers_sync_for(source);
        if disconnected {
            self.scheduler
                .lock()
                .window
                .mark_peer_unresponsive(source, Instant::now());
        }
        tracing::warn!(
            peer_addr = ?source.endpoint,
            %error,
            "block sync: peer failed header presync validation; disconnecting",
        );
    }

    fn build_locator(&self) -> Vec<Hash256> {
        if let Some(tip) = self.chain.chain_tip() {
            return self
                .chain
                .block_tree()
                .block_locator(tip.tip_id, LOCATOR_MAX_ENTRIES);
        }
        std::vec![self.chain.network().genesis_block_hash()]
    }
}

impl SchedulerState {
    fn clear_headers_sync_for(&mut self, source: PeerSource) {
        self.headers_sync.remove(&source);
        if self.header_request_owner == Some(source) {
            self.header_request_owner = None;
        }
    }
}

fn header_probe_eligible(info: &PeerInfo) -> bool {
    let required =
        bitcoin::p2p::ServiceFlags::NETWORK.to_u64() | bitcoin::p2p::ServiceFlags::WITNESS.to_u64();
    info.services & required == required
}

fn headers_target_height(horizon: Option<u32>, info: Option<&PeerInfo>) -> i32 {
    let claimed = info.map_or(i32::MAX, |info| info.best_known_height);
    match horizon {
        Some(cap) => claimed.min(i32::try_from(cap).unwrap_or(i32::MAX)),
        None => claimed,
    }
}

fn presync_salt() -> [u8; 16] {
    use bitcoin::secp256k1::rand::RngCore as _;
    let mut salt = [0_u8; 16];
    bitcoin::secp256k1::rand::thread_rng().fill_bytes(&mut salt);
    salt
}

#[cfg(test)]
mod stale_tip_routing_tests {
    use super::super::BlockSync;
    use super::super::test_support::fixture_endpoint;
    use crate::test_support::TestResult;
    use bitcoin::hashes::Hash as _;
    use bitcoin_rs_chain::chain::{BlockTree, NodeStatus};
    use bitcoin_rs_consensus::header_rules::ChainWork;
    use bitcoin_rs_consensus::primitives::{Hash256, Network};
    use bitcoin_rs_p2p::{InboundHeaders, Message};
    use std::sync::Arc;

    fn routing_sync(
        tree: BlockTree,
        floor: ChainWork,
    ) -> (
        BlockSync,
        Arc<bitcoin_rs_p2p::PeerTable>,
        crossbeam_channel::Sender<bitcoin_rs_p2p::InboundHeaders>,
    ) {
        let peers = Arc::new(bitcoin_rs_p2p::PeerTable::new());
        let (headers_tx, headers_rx) = crossbeam_channel::unbounded();
        let (_blocks_tx, blocks_rx) = crossbeam_channel::unbounded();
        let mut tree = tree;
        let applied = Arc::new(arc_swap::ArcSwapOption::new(tree.tip()));
        let header_tip = tree.tip_handle();
        let chain = Arc::new(
            fixture_endpoint(
                header_tip,
                applied,
                Arc::new(parking_lot::RwLock::new(tree)),
            )
            .with_minimum_chain_work(floor),
        );
        let sync = BlockSync::new(
            chain,
            Arc::clone(&peers),
            headers_rx,
            blocks_rx,
            crate::p2p::sync::syncing_ibd_latch(),
        );
        (sync, peers, headers_tx)
    }

    fn connected_peer(
        peers: &Arc<bitcoin_rs_p2p::PeerTable>,
        port: u16,
        best_height: i32,
    ) -> (
        bitcoin_rs_p2p::PeerSource,
        bitcoin_rs_p2p::test_support::MessageReceiver,
    ) {
        let (tx, rx) = bitcoin_rs_p2p::test_support::message_channel();
        let lease = bitcoin_rs_p2p::PeerLease::new(tx);
        let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
        let endpoint = bitcoin_rs_p2p::PeerEndpoint::Ip(addr);
        peers.register(endpoint, lease.clone());
        let info = bitcoin_rs_p2p::peer_info::PeerInfo {
            addr: endpoint.into(),
            endpoint: Some(endpoint),
            network: endpoint.net(),
            version: 70016,
            wtxid_relay: false,
            relay_transactions: true,
            compact_block_relay: false,
            send_headers: false,
            services: bitcoin::p2p::ServiceFlags::NETWORK.to_u64()
                | bitcoin::p2p::ServiceFlags::WITNESS.to_u64(),
            user_agent: String::from("/test/"),
            start_height: best_height,
            best_known_height: best_height,
            conn_time: 0,
            inbound: false,
            addr_bind: bitcoin_rs_p2p::TransportRemote::new(addr),
            time_offset: 0,
            counters: Arc::new(bitcoin_rs_p2p::PeerCounters::default()),
            transport: bitcoin_rs_p2p::TransportProtocol::V1,
        };
        peers.publish_info(endpoint, &lease, info);
        (lease.source_ip(addr), rx)
    }

    fn budgeted_peer(
        peers: &Arc<bitcoin_rs_p2p::PeerTable>,
        aggregate: &Arc<bitcoin_rs_p2p::connection::SharedOutboundBudget>,
        port: u16,
    ) -> (
        bitcoin_rs_p2p::PeerSource,
        bitcoin_rs_p2p::test_support::MessageReceiver,
    ) {
        use bitcoin_rs_p2p::test_support::{message_channel, synthetic_peer};

        let (tx, rx) = message_channel();
        let lease = bitcoin_rs_p2p::PeerLease::new(tx).with_shared_budget(aggregate);
        let endpoint = bitcoin_rs_p2p::PeerEndpoint::Ip(([127, 0, 0, 1], port).into());
        peers.register(endpoint, lease.clone());
        peers.publish_info(endpoint, &lease, synthetic_peer(endpoint.into(), 2));
        (lease.source(Some(endpoint)), rx)
    }

    fn regtest_tree_with_main() -> BlockTree {
        let mut tree = BlockTree::new();
        let genesis = Network::Regtest.genesis_block();
        tree.insert_node(None, genesis.header, NodeStatus::HeaderValid)
            .unwrap_or_else(|error| panic!("genesis inserts: {error}"));
        let mut prev = genesis.block_hash();
        let mut tip_id = tree
            .lookup(Hash256::from(prev))
            .unwrap_or_else(|| panic!("genesis indexed"));
        for height in 1..=2_u32 {
            let header =
                bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_header(prev, height)
                    .unwrap_or_else(|error| panic!("fixture mines: {error}"));
            prev = header.compute_hash();
            tip_id = tree
                .insert_node(Some(tip_id), header, NodeStatus::HeaderValid)
                .unwrap_or_else(|error| panic!("main header inserts: {error}"));
        }
        tree
    }

    // P2P-12, SYNC-03
    #[test]
    fn missing_parent_probe_skips_address_fetch_connections() -> TestResult {
        use bitcoin_rs_p2p::test_support::{address_fetch_channel, synthetic_peer, test_addr};

        let floor = ChainWork::from_be_bytes(Network::Regtest.minimum_chain_work());
        let (sync, peers, _headers) = routing_sync(regtest_tree_with_main(), floor);
        let addr = test_addr(18440, 0)?;
        let (fetch, incoming) = address_fetch_channel();
        peers.register(addr, fetch.clone());
        assert!(peers.publish_info(addr, &fetch, synthetic_peer(addr, 8)));
        sync.request_headers_from_eligible();
        assert!(incoming.is_empty());
        let (_regular, relay) = connected_peer(&peers, 18441, 8);
        sync.request_headers_from_eligible();
        assert!(matches!(relay.try_recv()?, Message::GetHeaders(_)));
        assert!(incoming.is_empty());
        Ok(())
    }

    #[test]
    fn ready_exchange_once_per_connection_despite_equal_or_stale_height() -> TestResult {
        let tree = regtest_tree_with_main();
        let tip = tree.tip().ok_or("missing local tip")?;
        let floor = ChainWork::from_be_bytes(Network::Regtest.minimum_chain_work());
        let (sync, peers, headers_tx) = routing_sync(tree, floor);
        let (other, other_rx) = connected_peer(&peers, 18448, 2);
        sync.on_peer_ready(other);
        sync.tick();
        assert!(matches!(other_rx.try_recv()?, Message::GetHeaders(_)));

        let mut previous = None;
        for height in [2, 1, -1] {
            let (source, rx) = connected_peer(&peers, 18449, height);
            if let Some(stale) = previous {
                sync.on_peer_ready(stale);
                sync.tick();
                assert!(rx.is_empty(), "a stale event cannot target its replacement");
            }
            sync.on_peer_ready(source);
            sync.on_peer_ready(source);
            sync.tick();
            let Message::GetHeaders(request) = rx.try_recv()? else {
                panic!("the new link must discover the fork even with another request live");
            };
            assert_eq!(
                request
                    .locator_hashes
                    .first()
                    .map(|hash| *hash.as_byte_array()),
                Some(*tip.hash.as_byte_array())
            );
            assert_eq!(
                request
                    .locator_hashes
                    .last()
                    .map(|hash| *hash.as_byte_array()),
                Some(*Network::Regtest.genesis_block_hash().as_byte_array())
            );
            assert!(rx.is_empty());
            headers_tx.send(InboundHeaders {
                headers: vec![Network::Regtest.genesis_block().header],
                source: Some(source),
                wire_response: true,
            })?;
            sync.tick();
            sync.on_peer_ready(source);
            sync.tick();
            assert!(
                rx.is_empty(),
                "a completed exchange must not rearm on a duplicate event"
            );
            previous = Some(source);
        }
        assert!(other_rx.is_empty());
        Ok(())
    }

    #[test]
    fn ready_exchange_empty_answers_pace_but_do_not_lose_a_later_inv() -> TestResult {
        let floor = ChainWork::from_be_bytes(Network::Regtest.minimum_chain_work());
        let (sync, peers, headers_tx) = routing_sync(regtest_tree_with_main(), floor);
        let (first, first_rx) = connected_peer(&peers, 18453, 2);
        let (second, second_rx) = connected_peer(&peers, 18454, 2);
        for (source, rx) in [(first, &first_rx), (second, &second_rx)] {
            sync.on_peer_ready(source);
            sync.tick();
            assert!(matches!(rx.try_recv()?, Message::GetHeaders(_)));
            headers_tx.send(InboundHeaders {
                headers: vec![],
                source: Some(source),
                wire_response: true,
            })?;
        }
        sync.tick();
        sync.announce_block(second, Hash256::from_le_bytes(&[0x44; 32]));
        sync.tick();
        assert!(first_rx.is_empty() && second_rx.is_empty());
        for source in [first, second] {
            {
                let mut scheduler = sync.scheduler.lock();
                let request = scheduler
                    .headers_sync
                    .get_mut(&source)
                    .and_then(|owned| owned.request.as_mut())
                    .ok_or("missing empty answer pacing deadline")?;
                request.requested_at = std::time::Instant::now()
                    .checked_sub(request.timeout())
                    .ok_or("test instant underflow")?;
            }
            sync.tick();
            assert!(first_rx.is_empty());
            if source == first {
                assert!(second_rx.is_empty());
            }
        }
        assert!(matches!(second_rx.try_recv()?, Message::GetHeaders(_)));
        sync.tick();
        assert!(second_rx.is_empty());
        Ok(())
    }

    #[test]
    fn ready_exchange_discovers_equal_and_heavier_rejoining_forks() -> TestResult {
        let floor = ChainWork::from_be_bytes(Network::Regtest.minimum_chain_work());
        for (claim, last) in [(2, 102), (1, 103)] {
            let (sync, peers, headers_tx) = routing_sync(regtest_tree_with_main(), floor);
            let (source, rx) = connected_peer(&peers, 18450, claim);
            sync.on_peer_ready(source);
            sync.tick();
            assert!(matches!(rx.try_recv()?, Message::GetHeaders(_)));

            let mut prev = Network::Regtest.genesis_block().block_hash();
            let mut headers = Vec::new();
            for height in 101..=last {
                let header =
                    bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_header(prev, height)?;
                prev = header.compute_hash();
                headers.push(header);
            }
            headers_tx.send(InboundHeaders {
                headers,
                source: Some(source),
                wire_response: true,
            })?;
            sync.tick();
            let fork = Hash256::from(prev);
            assert!(sync.chain.block_tree().lookup(fork).is_some());
            if last == 103 {
                assert_eq!(sync.chain.chain_tip().ok_or("missing fork tip")?.hash, fork);
                assert!(
                    rx.try_iter()
                        .any(|message| matches!(message, Message::GetData(_)))
                );
            }
        }
        Ok(())
    }

    #[test]
    fn ready_exchange_requires_published_header_services_on_inbound_links() -> TestResult {
        use bitcoin::p2p::ServiceFlags;
        use bitcoin_rs_p2p::test_support::{message_channel, synthetic_peer, test_addr};

        let floor = ChainWork::from_be_bytes(Network::Regtest.minimum_chain_work());
        let (sync, peers, _headers_tx) = routing_sync(regtest_tree_with_main(), floor);
        let addr = test_addr(18455, 0)?;
        for services in [
            ServiceFlags::NETWORK,
            ServiceFlags::WITNESS,
            ServiceFlags::NETWORK | ServiceFlags::WITNESS,
        ] {
            let (tx, rx) = message_channel();
            let lease = bitcoin_rs_p2p::PeerLease::new_inbound(tx);
            peers.register(addr, lease.clone());
            let source = lease.source(addr.endpoint());
            sync.on_peer_ready(source);
            let mut info = synthetic_peer(addr, 2);
            info.inbound = true;
            info.services = services.to_u64();
            peers.publish_info(addr, &lease, info);
            sync.tick();
            assert!(
                rx.is_empty(),
                "an event before publication is not readiness"
            );
            sync.on_peer_ready(source);
            sync.tick();
            if services == (ServiceFlags::NETWORK | ServiceFlags::WITNESS) {
                assert!(matches!(rx.try_recv()?, Message::GetHeaders(_)));
            }
            assert!(rx.is_empty());
        }
        Ok(())
    }

    #[test]
    fn ready_exchange_skips_disabled_sessions_before_and_after_notification() -> TestResult {
        let floor = ChainWork::from_be_bytes(Network::Regtest.minimum_chain_work());
        let (sync, peers, _headers_tx) = routing_sync(regtest_tree_with_main(), floor);
        for disable_first in [true, false] {
            let (source, rx) = connected_peer(&peers, 18451, 2);
            let lease = peers.lease_source(source).ok_or("missing peer lease")?;
            if disable_first {
                lease.cancel();
            }
            sync.on_peer_ready(source);
            if !disable_first {
                lease.cancel();
            }
            sync.tick();
            assert!(rx.is_empty(), "network disable cancels the exchange");
        }
        Ok(())
    }

    #[test]
    fn ready_exchange_retries_a_saturated_outbound_budget() -> TestResult {
        use bitcoin_rs_p2p::connection::SharedOutboundBudget;
        use bitcoin_rs_p2p::test_support::{hog, message_channel, synthetic_peer};

        let floor = ChainWork::from_be_bytes(Network::Regtest.minimum_chain_work());
        let (sync, peers, _headers_tx) = routing_sync(regtest_tree_with_main(), floor);
        let aggregate = Arc::new(SharedOutboundBudget::with_limits(512, 0));
        let hold = hog(&aggregate, 512);
        let (tx, rx) = message_channel();
        let lease = bitcoin_rs_p2p::PeerLease::new(tx).with_shared_budget(&aggregate);
        let endpoint = bitcoin_rs_p2p::PeerEndpoint::Ip(([127, 0, 0, 1], 18452).into());
        peers.register(endpoint, lease.clone());
        peers.publish_info(endpoint, &lease, synthetic_peer(endpoint.into(), 2));
        let source = lease.source(Some(endpoint));
        sync.on_peer_ready(source);
        sync.tick();
        assert!(peers.is_current(source) && rx.is_empty());
        drop(hold);
        sync.tick();
        assert!(matches!(rx.try_recv()?, Message::GetHeaders(_)));
        sync.tick();
        assert!(rx.is_empty());
        Ok(())
    }

    // P2P-07, SYNC-04
    #[test]
    fn saturated_announcement_retries_on_next_drain_without_new_inventory() -> TestResult {
        use bitcoin_rs_p2p::connection::SharedOutboundBudget;
        use bitcoin_rs_p2p::test_support::hog;
        let floor = ChainWork::from_be_bytes(Network::Regtest.minimum_chain_work());
        let (sync, peers, headers_tx) = routing_sync(regtest_tree_with_main(), floor);
        let aggregate = Arc::new(SharedOutboundBudget::with_limits(512, 0));
        let (source, rx) = budgeted_peer(&peers, &aggregate, 18456);
        sync.on_peer_ready(source);
        sync.tick();
        assert!(matches!(rx.try_recv()?, Message::GetHeaders(_)));
        headers_tx.send(InboundHeaders {
            headers: vec![],
            source: Some(source),
            wire_response: true,
        })?;
        sync.tick();
        sync.clear_header_request_for(source);
        let known = Hash256::from(Network::Regtest.genesis_block().block_hash());
        let hold = hog(&aggregate, 512);
        sync.announce_block(source, known);
        sync.announce_block(source, Hash256::from_le_bytes(&[42; 32]));
        sync.drain_block_announcements();
        assert!(rx.is_empty());
        assert_eq!(sync.block_announcements.lock().len(), 1);
        sync.announce_block(source, Hash256::from_le_bytes(&[43; 32]));
        sync.drain_block_announcements();
        assert!(rx.is_empty());
        assert_eq!(sync.block_announcements.lock().len(), 1);
        drop(hold);
        sync.drain_block_announcements();
        assert!(matches!(rx.try_recv()?, Message::GetHeaders(_)));
        assert!(rx.is_empty());
        assert!(sync.block_announcements.lock().is_empty());
        sync.drain_block_announcements();
        assert!(rx.is_empty());
        Ok(())
    }

    // P2P-07
    #[test]
    fn known_block_does_not_hide_a_new_announcement_before_the_drain() {
        let (sync, peers, _headers_tx) = routing_sync(regtest_tree_with_main(), ChainWork::ZERO);
        let (source, rx) = connected_peer(&peers, 18448, 2);
        let known = Hash256::from(Network::Regtest.genesis_block().block_hash());
        let next = Hash256::from_le_bytes(&[42; 32]);

        sync.announce_block(source, known);
        sync.announce_block(source, next);
        sync.drain_block_announcements();

        assert!(matches!(
            rx.try_recv(),
            Ok(crate::p2p::Message::GetHeaders(_))
        ));
        assert!(rx.try_recv().is_err());
    }

    // P2P-07
    #[test]
    fn known_only_announcement_under_saturation_never_sends_after_release() {
        use bitcoin_rs_p2p::connection::SharedOutboundBudget;
        use bitcoin_rs_p2p::test_support::hog;
        let (sync, peers, _headers_tx) = routing_sync(regtest_tree_with_main(), ChainWork::ZERO);
        let aggregate = Arc::new(SharedOutboundBudget::with_limits(512, 0));
        let (source, rx) = budgeted_peer(&peers, &aggregate, 18457);
        let known = Hash256::from(Network::Regtest.genesis_block().block_hash());
        let hold = hog(&aggregate, 512);
        sync.announce_block(source, known);
        sync.drain_block_announcements();
        assert!(rx.is_empty());
        assert!(sync.block_announcements.lock().is_empty());
        drop(hold);
        sync.drain_block_announcements();
        assert!(rx.is_empty());
    }

    // P2P-07
    #[test]
    fn duplicate_known_block_only_credits_the_peer() {
        let (sync, peers, _headers_tx) = routing_sync(regtest_tree_with_main(), ChainWork::ZERO);
        let (source, rx) = connected_peer(&peers, 18448, 2);
        let known = Hash256::from(Network::Regtest.genesis_block().block_hash());
        sync.announce_block(source, known);
        sync.announce_block(source, known);
        sync.drain_block_announcements();

        assert!(rx.try_recv().is_err());
        assert!(
            peers
                .sessions()
                .iter()
                .any(|p| p.all_demonstrated_tips().contains(&known))
        );
        assert!(sync.block_announcements.lock().is_empty());
    }

    // P2P-07, SYNC-04
    #[test]
    fn saturated_announcement_is_discarded_for_a_replaced_session() {
        use bitcoin_rs_p2p::connection::SharedOutboundBudget;
        use bitcoin_rs_p2p::test_support::hog;
        let (sync, peers, _headers_tx) = routing_sync(regtest_tree_with_main(), ChainWork::ZERO);
        let aggregate = Arc::new(SharedOutboundBudget::with_limits(512, 0));
        let (source, rx) = budgeted_peer(&peers, &aggregate, 18458);
        let known = Hash256::from(Network::Regtest.genesis_block().block_hash());
        let hold = hog(&aggregate, 512);
        sync.announce_block(source, known);
        sync.announce_block(source, Hash256::from_le_bytes(&[43; 32]));
        sync.drain_block_announcements();
        assert_eq!(sync.block_announcements.lock().len(), 1);
        let (_replacement, replacement_rx) = budgeted_peer(&peers, &aggregate, 18458);
        drop(hold);
        sync.drain_block_announcements();
        assert!(rx.is_empty() && replacement_rx.is_empty());
        assert!(sync.block_announcements.lock().is_empty());
    }

    // P2P-07
    #[test]
    fn mixed_block_announcements_wait_for_the_existing_header_request() {
        let (sync, peers, _headers_tx) = routing_sync(regtest_tree_with_main(), ChainWork::ZERO);
        let (owner, owner_rx) = connected_peer(&peers, 18448, 2);
        let (source, rx) = connected_peer(&peers, 18449, 2);
        sync.request_headers_from(Some(owner));
        assert!(matches!(
            owner_rx.try_recv(),
            Ok(crate::p2p::Message::GetHeaders(_))
        ));
        let known = Hash256::from(Network::Regtest.genesis_block().block_hash());
        sync.announce_block(source, known);
        sync.announce_block(source, Hash256::from_le_bytes(&[42; 32]));
        sync.announce_block(source, known);
        sync.drain_block_announcements();

        assert!(rx.try_recv().is_err());
        assert_eq!(sync.scheduler.lock().header_request_owner, Some(owner));
        assert_eq!(sync.block_announcements.lock().len(), 1);
        assert!(
            peers
                .sessions()
                .iter()
                .any(|p| p.all_demonstrated_tips().contains(&known))
        );
        sync.announce_block(source, known);
        sync.clear_header_request_for(owner);
        sync.drain_block_announcements();

        assert!(matches!(
            rx.try_recv(),
            Ok(crate::p2p::Message::GetHeaders(_))
        ));
        assert!(rx.try_recv().is_err());
        assert!(sync.block_announcements.lock().is_empty());
    }

    // P2P-07
    #[test]
    fn deferred_headers_preserve_later_known_tip_credit_with_or_without_another_unknown() {
        for mixed in [false, true] {
            let (sync, peers, _headers_tx) =
                routing_sync(regtest_tree_with_main(), ChainWork::ZERO);
            let (owner, owner_rx) = connected_peer(&peers, 18448, 2);
            let (source, rx) = connected_peer(&peers, 18449, 2);
            let genesis = Hash256::from(Network::Regtest.genesis_block().block_hash());
            let tip = sync
                .chain
                .chain_tip()
                .unwrap_or_else(|| panic!("tree has a tip"))
                .hash;
            let credited = |hash| {
                peers.sessions().iter().any(|peer| {
                    peer.lease.source(peer.endpoint) == source
                        && peer.all_demonstrated_tips().contains(&hash)
                })
            };
            sync.request_headers_from(Some(owner));
            assert!(matches!(
                owner_rx.try_recv(),
                Ok(crate::p2p::Message::GetHeaders(_))
            ));
            sync.announce_block(source, genesis);
            sync.announce_block(source, Hash256::from_le_bytes(&[42; 32]));
            sync.drain_block_announcements();
            assert!(credited(genesis));
            assert!(!credited(tip));
            assert_eq!(sync.scheduler.lock().header_request_owner, Some(owner));
            assert!(rx.try_recv().is_err());

            if mixed {
                let earlier = std::mem::take(&mut *sync.block_announcements.lock());
                sync.announce_block(source, tip);
                sync.announce_block(source, Hash256::from_le_bytes(&[43; 32]));
                sync.process_block_announcements(earlier);
                assert!(!credited(tip));
            } else {
                sync.announce_block(source, tip);
            }
            sync.drain_block_announcements();
            assert!(credited(tip));
            assert_eq!(sync.scheduler.lock().header_request_owner, Some(owner));
            assert!(rx.try_recv().is_err());
            assert!(owner_rx.try_recv().is_err());

            sync.clear_header_request_for(owner);
            sync.drain_block_announcements();
            assert_eq!(sync.scheduler.lock().header_request_owner, Some(source));
            assert!(matches!(
                rx.try_recv(),
                Ok(crate::p2p::Message::GetHeaders(_))
            ));
            assert!(rx.try_recv().is_err());
            assert!(sync.block_announcements.lock().is_empty());
        }
    }

    // P2P-07
    #[test]
    fn unknown_announcers_take_turns_after_header_request_release() {
        let (sync, peers, _headers_tx) = routing_sync(regtest_tree_with_main(), ChainWork::ZERO);
        let (a, a_rx) = connected_peer(&peers, 18448, 2);
        let (b, b_rx) = connected_peer(&peers, 18449, 2);
        sync.announce_block(a, Hash256::from_le_bytes(&[42; 32]));
        sync.announce_block(b, Hash256::from_le_bytes(&[43; 32]));
        sync.drain_block_announcements();

        let (first, second, waiting_rx) = match (a_rx.try_recv(), b_rx.try_recv()) {
            (Ok(crate::p2p::Message::GetHeaders(_)), Err(_)) => (a, b, &b_rx),
            (Err(_), Ok(crate::p2p::Message::GetHeaders(_))) => (b, a, &a_rx),
            _ => panic!("exactly one announcer must receive getheaders"),
        };
        assert_eq!(sync.scheduler.lock().header_request_owner, Some(first));
        sync.drain_block_announcements();
        assert!(a_rx.try_recv().is_err());
        assert!(b_rx.try_recv().is_err());
        assert_eq!(sync.scheduler.lock().header_request_owner, Some(first));

        sync.clear_header_request_for(first);
        sync.drain_block_announcements();
        assert!(matches!(
            waiting_rx.try_recv(),
            Ok(crate::p2p::Message::GetHeaders(_))
        ));
        assert_eq!(sync.scheduler.lock().header_request_owner, Some(second));
        assert!(a_rx.try_recv().is_err());
        assert!(b_rx.try_recv().is_err());
        assert!(sync.block_announcements.lock().is_empty());
    }

    // P2P-07
    #[test]
    fn answered_empty_header_request_keeps_the_block_announcement_until_cleared() {
        let (sync, peers, _headers_tx) = routing_sync(regtest_tree_with_main(), ChainWork::ZERO);
        let (source, rx) = connected_peer(&peers, 18448, 2);
        sync.request_headers_from(Some(source));
        assert!(matches!(
            rx.try_recv(),
            Ok(crate::p2p::Message::GetHeaders(_))
        ));
        sync.consume_header_request(Some(source), true, true);
        sync.announce_block(source, Hash256::from_le_bytes(&[42; 32]));
        sync.drain_block_announcements();
        assert!(rx.try_recv().is_err());
        assert_eq!(sync.block_announcements.lock().len(), 1);

        sync.clear_header_request_for(source);
        sync.drain_block_announcements();
        assert!(matches!(
            rx.try_recv(),
            Ok(crate::p2p::Message::GetHeaders(_))
        ));
        assert!(sync.block_announcements.lock().is_empty());
    }

    // P2P-10
    #[test]
    fn low_work_stale_tip_page_defers_while_broken_page_is_refused() {
        let tree = regtest_tree_with_main();
        let floor = ChainWork::from_be_bytes([0xFF_u8; 32]);
        let (sync, _peers, _headers_tx) = routing_sync(tree, floor);
        let genesis_prev = Network::Regtest.genesis_block().block_hash();
        let first =
            bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_header(genesis_prev, 101)
                .unwrap_or_else(|error| panic!("fixture mines: {error}"));
        let second = bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_header(
            first.compute_hash(),
            102,
        )
        .unwrap_or_else(|error| panic!("fixture mines: {error}"));
        let valid_page = [first, second];
        assert!(
            matches!(sync.presync_fork(&valid_page), Ok(Some(_))),
            "the fixture page must sit below the raised floor"
        );
        assert!(
            sync.first_header_in_context(&valid_page).is_ok(),
            "a valid low-work stale-tip page must defer, not admit past the hold"
        );
        let mut broken = valid_page;
        broken[1].nonce = broken[1].nonce.wrapping_add(1).wrapping_mul(7919);
        if bitcoin_rs_chain::chain::validate_pow(
            &broken[1],
            Hash256::from(broken[1].compute_hash()),
            Network::Regtest,
        )
        .is_ok()
        {
            broken[1].bits =
                bitcoin_rs_consensus::primitives::CompactTarget::from_consensus(0x1d00_ffff);
        }
        assert!(
            sync.presync_fork(&broken)
                .is_err_and(|error| super::super::peers::is_peer_fault(&error)),
            "a broken stale-tip page is refused whole with a peer fault"
        );
    }

    #[test]
    fn partial_prefix_rejection_preserves_demoted_tip() {
        let tree = regtest_tree_with_main();
        let floor = ChainWork::from_be_bytes(Network::Regtest.minimum_chain_work());
        let (sync, peers, headers_tx) = routing_sync(tree, floor);
        let (source, _rx) = connected_peer(&peers, 18445, 3);
        let pre_tip = sync
            .chain
            .chain_tip()
            .unwrap_or_else(|| panic!("tree has a tip"))
            .hash;
        let genesis_prev = Network::Regtest.genesis_block().block_hash();
        let mut batch = Vec::new();
        let mut prev = genesis_prev;
        for height in [101_u32, 102, 103] {
            let header =
                bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_header(prev, height)
                    .unwrap_or_else(|error| panic!("fixture mines: {error}"));
            prev = header.compute_hash();
            batch.push(header);
        }
        let mut too_early =
            bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_header(prev, 104)
                .unwrap_or_else(|error| panic!("fixture mines: {error}"));
        too_early.time = 1;
        bitcoin_rs_chain::chain::regtest_fixture::mine_header_to_declared_target(&mut too_early)
            .unwrap_or_else(|error| panic!("fixture mines: {error}"));
        batch.push(too_early);
        headers_tx
            .send(bitcoin_rs_p2p::InboundHeaders {
                headers: batch,
                source: Some(source),
                wire_response: false,
            })
            .unwrap_or_else(|error| panic!("queue stale-tip batch: {error}"));
        sync.drain_inbound_headers();
        let moved = sync
            .chain
            .chain_tip()
            .unwrap_or_else(|| panic!("tree has a tip"))
            .hash;
        assert_ne!(
            moved, pre_tip,
            "the above-floor prefix must move the tip before the tail fails"
        );
        let fresh = bitcoin_rs_p2p::PeerSource::for_test(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            18499,
        )));
        let pending = sync.stale_tips().pending_for(fresh, |_| true);
        assert!(
            pending.contains(&pre_tip),
            "the drain must retain the displaced tip for stale relay, got {pending:?}"
        );
    }

    #[test]
    fn duplicate_fetch_skips_owned_body() {
        let tree = regtest_tree_with_main();
        let floor = ChainWork::from_be_bytes(Network::Regtest.minimum_chain_work());
        let (sync, peers, headers_tx) = routing_sync(tree, floor);
        let (source, rx) = connected_peer(&peers, 18446, 3);
        let tip = sync
            .chain
            .chain_tip()
            .unwrap_or_else(|| panic!("tree has a tip"));
        let prev = bitcoin_rs_consensus::primitives::BlockHash::from(tip.hash);
        let header = bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_header(prev, 3)
            .unwrap_or_else(|error| panic!("fixture mines: {error}"));
        let tip_hash = Hash256::from(header.compute_hash());
        assert!(
            sync.enqueue_owned_body_fetch(source, tip_hash, || true),
            "the compact follow-up publishes ownership"
        );
        headers_tx
            .send(bitcoin_rs_p2p::InboundHeaders {
                headers: vec![header],
                source: Some(source),
                wire_response: true,
            })
            .unwrap_or_else(|error| panic!("queue owned announcement: {error}"));
        sync.drain_inbound_headers();
        assert!(
            sync.owns_body_fetch(source, tip_hash),
            "the owned mark must survive the drain that admitted its header"
        );
        let mut saw_getdata = false;
        while let Ok(message) = rx.try_recv() {
            if matches!(message, crate::p2p::Message::GetData(_)) {
                saw_getdata = true;
            }
        }
        assert!(
            !saw_getdata,
            "the owned body must not be direct-fetched twice"
        );
        let (control_source, control_rx) = connected_peer(&peers, 18447, 4);
        let tip = sync
            .chain
            .chain_tip()
            .unwrap_or_else(|| panic!("tree has a tip"));
        let prev = bitcoin_rs_consensus::primitives::BlockHash::from(tip.hash);
        let control_header =
            bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_header(prev, 4)
                .unwrap_or_else(|error| panic!("fixture mines: {error}"));
        headers_tx
            .send(bitcoin_rs_p2p::InboundHeaders {
                headers: vec![control_header],
                source: Some(control_source),
                wire_response: true,
            })
            .unwrap_or_else(|error| panic!("queue control announcement: {error}"));
        sync.drain_inbound_headers();
        let mut control_saw_getdata = false;
        while let Ok(message) = control_rx.try_recv() {
            if matches!(message, crate::p2p::Message::GetData(_)) {
                control_saw_getdata = true;
            }
        }
        assert!(
            control_saw_getdata,
            "the unowned control announcement must direct-fetch its body"
        );
    }
}
