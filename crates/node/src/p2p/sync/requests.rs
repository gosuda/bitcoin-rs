use super::BlockSync;
use super::GetdataRequestOutcome;
use super::SchedulerState;
use super::frontier::ChainFrontier;
use super::frontier::body_capability;
use super::peers::active_demonstrated_height;
use super::telemetry::metric_count;
use crate::p2p::download_window::BlockDownloadPolicy;
use crate::p2p::download_window::RefusalFilter;
use crate::p2p::download_window::SyncPeer;
use crate::p2p::download_window::{
    BodySourceVerdict, classify_body_source, servable_floor, serves_requested_height,
};
use bitcoin::hashes::Hash;
use bitcoin::p2p::message_blockdata::Inventory;
use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_p2p::Message;
use bitcoin_rs_p2p::connection::PeerSource;
use bitcoin_rs_p2p::dispatch::{BlockFetchError, BlockFetcher};
use smallvec::SmallVec;
use std::time::Duration;
use std::time::Instant;
use std::vec::Vec;

pub(super) const COMPACT_RELAY_NEAR_TIP_BLOCKS: u32 = 5;

pub(super) const BODY_UNAVAILABLE_RETRY: Duration = Duration::from_mins(1);

pub(super) const MAX_UNAVAILABLE_BODY_RECORDS: usize = 65_536;

#[derive(Debug, Default)]
pub(super) struct UnavailableBodies {
    answered: hashbrown::HashMap<(PeerSource, Hash256), Instant>,
}

impl UnavailableBodies {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn note(&mut self, source: PeerSource, hash: Hash256, now: Instant) {
        self.answered
            .retain(|_, answered_at| Self::live(*answered_at, now));
        if self.answered.len() >= MAX_UNAVAILABLE_BODY_RECORDS
            && !self.answered.contains_key(&(source, hash))
            && let Some(oldest) = self
                .answered
                .iter()
                .min_by_key(|(_, answered_at)| **answered_at)
                .map(|(key, _)| *key)
        {
            self.answered.remove(&oldest);
        }
        self.answered.insert((source, hash), now);
    }

    pub(super) fn refuses(&self, source: PeerSource, hash: Hash256, now: Instant) -> bool {
        self.answered
            .get(&(source, hash))
            .is_some_and(|answered_at| Self::live(*answered_at, now))
    }

    pub(super) fn clear(&mut self, source: PeerSource, hash: Hash256) {
        self.answered.remove(&(source, hash));
    }

    pub(super) fn retain_owned_by(&mut self, owns: impl Fn(&PeerSource) -> bool) {
        self.answered.retain(|(source, _), _| owns(source));
    }

    fn live(answered_at: Instant, now: Instant) -> bool {
        now.saturating_duration_since(answered_at) < BODY_UNAVAILABLE_RETRY
    }
}

fn not_found_block_hash(item: &Inventory) -> Option<Hash256> {
    match item {
        Inventory::CompactBlock(hash) => Some(Hash256::from_le_bytes(hash.as_byte_array())),
        other => bitcoin_rs_p2p::inv::inventory_block_hash(other),
    }
}

fn release_unavailable_body(
    scheduler: &mut SchedulerState,
    source: PeerSource,
    hash: Hash256,
    now: Instant,
) -> bool {
    let owns_window_request = scheduler.window.pending_owner(&hash) == Some(source);
    let deferred = scheduler.deferred_body_fetch_index(source, hash);
    if !owns_window_request && deferred.is_none() {
        if scheduler.window.contains_pending(&hash) {
            scheduler.body_unavailable.note(source, hash, now);
        }
        return false;
    }
    if owns_window_request || scheduler.window.hedge_offered(source, &hash) {
        scheduler.window.reject_delivery(hash, Some(source), now);
    }
    if let Some(index) = deferred {
        scheduler.owned_body_fetches.remove(index);
    }
    scheduler.body_unavailable.note(source, hash, now);
    true
}

impl BlockFetcher for BlockSync {
    fn fetch_block_from_peer(&self, hash: Hash256, peer_id: u64) -> Result<(), BlockFetchError> {
        let _dispatch = self
            .getdata_dispatch
            .try_lock()
            .ok_or(BlockFetchError::Busy)?;
        let _exclude_apply = self.open_epoch.try_lock().ok_or(BlockFetchError::Busy)?;
        if self.chain.closed_for_recovery() {
            return Err(BlockFetchError::SyncUnavailable);
        }
        let tree = self.chain.block_tree();
        let node = tree
            .node_by_hash(hash)
            .ok_or(BlockFetchError::HeaderMissing)?;
        if node.status == bitcoin_rs_chain::chain::NodeStatus::Invalid {
            return Err(BlockFetchError::InvalidHeader);
        }
        let tip = self
            .chain
            .chain_tip()
            .ok_or(BlockFetchError::SyncUnavailable)?;
        let connected = self
            .chain
            .connected_tip()
            .ok_or(BlockFetchError::SyncUnavailable)?;
        let required = Self::required_body_from_tips(&tree, connected.hash, tip.tip_id)
            .ok_or(BlockFetchError::UnsupportedTarget)?;
        if node.height < required.height || tree.active_height_of(tip.tip_id, hash).is_none() {
            return Err(BlockFetchError::UnsupportedTarget);
        }
        self.peer_table
            .with_ready_node_id(peer_id, |source, lease, info| {
                if info.services & bitcoin::p2p::ServiceFlags::WITNESS.to_u64() == 0 {
                    return Err(BlockFetchError::PeerCannotServe);
                }
                let mut scheduler = self.scheduler.lock();
                if scheduler.owned_body_fetches.iter().any(|(_, h)| *h == hash) {
                    return Err(BlockFetchError::Busy);
                }
                let SchedulerState { window, stager, .. } = &mut *scheduler;
                window.retarget_request_branch(
                    stager,
                    &tip,
                    required.height,
                    &tree,
                    Instant::now(),
                );
                window.enqueue_on_demand(stager, source, node, required.hash, || {
                    let block = bitcoin::BlockHash::from_byte_array(*hash.as_byte_array());
                    lease
                        .send(Message::GetData(vec![Inventory::WitnessBlock(block)]))
                        .map_err(|refusal| {
                            if refusal.is_saturated() {
                                BlockFetchError::Busy
                            } else {
                                BlockFetchError::SendFailed
                            }
                        })
                })
            })
            .ok_or(BlockFetchError::PeerNotFound)?
    }
}

impl BlockSync {
    pub(crate) fn block_not_found(&self, source: PeerSource, items: &[Inventory]) -> bool {
        if !items
            .iter()
            .any(|item| not_found_block_hash(item).is_some())
        {
            return false;
        }
        let now = Instant::now();
        let mut released = 0_usize;
        self.peer_table.with_current(source, || {
            let mut scheduler = self.scheduler.lock();
            for hash in items.iter().filter_map(not_found_block_hash) {
                let asked = scheduler.window.pending_owner(&hash) == Some(source)
                    || scheduler
                        .owned_body_fetches
                        .iter()
                        .any(|(owner, owned)| *owner == source && *owned == hash)
                    || scheduler.window.probe_offered(source, &hash)
                    || scheduler.window.hedge_offered(source, &hash);
                if !asked {
                    continue;
                }
                if release_unavailable_body(&mut scheduler, source, hash, now) {
                    released += 1;
                }
            }
        });
        if released > 0 {
            metrics::counter!("node.sync.body_not_found_releases")
                .increment(u64::try_from(released).unwrap_or(u64::MAX));
            tracing::debug!(
                peer_addr = ?source.endpoint,
                released,
                "block sync: peer answered notfound for requested blocks; released for replan"
            );
        }
        released > 0
    }

    pub(crate) fn block_dropped_locally(&self, source: PeerSource, item: &Inventory) -> bool {
        let Some(hash) = not_found_block_hash(item) else {
            return false;
        };
        let now = Instant::now();
        let mut released = false;
        self.peer_table.with_current(source, || {
            let mut scheduler = self.scheduler.lock();
            let deferred = scheduler.deferred_body_fetch_index(source, hash);
            if let Some(index) = deferred {
                scheduler.owned_body_fetches.remove(index);
            }
            released = scheduler
                .window
                .release_locally_dropped_body(source, hash, now)
                || deferred.is_some();
        });
        if released {
            metrics::counter!("node.sync.body_local_drop_releases").increment(1);
            log::debug!(
                "block sync: released request for locally dropped block {hash} from {:?}",
                source.endpoint
            );
            return true;
        }
        false
    }

    pub(super) fn send_prefix_probes(&self, probe_peers: &[SyncPeer], now: Instant) {
        let _dispatch = self.getdata_dispatch.lock();
        let Some((owner, hashes, required_height)) =
            self.scheduler.lock().window.prefix_probe_plan()
        else {
            return;
        };
        let unavailable: SmallVec<[PeerSource; 8]> = {
            let scheduler = self.scheduler.lock();
            probe_peers
                .iter()
                .filter(|peer| {
                    hashes
                        .iter()
                        .any(|hash| scheduler.body_unavailable.refuses(peer.source, *hash, now))
                })
                .map(|peer| peer.source)
                .collect()
        };
        let candidates = probe_peers.iter().filter(|peer| {
            peer.source != owner
                && !unavailable.contains(&peer.source)
                && u32::try_from(peer.best_known_height)
                    .is_ok_and(|height| height >= required_height)
        });
        let mut successful = SmallVec::<[PeerSource; 8]>::new();
        for peer in candidates {
            let inventory = hashes
                .iter()
                .map(|hash| {
                    Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array(
                        *hash.as_byte_array(),
                    ))
                })
                .collect();
            if self
                .peer_table
                .send(peer.source, Message::GetData(inventory))
                .is_ok()
            {
                successful.push(peer.source);
            }
        }
        if successful.is_empty() {
            return;
        }
        let block_count = hashes.len();
        self.scheduler
            .lock()
            .window
            .confirm_prefix_probe(owner, hashes, &successful, now);
        tracing::info!(
            owner = ?owner.endpoint,
            alternates = successful.len(),
            blocks = block_count,
            "block sync: started common-prefix peer probe"
        );
    }

    fn compact_fetch_eligible(
        &self,
        request: &crate::p2p::download_window::PeerRequest,
        frontier: &ChainFrontier,
    ) -> bool {
        let Some(chain_tip) = frontier.chain_tip.as_ref() else {
            return false;
        };
        let Some((first_height, _)) = request.entries().next() else {
            return false;
        };
        chain_tip.height.saturating_sub(first_height) < COMPACT_RELAY_NEAR_TIP_BLOCKS
            && self.peer_table.compact_relay_of_source(request.owner())
    }

    pub(super) fn send_getdata_for_pending_blocks(
        &self,
        source: PeerSource,
        peer_best_height: u32,
        frontier: &ChainFrontier,
    ) -> GetdataRequestOutcome {
        self.send_getdata_for_pending_blocks_internal(source, false, peer_best_height, frontier)
    }

    pub(super) fn send_getdata_for_pending_blocks_allowing_retry(
        &self,
        source: PeerSource,
        peer_best_height: u32,
        frontier: &ChainFrontier,
    ) -> GetdataRequestOutcome {
        self.send_getdata_for_pending_blocks_internal(source, true, peer_best_height, frontier)
    }

    fn send_getdata_for_pending_blocks_internal(
        &self,
        source: PeerSource,
        allow_expired_retry_from_peer: bool,
        peer_best_height: u32,
        frontier: &ChainFrontier,
    ) -> GetdataRequestOutcome {
        let _dispatch = self.getdata_dispatch.lock();
        let now = Instant::now();
        let Some(request) = self.plan_peer_getdata_request(
            source,
            allow_expired_retry_from_peer,
            peer_best_height,
            frontier,
            now,
        ) else {
            return GetdataRequestOutcome::default();
        };
        self.dispatch_getdata_request(source, &request, frontier, now)
    }

    fn plan_peer_getdata_request(
        &self,
        source: PeerSource,
        allow_expired_retry_from_peer: bool,
        peer_best_height: u32,
        frontier: &ChainFrontier,
        now: Instant,
    ) -> Option<crate::p2p::download_window::PeerRequest> {
        let chain_tip = frontier.chain_tip.as_ref()?;
        let _applied_tip = frontier.applied_tip.as_ref()?;
        let required = frontier.next_required?;

        let info = self.peer_table.info_of_source(source)?;
        let policy = BlockDownloadPolicy {
            in_ibd: self.in_initial_block_download(),
            requested_height: required.height,
            active_height: Some(peer_best_height),
        };
        if !serves_requested_height(&info, &policy) {
            return None;
        }
        let servable_floor = servable_floor(&info, &policy);
        let tree = self.chain.block_tree();
        let mut scheduler = self.scheduler.lock();
        let SchedulerState {
            window,
            stager,
            body_unavailable,
            ..
        } = &mut *scheduler;
        let is_refused = |hash| body_unavailable.refuses(source, hash, now);
        let mut refusals = RefusalFilter::new(&is_refused);
        if allow_expired_retry_from_peer {
            window.next_peer_request_allowing_retry(
                stager,
                source,
                chain_tip,
                required.height,
                peer_best_height,
                servable_floor,
                &tree,
                now,
                &mut refusals,
            )
        } else {
            window.next_peer_request(
                stager,
                source,
                chain_tip,
                required.height,
                peer_best_height,
                servable_floor,
                &tree,
                now,
                &mut refusals,
            )
        }
    }

    fn dispatch_getdata_request(
        &self,
        source: PeerSource,
        request: &crate::p2p::download_window::PeerRequest,
        frontier: &ChainFrontier,
        now: Instant,
    ) -> GetdataRequestOutcome {
        let compact_fetch = self.compact_fetch_eligible(request, frontier);
        let mut inventory = Vec::with_capacity(request.len());
        for (_, hash) in request.entries() {
            let block_hash = bitcoin::BlockHash::from_byte_array(*hash.as_byte_array());
            inventory.push(if compact_fetch {
                Inventory::CompactBlock(block_hash)
            } else {
                Inventory::WitnessBlock(block_hash)
            });
        }
        let count = inventory.len();
        let msg = Message::GetData(inventory);

        let mut has_request_capacity = false;
        let sent = self.peer_table.send_then(source, msg, || {
            let mut scheduler = self.scheduler.lock();
            let SchedulerState { window, stager, .. } = &mut *scheduler;
            has_request_capacity = window.mark_requested(stager, request, source, now);
        });
        if let Err(refusal) = sent {
            if refusal.is_saturated() {
                tracing::debug!(
                    peer_addr = ?source.endpoint,
                    "block sync: getdata deferred; node outbound budget is full"
                );
            } else {
                tracing::warn!(
                    peer_addr = ?source.endpoint,
                    "block sync: outbound channel disconnected (getdata)"
                );
            }
            return GetdataRequestOutcome::default();
        }
        metrics::histogram!("node.sync.getdata_batch_size").record(metric_count(count));
        if compact_fetch {
            tracing::info!(
                peer_addr = ?source.endpoint,
                count,
                "block sync: requested compact blocks near tip"
            );
        }
        tracing::debug!(
            peer_addr = ?source.endpoint,
            count,
            compact = compact_fetch,
            applied_height = frontier.applied_tip.as_ref().map_or(0, |t| t.height),
            chain_height = frontier.chain_tip.as_ref().map_or(0, |t| t.height),
            "block sync: sent getdata batch"
        );
        GetdataRequestOutcome {
            sent: true,
            has_request_capacity,
        }
    }

    pub(super) fn send_cold_front_hedge(
        &self,
        owner: PeerSource,
        front_hash: Hash256,
        front_height: u32,
        now: Instant,
    ) -> Option<PeerSource> {
        let _dispatch = self.getdata_dispatch.lock();
        if self.scheduler.lock().window.pending_owner(&front_hash) != Some(owner) {
            return None;
        }
        let eligible = cold_front_candidates(
            &self.chain,
            self.peer_table.usable_peers(),
            (owner, front_hash),
            || self.in_initial_block_download(),
        )?;
        let candidates: SmallVec<[PeerSource; 8]> = {
            let scheduler = self.scheduler.lock();
            let window = &scheduler.window;
            let mut filtered: SmallVec<[PeerSource; 8]> = eligible
                .into_iter()
                .filter(|source| {
                    !window.peer_has_expired_pending(*source, now)
                        && !window.peer_in_staller_cooldown(*source, now)
                        && !scheduler.body_unavailable.refuses(*source, front_hash, now)
                })
                .collect();
            filtered.sort_by_key(|source| window.peer_priority_key(*source, now));
            filtered
        };
        let mut message = Message::GetData(vec![Inventory::WitnessBlock(
            bitcoin::BlockHash::from_byte_array(*front_hash.as_byte_array()),
        )]);
        for source in candidates {
            let sent = self.peer_table.send_then(source, message, || {
                self.scheduler
                    .lock()
                    .window
                    .confirm_cold_front_hedge(owner, source, front_hash);
            });
            match sent {
                Ok(()) => {
                    tracing::info!(
                        owner = ?owner.endpoint,
                        hedge_peer = ?source.endpoint,
                        %front_hash,
                        front_height,
                        "block sync: hedged stalled front"
                    );
                    return Some(source);
                }
                Err(refusal) => {
                    message = refusal.into_message();
                }
            }
        }
        None
    }
}

fn cold_front_candidates(
    chain: &crate::sync::SyncEndpoint,
    sessions: Vec<bitcoin_rs_p2p::PeerSession>,
    (owner, front_hash): (PeerSource, Hash256),
    in_initial_block_download: impl FnOnce() -> bool,
) -> Option<SmallVec<[PeerSource; 8]>> {
    let in_ibd = in_initial_block_download();
    let tree = chain.block_tree();
    let active_tip = chain.chain_tip()?.tip_id;
    let active_front_height = tree.active_height_of(active_tip, front_hash)?;
    let mut eligible = SmallVec::new();
    for session in sessions {
        let Some(peer) = session.info else {
            continue;
        };
        let source = session.lease.source(session.endpoint);
        if source == owner || peer.inbound {
            continue;
        }
        let active_height = if session.demonstrated_tips.is_empty() {
            u32::try_from(peer.best_known_height).ok()
        } else {
            active_demonstrated_height(&tree, active_tip, &session.demonstrated_tips)
        };
        let capability = body_capability(peer.best_known_height, active_height);
        if classify_body_source(&peer, capability, active_front_height, in_ibd)
            == BodySourceVerdict::ServesBodies
        {
            eligible.push(source);
        }
    }
    Some(eligible)
}

#[cfg(test)]
mod tests {
    use super::BODY_UNAVAILABLE_RETRY;
    use super::MAX_UNAVAILABLE_BODY_RECORDS;
    use super::UnavailableBodies;
    use super::release_unavailable_body;
    use crate::p2p::download_window::DownloadWindow;
    use crate::p2p::download_window::RefusalFilter;
    use bitcoin_rs_consensus::primitives::Hash256;
    use bitcoin_rs_p2p::connection::PeerSource;
    use std::net::IpAddr;
    use std::net::Ipv4Addr;
    use std::net::SocketAddr;
    use std::time::Duration;
    use std::time::Instant;

    fn test_addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn test_chain() -> (
        bitcoin_rs_chain::chain::BlockTree,
        Vec<(
            bitcoin_rs_chain::chain::NodeId,
            bitcoin_rs_consensus::primitives::Header,
        )>,
    ) {
        use bitcoin_rs_consensus::primitives::Header;
        let genesis = bitcoin_rs_consensus::primitives::Network::Regtest
            .genesis_block()
            .header;
        let headers: Vec<Header> = std::iter::successors(Some(genesis), |prev| {
            let height = prev.time.saturating_sub(genesis.time).saturating_add(1);
            let mut merkle = [0_u8; 32];
            merkle[..4].copy_from_slice(&height.to_le_bytes());
            Some(Header {
                prev_blockhash: prev.compute_hash(),
                merkle_root: bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&merkle),
                time: prev.time.saturating_add(1),
                ..*prev
            })
        })
        .take(32)
        .collect();
        let mut tree = bitcoin_rs_chain::chain::BlockTree::new();
        let mut parent = None;
        let mut nodes = Vec::with_capacity(headers.len());
        for header in headers {
            let inserted = tree
                .insert_node(
                    parent,
                    header,
                    bitcoin_rs_chain::chain::NodeStatus::HeaderValid,
                )
                .unwrap_or_else(|error| panic!("test header: {error}"));
            parent = Some(inserted);
            nodes.push((inserted, header));
        }
        (tree, nodes)
    }

    // P2P-05, P2P-09, SYNC-06
    #[test]
    fn cold_front_candidates_check_ibd_without_holding_the_tree() -> crate::test_support::TestResult
    {
        use crate::p2p::sync::{
            syncing_ibd_latch, test_support::synced_ibd_latch,
            tests::sync_with_header_chain_and_ibd,
        };
        use bitcoin::p2p::ServiceFlags;
        use bitcoin_rs_p2p::test_support::{
            connect_peer, current_source, synthetic_peer, test_addr as peer_addr,
        };

        for (ibd, allow_limited) in [(syncing_ibd_latch(), false), (synced_ibd_latch(), true)] {
            let (sync, peers, tree, _, expected) = sync_with_header_chain_and_ibd(1, ibd)?;
            let owner_addr = peer_addr(18_920, 0)?;
            let full_addr = peer_addr(18_920, 1)?;
            let limited_addr = peer_addr(18_920, 2)?;
            let _owner_receiver = connect_peer(&peers, synthetic_peer(owner_addr, 1));
            let _full_receiver = connect_peer(&peers, synthetic_peer(full_addr, 1));
            let mut limited_info = synthetic_peer(limited_addr, 1);
            limited_info.services =
                ServiceFlags::WITNESS.to_u64() | ServiceFlags::NETWORK_LIMITED.to_u64();
            let _limited_receiver = connect_peer(&peers, limited_info);
            let owner = current_source(&peers, owner_addr);
            let full = current_source(&peers, full_addr);
            let limited = current_source(&peers, limited_addr);
            let candidates = super::cold_front_candidates(
                &sync.chain,
                peers.usable_peers(),
                (owner, expected[0].0),
                || {
                    assert!(
                        tree.try_write().is_some(),
                        "IBD must be read before the hedge acquires the block tree"
                    );
                    sync.in_initial_block_download()
                },
            )
            .ok_or("missing active front")?;
            assert!(
                !candidates.contains(&owner),
                "owner must not be a cold-front hedge candidate"
            );
            assert!(
                candidates.contains(&full),
                "full peer must be a cold-front hedge candidate"
            );
            assert_eq!(
                candidates.contains(&limited),
                allow_limited,
                "limited peer eligibility must follow the IBD state"
            );
        }
        Ok(())
    }

    // P2P-09, SYNC-06
    #[test]
    fn active_branch_proof_supplies_limited_height_to_hedges_and_requests()
    -> crate::test_support::TestResult {
        use crate::p2p::sync::{
            syncing_ibd_latch, test_support::synced_ibd_latch,
            tests::sync_with_header_chain_and_ibd,
        };
        use bitcoin::hashes::Hash;
        use bitcoin::p2p::ServiceFlags;
        use bitcoin::p2p::message_blockdata::Inventory;
        use bitcoin_rs_p2p::Message;
        use bitcoin_rs_p2p::test_support::{
            connect_peer, current_source, synthetic_peer, test_addr as peer_addr,
        };

        for (ibd, allow_limited) in [(syncing_ibd_latch(), false), (synced_ibd_latch(), true)] {
            let (sync, peers, _tree, _, expected) = sync_with_header_chain_and_ibd(4, ibd)?;
            let owner_addr = peer_addr(18_924, 0)?;
            let limited_addr = peer_addr(18_924, 1)?;
            let _owner_receiver = connect_peer(&peers, synthetic_peer(owner_addr, 4));
            let mut limited_info = synthetic_peer(limited_addr, 0);
            limited_info.services =
                ServiceFlags::WITNESS.to_u64() | ServiceFlags::NETWORK_LIMITED.to_u64();
            let limited_receiver = connect_peer(&peers, limited_info);
            let owner = current_source(&peers, owner_addr);
            let limited = current_source(&peers, limited_addr);

            let candidates = || {
                super::cold_front_candidates(
                    &sync.chain,
                    peers.usable_peers(),
                    (owner, expected[0].0),
                    || sync.in_initial_block_download(),
                )
                .ok_or("missing active front")
            };
            assert!(!candidates()?.contains(&limited));
            peers.set_demonstrated_tips(limited, vec![expected[3].0]);
            let eligible = candidates()?;
            assert!(!eligible.contains(&owner));
            assert_eq!(eligible.contains(&limited), allow_limited);
            assert!(peers.disconnect_source(owner));
            sync.tick();
            let request = limited_receiver
                .try_iter()
                .find_map(|message| match message {
                    Message::GetData(items) => Some(items),
                    _ => None,
                });
            if !allow_limited {
                assert!(
                    request.is_none(),
                    "initial download must exclude limited peers"
                );
                continue;
            }
            let items = request.ok_or("no request after proving the active tip")?;
            assert_eq!(items.len(), expected.len());
            for (item, wanted) in items.iter().zip(&expected) {
                let Inventory::WitnessBlock(hash) = item else {
                    panic!("expected witness block request")
                };
                assert_eq!(hash.as_byte_array(), wanted.0.as_byte_array());
            }
        }
        Ok(())
    }

    fn scheduler_with_owner_pending(
        owner: PeerSource,
    ) -> (
        super::super::SchedulerState,
        bitcoin_rs_consensus::primitives::Hash256,
    ) {
        use bitcoin_rs_chain::chain::{ChainTxCount, TipSnapshot};
        use bitcoin_rs_consensus::header_rules::ChainWork;
        let budget = crate::p2p::sync::default_sync_budget(
            bitcoin_rs_consensus::primitives::Network::Regtest,
        );
        let mut window = DownloadWindow::new(budget);
        let mut stager = crate::p2p::BlockStager::new(budget);
        let (tree, nodes) = test_chain();
        let (tip_id, tip_header) = nodes[10];
        let now = Instant::now();
        let chain_tip = TipSnapshot {
            tip_id,
            chain_tx_count: ChainTxCount::UNKNOWN,
            height: 10,
            chainwork: ChainWork::from(11_u64),
            hash: bitcoin_rs_consensus::primitives::Hash256::from(tip_header.compute_hash()),
        };
        let never_refused = |_: bitcoin_rs_consensus::primitives::Hash256| false;
        let mut refusals = RefusalFilter::new(&never_refused);
        let request = window
            .next_peer_request(
                &mut stager,
                owner,
                &chain_tip,
                1,
                10,
                0,
                &tree,
                now,
                &mut refusals,
            )
            .unwrap_or_else(|| panic!("window must plan the test prefix"));
        let (_, hash) = request
            .entries()
            .next()
            .unwrap_or_else(|| panic!("plan must name a body"));
        assert!(window.mark_requested(&stager, &request, owner, now));
        let scheduler = super::super::SchedulerState {
            window,
            stager,
            header_request_owner: None,
            owned_body_fetches: Vec::new(),
            body_unavailable: UnavailableBodies::new(),
            chain_sync: hashbrown::HashMap::new(),
            headers_sync: hashbrown::HashMap::new(),
            stale_tip: super::super::StaleTipState::default(),
            expected_apply_cache: None,
        };
        (scheduler, hash)
    }

    #[test]
    fn racer_notfound_is_remembered_without_releasing_the_owner() {
        let owner = PeerSource::for_test(test_addr(9001));
        let racer = PeerSource::for_test(test_addr(9002));
        let (mut scheduler, hash) = scheduler_with_owner_pending(owner);
        let now = Instant::now();

        assert!(!release_unavailable_body(&mut scheduler, racer, hash, now));
        assert!(scheduler.body_unavailable.refuses(racer, hash, now));
        assert_eq!(scheduler.window.pending_owner(&hash), Some(owner));

        let unknown = bitcoin_rs_consensus::primitives::Hash256::from_le_bytes(&[0xab; 32]);
        assert!(!scheduler.window.contains_pending(&unknown));
        assert!(!release_unavailable_body(
            &mut scheduler,
            racer,
            unknown,
            now
        ));
        assert!(!scheduler.body_unavailable.refuses(racer, unknown, now));

        assert!(release_unavailable_body(&mut scheduler, owner, hash, now));
    }

    fn test_source(port: u16) -> PeerSource {
        PeerSource::for_test(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
    }

    fn test_hash(counter: u64) -> Hash256 {
        let mut bytes = [0_u8; 32];
        bytes[..8].copy_from_slice(&counter.to_le_bytes());
        Hash256::from_le_bytes(&bytes)
    }

    #[test]
    fn retains_every_live_record_without_a_budget_capacity() {
        let first = test_source(9_830);
        let second = test_source(9_831);
        let base = Instant::now();
        let mut ledger = UnavailableBodies::new();

        ledger.note(first, test_hash(1), base);
        ledger.note(second, test_hash(1), base + Duration::from_secs(1));
        ledger.note(first, test_hash(2), base + Duration::from_secs(2));
        let now = base + Duration::from_secs(2);
        assert!(ledger.refuses(first, test_hash(1), now));
        assert!(ledger.refuses(second, test_hash(1), now));
        assert!(ledger.refuses(first, test_hash(2), now));
        assert!(
            !ledger.refuses(second, test_hash(2), now),
            "records are keyed by exact connection"
        );
    }

    #[test]
    #[expect(clippy::expect_used)]
    fn safety_ceiling_evicts_oldest_live_and_stays_bounded() {
        let base = Instant::now();
        let mut ledger = UnavailableBodies::new();
        let filler = test_source(9_832);
        let newcomer = test_source(9_833);

        let ceiling = u64::try_from(MAX_UNAVAILABLE_BODY_RECORDS)
            .expect("the safety ceiling fits in a hash counter");
        for counter in 0..ceiling {
            let at = base + Duration::from_micros(counter);
            ledger.answered.insert((filler, test_hash(counter)), at);
        }
        let now = base + Duration::from_millis(100);
        ledger.note(newcomer, test_hash(u64::MAX), now);

        assert_eq!(
            ledger.answered.len(),
            MAX_UNAVAILABLE_BODY_RECORDS,
            "the ceiling bounds the ledger"
        );
        assert!(
            ledger.refuses(newcomer, test_hash(u64::MAX), now),
            "the newest answer is recorded"
        );
        assert!(
            !ledger.refuses(filler, test_hash(0), now),
            "only the oldest live record leaves at the ceiling"
        );
        assert!(ledger.refuses(filler, test_hash(1), now));
        assert!(
            ledger.refuses(
                filler,
                test_hash(1),
                base + Duration::from_micros(1)
                    + BODY_UNAVAILABLE_RETRY.saturating_sub(Duration::from_millis(1)),
            ),
            "a retained record refuses until the interval has passed"
        );
    }
}
