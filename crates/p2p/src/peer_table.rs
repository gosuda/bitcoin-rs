use crate::{PeerEndpoint, PeerRemote};
use std::hash::{BuildHasher, RandomState};

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bitcoin::p2p::ServiceFlags;
use bitcoin_rs_consensus::primitives::Hash256;
use hashbrown::{HashMap, HashSet};
use parking_lot::RwLock;

use crate::connection::{ConnectionId, OutboundRefusal, PeerLease, PeerSource};
use crate::counters::PeerCounters;
use crate::peer::CompactBlockNegotiation;
use crate::peer_info::{AddConnectionKind, PeerInfo, PeerRole};

const MAX_DEMONSTRATED_TIPS: usize = 8;
const MAX_PENDING_DEMONSTRATED_TIPS: usize = 64;

#[derive(Clone, Debug)]
pub struct PeerSession {
    pub endpoint: Option<PeerEndpoint>,
    pub addr: PeerRemote,
    pub lease: PeerLease,
    pub info: Option<PeerInfo>,
    pub demonstrated_tips: Vec<Hash256>,
    pub pending_tips: Vec<Hash256>,
    pub headers_horizon: Option<u32>,
    pub bip152_hb_to: bool,
    pub bip152_hb_from: bool,
}

impl PeerSession {
    #[must_use]
    pub fn all_demonstrated_tips(&self) -> Vec<Hash256> {
        let mut all = self.demonstrated_tips.clone();
        for tip in &self.pending_tips {
            if !all.contains(tip) {
                all.push(*tip);
            }
        }
        all
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerAnnouncementState {
    pub last_announced_block: Option<Hash256>,
    pub compact_high_bandwidth: Option<bool>,
    pub compact_version: Option<u64>,
    pub useful_block_sequence: u64,
    pub selected_high_bandwidth: bool,
    pub stale_tip_prefers_blocks: Option<bool>,
    pub package_relay: u64,
    pub fee_filter: u64,
}

#[derive(Debug)]
struct Entry {
    lease: PeerLease,
    info: Option<PeerInfo>,
    demonstrated_tips: Vec<Hash256>,
    pending_tips: Vec<Hash256>,
    headers_horizon: Option<u32>,
    announcement: PeerAnnouncementState,
    keyed_netgroup: u64,
    useful_tx_sequence: u64,
    minimum_ping: Option<Duration>,
    #[cfg(test)]
    onion_epoch: Option<u64>,
}

impl Entry {
    fn fresh(lease: PeerLease) -> Self {
        Self {
            lease,
            info: None,
            demonstrated_tips: Vec::new(),
            pending_tips: Vec::new(),
            headers_horizon: None,
            announcement: PeerAnnouncementState::default(),
            keyed_netgroup: 0,
            useful_tx_sequence: 0,
            minimum_ping: None,
            #[cfg(test)]
            onion_epoch: None,
        }
    }

    fn session(&self, addr: PeerRemote) -> PeerSession {
        PeerSession {
            endpoint: addr.endpoint(),
            addr,
            lease: self.lease.clone(),
            info: self.info.clone(),
            demonstrated_tips: self.demonstrated_tips.clone(),
            pending_tips: self.pending_tips.clone(),
            headers_horizon: self.headers_horizon,
            bip152_hb_to: self.announcement.selected_high_bandwidth,
            bip152_hb_from: self.announcement.compact_high_bandwidth == Some(true),
        }
    }
}

#[derive(Debug, Default)]
struct TableView {
    map: HashMap<PeerRemote, Entry>,
    reserved: OutboundCounts,
    automatic: HashMap<PeerEndpoint, Option<ConnectionId>>,
    automatic_probes: usize,
    retired: Vec<Arc<PeerCounters>>,
    settled_recv: u64,
    settled_sent: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct OutboundCounts {
    full: usize,
    block: usize,
    total: usize,
}

impl OutboundCounts {
    fn hold(&mut self, kind: AddConnectionKind) {
        self.total += 1;
        match kind {
            AddConnectionKind::OutboundFullRelay => self.full += 1,
            AddConnectionKind::BlockRelayOnly => self.block += 1,
            AddConnectionKind::AddrFetch | AddConnectionKind::Feeler => {}
        }
    }

    fn permits(self, kind: AddConnectionKind, full: usize, block: usize) -> bool {
        self.total < full.saturating_add(block)
            && match kind {
                AddConnectionKind::OutboundFullRelay => self.full < full,
                AddConnectionKind::BlockRelayOnly => self.block < block,
                AddConnectionKind::AddrFetch | AddConnectionKind::Feeler => true,
            }
    }
}

#[must_use]
pub(crate) struct OutboundDialSlot {
    table: Arc<PeerTable>,
    kind: AddConnectionKind,
    automatic: Option<PeerEndpoint>,
}

impl OutboundDialSlot {
    pub(crate) fn role(&self) -> PeerRole {
        self.kind.role()
    }

    pub(crate) fn bind(&self, lease: &PeerLease) {
        if let Some(addr) = self.automatic {
            self.table
                .entries
                .write()
                .automatic
                .insert(addr, Some(lease.connection_id()));
        }
    }
}

impl Drop for OutboundDialSlot {
    fn drop(&mut self) {
        let mut entries = self.table.entries.write();
        if let Some(addr) = self.automatic {
            entries.automatic.remove(&addr);
            if self.kind == AddConnectionKind::Feeler {
                entries.automatic_probes -= 1;
                return;
            }
        }
        entries.reserved.total -= 1;
        match self.kind {
            AddConnectionKind::OutboundFullRelay => entries.reserved.full -= 1,
            AddConnectionKind::BlockRelayOnly => entries.reserved.block -= 1,
            AddConnectionKind::AddrFetch | AddConnectionKind::Feeler => {}
        }
    }
}

impl std::ops::Deref for TableView {
    type Target = HashMap<PeerRemote, Entry>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl std::ops::DerefMut for TableView {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.map
    }
}

fn live_sessions_of(entries: &TableView) -> Vec<PeerSource> {
    entries
        .iter()
        .filter(|(_, entry)| !entry.lease.is_cancelled())
        .map(|(key, entry)| entry.lease.source(key.endpoint()))
        .collect()
}

/// Nonces of outbound handshakes still in flight.
///
/// INVARIANT: a nonce is present exactly while its outbound handshake has not
///   completed. An inbound `version` carrying it proves we dialed ourselves
///   (Core `CConnman::CheckIncomingNonce`, `net.cpp`).
#[derive(Debug, Default)]
pub(crate) struct OutboundHandshakeNonces {
    nonces: parking_lot::Mutex<HashSet<u64>>,
}

impl OutboundHandshakeNonces {
    pub(crate) fn begin(self: &Arc<Self>, nonce: u64) -> OutboundHandshakeNonce {
        self.nonces.lock().insert(nonce);
        OutboundHandshakeNonce {
            nonces: Arc::clone(self),
            nonce,
        }
    }

    pub(crate) fn is_in_flight(&self, nonce: u64) -> bool {
        self.nonces.lock().contains(&nonce)
    }
}

#[derive(Debug)]
pub(crate) struct OutboundHandshakeNonce {
    nonces: Arc<OutboundHandshakeNonces>,
    nonce: u64,
}

impl Drop for OutboundHandshakeNonce {
    fn drop(&mut self) {
        self.nonces.nonces.lock().remove(&self.nonce);
    }
}

#[derive(Debug, Default)]
pub struct PeerTable {
    entries: RwLock<TableView>,
    #[cfg(test)]
    pub(crate) dial_starts: std::sync::OnceLock<crossbeam_channel::Sender<PeerEndpoint>>,
    next_useful_block_sequence: AtomicU64,
    next_useful_tx_sequence: AtomicU64,
    netgroup_key: RandomState,

    outbound_handshake_nonces: Arc<OutboundHandshakeNonces>,
}

impl PeerTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    pub(crate) fn reserve_explicit(
        self: &Arc<Self>,
        kind: AddConnectionKind,
        full: usize,
        block: usize,
    ) -> Option<OutboundDialSlot> {
        self.reserve_outbound(kind, None, full, block)
    }

    pub(crate) fn reserve_outbound(
        self: &Arc<Self>,
        mut kind: AddConnectionKind,
        automatic: Option<PeerEndpoint>,
        full: usize,
        block: usize,
    ) -> Option<OutboundDialSlot> {
        let mut entries = self.entries.write();
        if automatic.is_some_and(|addr| entries.automatic.contains_key(&addr)) {
            return None;
        }
        if automatic.is_some() && kind == AddConnectionKind::Feeler {
            entries.automatic_probes += 1;
        } else {
            let mut used = entries.reserved;
            if automatic.is_none() {
                used.total += entries.automatic_probes;
            }
            for (addr, entry) in entries.iter() {
                let lease = &entry.lease;
                if lease.is_inbound()
                    || lease.is_cancelled()
                    || lease.is_manual()
                    || lease.addconnection_kind().is_some()
                    || addr.endpoint().is_some_and(|endpoint| {
                        entries.automatic.get(&endpoint) == Some(&Some(lease.connection_id()))
                    })
                {
                    continue;
                }
                used.hold(match lease.role() {
                    PeerRole::FullRelay => AddConnectionKind::OutboundFullRelay,
                    PeerRole::BlockRelayOnly => AddConnectionKind::BlockRelayOnly,
                });
            }
            if automatic.is_some()
                && kind == AddConnectionKind::OutboundFullRelay
                && used.full >= full
            {
                kind = AddConnectionKind::BlockRelayOnly;
            }
            if !used.permits(kind, full, block) {
                return None;
            }
            entries.reserved.hold(kind);
        }
        if let Some(addr) = automatic {
            entries.automatic.insert(addr, None);
        }
        Some(OutboundDialSlot {
            table: Arc::clone(self),
            kind,
            automatic,
        })
    }

    pub(crate) fn begin_outbound_handshake_nonce(&self, nonce: u64) -> OutboundHandshakeNonce {
        self.outbound_handshake_nonces.begin(nonce)
    }

    #[must_use]
    pub(crate) fn outbound_handshake_nonces(&self) -> Arc<OutboundHandshakeNonces> {
        Arc::clone(&self.outbound_handshake_nonces)
    }

    pub(crate) fn cancel_transport_epoch(&self, epoch: &Arc<AtomicBool>) {
        for entry in self.entries.read().values() {
            if entry.lease.belongs_to_transport_epoch(epoch) {
                entry.lease.cancel();
            }
        }
    }

    pub fn register(&self, addr: impl Into<PeerRemote>, lease: PeerLease) -> bool {
        let addr = addr.into();
        Self::register_locked(&mut self.entries.write(), addr, Entry::fresh(lease))
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn register_unidentified(&self, lease: PeerLease) -> bool {
        let key = PeerRemote::AnonymousTor(lease.connection_id());
        let entry = Entry {
            keyed_netgroup: self
                .netgroup_key
                .hash_one(crate::endpoint::anonymous_netgroup(lease.connection_id())),
            ..Entry::fresh(lease)
        };
        Self::register_locked(&mut self.entries.write(), key, entry)
    }

    fn register_locked(entries: &mut TableView, addr: PeerRemote, entry: Entry) -> bool {
        match entries.get(&addr) {
            Some(current) if current.lease.same_connection(&entry.lease) => false,
            Some(_) => {
                let prior = entries.insert(addr, entry);
                if let Some(prior) = prior {
                    prior.lease.cancel();
                    Self::retain_traffic(entries, &prior);
                }
                true
            }
            None => {
                entries.insert(addr, entry);
                false
            }
        }
    }

    pub(crate) fn try_register_outbound(
        &self,
        addr: impl Into<PeerRemote>,
        lease: PeerLease,
        activity: &crate::NetworkActivity,
    ) -> Option<PeerLease> {
        let addr = addr.into();
        debug_assert!(!lease.is_inbound(), "only outbound leases register here");
        let mut entries = self.entries.write();
        if !activity.is_active() || lease.is_cancelled() {
            return None;
        }
        Self::register_locked(&mut entries, addr, Entry::fresh(lease.clone()));
        Some(lease)
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn live_inbound_count(&self) -> usize {
        Self::live_inbound_count_of(&self.entries.read())
    }

    fn live_inbound_count_of(entries: &TableView) -> usize {
        entries
            .values()
            .filter(|entry| entry.lease.is_inbound() && !entry.lease.is_cancelled())
            .count()
    }

    #[must_use]
    pub(crate) fn try_register_inbound(
        &self,
        addr: impl Into<PeerRemote>,
        lease: PeerLease,
        netgroup: &[u8],
        max_inbound: usize,
        best_block_depth: u64,
        activity: &crate::NetworkActivity,
    ) -> Option<PeerLease> {
        let addr = addr.into();
        debug_assert!(lease.is_inbound(), "only inbound leases reserve here");
        let mut entries = self.entries.write();
        if !activity.is_active() || lease.is_cancelled() {
            return None;
        }
        let key = addr;
        let grows_count = match entries.get(&key) {
            Some(current) => {
                if current.lease.same_connection(&lease) {
                    return Some(lease);
                }
                !current.lease.is_inbound() || current.lease.is_cancelled()
            }
            None => true,
        };
        if grows_count
            && Self::live_inbound_count_of(&entries) >= max_inbound
            && !Self::evict_inbound_locked(&mut entries, key, best_block_depth)
        {
            return None;
        }
        let entry = Entry {
            keyed_netgroup: self.netgroup_key.hash_one(netgroup),
            ..Entry::fresh(lease.clone())
        };
        Self::register_locked(&mut entries, key, entry);
        Some(lease)
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn try_register_inbound_unidentified(
        &self,
        lease: PeerLease,
        max_inbound: usize,
        best_block_depth: u64,
        activity: &crate::NetworkActivity,
        onion_epoch: Option<u64>,
    ) -> Option<PeerLease> {
        debug_assert!(lease.is_inbound(), "only inbound leases reserve here");
        let mut entries = self.entries.write();
        if !activity.is_active() {
            return None;
        }
        let key = PeerRemote::AnonymousTor(lease.connection_id());
        if entries
            .get(&key)
            .is_some_and(|c| c.lease.same_connection(&lease))
        {
            return Some(lease);
        }
        if Self::live_inbound_count_of(&entries) >= max_inbound
            && !Self::evict_inbound_locked(&mut entries, key, best_block_depth)
        {
            return None;
        }
        let entry = Entry {
            keyed_netgroup: self
                .netgroup_key
                .hash_one(crate::endpoint::anonymous_netgroup(lease.connection_id())),
            onion_epoch,
            ..Entry::fresh(lease.clone())
        };
        Self::register_locked(&mut entries, key, entry);
        Some(lease)
    }

    fn evict_inbound_locked(
        entries: &mut TableView,
        addr: PeerRemote,
        best_block_depth: u64,
    ) -> bool {
        if entries
            .get(&addr)
            .is_some_and(|current| !current.lease.is_inbound() && !current.lease.is_cancelled())
        {
            return false;
        }
        let candidates = entries
            .iter()
            .filter_map(|(addr, entry)| Self::eviction_candidate(*addr, entry, best_block_depth))
            .collect();
        let Some(victim_id) = crate::eviction::select_inbound_to_evict(candidates) else {
            return false;
        };
        let Some(victim) = entries
            .iter()
            .find(|(key, _)| **key == victim_id)
            .map(|(key, _)| *key)
        else {
            return false;
        };
        if let Some(removed) = entries.remove(&victim) {
            removed.lease.cancel();
            Self::retain_traffic(entries, &removed);
        }
        tracing::debug!(peer_key = ?victim, "inbound slots full; evicted a connection for a new inbound peer");
        true
    }

    fn eviction_candidate(
        addr: PeerRemote,
        entry: &Entry,
        best_block_depth: u64,
    ) -> Option<crate::eviction::EvictionCandidate> {
        let lease = &entry.lease;
        if !lease.is_inbound() || lease.is_cancelled() || lease.is_no_ban() {
            return None;
        }
        let info = entry.info.as_ref();
        Some(crate::eviction::EvictionCandidate {
            addr,
            connected: lease.connected_at(),
            minimum_ping: entry.minimum_ping,
            last_block: entry.announcement.useful_block_sequence,
            last_tx: entry.useful_tx_sequence,
            relevant_services: info.is_some_and(|info| {
                crate::listener::has_all_desirable_service_flags(
                    ServiceFlags::from(info.services),
                    best_block_depth,
                )
            }),
            relay_txs: info.is_some_and(|info| info.relay_transactions),
            keyed_netgroup: entry.keyed_netgroup,
            is_local: addr
                .endpoint()
                .is_some_and(|endpoint| crate::discouragement::is_local(endpoint.address())),
        })
    }

    pub(crate) fn set_network_active(&self, flag: &AtomicBool, active: bool) {
        let entries = self.entries.write();
        flag.store(active, Ordering::Release);
        if !active {
            for entry in entries.values() {
                entry.lease.cancel();
            }
        }
    }

    pub fn publish_info_unidentified(&self, lease: &PeerLease, info: PeerInfo) -> bool {
        self.publish_info(PeerRemote::AnonymousTor(lease.connection_id()), lease, info)
    }

    pub fn publish_info(
        &self,
        addr: impl Into<PeerRemote>,
        lease: &PeerLease,
        info: PeerInfo,
    ) -> bool {
        let addr = addr.into();
        let mut entries = self.entries.write();
        match entries.get_mut(&addr) {
            Some(entry) if entry.lease.same_connection(lease) && !entry.lease.is_cancelled() => {
                entry.info = Some(info);
                true
            }
            _ => false,
        }
    }

    pub fn note_announced_tip(
        &self,
        source: PeerSource,
        tip_hash: Hash256,
        height: Option<i32>,
    ) -> bool {
        let mut entries = self.entries.write();
        let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return false;
        };
        let Some(info) = entry.info.as_mut() else {
            return false;
        };
        if !entry.demonstrated_tips.contains(&tip_hash) && !entry.pending_tips.contains(&tip_hash) {
            if entry.demonstrated_tips.len() < MAX_DEMONSTRATED_TIPS {
                entry.demonstrated_tips.push(tip_hash);
            } else {
                if entry.pending_tips.len() >= MAX_PENDING_DEMONSTRATED_TIPS {
                    entry.pending_tips.remove(0);
                }
                entry.pending_tips.push(tip_hash);
            }
        }
        if let Some(height) = height
            && height > info.best_known_height
        {
            info.best_known_height = height;
            return true;
        }
        true
    }

    pub fn set_demonstrated_tips(&self, source: PeerSource, tips: Vec<Hash256>) {
        let mut entries = self.entries.write();
        if let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source))
        {
            entry.demonstrated_tips = tips;
        }
    }

    pub fn take_pending_tips(&self, source: PeerSource) -> Vec<Hash256> {
        let mut entries = self.entries.write();
        let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source))
        else {
            return Vec::new();
        };
        std::mem::take(&mut entry.pending_tips)
    }

    pub fn note_announced_height(&self, source: PeerSource, height: i32) -> bool {
        let mut entries = self.entries.write();
        match entries.get_mut(&PeerRemote::from(source)) {
            Some(entry) if entry.lease.is_current(source) && !entry.lease.is_cancelled() => {
                let Some(info) = entry.info.as_mut() else {
                    return false;
                };
                if height > info.best_known_height {
                    info.best_known_height = height;
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    pub fn note_headers_horizon(&self, source: PeerSource, height: u32) -> bool {
        let mut entries = self.entries.write();
        let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return false;
        };
        if entry.info.is_none() {
            return false;
        }
        entry.headers_horizon = Some(entry.headers_horizon.map_or(height, |cap| cap.min(height)));
        true
    }

    pub fn note_headers_progress(&self, source: PeerSource, height: u32) -> bool {
        let mut entries = self.entries.write();
        let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return false;
        };
        if entry.info.is_none() {
            return false;
        }
        if entry.headers_horizon.is_some_and(|cap| height > cap) {
            entry.headers_horizon = None;
        }
        true
    }

    pub(crate) fn note_package_relay(&self, source: PeerSource, versions: u64) -> bool {
        let mut entries = self.entries.write();
        let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return false;
        };
        entry.announcement.package_relay = versions;
        true
    }

    pub fn package_relay_versions_for_endpoint(
        &self,
        endpoint: Option<bitcoin_rs_consensus::primitives::PeerEndpoint>,
        connection_id: u64,
    ) -> u64 {
        self.entries
            .read()
            .iter()
            .find_map(|(key, entry)| {
                if entry.lease.is_cancelled() {
                    return None;
                }
                let current = entry.lease.source(key.endpoint());
                (current.endpoint() == endpoint && current.connection_id().get() == connection_id)
                    .then_some(entry.announcement.package_relay)
            })
            .unwrap_or(0)
    }

    pub fn note_fee_filter(&self, source: PeerSource, rate: u64) {
        let mut entries = self.entries.write();
        if let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        {
            entry.announcement.fee_filter = rate;
        }
    }

    pub fn transaction_fee_filter(&self, source: PeerSource) -> u64 {
        self.entries
            .read()
            .get(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
            .map(|entry| entry.announcement.fee_filter)
            .unwrap_or(0)
    }

    #[cfg(feature = "test-seam")]
    pub fn seed_package_relay(&self, source: PeerSource, versions: u64) -> bool {
        self.note_package_relay(source, versions)
    }

    pub fn note_stale_tip_relay(&self, source: PeerSource, prefers_blocks: bool) -> bool {
        let mut entries = self.entries.write();
        let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return false;
        };
        entry.announcement.stale_tip_prefers_blocks = Some(prefers_blocks);
        true
    }

    pub fn note_compact_relay(&self, source: PeerSource) -> bool {
        let mut entries = self.entries.write();
        match entries.get_mut(&PeerRemote::from(source)) {
            Some(entry) if entry.lease.is_current(source) && !entry.lease.is_cancelled() => {
                let Some(info) = entry.info.as_mut() else {
                    return false;
                };
                info.compact_block_relay = true;
                true
            }
            _ => false,
        }
    }

    pub fn note_compact_announcement(
        &self,
        source: PeerSource,
        negotiation: &CompactBlockNegotiation,
    ) -> bool {
        let Some(preference) = negotiation.remote_preference() else {
            return false;
        };
        let mut entries = self.entries.write();
        let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return false;
        };
        entry.announcement.compact_high_bandwidth = Some(preference.send_compact);
        entry.announcement.compact_version = Some(preference.version);
        true
    }

    pub fn note_announced_block(&self, source: PeerSource, hash: Hash256) -> bool {
        let mut entries = self.entries.write();
        let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return false;
        };
        entry.announcement.last_announced_block = Some(hash);
        true
    }

    pub fn note_useful_block(&self, source: PeerSource) -> bool {
        let mut entries = self.entries.write();
        let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return false;
        };
        entry.announcement.useful_block_sequence = self
            .next_useful_block_sequence
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        true
    }

    pub(crate) fn note_ping_time(&self, source: PeerSource, elapsed: Duration) -> bool {
        let mut entries = self.entries.write();
        let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return false;
        };
        entry.minimum_ping = Some(
            entry
                .minimum_ping
                .map_or(elapsed, |minimum| minimum.min(elapsed)),
        );
        true
    }

    pub fn note_useful_transaction(&self, source: PeerSource) -> bool {
        let mut entries = self.entries.write();
        let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return false;
        };
        entry.useful_tx_sequence = self
            .next_useful_tx_sequence
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        true
    }

    pub fn note_high_bandwidth_selected(&self, source: PeerSource, selected: bool) {
        let mut entries = self.entries.write();
        if let Some(entry) = entries
            .get_mut(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        {
            entry.announcement.selected_high_bandwidth = selected;
        }
    }

    pub fn announcement_state(&self, source: PeerSource) -> Option<PeerAnnouncementState> {
        let entries = self.entries.read();
        entries.get(&PeerRemote::from(source)).and_then(|entry| {
            (entry.lease.is_current(source) && entry.info.is_some()).then_some(entry.announcement)
        })
    }

    #[cfg(test)]
    pub(crate) fn compact_relay_of(&self, addr: impl Into<PeerRemote>) -> bool {
        let addr = addr.into();
        let entries = self.entries.read();
        entries.get(&addr).is_some_and(|entry| {
            entry
                .info
                .as_ref()
                .is_some_and(|info| info.compact_block_relay)
        })
    }

    pub fn compact_relay_of_source(&self, source: PeerSource) -> bool {
        let entries = self.entries.read();
        entries
            .get(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
            .is_some_and(|entry| {
                entry
                    .info
                    .as_ref()
                    .is_some_and(|info| info.compact_block_relay)
            })
    }

    pub(crate) fn note_send_headers(&self, source: PeerSource) -> bool {
        let mut entries = self.entries.write();
        match entries.get_mut(&PeerRemote::from(source)) {
            Some(entry) if entry.lease.is_current(source) && !entry.lease.is_cancelled() => {
                let Some(info) = entry.info.as_mut() else {
                    return false;
                };
                info.send_headers = true;
                true
            }
            _ => false,
        }
    }

    pub fn remove_current(&self, addr: impl Into<PeerRemote>, lease: &PeerLease) -> bool {
        let addr = addr.into();
        self.remove_if(addr, |current| current.same_connection(lease))
    }

    pub fn remove_unidentified(&self, lease: &PeerLease) -> bool {
        self.remove_if(PeerRemote::AnonymousTor(lease.connection_id()), |current| {
            current.same_connection(lease)
        })
    }

    pub fn disconnect_source(&self, source: PeerSource) -> bool {
        self.remove_if(PeerRemote::from(source), |current| {
            current.is_current(source)
        })
    }

    pub fn disconnect(&self, addr: impl Into<PeerRemote>) -> bool {
        let addr = addr.into();
        self.remove_if(addr, |_| true)
    }

    pub fn disconnect_ready(&self, addr: impl Into<PeerRemote>) -> bool {
        self.remove_entry_if(addr.into(), |entry| entry.info.is_some())
    }

    pub(crate) fn disconnect_connection(&self, addr: PeerEndpoint, id: ConnectionId) -> bool {
        self.remove_if(addr.into(), |current| current.connection_id() == id)
    }

    pub fn disconnect_ready_node_id(&self, node_id: u64) -> bool {
        let mut entries = self.entries.write();
        let Some(key) = entries
            .iter()
            .find(|(_, entry)| entry.info.is_some() && entry.lease.node_id() == node_id)
            .map(|(key, _)| *key)
        else {
            return false;
        };
        Self::remove_locked(&mut entries, key);
        true
    }

    pub fn disconnect_ready_node_id_at(&self, addr: impl Into<PeerRemote>, node_id: u64) -> bool {
        self.remove_entry_if(addr.into(), |entry| {
            entry.info.is_some() && entry.lease.node_id() == node_id
        })
    }

    fn remove_if(&self, addr: PeerRemote, matches: impl FnOnce(&PeerLease) -> bool) -> bool {
        self.remove_entry_if(addr, |entry| matches(&entry.lease))
    }

    fn remove_entry_if(&self, addr: PeerRemote, matches: impl FnOnce(&Entry) -> bool) -> bool {
        let mut entries = self.entries.write();
        if !entries.get(&addr).is_some_and(matches) {
            return false;
        }
        Self::remove_locked(&mut entries, addr);
        true
    }

    pub fn disconnect_matching(
        &self,
        predicate: impl Fn(&PeerRemote, &PeerLease) -> bool,
    ) -> Vec<PeerRemote> {
        let mut entries = self.entries.write();
        let targets: Vec<PeerRemote> = entries
            .iter()
            .filter(|(addr, entry)| predicate(addr, &entry.lease))
            .map(|(addr, _)| *addr)
            .collect();
        for addr in &targets {
            if let Some(removed) = entries.remove(addr) {
                removed.lease.cancel();
                Self::retire(&mut entries, &removed);
            }
        }
        Self::settle_retired(&mut entries);
        targets
    }

    fn remove_locked(entries: &mut TableView, key: PeerRemote) {
        if let Some(removed) = entries.remove(&key) {
            removed.lease.cancel();
            Self::retain_traffic(entries, &removed);
        }
    }
    #[cfg(test)]
    pub(crate) fn disconnect_onion_epoch(&self, epoch: u64) -> Vec<ConnectionId> {
        let mut entries = self.entries.write();
        let targets: Vec<(PeerRemote, ConnectionId)> = entries
            .iter()
            .filter(|(addr, entry)| {
                matches!(addr, PeerRemote::AnonymousTor(_)) && entry.onion_epoch == Some(epoch)
            })
            .map(|(addr, entry)| (*addr, entry.lease.connection_id()))
            .collect();
        for (addr, _) in &targets {
            if let Some(removed) = entries.remove(addr) {
                removed.lease.cancel();
                Self::retire(&mut entries, &removed);
            }
        }
        Self::settle_retired(&mut entries);
        targets.into_iter().map(|(_, id)| id).collect()
    }

    fn retire(entries: &mut TableView, removed: &Entry) {
        if let Some(info) = removed.info.as_ref() {
            entries.retired.push(Arc::clone(&info.counters));
        }
    }

    fn settle_retired(entries: &mut TableView) {
        let TableView {
            retired,
            settled_recv,
            settled_sent,
            ..
        } = entries;
        retired.retain(|counters| {
            if Arc::strong_count(counters) == 1 {
                *settled_recv = settled_recv.saturating_add(counters.bytes_recv());
                *settled_sent = settled_sent.saturating_add(counters.bytes_sent());
                false
            } else {
                true
            }
        });
    }

    fn retain_traffic(entries: &mut TableView, removed: &Entry) {
        Self::retire(entries, removed);
        Self::settle_retired(entries);
    }

    pub fn traffic_totals(&self) -> (u64, u64) {
        let entries = self.entries.read();
        entries
            .values()
            .filter_map(|entry| entry.info.as_ref().map(|info| &info.counters))
            .chain(entries.retired.iter())
            .fold(
                (entries.settled_recv, entries.settled_sent),
                |(recv, sent), counters| {
                    (
                        recv.saturating_add(counters.bytes_recv()),
                        sent.saturating_add(counters.bytes_sent()),
                    )
                },
            )
    }

    pub fn cancel_all(&self) {
        for entry in self.entries.read().values() {
            entry.lease.cancel();
        }
    }

    #[must_use]
    pub fn is_connected(&self, addr: impl Into<PeerRemote>) -> bool {
        let addr = addr.into();
        self.entries.read().contains_key(&addr)
    }

    #[must_use]
    pub fn is_current(&self, source: PeerSource) -> bool {
        self.entries
            .read()
            .get(&PeerRemote::from(source))
            .is_some_and(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
    }

    #[must_use]
    pub fn lease(&self, addr: impl Into<PeerRemote>) -> Option<PeerLease> {
        let addr = addr.into();
        self.entries
            .read()
            .get(&addr)
            .filter(|entry| !entry.lease.is_cancelled())
            .map(|entry| entry.lease.clone())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.read().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.read().is_empty()
    }

    #[must_use]
    pub fn live_sessions(&self) -> Vec<PeerSource> {
        live_sessions_of(&self.entries.read())
    }

    /// INVARIANT: lock order is peer table, then any lock `operation` takes.
    pub fn with_live_sessions(&self, operation: impl FnOnce(&[PeerSource])) {
        let entries = self.entries.read();
        operation(&live_sessions_of(&entries));
    }

    pub fn for_each_ready_lease(
        &self,
        mut f: impl FnMut(Option<PeerEndpoint>, &PeerLease, &PeerInfo),
    ) {
        for (addr, entry) in self.entries.read().iter() {
            if entry.lease.is_cancelled() {
                continue;
            }
            if let Some(info) = &entry.info {
                f(addr.endpoint(), &entry.lease, info);
            }
        }
    }

    #[must_use]
    pub fn infos(&self) -> Vec<PeerInfo> {
        let entries = self.entries.read();
        let mut infos: Vec<(ConnectionId, &PeerInfo)> = entries
            .values()
            .filter_map(|entry| {
                entry
                    .info
                    .as_ref()
                    .map(|info| (entry.lease.connection_id(), info))
            })
            .collect();
        infos.sort_unstable_by_key(|(id, _)| id.get());
        infos.into_iter().map(|(_, info)| info.clone()).collect()
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub fn info_of(&self, addr: impl Into<PeerRemote>) -> Option<PeerInfo> {
        let addr = addr.into();
        self.entries
            .read()
            .get(&addr)
            .and_then(|entry| entry.info.clone())
    }

    #[must_use]
    pub fn info_of_source(&self, source: PeerSource) -> Option<PeerInfo> {
        self.entries
            .read()
            .get(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
            .and_then(|entry| entry.info.clone())
    }

    #[must_use]
    pub fn source_inbound_or_manual(&self, source: PeerSource) -> bool {
        self.entries
            .read()
            .get(&PeerRemote::from(source))
            .is_some_and(|entry| {
                entry.lease.is_current(source)
                    && !entry.lease.is_cancelled()
                    && (entry.lease.is_inbound() || entry.lease.is_manual())
            })
    }

    #[must_use]
    pub fn sessions(&self) -> Vec<PeerSession> {
        let entries = self.entries.read();
        let mut sessions: Vec<PeerSession> = entries
            .iter()
            .map(|(addr, entry)| entry.session(*addr))
            .collect();
        sessions.sort_unstable_by_key(|session| session.lease.connection_id().get());
        sessions
    }

    #[must_use]
    pub fn usable_peers(&self) -> Vec<PeerSession> {
        let entries = self.entries.read();
        let mut sessions: Vec<PeerSession> = entries
            .iter()
            .filter(|(_, entry)| {
                !entry.lease.is_cancelled()
                    && entry.info.is_some()
                    && entry.lease.addconnection_kind() != Some(AddConnectionKind::AddrFetch)
            })
            .map(|(addr, entry)| entry.session(*addr))
            .collect();
        sessions.sort_unstable_by_key(|session| session.lease.connection_id().get());
        sessions
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn outbound_role_counts(&self) -> (usize, usize) {
        let mut counts = (0_usize, 0_usize);
        for entry in self.entries.read().values() {
            if entry.lease.is_inbound() || entry.lease.is_cancelled() || entry.lease.is_manual() {
                continue;
            }
            match entry.lease.role() {
                PeerRole::FullRelay => counts.0 += 1,
                PeerRole::BlockRelayOnly => counts.1 += 1,
            }
        }
        counts
    }

    #[must_use]
    pub fn ready_source(&self, addr: impl Into<PeerRemote>) -> Option<PeerSource> {
        let addr = addr.into();
        let entries = self.entries.read();
        let entry = entries.get(&addr)?;
        entry.info.as_ref()?;
        if entry.lease.is_cancelled() {
            return None;
        }
        Some(entry.lease.source(addr.endpoint()))
    }

    /// Keep the selected session pinned through nonblocking enqueue and publication.
    /// The callback must not re-enter the peer table.
    pub fn with_ready_node_id<R>(
        &self,
        node_id: u64,
        operation: impl FnOnce(PeerSource, &PeerLease, &PeerInfo) -> R,
    ) -> Option<R> {
        let entries = self.entries.read();
        let (remote, entry) = entries
            .iter()
            .find(|(_, entry)| entry.lease.node_id() == node_id)?;
        let info = entry.info.as_ref()?;
        if entry.lease.is_cancelled() {
            return None;
        }
        Some(operation(
            entry.lease.source(remote.endpoint()),
            &entry.lease,
            info,
        ))
    }

    pub fn with_current(&self, source: PeerSource, operation: impl FnOnce()) -> bool {
        let entries = self.entries.read();
        if !entries
            .get(&PeerRemote::from(source))
            .is_some_and(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        {
            return false;
        }
        operation();
        true
    }

    pub fn transaction_witness(&self, source: PeerSource) -> bool {
        let entries = self.entries.read();
        let Some(entry) = entries.get(&PeerRemote::from(source)) else {
            return false;
        };
        !entry.lease.is_cancelled()
            && entry.lease.is_current(source)
            && entry
                .info
                .as_ref()
                .is_some_and(|info| info.services & ServiceFlags::WITNESS.to_u64() != 0)
    }

    #[must_use]
    pub fn lease_source(&self, source: PeerSource) -> Option<PeerLease> {
        self.entries
            .read()
            .get(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
            .map(|entry| entry.lease.clone())
    }

    #[expect(clippy::result_large_err)]
    pub fn send(&self, source: PeerSource, message: crate::Message) -> Result<(), OutboundRefusal> {
        let entries = self.entries.read();
        let Some(entry) = entries
            .get(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return Err(OutboundRefusal::Closed(message));
        };
        entry.lease.send(message)
    }

    #[expect(clippy::result_large_err)]
    pub fn send_then(
        &self,
        source: PeerSource,
        message: crate::Message,
        published: impl FnOnce(),
    ) -> Result<(), OutboundRefusal> {
        let entries = self.entries.write();
        let Some(entry) = entries
            .get(&PeerRemote::from(source))
            .filter(|entry| entry.lease.is_current(source) && !entry.lease.is_cancelled())
        else {
            return Err(OutboundRefusal::Closed(message));
        };
        entry.lease.send(message)?;
        published();
        Ok(())
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn ready_peers(&self) -> Vec<PeerSource> {
        self.sessions()
            .into_iter()
            .filter(|session| !session.lease.is_cancelled())
            .filter_map(|session| {
                session
                    .info
                    .is_some()
                    .then(|| session.lease.source(session.endpoint))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin_rs_consensus::primitives::PeerEndpoint;

    // P2P-12
    #[test]
    fn automatic_feeler_limits_explicit_admission_but_leaves_steady_slots_free()
    -> crate::test_support::TestResult {
        use AddConnectionKind::{AddrFetch, BlockRelayOnly, Feeler, OutboundFullRelay};

        let table = Arc::new(PeerTable::new());
        let endpoint = addr(1);
        let probe = table
            .reserve_outbound(Feeler, Some(endpoint), 0, 0)
            .ok_or("automatic feeler rejected")?;
        let explicit = |kind| table.reserve_explicit(kind, 1, 1);
        let check_probe = || -> crate::test_support::TestResult {
            assert!(
                table
                    .reserve_outbound(Feeler, Some(endpoint), 0, 0)
                    .is_none()
            );
            drop(explicit(BlockRelayOnly).ok_or("feeler consumed block relay")?);
            let _full = explicit(OutboundFullRelay).ok_or("feeler consumed full relay")?;
            for kind in [AddrFetch, Feeler, BlockRelayOnly] {
                assert!(explicit(kind).is_none(), "overbooked {kind:?}");
            }
            let steady = table
                .reserve_outbound(OutboundFullRelay, Some(addr(2)), 1, 1)
                .ok_or("feeler blocked automatic block relay")?;
            assert_eq!(steady.role(), PeerRole::BlockRelayOnly);
            Ok(())
        };

        check_probe()?;
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = PeerLease::new_block_relay(tx);
        probe.bind(&lease);
        check_probe()?;
        assert!(!table.register(endpoint, lease.clone()));
        check_probe()?;
        assert!(table.remove_current(endpoint, &lease));
        check_probe()?;
        drop(probe);
        drop(
            table
                .reserve_outbound(Feeler, Some(endpoint), 0, 0)
                .ok_or("probe endpoint stayed reserved")?,
        );

        let _full = explicit(OutboundFullRelay).ok_or("full relay unavailable")?;
        for kind in [AddrFetch, Feeler, BlockRelayOnly] {
            assert!(explicit(kind).is_some(), "feeler did not release {kind:?}");
        }
        Ok(())
    }

    #[test]
    fn request_publication_precedes_receipt_callbacks() -> crate::test_support::TestResult {
        use std::time::Duration;

        let table = Arc::new(PeerTable::new());
        let (tx, outbound) = crossbeam_channel::unbounded();
        let lease = PeerLease::new(tx);
        let source = lease.source(Some(addr(1)));
        table.register(addr(1), lease);
        let (publishing_tx, publishing_rx) = crossbeam_channel::bounded(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded(1);
        let sender_table = Arc::clone(&table);
        let sender = std::thread::spawn(move || {
            sender_table
                .send_then(source, crate::Message::Ping(1), || {
                    assert!(publishing_tx.send(()).is_ok());
                    assert!(release_rx.recv_timeout(Duration::from_secs(5)).is_ok());
                })
                .is_ok()
        });
        publishing_rx.recv_timeout(Duration::from_secs(5))?;
        outbound.recv_timeout(Duration::from_secs(5))?;
        let (starting_tx, starting_rx) = crossbeam_channel::bounded(1);
        let (receipt_tx, receipt_rx) = crossbeam_channel::bounded(1);
        let receipt = std::thread::spawn(move || {
            assert!(starting_tx.send(()).is_ok());
            table.with_current(source, || assert!(receipt_tx.send(()).is_ok()))
        });
        starting_rx.recv_timeout(Duration::from_secs(5))?;
        let deferred = receipt_rx.recv_timeout(Duration::from_millis(30)).is_err();
        release_tx.send(())?;
        assert!(sender.join().map_err(|_| "sender panicked")?);
        assert!(receipt.join().map_err(|_| "receipt panicked")?);
        assert!(
            deferred,
            "receipt must wait for the request to be published"
        );
        receipt_rx.recv_timeout(Duration::from_secs(5))?;
        Ok(())
    }

    #[test]
    fn retiring_an_epoch_wakes_its_leases_without_cancelling_a_replacement() {
        let table = PeerTable::new();
        let old_epoch = Arc::new(AtomicBool::new(true));
        let new_epoch = Arc::new(AtomicBool::new(true));
        let address = crate::PeerEndpoint::new(crate::PeerAddress::I2p([7; 32]), 8333);
        let other = crate::PeerEndpoint::new(crate::PeerAddress::I2p([8; 32]), 8333);
        let old = lease().with_transport_alive(Some(Arc::clone(&old_epoch)));
        let remaining = lease().with_transport_alive(Some(Arc::clone(&old_epoch)));
        table.register(address, old.clone());
        table.register(other, remaining.clone());
        let successor = lease().with_transport_alive(Some(new_epoch));
        table.register(address, successor.clone());

        old_epoch.store(false, Ordering::Release);
        assert!(remaining.close_signal().try_recv().is_err());
        table.cancel_transport_epoch(&old_epoch);
        assert!(remaining.close_signal().try_recv().is_ok());
        assert!(!successor.is_cancelled());
        assert!(!table.remove_current(address, &old));
        assert!(
            table
                .lease(address)
                .is_some_and(|lease| lease.same_connection(&successor))
        );
        table.cancel_transport_epoch(&old_epoch);
        assert!(!successor.is_cancelled());
    }

    #[test]
    fn ready_node_id_pins_anonymous_leases_without_aliasing_or_truncation() {
        let table = PeerTable::new();
        let (tx, _rx) = crossbeam_channel::unbounded();
        let first = PeerLease::new_inbound(tx.clone());
        let second = PeerLease::new_inbound(tx);
        let resolve = |id| table.with_ready_node_id(id, |source, _, _| source);
        for lease in [&first, &second] {
            table.register_unidentified(lease.clone());
            assert_eq!(resolve(lease.node_id()), None);
            assert!(table.publish_info_unidentified(lease, info(addr(1), 1)));
            assert_eq!(resolve(lease.node_id()), Some(lease.source(None)));
            assert_eq!(resolve(lease.node_id() + (1_u64 << 32)), None);
        }
        first.cancel();
        assert_eq!(resolve(first.node_id()), None);
        assert_eq!(resolve(second.node_id()), Some(second.source(None)));
    }

    #[test]
    fn anonymous_sources_keep_independent_leases() {
        let table = PeerTable::new();
        let (sender, _receiver) = crossbeam_channel::unbounded();
        let first = PeerLease::new_inbound(sender.clone());
        let second = PeerLease::new_inbound(sender);
        let first_remote = PeerRemote::AnonymousTor(first.connection_id());
        let second_remote = PeerRemote::AnonymousTor(second.connection_id());
        table.register(first_remote, first.clone());
        table.register(second_remote, second.clone());
        let source = first.source(None);
        assert_eq!(table.live_inbound_count(), 2);
        assert!(table.remove_current(first_remote, &first));
        assert!(!table.is_current(source));
        assert!(table.is_current(second.source(None)));
        assert_eq!(table.live_inbound_count(), 1);
    }

    #[test]
    fn revoked_overlay_epoch_cannot_replace_a_successor_during_late_admission() {
        let table = PeerTable::new();
        let address = PeerRemote::Endpoint(crate::PeerEndpoint::new(
            crate::PeerAddress::I2p([7; 32]),
            8333,
        ));
        let activity = crate::NetworkActivity::from_shared(Arc::new(AtomicBool::new(true)));
        let (sender, _receiver) = crossbeam_channel::unbounded();
        let successor = PeerLease::new(sender.clone());
        table.register(address, successor.clone());
        let dead = Arc::new(AtomicBool::new(false));
        let stale_outbound =
            PeerLease::new(sender.clone()).with_transport_alive(Some(Arc::clone(&dead)));
        assert!(
            table
                .try_register_outbound(address, stale_outbound, &activity)
                .is_none()
        );
        let stale_inbound = PeerLease::new_inbound(sender).with_transport_alive(Some(dead));
        assert!(
            table
                .try_register_inbound(address, stale_inbound, &[5, 7], 10, u64::MAX, &activity)
                .is_none()
        );
        assert!(!successor.is_cancelled());
        assert!(
            table
                .lease(address)
                .is_some_and(|lease| lease.same_connection(&successor))
        );
    }
    use crate::test_support::QueuedMessages as _;

    fn addr(port: u16) -> PeerEndpoint {
        PeerEndpoint::Ip(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
    }

    fn lease() -> PeerLease {
        let (tx, _rx) = crossbeam_channel::unbounded();
        PeerLease::new(tx)
    }

    fn info(addr: PeerEndpoint, start_height: i32) -> PeerInfo {
        info_with_counters(
            addr,
            start_height,
            std::sync::Arc::new(crate::counters::PeerCounters::default()),
        )
    }

    fn info_with_counters(
        addr: PeerEndpoint,
        start_height: i32,
        counters: std::sync::Arc<crate::counters::PeerCounters>,
    ) -> PeerInfo {
        PeerInfo {
            addr: PeerRemote::Endpoint(addr),
            endpoint: Some(addr),
            network: addr.net(),
            version: 70016,
            wtxid_relay: false,
            relay_transactions: true,
            compact_block_relay: false,
            send_headers: false,
            services: 0,
            user_agent: String::new(),
            start_height,
            best_known_height: start_height,
            conn_time: 0,
            inbound: false,
            addr_bind: crate::TransportRemote::new(
                addr.socket_addr()
                    .unwrap_or_else(|| panic!("expected IP fixture")),
            ),
            time_offset: 0,
            counters,
            transport: crate::TransportProtocol::V1,
        }
    }

    #[test]
    fn register_replaces_and_cancels_predecessor_only() {
        let table = PeerTable::new();
        let first = lease();
        let second = lease();
        assert!(!table.register(addr(1), first.clone()));
        assert!(table.register(addr(1), second.clone()));
        assert!(first.is_cancelled());
        assert!(!second.is_cancelled());
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn anonymous_sessions_coexist_and_never_replace_known() {
        let table = PeerTable::new();
        let known = lease();
        assert!(!table.register(addr(1), known.clone()));
        let anon1 = inbound_lease();
        let anon2 = inbound_lease();
        assert!(!table.register_unidentified(anon1.clone()));
        assert!(!table.register_unidentified(anon2.clone()));
        assert_eq!(table.len(), 3);
        assert!(!table.register_unidentified(anon1.clone()));
        assert_eq!(table.len(), 3);
        assert!(!known.is_cancelled() && !anon1.is_cancelled() && !anon2.is_cancelled());
        let group = crate::endpoint::anonymous_netgroup(anon1.connection_id());
        assert_eq!(group.len(), 3);
        assert_eq!(group[0], 3);
        assert!(table.remove_unidentified(&anon1));
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn anonymous_inbound_reservation_is_capacity_only_and_carries_its_netgroup() {
        use std::hash::BuildHasher as _;
        let table = PeerTable::new();
        let activity = active_network();
        let known = inbound_lease();
        assert!(
            table
                .try_register_inbound(addr(1), known.clone(), &[], 1, 0, &activity)
                .is_some()
        );
        let refused = inbound_lease();
        assert!(
            table
                .try_register_inbound_unidentified(refused, 1, 0, &activity, None)
                .is_none()
        );
        assert!(!known.is_cancelled());
        assert_eq!(table.len(), 1);

        let anon1 = inbound_lease();
        let anon2 = inbound_lease();
        assert!(
            table
                .try_register_inbound_unidentified(anon1.clone(), 3, 0, &activity, None)
                .is_some()
        );
        assert!(
            table
                .try_register_inbound_unidentified(anon2.clone(), 3, 0, &activity, None)
                .is_some()
        );
        assert_eq!(table.len(), 3);
        assert!(!known.is_cancelled() && !anon1.is_cancelled() && !anon2.is_cancelled());

        let entries = table.entries.read();
        let mut keyed = Vec::new();
        for lease in [&anon1, &anon2] {
            let key = PeerRemote::AnonymousTor(lease.connection_id());
            let Some(candidate) = PeerTable::eviction_candidate(key, &entries[&key], 0) else {
                panic!("anonymous inbound is an eviction candidate");
            };
            assert_eq!(candidate.addr, key);
            assert_eq!(key.endpoint(), None);
            assert_eq!(
                candidate.keyed_netgroup,
                table
                    .netgroup_key
                    .hash_one(crate::endpoint::anonymous_netgroup(lease.connection_id()))
            );
            keyed.push(candidate.keyed_netgroup);
        }
        assert_ne!(keyed[0], keyed[1]);
    }

    #[test]
    fn disconnect_onion_epoch_cancels_exact_generation_only_and_preserves_unrelated() {
        let table = PeerTable::new();
        let activity = active_network();

        let ip_peer = lease();
        assert!(!table.register(addr(1), ip_peer.clone()));

        let i2p_peer = lease();
        let i2p_endpoint = PeerEndpoint::I2p {
            hash: [7; 32],
            port: 7656,
        };
        assert!(!table.register(i2p_endpoint, i2p_peer.clone()));

        let tor_outbound = lease();
        let tor_endpoint = PeerEndpoint::TorV3 {
            key: [8; 32],
            port: 8333,
        };
        assert!(!table.register(tor_endpoint, tor_outbound.clone()));

        let anon_epoch1_a = inbound_lease();
        let anon_epoch1_b = inbound_lease();
        assert!(
        table
            .try_register_inbound_unidentified(anon_epoch1_a.clone(), 10, 0, &activity, Some(1),)
            .is_some()
    );
        assert!(
        table
            .try_register_inbound_unidentified(anon_epoch1_b.clone(), 10, 0, &activity, Some(1),)
            .is_some()
    );

        let anon_epoch2 = inbound_lease();
        assert!(
            table
                .try_register_inbound_unidentified(anon_epoch2.clone(), 10, 0, &activity, Some(2))
                .is_some()
        );

        let anon_none = inbound_lease();
        assert!(
            table
                .try_register_inbound_unidentified(anon_none.clone(), 10, 0, &activity, None)
                .is_some()
        );

        assert_eq!(table.len(), 7);

        let disconnected = table.disconnect_onion_epoch(1);
        assert_eq!(disconnected.len(), 2);
        assert!(disconnected.contains(&anon_epoch1_a.connection_id()));
        assert!(disconnected.contains(&anon_epoch1_b.connection_id()));

        assert!(anon_epoch1_a.is_cancelled());
        assert!(anon_epoch1_b.is_cancelled());

        assert!(!ip_peer.is_cancelled());
        assert!(!i2p_peer.is_cancelled());
        assert!(!tor_outbound.is_cancelled());
        assert!(!anon_epoch2.is_cancelled());
        assert!(!anon_none.is_cancelled());
        assert_eq!(table.len(), 5);

        let disconnected_repeat = table.disconnect_onion_epoch(1);
        assert_eq!(disconnected_repeat, []);
        assert_eq!(table.len(), 5);

        let disconnected_epoch2 = table.disconnect_onion_epoch(2);
        assert_eq!(disconnected_epoch2, vec![anon_epoch2.connection_id()]);
        assert!(anon_epoch2.is_cancelled());
        assert_eq!(table.len(), 4);

        assert!(!ip_peer.is_cancelled());
        assert!(!i2p_peer.is_cancelled());
        assert!(!tor_outbound.is_cancelled());
        assert!(!anon_none.is_cancelled());
    }

    fn active_network() -> crate::NetworkActivity {
        crate::NetworkActivity::from_shared(Arc::new(AtomicBool::new(true)))
    }

    fn inbound_lease() -> PeerLease {
        let (tx, _rx) = crossbeam_channel::unbounded();
        PeerLease::new_inbound(tx)
    }

    #[test]
    fn network_disable_orders_before_or_after_inbound_and_outbound_admission() {
        for inbound in [false, true] {
            for disable_first in [false, true] {
                let table = PeerTable::new();
                let flag = Arc::new(AtomicBool::new(true));
                let activity = crate::NetworkActivity::from_shared(Arc::clone(&flag));
                let first = if inbound { inbound_lease() } else { lease() };
                if disable_first {
                    table.set_network_active(&flag, false);
                }
                let registered = if inbound {
                    table.try_register_inbound(addr(1), first.clone(), &[], 1, 0, &activity)
                } else {
                    table.try_register_outbound(addr(1), first.clone(), &activity)
                };
                assert_eq!(registered.is_some(), !disable_first);
                if !disable_first {
                    table.set_network_active(&flag, false);
                }
                assert!(!activity.is_active());
                assert_eq!(first.is_cancelled(), !disable_first);
                assert!(!table.is_current(first.source(Some(addr(1)))));
                assert_eq!(table.sessions().len(), usize::from(!disable_first));
                table.set_network_active(&flag, true);
                assert_eq!(
                    first.is_cancelled(),
                    !disable_first,
                    "enable never revives a cancelled lease"
                );
                let fresh = if inbound { inbound_lease() } else { lease() };
                let registered = if inbound {
                    table.try_register_inbound(addr(1), fresh.clone(), &[], 1, 0, &activity)
                } else {
                    table.try_register_outbound(addr(1), fresh.clone(), &activity)
                };
                assert!(registered.is_some());
                assert!(table.is_current(fresh.source(Some(addr(1)))));
                assert!(!table.is_current(first.source(Some(addr(1)))));
            }
        }
    }

    #[test]
    fn inactive_registration_never_mutates_or_returns_an_existing_lease() {
        for inbound in [false, true] {
            let table = PeerTable::new();
            let activity = crate::NetworkActivity::from_shared(Arc::new(AtomicBool::new(false)));
            let current = if inbound { inbound_lease() } else { lease() };
            assert!(!table.register(addr(1), current.clone()));
            let replacement = if inbound { inbound_lease() } else { lease() };
            for (address, candidate) in [
                (addr(1), current.clone()),
                (addr(1), replacement.clone()),
                (addr(2), replacement.clone()),
            ] {
                let registered = if inbound {
                    table.try_register_inbound(address, candidate, &[], 0, 0, &activity)
                } else {
                    table.try_register_outbound(address, candidate, &activity)
                };
                assert!(
                    registered.is_none(),
                    "activity precedes same-identity and capacity branches"
                );
                assert!(table.is_current(current.source(Some(addr(1)))));
                assert!(!current.is_cancelled());
                assert!(!replacement.is_cancelled());
                assert_eq!(table.sessions().len(), 1);
            }
        }
    }

    #[test]
    fn try_register_inbound_refuses_at_zero_capacity() {
        let table = PeerTable::new();
        let lease = inbound_lease();
        assert!(
            table
                .try_register_inbound(addr(1), lease, &[], 0, 0, &active_network())
                .is_none(),
            "zero capacity refuses"
        );
        assert!(table.is_empty(), "a refusal changes no table state");
    }

    // P2P-08
    #[test]
    fn try_register_inbound_admits_below_the_cap_only() {
        let table = PeerTable::new();
        let first = inbound_lease();
        assert!(
            table
                .try_register_inbound(addr(1), first, &[], 1, 0, &active_network())
                .is_some()
        );
        assert_eq!(table.live_inbound_count(), 1);
        let second = inbound_lease();
        assert!(
            table
                .try_register_inbound(addr(2), second.clone(), &[], 1, 0, &active_network())
                .is_none()
        );
        assert!(!second.is_cancelled(), "a refusal cancels nothing");
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn live_inbound_count_ignores_outbound_leases() {
        let table = PeerTable::new();
        table.register(addr(1), lease());
        assert_eq!(table.live_inbound_count(), 0);
        assert!(
            table
                .try_register_inbound(addr(2), inbound_lease(), &[], 1, 0, &active_network())
                .is_some()
        );
        assert_eq!(table.live_inbound_count(), 1);
    }

    #[test]
    fn removal_releases_inbound_capacity() -> crate::test_support::TestResult {
        let table = PeerTable::new();
        let registered = table
            .try_register_inbound(addr(1), inbound_lease(), &[], 1, 0, &active_network())
            .ok_or(crate::test_support::TestError::Missing(
                "capacity must admit the first inbound lease",
            ))?;
        assert!(table.remove_current(addr(1), &registered));
        assert_eq!(table.live_inbound_count(), 0);
        assert!(
            table
                .try_register_inbound(addr(2), inbound_lease(), &[], 1, 0, &active_network())
                .is_some()
        );
        Ok(())
    }

    #[test]
    fn inbound_replacement_at_capacity_keeps_the_count_and_cancels_the_predecessor() {
        let table = PeerTable::new();
        let first = inbound_lease();
        assert!(
            table
                .try_register_inbound(addr(1), first.clone(), &[], 1, 0, &active_network())
                .is_some(),
            "capacity must admit the first inbound lease"
        );
        assert!(
            table
                .try_register_inbound(addr(1), inbound_lease(), &[], 1, 0, &active_network())
                .is_some(),
            "a same-address replacement never grows the count and is admitted at capacity"
        );
        assert!(first.is_cancelled());
        assert_eq!(table.live_inbound_count(), 1);
    }

    #[test]
    fn inbound_replacement_over_a_cancelled_predecessor_faces_the_cap() {
        let table = PeerTable::new();
        let displaced = inbound_lease();
        assert!(
            table
                .try_register_inbound(addr(1), displaced.clone(), &[], 1, 0, &active_network())
                .is_some(),
            "capacity must admit the first inbound lease"
        );
        displaced.cancel();
        assert_eq!(
            table.live_inbound_count(),
            0,
            "a cancelled lease stops counting the moment it is cancelled"
        );
        assert!(
            table
                .try_register_inbound(addr(2), inbound_lease(), &[], 1, 0, &active_network())
                .is_some(),
            "the slot the cancellation freed goes to the next address"
        );
        assert!(
            table
                .try_register_inbound(addr(1), inbound_lease(), &[], 1, 0, &active_network())
                .is_none(),
            "replacing a cancelled inbound lease adds a live entry, so it must face the cap"
        );
        assert_eq!(
            table.live_inbound_count(),
            1,
            "the refusal must not admit a second live inbound lease"
        );
    }

    fn flooder(port: u16) -> PeerEndpoint {
        PeerEndpoint::Ip(std::net::SocketAddr::from(([1, 2, 3, 4], port)))
    }

    fn newcomer() -> PeerEndpoint {
        PeerEndpoint::Ip(std::net::SocketAddr::from(([5, 6, 7, 8], 8333)))
    }

    fn netgroup(addr: PeerEndpoint) -> Vec<u8> {
        crate::netgroup::NetGroups::default().group(addr.address())
    }

    fn offer(
        table: &PeerTable,
        addr: PeerEndpoint,
        lease: PeerLease,
        max_inbound: usize,
    ) -> Option<PeerLease> {
        table.try_register_inbound(
            addr,
            lease,
            &netgroup(addr),
            max_inbound,
            0,
            &active_network(),
        )
    }

    #[expect(clippy::expect_used)]
    fn flood(table: &PeerTable, max_inbound: u16, no_ban: bool) -> Vec<PeerLease> {
        let now = std::time::Instant::now();
        (1..=max_inbound)
            .map(|port| {
                let mut lease = inbound_lease().with_no_ban(no_ban);
                lease.backdate_for_test(
                    now.checked_sub(std::time::Duration::from_millis(u64::from(
                        max_inbound - port + 1,
                    )))
                    .expect("the monotonic clock has run longer than the flood"),
                );
                offer(table, flooder(port), lease, usize::from(max_inbound))
                    .expect("below capacity")
            })
            .collect()
    }

    fn cancelled(leases: &[PeerLease]) -> Vec<usize> {
        (0..leases.len())
            .filter(|index| leases[*index].is_cancelled())
            .collect()
    }

    #[test]
    fn one_host_filling_every_inbound_slot_gives_way_to_another_netgroup() {
        let table = PeerTable::new();
        let flooded = flood(&table, 32, false);
        let honest = inbound_lease();
        assert!(
            offer(&table, newcomer(), honest.clone(), 32).is_some(),
            "a full table must evict rather than refuse a newcomer"
        );
        assert_eq!(table.live_inbound_count(), 32);
        assert_eq!(cancelled(&flooded).len(), 1);
        assert!(offer(&table, flooder(999), inbound_lease(), 32).is_some());
        assert!(!honest.is_cancelled());
        assert_eq!(cancelled(&flooded).len(), 2);
        assert_eq!(table.live_inbound_count(), 32);
    }

    #[test]
    fn noban_inbound_connections_are_never_evicted() {
        let table = PeerTable::new();
        let flooded = flood(&table, 20, true);
        assert!(offer(&table, newcomer(), inbound_lease(), 20).is_none());
        assert_eq!(cancelled(&flooded), Vec::<usize>::new());
        assert_eq!(table.live_inbound_count(), 20);
    }

    #[test]
    fn a_full_table_refuses_an_inbound_newcomer_at_a_live_outbound_address() {
        let table = PeerTable::new();
        let outbound = lease();
        table.register(newcomer(), outbound.clone());
        let flooded = flood(&table, 20, false);
        assert!(
            offer(&table, newcomer(), inbound_lease(), 20).is_none(),
            "evicting would drop two connections, the outbound one included, for one"
        );
        assert!(!outbound.is_cancelled());
        assert_eq!(cancelled(&flooded), Vec::<usize>::new());
    }

    #[test]
    fn useful_transactions_and_blocks_protect_inbound_connections() {
        let table = PeerTable::new();
        let flooded = flood(&table, 21, false);
        assert!(!table.note_useful_transaction(inbound_lease().source(Some(flooder(20)))));
        assert!(table.note_useful_transaction(flooded[19].source(Some(flooder(20)))));
        assert!(table.note_useful_block(flooded[20].source(Some(flooder(21)))));
        assert!(offer(&table, newcomer(), inbound_lease(), 21).is_some());
        assert_eq!(cancelled(&flooded), [18]);
    }

    // P2P-08
    #[test]
    fn ping_samples_keep_the_connection_minimum_for_eviction() {
        let table = PeerTable::new();
        let flooded = flood(&table, 40, false);
        for port in 32..=40_u16 {
            assert!(table.note_ping_time(
                flooded[usize::from(port - 1)].source(Some(flooder(port))),
                Duration::from_micros(u64::from(40 - port)),
            ));
        }
        assert!(table.note_ping_time(
            flooded[39].source(Some(flooder(40))),
            Duration::from_secs(1),
        ));
        assert!(offer(&table, newcomer(), inbound_lease(), 40).is_some());
        assert_eq!(cancelled(&flooded), [31]);
    }

    // P2P-08
    #[test]
    fn replacement_connections_never_inherit_ping_protection() {
        let table = PeerTable::new();
        let flooded = flood(&table, 40, false);
        let source = flooded[39].source(Some(flooder(40)));
        assert!(table.note_ping_time(source, Duration::ZERO));
        let replacement = inbound_lease();
        assert!(offer(&table, flooder(40), replacement.clone(), 40).is_some());
        assert!(!table.note_ping_time(source, Duration::ZERO));
        assert!(offer(&table, newcomer(), inbound_lease(), 40).is_some());
        assert!(replacement.is_cancelled());
        assert!(!table.note_ping_time(replacement.source(Some(flooder(40))), Duration::ZERO));
    }

    #[test]
    fn re_registering_current_connection_is_noop_and_keeps_info() {
        let table = PeerTable::new();
        let current = lease();
        table.register(addr(1), current.clone());
        assert!(table.publish_info(addr(1), &current, info(addr(1), 7)));
        assert!(!table.register(addr(1), current.clone()));
        assert!(!current.is_cancelled());
        assert_eq!(table.infos().len(), 1);
    }

    #[test]
    fn publish_info_rejects_stale_connection() {
        let table = PeerTable::new();
        let stale = lease();
        let current = lease();
        table.register(addr(1), stale.clone());
        table.register(addr(1), current.clone());
        assert!(!table.publish_info(addr(1), &stale, info(addr(1), 1)));
        assert_eq!(table.infos(), []);
        assert!(table.publish_info(addr(1), &current, info(addr(1), 2)));
        assert_eq!(table.infos()[0].start_height, 2);
        current.cancel();
        assert!(!table.publish_info(addr(1), &current, info(addr(1), 3)));
        assert_eq!(table.infos()[0].start_height, 2);
    }

    #[test]
    fn stale_handle_cannot_remove_successor() {
        let table = PeerTable::new();
        let stale = lease();
        let current = lease();
        table.register(addr(1), stale.clone());
        table.register(addr(1), current.clone());
        assert!(!table.remove_current(addr(1), &stale));
        assert!(!table.disconnect_source(stale.source(Some(addr(1)))));
        assert!(table.is_connected(addr(1)));
        assert!(!current.is_cancelled());
        assert!(table.disconnect_source(current.source(Some(addr(1)))));
        assert!(current.is_cancelled());
        assert!(table.is_empty());
    }

    #[test]
    fn disconnect_removes_lease_and_info_together() {
        let table = PeerTable::new();
        let current = lease();
        table.register(addr(1), current.clone());
        table.publish_info(addr(1), &current, info(addr(1), 1));
        assert!(table.disconnect(addr(1)));
        assert!(!table.disconnect(addr(1)));
        assert!(current.is_cancelled());
        assert_eq!(table.infos(), []);
        assert!(table.lease(addr(1)).is_none());
    }

    #[test]
    fn disconnect_connection_does_not_remove_replacement() {
        let table = PeerTable::new();
        let stale = lease();
        let replacement = lease();
        table.register(addr(1), stale.clone());
        let stale_id = stale.connection_id();
        table.register(addr(1), replacement.clone());
        assert!(!table.disconnect_connection(addr(1), stale_id));
        assert!(table.is_connected(addr(1)));
        assert!(!replacement.is_cancelled());
    }

    fn register_ready(table: &PeerTable, endpoint: PeerEndpoint, lease: &PeerLease) {
        table.register(endpoint, lease.clone());
        assert!(table.publish_info(endpoint, lease, info(endpoint, 0)));
    }

    #[test]
    fn disconnect_ready_node_id_selects_the_named_connection_across_a_replacement() {
        let table = PeerTable::new();
        let selected = lease();
        let replacement = lease();
        let selected_id = selected.node_id();
        let replacement_id = replacement.node_id();
        register_ready(&table, addr(1), &selected);
        register_ready(&table, addr(1), &replacement);

        assert!(
            !table.disconnect_ready_node_id(selected_id),
            "the selected connection is gone; its identity must not resolve to the successor"
        );
        assert!(table.is_connected(addr(1)));
        assert!(!replacement.is_cancelled());
        assert_eq!(table.len(), 1);

        assert!(table.disconnect_ready_node_id(replacement_id));
        assert!(replacement.is_cancelled());
        assert!(table.is_empty());
    }

    #[test]
    fn disconnect_ready_node_id_at_requires_the_address_and_the_identity() {
        let table = PeerTable::new();
        let selected = lease();
        let replacement = lease();
        let selected_id = selected.node_id();
        let replacement_id = replacement.node_id();
        register_ready(&table, addr(1), &selected);
        register_ready(&table, addr(1), &replacement);

        assert!(!table.disconnect_ready_node_id_at(addr(1), selected_id));
        assert!(!table.disconnect_ready_node_id_at(addr(2), replacement_id));
        assert!(!replacement.is_cancelled());
        assert_eq!(table.len(), 1);

        assert!(table.disconnect_ready_node_id_at(addr(1), replacement_id));
        assert!(replacement.is_cancelled());
        assert!(table.is_empty());
    }

    #[test]
    fn disconnect_by_address_hits_the_live_connection_not_the_named_one() {
        let table = PeerTable::new();
        let selected = lease();
        let replacement = lease();
        table.register(addr(1), selected);
        table.register(addr(1), replacement.clone());

        assert!(table.disconnect(addr(1)));
        assert!(replacement.is_cancelled());
        assert!(table.is_empty());
    }

    #[test]
    fn disconnect_ready_family_refuses_a_session_that_is_still_handshaking() {
        let table = PeerTable::new();
        let pending = lease();
        let node_id = pending.node_id();
        table.register(addr(1), pending.clone());

        assert!(!table.disconnect_ready(addr(1)));
        assert!(!table.disconnect_ready_node_id(node_id));
        assert!(!table.disconnect_ready_node_id_at(addr(1), node_id));
        assert!(!pending.is_cancelled());
        assert_eq!(table.len(), 1);

        assert!(table.publish_info(addr(1), &pending, info(addr(1), 0)));
        assert!(table.disconnect_ready(addr(1)));
        assert!(pending.is_cancelled());
        assert!(table.is_empty());
    }

    #[test]
    fn disconnect_ready_leaves_an_unpublished_replacement_alone() {
        let table = PeerTable::new();
        let first = lease();
        let replacement = lease();
        register_ready(&table, addr(1), &first);
        table.register(addr(1), replacement.clone());

        assert!(!table.disconnect_ready(addr(1)));
        assert!(!replacement.is_cancelled());
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn disconnect_ready_node_id_reaches_anonymous_sessions_and_spares_neighbours() {
        let table = PeerTable::new();
        let known = lease();
        register_ready(&table, addr(1), &known);
        let anon1 = inbound_lease();
        let anon2 = inbound_lease();
        assert!(!table.register_unidentified(anon1.clone()));
        assert!(!table.register_unidentified(anon2.clone()));
        let anonymous = PeerInfo {
            endpoint: None,
            ..info(addr(9), 0)
        };
        assert!(table.publish_info_unidentified(&anon1, anonymous.clone()));
        assert!(table.publish_info_unidentified(&anon2, anonymous));

        assert!(table.disconnect_ready_node_id(anon1.node_id()));
        assert!(anon1.is_cancelled());
        assert!(
            !anon2.is_cancelled(),
            "an unrelated anonymous session stays"
        );
        assert!(!known.is_cancelled(), "an identified session stays");
        assert_eq!(table.len(), 2);
    }

    #[test]
    fn disconnect_ready_node_id_reports_absence_without_mutation() {
        let table = PeerTable::new();
        let live = lease();
        register_ready(&table, addr(1), &live);
        let unknown = live.node_id().wrapping_add(1);

        assert!(!table.disconnect_ready_node_id(unknown));
        assert!(!live.is_cancelled());
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn cancel_all_keeps_entries_for_owner_removal() {
        let table = PeerTable::new();
        let a = lease();
        let b = lease();
        table.register(addr(1), a.clone());
        table.register(addr(2), b.clone());
        table.cancel_all();
        assert!(a.is_cancelled() && b.is_cancelled());
        assert_eq!(table.len(), 2);
        assert!(table.remove_current(addr(1), &a));
        assert!(table.remove_current(addr(2), &b));
        assert!(table.is_empty());
    }

    // P2P-12
    #[test]
    fn addr_fetch_is_visible_but_does_not_supply_sync_work() {
        let table = PeerTable::new();
        let (tx, _rx) = crossbeam_channel::unbounded();
        let fetch = PeerLease::new_addconnection(tx, crate::AddConnectionKind::AddrFetch);
        let regular = lease();
        register_ready(&table, addr(1), &fetch);
        register_ready(&table, addr(2), &regular);
        assert_eq!(table.infos().len(), 2);
        let peers = table.usable_peers();
        assert_eq!(peers.len(), 1);
        assert!(peers[0].lease.same_connection(&regular));
    }

    #[test]
    fn infos_and_sessions_follow_connection_order() {
        let table = PeerTable::new();
        let leases: Vec<PeerLease> = (0..5).map(|_| lease()).collect();
        for (port, lease) in (10..15).rev().zip(leases.iter()) {
            table.register(addr(port), lease.clone());
            table.publish_info(addr(port), lease, info(addr(port), i32::from(port)));
        }
        let ports: Vec<u16> = table
            .infos()
            .iter()
            .map(|info| {
                info.addr
                    .endpoint()
                    .unwrap_or_else(|| panic!("known destination"))
                    .port()
            })
            .collect();
        assert_eq!(ports, vec![14, 13, 12, 11, 10]);
        let session_ports: Vec<u16> = table
            .sessions()
            .iter()
            .map(|s| {
                s.addr
                    .endpoint()
                    .unwrap_or_else(|| panic!("known destination"))
                    .port()
            })
            .collect();
        assert_eq!(session_ports, ports);
    }

    #[test]
    fn with_current_rejects_stale_source_and_holds_live_identity() {
        let table = PeerTable::new();
        let (stale_tx, stale_rx) = crossbeam_channel::unbounded();
        let (current_tx, current_rx) = crossbeam_channel::unbounded();
        let stale = PeerLease::new(stale_tx);
        let current = PeerLease::new(current_tx);
        table.register(addr(1), stale.clone());
        let stale_source = stale.source(Some(addr(1)));
        table.register(addr(1), current.clone());
        let current_source = current.source(Some(addr(1)));

        let mut called = false;
        assert!(!table.with_current(stale_source, || called = true));
        assert!(!called);
        assert!(table.with_current(current_source, || {
            assert!(table.entries.try_write().is_none());
            assert!(current.send(crate::Message::Ping(1)).is_ok());
            called = true;
        }));
        assert!(called);
        assert!(matches!(
            current_rx.try_message(),
            Ok(crate::Message::Ping(1))
        ));
        assert!(table.send(stale_source, crate::Message::Ping(1)).is_err());
        assert!(stale_rx.try_recv().is_err());
        assert!(table.send(current_source, crate::Message::Ping(2)).is_ok());
        assert!(matches!(
            current_rx.try_message(),
            Ok(crate::Message::Ping(2))
        ));

        current.cancel();
        assert!(table.send(current_source, crate::Message::Ping(3)).is_err());
        assert!(current_rx.try_recv().is_err());
        assert!(!table.with_current(current_source, || panic!("cancelled source")));
    }

    #[test]
    fn disconnect_matching_reports_affected_addresses() {
        let table = PeerTable::new();
        let a = lease();
        let b = lease();
        table.register(addr(1), a.clone());
        table.register(addr(2), b.clone());
        let removed = table.disconnect_matching(|addr, _| {
            addr.endpoint()
                .unwrap_or_else(|| panic!("known destination"))
                .port()
                == 2
        });
        assert_eq!(removed, vec![crate::PeerRemote::Endpoint(addr(2))]);
        assert!(b.is_cancelled());
        assert!(!a.is_cancelled());
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn note_announced_height_credits_only_the_delivering_connection() {
        let table = PeerTable::new();
        let (stale_tx, _stale_rx) = crossbeam_channel::unbounded();
        let stale = PeerLease::new(stale_tx);
        table.register(addr(1), stale.clone());
        let stale_source = stale.source(Some(addr(1)));

        let (current_tx, _current_rx) = crossbeam_channel::unbounded();
        let current = PeerLease::new(current_tx);
        table.register(addr(1), current.clone());
        let current_source = current.source(Some(addr(1)));
        assert!(table.publish_info(addr(1), &current, info(addr(1), 10)));

        assert!(!table.note_announced_height(stale_source, 42));
        assert_eq!(table.infos()[0].best_known_height, 10);

        assert!(table.note_announced_height(current_source, 42));
        assert_eq!(table.infos()[0].best_known_height, 42);
    }

    #[test]
    fn note_headers_progress_lifts_the_cap_only_on_verified_advance() {
        let table = PeerTable::new();
        let current = lease();
        table.register(addr(1), current.clone());
        let source = current.source(Some(addr(1)));
        assert!(table.publish_info(addr(1), &current, info(addr(1), 100)));

        assert!(table.note_headers_horizon(source, 5));

        assert!(table.note_headers_progress(source, 5));
        let sessions = table.sessions();
        assert_eq!(sessions[0].headers_horizon, Some(5));

        assert!(table.note_headers_progress(source, 12));
        let sessions = table.sessions();
        assert_eq!(sessions[0].headers_horizon, None);
        assert_eq!(
            sessions[0].info.as_ref().map(|info| info.best_known_height),
            Some(100)
        );
    }

    #[test]
    fn note_announced_height_raises_monotonically_and_reports_actual_updates() {
        let table = PeerTable::new();
        let current = lease();
        table.register(addr(1), current.clone());
        let source = current.source(Some(addr(1)));
        assert!(table.publish_info(addr(1), &current, info(addr(1), 10)));

        assert!(!table.note_announced_height(source, 10));
        assert_eq!(table.infos()[0].best_known_height, 10);

        assert!(!table.note_announced_height(source, 9));
        assert_eq!(table.infos()[0].best_known_height, 10);

        assert!(table.note_announced_height(source, 12));
        assert_eq!(table.infos()[0].best_known_height, 12);

        let demonstrated_tip = Hash256::from_le_bytes(&[7_u8; 32]);
        assert!(table.note_announced_tip(source, demonstrated_tip, Some(13)));
        assert_eq!(table.infos()[0].best_known_height, 13);
        assert_eq!(
            table.sessions()[0].demonstrated_tips,
            vec![demonstrated_tip]
        );

        let other = lease();
        let other_source = other.source(Some(addr(2)));
        assert!(!table.note_announced_height(other_source, 99));

        table.register(addr(3), lease());
        let Some(unpublished) = table.lease(addr(3)) else {
            return;
        };
        let unpublished_source = unpublished.source(Some(addr(3)));
        assert!(!table.note_announced_height(unpublished_source, 50));
    }

    #[test]
    fn demonstrated_overflow_waits_in_pending_without_evicting_retained() {
        let table = PeerTable::new();
        let current = lease();
        table.register(addr(1), current.clone());
        let source = current.source(Some(addr(1)));
        assert!(table.publish_info(addr(1), &current, info(addr(1), 10)));

        let tips: Vec<Hash256> = (0u8..10)
            .map(|i| Hash256::from_le_bytes(&[i; 32]))
            .collect();
        for tip in &tips[..9] {
            assert!(table.note_announced_tip(source, *tip, None));
        }
        assert_eq!(table.sessions()[0].demonstrated_tips, tips[..8].to_vec());
        assert_eq!(table.sessions()[0].pending_tips, tips[8..9].to_vec());

        assert!(table.note_announced_tip(source, tips[5], None));
        assert!(table.note_announced_tip(source, tips[8], None));
        assert_eq!(table.sessions()[0].demonstrated_tips, tips[..8].to_vec());
        assert_eq!(table.sessions()[0].pending_tips, tips[8..9].to_vec());
    }

    #[test]
    fn pending_overflow_evicts_oldest_pending_first() {
        let table = PeerTable::new();
        let current = lease();
        table.register(addr(1), current.clone());
        let source = current.source(Some(addr(1)));
        assert!(table.publish_info(addr(1), &current, info(addr(1), 10)));

        let retained: Vec<Hash256> = (0u8..8).map(|i| Hash256::from_le_bytes(&[i; 32])).collect();
        for tip in &retained {
            assert!(table.note_announced_tip(source, *tip, None));
        }
        let overflow: Vec<Hash256> = (8u8..73)
            .map(|i| Hash256::from_le_bytes(&[i; 32]))
            .collect();
        for tip in &overflow {
            assert!(table.note_announced_tip(source, *tip, None));
        }
        assert_eq!(table.sessions()[0].demonstrated_tips, retained);
        assert_eq!(table.sessions()[0].pending_tips.len(), 64);
        assert_eq!(table.sessions()[0].pending_tips, overflow[1..].to_vec());
    }

    #[test]
    fn note_compact_relay_credits_only_the_delivering_connection() {
        let table = PeerTable::new();
        let (stale_tx, _stale_rx) = crossbeam_channel::unbounded();
        let stale = PeerLease::new(stale_tx);
        table.register(addr(1), stale.clone());
        let stale_source = stale.source(Some(addr(1)));

        let (current_tx, _current_rx) = crossbeam_channel::unbounded();
        let current = PeerLease::new(current_tx);
        table.register(addr(1), current.clone());
        let current_source = current.source(Some(addr(1)));
        assert!(table.publish_info(addr(1), &current, info(addr(1), 10)));

        assert!(!table.note_compact_relay(stale_source));
        assert!(!table.compact_relay_of(addr(1)));

        assert!(table.note_compact_relay(current_source));
        assert!(table.compact_relay_of(addr(1)));

        assert!(!table.compact_relay_of(addr(2)));
        table.register(addr(3), lease());
        assert!(!table.compact_relay_of(addr(3)));
    }

    #[test]
    fn compact_announcement_snapshots_only_negotiated_versions() {
        let table = PeerTable::new();
        let current = lease();
        table.register(addr(1), current.clone());
        assert!(table.publish_info(addr(1), &current, info(addr(1), 10)));
        let source = current.source(Some(addr(1)));
        let mut negotiation = CompactBlockNegotiation::default();

        negotiation.record_remote_preference(&bitcoin::p2p::message_compact_blocks::SendCmpct {
            send_compact: true,
            version: 7,
        });
        assert!(!table.note_compact_announcement(source, &negotiation));
        assert!(!table.sessions()[0].bip152_hb_from);
        assert_eq!(
            table.announcement_state(source),
            Some(PeerAnnouncementState::default())
        );

        negotiation.record_remote_preference(&bitcoin::p2p::message_compact_blocks::SendCmpct {
            send_compact: true,
            version: crate::peer::COMPACT_BLOCK_VERSION,
        });
        assert!(table.note_compact_announcement(source, &negotiation));
        assert!(table.sessions()[0].bip152_hb_from);

        negotiation.record_remote_preference(&bitcoin::p2p::message_compact_blocks::SendCmpct {
            send_compact: false,
            version: 1,
        });
        assert!(table.note_compact_announcement(source, &negotiation));
        assert_eq!(
            table.announcement_state(source),
            Some(PeerAnnouncementState {
                compact_high_bandwidth: Some(true),
                compact_version: Some(crate::peer::COMPACT_BLOCK_VERSION),
                ..PeerAnnouncementState::default()
            })
        );
        assert!(table.sessions()[0].bip152_hb_from);
    }

    #[test]
    fn traffic_totals_stay_monotonic_across_removals() {
        use std::io::{Cursor, Write as _};

        fn counted(
            counters: &Arc<crate::counters::PeerCounters>,
        ) -> crate::counters::CountingStream<Cursor<Vec<u8>>> {
            crate::counters::CountingStream::new(Cursor::new(Vec::new()), Arc::clone(counters))
        }

        let table = PeerTable::new();
        assert_eq!(table.traffic_totals(), (0, 0));

        let first = lease();
        let counters_first = Arc::new(crate::counters::PeerCounters::default());
        table.register(addr(1), first.clone());
        table.publish_info(
            addr(1),
            &first,
            info_with_counters(addr(1), 1, counters_first.clone()),
        );
        assert!(counted(&counters_first).write_all(&[0_u8; 10]).is_ok());
        assert_eq!(table.traffic_totals(), (0, 10));

        let second = lease();
        assert!(table.register(addr(1), second.clone()));
        assert_eq!(table.traffic_totals(), (0, 10));

        let counters_second = Arc::new(crate::counters::PeerCounters::default());
        table.publish_info(
            addr(1),
            &second,
            info_with_counters(addr(1), 2, counters_second.clone()),
        );
        let mut stream_second = counted(&counters_second);
        assert!(stream_second.write_all(&[0_u8; 20]).is_ok());
        assert_eq!(table.traffic_totals(), (0, 30));
        assert!(table.disconnect(addr(1)));
        assert!(stream_second.write_all(&[0_u8; 5]).is_ok());
        assert_eq!(table.traffic_totals(), (0, 35));

        let third = lease();
        let counters_third = Arc::new(crate::counters::PeerCounters::default());
        table.register(addr(2), third.clone());
        table.publish_info(
            addr(2),
            &third,
            info_with_counters(addr(2), 3, counters_third.clone()),
        );
        assert!(counted(&counters_third).write_all(&[0_u8; 7]).is_ok());
        let removed = table.disconnect_matching(|addr, _| {
            addr.endpoint()
                .unwrap_or_else(|| panic!("known destination"))
                .port()
                == 2
        });
        assert_eq!(removed, vec![crate::PeerRemote::Endpoint(addr(2))]);
        assert_eq!(table.traffic_totals(), (0, 42));

        drop(stream_second);
        drop(counters_first);
        drop(counters_second);
        drop(counters_third);
        let fourth = lease();
        table.register(addr(3), fourth);
        assert!(table.disconnect(addr(3)));
        assert_eq!(table.entries.read().retired, []);
        assert_eq!(table.traffic_totals(), (0, 42));
    }

    #[test]
    fn outbound_role_counts_split_by_relay_role() {
        let table = PeerTable::new();
        let (full_tx, _full_rx) = crossbeam_channel::unbounded();
        table.register(addr(1), PeerLease::new(full_tx));
        let (second_full_tx, _second_full_rx) = crossbeam_channel::unbounded();
        table.register(addr(2), PeerLease::new(second_full_tx));
        let (block_tx, _block_rx) = crossbeam_channel::unbounded();
        table.register(addr(3), PeerLease::new_block_relay(block_tx));
        let (inbound_tx, _inbound_rx) = crossbeam_channel::unbounded();
        table.register(addr(4), PeerLease::new_inbound(inbound_tx));
        let (dead_tx, _dead_rx) = crossbeam_channel::unbounded();
        let cancelled = PeerLease::new(dead_tx);
        cancelled.cancel();
        table.register(addr(5), cancelled);

        let (manual_tx, _manual_rx) = crossbeam_channel::unbounded();
        table.register(
            addr(6),
            PeerLease::new_manual(manual_tx, crate::peer_info::PeerRole::FullRelay),
        );

        assert_eq!(
            table.outbound_role_counts(),
            (2, 1),
            "two automatic full-relay and one automatic block-relay connection"
        );
    }

    // P2P-10
    #[test]
    fn source_inbound_or_manual_identifies_protected_sources() {
        let table = PeerTable::new();
        let (automatic_tx, _automatic_rx) = crossbeam_channel::unbounded();
        let automatic = PeerLease::new(automatic_tx);
        table.register(addr(1), automatic.clone());
        let (inbound_tx, _inbound_rx) = crossbeam_channel::unbounded();
        let inbound = PeerLease::new_inbound(inbound_tx);
        table.register(addr(2), inbound.clone());
        let (manual_tx, _manual_rx) = crossbeam_channel::unbounded();
        let manual = PeerLease::new_manual(manual_tx, crate::peer_info::PeerRole::FullRelay);
        table.register(addr(3), manual.clone());

        assert!(!table.source_inbound_or_manual(automatic.source(Some(addr(1)))));
        assert!(table.source_inbound_or_manual(inbound.source(Some(addr(2)))));
        assert!(table.source_inbound_or_manual(manual.source(Some(addr(3)))));
    }

    #[test]
    fn overlay_identity_remote_never_uses_proxy_ip() {
        use crate::PeerEndpoint;
        use crate::connection::PeerRemote;
        let loopback = PeerEndpoint::Ip(std::net::SocketAddr::from(([127, 0, 0, 1], 8333)));
        let anon_id = crate::ConnectionId::for_test_raw(123);
        let anon = PeerRemote::AnonymousTor(anon_id);
        assert_eq!(
            PeerRemote::from_endpoint(None, anon_id),
            PeerRemote::AnonymousTor(anon_id),
            "None endpoint is anonymous, never the forwarder socket"
        );
        assert_eq!(anon.endpoint(), None);
        assert_ne!(
            anon,
            PeerRemote::Endpoint(loopback),
            "no proxy IP enters session identity"
        );
        let tor = PeerEndpoint::TorV3 {
            key: [7u8; 32],
            port: 8333,
        };
        assert_eq!(
            PeerRemote::from_endpoint(Some(tor), anon_id),
            PeerRemote::Endpoint(tor),
            "identified Tor keeps its typed endpoint"
        );
        let i2p = PeerEndpoint::I2p {
            hash: [9u8; 32],
            port: 7656,
        };
        assert_eq!(
            PeerRemote::from_endpoint(Some(i2p), anon_id),
            PeerRemote::Endpoint(i2p),
            "SAM-attested I2P keeps its typed endpoint"
        );
    }

    #[test]
    fn peer_table_inbound_capacity_boundaries_and_eviction_refusal() {
        let table = PeerTable::new();
        let activity = active_network();
        let max_inbound = 3;

        let p1 = inbound_lease().with_no_ban(true);
        let p2 = inbound_lease().with_no_ban(true);
        let p3 = inbound_lease().with_no_ban(true);
        let p4 = inbound_lease().with_no_ban(true);

        assert!(
            table
                .try_register_inbound(addr(1), p1, &[], max_inbound, 0, &activity)
                .is_some()
        );
        assert_eq!(table.live_inbound_count(), 1);

        assert!(
            table
                .try_register_inbound(addr(2), p2, &[], max_inbound, 0, &activity)
                .is_some()
        );
        assert_eq!(table.live_inbound_count(), 2);

        assert!(
            table
                .try_register_inbound(addr(3), p3, &[], max_inbound, 0, &activity)
                .is_some()
        );
        assert_eq!(table.live_inbound_count(), 3);

        assert!(
            table
                .try_register_inbound(addr(4), p4, &[], max_inbound, 0, &activity)
                .is_none()
        );
        assert_eq!(table.live_inbound_count(), 3);

        let zero_lease = inbound_lease();
        assert!(
            table
                .try_register_inbound(addr(5), zero_lease, &[], 0, 0, &activity)
                .is_none()
        );
    }

    #[test]
    fn ban_list_policy_limits_and_expiry() -> crate::test_support::TestResult {
        use std::net::{IpAddr, Ipv4Addr};
        use std::time::SystemTime;
        let now = SystemTime::now();
        let subnet: crate::IpSubnet = "192.168.1.0/24".parse().map_err(|_| "subnet parse")?;
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));
        let outside_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 2, 100));

        let permanent_ban = crate::BannedSubnet {
            subnet,
            banned_until: None,
            ban_created: now,
            reason: String::new(),
        };
        assert!(crate::subnet::is_banned(
            std::slice::from_ref(&permanent_ban),
            ip,
            now
        ));
        assert!(!crate::subnet::is_banned(
            std::slice::from_ref(&permanent_ban),
            outside_ip,
            now
        ));

        let expired_ban = crate::BannedSubnet {
            subnet,
            banned_until: Some(now - std::time::Duration::from_secs(10)),
            ban_created: now - std::time::Duration::from_secs(100),
            reason: String::new(),
        };
        assert!(!crate::subnet::is_banned(
            std::slice::from_ref(&expired_ban),
            ip,
            now
        ));

        let active_ban = crate::BannedSubnet {
            subnet,
            banned_until: Some(now + std::time::Duration::from_secs(100)),
            ban_created: now,
            reason: String::new(),
        };
        assert!(crate::subnet::is_banned(
            std::slice::from_ref(&active_ban),
            ip,
            now
        ));
        Ok(())
    }

    #[test]
    fn outbound_handshake_nonce_is_in_flight_only_while_its_guard_lives() {
        let table = PeerTable::new();
        let nonce = 0x5eed_0011_2233_4455;
        assert!(!table.outbound_handshake_nonces().is_in_flight(nonce));
        let guard = table.begin_outbound_handshake_nonce(nonce);
        assert!(table.outbound_handshake_nonces().is_in_flight(nonce));
        drop(guard);
        assert!(!table.outbound_handshake_nonces().is_in_flight(nonce));
    }
}
