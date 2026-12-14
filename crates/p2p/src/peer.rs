use std::time::Duration;
pub const MINIMUM_CONNECT_TIME: Duration = Duration::from_secs(30);
use bitcoin_rs_consensus::primitives::PeerEndpoint;
use std::io::{Read, Write};
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bitcoin::p2p::Magic;
use bitcoin::p2p::message_blockdata::Inventory;
use bitcoin::p2p::message_compact_blocks::SendCmpct;
use bitcoin::p2p::message_network::VersionMessage;
use bitcoin_rs_consensus::primitives::Wtxid;
use hashbrown::HashMap;

use crate::aliases::{ReceiveAliases, Set324Alias};
use crate::feature::{BIP333_ID, FeatureId};
use crate::packages::{PKG_RELAY_ANC, PKG_RELAY_PKGTXNS};
use crate::transport::{RecvTransport, SendTransport, TransportProtocol};
use crate::wire::{Message, PeerError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerState {
    Disconnected,
    VersionExchange,
    Verack,
    Ready,
    Disconnecting,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerCapabilities {
    pub send_headers: bool,
    pub addr_v2: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WtxidRelayState {
    peer_advertised: bool,
}

impl WtxidRelayState {
    pub const fn mark_peer_supported(&mut self) {
        self.peer_advertised = true;
    }

    pub const fn peer_supported(self) -> bool {
        self.peer_advertised
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PackageRelayNegotiation {
    offered: u64,
    advertised: u64,
    remote: Option<u64>,
}

impl PackageRelayNegotiation {
    pub(crate) const KNOWN: u64 = PKG_RELAY_PKGTXNS | PKG_RELAY_ANC;

    pub(crate) const fn offer(&mut self, versions: u64) {
        self.offered = versions & Self::KNOWN;
    }

    pub(crate) const fn withdraw_offer(&mut self) {
        self.offered = 0;
    }

    pub(crate) const fn unsent_offer(&self) -> Option<u64> {
        if self.offered != 0 && self.advertised == 0 {
            Some(self.offered)
        } else {
            None
        }
    }

    pub(crate) const fn record_advertised(&mut self, versions: u64) {
        self.advertised = versions & Self::KNOWN;
    }

    pub(crate) const fn record_remote(&mut self, versions: u64) {
        if self.remote.is_none() {
            self.remote = Some(versions & Self::KNOWN);
        }
    }

    const fn common(&self) -> u64 {
        match self.remote {
            Some(remote) => remote & self.advertised,
            None => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRequest {
    pub(crate) subject: Wtxid,
    pub(crate) wtxids: Vec<Wtxid>,
}

pub const COMPACT_BLOCK_VERSION: u64 = 2;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompactBlockNegotiation {
    pub remote_send_compact: Option<bool>,
    pub remote_version: Option<u64>,
    pub local_version: Option<u64>,
}

impl CompactBlockNegotiation {
    #[must_use]
    const fn supports_version(version: u64) -> bool {
        version == COMPACT_BLOCK_VERSION
    }

    pub const fn record_remote_preference(&mut self, preference: &SendCmpct) {
        if !Self::supports_version(preference.version) {
            return;
        }
        self.remote_send_compact = Some(preference.send_compact);
        self.remote_version = Some(preference.version);
    }

    pub(crate) const fn record_local_advertised(&mut self, version: u64) {
        self.local_version = Some(version);
    }

    #[must_use]
    pub(crate) const fn local_version(&self) -> Option<u64> {
        self.local_version
    }

    #[must_use]
    pub const fn remote_preference(&self) -> Option<SendCmpct> {
        match (self.remote_send_compact, self.remote_version) {
            (Some(send_compact), Some(version)) => Some(SendCmpct {
                send_compact,
                version,
            }),
            _ => None,
        }
    }

    #[must_use]
    pub const fn servable_version(&self) -> Option<u64> {
        match self.remote_preference() {
            Some(preference) => Some(preference.version),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FilterHalt {
    Index,
    Local,
    Shared,
}

impl FilterHalt {
    pub(crate) const fn from_refusal(refusal: Option<crate::connection::Refusal>) -> Self {
        match refusal {
            Some(crate::connection::Refusal::Local) => Self::Local,
            Some(crate::connection::Refusal::Shared) => Self::Shared,
            None => Self::Index,
        }
    }
}

#[derive(Debug)]
pub struct ParkedFilter {
    pub(crate) pending: crate::dispatch::FilterRequest,
    pub(crate) allowance: std::time::Duration,
    pub(crate) since: std::time::Instant,
    pub(crate) last: FilterHalt,
}

impl ParkedFilter {
    pub(crate) const ALLOWANCE: std::time::Duration = std::time::Duration::from_secs(5);

    pub(crate) const fn new(
        pending: crate::dispatch::FilterRequest,
        now: std::time::Instant,
    ) -> Self {
        Self {
            pending,
            allowance: Self::ALLOWANCE,
            since: now,
            last: FilterHalt::Index,
        }
    }

    pub(crate) fn charge(&mut self, now: std::time::Instant) -> bool {
        if self.last != FilterHalt::Shared {
            self.allowance = self
                .allowance
                .saturating_sub(now.saturating_duration_since(self.since));
        }
        self.since = now;
        self.allowance.is_zero()
    }
}

#[derive(Debug)]
pub struct Peer<S> {
    pub stream: S,
    pub state: PeerState,
    pub magic: Magic,
    pub local_nonce: Option<u64>,
    pub(crate) local_transaction_relay: bool,
    pub remote_version: Option<VersionMessage>,
    pub(crate) inbound_handshake_nonces:
        Option<std::sync::Arc<crate::peer_table::OutboundHandshakeNonces>>,
    pub version_received_time: Option<u64>,
    pub received_verack: bool,
    sent_version: bool,
    pub(crate) bip333_offer: bool,
    sent_verack: bool,
    pub capabilities: PeerCapabilities,
    pub compact_blocks: CompactBlockNegotiation,
    pub wtxid_relay: WtxidRelayState,
    pub(crate) remote_features: HashMap<FeatureId, Vec<u8>>,
    pub(crate) package_relay: PackageRelayNegotiation,
    pub(crate) stale_tip_offer: Option<bool>,
    pub(crate) pending_package_request: Option<PackageRequest>,
    pub(crate) pending_filter_request: Option<ParkedFilter>,
    pub(crate) deferred_inbound: Option<Message>,
    pub(crate) pending_getdata: Vec<Inventory>,
    pub(crate) pending_notfound: Vec<Inventory>,
    pub(crate) dropped_block: Option<DroppedBlock>,
    pub(crate) net_trace: Option<crate::net_trace::NetTrace>,
    /// Per-message byte accounting for this connection, when the connection
    /// has any: the same [`PeerCounters`] the `CountingStream` counts
    /// socket-level aggregates into. Test fixtures carry `None`.
    pub(crate) counters: Option<Arc<crate::counters::PeerCounters>>,
    recv: crate::transport::RecvTransport,
    send: Option<crate::transport::SendTransport>,
    transport: crate::transport::TransportProtocol,
}

impl<S> Peer<S> {
    pub fn new(stream: S, magic: Magic) -> Self {
        Self::with_transport(stream, magic, crate::transport::Negotiated::v1(magic))
    }

    pub(crate) fn with_transport(
        stream: S,
        magic: Magic,
        negotiated: crate::transport::Negotiated,
    ) -> Self {
        Self {
            stream,
            state: PeerState::Disconnected,
            magic,
            local_nonce: None,
            local_transaction_relay: true,
            remote_version: None,
            inbound_handshake_nonces: None,
            version_received_time: None,
            received_verack: false,
            sent_version: false,
            bip333_offer: false,
            sent_verack: false,
            capabilities: PeerCapabilities::default(),
            compact_blocks: CompactBlockNegotiation::default(),
            wtxid_relay: WtxidRelayState::default(),
            remote_features: HashMap::new(),
            package_relay: PackageRelayNegotiation::default(),
            stale_tip_offer: None,
            pending_package_request: None,
            pending_filter_request: None,
            deferred_inbound: None,
            pending_getdata: Vec::new(),
            pending_notfound: Vec::new(),
            dropped_block: None,
            net_trace: None,
            counters: None,
            recv: negotiated.recv,
            send: Some(negotiated.send),
            transport: negotiated.protocol,
        }
    }

    /// Points this connection's per-message byte accounting at `counters`,
    /// the same instance its `CountingStream` charges socket-level aggregates
    /// into, so both views describe one connection.
    pub(crate) fn account_message_bytes(&mut self, counters: Arc<crate::counters::PeerCounters>) {
        self.counters = Some(counters);
    }

    pub const fn transport(&self) -> crate::TransportProtocol {
        self.transport
    }

    pub(crate) fn take_send_transport(&mut self) -> Option<crate::transport::SendTransport> {
        self.send.take()
    }

    pub(crate) const fn disable_transaction_relay(&mut self) {
        self.local_transaction_relay = false;
        self.package_relay.withdraw_offer();
    }

    pub fn offer_package_relay(&mut self, versions: u64) {
        if self.local_transaction_relay {
            self.package_relay.offer(versions);
        }
    }

    pub fn offer_bip333_aliases(&mut self) {
        self.bip333_offer = matches!(self.transport, TransportProtocol::V2 { .. });
    }

    /// Announce BIP332 stale-tip relay to this peer, with `prefers_blocks` as the
    /// feature's single data byte.
    ///
    /// POST: the BIP434 `feature` goes only to a peer at protocol version
    /// [`Peer::remote_feature`] reports for `b"BIP332"`.
    pub fn offer_stale_tip_relay(&mut self, prefers_blocks: bool) {
        self.stale_tip_offer = Some(prefers_blocks);
    }

    /// Rejects an inbound `version` whose nonce belongs to one of our own
    /// in-flight outbound handshakes (Core `CConnman::CheckIncomingNonce`).
    pub(crate) fn check_inbound_nonce_against(
        &mut self,
        nonces: std::sync::Arc<crate::peer_table::OutboundHandshakeNonces>,
    ) {
        self.inbound_handshake_nonces = Some(nonces);
    }

    /// INVARIANT: this node sends `wtxidrelay` and `verack` in the same
    ///   `version` reply that carries `sendpackages`, and advertises `fRelay`
    ///   whenever it offers package relay, so the peer's side is the only
    ///   one left to check.
    #[must_use]
    pub fn package_relay_versions(&self) -> u64 {
        let Some(remote_version) = self.remote_version.as_ref() else {
            return 0;
        };
        if self.state == PeerState::Ready
            && self.received_verack
            && self.wtxid_relay.peer_supported()
            && remote_version.relay
        {
            self.package_relay.common()
        } else {
            0
        }
    }

    pub(crate) fn take_package_request(&mut self) -> Option<PackageRequest> {
        self.pending_package_request.take()
    }

    #[must_use]
    pub fn remote_feature(&self, id: &[u8]) -> Option<&[u8]> {
        self.remote_features.get(id).map(Vec::as_slice)
    }

    pub(crate) fn received_len(&self) -> usize {
        self.recv.received_len()
    }

    pub(crate) fn wait_receive_release(&self, deadline: std::time::Instant) {
        if let Some(memory) = self.recv.memory() {
            crate::inbound::block_memory::wait_receive_release(memory, deadline);
        }
    }

    #[must_use]
    pub(crate) fn has_parked_getdata(&self) -> bool {
        !self.pending_getdata.is_empty() || !self.pending_notfound.is_empty()
    }

    pub(crate) fn attach_net_trace(&mut self, net_trace: crate::net_trace::NetTrace) {
        self.net_trace = Some(net_trace);
    }

    pub(crate) const fn refresh_ready_state(&mut self) {
        if self.remote_version.is_some() && self.received_verack {
            self.state = PeerState::Ready;
        }
    }
}

impl<S: Read + Write> Peer<S> {
    pub fn send(&mut self, message: &Message) -> Result<usize, PeerError> {
        if let Message::Feature(feature) = message {
            if self.sent_verack
                || self
                    .remote_version
                    .as_ref()
                    .is_none_or(|version| version.version < crate::feature::FEATURE_VERSION)
            {
                return Err(PeerError::Protocol(
                    "feature outside negotiated send window",
                ));
            }
            if feature.id.as_bytes() == BIP333_ID
                && (!self.bip333_offer || !self.sent_version || !feature.data.is_empty())
            {
                return Err(PeerError::Protocol("invalid BIP333 advertisement"));
            }
        } else if message.requires_handshake_writer() {
            return Err(PeerError::Protocol("reserved negotiation command"));
        }
        self.write_message(message)
    }

    pub(crate) fn send_bip333_aliases(&mut self) -> Result<(), PeerError> {
        if self.bip333_offer
            && self.sent_verack
            && self.received_verack
            && self.remote_feature(BIP333_ID).is_some()
            && matches!(&self.send, Some(SendTransport::V2 { aliases: None, .. }))
            && let Some(aliases) = Set324Alias::for_peer(self)
        {
            self.write_message(&Message::Set324Alias(aliases))?;
        }
        Ok(())
    }

    fn write_message(&mut self, message: &Message) -> Result<usize, PeerError> {
        let transport = self.send.as_mut().ok_or(PeerError::Protocol(
            "send transport moved to the writer thread",
        ))?;
        let frame = transport.encode(message)?;
        crate::net_trace::outbound_message(self.net_trace.as_ref(), message, frame.payload());
        let written = crate::wire::write_frame(&mut self.stream, &frame)?;
        if let Some(counters) = self.counters.as_ref() {
            counters.record_msg_sent(message.command().as_ref(), written);
        }
        match message {
            Message::Version(_) => self.sent_version = true,
            Message::Verack => self.sent_verack = true,
            Message::Feature(feature) if feature.id.as_bytes() == BIP333_ID => {
                if let RecvTransport::V2(reader) = &mut self.recv {
                    reader
                        .aliases
                        .get_or_insert_with(|| Box::new(ReceiveAliases::new()));
                }
            }
            Message::Set324Alias(update) => {
                if let SendTransport::V2 { aliases, .. } = transport {
                    *aliases = Some(update.clone());
                }
            }
            _ => {}
        }
        Ok(written)
    }
}

impl<S: Read> Peer<S> {
    /// `Ok(None)` means the packet was dropped: a BIP324 decoy, a message of
    /// an empty or undefined type, or a completed `block` frame the image
    /// lane refused (its charges release with the frame).
    ///
    /// A poll timeout part-way through a frame or
    /// packet keeps the bytes already read, so retrying after `TimedOut` or
    /// `WouldBlock` continues it.
    pub fn read_message(&mut self) -> Result<Option<(Message, bytes::Bytes)>, PeerError> {
        self.read_message_admitted(|_, _| Ok(()), |_, _| Ok(()))
    }

    pub(crate) fn read_message_admitted(
        &mut self,
        check: impl FnOnce(&str, &[u8]) -> Result<(), PeerError>,
        admit: impl FnOnce(&str, &[u8]) -> Result<(), PeerError>,
    ) -> Result<Option<(Message, bytes::Bytes)>, PeerError> {
        self.read_message_admitted_or_drop(check, admit, |_, _| {})
    }

    fn read_message_admitted_or_drop(
        &mut self,
        check: impl FnOnce(&str, &[u8]) -> Result<(), PeerError>,
        admit: impl FnOnce(&str, &[u8]) -> Result<(), PeerError>,
        on_drop: impl FnOnce(&str, &[u8]),
    ) -> Result<Option<(Message, bytes::Bytes)>, PeerError> {
        let net_trace = self.net_trace.as_ref();
        let counters = self.counters.as_ref();
        let received = self
            .recv
            .read_message_or_drop(
                &mut self.stream,
                self.magic,
                |command, payload, wire_len| {
                    crate::net_trace::inbound_message(net_trace, command, payload);
                    if let Some(counters) = counters.as_ref() {
                        counters.record_msg_recv(command, wire_len);
                    }
                },
                check,
                admit,
                on_drop,
            )
            .map_err(PeerError::inbound)?;
        if let Some((Message::Set324Alias(update), _)) = &received {
            let RecvTransport::V2(reader) = &mut self.recv else {
                return Err(PeerError::Misbehavior("set324alias on v1"));
            };
            if !self.received_verack {
                return Err(PeerError::Misbehavior("set324alias before verack"));
            }
            let table = reader
                .aliases
                .as_mut()
                .ok_or(PeerError::Misbehavior("unadvertised set324alias"))?;
            table.apply(update);
        }
        Ok(received)
    }

    pub(crate) fn read_message_bounded(
        &mut self,
        memory: &Arc<crate::inbound::block_memory::BlockMemory>,
        cancelled: impl Fn() -> bool,
    ) -> Result<
        Option<(
            Message,
            bytes::Bytes,
            Option<crate::inbound::block_memory::BlockMemoryCredit>,
        )>,
        PeerError,
    > {
        self.recv.bind_memory(memory)?;
        if self.recv.receive_pending() && cancelled() {
            self.recv.cancel_receive();
            return Err(
                std::io::Error::new(std::io::ErrorKind::Interrupted, "receive cancelled").into(),
            );
        }
        let mut credit = None;
        let dropped_block = std::cell::Cell::new(None);
        let result = self.read_message_admitted_or_drop(
            |_, _| Ok(()),
            |command, payload| {
                if crate::inbound::block_memory::expands_on_decode(command) {
                    let bound =
                        bitcoin_rs_consensus::primitives::layout::decode_reservation(payload.len());
                    let distinct = if command == "block" {
                        bound.saturating_sub(payload.len())
                    } else {
                        bound
                    };
                    credit = Some(
                        memory
                            .reserve_peer_decode(distinct, &cancelled)
                            .inspect_err(|_| {
                                dropped_block.set(DroppedBlock::from_payload(command, payload));
                            })?,
                    );
                }
                Ok(())
            },
            |command, payload| {
                dropped_block.set(DroppedBlock::from_payload(command, payload));
            },
        );
        let (message, raw) = match result {
            Ok(Some(received)) => received,
            Ok(None) => {
                self.dropped_block = dropped_block.get();
                return Ok(None);
            }
            Err(PeerError::Io(error))
                if crate::inbound::block_memory::IngressRefusal::DecodePressure
                    .is_cause_of(&error) =>
            {
                self.dropped_block = dropped_block.get();
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        match (&message, credit.as_mut()) {
            (Message::Block(payload), Some(credit)) => {
                credit.retain(payload.retained_heap_bytes())?
            }
            (Message::Tx(tx), Some(credit)) => {
                credit.retain(tx.total_size().saturating_add(tx.retained_heap_bytes()))?;
            }
            _ => {}
        }
        Ok(Some((message, raw, credit)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DroppedBlock {
    Body(Inventory),
    Transactions(bitcoin::BlockHash),
}

impl DroppedBlock {
    fn from_payload(command: &str, payload: &[u8]) -> Option<Self> {
        use bitcoin::hashes::Hash as _;

        match command {
            "block" | "cmpctblock" => {
                let header = payload.get(..bitcoin_rs_consensus::primitives::Header::LEN)?;
                let hash =
                    bitcoin::BlockHash::from_raw_hash(bitcoin::hashes::sha256d::Hash::hash(header));
                let item = if command == "block" {
                    Inventory::WitnessBlock(hash)
                } else {
                    Inventory::CompactBlock(hash)
                };
                Some(Self::Body(item))
            }
            "blocktxn" => Some(Self::Transactions(bitcoin::BlockHash::from_byte_array(
                payload.first_chunk::<32>().copied()?,
            ))),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SystemDnsResolver {
    port: u16,
}

impl SystemDnsResolver {
    #[must_use]
    pub(crate) const fn new(port: u16) -> Self {
        Self { port }
    }

    pub(crate) fn resolve(&self, seed: &str) -> Result<Vec<PeerEndpoint>, PeerError> {
        let seed = seed.trim_end_matches('.');
        (seed, self.port)
            .to_socket_addrs()
            .map(|addresses| addresses.map(PeerEndpoint::from).collect())
            .map_err(PeerError::Io)
    }
}

#[derive(Debug, Clone)]
pub struct NetworkActivity {
    active: Arc<AtomicBool>,
}

impl NetworkActivity {
    /// INVARIANT: The service owns activity transitions; this type never
    /// writes the flag.
    #[must_use]
    pub const fn from_shared(active: Arc<AtomicBool>) -> Self {
        Self { active }
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

pub const MAX_BLOCK_SERIALIZED_SIZE_USIZE: usize = 4_000_000;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::write_message;

    // P2P-01, P2P-11
    #[test]
    fn bip333_requires_our_v2_advertisement_and_their_verack_before_install()
    -> Result<(), PeerError> {
        use crate::bip324::{PacketReader, RecvCipher, SendCipher};
        use crate::feature::FeatureAnnouncement;
        use crate::transport::Negotiated;
        use std::io::Cursor;

        let encrypted = || {
            Peer::with_transport(
                Cursor::new(Vec::new()),
                Magic::REGTEST,
                Negotiated {
                    recv: RecvTransport::V2(Box::new(PacketReader::new(
                        RecvCipher::new([1; 32], [2; 32]),
                        Vec::new(),
                    ))),
                    send: SendTransport::V2 {
                        cipher: Box::new(SendCipher::new([3; 32], [4; 32])),
                        aliases: None,
                    },
                    protocol: TransportProtocol::V2 {
                        session_id: [5; 32],
                    },
                },
            )
        };
        let mut peer = encrypted();
        peer.offer_bip333_aliases();
        let offer = Message::Feature(FeatureAnnouncement::bip333());
        let mut version = crate::handshake::version_message(
            1,
            0,
            crate::PeerRole::FullRelay,
            bitcoin::p2p::ServiceFlags::NETWORK,
            bitcoin_rs_consensus::primitives::USER_AGENT,
        );
        crate::fsm::step(&mut peer, &Message::Version(version.clone()))?;
        assert!(matches!(peer.send(&offer), Err(PeerError::Protocol(_))));
        version.nonce = 2;
        peer.send(&Message::Version(version))?;
        peer.send(&offer)?;
        let mut remote = FeatureAnnouncement::bip333();
        remote.data = vec![0xff; 512];
        crate::fsm::step(&mut peer, &Message::Feature(remote))?;
        crate::fsm::step(&mut peer, &offer)?;
        assert_eq!(peer.remote_feature(b"BIP333"), Some([0xff; 512].as_slice()));
        peer.send(&Message::Verack)?;
        assert!(matches!(peer.send(&offer), Err(PeerError::Protocol(_))));

        let mut cipher = SendCipher::new([1; 32], [2; 32]);
        let update = b"\0set324alias\0\x01\x12pong\0\0\0\0\0\0\0\0";
        let mut unadvertised = encrypted();
        unadvertised.offer_bip333_aliases();
        unadvertised.received_verack = true;
        let packet = SendCipher::new([1; 32], [2; 32])
            .seal(update, &[], false)
            .map_err(std::io::Error::other)?;
        unadvertised.stream = Cursor::new(packet);
        assert!(matches!(
            unadvertised.read_message(),
            Err(PeerError::Misbehavior(_))
        ));

        let mut frames = Vec::new();
        for contents in [
            update.as_slice(),
            b"\x12\x01\0\0\0\0\0\0\0",
            b"\0set324alias\0\x02\x12pong\0\0\0\0\0\0\0\0\0ping\0\0\0\0\0\0\0\0",
            b"\x12\x02\0\0\0\0\0\0\0",
        ] {
            frames.extend(
                cipher
                    .seal(contents, &[], false)
                    .map_err(std::io::Error::other)?,
            );
        }
        peer.stream = Cursor::new(frames);
        assert!(matches!(
            peer.read_message(),
            Err(PeerError::Misbehavior(_))
        ));
        crate::fsm::step(&mut peer, &Message::Verack)?;
        assert!(matches!(peer.read_message()?, Some((Message::Ping(1), _))));
        assert!(matches!(
            peer.read_message(),
            Err(PeerError::Incoming(error))
                if matches!(*error, PeerError::Alias(crate::aliases::AliasError::ZeroId))
        ));
        assert!(matches!(peer.read_message()?, Some((Message::Ping(2), _))));
        Ok(())
    }

    // P2P-01, P2P-11
    #[test]
    fn bip333_cannot_change_v1_or_bypass_the_handshake_writer() -> Result<(), PeerError> {
        use std::io::Cursor;

        let aliases =
            Set324Alias::decode(&bytes::Bytes::from_static(b"\x01\x12pong\0\0\0\0\0\0\0\0"))?;
        let update = Message::Set324Alias(aliases);
        let mut frame = Vec::new();
        write_message(&mut frame, Magic::REGTEST, &update)?;
        let mut peer = Peer::new(Cursor::new(frame), Magic::REGTEST);
        peer.offer_bip333_aliases();
        peer.received_verack = true;
        assert!(matches!(peer.send(&update), Err(PeerError::Protocol(_))));
        assert!(matches!(
            peer.read_message(),
            Err(PeerError::Misbehavior(_))
        ));
        Ok(())
    }

    #[test]
    fn bip434_send_window_uses_remote_version_and_local_verack() -> Result<(), PeerError> {
        use std::io::Cursor;
        let mut peer = Peer::new(Cursor::new(Vec::new()), Magic::BITCOIN);
        let feature = Message::Feature(crate::feature::FeatureAnnouncement::bip332(true));
        assert!(matches!(peer.send(&feature), Err(PeerError::Protocol(_))));
        assert_eq!(peer.stream.get_ref().as_slice(), [0_u8; 0]);

        let mut version = crate::handshake::version_message(
            1,
            0,
            crate::PeerRole::FullRelay,
            bitcoin::p2p::ServiceFlags::NETWORK,
            bitcoin_rs_consensus::primitives::USER_AGENT,
        );
        version.version = crate::feature::FEATURE_VERSION - 1;
        peer.remote_version = Some(version.clone());
        assert!(matches!(peer.send(&feature), Err(PeerError::Protocol(_))));
        assert_eq!(peer.stream.get_ref().as_slice(), [0_u8; 0]);

        version.version = crate::feature::FEATURE_VERSION;
        peer.remote_version = Some(version);
        peer.send(&feature)?;
        crate::fsm::step(&mut peer, &Message::Verack)?;
        peer.send(&feature)?;
        peer.send(&Message::Verack)?;
        let written = peer.stream.get_ref().len();
        assert!(matches!(peer.send(&feature), Err(PeerError::Protocol(_))));
        assert_eq!(peer.stream.get_ref().len(), written);
        Ok(())
    }

    #[test]
    fn bip434_send_window_closes_only_after_a_successful_verack_write() -> Result<(), PeerError> {
        struct FailOnce(bool);
        impl Read for FailOnce {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
        }
        impl Write for FailOnce {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if std::mem::take(&mut self.0) {
                    Err(std::io::Error::other("injected write failure"))
                } else {
                    Ok(bytes.len())
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut peer = Peer::new(FailOnce(true), Magic::BITCOIN);
        peer.remote_version = Some(crate::handshake::version_message(
            1,
            0,
            crate::PeerRole::FullRelay,
            bitcoin::p2p::ServiceFlags::NETWORK,
            bitcoin_rs_consensus::primitives::USER_AGENT,
        ));
        let feature = Message::Feature(crate::feature::FeatureAnnouncement::bip332(true));
        assert!(matches!(peer.send(&Message::Verack), Err(PeerError::Io(_))));
        peer.send(&feature)?;
        peer.send(&Message::Verack)?;
        assert!(matches!(peer.send(&feature), Err(PeerError::Protocol(_))));
        Ok(())
    }

    fn filter_request() -> crate::dispatch::FilterRequest {
        crate::dispatch::FilterRequest::new(crate::Message::GetAddr)
    }

    #[test]
    fn filter_deadline_excludes_only_shared() {
        let t0 = std::time::Instant::now();
        let half = ParkedFilter::ALLOWANCE / 2;

        let mut shared = ParkedFilter::new(filter_request(), t0);
        shared.last = FilterHalt::Shared;
        assert!(
            !shared.charge(t0 + ParkedFilter::ALLOWANCE * 4),
            "an interval the aggregate refused is not charged"
        );
        assert_eq!(shared.allowance, ParkedFilter::ALLOWANCE);
        assert_eq!(shared.since, t0 + ParkedFilter::ALLOWANCE * 4);

        for halt in [FilterHalt::Index, FilterHalt::Local] {
            let mut parked = ParkedFilter::new(filter_request(), t0);
            parked.last = halt;
            assert!(!parked.charge(t0 + half), "{halt:?}: half the allowance");
            assert_eq!(parked.allowance, half, "{halt:?}: the interval is charged");
            assert!(
                parked.charge(t0 + half + ParkedFilter::ALLOWANCE),
                "{halt:?}: a spent allowance times the request out"
            );
        }
    }

    #[test]
    fn a_shared_interval_does_not_hide_a_genuine_one() {
        let t0 = std::time::Instant::now();
        let mut parked = ParkedFilter::new(filter_request(), t0);
        parked.last = FilterHalt::Shared;
        let after_stall = t0 + ParkedFilter::ALLOWANCE * 10;
        assert!(!parked.charge(after_stall));
        parked.last = FilterHalt::Index;
        assert!(
            parked.charge(after_stall + ParkedFilter::ALLOWANCE),
            "the next pass charges only its own interval, and that interval is spent"
        );
    }

    #[test]
    fn filter_halt_reports_the_kind_of_the_last_refusal() {
        use crate::connection::Refusal;
        assert_eq!(FilterHalt::from_refusal(None), FilterHalt::Index);
        assert_eq!(
            FilterHalt::from_refusal(Some(Refusal::Local)),
            FilterHalt::Local
        );
        assert_eq!(
            FilterHalt::from_refusal(Some(Refusal::Shared)),
            FilterHalt::Shared
        );
    }

    #[test]
    fn compact_negotiation_ignores_versions_we_do_not_advertise() {
        let mut negotiation = CompactBlockNegotiation::default();

        negotiation.record_remote_preference(&SendCmpct {
            send_compact: true,
            version: 1,
        });
        assert_eq!(negotiation.servable_version(), None);
        assert_eq!(negotiation.remote_preference(), None);

        negotiation.record_remote_preference(&SendCmpct {
            send_compact: true,
            version: COMPACT_BLOCK_VERSION,
        });
        assert_eq!(negotiation.servable_version(), Some(COMPACT_BLOCK_VERSION));
        assert_eq!(
            negotiation.remote_preference(),
            Some(SendCmpct {
                send_compact: true,
                version: COMPACT_BLOCK_VERSION,
            })
        );

        negotiation.record_remote_preference(&SendCmpct {
            send_compact: false,
            version: 1,
        });
        assert_eq!(negotiation.servable_version(), Some(COMPACT_BLOCK_VERSION));
        assert_eq!(
            negotiation.remote_preference(),
            Some(SendCmpct {
                send_compact: true,
                version: COMPACT_BLOCK_VERSION,
            })
        );
    }

    #[test]
    fn system_dns_resolver_uses_configured_port_for_literal_hosts() -> Result<(), PeerError> {
        let resolver = SystemDnsResolver::new(8333);

        assert!(
            resolver
                .resolve("127.0.0.1.")?
                .contains(&PeerEndpoint::from(([127, 0, 0, 1], 8333)))
        );
        Ok(())
    }

    #[test]
    fn traced_send_emits_a_parseable_frame_of_the_reported_length() -> Result<(), PeerError> {
        use std::io::Cursor;

        let mut peer = Peer::new(Cursor::new(Vec::new()), Magic::BITCOIN);
        peer.attach_net_trace(crate::net_trace::NetTrace::outbound(
            4,
            crate::PeerRemote::Endpoint(PeerEndpoint::from(([127, 0, 0, 1], 8333))),
            crate::peer_info::PeerRole::FullRelay,
        ));

        let written = peer.send(&Message::Ping(9))?;

        let mut buffer = peer.stream;
        buffer.set_position(0);
        assert_eq!(
            buffer.get_ref().len(),
            written,
            "returned length is the framed bytes that landed"
        );
        let (message, payload) = crate::wire::read_message(&mut buffer, Magic::BITCOIN)?;
        assert_eq!(message, Message::Ping(9));
        assert!(!payload.is_empty());
        Ok(())
    }

    #[test]
    fn traced_read_returns_the_checksum_validated_message() -> Result<(), PeerError> {
        use std::io::Cursor;

        let mut frame = Vec::new();
        write_message(&mut frame, Magic::BITCOIN, &Message::Pong(2))?;

        let mut peer = Peer::new(Cursor::new(frame), Magic::BITCOIN);
        peer.attach_net_trace(crate::net_trace::NetTrace::inbound(
            2,
            crate::PeerRemote::Endpoint(PeerEndpoint::from(([127, 0, 0, 1], 8333))),
        ));

        let (message, payload) = peer
            .read_message()?
            .ok_or_else(|| std::io::Error::other("a v1 frame is a message"))?;

        assert_eq!(message, Message::Pong(2));
        assert!(!payload.is_empty());
        Ok(())
    }

    #[test]
    fn read_and_send_charge_per_message_accounting_with_wire_frame_sizes() -> Result<(), PeerError>
    {
        use std::collections::BTreeMap;
        use std::io::Cursor;
        use std::sync::Arc;

        let framed_len = |message: &Message| -> Result<u64, PeerError> {
            let mut frame = Vec::new();
            write_message(&mut frame, Magic::BITCOIN, message)?;
            Ok(u64::try_from(frame.len()).unwrap_or(u64::MAX))
        };

        let mut inbound = Vec::new();
        write_message(&mut inbound, Magic::BITCOIN, &Message::Ping(7))?;
        write_message(&mut inbound, Magic::BITCOIN, &Message::Pong(7))?;
        let counters = Arc::new(crate::PeerCounters::default());
        let mut peer = Peer::new(Cursor::new(inbound), Magic::BITCOIN);
        peer.account_message_bytes(Arc::clone(&counters));

        let _ = peer
            .read_message()?
            .ok_or_else(|| std::io::Error::other("a v1 frame is a message"))?;
        let _ = peer
            .read_message()?
            .ok_or_else(|| std::io::Error::other("a v1 frame is a message"))?;
        let received: BTreeMap<_, _> = counters.recv_per_message().into_iter().collect();
        assert_eq!(
            received,
            BTreeMap::from([
                ("ping", framed_len(&Message::Ping(7))?),
                ("pong", framed_len(&Message::Pong(7))?),
            ]),
            "received frames charge their full wire size to their command"
        );

        peer.send(&Message::Verack)?;
        peer.send(&Message::Pong(7))?;
        let sent: BTreeMap<_, _> = counters.sent_per_message().into_iter().collect();
        assert_eq!(
            sent,
            BTreeMap::from([
                ("verack", framed_len(&Message::Verack)?),
                ("pong", framed_len(&Message::Pong(7))?),
            ]),
            "sent frames charge their full wire size to their command"
        );
        Ok(())
    }

    #[test]
    fn socket_read_continues_a_frame_that_outlasts_the_poll_timeout() -> Result<(), PeerError> {
        use std::io::ErrorKind;
        use std::net::{TcpListener, TcpStream};
        use std::time::{Duration, Instant};

        let listener = TcpListener::bind(
            PeerEndpoint::from(([127, 0, 0, 1], 0))
                .socket_addr()
                .unwrap_or_else(|| panic!("expected IP fixture")),
        )?;
        let mut sender = TcpStream::connect(listener.local_addr()?)?;
        let (receiver, _) = listener.accept()?;
        receiver.set_read_timeout(Some(Duration::from_millis(20)))?;
        let mut frame = Vec::new();
        write_message(&mut frame, Magic::REGTEST, &Message::Ping(5))?;
        let (head, tail) = frame.split_at(10);
        let tail = tail.to_vec();
        sender.write_all(head)?;
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            sender.write_all(&tail)
        });

        let mut peer = Peer::new(receiver, Magic::REGTEST);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stalls = 0_usize;
        let message = loop {
            match peer.read_message() {
                Ok(Some((message, _))) => break message,
                Ok(None) => continue,
                Err(PeerError::Io(error))
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
                        && Instant::now() < deadline =>
                {
                    stalls += 1;
                }
                Err(error) => return Err(error),
            }
        };
        late.join()
            .map_err(|_| PeerError::Protocol("late writer panicked"))??;

        assert_eq!(message, Message::Ping(5));
        assert!(stalls > 0, "the read timed out mid-frame at least once");
        Ok(())
    }
}
