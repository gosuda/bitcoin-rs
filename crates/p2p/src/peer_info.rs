use crate::PeerRemote;
use std::net::SocketAddr;
use std::sync::Arc;

use bitcoin::p2p::message_network::VersionMessage;
use bitcoin_rs_consensus::primitives::{NetworkLabel, PeerEndpoint};

use crate::counters::PeerCounters;
use crate::endpoint::TransportRemote;

/// INVARIANT: a connection's role never changes after assignment; a
///   same-address replacement is a new connection and gets a fresh role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerRole {
    FullRelay,
    BlockRelayOnly,
}

impl PeerRole {
    /// INVARIANT: block and header relay is never restricted by role.
    #[must_use]
    pub const fn relays_transactions(self) -> bool {
        matches!(self, Self::FullRelay)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddConnectionKind {
    OutboundFullRelay,
    BlockRelayOnly,
    AddrFetch,
    Feeler,
}

impl AddConnectionKind {
    #[must_use]
    pub const fn role(self) -> PeerRole {
        match self {
            Self::OutboundFullRelay | Self::AddrFetch => PeerRole::FullRelay,
            Self::BlockRelayOnly | Self::Feeler => PeerRole::BlockRelayOnly,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OutboundFullRelay => "outbound-full-relay",
            Self::BlockRelayOnly => "block-relay-only",
            Self::AddrFetch => "addr-fetch",
            Self::Feeler => "feeler",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub endpoint: Option<PeerEndpoint>,
    pub network: NetworkLabel,
    pub addr: PeerRemote,
    pub version: u32,
    pub wtxid_relay: bool,
    pub relay_transactions: bool,
    /// Whether this connection announced BIP152 compact-block relay (sent a `sendcmpct`
    /// with a known version).
    ///
    /// Published `false` at handshake and raised by the listener when the peer's
    /// post-verack announcement arrives; compact-fetch eligibility reads this, never a
    /// stale guess.
    pub compact_block_relay: bool,
    pub send_headers: bool,
    pub services: u64,
    pub user_agent: String,
    pub start_height: i32,
    pub best_known_height: i32,
    pub conn_time: u64,
    pub inbound: bool,
    pub addr_bind: TransportRemote,
    pub time_offset: i64,
    pub counters: Arc<PeerCounters>,
    pub transport: crate::TransportProtocol,
}

struct VersionMetadata<'a> {
    version: &'a VersionMessage,
    conn_time: u64,
    version_received_time: u64,
    counters: Arc<PeerCounters>,
}

impl PeerInfo {
    fn from_version_parts(
        addr: PeerRemote,
        network: NetworkLabel,
        inbound: bool,
        addr_bind: TransportRemote,
        metadata: VersionMetadata<'_>,
    ) -> Self {
        let VersionMetadata {
            version,
            conn_time,
            version_received_time,
            counters,
        } = metadata;
        Self {
            endpoint: addr.endpoint(),
            addr,
            network,
            version: version.version,
            wtxid_relay: false,
            relay_transactions: version.relay,
            compact_block_relay: false,
            send_headers: false,
            services: version.services.to_u64(),
            user_agent: version.user_agent.clone(),
            start_height: version.start_height,
            best_known_height: version.start_height,
            conn_time,
            inbound,
            addr_bind,
            time_offset: version
                .timestamp
                .saturating_sub(i64::try_from(version_received_time).unwrap_or(i64::MAX)),
            counters,
            transport: crate::TransportProtocol::V1,
        }
    }

    #[must_use]
    pub fn inbound_from_version(
        addr: impl Into<PeerRemote>,
        addr_bind: std::net::SocketAddr,
        version: &VersionMessage,
        conn_time: u64,
        version_received_time: u64,
        counters: Arc<PeerCounters>,
    ) -> Self {
        let remote: PeerRemote = addr.into();
        let network = remote
            .endpoint()
            .map_or(NetworkLabel::Onion, crate::PeerEndpoint::net);
        Self::from_version_parts(
            remote,
            network,
            true,
            TransportRemote::new(addr_bind),
            VersionMetadata {
                version,
                conn_time,
                version_received_time,
                counters,
            },
        )
    }

    #[cfg(any(test, feature = "test-seam"))]
    #[must_use]
    pub fn outbound_from_version(
        addr: impl Into<PeerRemote>,
        addr_bind: std::net::SocketAddr,
        version: &VersionMessage,
        conn_time: u64,
        version_received_time: u64,
        counters: Arc<PeerCounters>,
    ) -> Self {
        let remote: PeerRemote = addr.into();
        Self::outbound_from_version_endpoint(
            remote
                .endpoint()
                .unwrap_or_else(|| panic!("expected identified peer")),
            addr_bind,
            version,
            conn_time,
            version_received_time,
            counters,
        )
    }

    #[must_use]
    pub fn outbound_from_version_endpoint(
        endpoint: PeerEndpoint,
        addr_bind: SocketAddr,
        version: &VersionMessage,
        conn_time: u64,
        version_received_time: u64,
        counters: Arc<PeerCounters>,
    ) -> Self {
        Self::from_version_parts(
            PeerRemote::Endpoint(endpoint),
            endpoint.net(),
            false,
            TransportRemote::new(addr_bind),
            VersionMetadata {
                version,
                conn_time,
                version_received_time,
                counters,
            },
        )
    }

    #[must_use]
    pub fn services_names(&self) -> Vec<&'static str> {
        service_flag_names(self.services)
    }
}

#[must_use]
pub fn service_flag_names(flags: u64) -> Vec<&'static str> {
    [
        (0, "NETWORK"),
        (1, "GETUTXO"),
        (2, "BLOOM"),
        (3, "WITNESS"),
        (6, "COMPACT_FILTERS"),
        (10, "NETWORK_LIMITED"),
        (11, "P2P_V2"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (flags & (1_u64 << bit) != 0).then_some(name))
    .collect()
}
#[cfg(test)]
mod tests {
    use super::*;

    use crate::PeerRemote;
    use std::net::{IpAddr, Ipv4Addr};

    use bitcoin::p2p::ServiceFlags;
    use bitcoin::p2p::address::Address;
    use bitcoin::p2p::message_network::VersionMessage;

    fn fake_version() -> VersionMessage {
        VersionMessage {
            version: 70_016,
            services: ServiceFlags::NETWORK,
            timestamp: 0,
            receiver: Address::new(
                &std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 8333),
                ServiceFlags::NONE,
            ),
            sender: Address::new(
                &std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)), 8333),
                ServiceFlags::NETWORK,
            ),
            nonce: 0,
            user_agent: "/test:0.1/".to_owned(),
            start_height: 7,
            relay: true,
        }
    }

    fn peer_info_with_services(services: u64) -> PeerInfo {
        let addr = PeerRemote::Endpoint(crate::PeerEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            8333,
        ));
        PeerInfo {
            services,
            ..PeerInfo::outbound_from_version(
                addr,
                addr.endpoint()
                    .and_then(crate::PeerEndpoint::socket_addr)
                    .unwrap_or_else(|| panic!("expected IP fixture")),
                &fake_version(),
                0,
                0,
                counters(),
            )
        }
    }

    fn version_with_services(services: ServiceFlags) -> VersionMessage {
        VersionMessage {
            services,
            ..fake_version()
        }
    }

    fn counters() -> Arc<PeerCounters> {
        Arc::new(PeerCounters::default())
    }

    #[test]
    fn time_offset_is_the_peers_clock_against_ours() {
        let addr = PeerRemote::Endpoint(crate::PeerEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            8333,
        ));
        let mut version = fake_version();
        version.timestamp = 1_700_000_120;
        let info = PeerInfo::inbound_from_version(
            addr,
            addr.endpoint()
                .and_then(crate::PeerEndpoint::socket_addr)
                .unwrap_or_else(|| panic!("expected IP fixture")),
            &version,
            1_700_000_000,
            1_700_000_000,
            counters(),
        );
        assert_eq!(info.time_offset, 120);

        version.timestamp = 1_699_999_940;
        let behind = PeerInfo::inbound_from_version(
            addr,
            addr.endpoint()
                .and_then(crate::PeerEndpoint::socket_addr)
                .unwrap_or_else(|| panic!("expected IP fixture")),
            &version,
            1_700_000_000,
            1_700_000_000,
            counters(),
        );
        assert_eq!(behind.time_offset, -60);
    }

    #[test]
    fn peer_table_projection_keeps_remote_and_bind_apart() {
        use crate::peer_table::PeerTable;

        let peer = PeerRemote::Endpoint(crate::PeerEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            8333,
        ));
        let bind = PeerRemote::Endpoint(crate::PeerEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            51_234,
        ));
        let table = PeerTable::new();
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new(tx);
        let bind_socket = bind
            .endpoint()
            .and_then(crate::PeerEndpoint::socket_addr)
            .unwrap_or_else(|| panic!("expected IP fixture"));
        assert!(!table.register(peer, lease.clone()));
        assert!(
            table.publish_info(
                peer,
                &lease,
                PeerInfo::inbound_from_version(
                    peer,
                    bind_socket,
                    &fake_version(),
                    0,
                    0,
                    counters()
                )
            ),
            "the live connection publishes"
        );

        let infos = table.infos();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].endpoint, peer.endpoint());
        assert_eq!(infos[0].addr_bind, crate::TransportRemote::new(bind_socket));
        assert_ne!(
            infos[0].endpoint,
            Some(crate::PeerEndpoint::Ip(infos[0].addr_bind.socket_addr()))
        );
    }

    #[test]
    fn constructors_preserve_direction_and_handshake_metadata() {
        let addr = PeerRemote::Endpoint(crate::PeerEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            8333,
        ));
        let version = fake_version();
        let counters = counters();
        let inbound = PeerInfo::inbound_from_version(
            addr,
            addr.endpoint()
                .and_then(crate::PeerEndpoint::socket_addr)
                .unwrap_or_else(|| panic!("expected IP fixture")),
            &version,
            100,
            50,
            Arc::clone(&counters),
        );
        let outbound = PeerInfo::outbound_from_version(
            addr,
            addr.endpoint()
                .and_then(crate::PeerEndpoint::socket_addr)
                .unwrap_or_else(|| panic!("expected IP fixture")),
            &version,
            100,
            50,
            counters,
        );
        assert!(inbound.inbound);
        assert!(!outbound.inbound);
        assert_eq!(outbound.start_height, 7);
        assert_eq!(outbound.best_known_height, 7);
        assert_eq!(outbound.conn_time, 100);
        assert_eq!(outbound.time_offset, -50);
        assert!(!outbound.wtxid_relay);
        assert!(!outbound.compact_block_relay);
    }

    #[test]
    fn services_names_decodes_inbound_peer_with_network_witness() {
        let version = version_with_services(ServiceFlags::NETWORK | ServiceFlags::WITNESS);
        let addr = PeerRemote::Endpoint(crate::PeerEndpoint::new(
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            8333,
        ));
        let info = PeerInfo::inbound_from_version(
            addr,
            addr.endpoint()
                .and_then(crate::PeerEndpoint::socket_addr)
                .unwrap_or_else(|| panic!("expected IP fixture")),
            &version,
            0,
            0,
            counters(),
        );
        assert_eq!(info.services_names(), vec!["NETWORK", "WITNESS"]);
    }

    #[test]
    fn services_names_match_bitcoin_core_service_flag_names() {
        let all_known = (1_u64 << 0)
            | (1_u64 << 1)
            | (1_u64 << 2)
            | (1_u64 << 3)
            | (1_u64 << 6)
            | (1_u64 << 10)
            | (1_u64 << 11);

        assert_eq!(
            peer_info_with_services(all_known).services_names(),
            vec![
                "NETWORK",
                "GETUTXO",
                "BLOOM",
                "WITNESS",
                "COMPACT_FILTERS",
                "NETWORK_LIMITED",
                "P2P_V2",
            ]
        );

        assert_eq!(
            peer_info_with_services(0).services_names(),
            Vec::<&'static str>::new()
        );

        assert_eq!(
            peer_info_with_services(1_u64 << 63).services_names(),
            Vec::<&'static str>::new()
        );
    }

    #[test]
    fn anonymous_tor_inbound_preserves_identity_and_onion_network() {
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new_inbound(tx);
        let remote = PeerRemote::AnonymousTor(lease.connection_id());
        let bind = std::net::SocketAddr::from(([127, 0, 0, 1], 8333));
        let version = fake_version();
        let info = PeerInfo::inbound_from_version(remote, bind, &version, 0, 0, counters());
        assert!(info.inbound, "anonymous handshake stays inbound");
        assert_eq!(info.endpoint, None, "no destination is fabricated");
        assert_eq!(info.addr, remote, "AnonymousTor identity is preserved");
        assert_eq!(
            info.network,
            NetworkLabel::Onion,
            "anonymous inbound records Onion"
        );
        assert_eq!(info.version, version.version);
        assert_eq!(info.relay_transactions, version.relay);
        assert_eq!(info.services, version.services.to_u64());
        assert_eq!(info.user_agent, version.user_agent);
        assert_eq!(info.start_height, version.start_height);
        assert_eq!(info.best_known_height, version.start_height);
        assert_eq!(info.conn_time, 0);
        assert_eq!(info.time_offset, 0);
        assert!(!info.wtxid_relay);
        assert!(!info.compact_block_relay);
        assert!(!info.send_headers);
        assert_eq!(info.transport, crate::TransportProtocol::V1);
    }
}
