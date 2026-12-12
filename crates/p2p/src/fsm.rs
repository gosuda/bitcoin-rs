use crate::feature::{FEATURE_VERSION, FeatureAnnouncement, MAX_REMOTE_FEATURES};
use crate::packages::SendPackages;
use crate::peer::{Peer, PeerState};
use crate::wire::{MIN_PEER_PROTO_VERSION, Message, PeerError};

pub(crate) fn step<S>(peer: &mut Peer<S>, message: &Message) -> Result<(), PeerError> {
    match message {
        Message::Version(version) => receive_version(peer, version.clone()),
        Message::Verack => receive_verack(peer),
        Message::Feature(announcement) => receive_feature(peer, announcement),
        Message::SendPackages(send_packages) => receive_send_packages(peer, *send_packages),
        Message::SendHeaders => {
            ensure_version_received(peer)?;
            ensure_negotiating_or_ready(peer)?;
            peer.capabilities.send_headers = true;
            Ok(())
        }
        Message::SendAddrV2 => {
            ensure_version_received(peer)?;
            ensure_negotiating_or_ready(peer)?;
            peer.capabilities.addr_v2 = true;
            Ok(())
        }
        Message::WtxidRelay => {
            ensure_version_received(peer)?;
            if peer.state == PeerState::Ready {
                return Ok(());
            }
            ensure_negotiating_or_ready(peer)?;
            peer.wtxid_relay.mark_peer_supported();
            Ok(())
        }
        Message::SendCmpct(send_cmpct) => {
            ensure_version_received(peer)?;
            ensure_negotiating_or_ready(peer)?;
            peer.compact_blocks.record_remote_preference(send_cmpct);
            Ok(())
        }
        Message::Addr(_)
        | Message::Inv(_)
        | Message::GetData(_)
        | Message::NotFound(_)
        | Message::GetBlocks(_)
        | Message::GetHeaders(_)
        | Message::MemPool
        | Message::Tx(_)
        | Message::Block(_)
        | Message::BlockBytes(_)
        | Message::Headers(_)
        | Message::GetAddr
        | Message::FeeFilter(_)
        | Message::Ping(_)
        | Message::Pong(_)
        | Message::MerkleBlock(_)
        | Message::FilterLoad(_)
        | Message::FilterAdd(_)
        | Message::FilterClear
        | Message::GetCFilters(_)
        | Message::CFilter(_)
        | Message::GetCFHeaders(_)
        | Message::CFHeaders(_)
        | Message::GetCFCheckpt(_)
        | Message::CFCheckpt(_)
        | Message::CmpctBlock(_)
        | Message::GetBlockTxn(_)
        | Message::BlockTxn(_)
        | Message::Alert(_)
        | Message::Reject(_)
        | Message::AddrV2(_)
        | Message::AncPkgInfo(_)
        | Message::GetPkgTxns(_)
        | Message::PkgTxns(_)
        | Message::PkgTxnsPayload(_)
        | Message::StaleTip(_)
        | Message::Set324Alias(_)
        | Message::Unknown { .. } => require_ready(peer.state),
    }
}

pub(crate) const fn require_ready(state: PeerState) -> Result<(), PeerError> {
    if matches!(state, PeerState::Ready) {
        Ok(())
    } else {
        Err(PeerError::Misbehavior(
            "message received before handshake completed",
        ))
    }
}

fn receive_version<S>(
    peer: &mut Peer<S>,
    version: bitcoin::p2p::message_network::VersionMessage,
) -> Result<(), PeerError> {
    if peer.remote_version.is_some() {
        return Err(PeerError::Misbehavior("duplicate version message"));
    }
    if version.version < MIN_PEER_PROTO_VERSION || i32::try_from(version.version).is_err() {
        return Err(PeerError::ObsoleteVersion(version.version));
    }
    if peer
        .inbound_handshake_nonces
        .as_ref()
        .is_some_and(|nonces| nonces.is_in_flight(version.nonce))
    {
        return Err(PeerError::SelfConnection);
    }
    if let Some(local_nonce) = peer.local_nonce {
        if version.nonce == local_nonce && local_nonce != 0 {
            return Err(PeerError::SelfConnection);
        }
    }
    match peer.state {
        PeerState::Disconnected | PeerState::VersionExchange | PeerState::Verack => {
            peer.remote_version = Some(version);
            if peer.received_verack {
                peer.state = PeerState::Ready;
            } else {
                peer.state = PeerState::Verack;
            }
            Ok(())
        }
        PeerState::Ready | PeerState::Disconnecting => {
            Err(PeerError::Misbehavior("duplicate version message"))
        }
    }
}

fn receive_feature<S>(
    peer: &mut Peer<S>,
    announcement: &FeatureAnnouncement,
) -> Result<(), PeerError> {
    if ensure_version_to_verack_window(peer)? < FEATURE_VERSION {
        return Err(PeerError::Misbehavior(
            "feature received from a peer below the feature protocol version",
        ));
    }
    if announcement.id.as_bytes() == crate::feature::BIP333_ID && !peer.bip333_offer {
        return Ok(());
    }
    if announcement.is_supported() {
        if !peer.remote_features.contains_key(&announcement.id)
            && peer.remote_features.len() >= MAX_REMOTE_FEATURES
        {
            return Err(PeerError::Misbehavior("too many remote features"));
        }
        peer.remote_features
            .entry(announcement.id.clone())
            .or_insert_with(|| announcement.data.clone());
    }
    Ok(())
}

fn receive_send_packages<S>(
    peer: &mut Peer<S>,
    send_packages: SendPackages,
) -> Result<(), PeerError> {
    ensure_version_to_verack_window(peer)?;
    peer.package_relay.record_remote(send_packages.versions);
    Ok(())
}

fn ensure_version_to_verack_window<S>(peer: &Peer<S>) -> Result<u32, PeerError> {
    let Some(remote_version) = peer.remote_version.as_ref() else {
        return Err(PeerError::Misbehavior(
            "negotiation message received before version",
        ));
    };
    if peer.received_verack || !matches!(peer.state, PeerState::VersionExchange | PeerState::Verack)
    {
        return Err(PeerError::Misbehavior(
            "negotiation message received outside the version-to-verack window",
        ));
    }
    Ok(remote_version.version)
}

const fn receive_verack<S>(peer: &mut Peer<S>) -> Result<(), PeerError> {
    if peer.remote_version.is_none() {
        return Err(PeerError::Misbehavior("verack received before version"));
    }
    if peer.received_verack {
        return Err(PeerError::Misbehavior("duplicate verack message"));
    }
    peer.received_verack = true;
    peer.refresh_ready_state();
    Ok(())
}

const fn ensure_version_received<S>(peer: &Peer<S>) -> Result<(), PeerError> {
    if peer.remote_version.is_none() && !matches!(peer.state, PeerState::Ready) {
        Err(PeerError::Misbehavior(
            "negotiation message received before version",
        ))
    } else {
        Ok(())
    }
}

const fn ensure_negotiating_or_ready<S>(peer: &Peer<S>) -> Result<(), PeerError> {
    match peer.state {
        PeerState::VersionExchange | PeerState::Verack | PeerState::Ready => Ok(()),
        PeerState::Disconnected | PeerState::Disconnecting => Err(PeerError::Misbehavior(
            "feature negotiation outside handshake",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use bitcoin::p2p::Magic;
    use bitcoin::p2p::ServiceFlags;
    use bitcoin::p2p::address::Address;
    use bitcoin::p2p::message_compact_blocks::SendCmpct;
    use bitcoin::p2p::message_network::VersionMessage;

    use super::*;
    use crate::feature::FeatureId;
    use crate::packages::{PKG_RELAY_ANC, PKG_RELAY_PKGTXNS};

    fn fresh_peer() -> Peer<Cursor<Vec<u8>>> {
        Peer::new(Cursor::new(Vec::new()), Magic::BITCOIN)
    }

    fn peer_awaiting_verack(version: u32) -> Result<Peer<Cursor<Vec<u8>>>, PeerError> {
        let mut peer = fresh_peer();
        step(
            &mut peer,
            &Message::Version(VersionMessage {
                version,
                ..version_message()
            }),
        )?;
        Ok(peer)
    }

    fn feature_message(id: &[u8], data: &[u8]) -> Message {
        Message::Feature(FeatureAnnouncement::new(
            FeatureId::from_raw_unchecked(id.to_vec()),
            data.to_vec(),
        ))
    }

    fn version_message() -> VersionMessage {
        let socket = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        let address = Address::new(&socket, ServiceFlags::NETWORK);
        VersionMessage {
            version: 70_016,
            services: ServiceFlags::NETWORK,
            timestamp: 0,
            receiver: address.clone(),
            sender: address,
            nonce: 1,
            user_agent: "/test:0.1/".to_owned(),
            start_height: 0,
            relay: true,
        }
    }

    const fn sendcmpct_message(send_compact: bool, version: u64) -> Message {
        Message::SendCmpct(SendCmpct {
            send_compact,
            version,
        })
    }

    #[test]
    fn valid_handshake_reaches_a_usable_peer() -> Result<(), PeerError> {
        let mut peer = fresh_peer();

        assert!(step(&mut peer, &Message::Ping(1)).is_err());

        step(&mut peer, &Message::Version(version_message()))?;
        assert!(step(&mut peer, &Message::Ping(1)).is_err());

        step(&mut peer, &Message::Verack)?;

        step(&mut peer, &Message::Ping(1))?;
        Ok(())
    }

    #[test]
    fn duplicate_version_after_handshake_is_rejected() -> Result<(), PeerError> {
        let mut peer = fresh_peer();
        step(&mut peer, &Message::Version(version_message()))?;
        step(&mut peer, &Message::Verack)?;

        assert!(step(&mut peer, &Message::Version(version_message())).is_err());
        Ok(())
    }

    #[test]
    fn verack_before_version_is_rejected() {
        let mut peer = fresh_peer();
        assert!(step(&mut peer, &Message::Verack).is_err());
    }

    #[test]
    fn feature_negotiation_is_rejected_before_handshake() {
        let mut peer = fresh_peer();
        assert!(step(&mut peer, &sendcmpct_message(true, 2)).is_err());
    }

    #[test]
    fn feature_before_version_is_rejected() {
        let mut peer = fresh_peer();
        assert!(matches!(
            step(&mut peer, &feature_message(b"BIP332", &[1])),
            Err(PeerError::Misbehavior(_))
        ));
        assert!(peer.remote_features.is_empty());
    }

    #[test]
    fn feature_from_a_peer_below_the_feature_version_is_rejected() -> Result<(), PeerError> {
        let mut peer = peer_awaiting_verack(FEATURE_VERSION - 1)?;
        assert!(matches!(
            step(&mut peer, &feature_message(b"BIP332", &[1])),
            Err(PeerError::Misbehavior(_))
        ));
        assert_eq!(peer.remote_feature(b"BIP332"), None);
        Ok(())
    }

    #[test]
    fn feature_after_verack_is_rejected() -> Result<(), PeerError> {
        let mut peer = peer_awaiting_verack(FEATURE_VERSION)?;
        step(&mut peer, &Message::Verack)?;
        assert_eq!(peer.state, PeerState::Ready);
        assert!(matches!(
            step(&mut peer, &feature_message(b"BIP332", &[1])),
            Err(PeerError::Misbehavior(_))
        ));
        assert_eq!(peer.remote_feature(b"BIP332"), None);
        Ok(())
    }

    #[test]
    fn feature_is_accepted_while_the_inbound_handshake_holds_version_exchange()
    -> Result<(), PeerError> {
        let mut peer = peer_awaiting_verack(FEATURE_VERSION)?;
        peer.state = PeerState::VersionExchange;
        step(&mut peer, &feature_message(b"BIP332", &[0]))?;
        assert_eq!(peer.remote_feature(b"BIP332"), Some([0].as_slice()));

        step(&mut peer, &Message::Verack)?;
        assert!(matches!(
            step(&mut peer, &feature_message(b"BIP332", &[1])),
            Err(PeerError::Misbehavior(_))
        ));
        assert_eq!(peer.remote_feature(b"BIP332"), Some([0].as_slice()));
        Ok(())
    }

    #[test]
    fn feature_between_version_and_verack_is_retained_and_handshake_completes()
    -> Result<(), PeerError> {
        let mut peer = peer_awaiting_verack(FEATURE_VERSION)?;
        step(&mut peer, &feature_message(b"BIP332", &[1]))?;
        assert_eq!(peer.state, PeerState::Verack);

        step(&mut peer, &Message::Verack)?;
        assert_eq!(peer.state, PeerState::Ready);
        assert_eq!(peer.remote_feature(b"BIP332"), Some([1].as_slice()));
        Ok(())
    }

    #[test]
    fn unknown_well_formed_features_are_ignored_without_retention() -> Result<(), PeerError> {
        let mut peer = peer_awaiting_verack(FEATURE_VERSION)?;
        let unknown_ids: [&[u8]; 5] = [
            b"BIP999",
            b"bip332",
            &[0x00, 0x01, 0x02, 0x03],
            &[0xff; 80],
            b"    ",
        ];
        for id in unknown_ids {
            step(&mut peer, &feature_message(id, &[1]))?;
        }
        for index in 0_u32..1_000 {
            let id = format!("unknown-feature-{index}");
            step(&mut peer, &feature_message(id.as_bytes(), &[0; 64]))?;
        }

        assert!(peer.remote_features.is_empty());
        assert_eq!(peer.state, PeerState::Verack);
        Ok(())
    }

    #[test]
    fn first_valid_bip332_wins_and_invalid_payloads_are_ignored() -> Result<(), PeerError> {
        let mut peer = peer_awaiting_verack(FEATURE_VERSION)?;
        let invalid_payloads: [&[u8]; 5] = [&[], &[2], &[0xff], &[0, 1], &[0; 512]];
        for invalid in invalid_payloads {
            step(&mut peer, &feature_message(b"BIP332", invalid))?;
        }
        assert_eq!(
            peer.remote_feature(b"BIP332"),
            None,
            "invalid payloads never reserve the identifier"
        );

        step(&mut peer, &feature_message(b"BIP332", &[1]))?;
        step(&mut peer, &feature_message(b"BIP332", &[0]))?;
        step(&mut peer, &feature_message(b"BIP332", &[]))?;
        assert_eq!(peer.remote_feature(b"BIP332"), Some([1].as_slice()));
        assert_eq!(peer.remote_features.len(), 1);
        Ok(())
    }

    #[test]
    fn remote_features_capped_at_32_distinct_entries() -> Result<(), PeerError> {
        fn fill(peer: &mut Peer<Cursor<Vec<u8>>>, count: u8) {
            for index in 0..count {
                peer.remote_features.insert(
                    FeatureId::from_raw_unchecked(
                        format!("retained-feature-{index:02}").into_bytes(),
                    ),
                    vec![index],
                );
            }
        }

        let mut peer = peer_awaiting_verack(FEATURE_VERSION)?;
        fill(&mut peer, 31);
        step(&mut peer, &feature_message(b"BIP332", &[1]))?;
        assert_eq!(peer.remote_features.len(), 32);
        step(&mut peer, &feature_message(b"BIP332", &[0]))?;
        assert_eq!(peer.remote_features.len(), 32);

        let mut peer = peer_awaiting_verack(FEATURE_VERSION)?;
        fill(&mut peer, 32);
        assert!(matches!(
            step(&mut peer, &feature_message(b"BIP332", &[1])),
            Err(PeerError::Misbehavior(_))
        ));
        assert_eq!(peer.remote_features.len(), 32);
        Ok(())
    }

    const BOTH: u64 = PKG_RELAY_PKGTXNS | PKG_RELAY_ANC;

    fn send_packages(versions: u64) -> Message {
        Message::SendPackages(SendPackages { versions })
    }

    fn completed_handshake(
        ours: u64,
        relay: bool,
        negotiation: &[Message],
    ) -> Result<Peer<Cursor<Vec<u8>>>, PeerError> {
        let mut peer = fresh_peer();
        peer.offer_package_relay(ours);
        step(
            &mut peer,
            &Message::Version(VersionMessage {
                relay,
                ..version_message()
            }),
        )?;
        if let Some(versions) = peer.package_relay.unsent_offer() {
            peer.package_relay.record_advertised(versions);
        }
        for message in negotiation {
            step(&mut peer, message)?;
        }
        step(&mut peer, &Message::Verack)?;
        assert_eq!(peer.state, PeerState::Ready);
        Ok(peer)
    }

    fn package_negotiation(versions: u64) -> [Message; 2] {
        [Message::WtxidRelay, send_packages(versions)]
    }

    #[test]
    fn package_relay_is_the_intersection_of_known_bits_both_sides_sent() -> Result<(), PeerError> {
        for (ours, theirs, expected) in [
            (BOTH, BOTH, BOTH),
            (PKG_RELAY_PKGTXNS, BOTH, PKG_RELAY_PKGTXNS),
            (BOTH, PKG_RELAY_ANC, PKG_RELAY_ANC),
            (PKG_RELAY_ANC, PKG_RELAY_PKGTXNS, 0),
            (BOTH, 0, 0),
            (BOTH, 1 << 40, 0),
            (BOTH, (1 << 40) | PKG_RELAY_ANC, PKG_RELAY_ANC),
            (BOTH, u64::MAX, BOTH),
            (0, BOTH, 0),
            (1 << 40, BOTH, 0),
        ] {
            let peer = completed_handshake(ours, true, &package_negotiation(theirs))?;
            assert_eq!(
                peer.package_relay_versions(),
                expected,
                "ours {ours:#x}, theirs {theirs:#x}"
            );
        }
        Ok(())
    }

    #[test]
    fn package_relay_needs_every_handshake_precondition() -> Result<(), PeerError> {
        assert_eq!(
            completed_handshake(BOTH, true, &[Message::WtxidRelay])?.package_relay_versions(),
            0,
            "the peer never sent sendpackages"
        );
        assert_eq!(
            completed_handshake(BOTH, true, &[send_packages(BOTH)])?.package_relay_versions(),
            0,
            "the peer never sent wtxidrelay"
        );
        assert_eq!(
            completed_handshake(BOTH, false, &package_negotiation(BOTH))?.package_relay_versions(),
            0,
            "the peer's version cleared fRelay"
        );
        assert_eq!(
            completed_handshake(BOTH, true, &package_negotiation(BOTH))?.package_relay_versions(),
            BOTH
        );
        Ok(())
    }

    #[test]
    fn package_relay_is_off_until_both_veracks_completed_the_handshake() -> Result<(), PeerError> {
        let mut peer = peer_awaiting_verack(FEATURE_VERSION)?;
        peer.offer_package_relay(BOTH);
        peer.package_relay.record_advertised(BOTH);
        step(&mut peer, &Message::WtxidRelay)?;
        step(&mut peer, &send_packages(BOTH))?;
        assert_eq!(peer.package_relay_versions(), 0);

        step(&mut peer, &Message::Verack)?;
        assert_eq!(peer.package_relay_versions(), BOTH);
        Ok(())
    }

    #[test]
    fn package_relay_offer_keeps_only_known_bits_and_is_sent_once() {
        let mut peer = fresh_peer();
        assert_eq!(peer.package_relay.unsent_offer(), None, "off by default");

        peer.offer_package_relay(u64::MAX);
        assert_eq!(peer.package_relay.unsent_offer(), Some(BOTH));

        peer.package_relay.record_advertised(BOTH);
        assert_eq!(peer.package_relay.unsent_offer(), None);

        peer.offer_package_relay(1 << 40);
        assert_eq!(peer.package_relay.unsent_offer(), None);
    }

    #[test]
    fn sendpackages_before_version_is_rejected() {
        let mut peer = fresh_peer();
        assert!(matches!(
            step(&mut peer, &send_packages(BOTH)),
            Err(PeerError::Misbehavior(_))
        ));
        assert_eq!(
            peer.package_relay,
            crate::peer::PackageRelayNegotiation::default()
        );
    }

    #[test]
    fn sendpackages_after_verack_is_rejected_and_changes_nothing() -> Result<(), PeerError> {
        let mut peer = completed_handshake(BOTH, true, &package_negotiation(PKG_RELAY_ANC))?;
        assert!(matches!(
            step(&mut peer, &send_packages(BOTH)),
            Err(PeerError::Misbehavior(_))
        ));
        assert_eq!(peer.package_relay_versions(), PKG_RELAY_ANC);
        Ok(())
    }

    #[test]
    fn first_sendpackages_wins_even_when_it_offers_nothing() -> Result<(), PeerError> {
        let mut peer = peer_awaiting_verack(FEATURE_VERSION)?;
        peer.offer_package_relay(BOTH);
        peer.package_relay.record_advertised(BOTH);
        step(&mut peer, &Message::WtxidRelay)?;
        step(&mut peer, &send_packages(1 << 40))?;
        step(&mut peer, &send_packages(BOTH))?;
        step(&mut peer, &Message::Verack)?;

        assert_eq!(peer.package_relay_versions(), 0);
        Ok(())
    }

    #[test]
    fn sendpackages_is_not_a_bip434_feature() -> Result<(), PeerError> {
        let mut peer = peer_awaiting_verack(FEATURE_VERSION)?;
        step(&mut peer, &send_packages(BOTH))?;
        assert!(peer.remote_features.is_empty());

        let before = peer.package_relay;
        step(&mut peer, &feature_message(b"BIP331", &[3]))?;
        assert!(peer.remote_features.is_empty());
        assert_eq!(peer.package_relay, before);
        Ok(())
    }

    #[test]
    fn feature_negotiation_is_accepted_during_and_after_handshake() -> Result<(), PeerError> {
        let mut peer = fresh_peer();
        step(&mut peer, &Message::Version(version_message()))?;
        step(&mut peer, &sendcmpct_message(true, 2))?;

        step(&mut peer, &Message::Verack)?;
        step(&mut peer, &sendcmpct_message(false, 1))?;
        assert_eq!(
            peer.compact_blocks.remote_preference(),
            Some(SendCmpct {
                send_compact: true,
                version: 2,
            })
        );
        Ok(())
    }

    #[test]
    fn duplicate_verack_is_rejected() -> Result<(), PeerError> {
        let mut peer = fresh_peer();
        step(&mut peer, &Message::Version(version_message()))?;
        step(&mut peer, &Message::Verack)?;
        assert_eq!(peer.state, PeerState::Ready);
        assert!(matches!(
            step(&mut peer, &Message::Verack),
            Err(PeerError::Misbehavior("duplicate verack message"))
        ));
        Ok(())
    }

    #[test]
    fn negotiation_messages_before_version_are_rejected() {
        let mut peer = fresh_peer();
        peer.state = PeerState::VersionExchange;

        assert!(matches!(
            step(&mut peer, &Message::SendHeaders),
            Err(PeerError::Misbehavior(
                "negotiation message received before version"
            ))
        ));
        assert!(matches!(
            step(&mut peer, &Message::SendAddrV2),
            Err(PeerError::Misbehavior(
                "negotiation message received before version"
            ))
        ));
        assert!(matches!(
            step(&mut peer, &Message::WtxidRelay),
            Err(PeerError::Misbehavior(
                "negotiation message received before version"
            ))
        ));
        assert!(matches!(
            step(&mut peer, &sendcmpct_message(true, 2)),
            Err(PeerError::Misbehavior(
                "negotiation message received before version"
            ))
        ));
    }

    #[test]
    fn negative_feefilter_is_ignored() -> Result<(), PeerError> {
        let mut peer = fresh_peer();
        step(&mut peer, &Message::Version(version_message()))?;
        step(&mut peer, &Message::Verack)?;
        assert_eq!(peer.state, PeerState::Ready);

        step(&mut peer, &Message::FeeFilter(-1))?;
        assert_eq!(peer.state, PeerState::Ready);
        step(&mut peer, &Message::FeeFilter(i64::MIN))?;
        assert_eq!(peer.state, PeerState::Ready);
        step(&mut peer, &Message::FeeFilter(0))?;
        step(&mut peer, &Message::FeeFilter(1_000))?;
        assert_eq!(peer.state, PeerState::Ready);
        Ok(())
    }

    #[test]
    fn messages_before_handshake_completion_are_rejected() -> Result<(), PeerError> {
        let mut peer = fresh_peer();
        peer.state = PeerState::VersionExchange;

        assert!(matches!(
            step(&mut peer, &Message::Ping(1)),
            Err(PeerError::Misbehavior(
                "message received before handshake completed"
            ))
        ));
        assert!(matches!(
            step(&mut peer, &Message::Headers(Vec::new())),
            Err(PeerError::Misbehavior(
                "message received before handshake completed"
            ))
        ));
        assert!(matches!(
            step(&mut peer, &Message::FeeFilter(1_000)),
            Err(PeerError::Misbehavior(
                "message received before handshake completed"
            ))
        ));

        step(&mut peer, &Message::Version(version_message()))?;
        assert!(matches!(
            step(&mut peer, &Message::Ping(1)),
            Err(PeerError::Misbehavior(
                "message received before handshake completed"
            ))
        ));
        assert!(matches!(
            step(&mut peer, &Message::FeeFilter(1_000)),
            Err(PeerError::Misbehavior(
                "message received before handshake completed"
            ))
        ));
        Ok(())
    }

    #[test]
    fn inbound_version_matching_an_in_flight_outbound_nonce_is_a_self_connection()
    -> Result<(), PeerError> {
        let nonces = std::sync::Arc::new(crate::peer_table::OutboundHandshakeNonces::default());
        let dialed_nonce = 0x0123_4567_89ab_cdef;
        let guard = nonces.begin(dialed_nonce);
        let mut peer = fresh_peer();
        peer.check_inbound_nonce_against(std::sync::Arc::clone(&nonces));
        let version = Message::Version(VersionMessage {
            nonce: dialed_nonce,
            ..version_message()
        });

        assert!(matches!(
            step(&mut peer, &version),
            Err(PeerError::SelfConnection)
        ));
        assert!(peer.remote_version.is_none());

        drop(guard);
        step(&mut peer, &version)?;
        assert!(peer.remote_version.is_some());
        Ok(())
    }

    // P2P-01
    #[test]
    fn versions_below_the_minimum_peer_protocol_are_refused_without_state() -> Result<(), PeerError>
    {
        let mut peer = fresh_peer();

        for refused_version in [31_799, 0, 2_147_483_648, u32::MAX] {
            let refused = step(
                &mut peer,
                &Message::Version(VersionMessage {
                    version: refused_version,
                    ..version_message()
                }),
            );
            assert!(
                matches!(refused, Err(PeerError::ObsoleteVersion(version)) if version == refused_version)
            );
            assert!(peer.remote_version.is_none());
            assert!(!PeerError::ObsoleteVersion(refused_version).is_misbehavior());
        }

        for accepted_version in [31_800, 2_147_483_647] {
            let mut peer = fresh_peer();
            step(
                &mut peer,
                &Message::Version(VersionMessage {
                    version: accepted_version,
                    ..version_message()
                }),
            )?;
            assert!(peer.remote_version.is_some());
        }
        Ok(())
    }
}
