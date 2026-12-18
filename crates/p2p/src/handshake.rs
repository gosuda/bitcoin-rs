use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use bitcoin::p2p::ServiceFlags;
use bitcoin::p2p::address::Address;
use bitcoin::p2p::message_network::VersionMessage;

use crate::connection::PeerLease;
use crate::dispatch::dispatch_inbound;
use crate::feature::{FEATURE_VERSION, FeatureAnnouncement};
use crate::peer::{COMPACT_BLOCK_VERSION, Peer, PeerState};
use crate::peer_info::PeerRole;
use crate::wire::{Message, PROTOCOL_VERSION, PeerError};
use bitcoin::p2p::message_compact_blocks::SendCmpct;

pub fn version_message(
    nonce: u64,
    start_height: i32,
    role: PeerRole,
    local_services: ServiceFlags,
    user_agent: &str,
) -> VersionMessage {
    let socket = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    let address = Address::new(&socket, local_services);
    VersionMessage {
        version: PROTOCOL_VERSION,
        services: local_services,
        timestamp: 0,
        receiver: address.clone(),
        sender: address,
        nonce,
        user_agent: user_agent.to_owned(),
        start_height,
        relay: role.relays_transactions(),
    }
}

pub const fn feature_messages() -> [Message; 3] {
    [
        Message::WtxidRelay,
        Message::SendAddrV2,
        Message::SendHeaders,
    ]
}

pub fn negotiated_features<S>(peer: &Peer<S>, remote_version: u32) -> Vec<FeatureAnnouncement> {
    announceable_to(
        remote_version,
        peer.stale_tip_offer
            .map(FeatureAnnouncement::bip332)
            .into_iter()
            .chain(peer.bip333_offer.then(FeatureAnnouncement::bip333))
            .collect(),
    )
}

fn announceable_to(
    remote_version: u32,
    local: Vec<FeatureAnnouncement>,
) -> Vec<FeatureAnnouncement> {
    if remote_version < FEATURE_VERSION {
        Vec::new()
    } else {
        local
    }
}

const fn post_verack_messages() -> [Message; 1] {
    [Message::SendCmpct(SendCmpct {
        send_compact: false,
        version: COMPACT_BLOCK_VERSION,
    })]
}

pub(crate) fn send_post_verack_messages<S: Read + Write>(
    peer: &mut Peer<S>,
) -> Result<(), PeerError> {
    peer.send_bip333_aliases()?;
    for message in post_verack_messages() {
        peer.send(&message)?;
    }
    peer.compact_blocks
        .record_local_advertised(COMPACT_BLOCK_VERSION);
    Ok(())
}

fn begin_handshake<S>(peer: &mut Peer<S>, nonce: u64, role: PeerRole) -> PeerRole {
    peer.local_nonce = Some(nonce);
    if !role.relays_transactions() {
        peer.disable_transaction_relay();
    }
    if peer.local_transaction_relay {
        role
    } else {
        PeerRole::BlockRelayOnly
    }
}

pub fn start<S>(
    peer: &mut Peer<S>,
    nonce: u64,
    start_height: i32,
    role: PeerRole,
    local_services: ServiceFlags,
    user_agent: &str,
) -> Vec<Message> {
    let advertised_role = begin_handshake(peer, nonce, role);
    peer.state = PeerState::VersionExchange;
    let mut messages = Vec::with_capacity(4);
    messages.push(Message::Version(version_message(
        nonce,
        start_height,
        advertised_role,
        local_services,
        user_agent,
    )));
    messages.extend(feature_messages());
    messages
}

pub fn run_inbound_handshake<S: Read + Write>(
    peer: &mut Peer<S>,
    our_nonce: u64,
    our_start_height: i32,
    local_services: ServiceFlags,
    user_agent: &str,
    lease: &PeerLease,
    deadline: Instant,
) -> Result<(), PeerError> {
    let advertised_role = begin_handshake(peer, our_nonce, lease.role());
    let (_, responses) = next_handshake_step(peer, lease, deadline)?;

    peer.state = PeerState::VersionExchange;
    peer.send(&Message::Version(version_message(
        our_nonce,
        our_start_height,
        advertised_role,
        local_services,
        user_agent,
    )))?;
    for response in responses {
        peer.send(&response)?;
    }

    while peer.state != PeerState::Ready {
        let (_, responses) = next_handshake_step(peer, lease, deadline)?;
        for response in responses {
            peer.send(&response)?;
        }
    }
    send_post_verack_messages(peer)?;
    Ok(())
}

pub(crate) fn next_handshake_step<S: Read>(
    peer: &mut Peer<S>,
    lease: &PeerLease,
    deadline: Instant,
) -> Result<(Message, Vec<Message>), PeerError> {
    loop {
        let (message, _) = read_handshake_message(peer, lease, deadline)?;
        match dispatch_inbound(peer, &message) {
            Err(error) if lease.ignores_protocol_error(&error) => {
                tracing::debug!(node_id = lease.node_id(), %error, "protected peer protocol violation ignored");
            }
            result => return result.map(|responses| (message, responses)),
        }
    }
}

fn read_handshake_message<S: Read>(
    peer: &mut Peer<S>,
    lease: &PeerLease,
    deadline: Instant,
) -> Result<(Message, bytes::Bytes), PeerError> {
    loop {
        if lease.is_cancelled() {
            return Err(PeerError::Protocol("peer lease revoked during handshake"));
        }
        if Instant::now() >= deadline {
            return Err(PeerError::Io(std::io::Error::from(
                std::io::ErrorKind::TimedOut,
            )));
        }
        let state = peer.state;
        match peer.read_message_admitted(
            |command, _| {
                if crate::inbound::block_memory::expands_on_decode(command) {
                    crate::fsm::require_ready(state)
                } else {
                    Ok(())
                }
            },
            |_, _| Ok(()),
        ) {
            Err(error) if lease.ignores_protocol_error(&error) => {
                tracing::debug!(node_id = lease.node_id(), %error, "protected peer malformed handshake message ignored");
                continue;
            }
            Ok(Some((message, raw))) => {
                if matches!(message, Message::Version(_)) && peer.remote_version.is_none() {
                    peer.version_received_time = Some(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map_or(0, |duration| duration.as_secs()),
                    );
                }
                return Ok((message, raw));
            }
            Ok(None) => continue,
            Err(PeerError::Io(error))
                if crate::inbound::block_memory::IngressRefusal::ReceivePressure
                    .is_cause_of(&error) =>
            {
                peer.wait_receive_release(deadline);
            }
            Err(PeerError::Io(error))
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use bitcoin::p2p::message::CommandString;
    use bitcoin::p2p::message_network::VersionMessage;
    use bitcoin::p2p::{Magic, ServiceFlags};

    use super::{
        COMPACT_BLOCK_VERSION, Message, Peer, PeerError, PeerRole, PeerState, announceable_to,
        feature_messages, negotiated_features, post_verack_messages, run_inbound_handshake, start,
        version_message,
    };
    use crate::feature::{FEATURE_VERSION, FeatureAnnouncement, FeatureId};
    use crate::packages::{PKG_RELAY_ANC, PKG_RELAY_PKGTXNS, SendPackages};
    use crate::wire::{PROTOCOL_VERSION, read_message, write_message};
    use bitcoin_rs_consensus::primitives::USER_AGENT;

    struct ScriptedStream {
        inbound: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl ScriptedStream {
        fn new(inbound: Vec<u8>) -> Self {
            Self {
                inbound: Cursor::new(inbound),
                written: Vec::new(),
            }
        }
    }

    impl io::Read for ScriptedStream {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.inbound.read(buffer)
        }
    }

    impl io::Write for ScriptedStream {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn services() -> ServiceFlags {
        ServiceFlags::NETWORK | ServiceFlags::WITNESS
    }

    #[test]
    fn a_block_before_readiness_is_refused_before_materialization() -> Result<(), PeerError> {
        let (_, result) =
            inbound_handshake_over(&[Message::BlockBytes(bytes::Bytes::from(vec![0; 80]))])?;
        assert!(
            matches!(result, Err(PeerError::Incoming(error)) if matches!(*error, PeerError::Misbehavior("message received before handshake completed")))
        );
        Ok(())
    }

    #[test]
    fn expanding_commands_before_readiness_are_refused_before_materialization()
    -> Result<(), PeerError> {
        let magic = Magic::BITCOIN;
        for command in ["tx", "cmpctblock", "blocktxn", "pkgtxns"] {
            let mut frame = Vec::new();
            write_message(
                &mut frame,
                magic,
                &Message::BlockBytes(bytes::Bytes::from(vec![0; 80])),
            )?;
            frame[4..16].fill(0);
            frame[4..4 + command.len()].copy_from_slice(command.as_bytes());
            let mut peer = Peer::new(ScriptedStream::new(frame), magic);
            let (lease_tx, _lease_rx) = crossbeam_channel::unbounded();
            let lease = crate::PeerLease::new_inbound(lease_tx);
            let outcome = run_inbound_handshake(
                &mut peer,
                1,
                0,
                services(),
                USER_AGENT,
                &lease,
                std::time::Instant::now() + std::time::Duration::from_secs(5),
            );
            assert!(
                matches!(&outcome, Err(PeerError::Incoming(error)) if matches!(**error, PeerError::Misbehavior("message received before handshake completed"))),
                "{command} must be refused by the readiness rule before its payload is decoded, not by a decode error: {outcome:?}"
            );
        }
        Ok(())
    }

    fn remote_version(version: u32) -> Message {
        Message::Version(VersionMessage {
            version,
            ..version_message(99, 0, PeerRole::FullRelay, services(), USER_AGENT)
        })
    }

    fn remote_feature(id: &[u8], data: &[u8]) -> Message {
        Message::Feature(FeatureAnnouncement::new(
            FeatureId::from_raw_unchecked(id.to_vec()),
            data.to_vec(),
        ))
    }

    fn inbound_handshake_over(
        remote: &[Message],
    ) -> Result<(Peer<ScriptedStream>, Result<(), PeerError>), PeerError> {
        inbound_handshake_offering(0, remote)
    }

    fn inbound_handshake_offering(
        offer: u64,
        remote: &[Message],
    ) -> Result<(Peer<ScriptedStream>, Result<(), PeerError>), PeerError> {
        inbound_handshake_with(|peer| peer.offer_package_relay(offer), remote)
    }

    fn inbound_handshake_with(
        configure: impl FnOnce(&mut Peer<ScriptedStream>),
        remote: &[Message],
    ) -> Result<(Peer<ScriptedStream>, Result<(), PeerError>), PeerError> {
        let magic = Magic::BITCOIN;
        let mut inbound = Vec::new();
        for message in remote {
            write_message(&mut inbound, magic, message)?;
        }
        let mut peer = Peer::new(ScriptedStream::new(inbound), magic);
        configure(&mut peer);
        let (lease_tx, _lease_rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new_inbound(lease_tx);
        let outcome = run_inbound_handshake(
            &mut peer,
            1,
            0,
            services(),
            USER_AGENT,
            &lease,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        );
        Ok((peer, outcome))
    }

    fn sent_messages(written: &[u8]) -> Result<Vec<Message>, PeerError> {
        let mut outbound = Cursor::new(written);
        let mut sent = Vec::new();
        while usize::try_from(outbound.position()).unwrap_or(usize::MAX) < written.len() {
            sent.push(read_message(&mut outbound, Magic::BITCOIN)?.0);
        }
        Ok(sent)
    }

    // P2P-01
    #[test]
    fn sendtxrcncl_is_ignored_only_in_a_valid_handshake_window() -> Result<(), PeerError> {
        let command = |name: &'static str| {
            CommandString::try_from_static(name)
                .map_err(|_| PeerError::InvalidCommand(name.to_owned()))
        };
        let sendtxrcncl = command("sendtxrcncl")?;
        let offer = |version: u32, len: usize| {
            let mut payload = vec![0xab; len];
            payload[..4].copy_from_slice(&version.to_le_bytes());
            Message::Unknown {
                command: sendtxrcncl.clone(),
                payload,
            }
        };
        let version = remote_version(PROTOCOL_VERSION);
        let (baseline, result) =
            inbound_handshake_over(&[version.clone(), Message::WtxidRelay, Message::Verack])?;
        result?;
        for remote in [
            [
                version.clone(),
                offer(1, 12),
                Message::WtxidRelay,
                Message::Verack,
            ],
            [
                version.clone(),
                Message::WtxidRelay,
                offer(2, 12),
                Message::Verack,
            ],
        ] {
            let (peer, outcome) = inbound_handshake_over(&remote)?;
            outcome?;
            assert_eq!(peer.state, PeerState::Ready);
            assert_eq!(peer.stream.written, baseline.stream.written);
        }
        for remote in [
            [offer(1, 12), version.clone(), Message::Verack],
            [version.clone(), offer(0, 12), Message::Verack],
            [version.clone(), offer(1, 11), Message::Verack],
            [version.clone(), offer(1, 13), Message::Verack],
            [
                version,
                Message::Unknown {
                    command: command("other")?,
                    payload: vec![1; 12],
                },
                Message::Verack,
            ],
        ] {
            let (_, result) = inbound_handshake_over(&remote)?;
            assert!(matches!(result, Err(PeerError::Misbehavior(_))));
        }
        Ok(())
    }

    fn send_packages(versions: u64) -> Message {
        Message::SendPackages(SendPackages { versions })
    }

    #[test]
    fn inbound_handshake_sends_one_sendpackages_before_verack_and_activates_the_common_bits()
    -> Result<(), PeerError> {
        let both = PKG_RELAY_PKGTXNS | PKG_RELAY_ANC;
        let (peer, outcome) = inbound_handshake_offering(
            both,
            &[
                remote_version(PROTOCOL_VERSION),
                Message::WtxidRelay,
                send_packages(PKG_RELAY_ANC | (1 << 40)),
                Message::Verack,
            ],
        )?;
        outcome?;

        let mut expected = vec![Message::Version(version_message(
            1,
            0,
            PeerRole::FullRelay,
            services(),
            USER_AGENT,
        ))];
        expected.extend(feature_messages());
        expected.extend(
            negotiated_features(&peer, PROTOCOL_VERSION)
                .into_iter()
                .map(Message::Feature),
        );
        expected.push(send_packages(both));
        expected.push(Message::Verack);
        expected.extend(post_verack_messages());
        assert_eq!(sent_messages(&peer.stream.written)?, expected);
        assert_eq!(peer.package_relay_versions(), PKG_RELAY_ANC);
        assert!(
            peer.remote_features.is_empty(),
            "sendpackages is not mapped onto BIP434"
        );
        Ok(())
    }

    #[test]
    fn inbound_handshake_offers_nothing_by_default_and_never_activates() -> Result<(), PeerError> {
        let (peer, outcome) = inbound_handshake_over(&[
            remote_version(PROTOCOL_VERSION),
            Message::WtxidRelay,
            send_packages(PKG_RELAY_PKGTXNS | PKG_RELAY_ANC),
            Message::Verack,
        ])?;
        outcome?;

        assert!(
            !sent_messages(&peer.stream.written)?
                .iter()
                .any(|message| matches!(message, Message::SendPackages(_)))
        );
        assert_eq!(peer.package_relay_versions(), 0);
        Ok(())
    }

    #[test]
    fn inbound_handshake_rejects_sendpackages_before_version() -> Result<(), PeerError> {
        let (peer, outcome) = inbound_handshake_offering(
            PKG_RELAY_ANC,
            &[send_packages(PKG_RELAY_ANC), Message::Verack],
        )?;

        assert!(matches!(outcome, Err(PeerError::Misbehavior(_))));
        assert_eq!(peer.package_relay_versions(), 0);
        Ok(())
    }

    fn assert_relay_advertisement(
        peer: &Peer<ScriptedStream>,
        relay: bool,
        height: i32,
    ) -> Result<(), PeerError> {
        let sent = sent_messages(&peer.stream.written)?;
        assert!(matches!(
            sent.first(),
            Some(Message::Version(version))
                if version.relay == relay && version.start_height == height
        ));
        assert_eq!(
            sent.iter()
                .any(|message| matches!(message, Message::SendPackages(_))),
            relay
        );
        assert_eq!(
            peer.package_relay_versions(),
            if relay { PKG_RELAY_ANC } else { 0 }
        );
        assert!(
            peer.remote_version
                .as_ref()
                .is_some_and(|remote| remote.relay)
        );
        assert_eq!(
            peer.compact_blocks.local_version(),
            Some(COMPACT_BLOCK_VERSION)
        );
        Ok(())
    }

    // P2P-01
    #[test]
    fn outbound_handshake_requires_both_role_and_local_policy_for_relay() -> Result<(), PeerError> {
        let mut shared = crate::listener::test_shared(
            std::sync::Arc::new(crate::PeerTable::new()),
            crossbeam_channel::unbounded().0,
            crossbeam_channel::unbounded().0,
        );
        for (blocksonly, role, relay) in [
            (false, PeerRole::FullRelay, true),
            (true, PeerRole::FullRelay, false),
            (false, PeerRole::BlockRelayOnly, false),
            (true, PeerRole::BlockRelayOnly, false),
        ] {
            shared.blocksonly = blocksonly;
            let (sender, _receiver) = crossbeam_channel::unbounded();
            let lease = match role {
                PeerRole::FullRelay => crate::PeerLease::new(sender),
                PeerRole::BlockRelayOnly => crate::PeerLease::new_block_relay(sender),
            };
            let mut inbound = Vec::new();
            for message in [
                remote_version(PROTOCOL_VERSION),
                Message::WtxidRelay,
                send_packages(PKG_RELAY_ANC),
                Message::Verack,
            ] {
                write_message(&mut inbound, shared.magic, &message)?;
            }
            let mut peer = Peer::new(ScriptedStream::new(inbound), shared.magic);
            peer.offer_package_relay(PKG_RELAY_ANC);
            crate::listener::run_outbound_handshake(
                &mut peer,
                7,
                42,
                &lease,
                std::time::Instant::now() + std::time::Duration::from_secs(5),
                ([127, 0, 0, 1], 8333).into(),
                &shared,
            )?;
            assert_relay_advertisement(&peer, relay, 42)?;
        }
        Ok(())
    }

    // P2P-01
    #[test]
    fn inbound_handshake_respects_local_relay_policy_before_replying_to_version()
    -> Result<(), PeerError> {
        for relay in [true, false] {
            let (peer, outcome) = inbound_handshake_with(
                |peer| {
                    if !relay {
                        peer.disable_transaction_relay();
                    }
                    peer.offer_package_relay(PKG_RELAY_ANC);
                },
                &[
                    remote_version(PROTOCOL_VERSION),
                    Message::WtxidRelay,
                    send_packages(PKG_RELAY_ANC),
                    Message::Verack,
                ],
            )?;
            outcome?;
            assert_relay_advertisement(&peer, relay, 0)?;
        }
        Ok(())
    }

    #[test]
    fn announcements_go_only_to_peers_at_the_feature_version() {
        let local = vec![
            FeatureAnnouncement::new(FeatureId::from_raw_unchecked(b"BIP332".to_vec()), vec![0]),
            FeatureAnnouncement::new(
                FeatureId::from_raw_unchecked(b"BIP999".to_vec()),
                vec![1, 2],
            ),
        ];
        assert_eq!(announceable_to(FEATURE_VERSION - 1, local.clone()), []);
        assert_eq!(announceable_to(FEATURE_VERSION, local.clone()), local);
        assert_eq!(announceable_to(u32::MAX, local.clone()), local);
        let mut peer = Peer::new(Cursor::new(Vec::<u8>::new()), Magic::BITCOIN);
        assert_eq!(negotiated_features(&peer, FEATURE_VERSION), []);

        peer.offer_stale_tip_relay(true);
        assert_eq!(
            negotiated_features(&peer, FEATURE_VERSION),
            vec![FeatureAnnouncement::bip332(true)]
        );
        assert_eq!(negotiated_features(&peer, FEATURE_VERSION - 1), []);
    }

    #[test]
    fn inbound_handshake_announces_an_offered_bip332_between_feature_messages_and_verack()
    -> Result<(), PeerError> {
        for prefers_blocks in [false, true] {
            let (peer, outcome) = inbound_handshake_with(
                |peer| peer.offer_stale_tip_relay(prefers_blocks),
                &[remote_version(PROTOCOL_VERSION), Message::Verack],
            )?;
            outcome?;

            let mut expected = vec![Message::Version(version_message(
                1,
                0,
                PeerRole::FullRelay,
                services(),
                USER_AGENT,
            ))];
            expected.extend(feature_messages());
            expected.push(Message::Feature(FeatureAnnouncement::bip332(
                prefers_blocks,
            )));
            expected.push(Message::Verack);
            expected.extend(post_verack_messages());
            assert_eq!(sent_messages(&peer.stream.written)?, expected);
        }
        Ok(())
    }

    #[test]
    fn inbound_handshake_never_announces_bip332_to_a_pre_bip434_peer() -> Result<(), PeerError> {
        let (peer, outcome) = inbound_handshake_with(
            |peer| peer.offer_stale_tip_relay(true),
            &[remote_version(FEATURE_VERSION - 1), Message::Verack],
        )?;
        outcome?;

        assert!(
            !sent_messages(&peer.stream.written)?
                .iter()
                .any(|message| matches!(message, Message::Feature(_)))
        );
        Ok(())
    }

    #[test]
    fn inbound_handshake_to_a_pre_bip434_peer_is_unchanged() -> Result<(), PeerError> {
        let (peer, outcome) =
            inbound_handshake_over(&[remote_version(FEATURE_VERSION - 1), Message::Verack])?;
        outcome?;

        let sent = sent_messages(&peer.stream.written)?;
        let mut expected = vec![Message::Version(version_message(
            1,
            0,
            PeerRole::FullRelay,
            services(),
            USER_AGENT,
        ))];
        expected.extend(feature_messages());
        expected.push(Message::Verack);
        expected.extend(post_verack_messages());
        assert_eq!(sent, expected, "no `feature` frame reaches the old peer");
        assert!(peer.remote_features.is_empty());
        Ok(())
    }

    #[test]
    fn inbound_handshake_sends_negotiated_features_between_feature_messages_and_verack()
    -> Result<(), PeerError> {
        let (peer, outcome) =
            inbound_handshake_over(&[remote_version(PROTOCOL_VERSION), Message::Verack])?;
        outcome?;

        let mut expected = vec![Message::Version(version_message(
            1,
            0,
            PeerRole::FullRelay,
            services(),
            USER_AGENT,
        ))];
        expected.extend(feature_messages());
        expected.extend(
            negotiated_features(&peer, PROTOCOL_VERSION)
                .into_iter()
                .map(Message::Feature),
        );
        expected.push(Message::Verack);
        expected.extend(post_verack_messages());
        assert_eq!(sent_messages(&peer.stream.written)?, expected);
        Ok(())
    }

    #[test]
    fn inbound_handshake_retains_only_valid_recognised_remote_features() -> Result<(), PeerError> {
        let (peer, outcome) = inbound_handshake_over(&[
            remote_version(PROTOCOL_VERSION),
            remote_feature(&[0x00, 0x01, 0x02, 0xff], &[1]),
            remote_feature(b"BIP332", &[7]),
            remote_feature(b"BIP332", &[1]),
            remote_feature(b"BIP332", &[0]),
            remote_feature(b"unknown-feature", b"opaque"),
            Message::Verack,
        ])?;
        outcome?;

        assert_eq!(peer.state, PeerState::Ready);
        assert_eq!(peer.remote_feature(b"BIP332"), Some([1].as_slice()));
        assert_eq!(peer.remote_features.len(), 1);
        Ok(())
    }

    #[test]
    fn inbound_handshake_rejects_a_feature_from_a_pre_bip434_peer() -> Result<(), PeerError> {
        let (peer, outcome) = inbound_handshake_over(&[
            remote_version(FEATURE_VERSION - 1),
            remote_feature(b"BIP332", &[1]),
            Message::Verack,
        ])?;

        assert!(matches!(outcome, Err(PeerError::Misbehavior(_))));
        assert_ne!(peer.state, PeerState::Ready);
        assert!(peer.remote_features.is_empty());
        Ok(())
    }

    #[test]
    fn inbound_handshake_rejects_a_feature_before_version() -> Result<(), PeerError> {
        let (peer, outcome) =
            inbound_handshake_over(&[remote_feature(b"BIP332", &[1]), Message::Verack])?;

        assert!(matches!(outcome, Err(PeerError::Misbehavior(_))));
        assert!(peer.remote_version.is_none());
        assert!(peer.remote_features.is_empty());
        Ok(())
    }

    #[test]
    fn inbound_handshake_reaches_ready_after_remote_version_and_verack() -> Result<(), PeerError> {
        let magic = Magic::BITCOIN;
        let mut remote_outbound = Vec::new();
        write_message(
            &mut remote_outbound,
            magic,
            &Message::Version(version_message(
                99,
                0,
                PeerRole::FullRelay,
                ServiceFlags::NETWORK | ServiceFlags::WITNESS,
                USER_AGENT,
            )),
        )?;
        write_message(&mut remote_outbound, magic, &Message::Verack)?;

        let stream = ScriptedStream::new(remote_outbound);
        let mut peer = Peer::new(stream, magic);

        let (lease_tx, _lease_rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new_inbound(lease_tx);

        run_inbound_handshake(
            &mut peer,
            1,
            0,
            ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            USER_AGENT,
            &lease,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )?;

        assert_eq!(peer.state, PeerState::Ready, "inbound peer reaches Ready");
        assert!(
            peer.received_verack,
            "verack flag is set after remote Verack"
        );
        assert!(peer.remote_version.is_some(), "remote Version is recorded");
        assert!(
            !peer.stream.written.is_empty(),
            "wire responses are written"
        );

        let announced = negotiated_features(&peer, PROTOCOL_VERSION);
        let mut outbound = Cursor::new(peer.stream.written);
        let (outbound_version, _) = read_message(&mut outbound, magic)?;
        assert!(matches!(outbound_version, Message::Version(_)));

        for expected in feature_messages() {
            let (actual, _) = read_message(&mut outbound, magic)?;
            assert_eq!(actual, expected);
        }
        for expected in announced {
            let (actual, _) = read_message(&mut outbound, magic)?;
            assert_eq!(actual, Message::Feature(expected));
        }

        let (outbound_verack, _) = read_message(&mut outbound, magic)?;
        assert_eq!(outbound_verack, Message::Verack);
        for expected in post_verack_messages() {
            let (actual, _) = read_message(&mut outbound, magic)?;
            assert_eq!(actual, expected, "post-verack preference follows verack");
        }
        assert_eq!(
            usize::try_from(outbound.position()).unwrap_or(usize::MAX),
            outbound.get_ref().len(),
            "handshake writes each frame once",
        );

        assert_eq!(
            peer.compact_blocks.local_version(),
            Some(COMPACT_BLOCK_VERSION),
            "post-verack advertisement is recorded on the negotiation state",
        );

        Ok(())
    }

    #[test]
    fn inbound_handshake_resumes_frames_split_by_poll_timeouts() -> Result<(), PeerError> {
        use crate::test_support::{Inbound, StallingStream};

        let magic = Magic::BITCOIN;
        let mut version = Vec::new();
        write_message(
            &mut version,
            magic,
            &Message::Version(version_message(
                99,
                0,
                PeerRole::FullRelay,
                ServiceFlags::NETWORK | ServiceFlags::WITNESS,
                USER_AGENT,
            )),
        )?;
        let mut verack = Vec::new();
        write_message(&mut verack, magic, &Message::Verack)?;
        let stream = StallingStream::new([
            Inbound::Bytes(version[..30].to_vec()),
            Inbound::Stall(io::ErrorKind::TimedOut),
            Inbound::Bytes(version[30..].to_vec()),
            Inbound::Bytes(verack[..5].to_vec()),
            Inbound::Stall(io::ErrorKind::WouldBlock),
            Inbound::Bytes(verack[5..].to_vec()),
        ]);
        let mut peer = Peer::new(stream, magic);

        let (lease_tx, _lease_rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new_inbound(lease_tx);
        run_inbound_handshake(
            &mut peer,
            1,
            0,
            ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            USER_AGENT,
            &lease,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        )?;

        assert_eq!(peer.state, PeerState::Ready);
        Ok(())
    }

    #[test]
    fn version_message_advertises_relay_only_for_full_relay() {
        assert!(
            version_message(1, 0, PeerRole::FullRelay, ServiceFlags::NETWORK, USER_AGENT).relay,
            "a full-relay handshake asks for transaction relay"
        );
        assert!(
            !version_message(
                1,
                0,
                PeerRole::BlockRelayOnly,
                ServiceFlags::NETWORK,
                USER_AGENT,
            )
            .relay,
            "a block-relay-only handshake asks for none"
        );
    }

    #[test]
    fn outbound_handshake_start_carries_the_connection_role() {
        let stream: std::io::Cursor<Vec<u8>> = Cursor::new(Vec::new());
        let mut peer = Peer::new(stream, Magic::BITCOIN);
        let messages = start(
            &mut peer,
            7,
            42,
            PeerRole::BlockRelayOnly,
            ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            USER_AGENT,
        );
        assert_eq!(
            messages.len(),
            4,
            "one version plus the three feature messages"
        );
        assert!(
            matches!(&messages[0], Message::Version(version)
                if !version.relay && version.start_height == 42 && version.nonce == 7),
            "the first message is the version the role advertises"
        );
        assert_eq!(peer.state, PeerState::VersionExchange);
    }

    #[test]
    fn self_connection_nonce_is_rejected() -> Result<(), PeerError> {
        let magic = Magic::BITCOIN;
        let our_nonce = 0x1234_5678_9abc_def0;
        let mut remote_version_bytes = Vec::new();
        write_message(
            &mut remote_version_bytes,
            magic,
            &Message::Version(VersionMessage {
                nonce: our_nonce,
                ..version_message(our_nonce, 0, PeerRole::FullRelay, services(), USER_AGENT)
            }),
        )?;

        let mut peer = Peer::new(ScriptedStream::new(remote_version_bytes), magic);
        let (lease_tx, _lease_rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new_inbound(lease_tx);

        let outcome = run_inbound_handshake(
            &mut peer,
            our_nonce,
            0,
            services(),
            USER_AGENT,
            &lease,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        );

        assert!(matches!(outcome, Err(PeerError::SelfConnection)));
        Ok(())
    }

    // P2P-01
    #[test]
    fn obsolete_remote_version_ends_the_inbound_handshake_without_misbehavior()
    -> Result<(), PeerError> {
        let magic = Magic::BITCOIN;
        let our_nonce = 0x1234_5678_9abc_def0;
        let mut remote_version_bytes = Vec::new();
        write_message(
            &mut remote_version_bytes,
            magic,
            &Message::Version(VersionMessage {
                version: 31_799,
                ..version_message(0x1111, 0, PeerRole::FullRelay, services(), USER_AGENT)
            }),
        )?;

        let mut peer = Peer::new(ScriptedStream::new(remote_version_bytes), magic);
        let (lease_tx, _lease_rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new_inbound(lease_tx);

        let outcome = run_inbound_handshake(
            &mut peer,
            our_nonce,
            0,
            services(),
            USER_AGENT,
            &lease,
            std::time::Instant::now() + std::time::Duration::from_secs(5),
        );

        let error = outcome.err().ok_or(PeerError::Misbehavior(
            "an obsolete version must end the handshake",
        ))?;
        assert!(matches!(error, PeerError::ObsoleteVersion(31_799)));
        assert!(!error.is_misbehavior());
        Ok(())
    }
}
