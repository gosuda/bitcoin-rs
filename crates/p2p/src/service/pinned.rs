use super::{ActiveOutbound, HashMap, ManualNode, OutboundDial, PeerEndpoint, is_manual_endpoint};
use std::time::{Duration, Instant};

const INITIAL_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(60);

struct Retry {
    next: Instant,
    delay: Duration,
}

#[derive(Default)]
pub(super) struct PinnedPeers {
    retries: HashMap<PeerEndpoint, Retry>,
}

impl PinnedPeers {
    pub(super) fn due(
        &mut self,
        manual: &[ManualNode],
        fixed: &[PeerEndpoint],
        active: &HashMap<PeerEndpoint, ActiveOutbound>,
        peers: &crate::PeerTable,
        now: Instant,
    ) -> Vec<OutboundDial> {
        self.retries.retain(|endpoint, _| {
            is_manual_endpoint(manual, *endpoint) || is_manual_endpoint(fixed, *endpoint)
        });
        let mut due: Vec<OutboundDial> = Vec::new();
        let configured = manual
            .iter()
            .map(|node| node.dial)
            .chain(fixed.iter().copied().map(OutboundDial::pinned));
        for mut dial in configured {
            let endpoint = crate::addrman::canonical(dial.addr);
            let retry = self.retries.entry(endpoint).or_insert(Retry {
                next: now,
                delay: INITIAL_RETRY,
            });
            if !matches!(active.get(&endpoint), Some(ActiveOutbound::OneTry))
                && peers.ready_source(endpoint).is_some()
            {
                retry.delay = INITIAL_RETRY;
            }
            if now >= retry.next
                && !active.contains_key(&endpoint)
                && !peers.is_connected(endpoint)
                && !due.iter().any(|queued| queued.addr == endpoint)
            {
                dial.addr = endpoint;
                due.push(dial);
            }
        }
        due
    }

    pub(super) fn finished(&mut self, endpoint: PeerEndpoint, now: Instant) {
        if let Some(retry) = self.retries.get_mut(&crate::addrman::canonical(endpoint)) {
            retry.next = now + retry.delay;
            retry.delay = (retry.delay * 2).min(MAX_RETRY);
        }
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn every_route_shares_canonical_backoff_and_removal_without_parallel_attempts() {
        let peers = crate::PeerTable::new();
        let mut pins = PinnedPeers::default();
        let mut active = HashMap::new();
        let ip: PeerEndpoint = "8.8.8.8:8333".parse().expect("IP");
        let onion = PeerEndpoint::new(crate::PeerAddress::Onion([1; 32]), 8333);
        let i2p = PeerEndpoint::new(crate::PeerAddress::I2p([2; 32]), 8333);
        let configured = [
            ip,
            onion,
            i2p,
            "[::ffff:8.8.8.8]:8333".parse().expect("alias"),
        ];
        let mut now = Instant::now();
        assert_eq!(
            pins.due(&[], &configured, &active, &peers, now),
            [ip, onion, i2p].map(OutboundDial::pinned)
        );
        assert_eq!(pins.retries.len(), 3);
        for endpoint in [ip, onion, i2p] {
            active.insert(endpoint, ActiveOutbound::Pinned);
        }
        assert_eq!(
            pins.due(
                &[],
                &configured,
                &active,
                &peers,
                now + Duration::from_secs(80)
            ),
            []
        );
        assert!(
            pins.retries
                .values()
                .all(|retry| retry.delay == INITIAL_RETRY)
        );
        active.clear();
        for seconds in [1, 2, 4, 8, 16, 32, 60, 60] {
            for endpoint in [ip, onion, i2p] {
                pins.finished(endpoint, now);
            }
            now += Duration::from_secs(seconds);
            assert_eq!(
                pins.due(
                    &[],
                    &configured,
                    &active,
                    &peers,
                    now.checked_sub(Duration::from_millis(1))
                        .expect("elapsed retry interval")
                ),
                []
            );
            assert_eq!(
                pins.due(&[], &configured, &active, &peers, now),
                [ip, onion, i2p].map(OutboundDial::pinned)
            );
        }
        assert_eq!(pins.due(&[], &[], &active, &peers, now), []);
        assert_eq!(pins.retries.len(), 0);
        assert_eq!(
            pins.due(&[], &[ip], &active, &peers, now),
            [OutboundDial::pinned(ip)]
        );
        assert_eq!(pins.retries[&ip].delay, INITIAL_RETRY);
    }

    fn ready_info(endpoint: PeerEndpoint) -> crate::PeerInfo {
        crate::PeerInfo {
            addr: endpoint.into(),
            endpoint: Some(endpoint),
            network: endpoint.net(),
            version: 70016,
            wtxid_relay: false,
            relay_transactions: true,
            compact_block_relay: false,
            send_headers: false,
            services: 9,
            user_agent: String::new(),
            start_height: 0,
            best_known_height: 0,
            conn_time: 0,
            inbound: false,
            addr_bind: crate::TransportRemote::new("127.0.0.1:1".parse().expect("bind")),
            time_offset: 0,
            counters: std::sync::Arc::new(crate::PeerCounters::default()),
            transport: crate::TransportProtocol::V1,
        }
    }

    #[test]
    fn only_a_ready_connection_resets_backoff() {
        let peers = crate::PeerTable::new();
        let mut pins = PinnedPeers::default();
        let active = HashMap::new();
        let endpoint: PeerEndpoint = "8.8.8.8:8333".parse().expect("IP");
        let now = Instant::now();
        let _ = pins.due(&[], &[endpoint], &active, &peers, now);
        pins.finished(endpoint, now);
        assert_eq!(pins.retries[&endpoint].delay, Duration::from_secs(2));
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = crate::PeerLease::new_manual(tx, crate::PeerRole::FullRelay);
        peers.register(endpoint, lease.clone());
        assert_eq!(
            pins.due(&[], &[endpoint], &active, &peers, now + MAX_RETRY),
            []
        );
        assert_eq!(pins.retries[&endpoint].delay, Duration::from_secs(2));
        assert!(peers.publish_info(endpoint, &lease, ready_info(endpoint)));
        assert_eq!(
            pins.due(&[], &[endpoint], &active, &peers, now + MAX_RETRY),
            []
        );
        assert_eq!(pins.retries[&endpoint].delay, INITIAL_RETRY);
        peers.remove_current(endpoint, &lease);
        pins.finished(endpoint, now + MAX_RETRY);
        assert_eq!(
            pins.due(&[], &[endpoint], &active, &peers, now + MAX_RETRY),
            []
        );
        assert_eq!(
            pins.due(
                &[],
                &[endpoint],
                &active,
                &peers,
                now + MAX_RETRY + INITIAL_RETRY
            ),
            [OutboundDial::pinned(endpoint)]
        );
    }

    // P2P-11
    #[test]
    fn ready_onetry_leaves_automatic_capacity_and_the_original_pin_deadline_intact() {
        use super::super::{
            DEFAULT_MAX_PEER_CONNECTIONS, JOIN_POLL_INTERVAL, P2pService, P2pServiceConfig,
            has_automatic_outbound_capacity, reap_finished_outbound_connections,
            spawn_outbound_dial,
        };

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let endpoint = PeerEndpoint::from(listener.local_addr().expect("endpoint"));
        let service = P2pService::new(
            P2pServiceConfig::default(),
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        );
        let peers = &service.peer_table;
        let mut pins = PinnedPeers::default();
        let mut active = HashMap::new();
        let now = Instant::now();
        let fixed = [endpoint];
        assert_eq!(
            pins.due(&[], &fixed, &active, peers, now),
            [OutboundDial::pinned(endpoint)]
        );
        pins.finished(endpoint, now);
        service
            .add_node_onetry_with_transport(endpoint, "once", Some(false))
            .expect("one-shot request");
        let queued = service.outbound_rx.lock().try_recv().expect("queued dial");
        let mut shared = crate::listener::test_shared(
            service.table(),
            service.inbound_headers_tx.clone(),
            service.inbound_blocks_tx.clone(),
        );
        service.config.apply_to(&mut shared);
        let mut handles = Vec::new();
        spawn_outbound_dial(
            queued,
            &shared,
            &mut active,
            &mut handles,
            1,
            0,
            false,
            DEFAULT_MAX_PEER_CONNECTIONS,
        );
        let capacity = has_automatic_outbound_capacity(&active, 1, false);
        let deadline = Instant::now() + Duration::from_secs(3);
        while peers.lease(endpoint).is_none() && Instant::now() < deadline {
            std::thread::sleep(JOIN_POLL_INTERVAL);
        }
        let ready = peers
            .lease(endpoint)
            .is_some_and(|lease| peers.publish_info(endpoint, &lease, ready_info(endpoint)));
        let midway = now + Duration::from_millis(500);
        let during = pins.due(&[], &fixed, &active, peers, midway);
        let _ = peers.disconnect(endpoint);
        drop(listener);
        let deadline = Instant::now() + Duration::from_secs(3);
        while !handles.is_empty() && Instant::now() < deadline {
            for addr in
                reap_finished_outbound_connections(&mut active, &mut handles, &service.address_book)
            {
                pins.finished(addr, midway);
            }
            if !handles.is_empty() {
                std::thread::sleep(JOIN_POLL_INTERVAL);
            }
        }
        service.shutdown();
        assert!(handles.is_empty(), "one-shot worker did not exit");
        assert!(ready, "one-shot connection did not become ready");
        assert!(capacity, "one-shot consumed the automatic slot");
        assert!(during.is_empty());
        assert_eq!(
            pins.due(
                &[],
                &fixed,
                &active,
                peers,
                now + Duration::from_millis(999)
            ),
            []
        );
        assert_eq!(
            pins.due(&[], &fixed, &active, peers, now + Duration::from_secs(1)),
            [OutboundDial::pinned(endpoint)]
        );
        pins.finished(endpoint, now + Duration::from_secs(1));
        assert!(
            pins.due(&[], &fixed, &active, peers, now + Duration::from_secs(2))
                .is_empty()
        );
        assert_eq!(
            pins.due(&[], &fixed, &active, peers, now + Duration::from_secs(3)),
            [OutboundDial::pinned(endpoint)]
        );
    }

    // P2P-11
    #[test]
    fn fixed_and_persistent_addnode_ip_peers_retry_through_the_same_drain() {
        use super::super::{P2pService, P2pServiceConfig};
        use std::io::Read as _;
        use std::sync::Arc;
        for fixed in [false, true] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
            listener.set_nonblocking(true).expect("nonblocking");
            let endpoint = PeerEndpoint::from(listener.local_addr().expect("endpoint"));
            let service = P2pService::new(
                P2pServiceConfig {
                    listen_addrs: Vec::new(),
                    v2_transport: !fixed,
                    fixed_peers: if fixed {
                        vec![endpoint.to_string()]
                    } else {
                        Vec::new()
                    },
                    dns_seeds_enabled: false,
                    outbound_full_relay_slots: 0,
                    outbound_block_relay_slots: 0,
                    ..P2pServiceConfig::default()
                },
                bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            );
            if !fixed {
                service
                    .add_node_with_transport(endpoint, &endpoint.to_string(), Some(false))
                    .expect("persistent addnode");
            }
            let ready: Arc<dyn Fn(crate::PeerSource) + Send + Sync> = Arc::new(|_| {});
            service
                .start(None, None, &ready, crate::ListenerExtras::default())
                .expect("start");
            let deadline = Instant::now() + Duration::from_secs(8);
            let mut attempts = 0;
            while attempts < 2 && Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).expect("blocking reader");
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .expect("timeout");
                        let mut prefix = [0; 16];
                        stream.read_exact(&mut prefix).expect("version prefix");
                        assert_eq!(&prefix[4..], b"version\0\0\0\0\0");
                        attempts += 1;
                        drop(stream);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("accept: {error}"),
                }
            }
            service.shutdown();
            service
                .join(Instant::now() + Duration::from_secs(10))
                .expect("join");
            assert_eq!(
                attempts, 2,
                "fixed={fixed}: a failed handshake must permit a new dial"
            );
        }
    }
}
