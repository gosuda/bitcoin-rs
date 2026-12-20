use bitcoin_rs_consensus::primitives::PeerAddress;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv6Addr};

use bitcoin_rs_consensus::primitives::PeerEndpoint;
use std::time::{Duration, Instant, SystemTime};

use hashbrown::{HashMap, HashSet};

pub const MAX_DISCOURAGED_IPS: usize = 4_096;
pub const DISCOURAGEMENT_LIFETIME: Duration = Duration::from_hours(1);

fn discouragement_key(address: PeerAddress) -> PeerAddress {
    match address.to_canonical() {
        PeerAddress::Ip(IpAddr::V6(ip)) if !ip.is_loopback() => {
            let prefix = ip.to_bits() & (u128::MAX << 64);
            PeerAddress::Ip(IpAddr::V6(Ipv6Addr::from_bits(prefix)))
        }
        other => other,
    }
}

#[derive(Debug, Default)]
pub(crate) struct DiscouragedPeers {
    deadlines: HashMap<PeerAddress, Instant>,
    oldest: VecDeque<PeerAddress>,
}

impl DiscouragedPeers {
    fn expire(&mut self, now: Instant) {
        while self
            .oldest
            .front()
            .is_some_and(|ip| self.deadlines.get(ip).is_none_or(|until| *until <= now))
        {
            if let Some(ip) = self.oldest.pop_front() {
                self.deadlines.remove(&ip);
            }
        }
    }

    pub(crate) fn insert(&mut self, ip: impl Into<PeerAddress>, now: Instant) -> bool {
        self.expire(now);
        let key = discouragement_key(ip.into());
        if self.deadlines.contains_key(&key) {
            return true;
        }
        let Some(until) = now.checked_add(DISCOURAGEMENT_LIFETIME) else {
            return false;
        };
        if self.deadlines.len() == MAX_DISCOURAGED_IPS
            && let Some(oldest) = self.oldest.pop_front()
        {
            self.deadlines.remove(&oldest);
        }
        self.deadlines.insert(key, until);
        self.oldest.push_back(key);
        true
    }

    pub(crate) fn contains(&mut self, ip: impl Into<PeerAddress>, now: Instant) -> bool {
        self.expire(now);
        self.deadlines.contains_key(&discouragement_key(ip.into()))
    }

    pub(crate) fn snapshot(&mut self, now: Instant) -> HashSet<PeerAddress> {
        self.expire(now);
        self.deadlines.keys().copied().collect()
    }
}

#[derive(Clone, Debug)]
pub struct AutomaticPeerPolicy {
    pub(crate) banned: Vec<crate::BannedSubnet>,
    pub(crate) discouraged: HashSet<PeerAddress>,
    pub(crate) protected: std::sync::Arc<[crate::IpSubnet]>,
    pub(crate) now: SystemTime,
    pub(crate) routing: std::sync::Arc<crate::overlay::OverlayConfig>,
}

impl AutomaticPeerPolicy {
    #[must_use]
    pub fn allows(&self, ip: impl Into<PeerAddress>) -> bool {
        let address = ip.into();
        self.routing.allows(address.network()) && self.passes_exclusions(address)
    }

    #[must_use]
    pub fn allows_endpoint(&self, endpoint: PeerEndpoint) -> bool {
        self.passes_exclusions(endpoint.address())
    }

    fn passes_exclusions(&self, address: PeerAddress) -> bool {
        let ip = address.ip();
        !ip.is_some_and(|ip| crate::subnet::is_banned(&self.banned, ip, self.now))
            && (!self.discouraged.contains(&discouragement_key(address))
                || ip.is_some_and(|ip| self.protected.iter().any(|subnet| subnet.contains(ip))))
    }
}

pub(crate) fn is_local(address: impl Into<PeerAddress>) -> bool {
    let Some(ip) = address.into().ip() else {
        return false;
    };
    match ip.to_canonical() {
        IpAddr::V4(ip) => matches!(ip.octets()[0], 0 | 127),
        IpAddr::V6(ip) => ip.is_loopback(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin_rs_consensus::primitives::PeerEndpoint;

    #[derive(Debug, thiserror::Error)]
    enum TestError {
        #[error(transparent)]
        TryFromInt(#[from] std::num::TryFromIntError),
        #[error(transparent)]
        AddrParse(#[from] std::net::AddrParseError),
    }

    #[test]
    fn avoidance_is_bounded_expires_and_does_not_refresh_on_repetition() -> Result<(), TestError> {
        let now = Instant::now();
        let mut entries = DiscouragedPeers::default();
        let first = PeerAddress::Ip(IpAddr::from([8, 8, 8, 8]));
        entries.insert(first, now);
        entries.insert(first, now + Duration::from_secs(20));
        assert!(entries.contains(
            first,
            now + DISCOURAGEMENT_LIFETIME.saturating_sub(Duration::from_secs(1))
        ));
        assert!(!entries.contains(first, now + DISCOURAGEMENT_LIFETIME));
        for n in 0..=MAX_DISCOURAGED_IPS {
            let bytes = u32::try_from(n)?.to_be_bytes();
            entries.insert(PeerAddress::Ip(IpAddr::from(bytes)), now);
        }
        assert_eq!(entries.deadlines.len(), MAX_DISCOURAGED_IPS);
        assert_eq!(entries.oldest.len(), MAX_DISCOURAGED_IPS);
        assert!(!entries.contains(PeerAddress::Ip(IpAddr::from([0, 0, 0, 0])), now));
        assert!(entries.snapshot(now + DISCOURAGEMENT_LIFETIME).is_empty());
        Ok(())
    }

    // P2P-02
    #[test]
    fn ipv6_prefixes_expire_independently_without_refresh_on_rotation() -> Result<(), TestError> {
        let now = Instant::now();
        let later = now + Duration::from_secs(10);
        let mut entries = DiscouragedPeers::default();
        let first = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse::<IpAddr>()?;
        let sibling = "2001:db8:1:2::1".parse::<IpAddr>()?;
        let next = "2001:db8:1:3::1".parse::<IpAddr>()?;
        entries.insert(first, now);
        assert!(entries.contains(sibling, now));
        assert!(!entries.contains(next, now));
        entries.insert(next, later);
        entries.insert(sibling, later);
        let expiry = now + DISCOURAGEMENT_LIFETIME;
        assert!(!entries.contains(sibling, expiry));
        assert!(entries.contains(next, expiry));
        entries.insert(sibling, expiry);
        assert!(entries.contains(first, later + DISCOURAGEMENT_LIFETIME));
        assert!(!entries.contains(next, later + DISCOURAGEMENT_LIFETIME));
        assert!(
            entries
                .snapshot(expiry + DISCOURAGEMENT_LIFETIME)
                .is_empty()
        );
        Ok(())
    }

    // P2P-02
    #[test]
    fn rotating_ipv6_hosts_cannot_evict_an_unrelated_fifo_entry() -> Result<(), TestError> {
        let now = Instant::now();
        let mut entries = DiscouragedPeers::default();
        let first = IpAddr::from([8, 8, 8, 8]);
        entries.insert(first, now);
        for host in 0..=MAX_DISCOURAGED_IPS {
            let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 7, 0, 0, 0, u16::try_from(host)?);
            entries.insert(IpAddr::V6(ip), now);
        }
        assert!(entries.contains(first, now));
        assert_eq!(entries.snapshot(now).len(), 2);
        Ok(())
    }

    // P2P-02
    #[test]
    fn snapshot_groups_ipv6_but_keeps_host_exemptions_and_ipv4_exact() -> Result<(), TestError> {
        let now = Instant::now();
        let mut entries = DiscouragedPeers::default();
        let protected = "2001:db8:1:2::3".parse::<IpAddr>()?;
        entries.insert("2001:db8:1:2::1".parse::<IpAddr>()?, now);
        entries.insert("::2".parse::<IpAddr>()?, now);
        entries.insert(IpAddr::from([8, 8, 8, 8]), now);
        let policy = AutomaticPeerPolicy {
            banned: Vec::new(),
            discouraged: entries.snapshot(now),
            protected: [crate::IpSubnet::from_ip(protected)].into(),
            now: SystemTime::UNIX_EPOCH,
            routing: Default::default(),
        };
        for (address, allowed) in [
            ("2001:db8:1:2::2", false),
            ("2001:db8:1:2::3", true),
            ("2001:db8:1:3::2", true),
            ("::1", true),
            ("::3", false),
            ("::ffff:8.8.8.8", false),
            ("::ffff:8.8.8.9", true),
        ] {
            let ip = address.parse::<IpAddr>()?;
            let endpoint = PeerEndpoint::new(ip, 8333);
            assert_eq!(policy.allows(ip), allowed, "{ip}");
            assert_eq!(policy.allows_endpoint(endpoint), allowed, "{ip}");
        }
        Ok(())
    }

    #[test]
    fn overlay_hosts_are_discouraged_by_port_free_host() {
        let now = Instant::now();
        let mut entries = DiscouragedPeers::default();
        let tor = PeerEndpoint::TorV3 {
            key: [3u8; 32],
            port: 8333,
        };
        entries.insert(tor.address(), now);
        assert!(entries.contains(tor.with_port(9999).address(), now));
        assert!(
            entries.contains(
                PeerEndpoint::TorV3 {
                    key: [3u8; 32],
                    port: 1
                }
                .address(),
                now
            )
        );
        assert!(
            !entries.contains(
                PeerEndpoint::TorV3 {
                    key: [4u8; 32],
                    port: 8333
                }
                .address(),
                now
            )
        );
        assert!(!is_local(tor.address()));
        assert!(
            entries
                .snapshot(now)
                .iter()
                .all(|host| matches!(host, PeerAddress::Onion(_)))
        );
        let i2p = PeerAddress::I2p([3; 32]);
        assert!(!entries.contains(i2p, now));
        entries.insert(i2p, now);
        assert!(entries.contains(i2p, now));
        let mut other = [3; 32];
        other[31] = 4;
        assert!(!entries.contains(PeerAddress::I2p(other), now));
        assert!(!entries.contains(PeerAddress::Onion(other), now));
    }

    #[test]
    fn mapped_addresses_share_identity_and_local_exemptions() -> Result<(), TestError> {
        let now = Instant::now();
        let mut entries = DiscouragedPeers::default();
        entries.insert("::ffff:8.8.8.8".parse::<std::net::IpAddr>()?, now);
        assert!(entries.contains("8.8.8.8".parse::<std::net::IpAddr>()?, now));
        assert!(!entries.contains("8.8.8.9".parse::<IpAddr>()?, now));
        assert!(!entries.contains("::ffff:8.8.8.9".parse::<IpAddr>()?, now));
        for ip in [
            "127.0.0.1",
            "127.4.3.2",
            "0.1.2.3",
            "::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_local(ip.parse::<IpAddr>()?));
        }
        for ip in ["8.8.8.8", "10.1.2.3", "::", "2001:4860::1"] {
            assert!(!is_local(ip.parse::<IpAddr>()?));
        }
        Ok(())
    }
}
