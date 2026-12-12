use bitcoin_rs_consensus::primitives::varint;
use bytes::Bytes;

use crate::compat::{COMMANDS, CORE_UNTYPED_COMMANDS};
use crate::feature::BIP332_ID;
use crate::packages::{PKG_RELAY_ANC, PKG_RELAY_PKGTXNS};
use crate::peer::Peer;
use crate::wire::read_command;

const ENTRY_LEN: usize = 13;
const _: () = assert!(COMMANDS.len() + CORE_UNTYPED_COMMANDS.len() <= 255);

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AliasError {
    #[error("alias count: {0}")]
    Count(#[from] varint::VarintError),
    #[error("more than 255 aliases")]
    TooMany,
    #[error("alias payload length does not match count")]
    Length,
    #[error("alias id zero is reserved for long commands")]
    ZeroId,
    #[error("invalid alias command field")]
    Command,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Set324Alias {
    payload: Bytes,
    prefix: usize,
}

impl Set324Alias {
    pub fn decode(payload: &Bytes) -> Result<Self, AliasError> {
        let (count, prefix) = varint::decode(payload)?;
        let count = u8::try_from(count).map_err(|_| AliasError::TooMany)?;
        if payload.len() != prefix + usize::from(count) * ENTRY_LEN {
            return Err(AliasError::Length);
        }
        for entry in payload[prefix..].as_chunks::<ENTRY_LEN>().0 {
            if entry[0] == 0 {
                return Err(AliasError::ZeroId);
            }
            if !read_command(&entry[1..]).is_ok_and(|name| !name.is_empty()) {
                return Err(AliasError::Command);
            }
        }
        Ok(Self {
            payload: payload.clone(),
            prefix,
        })
    }

    pub fn payload(&self) -> &Bytes {
        &self.payload
    }

    pub(crate) fn for_peer<S>(peer: &Peer<S>) -> Option<Self> {
        let packages = peer.package_relay_versions();
        let stale = peer.stale_tip_offer.is_some() && peer.remote_feature(BIP332_ID).is_some();
        let candidates = [
            (38, "ancpkginfo", packages & PKG_RELAY_ANC != 0),
            (39, "getpkgtxns", packages & PKG_RELAY_PKGTXNS != 0),
            (40, "pkgtxns", packages & PKG_RELAY_PKGTXNS != 0),
            (41, crate::staletip::STALETIP_COMMAND, stale),
        ];
        let count = u8::try_from(candidates.iter().filter(|entry| entry.2).count()).ok()?;
        if count == 0 {
            return None;
        }
        let mut payload = Vec::with_capacity(1 + usize::from(count) * ENTRY_LEN);
        payload.push(count);
        for (id, name, enabled) in candidates {
            if enabled {
                let end = payload.len() + ENTRY_LEN;
                payload.push(id);
                payload.extend_from_slice(name.as_bytes());
                payload.resize(end, 0);
            }
        }
        Some(Self {
            payload: payload.into(),
            prefix: 1,
        })
    }

    fn entries(&self) -> impl DoubleEndedIterator<Item = (u8, &[u8])> {
        self.payload[self.prefix..]
            .as_chunks::<ENTRY_LEN>()
            .0
            .iter()
            .map(|entry| {
                let name = entry[1..]
                    .split(|byte| *byte == 0)
                    .next()
                    .unwrap_or_default();
                (entry[0], name)
            })
    }

    /// Picks an ID that the peer resolves to `command` after this update:
    /// the last assignment to an ID wins, and a reassigned `fixed` ID no
    /// longer names `command`.
    pub(crate) fn id_for(&self, command: &str, fixed: Option<u8>) -> Option<u8> {
        let mut assigned = [false; 256];
        let mut fixed_free = true;
        for (id, name) in self.entries().rev() {
            if !std::mem::replace(&mut assigned[usize::from(id)], true)
                && name == command.as_bytes()
            {
                return Some(id);
            }
            fixed_free &= fixed != Some(id);
        }
        fixed.filter(|_| fixed_free)
    }
}

#[derive(Debug)]
pub(crate) struct ReceiveAliases([Option<u8>; 256]);

impl ReceiveAliases {
    pub(crate) const fn new() -> Self {
        Self([None; 256])
    }

    pub(crate) fn apply(&mut self, aliases: &Set324Alias) {
        for (id, name) in aliases.entries() {
            let command = COMMANDS
                .iter()
                .chain(CORE_UNTYPED_COMMANDS)
                .position(|known| known.as_bytes() == name)
                .and_then(|index| u8::try_from(index).ok())
                .unwrap_or(u8::MAX);
            self.0[usize::from(id)] = Some(command);
        }
    }

    pub(crate) fn resolve(&self, id: u8) -> Option<&'static str> {
        let index = usize::from(self.0[usize::from(id)]?);
        Some(
            COMMANDS
                .iter()
                .chain(CORE_UNTYPED_COMMANDS)
                .nth(index)
                .copied()
                .unwrap_or("unknown"),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // P2P-01, P2P-11
    #[test]
    fn bip333_count_and_command_fields_are_canonical_and_bounded() -> Result<(), AliasError> {
        for invalid in [b"".as_slice(), b"\xfd\x01\x00", b"\xfe\xff\x00\x00\x00"] {
            assert!(matches!(
                Set324Alias::decode(&Bytes::from_static(invalid)),
                Err(AliasError::Count(_))
            ));
        }
        for invalid in [b"\xfd\x00\x01".as_slice(), &[0xff; 9]] {
            assert_eq!(
                Set324Alias::decode(&Bytes::from_static(invalid)),
                Err(AliasError::TooMany)
            );
        }
        for invalid in [b"\x01\xffping".as_slice(), b"\x00\x01"] {
            assert_eq!(
                Set324Alias::decode(&Bytes::from_static(invalid)),
                Err(AliasError::Length)
            );
        }
        for (field, error) in [
            (b"\0ping".as_slice(), AliasError::ZeroId),
            (b"\x01", AliasError::Command),
            (b"\x01ping\0x", AliasError::Command),
            (b"\x01\x1f", AliasError::Command),
            (b"\x01\x7f", AliasError::Command),
            (b"\x01\x80", AliasError::Command),
        ] {
            let mut payload = vec![1];
            payload.extend_from_slice(field);
            payload.resize(14, 0);
            assert_eq!(Set324Alias::decode(&payload.into()), Err(error));
        }
        let mut payload = vec![0xfd, 255, 0];
        for id in 1..=255 {
            payload.push(id);
            payload.extend_from_slice(b"getcfheaders");
        }
        let mut table = ReceiveAliases::new();
        table.apply(&Set324Alias::decode(&payload.into())?);
        table.apply(&Set324Alias::decode(&Bytes::from_static(&[0]))?);
        for id in 1..=255 {
            assert_eq!(table.resolve(id), Some("getcfheaders"));
        }
        Ok(())
    }
}
