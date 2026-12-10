use bitcoin_rs_consensus::primitives::Network;

use super::error::BootstrapError;
use super::manifest::hex;

pub(crate) struct ManifestPin {
    pub(crate) network: Network,
    pub(crate) height: u32,
    pub(crate) hash_le: [u8; 32],
    pub(crate) manifest_sha256: [u8; 32],
}

pub(crate) const MANIFEST_PINS: &[ManifestPin] = &[];

pub(crate) const SWIFTSYNC_MANIFEST_PINS: &[ManifestPin] = &[ManifestPin {
    network: Network::Mainnet,
    height: 150_000,
    hash_le: [
        0x4b, 0x88, 0x42, 0xd2, 0x15, 0x90, 0xe3, 0xc7, 0xbe, 0x46, 0xd8, 0xd1, 0xa1, 0x48, 0xe9,
        0xe0, 0x5c, 0x50, 0x0d, 0x86, 0x75, 0x0e, 0xf2, 0x90, 0x32, 0x0a, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    manifest_sha256: [
        0x2f, 0x03, 0x5d, 0x89, 0xc2, 0xd4, 0x8b, 0xee, 0xe0, 0xc4, 0x56, 0xe2, 0x89, 0x67, 0x6e,
        0xb8, 0x47, 0x62, 0x08, 0x10, 0x88, 0x55, 0x0f, 0x95, 0xd6, 0x56, 0xdd, 0x07, 0x37, 0xe0,
        0x57, 0xff,
    ],
}];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrustSource {
    Compiled,
    Operator,
}

impl TrustSource {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Compiled => "compiled",
            Self::Operator => "operator",
        }
    }
}

pub(crate) fn compiled_pin(
    pins: &[ManifestPin],
    network: Network,
    height: u32,
    hash_le: &[u8; 32],
) -> Option<[u8; 32]> {
    pins.iter()
        .find(|pin| pin.network == network && pin.height == height && &pin.hash_le == hash_le)
        .map(|pin| pin.manifest_sha256)
}

/// Accepts a manifest digest only when a compiled pin or the operator vouches for it.
pub(crate) fn trust_root(
    digest: &[u8; 32],
    operator: Option<&[u8; 32]>,
    pin: Option<&[u8; 32]>,
) -> Result<TrustSource, BootstrapError> {
    let mismatch = |expected: &[u8; 32]| BootstrapError::ManifestDigestMismatch {
        expected: hex(expected),
        actual: hex(digest),
    };
    match (pin, operator) {
        (Some(pin), Some(operator)) if pin != operator => Err(BootstrapError::TrustConflict {
            pin: hex(pin),
            operator: hex(operator),
        }),
        (Some(pin), _) if pin == digest => Ok(TrustSource::Compiled),
        (Some(pin), _) => Err(mismatch(pin)),
        (None, Some(operator)) if operator == digest => Ok(TrustSource::Operator),
        (None, Some(operator)) => Err(mismatch(operator)),
        (None, None) => Err(BootstrapError::UntrustedManifest {
            digest: hex(digest),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: [u8; 32] = [1; 32];
    const OTHER: [u8; 32] = [2; 32];

    // RCV-18
    #[test]
    fn trust_root_covers_every_pin_and_operator_combination() {
        assert!(matches!(
            trust_root(&DIGEST, None, None),
            Err(BootstrapError::UntrustedManifest { .. })
        ));
        assert_eq!(
            trust_root(&DIGEST, Some(&DIGEST), None).ok(),
            Some(TrustSource::Operator)
        );
        assert!(matches!(
            trust_root(&DIGEST, Some(&OTHER), None),
            Err(BootstrapError::ManifestDigestMismatch { .. })
        ));
        assert_eq!(
            trust_root(&DIGEST, None, Some(&DIGEST)).ok(),
            Some(TrustSource::Compiled)
        );
        assert!(matches!(
            trust_root(&DIGEST, None, Some(&OTHER)),
            Err(BootstrapError::ManifestDigestMismatch { .. })
        ));
        assert_eq!(
            trust_root(&DIGEST, Some(&DIGEST), Some(&DIGEST)).ok(),
            Some(TrustSource::Compiled)
        );
        assert!(matches!(
            trust_root(&DIGEST, Some(&OTHER), Some(&DIGEST)),
            Err(BootstrapError::TrustConflict { .. })
        ));
    }

    #[test]
    fn compiled_pins_match_only_their_network_and_anchor() {
        let pins = [ManifestPin {
            network: Network::Regtest,
            height: 7,
            hash_le: [9; 32],
            manifest_sha256: DIGEST,
        }];
        assert_eq!(
            compiled_pin(&pins, Network::Regtest, 7, &[9; 32]),
            Some(DIGEST)
        );
        assert_eq!(compiled_pin(&pins, Network::Testnet4, 7, &[9; 32]), None);
        assert_eq!(compiled_pin(&pins, Network::Regtest, 8, &[9; 32]), None);
        assert_eq!(compiled_pin(&pins, Network::Regtest, 7, &[8; 32]), None);
        assert!(MANIFEST_PINS.is_empty());
    }
}
