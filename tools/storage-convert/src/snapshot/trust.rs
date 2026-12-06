use bitcoin_rs_consensus::primitives::Network;

use super::error::BootstrapError;
use super::manifest::hex;

pub(crate) struct ManifestPin {
    pub(crate) network: Network,
    pub(crate) height: u32,
    pub(crate) hash_le: [u8; 32],
    pub(crate) manifest_sha256: [u8; 32],
}

/// No network has a published snapshot yet; a pin comes with its own reviewed change.
pub(crate) const MANIFEST_PINS: &[ManifestPin] = &[];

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

    // RCV-17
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
