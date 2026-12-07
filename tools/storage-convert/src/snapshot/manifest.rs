use serde::{Deserialize, Serialize};

use super::error::BootstrapError;

pub(crate) const FORMAT: &str = "bitcoin-rs-state-snapshot";
pub(crate) const VERSION: u32 = 1;
pub(crate) const CHUNK_BYTES: u64 = 1 << 30;
pub(crate) const MAX_MANIFEST_BYTES: u64 = 1 << 20;
pub(crate) const MAX_CHUNKS: usize = 1_000;
pub(crate) const MANIFEST_FILE: &str = "manifest.json";
pub(crate) const CHUNKS_DIR: &str = "chunks";

pub(crate) const HEADERS: &str = "headers.dat";
pub(crate) const UTXO: &str = "utxo.dat";
pub(crate) const UNDO: &str = "undo.dat";
pub(crate) const TX_LOOKUP: &str = "txlookup-v1.dat";
pub(crate) const SCRIPT_HISTORY: &str = "scripthistory-v1.dat";

pub(crate) const CAP_TX_LOOKUP: &str = "tx_lookup";
pub(crate) const CAP_SCRIPT_HISTORY: &str = "script_history";
pub(crate) const CAP_SCRIPT_LIVE: &str = "script_live";

pub(crate) const ATTESTATION_FULL: &str = "full";
pub(crate) const ATTESTATION_ASSUME_VALID: &str = "assume_valid";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    pub(crate) format: String,
    pub(crate) version: u32,
    pub(crate) network: String,
    pub(crate) network_magic: String,
    pub(crate) genesis_hash: String,
    pub(crate) anchor: Anchor,
    pub(crate) storage: StorageFormat,
    pub(crate) provenance: Provenance,
    pub(crate) utxo: UtxoCommitment,
    pub(crate) coverage: Coverage,
    pub(crate) chunk_bytes: u64,
    pub(crate) artifacts: Vec<Artifact>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Anchor {
    pub(crate) height: u32,
    pub(crate) hash: String,
    pub(crate) chainwork: String,
    pub(crate) chain_tx_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StorageFormat {
    pub(crate) schema: u32,
    pub(crate) undo_codec: u32,
    pub(crate) index_format: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Provenance {
    pub(crate) exporter_attestation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UtxoCommitment {
    pub(crate) coins_count: u64,
    pub(crate) hash_serialized_3: String,
    pub(crate) muhash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Coverage {
    pub(crate) undo_floor: u32,
    pub(crate) indexes: Vec<IndexCoverage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IndexCoverage {
    pub(crate) capability: String,
    pub(crate) floor: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Artifact {
    pub(crate) name: String,
    pub(crate) bytes: u64,
    pub(crate) sha256: String,
    pub(crate) chunks: Vec<String>,
}

impl Manifest {
    pub(crate) fn to_canonical_bytes(&self) -> Result<Vec<u8>, BootstrapError> {
        sonic_rs::to_vec(self).map_err(BootstrapError::ManifestEncode)
    }

    /// Parses manifest bytes and refuses any byte that the canonical encoding would not write.
    pub(crate) fn parse_canonical(bytes: &[u8]) -> Result<Self, BootstrapError> {
        if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_MANIFEST_BYTES) {
            return Err(BootstrapError::ManifestTooLarge {
                max: MAX_MANIFEST_BYTES,
            });
        }
        let manifest: Self =
            sonic_rs::from_slice(bytes).map_err(BootstrapError::ManifestInvalid)?;
        if manifest.to_canonical_bytes()? != bytes {
            return Err(BootstrapError::NonCanonicalManifest);
        }
        Ok(manifest)
    }

    pub(crate) fn artifact(&self, name: &str) -> Option<&Artifact> {
        self.artifacts.iter().find(|artifact| artifact.name == name)
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn parse_hex32(field: &'static str, text: &str) -> Result<[u8; 32], BootstrapError> {
    let invalid = || BootstrapError::ManifestField {
        field,
        reason: "expected 64 lowercase hex characters".to_owned(),
    };
    if text.len() != 64
        || text
            .bytes()
            .any(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(invalid());
    }
    let mut out = [0_u8; 32];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        let text = core::str::from_utf8(pair).map_err(|_| invalid())?;
        *slot = u8::from_str_radix(text, 16).map_err(|_| invalid())?;
    }
    Ok(out)
}

pub(crate) fn display_hash(le: &[u8; 32]) -> String {
    let mut be = *le;
    be.reverse();
    hex(&be)
}

pub(crate) fn parse_display_hash(
    field: &'static str,
    text: &str,
) -> Result<[u8; 32], BootstrapError> {
    let mut le = parse_hex32(field, text)?;
    le.reverse();
    Ok(le)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Manifest {
        Manifest {
            format: FORMAT.to_owned(),
            version: VERSION,
            network: "regtest".to_owned(),
            network_magic: "fabfb5da".to_owned(),
            genesis_hash: "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
                .to_owned(),
            anchor: Anchor {
                height: 2,
                hash: "11".repeat(32),
                chainwork: "00".repeat(32),
                chain_tx_count: 3,
            },
            storage: StorageFormat {
                schema: 6,
                undo_codec: 2,
                index_format: 10,
            },
            provenance: Provenance {
                exporter_attestation: ATTESTATION_FULL.to_owned(),
            },
            utxo: UtxoCommitment {
                coins_count: 3,
                hash_serialized_3: "22".repeat(32),
                muhash: "33".repeat(32),
            },
            coverage: Coverage {
                undo_floor: 1,
                indexes: vec![IndexCoverage {
                    capability: CAP_TX_LOOKUP.to_owned(),
                    floor: 0,
                }],
            },
            chunk_bytes: CHUNK_BYTES,
            artifacts: vec![Artifact {
                name: HEADERS.to_owned(),
                bytes: 240,
                sha256: "44".repeat(32),
                chunks: vec!["44".repeat(32)],
            }],
        }
    }

    // RCV-17
    #[test]
    fn canonical_manifest_round_trips_and_has_one_encoding() -> Result<(), BootstrapError> {
        let manifest = sample();
        let bytes = manifest.to_canonical_bytes()?;
        assert!(bytes.starts_with(b"{\"format\":\"bitcoin-rs-state-snapshot\",\"version\":1,"));
        assert!(!bytes.contains(&b' ') && !bytes.contains(&b'\n'));
        assert_eq!(Manifest::parse_canonical(&bytes)?, manifest);
        Ok(())
    }

    // RCV-17
    #[test]
    fn whitespace_reordering_and_unknown_fields_are_refused() -> Result<(), BootstrapError> {
        let bytes = sample().to_canonical_bytes()?;
        let mut spaced = bytes.clone();
        spaced.push(b'\n');
        assert!(matches!(
            Manifest::parse_canonical(&spaced),
            Err(BootstrapError::NonCanonicalManifest)
        ));
        let text = String::from_utf8(bytes).map_err(|_| BootstrapError::NonCanonicalManifest)?;
        let reordered = text.replacen(
            "\"format\":\"bitcoin-rs-state-snapshot\",\"version\":1",
            "\"version\":1,\"format\":\"bitcoin-rs-state-snapshot\"",
            1,
        );
        assert!(matches!(
            Manifest::parse_canonical(reordered.as_bytes()),
            Err(BootstrapError::NonCanonicalManifest)
        ));
        let extra = text.replacen("\"version\":1,", "\"version\":1,\"tool\":\"x\",", 1);
        assert!(matches!(
            Manifest::parse_canonical(extra.as_bytes()),
            Err(BootstrapError::ManifestInvalid(_))
        ));
        Ok(())
    }
}
