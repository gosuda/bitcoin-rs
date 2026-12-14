use crate::script::eval::MAX_SCRIPT_ELEMENT_SIZE;
use crate::script::interpreter::ScriptError;

pub const MAX_PQ_SCRIPT_ELEMENT_SIZE: usize = 8_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PqScheme {
    MlDsa44,
    SlhDsaSha2_128s,
    Falcon512,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PqCheck {
    Push,
    Verify,
    Add,
}

impl PqScheme {
    #[must_use]
    pub(crate) const fn decode(opcode: u8) -> Option<(Self, PqCheck)> {
        let scheme = match opcode {
            0xd0..=0xd2 => Self::MlDsa44,
            0xd3..=0xd5 => Self::SlhDsaSha2_128s,
            0xd6..=0xd8 => Self::Falcon512,
            _ => return None,
        };
        let check = match (opcode - 0xd0) % 3 {
            0 => PqCheck::Push,
            1 => PqCheck::Verify,
            _ => PqCheck::Add,
        };
        Some((scheme, check))
    }

    #[must_use]
    pub(crate) const fn key_version(self) -> u8 {
        match self {
            Self::MlDsa44 => 1,
            Self::SlhDsaSha2_128s => 2,
            Self::Falcon512 => 3,
        }
    }

    #[must_use]
    pub(crate) const fn pubkey_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1_312,
            Self::SlhDsaSha2_128s => 32,
            Self::Falcon512 => 897,
        }
    }

    #[must_use]
    pub(crate) const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2_420,
            Self::SlhDsaSha2_128s => 7_856,
            Self::Falcon512 => 666,
        }
    }

    #[must_use]
    pub(crate) const fn validation_weight(self) -> i64 {
        match self {
            Self::MlDsa44 => 150,
            Self::SlhDsaSha2_128s => 1_100,
            Self::Falcon512 => 100,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PqLeaf {
    Disabled,
    Enabled(Verifiers, usize),
}

impl PqLeaf {
    pub(crate) fn enabled(checks: usize) -> Result<Self, ScriptError> {
        Verifiers::built()
            .map(|verifiers| Self::Enabled(verifiers, checks))
            .ok_or(ScriptError::PqVerifiersNotBuilt)
    }

    #[must_use]
    pub(crate) const fn max_element_size(self) -> usize {
        match self {
            Self::Disabled => MAX_SCRIPT_ELEMENT_SIZE,
            Self::Enabled(..) => MAX_PQ_SCRIPT_ELEMENT_SIZE,
        }
    }
}

#[cfg(feature = "p2mr-pqsig")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Verifiers(());

#[cfg(not(feature = "p2mr-pqsig"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verifiers {}

#[cfg(feature = "p2mr-pqsig")]
impl Verifiers {
    pub(crate) const fn built() -> Option<Self> {
        Some(Self(()))
    }

    #[must_use]
    pub(crate) fn verify(
        self,
        scheme: PqScheme,
        pubkey: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        match scheme {
            PqScheme::MlDsa44 => ml_dsa_44(pubkey, message, &[], signature),
            PqScheme::SlhDsaSha2_128s => slh_dsa_sha2_128s(pubkey, message, &[], signature),
            PqScheme::Falcon512 => falcon_512(pubkey, message, signature),
        }
    }
}

#[cfg(not(feature = "p2mr-pqsig"))]
impl Verifiers {
    pub(crate) const fn built() -> Option<Self> {
        None
    }

    pub(crate) fn verify(self, _: PqScheme, _: &[u8], _: &[u8], _: &[u8]) -> bool {
        match self {}
    }
}

#[cfg(feature = "p2mr-pqsig")]
fn ml_dsa_44(pubkey: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    use ml_dsa::{EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa44>::try_from(pubkey) else {
        return false;
    };
    let Ok(signature) = Signature::<MlDsa44>::try_from(signature) else {
        return false;
    };
    VerifyingKey::<MlDsa44>::decode(&encoded).verify_with_context(message, context, &signature)
}

#[cfg(feature = "p2mr-pqsig")]
fn slh_dsa_sha2_128s(pubkey: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    use slh_dsa::{Sha2_128s, Signature, VerifyingKey};
    let Ok(key) = VerifyingKey::<Sha2_128s>::try_from(pubkey) else {
        return false;
    };
    let Ok(signature) = Signature::<Sha2_128s>::try_from(signature) else {
        return false;
    };
    key.try_verify_with_context(message, context, &signature)
        .is_ok()
}

#[cfg(feature = "p2mr-pqsig")]
fn falcon_512(pubkey: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use fn_dsa_vrfy::{DOMAIN_NONE, HASH_ID_ORIGINAL_FALCON, VerifyingKey as _, VerifyingKey512};
    VerifyingKey512::decode(pubkey)
        .is_some_and(|key| key.verify(signature, &DOMAIN_NONE, &HASH_ID_ORIGINAL_FALCON, message))
}

#[cfg(all(test, feature = "p2mr-pqsig"))]
mod tests {
    #![expect(clippy::expect_used, reason = "test assertions")]

    use std::path::PathBuf;

    use bitcoin::hex::FromHex as _;
    use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _, Value};

    use super::{PqScheme, Verifiers, falcon_512, ml_dsa_44, slh_dsa_sha2_128s};

    fn load(name: &str) -> Value {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/consensus/vectors")
            .join(name);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
        sonic_rs::from_str(&text)
            .unwrap_or_else(|error| panic!("parsing {}: {error}", path.display()))
    }

    fn bytes(value: &Value) -> Vec<u8> {
        Vec::from_hex(value.as_str().expect("hex string")).expect("valid hex")
    }

    fn verifiers() -> Verifiers {
        Verifiers::built().expect("the p2mr-pqsig feature builds the verifiers")
    }

    type ContextVerify = fn(&[u8], &[u8], &[u8], &[u8]) -> bool;

    fn acvp_mismatches(name: &str, verify: ContextVerify) -> Vec<String> {
        let vectors = load(name);
        let tests = vectors["tests"].as_array().expect("tests");
        assert!(!tests.is_empty(), "{name} must not be vacuous");
        tests
            .iter()
            .filter_map(|case| {
                let want = case["testPassed"].as_bool().expect("testPassed");
                let got = verify(
                    &bytes(&case["pk"]),
                    &bytes(&case["message"]),
                    &bytes(&case["context"]),
                    &bytes(&case["signature"]),
                );
                (got != want).then(|| {
                    format!(
                        "{name} tc{}: got {got}, want {want} ({})",
                        case["tcId"].as_u64().expect("tcId"),
                        case["reason"].as_str().expect("reason")
                    )
                })
            })
            .collect()
    }

    // SCR-07
    #[test]
    fn nist_acvp_signature_verification_vectors_pass() {
        let mut mismatches = acvp_mismatches("acvp-ml-dsa-44-sigver.json", ml_dsa_44);
        mismatches.extend(acvp_mismatches(
            "acvp-slh-dsa-sha2-128s-sigver.json",
            slh_dsa_sha2_128s,
        ));
        assert!(
            mismatches.is_empty(),
            "ACVP mismatches:\n{}",
            mismatches.join("\n")
        );
    }

    struct DraftSignature {
        id: String,
        scheme: PqScheme,
        pubkey: Vec<u8>,
        message: Vec<u8>,
        signature: Vec<u8>,
    }

    fn scheme_named(name: &str) -> PqScheme {
        match name {
            "ML-DSA-44" => PqScheme::MlDsa44,
            "SLH-DSA-SHA2-128s" => PqScheme::SlhDsaSha2_128s,
            "Falcon-512" => PqScheme::Falcon512,
            other => panic!("unknown draft scheme {other}"),
        }
    }

    fn witness_signature(tx_hex: &Value) -> Vec<u8> {
        let tx: crate::primitives::Tx =
            crate::primitives::deserialize(&bytes(tx_hex)).expect("draft transaction decodes");
        tx.inputs[0]
            .witness
            .iter()
            .next()
            .expect("signature element")
            .to_vec()
    }

    fn valid_draft_signatures() -> &'static [DraftSignature] {
        static VALID: std::sync::LazyLock<Vec<DraftSignature>> = std::sync::LazyLock::new(|| {
            let vectors = load("p2mr-pq-draft-vectors.json");
            let valid: Vec<DraftSignature> = vectors["vectors"]
                .as_array()
                .expect("vectors")
                .iter()
                .filter(|case| {
                    case["flags"].as_str() == Some("P2SH,WITNESS,TAPROOT,P2MR,P2MR_PQSIG")
                        && case["expected"].as_str() == Some("OK")
                })
                .filter_map(|case| {
                    let scheme = scheme_named(case["scheme"].as_str()?);
                    let mut signature = witness_signature(&case["tx"]);
                    signature.truncate(scheme.signature_len());
                    Some(DraftSignature {
                        id: case["id"].as_str().expect("id").to_owned(),
                        scheme,
                        pubkey: bytes(&case["pubkey"]),
                        message: bytes(&case["sighash"]),
                        signature,
                    })
                })
                .collect();
            assert_eq!(valid.len(), 6, "two valid draft signatures per scheme");
            valid
        });
        &VALID
    }

    fn verify(entry: &DraftSignature) -> bool {
        let verified = verifiers().verify(
            entry.scheme,
            &entry.pubkey,
            &entry.message,
            &entry.signature,
        );
        if std::env::var_os("BITCOIN_RS_PQ_ORACLE").is_some() {
            use bitcoin::hex::DisplayHex as _;
            println!(
                "PQVERIFY {} {} {} {} {} {}",
                entry.id,
                entry.scheme.key_version(),
                entry.pubkey.as_hex(),
                entry.message.as_hex(),
                entry.signature.as_hex(),
                u8::from(verified)
            );
        }
        verified
    }

    // SCR-07
    #[test]
    fn one_changed_key_message_or_signature_bit_fails_each_valid_signature() {
        let mut accepted = Vec::new();
        for entry in valid_draft_signatures() {
            assert!(verify(entry), "{}", entry.id);
            for (part, len) in [
                ("public key", entry.pubkey.len()),
                ("message", entry.message.len()),
                ("signature", entry.signature.len()),
            ] {
                for position in [0, len / 2, len - 1] {
                    let mut mutated = DraftSignature {
                        id: entry.id.clone(),
                        scheme: entry.scheme,
                        pubkey: entry.pubkey.clone(),
                        message: entry.message.clone(),
                        signature: entry.signature.clone(),
                    };
                    let target = match part {
                        "public key" => &mut mutated.pubkey,
                        "message" => &mut mutated.message,
                        _ => &mut mutated.signature,
                    };
                    target[position] ^= 0x01;
                    if verify(&mutated) {
                        accepted.push(format!("{} {part} byte {position}", entry.id));
                    }
                }
            }
        }
        assert!(
            accepted.is_empty(),
            "mutations accepted:\n{}",
            accepted.join("\n")
        );
    }

    // SCR-07
    #[test]
    fn falcon_verification_needs_the_exact_header_bytes() {
        let entry = valid_draft_signatures()
            .iter()
            .find(|entry| entry.scheme == PqScheme::Falcon512)
            .expect("a valid Falcon vector");
        assert_eq!(entry.pubkey[0], 0x09);
        assert_eq!(entry.signature[0], 0x39);
        assert!(falcon_512(&entry.pubkey, &entry.message, &entry.signature));
        for header in [0x29, 0x3a, 0x49, 0x59] {
            let mut signature = entry.signature.clone();
            signature[0] = header;
            assert!(
                !falcon_512(&entry.pubkey, &entry.message, &signature),
                "signature header {header:#04x}"
            );
        }
        let mut pubkey = entry.pubkey.clone();
        pubkey[0] = 0x0a;
        assert!(!falcon_512(&pubkey, &entry.message, &entry.signature));
    }
}
