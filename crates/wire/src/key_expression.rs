use core::cell::OnceCell;
use core::fmt;
use std::collections::BTreeSet;

use bitcoin::bip32::{ChildNumber, Fingerprint, KeySource};
use bitcoin::secp256k1::{Secp256k1, SignOnly};
use bitcoin::{Network, NetworkKind};
use miniscript::descriptor::{DescriptorPublicKey, DescriptorSecretKey, SinglePubKey, Wildcard};

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyExpressionError {
    #[error("invalid key or origin")]
    InvalidKey,
    #[error("uncompressed keys are not allowed")]
    Uncompressed,
    #[error("key belongs to another network")]
    WrongNetwork,
    #[error("invalid BIP32 derivation")]
    InvalidDerivation,
    #[error("invalid musig() expression")]
    InvalidMusig,
    #[error("unexpected characters after musig() expression")]
    TrailingCharacters,
    #[error("incompatible multipath branches")]
    IncompatibleBranches,
}

#[derive(Debug)]
pub struct KeyExpression {
    keys: Vec<Key>,
    aggregate: Option<Derivation>,
    branches: usize,
}

#[derive(Debug)]
struct Key {
    root: DescriptorPublicKey,
    path: Derivation,
    was_private: bool,
}

#[derive(Debug)]
struct Derivation {
    fixed: Vec<ChildNumber>,
    alternatives: Option<(usize, Vec<ChildNumber>)>,
    wildcard: Wildcard,
    apostrophe: bool,
}

/// Parses one local P2TR key expression, not a descriptor or a checksummed string.
/// Private inputs are converted to public roots, never returned or stored.
/// A hardened suffix is preserved, not derived.
pub fn parse_pubkey(text: &str, network: Network) -> Result<KeyExpression, KeyExpressionError> {
    use KeyExpressionError::*;

    let (keys, suffix) = if let Some(body) = text.strip_prefix("musig(") {
        let (keys, suffix) = body.split_once(')').ok_or(InvalidMusig)?;
        if keys.is_empty() || keys.contains('(') || suffix.contains(')') {
            return Err(InvalidMusig);
        }
        if !suffix.is_empty() && !suffix.starts_with('/') {
            return Err(TrailingCharacters);
        }
        (keys, Some(suffix))
    } else {
        if text.contains(',') {
            return Err(InvalidKey);
        }
        (text, None)
    };

    let secp = OnceCell::new();
    let network = NetworkKind::from(network);
    let mut branches = 1;
    let mut parsed = Vec::new();
    for text in keys.split(',') {
        let mut key = Key::parse(text, network, &secp)?;
        if let DescriptorPublicKey::Single(single) = &mut key.root {
            match single.key {
                SinglePubKey::XOnly(_) if suffix.is_some() => return Err(InvalidMusig),
                SinglePubKey::FullKey(pk) if key.was_private && suffix.is_none() => {
                    single.key = SinglePubKey::XOnly(pk.inner.x_only_public_key().0);
                }
                _ => {}
            }
        }
        if let Some((_, choices)) = &key.path.alternatives {
            if branches != 1 && branches != choices.len() {
                return Err(IncompatibleBranches);
            }
            branches = choices.len();
        }
        parsed.push(key);
    }

    let mut expression = KeyExpression {
        keys: parsed,
        aggregate: None,
        branches,
    };
    if let Some(suffix) = suffix {
        if !suffix.is_empty()
            && (!expression.is_bip32() || expression.is_range() || suffix.contains(['h', '\'']))
        {
            return Err(InvalidMusig);
        }
        let path = Derivation::parse("", suffix, 0)?;
        if let Some((_, choices)) = &path.alternatives {
            if branches != 1 {
                return Err(IncompatibleBranches);
            }
            expression.branches = choices.len();
        }
        expression.aggregate = Some(path);
    }
    Ok(expression)
}

impl KeyExpression {
    /// Only an explicit origin on the expression itself counts, not a participant's origin.
    pub fn origin(&self) -> Option<&KeySource> {
        if self.aggregate.is_some() {
            return None;
        }
        match &self.keys.first()?.root {
            DescriptorPublicKey::Single(key) => key.origin.as_ref(),
            DescriptorPublicKey::XPub(key) => key.origin.as_ref(),
            DescriptorPublicKey::MultiXPub(key) => key.origin.as_ref(),
        }
    }

    pub fn is_bip32(&self) -> bool {
        self.keys
            .iter()
            .all(|key| key.root.xkey_network().is_some())
    }

    pub fn is_range(&self) -> bool {
        self.aggregate
            .iter()
            .chain(self.keys.iter().map(|key| &key.path))
            .any(|path| path.wildcard != Wildcard::None)
    }

    pub fn key_count(&self) -> usize {
        self.keys.len() + usize::from(self.aggregate.is_some())
    }

    pub fn has_private_keys(&self) -> bool {
        self.keys.iter().any(|key| key.was_private)
    }

    /// Yields one public expression per branch in input order. Participant paths
    /// advance together, never as a Cartesian product.
    pub fn public_keys(&self) -> impl ExactSizeIterator<Item = String> + '_ {
        (0..self.branches).map(|branch| {
            fmt::from_fn(|f| {
                if self.aggregate.is_some() {
                    f.write_str("musig(")?;
                }
                for (index, key) in self.keys.iter().enumerate() {
                    if index != 0 {
                        f.write_str(",")?;
                    }
                    if key.path.apostrophe {
                        write!(f, "{}", key.root)?;
                    } else {
                        f.write_str(&key.root.to_string().replace('\'', "h"))?;
                    }
                    key.path.write_branch(f, branch)?;
                }
                if let Some(path) = &self.aggregate {
                    f.write_str(")")?;
                    path.write_branch(f, branch)?;
                }
                Ok(())
            })
            .to_string()
        })
    }
}

impl Key {
    fn parse(
        text: &str,
        network: NetworkKind,
        secp: &OnceCell<Secp256k1<SignOnly>>,
    ) -> Result<Self, KeyExpressionError> {
        use KeyExpressionError::*;

        let start = text.find(']').map_or(0, |i| i + 1);
        let token = text[start..].split('/').next().unwrap_or_default();
        if token.is_empty() || token.len() > 130 {
            return Err(InvalidKey);
        }
        let (base, suffix) = text.split_at(start + token.len());
        let (root, was_private) = if let Ok(key) = base.parse::<DescriptorPublicKey>() {
            (key, false)
        } else {
            let secret = base
                .parse::<DescriptorSecretKey>()
                .map_err(|_| InvalidKey)?;
            let payload = bitcoin::base58::decode_check(token).map_err(|_| InvalidKey)?;
            match &secret {
                DescriptorSecretKey::Single(key) if key.key.network != network => {
                    return Err(WrongNetwork);
                }
                DescriptorSecretKey::Single(key) if !key.key.compressed => {
                    return Err(Uncompressed);
                }
                DescriptorSecretKey::Single(_) if payload.last() != Some(&1) => {
                    return Err(InvalidKey);
                }
                DescriptorSecretKey::XPrv(_) if payload.get(45) != Some(&0) => {
                    return Err(InvalidKey);
                }
                _ => {}
            }
            let public = secret
                .to_public(secp.get_or_init(Secp256k1::signing_only))
                .map_err(|_| InvalidKey)?;
            (public, true)
        };
        let depth = match &root {
            DescriptorPublicKey::Single(key) => {
                if matches!(key.key, SinglePubKey::FullKey(pk) if !pk.compressed) {
                    return Err(Uncompressed);
                }
                if !suffix.is_empty() {
                    return Err(InvalidDerivation);
                }
                0
            }
            DescriptorPublicKey::XPub(key) => {
                let xpub = &key.xkey;
                if xpub.network != network {
                    return Err(WrongNetwork);
                }
                if xpub.depth == 0
                    && (xpub.parent_fingerprint != Fingerprint::default()
                        || u32::from(xpub.child_number) != 0)
                {
                    return Err(InvalidKey);
                }
                xpub.depth
            }
            DescriptorPublicKey::MultiXPub(_) => return Err(InvalidKey),
        };
        Ok(Self {
            root,
            path: Derivation::parse(&text[..start], suffix, depth)?,
            was_private,
        })
    }
}

impl Derivation {
    fn parse(origin: &str, suffix: &str, depth: u8) -> Result<Self, KeyExpressionError> {
        use KeyExpressionError::InvalidDerivation;

        if origin.contains('+') || suffix.contains('+') {
            return Err(InvalidDerivation);
        }
        let (steps, wildcard) = match suffix.rsplit_once('/') {
            Some((steps, "*")) => (steps, Wildcard::Unhardened),
            Some((steps, "*h" | "*'")) => (steps, Wildcard::Hardened),
            _ => (suffix, Wildcard::None),
        };
        let mut depth = depth
            .checked_add(u8::from(wildcard != Wildcard::None))
            .ok_or(InvalidDerivation)?;
        let mut fixed = Vec::new();
        let mut alternatives = None;
        for step in steps.split('/').skip(1) {
            depth = depth.checked_add(1).ok_or(InvalidDerivation)?;
            let Some(values) = step.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
                fixed.push(step.parse().map_err(|_| InvalidDerivation)?);
                continue;
            };
            if alternatives.is_some() {
                return Err(InvalidDerivation);
            }
            let mut seen = BTreeSet::new();
            let mut choices = Vec::new();
            for value in values.split(';') {
                let child = value.parse().map_err(|_| InvalidDerivation)?;
                if !seen.insert(child) {
                    return Err(InvalidDerivation);
                }
                choices.push(child);
            }
            if choices.len() < 2 {
                return Err(InvalidDerivation);
            }
            alternatives = Some((fixed.len(), choices));
        }
        let marker = |s: &str| s.rfind(['h', '\'']).map(|i| s.as_bytes()[i]);
        let apostrophe = marker(steps)
            .or_else(|| marker(&suffix[steps.len()..]))
            .or_else(|| marker(origin))
            != Some(b'h');
        Ok(Self {
            fixed,
            alternatives,
            wildcard,
            apostrophe,
        })
    }

    fn write_branch(&self, f: &mut fmt::Formatter<'_>, branch: usize) -> fmt::Result {
        let (prefix, choice, suffix) = match &self.alternatives {
            Some((index, choices)) => {
                let (prefix, suffix) = self.fixed.split_at(*index);
                (prefix, Some(&choices[branch]), suffix)
            }
            None => (self.fixed.as_slice(), None, &[][..]),
        };
        for child in prefix.iter().chain(choice).chain(suffix) {
            if self.apostrophe {
                write!(f, "/{child}")?;
            } else {
                write!(f, "/{child:#}")?;
            }
        }
        match self.wildcard {
            Wildcard::Hardened if self.apostrophe => f.write_str("/*'"),
            wildcard => write!(f, "{wildcard}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::Network;

    use super::{KeyExpressionError, parse_pubkey};

    const MAIN: Network = Network::Bitcoin;
    const XPUB: &str = "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL";
    const XPUB2: &str = "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y";
    const XPRV: &str = "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc";
    const PUB: &str = "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
    const XONLY: &str = "a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
    const WIF: &str = "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1";
    const ORIGIN: &str = "[deadbeef/0h/0h/0]";

    #[test]
    fn standalone_keys_expose_only_the_core_public_form() -> Result<(), KeyExpressionError> {
        for (input, public, bip32) in [
            (PUB, PUB, false),
            (XONLY, XONLY, false),
            (WIF, XONLY, false),
            (XPUB, XPUB, true),
            (XPRV, XPUB, true),
        ] {
            let key = parse_pubkey(input, MAIN)?;
            assert!(key.public_keys().eq([public]));
            assert_eq!(key.has_private_keys(), input != public);
            assert_eq!(key.is_bip32(), bip32);
            assert!(!key.is_range());
            assert_eq!(key.key_count(), 1);
            assert!(key.origin().is_none());
            if input != public {
                assert!(!format!("{key:?}").contains(input));
            }
        }
        Ok(())
    }

    #[test]
    fn explicit_origin_is_separate_from_the_derivation() -> Result<(), KeyExpressionError> {
        for (root, suffix) in [(PUB, ""), (XPUB, "/0/*")] {
            let text = format!("{ORIGIN}{root}{suffix}");
            let key = parse_pubkey(&text, MAIN)?;
            let Some((fingerprint, path)) = key.origin() else {
                panic!("explicit origin missing");
            };
            assert_eq!(fingerprint.as_bytes(), &[0xde, 0xad, 0xbe, 0xef]);
            assert!(
                path.into_iter()
                    .copied()
                    .map(u32::from)
                    .eq([1 << 31, 1 << 31, 0])
            );
            assert!(key.public_keys().eq([text]));
            assert_eq!(key.is_range(), !suffix.is_empty());
        }
        Ok(())
    }

    #[test]
    fn branches_preserve_order_and_do_not_imply_a_range() -> Result<(), KeyExpressionError> {
        let key = parse_pubkey(&format!("{ORIGIN}{XPUB}/<0;1>/*"), MAIN)?;
        assert!(key.is_bip32() && key.is_range());
        assert!(
            key.public_keys()
                .eq([format!("{ORIGIN}{XPUB}/0/*"), format!("{ORIGIN}{XPUB}/1/*"),])
        );
        let key = parse_pubkey(&format!("{XPRV}/9'/<4;2'>/5"), MAIN)?;
        assert!(!key.is_range());
        assert!(key.origin().is_none());
        assert!(
            key.public_keys()
                .eq([format!("{XPUB}/9'/4/5"), format!("{XPUB}/9'/2'/5")])
        );
        Ok(())
    }

    #[test]
    fn musig_counts_the_aggregate_and_keeps_participant_parity() -> Result<(), KeyExpressionError> {
        for (second, public, bip32) in [(XPUB2, XPUB2, true), (PUB, PUB, false), (WIF, PUB, false)]
        {
            let key = parse_pubkey(&format!("musig({ORIGIN}{XPUB},{second})"), MAIN)?;
            assert_eq!(key.is_bip32(), bip32);
            assert_eq!(key.has_private_keys(), second == WIF);
            assert_eq!(key.key_count(), 3);
            assert!(key.origin().is_none());
            assert!(!key.is_range());
            assert!(
                key.public_keys()
                    .eq([format!("musig({ORIGIN}{XPUB},{public})")])
            );
        }
        Ok(())
    }

    #[test]
    fn musig_zips_branches_and_reuses_fixed_participants() -> Result<(), KeyExpressionError> {
        let keys = format!("musig({XPRV}/<1;0>/*,{XPUB2}/<2;3>,{PUB})");
        let key = parse_pubkey(&keys, MAIN)?;
        assert!(key.has_private_keys() && key.is_range());
        assert!(key.public_keys().eq([
            format!("musig({XPUB}/1/*,{XPUB2}/2,{PUB})"),
            format!("musig({XPUB}/0/*,{XPUB2}/3,{PUB})"),
        ]));
        let key = parse_pubkey(&format!("musig({XPUB},{XPUB2})/7/<3;2>/*"), MAIN)?;
        assert!(key.is_range() && key.is_bip32());
        assert!(key.public_keys().eq([
            format!("musig({XPUB},{XPUB2})/7/3/*"),
            format!("musig({XPUB},{XPUB2})/7/2/*"),
        ]));
        Ok(())
    }

    #[test]
    fn musig_rejects_unconsumed_text_after_the_closing_parenthesis() {
        for suffix in ["unexpected_chars", " ", "junk/0/*", "#checksum"] {
            let input = format!("musig({XPUB},{XPUB2}){suffix}");
            assert!(matches!(
                parse_pubkey(&input, MAIN),
                Err(KeyExpressionError::TrailingCharacters)
            ));
        }
    }

    #[test]
    fn malformed_keys_never_escape_in_errors() {
        for input in [
            "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235",
            "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss",
        ] {
            assert!(matches!(
                parse_pubkey(input, MAIN),
                Err(KeyExpressionError::Uncompressed)
            ));
        }
        let invalid_wif = "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY2";
        for input in [
            invalid_wif.to_owned(),
            format!("musig({XPRV},{invalid_wif})"),
        ] {
            let Err(error) = parse_pubkey(&input, MAIN) else {
                panic!("invalid WIF accepted");
            };
            assert_eq!(error, KeyExpressionError::InvalidKey);
            let message = format!("{error} {error:?}");
            assert!(!message.contains(invalid_wif) && !message.contains(XPRV));
        }
        for input in [WIF, XPUB, XPRV] {
            assert!(matches!(
                parse_pubkey(input, Network::Regtest),
                Err(KeyExpressionError::WrongNetwork)
            ));
        }
    }

    #[test]
    fn bip32_depth_counts_a_wildcard_or_a_branch_as_one_step() -> Result<(), KeyExpressionError> {
        for root in [XPUB, XPRV] {
            let mut payload = bitcoin::base58::decode_check(root)
                .unwrap_or_else(|_| panic!("invalid Core vector"));
            payload[4] = 254;
            let parent = bitcoin::base58::encode_check(&payload);
            let branches = parse_pubkey(&format!("{ORIGIN}{parent}/<1;2;3>"), MAIN)?;
            assert_eq!(branches.public_keys().len(), 3);
            assert!(parse_pubkey(&format!("{parent}/*"), MAIN)?.is_range());
            for suffix in ["/<0;1>/*", "/1/2", "/0/*h"] {
                assert!(matches!(
                    parse_pubkey(&format!("{parent}{suffix}"), MAIN),
                    Err(KeyExpressionError::InvalidDerivation)
                ));
            }
            payload[4] = 255;
            let leaf = bitcoin::base58::encode_check(&payload);
            for suffix in ["/1", "/*", "/<2;3>"] {
                assert!(matches!(
                    parse_pubkey(&format!("{leaf}{suffix}"), MAIN),
                    Err(KeyExpressionError::InvalidDerivation)
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn a_valid_checksum_does_not_replace_the_private_key_marker() {
        for (input, offset, invalid_marker) in [(WIF, 33, 2), (XPRV, 45, 1)] {
            let mut payload = bitcoin::base58::decode_check(input)
                .unwrap_or_else(|_| panic!("invalid Core vector"));
            payload[offset] = invalid_marker;
            let encoded = bitcoin::base58::encode_check(&payload);
            assert!(matches!(
                parse_pubkey(&encoded, MAIN),
                Err(KeyExpressionError::InvalidKey)
            ));
        }
    }

    #[test]
    fn invalid_paths_and_musig_combinations_fail_as_a_whole() {
        for input in [
            format!("{XPUB}/<0;00>"),
            format!("{XPUB}/<0;1>/<2;3>"),
            format!("{XPUB}/<0>"),
            format!("{XPUB}/*/1"),
            format!("{XPUB}/2147483648"),
            format!("{XPUB}/+1"),
            format!("[deadbeef/+1]{XPUB}"),
            format!("{PUB}/1"),
            format!("[deadbeef/<0;1>]{XPUB}"),
            format!("musig({XONLY})"),
            format!("musig({XPUB},)"),
            format!("musig(musig({PUB}))"),
            format!("{ORIGIN}musig({XPUB})"),
            format!("musig({XPUB},{PUB})/0"),
            format!("musig({XPUB}/*,{XPUB2})/0"),
            format!("musig({XPUB}/<0;1>,{XPUB2})/<2;3>"),
            format!("musig({XPUB}/<0;1>,{XPUB2}/<2;3;4>)"),
            format!("musig({XPUB},{XPUB2})/0h/*"),
            format!("musig({XPUB},{XPUB2})/<1;2'>"),
            format!("musig({XPUB},{XPUB2})/*h"),
            format!("musig({XPUB},{XPUB2})/"),
            "musig()".to_owned(),
        ] {
            assert!(parse_pubkey(&input, MAIN).is_err(), "accepted {input}");
        }
    }
}
