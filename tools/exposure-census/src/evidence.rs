use std::borrow::Cow;
use std::sync::LazyLock;

use bitcoin_hashes::hash160;
use bitcoin_rs_consensus::primitives::{TxIn, tapleaf_hash};
use bitcoin_rs_consensus::script::{Instruction, instructions, is_p2sh, is_p2tr, witness_program};
use hashbrown::HashSet;
use secp256k1::{Parity, XOnlyPublicKey};
use sha2::{Digest, Sha256};

use crate::classify::{sec_key, spend_discloses, x_key};

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct Disclosures {
    keys: HashSet<XOnlyPublicKey>,
    scripts: HashSet<Vec<u8>>,
    leaves: HashSet<(u8, Vec<u8>, Vec<[u8; 32]>)>,
    spent_scripts: HashSet<Vec<u8>>,
}

fn hash160(data: &[u8]) -> [u8; 20] {
    hash160::Hash::hash(data).to_byte_array()
}

fn push_item(op: Instruction<'_>) -> Option<Cow<'_, [u8]>> {
    match op {
        Instruction::PushBytes(bytes) => Some(Cow::Borrowed(bytes)),
        Instruction::Op(0x4f) => Some(Cow::Owned(vec![0x81])),
        Instruction::Op(n @ 0x51..=0x60) => Some(Cow::Owned(vec![n - 0x50])),
        _ => None,
    }
}

impl Disclosures {
    fn key(&mut self, bytes: &[u8], x_only: bool) {
        let point = if x_only && bytes.len() == 32 {
            x_key(bytes)
        } else {
            sec_key(bytes)
        };
        if let Some(key) = point {
            self.keys.insert(key);
        }
    }

    fn pushes(&mut self, script: &[u8], x_only: bool) {
        for op in instructions(script).map_while(Result::ok) {
            if let Instruction::PushBytes(data) = op {
                self.key(data, x_only);
            }
        }
    }

    pub(crate) fn output(&mut self, script: &[u8]) {
        self.pushes(script, false);
        if is_p2tr(script) {
            self.key(&script[2..], true);
        }
    }

    fn script(&mut self, bytes: &[u8]) {
        if !self.scripts.contains(bytes) {
            self.scripts.insert(bytes.to_vec());
            self.key(bytes, false);
            self.pushes(bytes, false);
        }
    }

    fn leaf(&mut self, version: u8, script: &[u8], path: Vec<[u8; 32]>) {
        if self.leaves.insert((version, script.to_vec(), path)) {
            self.key(script, false);
            self.pushes(script, true);
        }
    }

    pub(crate) fn input(&mut self, input: &TxIn, prevout: Option<&[u8]>) {
        self.pushes(&input.script_sig, false);
        for item in input.witness.iter() {
            self.key(item, false);
        }
        let Some(spent) = prevout else { return };
        let mut program = Cow::Borrowed(spent);
        if is_p2sh(spent) {
            let redeem = instructions(&input.script_sig)
                .map_while(Result::ok)
                .filter_map(push_item)
                .filter(|data| hash160(data) == spent[2..22])
                .last();
            let Some(redeem) = redeem else { return };
            self.script(&redeem);
            program = redeem;
        }
        match witness_program(&program) {
            Some((0, digest)) if digest.len() == 32 => {
                if let Some(wscript) = input.witness.last()
                    && &Sha256::digest(wscript)[..] == digest
                {
                    self.script(wscript);
                }
            }
            Some((v @ (1 | 2), bytes)) if bytes.len() == 32 && !is_p2sh(spent) => {
                let witness = &input.witness;
                let mut n = witness.len();
                if n >= 2 && witness[n - 1].first() == Some(&0x50) {
                    n -= 1;
                }
                if n < 2 {
                    return;
                }
                let control = &witness[n - 1];
                let base = if v == 1 { 33 } else { 1 };
                let Some(nodes) = control.get(base..) else {
                    return;
                };
                let (path, remainder) = nodes.as_chunks::<32>();
                if !remainder.is_empty() || path.len() > 128 || (v == 2 && control[0] & 1 == 0) {
                    return;
                }
                if v == 1 {
                    self.key(&control[1..33], true);
                }
                self.leaf(control[0] & 0xfe, &witness[n - 2], path.to_vec());
                for item in witness.iter().take(n - 2) {
                    if item.len() == 32 {
                        self.key(item, true);
                    }
                }
            }
            _ => {}
        }
    }

    pub(crate) fn confirmed_spend(&mut self, script: &[u8]) {
        if spend_discloses(script) {
            self.spent_scripts.insert(script.to_vec());
        }
    }

    pub(crate) fn visit_matches<E>(
        &self,
        mut emit: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        for key in &self.keys {
            for parity in [Parity::Even, Parity::Odd] {
                let point = key.public_key(parity);
                let compressed = point.serialize();
                let mut full = point.serialize_uncompressed();
                let mut key_hash = |encoding: &[u8]| {
                    let digest = hash160(encoding);
                    emit(&[&[0x76, 0xa9, 0x14], digest.as_slice(), &[0x88, 0xac]].concat())?;
                    let witness = [&[0x00, 0x14], digest.as_slice()].concat();
                    emit(&witness)?;
                    emit(&p2sh(&witness))
                };
                key_hash(&compressed)?;
                key_hash(&full)?;
                full[0] = 6 | (full[64] & 1);
                key_hash(&full)?;
            }
        }
        for script in &self.scripts {
            let witness = [&[0x00, 0x20], Sha256::digest(script).as_slice()].concat();
            emit(&p2sh(script))?;
            emit(&witness)?;
            emit(&p2sh(&witness))?;
        }
        for (version, script, path) in &self.leaves {
            let mut root = tapleaf_hash(*version, script).to_le_bytes();
            emit(&[&[0x52, 0x20], root.as_slice()].concat())?;
            for sibling in path {
                static TAG: LazyLock<sha2::digest::Output<Sha256>> =
                    LazyLock::new(|| Sha256::digest(b"TapBranch"));
                let (left, right) = if root <= *sibling {
                    (&root, sibling)
                } else {
                    (sibling, &root)
                };
                root = Sha256::new()
                    .chain_update(*TAG)
                    .chain_update(*TAG)
                    .chain_update(left)
                    .chain_update(right)
                    .finalize()
                    .into();
                emit(&[&[0x52, 0x20], root.as_slice()].concat())?;
            }
        }
        for script in &self.spent_scripts {
            emit(script)?;
        }
        Ok(())
    }
}

fn p2sh(script: &[u8]) -> Vec<u8> {
    [&[0xa9, 0x14], hash160(script).as_slice(), &[0x87]].concat()
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "invalid or missing pinned vector data must fail the test"
    )]
    use super::*;
    use crate::classify::{Classification, Level, classify_output};
    use bitcoin_rs_consensus::primitives::{
        Tx, deserialize,
        hex::{hex_decode, hex_decode_array, hex_encode},
    };
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Vectors {
        script_vectors: Vec<Case>,
        history_vectors: Vec<Case>,
        classification_vectors: Vec<Case>,
        extraction_vectors: Vec<Extraction>,
    }
    #[derive(Deserialize)]
    struct Case {
        id: String,
        script_pubkey: String,
        expected: Level,
        evidence: History,
        expected_p2mr_pre_activation: Option<bool>,
        #[serde(default)]
        classifications: Vec<Target>,
    }
    #[derive(Deserialize)]
    struct Target {
        script_pubkey: String,
        expected: Level,
    }
    #[derive(Deserialize)]
    struct Leaf {
        version: u8,
        script: String,
        path: Vec<String>,
    }
    #[derive(Deserialize)]
    struct History {
        published_keys: Vec<String>,
        revealed_scripts: Vec<String>,
        revealed_leaves: Vec<Leaf>,
        own_spend_count: Option<u64>,
        complete: bool,
        bip360_active: bool,
    }
    #[derive(Deserialize)]
    struct Extraction {
        id: String,
        tx: String,
        prevout_scripts: Vec<Option<String>>,
        expected_evidence: History,
        #[serde(default)]
        classification_complete: bool,
        bip360_active: bool,
        classifications: Vec<Target>,
    }

    fn vectors() -> Vectors {
        sonic_rs::from_str(include_str!(
            "../../../testdata/exposure-census/bip362-v0.8.0.json"
        ))
        .expect("pinned reference vectors")
    }
    fn bytes(s: &str) -> Vec<u8> {
        hex_decode(s).expect("reference hex")
    }
    fn path(leaf: &Leaf) -> Vec<[u8; 32]> {
        leaf.path
            .iter()
            .map(|s| hex_decode_array(s).expect("32-byte sibling"))
            .collect()
    }
    fn matches(d: &Disclosures) -> HashSet<Vec<u8>> {
        let mut found = HashSet::new();
        d.visit_matches::<std::convert::Infallible>(|script| {
            found.insert(script.to_vec());
            Ok(())
        })
        .expect("infallible");
        found
    }
    fn classify(s: &str, found: &HashSet<Vec<u8>>, complete: bool, active: bool) -> Classification {
        classify_output(&bytes(s), complete, active, |key| {
            Ok::<_, std::convert::Infallible>(found.contains(key))
        })
        .expect("infallible")
    }

    #[test]
    fn pinned_script_history_and_classification_vectors() {
        let v = vectors();
        for case in v
            .script_vectors
            .into_iter()
            .chain(v.history_vectors)
            .chain(v.classification_vectors)
        {
            let h = case.evidence;
            let mut d = Disclosures::default();
            for key in h.published_keys {
                d.key(&bytes(&key), true);
            }
            for s in h.revealed_scripts {
                d.script(&bytes(&s));
            }
            for leaf in h.revealed_leaves {
                d.leaf(leaf.version, &bytes(&leaf.script), path(&leaf));
            }
            if h.own_spend_count.unwrap_or(0) > 0 {
                d.confirmed_spend(&bytes(&case.script_pubkey));
            }
            let found = matches(&d);
            let actual = classify(&case.script_pubkey, &found, h.complete, h.bip360_active);
            assert_eq!(actual.level, case.expected, "{}", case.id);
            if let Some(flag) = case.expected_p2mr_pre_activation {
                assert_eq!(actual.p2mr_pre_activation, flag, "{}", case.id);
            }
            for t in case.classifications {
                assert_eq!(
                    classify(&t.script_pubkey, &found, h.complete, h.bip360_active).level,
                    t.expected,
                    "{}",
                    case.id
                );
            }
        }
    }

    #[test]
    fn pinned_extraction_vectors_match_raw_evidence_and_levels() {
        for case in vectors().extraction_vectors {
            let tx: Tx = deserialize(&bytes(&case.tx)).expect("reference wire transaction");
            let mut d = Disclosures::default();
            for output in tx.outputs {
                d.output(&output.script_pubkey);
            }
            assert_eq!(tx.inputs.len(), case.prevout_scripts.len(), "{}", case.id);
            for (input, prev) in tx.inputs.iter().zip(case.prevout_scripts) {
                d.input(input, prev.as_deref().map(bytes).as_deref());
            }
            let h = case.expected_evidence;
            let keys: HashSet<_> = d
                .keys
                .iter()
                .map(|key| hex_encode(&key.to_byte_array()))
                .collect();
            assert_eq!(
                keys,
                h.published_keys.into_iter().collect(),
                "{} keys",
                case.id
            );
            assert_eq!(
                d.scripts,
                h.revealed_scripts.iter().map(|s| bytes(s)).collect(),
                "{} scripts",
                case.id
            );
            assert_eq!(
                d.leaves,
                h.revealed_leaves
                    .iter()
                    .map(|l| (l.version, bytes(&l.script), path(l)))
                    .collect(),
                "{} leaves",
                case.id
            );
            let found = matches(&d);
            for t in case.classifications {
                assert_eq!(
                    classify(
                        &t.script_pubkey,
                        &found,
                        case.classification_complete,
                        case.bip360_active
                    )
                    .level,
                    t.expected,
                    "{}",
                    case.id
                );
            }
        }
    }
}
