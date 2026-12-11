use bitcoin::hashes::{Hash as _, hash160};
use bitcoin_rs_consensus::primitives::{Amount, Hash256, OutPoint, Script, TxOut, Txid};
use bitcoin_rs_wire::{LookupError, PrevoutResolver, ResolvedPrevout, decompress_transaction};

pub const LEGACY_INPUT: u8 = 0;
pub const DESCRIBED_INPUT: u8 = 1;

const DESCRIPTOR_LEN: usize = 69;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrevoutShape {
    Legacy,
    P2pkh,
    P2shP2wpkh,
    P2tr,
    P2wpkh,
}

#[derive(Clone, Debug)]
struct Descriptor {
    shape: PrevoutShape,
    outpoint: OutPoint,
    material: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct HarnessResolver {
    descriptors: Vec<Descriptor>,
}

impl HarnessResolver {
    pub fn parse(data: &[u8]) -> Option<(Self, &[u8])> {
        let (&selector, rest) = data.split_first()?;
        let (descriptors, body) = match selector {
            LEGACY_INPUT => (Vec::new(), rest),
            DESCRIBED_INPUT => {
                let (&count, rest) = rest.split_first()?;
                let end = usize::from(count) * DESCRIPTOR_LEN;
                let (raw, body) = rest.split_at_checked(end)?;
                let descriptors = raw
                    .chunks_exact(DESCRIPTOR_LEN)
                    .map(|chunk| {
                        let (&kind, rest) = chunk.split_first()?;
                        let (txid, rest) = rest.split_at_checked(32)?;
                        let (vout, material) = rest.split_at_checked(4)?;
                        let material = material.try_into().ok()?;
                        let mut id = [0_u8; 32];
                        id.copy_from_slice(txid);
                        Some(Descriptor {
                            shape: shape_from_kind(kind),
                            outpoint: OutPoint::new(
                                Txid(Hash256::from_le_bytes(&id)),
                                u32::from_le_bytes(vout.try_into().ok()?),
                            ),
                            material,
                        })
                    })
                    .collect::<Option<Vec<Descriptor>>>()?;
                (descriptors, body)
            }
            _ => return None,
        };
        Some((Self { descriptors }, body))
    }
}

fn shape_from_kind(kind: u8) -> PrevoutShape {
    match kind {
        0 => PrevoutShape::P2pkh,
        1 => PrevoutShape::P2shP2wpkh,
        2 => PrevoutShape::P2tr,
        3 => PrevoutShape::P2wpkh,
        _ => PrevoutShape::Legacy,
    }
}

fn script(shape: PrevoutShape, material: &[u8]) -> Script {
    let bytes = match shape {
        PrevoutShape::Legacy | PrevoutShape::P2wpkh => {
            let mut bytes = vec![0x00, 0x14];
            bytes.extend_from_slice(&material[..20]);
            bytes
        }
        PrevoutShape::P2pkh => {
            let mut bytes = vec![0x76, 0xa9, 0x14];
            bytes.extend_from_slice(&material[..20]);
            bytes.extend_from_slice(&[0x88, 0xac]);
            bytes
        }
        PrevoutShape::P2shP2wpkh => {
            let mut redeem = vec![0x00, 0x14];
            redeem.extend_from_slice(&material[..20]);
            let mut bytes = vec![0xa9, 0x14];
            bytes.extend_from_slice(&hash160::Hash::hash(&redeem).to_byte_array());
            bytes.push(0x87);
            bytes
        }
        PrevoutShape::P2tr => {
            let mut bytes = vec![0x51, 0x20];
            bytes.extend_from_slice(material);
            bytes
        }
    };
    Script::from_bytes(bytes)
}

fn legacy_program(digest: &[u8; 32]) -> [u8; 20] {
    let mut program = [0_u8; 20];
    program.copy_from_slice(&digest[..20]);
    program
}

fn fabricate(program: &[u8; 20]) -> ResolvedPrevout {
    ResolvedPrevout {
        txout: TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: script(PrevoutShape::P2wpkh, program),
        },
        confirmed_height: Some(1),
    }
}

fn described_prevout(descriptor: &Descriptor) -> ResolvedPrevout {
    ResolvedPrevout {
        txout: TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: script(descriptor.shape, &descriptor.material),
        },
        confirmed_height: Some(1),
    }
}

fn raw_lookup(descriptors: &[Descriptor], vout: u32) -> Option<&Descriptor> {
    if descriptors.is_empty() {
        return None;
    }
    descriptors.get(vout as usize % descriptors.len())
}

fn flat_lookup(descriptors: &[Descriptor], flat: u32) -> Option<&Descriptor> {
    if descriptors.is_empty() {
        return None;
    }
    descriptors.get(flat as usize % descriptors.len())
}

fn flat_outpoint(height: u32, flat_index: u32) -> OutPoint {
    let mut id = [0_u8; 32];
    id[..4].copy_from_slice(&height.to_le_bytes());
    id[4..8].copy_from_slice(&flat_index.to_le_bytes());
    OutPoint::new(Txid(Hash256::from_le_bytes(&id)), 0)
}

impl PrevoutResolver for HarnessResolver {
    fn prevout(&mut self, outpoint: &OutPoint) -> Result<Option<ResolvedPrevout>, LookupError> {
        match raw_lookup(&self.descriptors, outpoint.vout) {
            Some(descriptor) => Ok(Some(described_prevout(descriptor))),
            None => Ok(Some(fabricate(&legacy_program(outpoint.txid.as_bytes())))),
        }
    }

    fn flat_output_index(
        &mut self,
        _height: u32,
        _txid: &Txid,
        _vout: u32,
    ) -> Result<Option<u32>, LookupError> {
        Ok(None)
    }

    fn outpoint_at(
        &mut self,
        height: u32,
        flat_index: u32,
    ) -> Result<Option<(OutPoint, ResolvedPrevout)>, LookupError> {
        match flat_lookup(&self.descriptors, flat_index) {
            Some(descriptor) => Ok(Some((descriptor.outpoint, described_prevout(descriptor)))),
            None => {
                let outpoint = flat_outpoint(height, flat_index);
                let program = legacy_program(outpoint.txid.as_bytes());
                Ok(Some((outpoint, fabricate(&program))))
            }
        }
    }

    fn cancelled(&self) -> bool {
        false
    }
}

pub fn check(data: &[u8]) {
    let (resolver, body) = HarnessResolver::parse(data).unwrap_or((
        HarnessResolver {
            descriptors: Vec::new(),
        },
        data,
    ));
    let mut first_resolver = resolver.clone();
    let first = decompress_transaction(body, &mut first_resolver);
    let mut second_resolver = resolver;
    let second = decompress_transaction(body, &mut second_resolver);
    assert_eq!(first, second, "decompression must be deterministic");
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use bitcoin_rs_consensus::primitives::{Tx, TxIn};

    use super::{
        Descriptor, HarnessResolver, LookupError, OutPoint, PrevoutResolver, PrevoutShape,
        ResolvedPrevout, decompress_transaction, described_prevout, fabricate, flat_lookup,
        flat_outpoint, legacy_program, raw_lookup,
    };

    const SEEDS: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/seeds/compressed_tx_decompress"
    );
    const FLAT: bool = true;
    const RAW: bool = false;

    struct RecordingResolver {
        descriptors: Vec<Descriptor>,
        reached: BTreeSet<(PrevoutShape, bool)>,
    }

    impl RecordingResolver {
        fn resolve_raw(&mut self, vout: u32, program: &[u8; 20]) -> Option<ResolvedPrevout> {
            match raw_lookup(&self.descriptors, vout) {
                Some(descriptor) => {
                    self.reached.insert((descriptor.shape, RAW));
                    Some(described_prevout(descriptor))
                }
                None => {
                    self.reached.insert((PrevoutShape::Legacy, RAW));
                    Some(fabricate(program))
                }
            }
        }

        fn resolve_flat(&mut self, height: u32, flat: u32) -> Option<(OutPoint, ResolvedPrevout)> {
            match flat_lookup(&self.descriptors, flat) {
                Some(descriptor) => {
                    self.reached.insert((descriptor.shape, FLAT));
                    Some((descriptor.outpoint, described_prevout(descriptor)))
                }
                None => {
                    self.reached.insert((PrevoutShape::Legacy, FLAT));
                    let outpoint = flat_outpoint(height, flat);
                    let program = legacy_program(outpoint.txid.as_bytes());
                    Some((outpoint, fabricate(&program)))
                }
            }
        }
    }

    impl PrevoutResolver for RecordingResolver {
        fn prevout(&mut self, outpoint: &OutPoint) -> Result<Option<ResolvedPrevout>, LookupError> {
            Ok(self.resolve_raw(outpoint.vout, &legacy_program(outpoint.txid.as_bytes())))
        }

        fn flat_output_index(
            &mut self,
            _height: u32,
            _txid: &super::Txid,
            _vout: u32,
        ) -> Result<Option<u32>, LookupError> {
            Ok(None)
        }

        fn outpoint_at(
            &mut self,
            height: u32,
            flat_index: u32,
        ) -> Result<Option<(OutPoint, ResolvedPrevout)>, LookupError> {
            Ok(self.resolve_flat(height, flat_index))
        }

        fn cancelled(&self) -> bool {
            false
        }
    }

    fn pushed(script_sig: &[u8], pos: usize) -> Option<(&[u8], usize)> {
        let len = usize::from(*script_sig.get(pos)?);
        if len == 0 || len > 75 {
            return None;
        }
        let start = pos + 1;
        let item = script_sig.get(start..start + len)?;
        Some((item, start + len))
    }

    fn reconstructed_shape(input: &TxIn) -> Option<PrevoutShape> {
        let script_sig = input.script_sig.as_bytes();
        match (script_sig.is_empty(), input.witness.len()) {
            (true, 1) if input.witness.first()?.len() == 64 => Some(PrevoutShape::P2tr),
            (true, 2) => Some(PrevoutShape::P2wpkh),
            (false, 2) if script_sig.len() == 23 && script_sig[0] == 0x16 => {
                Some(PrevoutShape::P2shP2wpkh)
            }
            (false, 0) => {
                let (signature, next) = pushed(script_sig, 0)?;
                let (pubkey, end) = pushed(script_sig, next)?;
                (signature.len() > 8 && matches!(pubkey.len(), 33 | 65) && end == script_sig.len())
                    .then_some(PrevoutShape::P2pkh)
            }
            _ => None,
        }
    }

    #[test]
    fn seeds_reconstruct_every_branch_through_both_lookup_paths() {
        let mut reconstructed: BTreeSet<(PrevoutShape, bool)> = BTreeSet::new();
        for entry in std::fs::read_dir(SEEDS).unwrap() {
            let entry = entry.unwrap();
            let data = std::fs::read(entry.path()).unwrap();
            let Some((harness, body)) = HarnessResolver::parse(&data) else {
                continue;
            };
            if harness.descriptors.is_empty() {
                continue;
            }
            let mut resolver = RecordingResolver {
                descriptors: harness.descriptors.clone(),
                reached: BTreeSet::new(),
            };
            let tx = decompress_transaction(body, &mut resolver).unwrap();
            assert_eq!(tx.inputs.len(), 1);
            let Some(&(shape, path)) = resolver.reached.iter().next() else {
                panic!("described seed consulted no prevout");
            };
            assert_eq!(resolver.reached.len(), 1);
            assert_eq!(reconstructed_shape(&tx.inputs[0]), Some(shape));
            reconstructed.insert((shape, path));
        }
        let expected = BTreeSet::from_iter(
            [
                PrevoutShape::P2pkh,
                PrevoutShape::P2shP2wpkh,
                PrevoutShape::P2tr,
                PrevoutShape::P2wpkh,
            ]
            .into_iter()
            .flat_map(|shape| [(shape, RAW), (shape, FLAT)]),
        );
        assert_eq!(reconstructed, expected);
    }
}
