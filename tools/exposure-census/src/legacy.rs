use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use bitcoin_rs_consensus::primitives::hex::hex_encode;
use bitcoin_rs_consensus::script::{is_p2pkh, is_p2sh, is_p2tr, is_p2wpkh, is_p2wsh};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::census::{Error, Totals};
use crate::classify::OutputType;

pub(crate) const REV: &str = "2a0f4b053cad2ae3dc101a4e4c154ac2b4706f25";
const PAGE: usize = 1024;

struct Table<const N: usize> {
    file: File,
    starts: Vec<[u8; N]>,
    bytes: Vec<u8>,
    page: Option<usize>,
    len: u64,
}

impl<const N: usize> Table<N> {
    fn open(path: &Path, entries: u64, checksum: &str) -> Result<Self, Error> {
        let mut file = crate::census::open_input(path)?;
        let len = file.metadata()?.len();
        let width = u64::try_from(N).map_err(|_| Error::Overflow)?;
        if len != entries.checked_mul(width).ok_or(Error::Overflow)? {
            return Err(Error::Input(format!(
                "unexpected table length: {}",
                path.display()
            )));
        }
        let mut starts = Vec::new();
        let mut bytes = vec![0; PAGE * N];
        let mut digest = Sha256::new();
        let mut remaining = len;
        while remaining > 0 {
            let n = usize::try_from(
                remaining.min(u64::try_from(bytes.len()).map_err(|_| Error::Overflow)?),
            )
            .map_err(|_| Error::Overflow)?;
            file.read_exact(&mut bytes[..n])?;
            digest.update(&bytes[..n]);
            starts.push(
                bytes[..N]
                    .try_into()
                    .map_err(|_| Error::Input("invalid table record width".into()))?,
            );
            remaining -= u64::try_from(n).map_err(|_| Error::Overflow)?;
        }
        if hex_encode(&digest.finalize()) != checksum {
            return Err(Error::Input(format!(
                "table SHA-256 mismatch: {}",
                path.display()
            )));
        }
        bytes.clear();
        Ok(Self {
            file,
            starts,
            bytes,
            page: None,
            len,
        })
    }

    fn contains(&mut self, key: &[u8]) -> Result<bool, Error> {
        let Some(page) = self
            .starts
            .partition_point(|k| k.as_slice() <= key)
            .checked_sub(1)
        else {
            return Ok(false);
        };
        if self.page != Some(page) {
            let width = u64::try_from(N * PAGE).map_err(|_| Error::Overflow)?;
            let start = u64::try_from(page).map_err(|_| Error::Overflow)? * width;
            let n = usize::try_from((self.len - start).min(width)).map_err(|_| Error::Overflow)?;
            self.bytes.resize(n, 0);
            self.file.seek(SeekFrom::Start(start))?;
            self.file.read_exact(&mut self.bytes)?;
            self.page = Some(page);
        }
        Ok(self
            .bytes
            .as_chunks::<N>()
            .0
            .binary_search_by(|row| row.as_slice().cmp(key))
            .is_ok())
    }
}

#[derive(Default, Serialize)]
pub(crate) struct Counts {
    total: Totals,
    exposed: Totals,
}

pub(crate) struct Legacy {
    keys: Table<20>,
    sh: Table<20>,
    wsh: Table<32>,
    counts: BTreeMap<OutputType, Counts>,
}

fn direct_multisig(script: &[u8]) -> bool {
    let [m @ 0x51..=0x53, pushes @ .., n @ 0x51..=0x53, 0xae] = script else {
        return false;
    };
    if m > n {
        return false;
    }
    let mut keys = pushes;
    for _ in 0..(n - 0x50) {
        let Some((&length @ (33 | 65), rest)) = keys.split_first() else {
            return false;
        };
        let Some(next) = rest.get(usize::from(length)..) else {
            return false;
        };
        keys = next;
    }
    keys.is_empty()
}

impl Legacy {
    pub(crate) fn open(dir: &Path) -> Result<Self, Error> {
        Ok(Self {
            keys: Table::open(
                &dir.join("pubkey_hash_index.bin"),
                1_279_711_199,
                "36821d50c7b9d1511b9aabd462cfbbdbb4369894fc62a77fb18ed742ec7df5e6",
            )?,
            sh: Table::open(
                &dir.join("script_hash_index_20.bin"),
                384_687_335,
                "f8aaa8c3c7d3b583753ce7b703b2aa1aea78e3b8d7ea3cc790e95777e2f6e782",
            )?,
            wsh: Table::open(
                &dir.join("script_hash_index_32.bin"),
                39_243_253,
                "6ca074f9fa4f5b1cf4b9e0a7c02b0d8be102734cc6e27f60f8c25c91f48bf54b",
            )?,
            counts: BTreeMap::new(),
        })
    }

    pub(crate) fn observe(&mut self, script: &[u8], sats: u64) -> Result<(), Error> {
        let (kind, hit) = if is_p2pkh(script) {
            (OutputType::P2pkh, self.keys.contains(&script[3..23])?)
        } else if is_p2wpkh(script) {
            (OutputType::P2wpkh, self.keys.contains(&script[2..])?)
        } else if is_p2sh(script) {
            (
                OutputType::P2sh,
                self.sh.contains(&script[2..22])? || self.keys.contains(&script[2..22])?,
            )
        } else if is_p2wsh(script) {
            (OutputType::P2wsh, self.wsh.contains(&script[2..])?)
        } else if is_p2tr(script) {
            (OutputType::P2tr, true)
        } else if matches!(
            (script.first(), script.len(), script.last()),
            (Some(33), 35, Some(0xac)) | (Some(65), 67, Some(0xac))
        ) {
            (OutputType::P2pk, true)
        } else if direct_multisig(script) {
            (OutputType::BareMultisig, true)
        } else {
            (OutputType::Other, false)
        };
        let counts = self.counts.entry(kind).or_default();
        counts.total.add(sats)?;
        if hit {
            counts.exposed.add(sats)?;
        }
        Ok(())
    }

    pub(crate) fn report(self) -> Comparison {
        let count: u64 = self.counts.values().map(|row| row.exposed.outputs).sum();
        let sats: u64 = self.counts.values().map(|row| row.exposed.sats).sum();
        Comparison {
            rules_revision: REV,
            evidence: "upstream disclosure tables (SHA-256 checked)",
            exposed: Totals {
                outputs: count,
                sats,
            },
            exposed_output_delta_from_published: i128::from(count) - 100_367_587,
            exposed_sat_delta_from_published: i128::from(sats) - 716_475_411_893_473,
            by_output_type: self.counts,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Comparison {
    rules_revision: &'static str,
    evidence: &'static str,
    exposed: Totals,
    exposed_output_delta_from_published: i128,
    exposed_sat_delta_from_published: i128,
    by_output_type: BTreeMap<OutputType, Counts>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::{Level, classify_output};

    fn table<const N: usize>(dir: &Path, name: &str, keys: &[[u8; N]]) -> Result<Table<N>, Error> {
        let bytes = keys.as_flattened();
        let path = dir.join(name);
        std::fs::write(&path, bytes)?;
        Table::open(
            &path,
            u64::try_from(keys.len()).map_err(|_| Error::Overflow)?,
            &hex_encode(&Sha256::digest(bytes)),
        )
    }

    #[test]
    fn lookup_preserves_boundaries_and_rejects_corrupt_tables() -> Result<(), Error> {
        let dir = tempfile::tempdir()?;
        let keys: Vec<[u8; 4]> = (0_u32..2050).map(|i| (2 * i).to_be_bytes()).collect();
        let mut t = table(dir.path(), "table", &keys)?;
        for n in [0_u32, 2046, 2048, 4096, 4098, 2] {
            assert!(t.contains(&n.to_be_bytes())?);
        }
        for n in [1_u32, 2047, 4099] {
            assert!(!t.contains(&n.to_be_bytes())?);
        }
        assert!(Table::<4>::open(&dir.path().join("table"), 2050, "bad digest").is_err());
        Ok(())
    }

    #[test]
    fn legacy_structural_and_overlapping_history_use_the_published_definition() -> Result<(), Error>
    {
        let dir = tempfile::tempdir()?;
        let mut legacy = Legacy {
            keys: table(dir.path(), "keys", &[[1; 20]])?,
            sh: table(dir.path(), "sh", &[[1; 20]])?,
            wsh: table(dir.path(), "wsh", &[[2; 32]])?,
            counts: BTreeMap::new(),
        };
        let sh = [&[0xa9, 0x14], [1u8; 20].as_slice(), &[0x87]].concat();
        legacy.observe(&sh, 10)?;
        let invalid_tr = [&[0x51, 0x20], [0xffu8; 32].as_slice()].concat();
        legacy.observe(&invalid_tr, 15)?;
        assert_eq!(
            classify_output(&invalid_tr, true, false, |_| Ok::<_, Error>(false))?.level,
            Level::Undetermined
        );
        let c = legacy.report();
        assert_eq!(
            c.exposed,
            Totals {
                outputs: 2,
                sats: 25
            }
        );
        assert_eq!(
            c.by_output_type[&OutputType::P2sh].exposed,
            Totals {
                outputs: 1,
                sats: 10
            }
        );
        let json: sonic_rs::Value = sonic_rs::from_slice(&sonic_rs::to_vec(&c)?)?;
        assert_eq!(
            json["exposed_sat_delta_from_published"],
            -716_475_411_893_448_i64
        );
        Ok(())
    }
}
