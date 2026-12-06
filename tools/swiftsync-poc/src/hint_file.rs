use std::path::Path;

use bitcoin_rs_consensus::primitives::{Amount, Hash256, OutPoint, Script, TxOut, Txid};

use crate::error::Error;

const HINTS_MAGIC: [u8; 8] = *b"SSHINTS1";
const UNDO_MAGIC: [u8; 8] = *b"SSUNDO01";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HintCoin {
    pub height: u32,
    pub coinbase: bool,
    pub txout: TxOut,
}

impl HintCoin {
    pub fn code(&self) -> u32 {
        (self.height << 1) | u32::from(self.coinbase)
    }

    fn from_code(code: u32, txout: TxOut) -> Self {
        Self {
            height: code >> 1,
            coinbase: code & 1 == 1,
            txout,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hints {
    tip: Hash256,
    counts: Vec<u32>,
    starts: Vec<u64>,
    bits: Vec<u8>,
}

impl Hints {
    pub fn new(tip: Hash256, counts: Vec<u32>) -> Self {
        let mut starts = Vec::with_capacity(counts.len());
        let mut total = 0_u64;
        for count in &counts {
            starts.push(total);
            total = total.saturating_add(u64::from(*count));
        }
        let bytes = usize::try_from(total.div_ceil(8)).unwrap_or(usize::MAX);
        Self {
            tip,
            counts,
            starts,
            bits: vec![0; bytes],
        }
    }

    pub const fn tip(&self) -> Hash256 {
        self.tip
    }

    pub fn blocks(&self) -> usize {
        self.counts.len()
    }

    pub fn outputs(&self, height: usize) -> Option<(u64, u32)> {
        Some((*self.starts.get(height)?, *self.counts.get(height)?))
    }

    pub fn total(&self) -> u64 {
        self.starts
            .last()
            .zip(self.counts.last())
            .map_or(0, |(start, count)| start.saturating_add(u64::from(*count)))
    }

    pub fn is_unspent(&self, index: u64) -> bool {
        let (byte, mask) = position(index);
        self.bits.get(byte).is_some_and(|value| value & mask != 0)
    }

    pub fn set_unspent(&mut self, index: u64) {
        let (byte, mask) = position(index);
        if let Some(value) = self.bits.get_mut(byte) {
            *value |= mask;
        }
    }

    pub fn flip(&mut self, index: u64) {
        let (byte, mask) = position(index);
        if let Some(value) = self.bits.get_mut(byte) {
            *value ^= mask;
        }
    }

    pub fn unspent_count(&self) -> u64 {
        self.bits
            .iter()
            .map(|byte| u64::from(byte.count_ones()))
            .sum()
    }

    pub fn write(&self, path: &Path) -> Result<u64, Error> {
        let mut out = Vec::with_capacity(
            self.bits
                .len()
                .saturating_add(self.counts.len().saturating_mul(4))
                .saturating_add(44),
        );
        out.extend_from_slice(&HINTS_MAGIC);
        out.extend_from_slice(self.tip.as_byte_array());
        out.extend_from_slice(&len_u32(self.counts.len()).to_le_bytes());
        for count in &self.counts {
            out.extend_from_slice(&count.to_le_bytes());
        }
        out.extend_from_slice(&self.bits);
        write_file(path, &out)
    }

    pub fn read(path: &Path) -> Result<Self, Error> {
        let bytes = read_file(path)?;
        let mut reader = Reader::new(&bytes, path);
        reader.magic(HINTS_MAGIC)?;
        let tip = Hash256::from_le_bytes(&reader.array::<32>()?);
        let blocks = reader.u32()?;
        let mut counts = Vec::with_capacity(usize::try_from(blocks).unwrap_or(0));
        for _ in 0..blocks {
            counts.push(reader.u32()?);
        }
        let mut hints = Self::new(tip, counts);
        let bits = reader.take(hints.bits.len())?;
        hints.bits.copy_from_slice(bits);
        reader.finish()?;
        Ok(hints)
    }
}

fn position(index: u64) -> (usize, u8) {
    let byte = usize::try_from(index / 8).unwrap_or(usize::MAX);
    let shift = u32::try_from(index % 8).unwrap_or(0);
    (byte, 1_u8 << shift)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockUndo {
    pub spent: Vec<HintCoin>,
    pub overwritten: Vec<(OutPoint, HintCoin)>,
}

#[derive(Debug, Default)]
pub struct UndoWriter {
    offsets: Vec<u64>,
    data: Vec<u8>,
}

impl UndoWriter {
    pub fn push(&mut self, undo: &BlockUndo) {
        self.offsets
            .push(u64::try_from(self.data.len()).unwrap_or(u64::MAX));
        self.data
            .extend_from_slice(&len_u32(undo.spent.len()).to_le_bytes());
        for coin in &undo.spent {
            put_coin(&mut self.data, coin);
        }
        self.data
            .extend_from_slice(&len_u32(undo.overwritten.len()).to_le_bytes());
        for (outpoint, coin) in &undo.overwritten {
            let txid = outpoint.txid;
            let vout = outpoint.vout;
            self.data.extend_from_slice(txid.as_bytes());
            self.data.extend_from_slice(&vout.to_le_bytes());
            put_coin(&mut self.data, coin);
        }
    }

    pub fn write(mut self, path: &Path) -> Result<u64, Error> {
        self.offsets
            .push(u64::try_from(self.data.len()).unwrap_or(u64::MAX));
        let blocks = self.offsets.len().saturating_sub(1);
        let mut out = Vec::with_capacity(
            self.data
                .len()
                .saturating_add(self.offsets.len().saturating_mul(8))
                .saturating_add(12),
        );
        out.extend_from_slice(&UNDO_MAGIC);
        out.extend_from_slice(&len_u32(blocks).to_le_bytes());
        for offset in &self.offsets {
            out.extend_from_slice(&offset.to_le_bytes());
        }
        out.extend_from_slice(&self.data);
        write_file(path, &out)
    }
}

#[derive(Debug)]
pub struct UndoFile {
    offsets: Vec<usize>,
    data: Vec<u8>,
    path: std::path::PathBuf,
}

impl UndoFile {
    pub fn read(path: &Path) -> Result<Self, Error> {
        let bytes = read_file(path)?;
        let mut reader = Reader::new(&bytes, path);
        reader.magic(UNDO_MAGIC)?;
        let blocks = reader.u32()?;
        let mut offsets =
            Vec::with_capacity(usize::try_from(blocks).unwrap_or(0).saturating_add(1));
        for _ in 0..=blocks {
            offsets.push(usize::try_from(reader.u64()?).unwrap_or(usize::MAX));
        }
        let data = reader.rest().to_vec();
        if offsets.last() != Some(&data.len()) || offsets.windows(2).any(|pair| pair[0] > pair[1]) {
            return Err(Error::FileFormat {
                path: path.to_path_buf(),
                reason: "undo offsets do not cover the data".to_owned(),
            });
        }
        Ok(Self {
            offsets,
            data,
            path: path.to_path_buf(),
        })
    }

    pub fn blocks(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    pub fn byte_len(&self) -> usize {
        self.data.len()
    }

    pub fn block(&self, height: usize) -> Result<BlockUndo, Error> {
        let bytes = self
            .offsets
            .get(height)
            .zip(self.offsets.get(height.saturating_add(1)))
            .and_then(|(start, end)| self.data.get(*start..*end))
            .ok_or_else(|| Error::FileFormat {
                path: self.path.clone(),
                reason: format!("no undo record for block {height}"),
            })?;
        let mut reader = Reader::new(bytes, &self.path);
        let spent_len = reader.u32()?;
        let mut spent = Vec::with_capacity(usize::try_from(spent_len).unwrap_or(0));
        for _ in 0..spent_len {
            spent.push(reader.coin()?);
        }
        let overwritten_len = reader.u32()?;
        let mut overwritten = Vec::new();
        for _ in 0..overwritten_len {
            let txid = Txid::from(Hash256::from_le_bytes(&reader.array::<32>()?));
            let vout = reader.u32()?;
            overwritten.push((OutPoint::new(txid, vout), reader.coin()?));
        }
        reader.finish()?;
        Ok(BlockUndo { spent, overwritten })
    }
}

fn put_coin(out: &mut Vec<u8>, coin: &HintCoin) {
    out.extend_from_slice(&coin.code().to_le_bytes());
    out.extend_from_slice(&coin.txout.value.to_sat().to_le_bytes());
    let script = coin.txout.script_pubkey.as_bytes();
    out.extend_from_slice(&len_u32(script.len()).to_le_bytes());
    out.extend_from_slice(script);
}

fn len_u32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

fn read_file(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<u64, Error> {
    std::fs::write(path, bytes).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
}

struct Reader<'a> {
    bytes: &'a [u8],
    path: &'a Path,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8], path: &'a Path) -> Self {
        Self { bytes, path }
    }

    fn truncated(&self) -> Error {
        Error::FileFormat {
            path: self.path.to_path_buf(),
            reason: "truncated record".to_owned(),
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        if self.bytes.len() < len {
            return Err(self.truncated());
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0_u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array::<4>()?))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array::<8>()?))
    }

    fn magic(&mut self, magic: [u8; 8]) -> Result<(), Error> {
        if self.array::<8>()? != magic {
            return Err(Error::FileFormat {
                path: self.path.to_path_buf(),
                reason: "unknown magic".to_owned(),
            });
        }
        Ok(())
    }

    fn coin(&mut self) -> Result<HintCoin, Error> {
        let code = self.u32()?;
        let value = self.u64()?;
        let script_len = usize::try_from(self.u32()?).unwrap_or(usize::MAX);
        let script = self.take(script_len)?.to_vec();
        Ok(HintCoin::from_code(
            code,
            TxOut {
                value: Amount::from_sat(value),
                script_pubkey: Script::from_bytes(script),
            },
        ))
    }

    const fn rest(&self) -> &'a [u8] {
        self.bytes
    }

    fn finish(&self) -> Result<(), Error> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(Error::FileFormat {
                path: self.path.to_path_buf(),
                reason: "trailing bytes".to_owned(),
            })
        }
    }
}
