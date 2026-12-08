use std::ops::Range;
use std::path::{Path, PathBuf};

use bitcoin::hashes::{Hash, sha256};
use bitcoin_rs_consensus::primitives::hex::hex_encode;
use bitcoin_rs_consensus::primitives::{Amount, Hash256, OutPoint, Script, TxOut, Txid};
use bitcoin_rs_consensus::script::{is_p2sh, is_witness_program};
use rayon::prelude::*;

use crate::error::Error;

const CHUNK_MAGIC: [u8; 8] = *b"SSCHUNK2";
const MANIFEST_MAGIC: [u8; 8] = *b"SSMANIF1";
pub const MANIFEST_FILE: &str = "manifest.bin";

pub type Digest = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Full,
    AssumeValid,
}

impl Mode {
    const fn tag(self) -> u8 {
        match self {
            Self::Full => 0,
            Self::AssumeValid => 1,
        }
    }

    const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Full),
            1 => Some(Self::AssumeValid),
            _ => None,
        }
    }

    /// The part of an output that a coin of this mode carries. Assumevalid
    /// keeps a P2SH or witness-program script, the two classes whose spends
    /// Core 31.1 `GetTransactionSigOpCost` counts from the prevout, and no
    /// other script.
    pub fn carried(self, txout: &TxOut) -> TxOut {
        let script = txout.script_pubkey.as_bytes();
        if self == Self::Full || is_p2sh(script) || is_witness_program(script) {
            txout.clone()
        } else {
            TxOut {
                value: txout.value,
                script_pubkey: Script::from_bytes(Vec::new()),
            }
        }
    }
}

pub fn chunk_file(index: usize) -> String {
    format!("chunk-{index:05}.bin")
}

pub fn digest(bytes: &[u8]) -> Digest {
    sha256::Hash::hash(bytes).to_byte_array()
}

pub fn digest_hex(digest: &Digest) -> String {
    hex_encode(digest)
}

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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockUndo {
    pub spent: Vec<HintCoin>,
    pub overwritten: Vec<(OutPoint, HintCoin)>,
}

#[derive(Debug)]
pub struct ChunkWriter {
    mode: Mode,
    first_height: u32,
    counts: Vec<u32>,
    records: Vec<u8>,
    unspent: Vec<u64>,
}

impl ChunkWriter {
    pub const fn new(mode: Mode, first_height: u32) -> Self {
        Self {
            mode,
            first_height,
            counts: Vec::new(),
            records: Vec::new(),
            unspent: Vec::new(),
        }
    }

    pub fn push(&mut self, outputs: u32, undo: &BlockUndo) {
        self.counts.push(outputs);
        let mut record = Vec::new();
        put_u32(&mut record, len_u32(undo.spent.len()));
        for coin in &undo.spent {
            put_coin(&mut record, coin);
        }
        put_u32(&mut record, len_u32(undo.overwritten.len()));
        for (outpoint, coin) in &undo.overwritten {
            let txid = outpoint.txid;
            let vout = outpoint.vout;
            record.extend_from_slice(txid.as_bytes());
            put_u32(&mut record, vout);
            put_coin(&mut record, coin);
        }
        put_u32(&mut self.records, len_u32(record.len()));
        self.records.extend_from_slice(&record);
    }

    pub fn set_unspent(&mut self, local_index: u64) {
        self.unspent.push(local_index);
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let total: u64 = self.counts.iter().map(|count| u64::from(*count)).sum();
        let mut bits = vec![0_u8; usize::try_from(total.div_ceil(8)).unwrap_or(usize::MAX)];
        for index in &self.unspent {
            let (byte, mask) = position(*index);
            let Some(value) = bits.get_mut(byte) else {
                return Err(Error::UnspentBeyondChunk {
                    first_height: self.first_height,
                    index: *index,
                    outputs: total,
                });
            };
            *value |= mask;
        }
        let mut out = Vec::with_capacity(
            self.records
                .len()
                .saturating_add(bits.len())
                .saturating_add(self.counts.len().saturating_mul(4))
                .saturating_add(17),
        );
        out.extend_from_slice(&CHUNK_MAGIC);
        out.push(self.mode.tag());
        put_u32(&mut out, self.first_height);
        put_u32(&mut out, len_u32(self.counts.len()));
        for count in &self.counts {
            put_u32(&mut out, *count);
        }
        out.extend_from_slice(&bits);
        out.extend_from_slice(&self.records);
        Ok(out)
    }
}

#[derive(Debug)]
pub struct Chunk {
    mode: Mode,
    first_height: u32,
    counts: Vec<u32>,
    starts: Vec<u64>,
    bits: Range<usize>,
    records: Vec<Range<usize>>,
    bytes: Vec<u8>,
    path: PathBuf,
}

impl Chunk {
    pub fn parse(bytes: Vec<u8>, path: &Path) -> Result<Self, Error> {
        let mut reader = Reader::new(&bytes, path);
        reader.magic(CHUNK_MAGIC)?;
        let mode =
            Mode::from_tag(reader.array::<1>()?[0]).ok_or_else(|| reader.bad("unknown mode"))?;
        let first_height = reader.u32()?;
        let blocks = reader.u32()?;
        let mut counts = Vec::with_capacity(usize::try_from(blocks).unwrap_or(0).min(1 << 20));
        let mut starts = Vec::with_capacity(counts.capacity());
        let mut total = 0_u64;
        for _ in 0..blocks {
            let count = reader.u32()?;
            starts.push(total);
            total = total.saturating_add(u64::from(count));
            counts.push(count);
        }
        let bit_start = reader.offset();
        reader.take(usize::try_from(total.div_ceil(8)).unwrap_or(usize::MAX))?;
        let bits = bit_start..reader.offset();
        let mut records = Vec::with_capacity(counts.len());
        for _ in 0..blocks {
            let len = usize::try_from(reader.u32()?).unwrap_or(usize::MAX);
            let start = reader.offset();
            reader.take(len)?;
            records.push(start..reader.offset());
        }
        reader.finish()?;
        Ok(Self {
            mode,
            first_height,
            counts,
            starts,
            bits,
            records,
            bytes,
            path: path.to_path_buf(),
        })
    }

    pub const fn mode(&self) -> Mode {
        self.mode
    }

    pub const fn first_height(&self) -> u32 {
        self.first_height
    }

    pub fn blocks(&self) -> usize {
        self.counts.len()
    }

    pub fn byte_len(&self) -> usize {
        self.bytes.len()
    }

    pub fn outputs(&self, local: usize) -> Option<(u64, u32)> {
        Some((*self.starts.get(local)?, *self.counts.get(local)?))
    }

    pub fn total_outputs(&self) -> u64 {
        self.counts.iter().map(|count| u64::from(*count)).sum()
    }

    pub fn is_unspent(&self, index: u64) -> bool {
        let (byte, mask) = position(index);
        self.bytes[self.bits.clone()]
            .get(byte)
            .is_some_and(|value| value & mask != 0)
    }

    pub fn unspent_count(&self) -> u64 {
        self.bytes[self.bits.clone()]
            .iter()
            .map(|byte| u64::from(byte.count_ones()))
            .sum()
    }

    pub fn block_undo(&self, local: usize) -> Result<BlockUndo, Error> {
        let range = self.records.get(local).ok_or_else(|| Error::FileFormat {
            path: self.path.clone(),
            reason: format!("no undo record for block {local} of the chunk"),
        })?;
        let mut reader = Reader::new(&self.bytes[range.clone()], &self.path);
        let spent_len = reader.u32()?;
        let mut spent = Vec::with_capacity(usize::try_from(spent_len).unwrap_or(0).min(1 << 16));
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub network_magic: [u8; 4],
    pub mode: Mode,
    pub chunk_blocks: u32,
    pub blocks: u32,
    pub tip: Hash256,
    pub chunks: Vec<Digest>,
}

impl Manifest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.chunks.len().saturating_mul(32).saturating_add(61));
        out.extend_from_slice(&MANIFEST_MAGIC);
        out.extend_from_slice(&self.network_magic);
        out.push(self.mode.tag());
        put_u32(&mut out, self.chunk_blocks);
        put_u32(&mut out, self.blocks);
        out.extend_from_slice(self.tip.as_byte_array());
        for chunk in &self.chunks {
            out.extend_from_slice(chunk);
        }
        out
    }

    pub fn decode(bytes: &[u8], path: &Path) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes, path);
        reader.magic(MANIFEST_MAGIC)?;
        let network_magic = reader.array::<4>()?;
        let mode =
            Mode::from_tag(reader.array::<1>()?[0]).ok_or_else(|| reader.bad("unknown mode"))?;
        let chunk_blocks = reader.u32()?;
        let blocks = reader.u32()?;
        let tip = Hash256::from_le_bytes(&reader.array::<32>()?);
        if chunk_blocks == 0 {
            return Err(reader.bad("zero chunk size"));
        }
        let count = blocks.div_ceil(chunk_blocks);
        let mut chunks = Vec::with_capacity(usize::try_from(count).unwrap_or(0).min(1 << 20));
        for _ in 0..count {
            chunks.push(reader.array::<32>()?);
        }
        reader.finish()?;
        Ok(Self {
            network_magic,
            mode,
            chunk_blocks,
            blocks,
            tip,
            chunks,
        })
    }
}

pub fn seal(dir: &Path, manifest: &Manifest) -> Result<Digest, Error> {
    let chunks = (0..manifest.chunks.len())
        .into_par_iter()
        .map(|index| read_file(&dir.join(chunk_file(index))).map(|bytes| digest(&bytes)))
        .collect::<Result<Vec<_>, Error>>()?;
    let bytes = Manifest {
        chunks,
        ..manifest.clone()
    }
    .encode();
    write_file(&dir.join(MANIFEST_FILE), &bytes)?;
    Ok(digest(&bytes))
}

#[derive(Debug)]
pub struct Artifacts {
    manifest: Manifest,
    chunks: Vec<Chunk>,
}

impl Artifacts {
    /// Accepts the manifest only when its digest is pinned, then every chunk
    /// only when its digest is the one the manifest names. A chunk that is
    /// missing or differs is reported by index so that the caller refetches
    /// that chunk alone.
    pub fn load(dir: &Path, pinned: &[Digest]) -> Result<Self, Error> {
        let manifest_path = dir.join(MANIFEST_FILE);
        let manifest_bytes = read_file(&manifest_path)?;
        let manifest_digest = digest(&manifest_bytes);
        if !pinned.contains(&manifest_digest) {
            return Err(Error::ManifestNotPinned {
                digest: digest_hex(&manifest_digest),
            });
        }
        let manifest = Manifest::decode(&manifest_bytes, &manifest_path)?;
        let loaded: Vec<Option<(PathBuf, Vec<u8>)>> = manifest
            .chunks
            .par_iter()
            .enumerate()
            .map(|(index, expected)| {
                let path = dir.join(chunk_file(index));
                std::fs::read(&path)
                    .ok()
                    .filter(|bytes| digest(bytes) == *expected)
                    .map(|bytes| (path, bytes))
            })
            .collect();
        let bad: Vec<usize> = loaded
            .iter()
            .enumerate()
            .filter_map(|(index, chunk)| chunk.is_none().then_some(index))
            .collect();
        if !bad.is_empty() {
            return Err(Error::ChunkArtifacts { chunks: bad });
        }
        let chunks = loaded
            .into_par_iter()
            .flatten()
            .map(|(path, bytes)| Chunk::parse(bytes, &path))
            .collect::<Result<Vec<_>, Error>>()?;
        for (index, chunk) in chunks.iter().enumerate() {
            let first = u32::try_from(index)
                .unwrap_or(u32::MAX)
                .saturating_mul(manifest.chunk_blocks);
            let expected = manifest
                .chunk_blocks
                .min(manifest.blocks.saturating_sub(first));
            if chunk.mode != manifest.mode
                || chunk.first_height != first
                || u32::try_from(chunk.blocks()).ok() != Some(expected)
            {
                return Err(Error::FileFormat {
                    path: chunk.path.clone(),
                    reason: "chunk shape differs from the pinned manifest".to_owned(),
                });
            }
        }
        Ok(Self { manifest, chunks })
    }

    pub const fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub const fn mode(&self) -> Mode {
        self.manifest.mode
    }

    pub fn blocks(&self) -> usize {
        usize::try_from(self.manifest.blocks).unwrap_or(usize::MAX)
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    pub fn chunk_index(&self, height: usize) -> usize {
        height / usize::try_from(self.manifest.chunk_blocks).unwrap_or(usize::MAX)
    }

    pub fn chunk(&self, height: usize) -> Option<(&Chunk, usize)> {
        if height >= self.blocks() {
            return None;
        }
        let index = self.chunk_index(height);
        let local = height - index * usize::try_from(self.manifest.chunk_blocks).ok()?;
        Some((self.chunks.get(index)?, local))
    }

    pub fn total_outputs(&self) -> u64 {
        self.chunks.iter().map(Chunk::total_outputs).sum()
    }

    pub fn unspent_count(&self) -> u64 {
        self.chunks.iter().map(Chunk::unspent_count).sum()
    }

    pub fn byte_len(&self) -> usize {
        self.chunks.iter().map(Chunk::byte_len).sum()
    }
}

fn position(index: u64) -> (usize, u8) {
    let byte = usize::try_from(index / 8).unwrap_or(usize::MAX);
    let shift = u32::try_from(index % 8).unwrap_or(0);
    (byte, 1_u8 << shift)
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_coin(out: &mut Vec<u8>, coin: &HintCoin) {
    put_u32(out, coin.code());
    out.extend_from_slice(&coin.txout.value.to_sat().to_le_bytes());
    let script = coin.txout.script_pubkey.as_bytes();
    match u8::try_from(script.len()) {
        Ok(len) if len < u8::MAX => out.push(len),
        _ => {
            out.push(u8::MAX);
            put_u32(out, len_u32(script.len()));
        }
    }
    out.extend_from_slice(script);
}

fn len_u32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

pub fn read_file(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })
}

pub fn write_file(path: &Path, bytes: &[u8]) -> Result<u64, Error> {
    std::fs::write(path, bytes).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
    path: &'a Path,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8], path: &'a Path) -> Self {
        Self {
            bytes,
            offset: 0,
            path,
        }
    }

    fn bad(&self, reason: &str) -> Error {
        Error::FileFormat {
            path: self.path.to_path_buf(),
            reason: reason.to_owned(),
        }
    }

    const fn offset(&self) -> usize {
        self.offset
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self
            .offset
            .checked_add(len)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| self.bad("truncated record"))?;
        let head = &self.bytes[self.offset..end];
        self.offset = end;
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
            return Err(self.bad("unknown magic"));
        }
        Ok(())
    }

    fn coin(&mut self) -> Result<HintCoin, Error> {
        let code = self.u32()?;
        let value = self.u64()?;
        let short = self.array::<1>()?[0];
        let len = if short == u8::MAX {
            let long = self.u32()?;
            if long < u32::from(u8::MAX) {
                return Err(self.bad("non-canonical script length"));
            }
            usize::try_from(long).unwrap_or(usize::MAX)
        } else {
            usize::from(short)
        };
        let script = self.take(len)?.to_vec();
        Ok(HintCoin::from_code(
            code,
            TxOut {
                value: Amount::from_sat(value),
                script_pubkey: Script::from_bytes(script),
            },
        ))
    }

    fn finish(&self) -> Result<(), Error> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(self.bad("trailing bytes"))
        }
    }
}
