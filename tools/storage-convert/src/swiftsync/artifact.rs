use std::io::Read;
use std::ops::Range;
use std::path::{Path, PathBuf};

use bitcoin_rs_consensus::primitives::{Amount, Hash256, OutPoint, Script, TxOut, Txid};
use sha2::Digest as _;

use super::blocks::{Charge, InputBudget, InputBytes};
use crate::snapshot::BootstrapError;

const CHUNK_MAGIC: [u8; 8] = *b"SSCHUNK2";
const MANIFEST_MAGIC: [u8; 8] = *b"SSMANIF1";
const MODE_FULL: u8 = 0;
pub(crate) const MANIFEST_FILE: &str = "manifest.bin";

pub(crate) type Digest = [u8; 32];

pub(crate) fn chunk_file(index: usize) -> String {
    format!("chunk-{index:05}.bin")
}

pub(crate) fn digest(bytes: &[u8]) -> Digest {
    sha2::Sha256::digest(bytes).into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HintCoin {
    pub(crate) height: u32,
    pub(crate) coinbase: bool,
    pub(crate) txout: TxOut,
}

impl HintCoin {
    pub(crate) fn code(&self) -> u32 {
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
pub(crate) struct BlockUndo {
    pub(crate) spent: Vec<HintCoin>,
    pub(crate) overwritten: Vec<(OutPoint, HintCoin)>,
}

#[derive(Debug)]
pub(crate) struct ChunkWriter {
    first_height: u32,
    counts: Vec<u32>,
    records: Vec<u8>,
    unspent: Vec<u64>,
}

impl ChunkWriter {
    pub(crate) const fn new(first_height: u32) -> Self {
        Self {
            first_height,
            counts: Vec::new(),
            records: Vec::new(),
            unspent: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, outputs: u32, undo: &BlockUndo) {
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

    pub(crate) fn set_unspent(&mut self, local_index: u64) {
        self.unspent.push(local_index);
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, BootstrapError> {
        let total: u64 = self.counts.iter().map(|count| u64::from(*count)).sum();
        let mut bits = vec![0_u8; usize::try_from(total.div_ceil(8)).unwrap_or(usize::MAX)];
        for index in &self.unspent {
            let (byte, mask) = position(*index);
            let Some(value) = bits.get_mut(byte) else {
                return Err(BootstrapError::UnspentBeyondChunk {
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
        out.push(MODE_FULL);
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
pub(super) struct Chunk<'a> {
    first_height: u32,
    counts: Vec<u32>,
    starts: Vec<u64>,
    bits: Range<usize>,
    records: Vec<Range<usize>>,
    bytes: InputBytes<'a>,
    _index_charge: Option<Charge<'a>>,
    path: PathBuf,
}

impl<'a> Chunk<'a> {
    pub(super) fn parse(
        bytes: impl Into<InputBytes<'a>>,
        path: &Path,
    ) -> Result<Self, BootstrapError> {
        let bytes = bytes.into();
        let mut reader = Reader::new(&bytes, path);
        reader.magic(CHUNK_MAGIC)?;
        reader.mode()?;
        let first_height = reader.u32()?;
        let blocks = reader.u32()?;
        let entries = usize::try_from(blocks).unwrap_or(usize::MAX);
        if entries > (bytes.len() - reader.offset()) / 8 {
            return Err(reader.bad("truncated block counts or record lengths"));
        }
        let index_bytes = entries
            .checked_mul(size_of::<u32>() + size_of::<u64>() + size_of::<Range<usize>>())
            .ok_or_else(|| reader.bad("chunk index size overflow"))?;
        let index_charge = bytes.charge_index(path, index_bytes)?;
        let mut counts = Vec::with_capacity(entries);
        let mut starts = Vec::with_capacity(entries);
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
            first_height,
            counts,
            starts,
            bits,
            records,
            _index_charge: index_charge,
            bytes,
            path: path.to_path_buf(),
        })
    }

    pub(crate) const fn first_height(&self) -> u32 {
        self.first_height
    }

    pub(crate) fn blocks(&self) -> usize {
        self.counts.len()
    }

    pub(crate) fn outputs(&self, local: usize) -> Option<(u64, u32)> {
        Some((*self.starts.get(local)?, *self.counts.get(local)?))
    }

    pub(crate) fn is_unspent(&self, index: u64) -> bool {
        let (byte, mask) = position(index);
        self.bytes[self.bits.clone()]
            .get(byte)
            .is_some_and(|value| value & mask != 0)
    }

    pub(crate) fn block_undo(&self, local: usize) -> Result<BlockUndo, BootstrapError> {
        let range = self
            .records
            .get(local)
            .ok_or_else(|| BootstrapError::ArtifactFormat {
                path: self.path.clone(),
                reason: format!("no undo record for block {local} of the chunk"),
            })?;
        let mut reader = Reader::new(&self.bytes[range.clone()], &self.path);
        let spent_len = reader.u32()?;
        let spent_count = usize::try_from(spent_len).unwrap_or(usize::MAX);
        if spent_count > range.len().saturating_sub(8) / 13 {
            return Err(reader.bad("truncated spent coins"));
        }
        let mut spent = Vec::with_capacity(spent_count);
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
pub(crate) struct Manifest {
    pub(crate) network_magic: [u8; 4],
    pub(crate) chunk_blocks: u32,
    pub(crate) blocks: u32,
    pub(crate) tip: Hash256,
    pub(crate) chunks: Vec<Digest>,
}

impl Manifest {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.chunks.len().saturating_mul(32).saturating_add(61));
        out.extend_from_slice(&MANIFEST_MAGIC);
        out.extend_from_slice(&self.network_magic);
        out.push(MODE_FULL);
        put_u32(&mut out, self.chunk_blocks);
        put_u32(&mut out, self.blocks);
        out.extend_from_slice(self.tip.as_byte_array());
        for chunk in &self.chunks {
            out.extend_from_slice(chunk);
        }
        out
    }

    pub(crate) fn decode(bytes: &[u8], path: &Path) -> Result<Self, BootstrapError> {
        let mut reader = Reader::new(bytes, path);
        reader.magic(MANIFEST_MAGIC)?;
        let network_magic = reader.array::<4>()?;
        reader.mode()?;
        let chunk_blocks = reader.u32()?;
        let blocks = reader.u32()?;
        let tip = Hash256::from_le_bytes(&reader.array::<32>()?);
        if chunk_blocks == 0 || blocks == 0 {
            return Err(reader.bad("zero chunk size or block count"));
        }
        let count = blocks.div_ceil(chunk_blocks);
        let entries = usize::try_from(count).unwrap_or(usize::MAX);
        if entries > (bytes.len() - reader.offset()) / size_of::<Digest>() {
            return Err(reader.bad("truncated chunk digests"));
        }
        let mut chunks = Vec::with_capacity(entries);
        for _ in 0..count {
            chunks.push(reader.array::<32>()?);
        }
        reader.finish()?;
        Ok(Self {
            network_magic,
            chunk_blocks,
            blocks,
            tip,
            chunks,
        })
    }
}

fn file_digest(path: &Path, budget: &InputBudget) -> Result<Digest, BootstrapError> {
    let metadata = std::fs::metadata(path).map_err(BootstrapError::io(path))?;
    if !metadata.is_file() {
        return Err(BootstrapError::ArtifactFormat {
            path: path.to_owned(),
            reason: "expected a regular chunk file".to_owned(),
        });
    }
    let len = metadata.len();
    let mut file = std::fs::File::open(path)
        .map_err(BootstrapError::io(path))?
        .take(len.saturating_add(1));
    let size = usize::try_from(len)
        .unwrap_or(usize::MAX)
        .min(64 << 10)
        .min(budget.remaining())
        .max(1);
    let _charge = budget.reserve(path, size)?;
    let mut scratch = vec![0; size];
    let mut hash = sha2::Sha256::new();
    loop {
        let read = file.read(&mut scratch).map_err(BootstrapError::io(path))?;
        if read == 0 {
            if file.limit() != 1 {
                return Err(BootstrapError::ArtifactFormat {
                    path: path.to_owned(),
                    reason: "chunk length changed during hashing".to_owned(),
                });
            }
            return Ok(hash.finalize().into());
        }
        hash.update(&scratch[..read]);
    }
}

pub(crate) fn seal(dir: &Path, manifest: &Manifest) -> Result<Digest, BootstrapError> {
    let budget = InputBudget::new(super::MAX_INPUT_BYTES);
    let chunks = (0..manifest.chunks.len())
        .map(|index| file_digest(&dir.join(chunk_file(index)), &budget))
        .collect::<Result<Vec<_>, BootstrapError>>()?;
    let bytes = Manifest {
        chunks,
        ..manifest.clone()
    }
    .encode();
    let path = dir.join(MANIFEST_FILE);
    std::fs::write(&path, &bytes).map_err(BootstrapError::io(path))?;
    Ok(digest(&bytes))
}

#[derive(Debug)]
pub(super) struct Artifacts<'a> {
    manifest: Manifest,
    dir: PathBuf,
    budget: &'a InputBudget,
}

impl<'a> Artifacts<'a> {
    pub(super) fn load(
        dir: &Path,
        manifest: Manifest,
        budget: &'a InputBudget,
    ) -> Result<Self, BootstrapError> {
        let artifacts = Self {
            manifest,
            dir: dir.to_owned(),
            budget,
        };
        let mut bad = Vec::new();
        let mut malformed = None;
        for (index, _) in artifacts.manifest.chunks.iter().enumerate() {
            match artifacts.read_chunk(index) {
                Ok(_) => {}
                Err(BootstrapError::SwiftSyncChunks { .. }) => bad.push(index),
                Err(error) => {
                    malformed.get_or_insert(error);
                }
            }
        }
        if !bad.is_empty() {
            return Err(BootstrapError::SwiftSyncChunks { chunks: bad });
        }
        if let Some(error) = malformed {
            return Err(error);
        }
        Ok(artifacts)
    }

    pub(super) const fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub(super) fn remaining(&self) -> usize {
        self.budget.remaining()
    }

    pub(super) fn chunk(&self, index: usize) -> Result<Chunk<'a>, BootstrapError> {
        match self.read_chunk(index) {
            Err(BootstrapError::SwiftSyncChunks { .. }) => {
                let mut bad = Vec::new();
                for (other, expected) in self.manifest.chunks.iter().enumerate() {
                    if other == index
                        || file_digest(&self.dir.join(chunk_file(other)), self.budget)
                            .ok()
                            .as_ref()
                            != Some(expected)
                    {
                        bad.push(other);
                    }
                }
                Err(BootstrapError::SwiftSyncChunks { chunks: bad })
            }
            result => result,
        }
    }

    fn read_chunk(&self, index: usize) -> Result<Chunk<'a>, BootstrapError> {
        let path = self.dir.join(chunk_file(index));
        let damaged = || BootstrapError::SwiftSyncChunks {
            chunks: vec![index],
        };
        let expected = self.manifest.chunks[index];
        let metadata = std::fs::metadata(&path).map_err(|_| damaged())?;
        if !metadata.is_file() {
            return Err(damaged());
        }
        let len = metadata.len();
        let bytes = match self.budget.read_file(&path, len) {
            Ok(bytes) if digest(&bytes) == expected => bytes,
            Err(error @ BootstrapError::ArtifactFormat { .. })
                if file_digest(&path, self.budget).ok() == Some(expected) =>
            {
                return Err(error);
            }
            _ => return Err(damaged()),
        };
        let chunk = Chunk::parse(bytes, &path)?;
        let first = u32::try_from(index)
            .unwrap_or(u32::MAX)
            .saturating_mul(self.manifest.chunk_blocks);
        let expected = self
            .manifest
            .chunk_blocks
            .min(self.manifest.blocks.saturating_sub(first));
        if chunk.first_height() != first || u32::try_from(chunk.blocks()).ok() != Some(expected) {
            return Err(BootstrapError::ArtifactFormat {
                path,
                reason: "chunk shape differs from the manifest".to_owned(),
            });
        }
        Ok(chunk)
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

    fn bad(&self, reason: &str) -> BootstrapError {
        BootstrapError::ArtifactFormat {
            path: self.path.to_path_buf(),
            reason: reason.to_owned(),
        }
    }

    const fn offset(&self) -> usize {
        self.offset
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], BootstrapError> {
        let end = self
            .offset
            .checked_add(len)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| self.bad("truncated record"))?;
        let head = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], BootstrapError> {
        let mut out = [0_u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, BootstrapError> {
        Ok(u32::from_le_bytes(self.array::<4>()?))
    }

    fn u64(&mut self) -> Result<u64, BootstrapError> {
        Ok(u64::from_le_bytes(self.array::<8>()?))
    }

    fn magic(&mut self, magic: [u8; 8]) -> Result<(), BootstrapError> {
        if self.array::<8>()? != magic {
            return Err(self.bad("unknown magic"));
        }
        Ok(())
    }

    fn mode(&mut self) -> Result<(), BootstrapError> {
        if self.array::<1>()?[0] != MODE_FULL {
            return Err(self.bad("only full-mode artifacts are accepted"));
        }
        Ok(())
    }

    fn coin(&mut self) -> Result<HintCoin, BootstrapError> {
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

    fn finish(&self) -> Result<(), BootstrapError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(self.bad("trailing bytes"))
        }
    }
}
