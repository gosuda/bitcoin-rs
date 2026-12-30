use hashbrown::{HashMap, HashSet};

use bitcoin_rs_consensus::primitives::{Amount, Block, BlockImage, Hash256, OutPoint, TxOut};
use thiserror::Error;

use crate::utxo::compress::{
    SCRIPT_SPECIAL_SCRIPTS_COUNT, compress_amount, compress_script, decompress_amount,
    decompress_script, read_varint, write_varint_at, write_varint_into,
};
use crate::utxo::contract::{UndoBatch, UtxoAdd};

pub const UNDO_FORMAT_VERSION: u8 = 3;

const HEADER_BYTES: usize = 1 + 32;
const MAX_COIN_FRAMING_BYTES: usize = 10 + 3 + 6;
const MAX_EXTRA_FRAMING_BYTES: usize = 36 + MAX_COIN_FRAMING_BYTES;
const MIN_COIN_BYTES: usize = 3;
const ESTIMATED_COIN_BYTES: usize = 28;
const UNCOMPRESSED_KEY_CODES: core::ops::RangeInclusive<u64> = 4..=5;
const UNCOMPRESSED_KEY_SCRIPT_LEN: usize = 67;

pub fn record_size_limit(block: &Block, max_spent_script: usize) -> usize {
    let inputs = block
        .txs
        .iter()
        .filter(|tx| !tx.is_coinbase())
        .map(|tx| tx.inputs.len())
        .sum::<usize>();
    let outputs = block.txs.iter().map(|tx| tx.outputs.len()).sum::<usize>();
    HEADER_BYTES
        .saturating_add(2 * 10)
        .saturating_add(inputs.div_ceil(8))
        .saturating_add(
            inputs.saturating_mul(MAX_COIN_FRAMING_BYTES.saturating_add(max_spent_script)),
        )
        .saturating_add(outputs.saturating_mul(MAX_EXTRA_FRAMING_BYTES))
        .saturating_add(block.total_size())
}

/// The previous outputs of the non-coinbase inputs of `block`, in block order.
///
/// A version 3 undo record stores no outpoint for a spent coin. Its bitmap has one bit
/// for each entry of this list, and the coins follow in the same order.
#[must_use]
pub fn block_input_outpoints(block: &Block) -> Vec<OutPoint> {
    let total = block
        .txs
        .iter()
        .filter(|tx| !tx.is_coinbase())
        .map(|tx| tx.inputs.len())
        .sum();
    let mut outpoints = Vec::with_capacity(total);
    for tx in &block.txs {
        if tx.is_coinbase() {
            continue;
        }
        outpoints.extend(tx.inputs.iter().map(|input| input.previous_output));
    }
    outpoints
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum UndoCodecError {
    #[error("undo record truncated: wanted {wanted} more bytes, {available} available")]
    Truncated { wanted: usize, available: usize },
    #[error("unsupported undo record version {found}, expected {expected}")]
    UnsupportedVersion { found: u8, expected: u8 },
    #[error("undo record is for block {found}, not {expected}")]
    BlockHashMismatch { found: Hash256, expected: Hash256 },
    #[error("undo record contains a malformed transaction output")]
    MalformedTxOut,
    #[error("undo record has {trailing} trailing bytes")]
    TrailingBytes { trailing: usize },
    #[error("undo record claims {count} entries but only {available} bytes remain")]
    CountTooLarge { count: u32, available: usize },
    #[error("undo record claims {count} entries, exceeding the block-derived limit {limit}")]
    BlockCountLimit { count: u32, limit: usize },
    #[error("undo record coinbase flag {found} is not 0 or 1")]
    InvalidCoinbase { found: u8 },
    #[error("undo record repeats outpoint {txid}:{vout}")]
    DuplicateOutpoint { txid: Hash256, vout: u32 },
    #[error("undo record does not match its block: {reason}")]
    BlockMismatch { reason: &'static str },
}

/// `block_input_outpoints` for a block image, without a materialized block.
#[must_use]
pub fn block_image_input_outpoints(image: &BlockImage) -> Vec<OutPoint> {
    let tx_count = image.tx_count();
    let upper = (0..tx_count)
        .map(|index| image.tx(index).input_count())
        .sum::<usize>()
        .saturating_sub(usize::from(tx_count > 0));
    let mut outpoints = Vec::with_capacity(upper);
    for index in 0..tx_count {
        let tx = image.tx(index);
        let count = tx.input_count();
        if count == 0 {
            continue;
        }
        let first = tx.input_outpoint(0);
        if count == 1 && first.is_null() {
            continue;
        }
        outpoints.push(first);
        for input in 1..count {
            outpoints.push(tx.input_outpoint(input));
        }
    }
    outpoints
}

/// Encodes the spent coins of one block.
///
/// `inputs` is `block_input_outpoints` of the block. A restored coin that is an input
/// of the block is stored without its outpoint. Any other restored coin is stored with
/// its outpoint. An empty `inputs` gives the explicit form: each coin keeps its
/// outpoint, and the record decodes against any block. The offline converter uses the
/// explicit form for a record whose block body is absent.
pub fn encode(
    batch: &UndoBatch,
    block_hash: Hash256,
    inputs: &[OutPoint],
) -> Result<Vec<u8>, UndoCodecError> {
    let restores = batch.restores();
    if restores_follow_inputs(restores, inputs) {
        return encode_in_block_order(restores, block_hash, inputs);
    }
    encode_with_outpoint_map(restores, block_hash, inputs)
}

/// Encodes restores of any order through a map from outpoint to coin.
///
/// These bytes are the reference for `encode_in_block_order`: the record format has
/// one form, so restores that follow the block inputs must encode to these bytes.
fn encode_with_outpoint_map(
    restores: &[UtxoAdd],
    block_hash: Hash256,
    inputs: &[OutPoint],
) -> Result<Vec<u8>, UndoCodecError> {
    let mut by_outpoint: HashMap<OutPoint, &UtxoAdd> = HashMap::with_capacity(restores.len());
    for add in restores {
        if by_outpoint.insert(add.outpoint, add).is_some() {
            return Err(duplicate(add.outpoint));
        }
    }

    let extra_hint = if inputs.is_empty() {
        restores.len().saturating_mul(36 + ESTIMATED_COIN_BYTES)
    } else {
        restores.len().saturating_mul(ESTIMATED_COIN_BYTES)
    };
    let (mut out, bitmap_at) = start_record(block_hash, inputs.len(), extra_hint);
    for (index, outpoint) in inputs.iter().enumerate() {
        if let Some(add) = by_outpoint.remove(outpoint) {
            out[bitmap_at + index / 8] |= 1 << (index % 8);
            put_coin(&mut out, add)?;
        }
    }

    write_varint_into(&mut out, len_u64(by_outpoint.len()));
    if !by_outpoint.is_empty() {
        for add in restores {
            if by_outpoint.contains_key(&add.outpoint) {
                out.extend_from_slice(add.outpoint.txid.as_bytes());
                out.extend_from_slice(&add.outpoint.vout.to_le_bytes());
                put_coin(&mut out, add)?;
            }
        }
    }
    Ok(out)
}

/// Whether `inputs` are distinct and `restores` are a subsequence of them in order.
///
/// Distinct inputs guarantee that any matched subsequence of `restores` has distinct
/// outpoints and matches each outpoint's first occurrence, matching the map path's
/// result on both valid and duplicate inputs.
fn restores_follow_inputs(restores: &[UtxoAdd], inputs: &[OutPoint]) -> bool {
    if restores.len() > inputs.len() {
        return false;
    }
    match inputs.len() {
        0..=1 => restores
            .first()
            .is_none_or(|add| inputs.first().is_some_and(|op| add.outpoint == *op)),
        2..=32 => restores_follow_distinct_inputs::<64>(restores, inputs),
        33..=128 => restores_follow_distinct_inputs::<256>(restores, inputs),
        129..=512 => restores_follow_distinct_inputs::<1024>(restores, inputs),
        513..=4096 => restores_follow_distinct_inputs::<8192>(restores, inputs),
        4097..=8192 => restores_follow_distinct_inputs::<16384>(restores, inputs),
        _ => false,
    }
}

const MAX_SEEN_PROBES: usize = 32;
const FIBONACCI_64: u64 = 0x9E37_79B9_7F4A_7C15;

#[inline]
fn outpoint_slot<const SLOTS: usize>(outpoint: &OutPoint) -> usize {
    let bytes = outpoint.txid.as_bytes();
    let low = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let high = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let mixed = low
        .wrapping_add(high.rotate_left(32))
        .wrapping_add(u64::from(outpoint.vout).wrapping_mul(FIBONACCI_64))
        .wrapping_mul(FIBONACCI_64);
    let shift = 64 - SLOTS.trailing_zeros();
    usize::try_from(mixed >> shift).unwrap_or(0)
}

#[inline(never)]
fn restores_follow_distinct_inputs<const SLOTS: usize>(
    restores: &[UtxoAdd],
    inputs: &[OutPoint],
) -> bool {
    const {
        assert!(SLOTS.is_power_of_two());
        assert!(SLOTS <= 16_384);
    }
    let mut slots = [0_u16; SLOTS];
    let mask = SLOTS - 1;
    let mut matched = 0;
    for (index, outpoint) in inputs.iter().enumerate() {
        let Ok(entry) = u16::try_from(index + 1) else {
            return false;
        };
        let mut slot = outpoint_slot::<SLOTS>(outpoint);
        let mut inserted = false;
        for _ in 0..MAX_SEEN_PROBES {
            let held = slots[slot];
            if held == 0 {
                slots[slot] = entry;
                inserted = true;
                break;
            }
            if inputs[usize::from(held) - 1] == *outpoint {
                return false;
            }
            slot = (slot + 1) & mask;
        }
        if !inserted {
            return false;
        }
        if restores
            .get(matched)
            .is_some_and(|add| add.outpoint == *outpoint)
        {
            matched += 1;
        }
    }
    matched == restores.len()
}

/// Encodes restores that follow block-input order, without building a map.
///
/// The caller checks `restores_follow_inputs`, so `inputs` are distinct and every
/// restore matches its unique input in order. Under that precondition this pass
/// yields the same bytes as the map form: the bitmap marks each restored input in
/// order, and there are no extra restores.
fn encode_in_block_order(
    restores: &[UtxoAdd],
    block_hash: Hash256,
    inputs: &[OutPoint],
) -> Result<Vec<u8>, UndoCodecError> {
    let (mut out, bitmap_at) = start_record(
        block_hash,
        inputs.len(),
        restores.len().saturating_mul(ESTIMATED_COIN_BYTES),
    );
    let mut next = 0;
    for (index, outpoint) in inputs.iter().enumerate() {
        let Some(add) = restores.get(next) else { break };
        if add.outpoint == *outpoint {
            out[bitmap_at + index / 8] |= 1 << (index % 8);
            put_coin(&mut out, add)?;
            next += 1;
        }
    }
    out.push(0);
    Ok(out)
}

fn start_record(block_hash: Hash256, input_count: usize, payload_hint: usize) -> (Vec<u8>, usize) {
    let bitmap_bytes = input_count.div_ceil(8);
    let mut out = Vec::with_capacity(
        HEADER_BYTES
            .saturating_add(10)
            .saturating_add(bitmap_bytes)
            .saturating_add(payload_hint)
            .saturating_add(10),
    );
    out.push(UNDO_FORMAT_VERSION);
    out.extend_from_slice(&block_hash.to_le_bytes());
    write_varint_into(&mut out, len_u64(input_count));
    let bitmap_at = out.len();
    out.resize(bitmap_at + bitmap_bytes, 0);
    (out, bitmap_at)
}

fn count_bitmap_ones(bitmap: &[u8]) -> usize {
    let (words, tail) = bitmap.as_chunks::<8>();
    let mut total = 0_usize;
    for word in words {
        total = total.saturating_add(
            usize::try_from(u64::from_le_bytes(*word).count_ones()).unwrap_or(usize::MAX),
        );
    }
    for &byte in tail {
        total = total.saturating_add(usize::try_from(byte.count_ones()).unwrap_or(usize::MAX));
    }
    total
}

fn for_each_set_bit(
    bitmap: &[u8],
    mut visit: impl FnMut(usize) -> Result<(), UndoCodecError>,
) -> Result<(), UndoCodecError> {
    let (words, tail) = bitmap.as_chunks::<8>();
    for (word_index, bytes) in words.iter().enumerate() {
        let mut bits = u64::from_le_bytes(*bytes);
        let base = word_index * 64;
        while bits != 0 {
            let bit = usize::try_from(bits.trailing_zeros()).unwrap_or(0);
            visit(base + bit)?;
            bits &= bits - 1;
        }
    }
    let tail_base = words.len() * 64;
    for (byte_offset, &byte) in tail.iter().enumerate() {
        let mut bits = byte;
        let base = tail_base + byte_offset * 8;
        while bits != 0 {
            let bit = usize::try_from(bits.trailing_zeros()).unwrap_or(0);
            visit(base + bit)?;
            bits &= bits - 1;
        }
    }
    Ok(())
}

#[inline(never)]
fn decode_spent_with_stack_slots<const SLOTS: usize>(
    cursor: &mut Cursor<'_>,
    bitmap: &[u8],
    inputs: &[OutPoint],
    restores: &mut Vec<UtxoAdd>,
) -> Result<(), UndoCodecError> {
    const {
        assert!(SLOTS.is_power_of_two());
        assert!(SLOTS <= 16_384);
    }
    let mut slots = [0_u16; SLOTS];
    let mask = SLOTS - 1;
    let mut overflow: Option<HashSet<OutPoint>> = None;
    for_each_set_bit(bitmap, |index| {
        let outpoint = inputs[index];
        if let Some(seen) = overflow.as_mut() {
            reject_duplicate(seen, outpoint)?;
        } else {
            let entry = u16::try_from(index + 1).unwrap_or(u16::MAX);
            let mut slot = outpoint_slot::<SLOTS>(&outpoint);
            let mut inserted = false;
            for _ in 0..MAX_SEEN_PROBES {
                let held = slots[slot];
                if held == 0 {
                    slots[slot] = entry;
                    inserted = true;
                    break;
                }
                if inputs[usize::from(held) - 1] == outpoint {
                    return Err(duplicate(outpoint));
                }
                slot = (slot + 1) & mask;
            }
            if !inserted {
                let mut seen: HashSet<OutPoint> = HashSet::with_capacity(restores.len() + 16);
                seen.extend(restores.iter().map(|add| add.outpoint));
                reject_duplicate(&mut seen, outpoint)?;
                overflow = Some(seen);
            }
        }
        restores.push(cursor.take_coin(outpoint)?);
        Ok(())
    })
}

/// Decodes a record against `inputs`, the `block_input_outpoints` of its block.
pub fn decode(
    bytes: &[u8],
    expected_hash: Hash256,
    inputs: &[OutPoint],
) -> Result<UndoBatch, UndoCodecError> {
    decode_bounded(bytes, expected_hash, inputs, usize::MAX)
}

pub fn decode_bounded(
    bytes: &[u8],
    expected_hash: Hash256,
    inputs: &[OutPoint],
    max_restores: usize,
) -> Result<UndoBatch, UndoCodecError> {
    let mut cursor = Cursor::new(bytes);
    let version = cursor.take_array::<1>()?[0];
    if version != UNDO_FORMAT_VERSION {
        return Err(UndoCodecError::UnsupportedVersion {
            found: version,
            expected: UNDO_FORMAT_VERSION,
        });
    }

    let found = Hash256::from_le_bytes(&cursor.take_array::<32>()?);
    if found != expected_hash {
        return Err(UndoCodecError::BlockHashMismatch {
            found,
            expected: expected_hash,
        });
    }

    let stored_inputs = cursor.take_varint()?;
    let inputs = if stored_inputs == 0 { &[][..] } else { inputs };
    if stored_inputs != len_u64(inputs.len()) {
        return Err(UndoCodecError::BlockMismatch {
            reason: "undo input count differs from the block input count",
        });
    }
    let bitmap = cursor.take(inputs.len().div_ceil(8))?;
    let padding = inputs.len() % 8;
    if padding != 0 && bitmap.last().is_some_and(|last| last >> padding != 0) {
        return Err(UndoCodecError::BlockMismatch {
            reason: "undo input bitmap has bits past the block input count",
        });
    }
    let spent = count_bitmap_ones(bitmap);
    if spent > max_restores {
        return Err(count_limit(spent, max_restores));
    }

    let mut restores = Vec::with_capacity(spent.min(MAX_PREALLOC));
    let mut heap_seen: Option<HashSet<OutPoint>> = None;
    if spent <= 1 {
        for_each_set_bit(bitmap, |index| {
            restores.push(cursor.take_coin(inputs[index])?);
            Ok(())
        })?;
    } else if inputs.len() < usize::from(u16::MAX) && spent <= 8_192 {
        match spent {
            2..=32 => {
                decode_spent_with_stack_slots::<64>(&mut cursor, bitmap, inputs, &mut restores)?
            }
            33..=128 => {
                decode_spent_with_stack_slots::<256>(&mut cursor, bitmap, inputs, &mut restores)?;
            }
            129..=512 => {
                decode_spent_with_stack_slots::<1024>(&mut cursor, bitmap, inputs, &mut restores)?;
            }
            513..=4_096 => {
                decode_spent_with_stack_slots::<8192>(&mut cursor, bitmap, inputs, &mut restores)?;
            }
            _ => {
                decode_spent_with_stack_slots::<16384>(&mut cursor, bitmap, inputs, &mut restores)?;
            }
        }
    } else {
        let mut seen = HashSet::with_capacity(spent.min(MAX_PREALLOC));
        for_each_set_bit(bitmap, |index| {
            let outpoint = inputs[index];
            reject_duplicate(&mut seen, outpoint)?;
            restores.push(cursor.take_coin(outpoint)?);
            Ok(())
        })?;
        heap_seen = Some(seen);
    }

    let extras = cursor.take_varint()?;
    let available = cursor.remaining();
    let extra_count = usize::try_from(extras)
        .ok()
        .filter(|count| {
            count
                .checked_mul(36 + MIN_COIN_BYTES)
                .is_some_and(|needed| needed <= available)
        })
        .ok_or(UndoCodecError::CountTooLarge {
            count: u32::try_from(extras).unwrap_or(u32::MAX),
            available,
        })?;
    if extra_count > max_restores - spent {
        return Err(count_limit(spent.saturating_add(extra_count), max_restores));
    }
    if extra_count > 0 {
        let block_inputs: HashSet<OutPoint> = inputs.iter().copied().collect();
        let mut seen = match heap_seen {
            Some(mut seen) => {
                seen.reserve(extra_count.min(MAX_PREALLOC));
                seen
            }
            None => {
                let mut seen = HashSet::with_capacity(
                    restores.len().saturating_add(extra_count.min(MAX_PREALLOC)),
                );
                seen.extend(restores.iter().map(|add| add.outpoint));
                seen
            }
        };
        for _ in 0..extra_count {
            let outpoint = cursor.take_outpoint()?;
            if block_inputs.contains(&outpoint) {
                return Err(UndoCodecError::BlockMismatch {
                    reason: "an input coin is stored with its outpoint",
                });
            }
            reject_duplicate(&mut seen, outpoint)?;
            restores.push(cursor.take_coin(outpoint)?);
        }
    }

    let trailing = cursor.remaining();
    if trailing != 0 {
        return Err(UndoCodecError::TrailingBytes { trailing });
    }
    Ok(UndoBatch::from_parts(restores, Vec::new()))
}

const MAX_PREALLOC: usize = 4096;

fn len_u64(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

fn count_limit(count: usize, limit: usize) -> UndoCodecError {
    UndoCodecError::BlockCountLimit {
        count: u32::try_from(count).unwrap_or(u32::MAX),
        limit,
    }
}

fn duplicate(outpoint: OutPoint) -> UndoCodecError {
    UndoCodecError::DuplicateOutpoint {
        txid: outpoint.txid.into(),
        vout: outpoint.vout,
    }
}

fn reject_duplicate(
    seen: &mut HashSet<OutPoint>,
    outpoint: OutPoint,
) -> Result<(), UndoCodecError> {
    if seen.insert(outpoint) {
        return Ok(());
    }
    Err(duplicate(outpoint))
}

/// The compact form of a script, for the forms that need no curve arithmetic.
///
/// A pay-to-public-key script with an uncompressed key is the only compact form with
/// this length. The record keeps it raw, so the function does not examine its key.
fn compact_script(script: &[u8]) -> Option<(u64, &[u8])> {
    if script.len() == UNCOMPRESSED_KEY_SCRIPT_LEN {
        return None;
    }
    compress_script(script)
}

fn put_coin(out: &mut Vec<u8>, add: &UtxoAdd) -> Result<(), UndoCodecError> {
    let amount =
        compress_amount(add.txout.value.to_sat()).map_err(|_| UndoCodecError::MalformedTxOut)?;
    let script = add.txout.script_pubkey.as_bytes();
    let (code, payload) = match compact_script(script) {
        Some(pair) => pair,
        None => (len_u64(script.len()) + SCRIPT_SPECIAL_SCRIPTS_COUNT, script),
    };
    let packed = (u64::from(add.height) << 1) | u64::from(add.coinbase);
    let mut head = [0_u8; 20];
    let head_len = write_varint_at(amount, &mut head, 0)
        .and_then(|next| write_varint_at(code, &mut head, next))
        .ok_or(UndoCodecError::MalformedTxOut)?;
    let mut tail = [0_u8; 10];
    let tail_len = write_varint_at(packed, &mut tail, 0).ok_or(UndoCodecError::MalformedTxOut)?;
    out.reserve(head_len + payload.len() + tail_len);
    out.extend_from_slice(&head[..head_len]);
    out.extend_from_slice(payload);
    out.extend_from_slice(&tail[..tail_len]);
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    fn take(&mut self, wanted: usize) -> Result<&'a [u8], UndoCodecError> {
        let available = self.remaining();
        if available < wanted {
            return Err(UndoCodecError::Truncated { wanted, available });
        }
        let end = self.offset.saturating_add(wanted);
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or(UndoCodecError::Truncated { wanted, available })?;
        self.offset = end;
        Ok(slice)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], UndoCodecError> {
        let slice = self.take(N)?;
        <[u8; N]>::try_from(slice).map_err(|_| UndoCodecError::Truncated {
            wanted: N,
            available: slice.len(),
        })
    }

    fn take_varint(&mut self) -> Result<u64, UndoCodecError> {
        let (value, next) =
            read_varint(self.bytes, self.offset).map_err(|_| UndoCodecError::Truncated {
                wanted: 1,
                available: self.remaining(),
            })?;
        self.offset = next;
        Ok(value)
    }

    fn take_outpoint(&mut self) -> Result<OutPoint, UndoCodecError> {
        let txid = Hash256::from_le_bytes(&self.take_array::<32>()?);
        let vout = u32::from_le_bytes(self.take_array::<4>()?);
        Ok(OutPoint::new(txid.into(), vout))
    }

    fn take_coin(&mut self, outpoint: OutPoint) -> Result<UtxoAdd, UndoCodecError> {
        let value = decompress_amount(self.take_varint()?).ok_or(UndoCodecError::MalformedTxOut)?;
        let code = self.take_varint()?;
        let script = if code < SCRIPT_SPECIAL_SCRIPTS_COUNT {
            if UNCOMPRESSED_KEY_CODES.contains(&code) {
                return Err(UndoCodecError::MalformedTxOut);
            }
            let data = self.take(if code < 2 { 20 } else { 32 })?;
            decompress_script(code, data).map_err(|_| UndoCodecError::MalformedTxOut)?
        } else {
            let len = usize::try_from(code - SCRIPT_SPECIAL_SCRIPTS_COUNT)
                .map_err(|_| UndoCodecError::MalformedTxOut)?;
            let script = self.take(len)?;
            if compact_script(script).is_some() {
                return Err(UndoCodecError::MalformedTxOut);
            }
            script.to_vec()
        };
        let packed = self.take_varint()?;
        let height = u32::try_from(packed >> 1).map_err(|_| UndoCodecError::MalformedTxOut)?;
        Ok(UtxoAdd::new(
            outpoint,
            TxOut {
                value: Amount::from_sat(value),
                script_pubkey: script.into(),
            },
            packed & 1 == 1,
            height,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        UNDO_FORMAT_VERSION, UndoCodecError, UtxoAdd, block_input_outpoints, decode, encode,
        encode_in_block_order, encode_with_outpoint_map, restores_follow_inputs,
    };
    use crate::utxo::contract::UndoBatch;
    use bitcoin_rs_consensus::primitives::{
        Amount, Block, Hash256, OutPoint, Tx, TxIn, TxOut, Txid,
    };
    use proptest::prelude::*;

    fn hash(byte: u8) -> Hash256 {
        Hash256::from_le_bytes(&[byte; 32])
    }

    fn outpoint(txid: u8, vout: u32) -> OutPoint {
        OutPoint::new(hash(txid).into(), vout)
    }

    fn p2pkh(byte: u8) -> Vec<u8> {
        let mut script = vec![0x76, 0xa9, 0x14];
        script.extend_from_slice(&[byte; 20]);
        script.extend_from_slice(&[0x88, 0xac]);
        script
    }

    fn coin(op: OutPoint, sats: u64, script: Vec<u8>, coinbase: bool, height: u32) -> UtxoAdd {
        let txout = TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: script.into(),
        };
        UtxoAdd::new(op, txout, coinbase, height)
    }

    fn sample() -> UndoBatch {
        UndoBatch::from_parts(
            vec![
                coin(outpoint(1, 0), 50_000, p2pkh(0x11), true, 11),
                coin(outpoint(2, 7), 1, vec![0x51, 0x02], false, 12),
            ],
            Vec::new(),
        )
    }

    fn inputs() -> [OutPoint; 3] {
        [outpoint(1, 0), outpoint(9, 9), outpoint(2, 7)]
    }

    #[test]
    fn a_spent_coin_is_stored_without_its_outpoint() -> Result<(), UndoCodecError> {
        let batch = UndoBatch::from_parts(
            vec![coin(outpoint(1, 0), 50_000, p2pkh(0x11), true, 11)],
            Vec::new(),
        );
        let bytes = encode(&batch, hash(9), &[outpoint(1, 0)])?;

        let header = 1 + 32;
        let input_count_and_bitmap = 1 + 1;
        let amount_script_code_hash_and_height = 1 + 1 + 20 + 1;
        let extra_count = 1;
        assert_eq!(
            bytes.len(),
            header + input_count_and_bitmap + amount_script_code_hash_and_height + extra_count
        );
        assert_eq!(decode(&bytes, hash(9), &[outpoint(1, 0)])?, batch);
        Ok(())
    }

    #[test]
    fn round_trip_keeps_every_field_and_skips_same_block_inputs() -> Result<(), UndoCodecError> {
        let batch = sample();
        let bytes = encode(&batch, hash(9), &inputs())?;

        assert_eq!(decode(&bytes, hash(9), &inputs())?, batch);
        Ok(())
    }

    #[test]
    fn restores_in_block_order_set_one_bit_per_restored_input() -> Result<(), UndoCodecError> {
        let block_inputs: Vec<OutPoint> = (0..40u8)
            .map(|index| outpoint(index, u32::from(index % 3)))
            .collect();
        let restored: Vec<u8> = (0..40u8).filter(|index| index % 4 != 3).collect();
        let batch = UndoBatch::from_parts(
            restored
                .iter()
                .map(|&index| {
                    coin(
                        block_inputs[usize::from(index)],
                        1_000 + u64::from(index),
                        p2pkh(index),
                        false,
                        u32::from(index),
                    )
                })
                .collect(),
            Vec::new(),
        );
        let bytes = encode(&batch, hash(9), &block_inputs)?;
        let bitmap_at = 1 + 32 + 1;
        let mut expected_bitmap = vec![0u8; 5];
        for &index in &restored {
            expected_bitmap[usize::from(index / 8)] |= 1 << (index % 8);
        }
        assert_eq!(bytes[bitmap_at - 1], 40);
        assert_eq!(&bytes[bitmap_at..bitmap_at + 5], expected_bitmap.as_slice());
        assert_eq!(decode(&bytes, hash(9), &block_inputs)?, batch);
        Ok(())
    }

    #[test]
    fn a_restore_that_is_not_an_input_keeps_its_outpoint() -> Result<(), UndoCodecError> {
        let mut batch = sample();
        batch.restore(coin(outpoint(7, 3), 90, vec![0x52], false, 4));
        let bytes = encode(&batch, hash(9), &inputs())?;

        assert_eq!(decode(&bytes, hash(9), &inputs())?, batch);
        Ok(())
    }

    #[test]
    fn the_explicit_form_decodes_against_any_block() -> Result<(), UndoCodecError> {
        let batch = sample();
        let bytes = encode(&batch, hash(9), &[])?;

        assert!(bytes.len() > encode(&batch, hash(9), &inputs())?.len() + 2 * 35);
        assert_eq!(decode(&bytes, hash(9), &inputs())?, batch);
        assert_eq!(decode(&bytes, hash(9), &[])?, batch);
        Ok(())
    }

    #[test]
    fn an_uncompressed_key_script_is_stored_raw() -> Result<(), UndoCodecError> {
        let mut script = vec![0x41, 0x04];
        script.extend_from_slice(&[0x33; 64]);
        script.push(0xac);
        let batch =
            UndoBatch::from_parts(vec![coin(outpoint(1, 0), 5, script, false, 3)], Vec::new());
        let bytes = encode(&batch, hash(9), &[outpoint(1, 0)])?;

        assert_eq!(bytes.len(), 33 + 2 + (1 + 1 + 67 + 1) + 1);
        assert_eq!(decode(&bytes, hash(9), &[outpoint(1, 0)])?, batch);
        Ok(())
    }

    #[test]
    fn an_empty_batch_round_trips() -> Result<(), UndoCodecError> {
        let bytes = encode(&UndoBatch::empty(), hash(4), &inputs())?;
        let decoded = decode(&bytes, hash(4), &inputs())?;
        assert!(decoded.restores().is_empty() && decoded.removes().is_empty());
        Ok(())
    }

    #[test]
    fn read_bound_covers_spent_scripts_and_bip30_overwrite_bytes() -> Result<(), UndoCodecError> {
        let mut block = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
        block.txs[0].outputs[0].script_pubkey = vec![0x51; 20_000].into();
        let mut spend = block.txs[0].clone();
        spend.inputs[0].previous_output = outpoint(1, 0);
        spend.outputs[0].script_pubkey = vec![0x51].into();
        let batch = UndoBatch::from_parts(
            vec![
                coin(outpoint(1, 0), 1, vec![0x51; 10_000], false, 1),
                coin(
                    OutPoint::new(block.txs[0].txid(), 0),
                    1,
                    vec![0x51; 20_000],
                    true,
                    1,
                ),
            ],
            Vec::new(),
        );
        block.txs.push(spend);
        let actual = encode(
            &batch,
            block.block_hash().into(),
            &super::block_input_outpoints(&block),
        )?
        .len();
        assert!(
            actual > super::record_size_limit(&block, 0),
            "spent scripts are not bounded by current output bytes"
        );
        assert!(
            actual <= super::record_size_limit(&block, 10_000),
            "both restore sources fit the codec bound"
        );
        Ok(())
    }

    #[test]
    fn block_image_gives_the_same_inputs_as_the_decoded_block() {
        let mut block = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
        let mut spend = block.txs[0].clone();
        spend.inputs[0].previous_output = outpoint(1, 4);
        let mut second = spend.clone();
        second.inputs[0].previous_output = outpoint(2, 0);
        second.inputs.push(spend.inputs[0].clone());
        second.inputs[1].previous_output = outpoint(3, 1);
        block.txs.push(spend);
        block.txs.push(second);

        let expected = vec![outpoint(1, 4), outpoint(2, 0), outpoint(3, 1)];
        assert_eq!(super::block_input_outpoints(&block), expected);
        assert_eq!(
            super::block_image_input_outpoints(
                &bitcoin_rs_consensus::primitives::BlockImage::from_local(block)
            ),
            expected
        );
    }

    #[test]
    fn a_corrupt_record_is_refused_with_the_matching_error() -> Result<(), UndoCodecError> {
        let whole = encode(&sample(), hash(1), &inputs())?;
        let corrupt = |mutate: &dyn Fn(&mut Vec<u8>)| {
            let mut bytes = whole.clone();
            mutate(&mut bytes);
            bytes
        };
        let repeated = [outpoint(1, 0), outpoint(1, 0)];
        let both = UndoBatch::from_parts(
            vec![coin(outpoint(1, 0), 10, vec![0x51], false, 4)],
            Vec::new(),
        );
        let mut twice = encode(&both, hash(1), &repeated)?;
        twice[34] = 0b11;
        let coin_bytes = twice[35..twice.len() - 1].to_vec();
        twice.splice(35..35, coin_bytes);

        type Expected = fn(&UndoCodecError) -> bool;
        type Case<'a> = (&'a str, Vec<u8>, Hash256, &'a [OutPoint], Expected);
        let cases: [Case<'_>; 8] = [
            (
                "another block",
                whole.clone(),
                hash(2),
                &inputs(),
                |error| matches!(error, UndoCodecError::BlockHashMismatch { .. }),
            ),
            (
                "unknown version",
                corrupt(&|bytes| bytes[0] = UNDO_FORMAT_VERSION.wrapping_add(1)),
                hash(1),
                &inputs(),
                |error| matches!(error, UndoCodecError::UnsupportedVersion { .. }),
            ),
            (
                "trailing bytes",
                corrupt(&|bytes| bytes.push(0)),
                hash(1),
                &inputs(),
                |error| matches!(error, UndoCodecError::TrailingBytes { trailing: 1 }),
            ),
            (
                "a block with another input count",
                whole.clone(),
                hash(1),
                &inputs()[..2],
                |error| matches!(error, UndoCodecError::BlockMismatch { .. }),
            ),
            (
                "bitmap bit past the input count",
                corrupt(&|bytes| bytes[34] |= 0b1000),
                hash(1),
                &inputs(),
                |error| matches!(error, UndoCodecError::BlockMismatch { .. }),
            ),
            (
                "impossible extra count",
                corrupt(&|bytes| {
                    let last = bytes.len() - 1;
                    bytes[last] = 0x7f;
                }),
                hash(1),
                &inputs(),
                |error| matches!(error, UndoCodecError::CountTooLarge { .. }),
            ),
            (
                "uncompressed key code",
                corrupt(&|bytes| bytes[36] = 4),
                hash(1),
                &inputs(),
                |error| matches!(error, UndoCodecError::MalformedTxOut),
            ),
            ("repeated outpoint", twice, hash(1), &repeated, |error| {
                matches!(error, UndoCodecError::DuplicateOutpoint { .. })
            }),
        ];
        for (name, bytes, block, block_inputs, expected) in cases {
            let Err(error) = decode(&bytes, block, block_inputs) else {
                panic!("{name}: a corrupt record decoded");
            };
            assert!(expected(&error), "{name}: unexpected error {error}");
        }

        for cut in [1_usize, 8, 20, 34, whole.len() - 1] {
            assert!(
                decode(&whole[..cut], hash(1), &inputs()).is_err(),
                "truncation at {cut} must be refused"
            );
        }
        Ok(())
    }

    #[test]
    fn a_raw_script_with_a_compact_form_is_refused() -> Result<(), UndoCodecError> {
        let batch = UndoBatch::from_parts(
            vec![coin(outpoint(1, 0), 1, p2pkh(0x22), false, 2)],
            Vec::new(),
        );
        let compact = encode(&batch, hash(1), &[outpoint(1, 0)])?;
        let mut raw = compact[..36].to_vec();
        raw.push(25 + 6);
        raw.extend_from_slice(&p2pkh(0x22));
        raw.extend_from_slice(&compact[compact.len() - 2..]);

        assert!(matches!(
            decode(&raw, hash(1), &[outpoint(1, 0)]),
            Err(UndoCodecError::MalformedTxOut)
        ));
        Ok(())
    }

    #[test]
    fn a_repeated_block_input_gives_the_map_path_result() {
        let inputs = [outpoint(1, 0), outpoint(9, 9), outpoint(1, 0)];
        let repeated = UndoBatch::from_parts(
            vec![
                coin(outpoint(1, 0), 10, p2pkh(0x11), false, 4),
                coin(outpoint(1, 0), 20, p2pkh(0x22), true, 5),
            ],
            Vec::new(),
        );
        assert_eq!(
            encode(&repeated, hash(9), &inputs),
            Err(UndoCodecError::DuplicateOutpoint {
                txid: hash(1),
                vout: 0,
            })
        );
        assert!(!restores_follow_inputs(repeated.restores(), &inputs));

        let shifted = UndoBatch::from_parts(
            vec![
                coin(outpoint(9, 9), 10, p2pkh(0x11), false, 4),
                coin(outpoint(1, 0), 20, p2pkh(0x22), true, 5),
            ],
            Vec::new(),
        );
        assert_eq!(
            encode(&shifted, hash(9), &inputs),
            encode_with_outpoint_map(shifted.restores(), hash(9), &inputs)
        );
        assert!(!restores_follow_inputs(shifted.restores(), &inputs));

        let distinct_inputs = [outpoint(1, 0), outpoint(9, 9)];
        assert_eq!(
            encode(&repeated, hash(9), &distinct_inputs),
            Err(UndoCodecError::DuplicateOutpoint {
                txid: hash(1),
                vout: 0,
            })
        );
        assert!(!restores_follow_inputs(
            repeated.restores(),
            &distinct_inputs
        ));
    }

    #[test]
    fn inputs_beyond_stack_table_limit_still_match_the_map_path() -> Result<(), UndoCodecError> {
        let mut inputs: Vec<OutPoint> = (0..8193_u32)
            .map(|index| {
                let mut bytes = [0_u8; 32];
                bytes[..4].copy_from_slice(&index.to_le_bytes());
                OutPoint::new(Txid(Hash256::from_le_bytes(&bytes)), index % 3)
            })
            .collect();
        let restores: Vec<UtxoAdd> = inputs
            .iter()
            .enumerate()
            .filter(|(index, _)| index % 10 != 0)
            .map(|(index, outpoint)| {
                let height = u32::try_from(index).unwrap_or(u32::MAX);
                coin(
                    *outpoint,
                    1000 + u64::from(height),
                    p2pkh(0x33),
                    false,
                    height,
                )
            })
            .collect();
        let batch = UndoBatch::from_parts(restores, Vec::new());
        assert!(!restores_follow_inputs(batch.restores(), &inputs));
        let expected = encode_with_outpoint_map(batch.restores(), hash(7), &inputs)?;
        assert_eq!(encode(&batch, hash(7), &inputs)?, expected);

        inputs[8192] = inputs[1];
        let mut dup = batch.restores().to_vec();
        dup.push(coin(inputs[1], 5, p2pkh(0x44), false, 9));
        let dup_batch = UndoBatch::from_parts(dup, Vec::new());
        assert_eq!(
            encode(&dup_batch, hash(7), &inputs),
            Err(UndoCodecError::DuplicateOutpoint {
                txid: inputs[1].txid.into(),
                vout: inputs[1].vout,
            })
        );
        Ok(())
    }

    #[test]
    fn decode_handles_large_bitmaps_probe_collisions_and_extra_duplicates()
    -> Result<(), UndoCodecError> {
        let mut large_inputs: Vec<OutPoint> = (0..8200_u32)
            .map(|index| {
                let mut bytes = [0_u8; 32];
                bytes[..4].copy_from_slice(&index.to_le_bytes());
                OutPoint::new(Txid(Hash256::from_le_bytes(&bytes)), index % 5)
            })
            .collect();
        let large_restores: Vec<UtxoAdd> = large_inputs
            .iter()
            .enumerate()
            .filter(|(index, _)| index % 2 == 0 || *index == 8199)
            .map(|(index, outpoint)| {
                let height = u32::try_from(index).unwrap_or(u32::MAX);
                coin(
                    *outpoint,
                    500 + u64::from(height),
                    p2pkh(0x55),
                    false,
                    height,
                )
            })
            .collect();
        let large_batch = UndoBatch::from_parts(large_restores, Vec::new());
        let large_bytes = encode(&large_batch, hash(11), &large_inputs)?;
        assert_eq!(decode(&large_bytes, hash(11), &large_inputs)?, large_batch);

        large_inputs[8199] = large_inputs[0];
        assert_eq!(
            decode(&large_bytes, hash(11), &large_inputs),
            Err(UndoCodecError::DuplicateOutpoint {
                txid: large_inputs[0].txid.into(),
                vout: large_inputs[0].vout,
            })
        );

        let mut colliding_inputs: Vec<OutPoint> = (0..40_u32)
            .map(|candidate| {
                let mut bytes = [0_u8; 32];
                bytes[..16].copy_from_slice(&[0x42; 16]);
                bytes[16..20].copy_from_slice(&candidate.to_le_bytes());
                OutPoint::new(Txid(Hash256::from_le_bytes(&bytes)), 7)
            })
            .collect();
        let target_slot = super::outpoint_slot::<256>(&colliding_inputs[0]);
        assert!(
            colliding_inputs
                .iter()
                .all(|op| super::outpoint_slot::<256>(op) == target_slot)
        );
        let colliding_restores: Vec<UtxoAdd> = colliding_inputs
            .iter()
            .enumerate()
            .map(|(i, op)| {
                let h = u32::try_from(i + 1).unwrap_or(1);
                coin(*op, 1000 + u64::from(h), p2pkh(0x66), false, h)
            })
            .collect();
        let colliding_batch = UndoBatch::from_parts(colliding_restores, Vec::new());
        let colliding_bytes = encode(&colliding_batch, hash(12), &colliding_inputs)?;
        assert_eq!(
            decode(&colliding_bytes, hash(12), &colliding_inputs)?,
            colliding_batch
        );

        let saved_last = colliding_inputs[39];
        colliding_inputs[39] = colliding_inputs[0];
        assert_eq!(
            decode(&colliding_bytes, hash(12), &colliding_inputs),
            Err(UndoCodecError::DuplicateOutpoint {
                txid: colliding_inputs[0].txid.into(),
                vout: colliding_inputs[0].vout,
            })
        );
        colliding_inputs[39] = colliding_inputs[35];
        assert_eq!(
            decode(&colliding_bytes, hash(12), &colliding_inputs),
            Err(UndoCodecError::DuplicateOutpoint {
                txid: colliding_inputs[35].txid.into(),
                vout: colliding_inputs[35].vout,
            })
        );
        colliding_inputs[39] = saved_last;

        let small_inputs = &colliding_inputs[..4];
        let extra_op = OutPoint::new(Txid(hash(99)), 3);
        let mut mixed_restores: Vec<UtxoAdd> = small_inputs
            .iter()
            .enumerate()
            .map(|(i, op)| {
                let h = u32::try_from(i + 1).unwrap_or(1);
                coin(*op, 2000 + u64::from(h), p2pkh(0x77), false, h)
            })
            .collect();
        let extra_coin = coin(extra_op, 9000, p2pkh(0x88), false, 50);
        mixed_restores.push(extra_coin.clone());
        let mixed_batch = UndoBatch::from_parts(mixed_restores, Vec::new());
        let mut mixed_bytes = encode(&mixed_batch, hash(13), small_inputs)?;
        assert_eq!(decode(&mixed_bytes, hash(13), small_inputs)?, mixed_batch);

        let single_extra_start = mixed_bytes
            .iter()
            .enumerate()
            .rev()
            .find_map(|(idx, &b)| {
                if b == 1 && mixed_bytes.get(idx + 1..idx + 33) == Some(extra_op.txid.as_bytes()) {
                    Some(idx)
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let extra_entry = mixed_bytes[single_extra_start + 1..].to_vec();
        mixed_bytes[single_extra_start] = 2;
        mixed_bytes.extend_from_slice(&extra_entry);
        assert_eq!(
            decode(&mixed_bytes, hash(13), small_inputs),
            Err(UndoCodecError::DuplicateOutpoint {
                txid: extra_op.txid.into(),
                vout: extra_op.vout,
            })
        );
        Ok(())
    }

    const COIN: u64 = 100_000_000;

    type CoinSpec = (Vec<u8>, u64, bool, u32);

    type InputPlan = (bool, u8, CoinSpec);

    #[derive(Debug)]
    struct BlockPlan {
        density: u8,
        inputs_per_tx: usize,
        txid_tail: [u8; 24],
        input_span: Option<u8>,
        duplicate_restore: Option<(usize, usize, CoinSpec)>,
        inputs: Vec<InputPlan>,
    }

    struct Case {
        hash: Hash256,
        txids: Vec<Txid>,
        inputs: Vec<OutPoint>,
        restores: Vec<UtxoAdd>,
    }

    fn height_strategy() -> impl Strategy<Value = u32> {
        prop_oneof![
            3 => prop::sample::select(vec![
                0_u32, 1, 2, 62, 63, 64, 65, 8_190, 8_191, 8_192, 8_193, 1_048_574, 1_048_575,
                1_048_576, 1_048_577, 134_217_726, 134_217_727, 134_217_728, 134_217_729,
                u32::MAX - 1, u32::MAX,
            ]),
            2 => any::<u32>(),
        ]
    }

    fn sats_strategy() -> impl Strategy<Value = u64> {
        prop_oneof![
            2 => prop::sample::select(vec![
                0_u64,
                1,
                9,
                10,
                11,
                COIN,
                50 * COIN,
                Amount::MAX_MONEY.to_sat(),
            ]),
            3 => 0_u64..=Amount::MAX_MONEY.to_sat(),
        ]
    }

    fn coin_strategy() -> impl Strategy<Value = CoinSpec> {
        (
            prop_oneof![
                3 => any::<[u8; 20]>().prop_map(p2pkh_script),
                2 => any::<[u8; 20]>().prop_map(p2wpkh_script),
                2 => any::<[u8; 32]>().prop_map(p2tr_script),
                1 => (0x02_u8..=0x03, any::<[u8; 32]>())
                    .prop_map(|(prefix, key)| p2pk_script(prefix, key)),
                4 => prop::collection::vec(any::<u8>(), 68..=520),
            ],
            sats_strategy(),
            any::<bool>(),
            height_strategy(),
        )
    }

    fn p2pkh_script(key: [u8; 20]) -> Vec<u8> {
        let mut script = vec![0x76, 0xa9, 0x14];
        script.extend_from_slice(&key);
        script.extend_from_slice(&[0x88, 0xac]);
        script
    }

    fn p2wpkh_script(key: [u8; 20]) -> Vec<u8> {
        let mut script = vec![0x00, 0x14];
        script.extend_from_slice(&key);
        script
    }

    fn p2tr_script(x_only_key: [u8; 32]) -> Vec<u8> {
        let mut script = vec![0x51, 0x20];
        script.extend_from_slice(&x_only_key);
        script
    }

    fn p2pk_script(prefix: u8, key: [u8; 32]) -> Vec<u8> {
        let mut script = vec![0x21, prefix];
        script.extend_from_slice(&key);
        script.push(0xac);
        script
    }

    fn block_plan_strategy() -> impl Strategy<Value = BlockPlan> {
        (
            prop_oneof![1 => Just(0_u8), 1 => Just(100), 2 => 0_u8..=100],
            1_usize..=16,
            any::<[u8; 24]>(),
            prop_oneof![
                2 => Just(None),
                1 => (1_u8..=16).prop_map(Some),
                1 => (17_u8..=100).prop_map(Some),
            ],
            prop_oneof![
                3 => Just(None),
                1 => (any::<usize>(), any::<usize>(), coin_strategy()).prop_map(Some),
            ],
            prop::collection::vec((any::<bool>(), 0_u8..=99, coin_strategy()), 0..=300),
        )
            .prop_map(
                |(density, inputs_per_tx, txid_tail, input_span, duplicate_restore, inputs)| {
                    BlockPlan {
                        density,
                        inputs_per_tx,
                        txid_tail,
                        input_span,
                        duplicate_restore,
                        inputs,
                    }
                },
            )
    }

    fn random_case(plan: BlockPlan) -> Case {
        let mut block = Block {
            txs: vec![Tx {
                inputs: vec![TxIn {
                    previous_output: OutPoint::null(),
                    ..TxIn::default()
                }],
                outputs: vec![TxOut::default()],
                ..Tx::default()
            }],
            ..Block::default()
        };
        let mut txids = vec![block.txs[0].txid()];
        let mut same_block_vouts = vec![0_u32];
        let mut input_index = 0_usize;
        for chunk in plan.inputs.chunks(plan.inputs_per_tx) {
            let mut tx = Tx::default();
            for &(same_block, _, _) in chunk {
                let previous_output = if same_block {
                    let referenced = input_index % txids.len();
                    let vout = same_block_vouts[referenced];
                    same_block_vouts[referenced] = vout.saturating_add(1);
                    OutPoint::new(txids[referenced], vout)
                } else {
                    let index = match plan.input_span {
                        Some(span) => input_index % usize::from(span),
                        None => input_index,
                    };
                    let counter = u64::try_from(index).unwrap_or(u64::MAX).to_le_bytes();
                    let mut bytes = [0_u8; 32];
                    bytes[..8].copy_from_slice(&counter);
                    bytes[8..].copy_from_slice(&plan.txid_tail);
                    OutPoint::new(Txid(Hash256::from_le_bytes(&bytes)), 0)
                };
                tx.inputs.push(TxIn {
                    previous_output,
                    ..TxIn::default()
                });
                input_index += 1;
            }
            tx.outputs.push(TxOut::default());
            txids.push(tx.txid());
            same_block_vouts.push(0);
            block.txs.push(tx);
        }
        let inputs = block_input_outpoints(&block);
        assert_eq!(
            inputs.len(),
            plan.inputs.len(),
            "the block holds one input for each planned input"
        );
        let mut restores: Vec<UtxoAdd> = plan
            .inputs
            .iter()
            .zip(&inputs)
            .filter(|((_, draw, _), _)| *draw < plan.density)
            .map(|((_, _, (script, sats, coinbase, height)), outpoint)| {
                coin(*outpoint, *sats, script.clone(), *coinbase, *height)
            })
            .collect();
        if let Some((source, insert_at, (script, sats, coinbase, height))) = plan.duplicate_restore
            && !restores.is_empty()
        {
            let outpoint = restores[source % restores.len()].outpoint;
            let at = insert_at % (restores.len() + 1);
            restores.insert(at, coin(outpoint, sats, script, coinbase, height));
        }
        Case {
            hash: block.block_hash().into(),
            txids,
            inputs,
            restores,
        }
    }

    fn scrambled_restores(
        case: &Case,
        cut: usize,
        with_extra: bool,
        extra_at: usize,
        extra_coin: CoinSpec,
        extra_vout: u32,
        extra_tx: usize,
    ) -> (Vec<UtxoAdd>, UndoBatch) {
        let in_order = &case.restores;
        let with_extra = with_extra || in_order.len() < 2;
        let last_cut = if with_extra {
            in_order.len()
        } else {
            in_order.len() - 2
        };
        let cut = cut % (last_cut + 1);
        let mut restores = in_order[..cut].to_vec();
        let mut suffix = in_order[cut..].to_vec();
        let extra = if with_extra {
            let outpoint = OutPoint::new(
                case.txids[extra_tx % case.txids.len()],
                u32::MAX - extra_vout,
            );
            assert!(
                !case.inputs.contains(&outpoint),
                "an extra restore is not a block input"
            );
            let (script, sats, coinbase, height) = extra_coin;
            Some(coin(outpoint, sats, script, coinbase, height))
        } else {
            None
        };
        if let Some(extra) = &extra {
            suffix.insert(extra_at % (suffix.len() + 1), extra.clone());
        } else {
            suffix.rotate_left(1);
        }
        restores.extend(suffix);
        let canonical = in_order.iter().cloned().chain(extra).collect();
        (restores, UndoBatch::from_parts(canonical, Vec::new()))
    }

    fn proptest_config(default_cases: u32) -> ProptestConfig {
        let cases = std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|val| val.parse().ok())
            .unwrap_or(default_cases);
        ProptestConfig {
            cases,
            ..ProptestConfig::default()
        }
    }

    fn assert_same_bytes(actual: &[u8], expected: &[u8]) -> Result<(), TestCaseError> {
        if actual == expected {
            return Ok(());
        }
        let shared = actual
            .iter()
            .zip(expected)
            .take_while(|(left, right)| left == right)
            .count();
        Err(TestCaseError::fail(format!(
            "records differ at byte {shared} of {} and {} bytes",
            actual.len(),
            expected.len()
        )))
    }

    proptest! {
    #![proptest_config(proptest::test_runner::Config {
        failure_persistence: Some(std::boxed::Box::new(
            proptest::test_runner::FileFailurePersistence::Direct(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../testdata/storage/regressions/utxo/undo_codec.txt"
            )),
        )),
        ..(proptest_config(1024))
    })]

        #[test]
        fn restores_in_block_order_and_repeated_inputs_give_the_map_path_result(plan in block_plan_strategy()) {
            let has_duplicate_restore = plan.duplicate_restore.is_some();
            let case = random_case(plan);
            let distinct_inputs = case
                .inputs
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                == case.inputs.len();
            let distinct_restores = case
                .restores
                .iter()
                .map(|add| add.outpoint)
                .collect::<std::collections::HashSet<_>>()
                .len()
                == case.restores.len();
            let follows = restores_follow_inputs(&case.restores, &case.inputs);
            if distinct_inputs && !has_duplicate_restore {
                prop_assert!(follows);
            } else if !distinct_inputs || !distinct_restores {
                prop_assert!(!follows);
            }
            let map_form = encode_with_outpoint_map(&case.restores, case.hash, &case.inputs);
            let batch = UndoBatch::from_parts(case.restores, Vec::new());
            let encoded = encode(&batch, case.hash, &case.inputs);
            prop_assert_eq!(&encoded, &map_form);
            if !distinct_restores {
                prop_assert!(
                    matches!(encoded, Err(UndoCodecError::DuplicateOutpoint { .. })),
                    "repeated restore must fail with DuplicateOutpoint"
                );
            }
            if let Ok(map_bytes) = map_form {
                if follows {
                    assert_same_bytes(
                        &encode_in_block_order(batch.restores(), case.hash, &case.inputs)?,
                        &map_bytes,
                    )?;
                }
                if distinct_inputs {
                    prop_assert_eq!(decode(&map_bytes, case.hash, &case.inputs)?, batch);
                }
            }
        }

        #[test]
        fn restores_out_of_block_order_take_the_map_path_and_decode(
            plan in block_plan_strategy(),
            cut in 0_usize..=400,
            with_extra in any::<bool>(),
            extra_at in 0_usize..=400,
            extra_coin in coin_strategy(),
            extra_vout in 0_u32..=1_000_000_000,
            extra_tx in any::<usize>(),
        ) {
            let case = random_case(plan);
            let (restores, canonical) = scrambled_restores(
                &case,
                cut,
                with_extra,
                extra_at,
                extra_coin,
                extra_vout,
                extra_tx,
            );
            prop_assert!(!restores_follow_inputs(&restores, &case.inputs));
            let batch = UndoBatch::from_parts(restores, Vec::new());
            let map_form = encode_with_outpoint_map(batch.restores(), case.hash, &case.inputs);
            let encoded = encode(&batch, case.hash, &case.inputs);
            prop_assert_eq!(&encoded, &map_form);
            let canonical_map =
                encode_with_outpoint_map(canonical.restores(), case.hash, &case.inputs);
            prop_assert_eq!(&encode(&canonical, case.hash, &case.inputs), &canonical_map);
            let distinct_inputs = case
                .inputs
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                == case.inputs.len();
            if let Ok(map_bytes) = map_form {
                if distinct_inputs {
                    assert_same_bytes(&canonical_map?, &map_bytes)?;
                    prop_assert_eq!(decode(&map_bytes, case.hash, &case.inputs)?, canonical);
                }
            }
        }
    }
}
