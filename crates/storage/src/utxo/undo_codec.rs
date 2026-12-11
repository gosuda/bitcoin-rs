use std::collections::{HashMap, HashSet};

use bitcoin_rs_consensus::primitives::{Amount, Block, BlockImage, Hash256, OutPoint, TxOut};
use thiserror::Error;

use crate::utxo::compress::{
    SCRIPT_SPECIAL_SCRIPTS_COUNT, compress_amount, compress_script, decompress_amount,
    decompress_script, read_varint, write_varint_into,
};
use crate::utxo::contract::{UndoBatch, UtxoAdd};

pub const UNDO_FORMAT_VERSION: u8 = 3;

const HEADER_BYTES: usize = 1 + 32;
const MAX_COIN_FRAMING_BYTES: usize = 10 + 3 + 6;
const MAX_EXTRA_FRAMING_BYTES: usize = 36 + MAX_COIN_FRAMING_BYTES;
const MIN_COIN_BYTES: usize = 3;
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
    block
        .txs
        .iter()
        .filter(|tx| !tx.is_coinbase())
        .flat_map(|tx| tx.inputs.iter().map(|input| input.previous_output))
        .collect()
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
    (0..image.tx_count())
        .map(|index| image.tx(index))
        .filter(|tx| !tx.is_coinbase())
        .flat_map(|tx| (0..tx.input_count()).map(move |input| tx.input_outpoint(input)))
        .collect()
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
    let mut by_outpoint: HashMap<OutPoint, &UtxoAdd> = HashMap::with_capacity(restores.len());
    for add in restores {
        if by_outpoint.insert(add.outpoint, add).is_some() {
            return Err(duplicate(add.outpoint));
        }
    }

    let (mut out, bitmap_at) = start_record(block_hash, inputs.len());
    for (index, outpoint) in inputs.iter().enumerate() {
        if let Some(add) = by_outpoint.remove(outpoint) {
            out[bitmap_at + index / 8] |= 1 << (index % 8);
            put_coin(&mut out, add)?;
        }
    }

    write_varint_into(&mut out, len_u64(by_outpoint.len()));
    for add in restores {
        if by_outpoint.contains_key(&add.outpoint) {
            out.extend_from_slice(add.outpoint.txid.as_bytes());
            out.extend_from_slice(&add.outpoint.vout.to_le_bytes());
            put_coin(&mut out, add)?;
        }
    }
    Ok(out)
}

/// Whether `restores` are exactly the restored block inputs, in block-input order.
///
/// Each restore must match a distinct block input, scanned in order, and there must
/// be no restore that is not a block input.
fn restores_follow_inputs(restores: &[UtxoAdd], inputs: &[OutPoint]) -> bool {
    let mut matched = 0;
    for outpoint in inputs {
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
/// The block inputs are distinct, because a repeated spend fails block validation.
/// For distinct inputs this pass yields the same bytes as the map form: the bitmap
/// marks each restored input in order, and there are no extra restores.
fn encode_in_block_order(
    restores: &[UtxoAdd],
    block_hash: Hash256,
    inputs: &[OutPoint],
) -> Result<Vec<u8>, UndoCodecError> {
    let (mut out, bitmap_at) = start_record(block_hash, inputs.len());
    let mut next = 0;
    for (index, outpoint) in inputs.iter().enumerate() {
        let Some(add) = restores.get(next) else { break };
        if add.outpoint == *outpoint {
            out[bitmap_at + index / 8] |= 1 << (index % 8);
            put_coin(&mut out, add)?;
            next += 1;
        }
    }
    write_varint_into(&mut out, 0);
    Ok(out)
}

fn start_record(block_hash: Hash256, input_count: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    out.push(UNDO_FORMAT_VERSION);
    out.extend_from_slice(&block_hash.to_le_bytes());
    write_varint_into(&mut out, len_u64(input_count));
    let bitmap_at = out.len();
    out.resize(bitmap_at + input_count.div_ceil(8), 0);
    (out, bitmap_at)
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
    let spent = bitmap
        .iter()
        .map(|byte| usize::try_from(byte.count_ones()).unwrap_or(usize::MAX))
        .sum::<usize>();
    if spent > max_restores {
        return Err(count_limit(spent, max_restores));
    }

    let mut restores = Vec::with_capacity(spent.min(MAX_PREALLOC));
    let mut seen = HashSet::with_capacity(spent.min(MAX_PREALLOC));
    for (index, outpoint) in inputs.iter().enumerate() {
        if bitmap[index / 8] & (1 << (index % 8)) == 0 {
            continue;
        }
        reject_duplicate(&mut seen, *outpoint)?;
        restores.push(cursor.take_coin(*outpoint)?);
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
    let block_inputs: HashSet<OutPoint> = if extra_count == 0 {
        HashSet::new()
    } else {
        inputs.iter().copied().collect()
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
    write_varint_into(out, amount);
    let script = add.txout.script_pubkey.as_bytes();
    match compact_script(script) {
        Some((code, data)) => {
            write_varint_into(out, code);
            out.extend_from_slice(data);
        }
        None => {
            write_varint_into(out, len_u64(script.len()) + SCRIPT_SPECIAL_SCRIPTS_COUNT);
            out.extend_from_slice(script);
        }
    }
    write_varint_into(out, (u64::from(add.height) << 1) | u64::from(add.coinbase));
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
    use super::{UNDO_FORMAT_VERSION, UndoCodecError, UtxoAdd, decode, encode};
    use crate::utxo::contract::UndoBatch;
    use bitcoin_rs_consensus::primitives::{Amount, Hash256, OutPoint, TxOut};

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
}
