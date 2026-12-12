use bitcoin_rs_consensus::primitives::{Hash256, OutPoint};
use bitcoin_rs_consensus::{MAX_BLOCK_WEIGHT, WITNESS_SCALE_FACTOR};
use bitcoin_rs_storage::utxo::contract::{decode_undo_record, encode_undo_record};
use bitcoin_rs_storage::utxo::{UNDO_FORMAT_VERSION, read_varint};

const UNDO_HEADER_LEN: usize = 1 + 32;
const MIN_INPUT_BYTES: u64 = 32 + 4 + 1 + 4;
const MAX_BLOCK_INPUTS: u64 = MAX_BLOCK_WEIGHT / (WITNESS_SCALE_FACTOR * MIN_INPUT_BYTES);

pub fn check_undo_roundtrip(payload: &[u8]) {
    let hash = payload
        .first_chunk::<UNDO_HEADER_LEN>()
        .map_or_else(Hash256::default, |[_, bytes @ ..]| {
            Hash256::from_le_bytes(bytes)
        });
    let input_count = payload
        .first()
        .filter(|&&version| version == UNDO_FORMAT_VERSION)
        .and_then(|_| read_varint(payload, UNDO_HEADER_LEN).ok())
        .filter(|&(count, bitmap_at)| {
            usize::try_from(count.div_ceil(8))
                .is_ok_and(|bitmap_len| bitmap_len <= payload.len() - bitmap_at)
        })
        .filter(|&(count, _)| count <= MAX_BLOCK_INPUTS)
        .and_then(|(count, _)| u32::try_from(count).ok())
        .unwrap_or_default();
    let inputs: Vec<_> = (0..input_count)
        .map(|vout| OutPoint::new(hash.into(), vout))
        .collect();

    let Ok(batch) = decode_undo_record(payload, hash, &inputs) else {
        return;
    };
    let encoded = encode_undo_record(&batch, hash, &inputs)
        .expect("decoded undo record must re-encode with the same inputs");
    let roundtripped = decode_undo_record(&encoded, hash, &inputs)
        .expect("re-encoded undo record must decode with the same inputs");
    assert_eq!(batch, roundtripped);
}
