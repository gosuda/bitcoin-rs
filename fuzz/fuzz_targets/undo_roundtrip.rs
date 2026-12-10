use bitcoin_rs_consensus::primitives::{Hash256, OutPoint};
use bitcoin_rs_storage::utxo::contract::{decode_undo_record, encode_undo_record};
use bitcoin_rs_storage::utxo::{UNDO_FORMAT_VERSION, read_varint};

const UNDO_HEADER_LEN: usize = 1 + 32;
const MAX_FUZZ_INPUTS: u32 = 4096;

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
        .and_then(|(count, _)| u32::try_from(count).ok())
        .filter(|&count| count <= MAX_FUZZ_INPUTS)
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
