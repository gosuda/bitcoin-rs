use super::{compact_len, tagged_hash, tapleaf_hash};
use crate::primitives::varint;
use sha2::Sha256;
use std::cell::Cell;

const MAX_SCRIPT_LEN: usize = 253;

const STUB_TAG_DIGEST: [u8; 32] = [0x9a; 32];

const RECORDER_CAP: usize = 2 * 32 + 1 + 3 + MAX_SCRIPT_LEN;

const MESSAGE_CAP: usize = 1 + 3 + MAX_SCRIPT_LEN;

#[derive(Clone, Copy, Default)]
struct Record {
    index: usize,
    byte: u8,
    len: usize,
}

thread_local! {
    static RECORDER: Cell<Record> = const { Cell::new(Record { index: 0, byte: 0, len: 0 }) };
}

fn stub_digest(data: &[u8]) -> [u8; 32] {
    assert!(data == b"TapLeaf", "the input must use the TapLeaf tag");
    STUB_TAG_DIGEST
}

fn stub_tag_engine(tag: &[u8]) -> Sha256 {
    super::init_tag_engine(tag)
}

fn stub_feed(_engine: &mut Sha256, data: &[u8]) {
    let mut record = RECORDER.get();
    let next = record.len + data.len();
    assert!(
        next <= RECORDER_CAP,
        "recorder overflow: tapleaf stream exceeds its bound"
    );
    if record.len <= record.index && record.index < next {
        record.byte = data[record.index - record.len];
    }
    record.len = next;
    RECORDER.set(record);
}

fn stub_finish(_engine: Sha256) -> [u8; 32] {
    [0_u8; 32]
}

/// One arbitrary position covers every stream byte and the zero padding.
fn observe_byte() -> usize {
    let index: usize = kani::any();
    kani::assume(index < RECORDER_CAP);
    RECORDER.set(Record {
        index,
        ..Record::default()
    });
    index
}

fn spec_compact_size(value: u64) -> ([u8; 9], usize) {
    let payload = value.to_le_bytes();
    if value <= 0xfc {
        ([payload[0], 0, 0, 0, 0, 0, 0, 0, 0], 1)
    } else if value <= 0xffff {
        ([0xfd, payload[0], payload[1], 0, 0, 0, 0, 0, 0], 3)
    } else if value <= 0xffff_ffff {
        (
            [
                0xfe, payload[0], payload[1], payload[2], payload[3], 0, 0, 0, 0,
            ],
            5,
        )
    } else {
        (
            [
                0xff, payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                payload[6], payload[7],
            ],
            9,
        )
    }
}

fn expected_stream_len(script: &[u8]) -> usize {
    let (_, compact_size_len) = spec_compact_size(compact_len(script.len()));
    2 * 32 + 1 + compact_size_len + script.len()
}

fn expected_stream_byte(index: usize, leaf_version: u8, script: &[u8]) -> u8 {
    if index < 32 {
        STUB_TAG_DIGEST[index]
    } else if index < 64 {
        STUB_TAG_DIGEST[index - 32]
    } else if index == 64 {
        leaf_version
    } else {
        let (compact_size, compact_size_len) = spec_compact_size(compact_len(script.len()));
        let message_start = 65 + compact_size_len;
        if index < message_start {
            compact_size[index - 65]
        } else if index < message_start + script.len() {
            script[index - message_start]
        } else {
            0
        }
    }
}

/// The backing buffer has room for the longest script at either header width.
/// Only the prefix ending at the actual script length enters the hash.
fn concatenation(
    leaf_version: u8,
    script_buf: &[u8; MAX_SCRIPT_LEN],
    script_len: usize,
) -> ([u8; MESSAGE_CAP], usize) {
    let encoded_len = varint::encode(compact_len(script_len));
    let mut msg = [0_u8; MESSAGE_CAP];
    msg[0] = leaf_version;
    let head = if encoded_len.len() == 1 {
        msg[1] = encoded_len[0];
        msg[2..2 + MAX_SCRIPT_LEN].copy_from_slice(script_buf);
        2
    } else {
        assert_eq!(encoded_len.len(), 3);
        msg[1..4].copy_from_slice(encoded_len.as_slice());
        msg[4..].copy_from_slice(script_buf);
        4
    };
    (msg, head + script_len)
}

// SCR-03
#[kani::proof]
#[kani::unwind(270)]
#[kani::stub(super::hash_digest, stub_digest)]
#[kani::stub(super::hash_feed, stub_feed)]
#[kani::stub(super::hash_finish, stub_finish)]
#[kani::stub(super::tag_engine, stub_tag_engine)]
fn tapleaf_hash_input_stream_matches_concatenation_and_spec() {
    let leaf_version: u8 = kani::any();
    let script_len: usize = kani::any();
    kani::assume(script_len <= MAX_SCRIPT_LEN);

    let script_buf: [u8; MAX_SCRIPT_LEN] = kani::any();
    let script = &script_buf[..script_len];

    let index = observe_byte();
    kani::cover!(script.is_empty() && index == expected_stream_len(script));
    kani::cover!(script_len == 0xfc && index + 1 == expected_stream_len(script));
    kani::cover!(script_len == MAX_SCRIPT_LEN && index + 1 == RECORDER_CAP);
    let _streaming_digest = tapleaf_hash(leaf_version, script);

    assert!(
        RECORDER.get().len == expected_stream_len(script),
        "streaming feed has the wrong length"
    );
    assert!(
        RECORDER.get().byte == expected_stream_byte(index, leaf_version, script),
        "streaming feed differs from the BIP341 tapleaf input bytes"
    );

    let oracle_index = observe_byte();
    let (msg, msg_len) = concatenation(leaf_version, &script_buf, script.len());
    let _oracle_digest = tagged_hash(b"TapLeaf", &msg[..msg_len]);

    assert!(
        RECORDER.get().len == expected_stream_len(script),
        "concatenation feed has the wrong length"
    );
    assert!(
        RECORDER.get().byte == expected_stream_byte(oracle_index, leaf_version, script),
        "concatenation feed differs from the BIP341 tapleaf input bytes"
    );
}
