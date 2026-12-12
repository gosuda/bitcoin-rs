#![no_main]

use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_storage::assumeutxo::AssumeUtxoDiskStatus;
use bitcoin_rs_storage::legacy_durable_head::LegacyDurableHead;
use bitcoin_rs_storage::{
    BodyExtent, DurableHead, FlatFileBlockStore, MemoryKvStore, decode_block_file_max_height,
    encode_block_file_max_height, read_block_record,
};
use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const BODY_LIMIT: usize = 4_096;
const KEY_LIMIT: usize = 64;
const VALUE_LIMIT: usize = 256;

fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
        }
    }
    !crc
}

fn head_from(u: &mut Unstructured<'_>) -> Option<DurableHead> {
    let tip = Hash256::from_le_bytes(&u.arbitrary::<[u8; 32]>().ok()?);
    let commit_id = u.arbitrary::<u64>().ok()?;
    let height = u.arbitrary::<u32>().ok()?;
    let chain_tx_count = u.arbitrary::<u64>().ok()?;
    let has_body = u.arbitrary::<bool>().ok()?;
    let has_undo = u.arbitrary::<bool>().ok()?;
    let file_no = u.arbitrary::<u32>().ok()?;
    let offset = u.arbitrary::<u64>().ok()?;
    let undo_height = u.arbitrary::<u32>().ok()?;
    let undo_hash = Hash256::from_le_bytes(&u.arbitrary::<[u8; 32]>().ok()?);
    Some(DurableHead {
        commit_id,
        height,
        tip,
        chain_tx_count,
        body_extent: has_body.then(|| BodyExtent { file_no, offset }),
        undo_extent: has_undo.then(|| (undo_height, undo_hash)),
    })
}

fn fixed_frame(frame: &[u8]) -> Option<Vec<u8>> {
    let mut fixed = frame.to_vec();
    if fixed.len() < 9 {
        return None;
    }
    fixed[..4].copy_from_slice(b"BRSD");
    fixed[4] = 4;
    let checksum = crc32c(&fixed[9..]);
    fixed[5..9].copy_from_slice(&checksum.to_le_bytes());
    Some(fixed)
}

fn block_file_round_trip(u: &mut Unstructured<'_>) -> Option<()> {
    let height = u.arbitrary::<u32>().ok()?;
    let hash = u.arbitrary::<[u8; 32]>().ok()?;
    let len = usize::from(u.arbitrary::<u16>().ok()?) % (BODY_LIMIT + 1);
    let body = u.bytes(len).ok()?;
    let dir = tempfile::tempdir().ok()?;
    let store = FlatFileBlockStore::open(dir.path()).ok()?;
    let position = store.append(height, hash, body).ok()?;
    let loaded = store.load(position, height, hash).ok()?;
    assert_eq!(loaded, Some(body.to_vec()));
    let path = store.file_path(position.file_no);
    let record =
        read_block_record(&path, position.offset, position.len, height, hash, None).ok()?;
    assert_eq!(record, Some(body.to_vec()));
    let prefix_len = (position.len / 2).min(u32::from(u.arbitrary::<u16>().ok()?) % 64);
    let prefix = store
        .load_range(position, height, hash, 0, prefix_len)
        .ok()?;
    assert_eq!(prefix, Some(body[..prefix_len as usize].to_vec()));
    let mut damaged = std::fs::read(&path).ok()?;
    if !damaged.is_empty() {
        let at = usize::from(u.arbitrary::<u16>().ok()?) % damaged.len();
        damaged[at] ^= 0x01;
        std::fs::write(&path, &damaged).ok()?;
        let _ = store.load(position, height, hash);
        let _ = read_block_record(&path, position.offset, position.len, height, hash, None);
    }
    Some(())
}

fn memory_kv_image(u: &mut Unstructured<'_>) -> Option<Vec<u8>> {
    let mut image = b"MEMKV01\0".to_vec();
    let families = u.arbitrary::<u8>().ok()? % 4;
    image.extend_from_slice(&u32::from(families).to_le_bytes());
    for _ in 0..families {
        let entries = u.arbitrary::<u8>().ok()? % 33;
        image.extend_from_slice(&u32::from(entries).to_le_bytes());
        for _ in 0..entries {
            let key_len = usize::from(u.arbitrary::<u8>().ok()?) % (KEY_LIMIT + 1);
            let key = u.bytes(key_len).ok()?;
            image.extend_from_slice(&(key_len as u32).to_le_bytes());
            image.extend_from_slice(key);
            let value_len = usize::from(u.arbitrary::<u8>().ok()?) % (VALUE_LIMIT + 1);
            let value = u.bytes(value_len).ok()?;
            image.extend_from_slice(&(value_len as u32).to_le_bytes());
            image.extend_from_slice(value);
        }
    }
    Some(image)
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(selector) = u.arbitrary::<u8>() else {
        return;
    };
    match selector % 7 {
        0 => {
            let Ok(rest) = u.bytes(u.len()) else {
                return;
            };
            let _ = DurableHead::decode(rest);
        }
        1 => {
            let Ok(rest) = u.bytes(u.len()) else {
                return;
            };
            let _ = LegacyDurableHead::decode(rest);
        }
        2 => {
            let Some(head) = head_from(&mut u) else {
                return;
            };
            let frame = head.encode();
            assert_eq!(DurableHead::decode(&frame), Some(head));
            let mut fixed = frame.to_vec();
            fixed[9] ^= 0x01;
            let checksum = crc32c(&fixed[9..]);
            fixed[5..9].copy_from_slice(&checksum.to_le_bytes());
            assert!(DurableHead::decode(&fixed).is_some());
            let Ok(cut) = u.arbitrary::<u8>() else {
                return;
            };
            let cut = usize::from(cut) % (frame.len() + 1);
            let _ = DurableHead::decode(&frame[..cut]);
        }
        3 => {
            let Some(head) = head_from(&mut u) else {
                return;
            };
            let legacy = LegacyDurableHead {
                assumeutxo: AssumeUtxoDiskStatus::Uninitialized,
                commit_id: head.commit_id,
                height: head.height,
                tip: head.tip,
                chain_tx_count: head.chain_tx_count,
                body_extent: head.body_extent,
                undo_extent: head.undo_extent,
            };
            let frame = legacy.encode();
            assert_eq!(LegacyDurableHead::decode(&frame), Some(legacy));
            let Some(fixed) = fixed_frame(&frame) else {
                return;
            };
            let _ = LegacyDurableHead::decode(&fixed);
        }
        4 => {
            let Ok(rest) = u.bytes(u.len()) else {
                return;
            };
            let Some(fixed) = fixed_frame(rest) else {
                return;
            };
            let _ = DurableHead::decode(&fixed);
            let _ = LegacyDurableHead::decode(&fixed);
        }
        5 => {
            let Some(image) = memory_kv_image(&mut u) else {
                return;
            };
            let _ = MemoryKvStore::from_bytes(&image);
            let at = u.arbitrary::<u8>().ok();
            let Ok(rest) = u.bytes(u.len()) else {
                return;
            };
            let _ = MemoryKvStore::from_bytes(rest);
            let mut mutated = image;
            if !mutated.is_empty() {
                let Some(at) = at else {
                    return;
                };
                let at = usize::from(at) % mutated.len();
                mutated[at] ^= 0x01;
                let _ = MemoryKvStore::from_bytes(&mutated);
            }
        }
        _ => {
            let Ok(height) = u.arbitrary::<u32>() else {
                return;
            };
            assert_eq!(
                decode_block_file_max_height(&encode_block_file_max_height(height)),
                Some(height)
            );
            let _ = block_file_round_trip(&mut u);
            let Ok(rest) = u.bytes(u.len()) else {
                return;
            };
            let _ = decode_block_file_max_height(rest);
        }
    }
});
