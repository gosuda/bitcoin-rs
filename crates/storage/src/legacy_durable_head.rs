//! Epoch 6 retired status codec, used only by storage admission and offline conversion.
use bitcoin_rs_consensus::primitives::Hash256;

use crate::durable_head::{
    BodyExtent, CANONICAL_HEAD_PAYLOAD_LEN, DURABLE_HEAD_FORMAT_VERSION, DurableHead, crc32c,
    parse_payload as parse_canonical_payload,
};

const DURABLE_HEAD_MAGIC: [u8; 4] = *b"BRSD";

const DURABLE_HEAD_PAYLOAD_LEN: usize =
    CANONICAL_HEAD_PAYLOAD_LEN + crate::assumeutxo::AssumeUtxoDiskStatus::ENCODED_LEN;

const DURABLE_HEAD_FRAME_LEN: usize = DURABLE_HEAD_MAGIC.len() + 1 + 4 + DURABLE_HEAD_PAYLOAD_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyDurableHead {
    pub assumeutxo: crate::assumeutxo::AssumeUtxoDiskStatus,
    pub commit_id: u64,
    pub height: u32,
    pub tip: Hash256,
    pub chain_tx_count: u64,
    pub body_extent: Option<BodyExtent>,
    pub undo_extent: Option<(u32, Hash256)>,
}

impl LegacyDurableHead {
    #[must_use]
    pub fn encode(&self) -> [u8; DURABLE_HEAD_FRAME_LEN] {
        let mut payload = [0_u8; DURABLE_HEAD_PAYLOAD_LEN];
        payload[..CANONICAL_HEAD_PAYLOAD_LEN]
            .copy_from_slice(&DurableHead::from(*self).encode()[9..9 + CANONICAL_HEAD_PAYLOAD_LEN]);
        payload[CANONICAL_HEAD_PAYLOAD_LEN..].copy_from_slice(&self.assumeutxo.encode());

        let mut frame = [0_u8; DURABLE_HEAD_FRAME_LEN];
        frame[..DURABLE_HEAD_MAGIC.len()].copy_from_slice(&DURABLE_HEAD_MAGIC);
        frame[DURABLE_HEAD_MAGIC.len()] = DURABLE_HEAD_FORMAT_VERSION;
        let checksum = crc32c(&payload);
        frame[5..9].copy_from_slice(&checksum.to_le_bytes());
        frame[9..].copy_from_slice(&payload);
        frame
    }

    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let header = DURABLE_HEAD_MAGIC.len() + 1 + 4;
        if bytes.len() != DURABLE_HEAD_FRAME_LEN
            || bytes[..DURABLE_HEAD_MAGIC.len()] != DURABLE_HEAD_MAGIC
            || bytes[DURABLE_HEAD_MAGIC.len()] != DURABLE_HEAD_FORMAT_VERSION
        {
            return None;
        }
        let checksum = u32::from_le_bytes(
            bytes[DURABLE_HEAD_MAGIC.len() + 1..header]
                .try_into()
                .ok()?,
        );
        let payload = &bytes[header..];
        if crc32c(payload) != checksum {
            return None;
        }
        parse_payload(payload)
    }
}

fn parse_payload(payload: &[u8]) -> Option<LegacyDurableHead> {
    if payload.len() != DURABLE_HEAD_PAYLOAD_LEN {
        return None;
    }
    let DurableHead {
        commit_id,
        height,
        tip,
        chain_tx_count,
        body_extent,
        undo_extent,
    } = parse_canonical_payload(&payload[..CANONICAL_HEAD_PAYLOAD_LEN])?;
    Some(LegacyDurableHead {
        assumeutxo: crate::assumeutxo::AssumeUtxoDiskStatus::decode(
            &payload[CANONICAL_HEAD_PAYLOAD_LEN..],
        )?,
        commit_id,
        height,
        tip,
        chain_tx_count,
        body_extent,
        undo_extent,
    })
}

impl From<LegacyDurableHead> for DurableHead {
    fn from(head: LegacyDurableHead) -> Self {
        Self {
            commit_id: head.commit_id,
            height: head.height,
            tip: head.tip,
            chain_tx_count: head.chain_tx_count,
            body_extent: head.body_extent,
            undo_extent: head.undo_extent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assumeutxo::AssumeUtxoDiskStatus;
    use bitcoin_rs_consensus::primitives::hex::hex_encode;

    #[test]
    fn v4_finalized_head_matches_epoch6_wire_image() {
        let tip = Hash256::from_le_bytes(&[0x42; 32]);
        let head = LegacyDurableHead {
            assumeutxo: AssumeUtxoDiskStatus::Finalized {
                base_height: 110,
                base_hash: tip,
                validated_hash_serialized: Hash256::from_le_bytes(&[0xa5; 32]),
            },
            commit_id: 7,
            height: 110,
            tip,
            chain_tx_count: 111,
            body_extent: Some(BodyExtent {
                file_no: 3,
                offset: 4096,
            }),
            undo_extent: Some((110, tip)),
        };
        let golden = concat!(
            "4252534404bc20afd700000000000000070000006e4242424242424242424242424242424242424242424242",
            "424242424242424242000000000000006f01000000030000000000001000010000006e424242424242424242",
            "4242424242424242424242424242424242424242424242020000006e42424242424242424242424242424242",
            "42424242424242424242424242424242a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5",
            "a5a5a5a500000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "0000",
        );
        assert_eq!(hex_encode(&head.encode()), golden);
        assert_eq!(LegacyDurableHead::decode(&head.encode()), Some(head));
    }
}
