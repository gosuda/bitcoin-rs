//! Historical epoch 6 encoding, used only by offline storage conversion.
use bitcoin_rs_consensus::primitives::Hash256;

use crate::durable_head::{
    BodyExtent, DurableHead, crc32c, parse_payload as parse_canonical_payload,
};
pub const DURABLE_HEAD_FORMAT_VERSION: u8 = 4;

const DURABLE_HEAD_MAGIC: [u8; 4] = *b"BRSD";

const DURABLE_HEAD_PAYLOAD_LEN: usize = 102 + crate::assumeutxo::AssumeUtxoDiskStatus::ENCODED_LEN;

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
        payload[..102].copy_from_slice(&DurableHead::from(*self).encode()[9..]);
        payload[102..].copy_from_slice(&self.assumeutxo.encode());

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
    } = parse_canonical_payload(&payload[..102])?;
    Some(LegacyDurableHead {
        assumeutxo: crate::assumeutxo::AssumeUtxoDiskStatus::decode(&payload[102..])?,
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
