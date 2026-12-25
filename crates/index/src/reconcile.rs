use bitcoin_rs_consensus::primitives::Hash256;

use crate::{IndexCapabilities, IndexCapability};

pub const CURSOR_BYTE_LEN: usize = 52;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsumerCursor {
    pub epoch: u64,
    pub sequence: u64,
    pub height: u32,
    pub hash: Hash256,
}

impl ConsumerCursor {
    #[must_use]
    pub fn to_bytes(self) -> [u8; CURSOR_BYTE_LEN] {
        let mut bytes = [0_u8; CURSOR_BYTE_LEN];
        bytes[..8].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.height.to_le_bytes());
        bytes[20..].copy_from_slice(&self.hash.to_le_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CursorDecodeError> {
        let Ok(fixed): Result<&[u8; CURSOR_BYTE_LEN], _> = bytes.try_into() else {
            return Err(CursorDecodeError::InvalidLength {
                expected: CURSOR_BYTE_LEN,
                found: bytes.len(),
            });
        };
        let mut epoch = [0_u8; 8];
        epoch.copy_from_slice(&fixed[..8]);
        let mut sequence = [0_u8; 8];
        sequence.copy_from_slice(&fixed[8..16]);
        let mut height = [0_u8; 4];
        height.copy_from_slice(&fixed[16..20]);
        let mut hash = [0_u8; 32];
        hash.copy_from_slice(&fixed[20..52]);
        Ok(Self {
            epoch: u64::from_le_bytes(epoch),
            sequence: u64::from_le_bytes(sequence),
            height: u32::from_le_bytes(height),
            hash: Hash256::from_le_bytes(&hash),
        })
    }
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum CursorDecodeError {
    #[error("invalid cursor length: expected {expected}, found {found}")]
    InvalidLength { expected: usize, found: usize },
}

pub(crate) struct RollbackWitness {
    pub(crate) ancestor_height: u32,
    pub(crate) identities: crate::writer::RollbackIdentities,
}

pub(crate) mod block_tree {
    use super::RollbackWitness;
    use bitcoin_rs_chain::chain::{BlockTree, NodeId};
    use bitcoin_rs_consensus::primitives::Hash256;

    #[must_use]
    pub(crate) fn rollback_witness(
        tree: &BlockTree,
        position: Hash256,
        position_height: u32,
        active_tip: NodeId,
        identity_limit: u32,
    ) -> Option<RollbackWitness> {
        let position_id = tree.lookup(position)?;
        let ancestor = tree.find_common_ancestor(position_id, active_tip)?;
        let ancestor_height = tree.node(ancestor).ok().map(|node| node.height)?;
        let depth = position_height.saturating_sub(ancestor_height);
        let mut identities = crate::writer::RollbackIdentities::new();
        if depth > identity_limit {
            return Some(RollbackWitness {
                ancestor_height,
                identities,
            });
        }
        let mut id = position_id;
        let mut expected_height = position_height;
        for _ in 0..depth {
            let node = tree.node(id).ok()?;
            if node.height != expected_height {
                return None;
            }
            identities.insert(node.height, node.hash.to_le_bytes());
            id = node.parent?;
            expected_height = expected_height.checked_sub(1)?;
        }
        if id != ancestor {
            return None;
        }
        Some(RollbackWitness {
            ancestor_height,
            identities,
        })
    }

    #[must_use]
    pub(crate) fn position_on_active_chain(
        tree: &BlockTree,
        position: Hash256,
        height: u32,
        active_tip: NodeId,
    ) -> bool {
        let Some(position_id) = tree.lookup(position) else {
            return false;
        };
        tree.node_at_height_from(active_tip, height)
            .is_some_and(|active| active == position_id)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum ReconcileLeg {
    #[default]
    Forward,
    RollingBack {
        from_height: u32,
        to_height: u32,
    },
    Rebuilding,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ReconcilePhase([ReconcileLeg; 4]);

impl ReconcilePhase {
    pub(crate) const FORWARD: Self = Self([ReconcileLeg::Forward; 4]);

    /// INVARIANT: `legs[capability.index()]` is that capability's leg.
    #[must_use]
    pub(crate) fn with_leg(mut self, capabilities: IndexCapabilities, leg: ReconcileLeg) -> Self {
        for capability in capabilities.iter() {
            self.0[capability.index()] = leg;
        }
        self
    }

    #[must_use]
    pub(crate) fn rebuilding(self) -> IndexCapabilities {
        IndexCapability::ALL
            .into_iter()
            .filter(|&capability| matches!(self.0[capability.index()], ReconcileLeg::Rebuilding))
            .collect()
    }

    #[must_use]
    pub(crate) fn rolling_back(self) -> Option<(u32, u32)> {
        self.0
            .into_iter()
            .filter_map(|leg| match leg {
                ReconcileLeg::RollingBack {
                    from_height,
                    to_height,
                } => Some((from_height, to_height)),
                ReconcileLeg::Forward | ReconcileLeg::Rebuilding => None,
            })
            .reduce(|(from_a, to_a), (from_b, to_b)| (from_a.max(from_b), to_a.min(to_b)))
    }

    #[must_use]
    pub(crate) fn rollbacks_finished(self) -> Self {
        let finish = |leg| match leg {
            ReconcileLeg::RollingBack { .. } => ReconcileLeg::Forward,
            other => other,
        };
        Self(self.0.map(finish))
    }
}

pub trait ChainCursorSource: Send + Sync {
    fn cursor(&self) -> ConsumerCursor;
}

#[cfg(test)]
mod tests {
    use super::{CURSOR_BYTE_LEN, ConsumerCursor, CursorDecodeError};
    use bitcoin_rs_chain::chain::{BlockTree, NodeStatus};
    use bitcoin_rs_consensus::primitives::{BlockHash, CompactTarget, Hash256, Header};

    // IDX-05
    #[test]
    fn cursor_round_trips_the_documented_field_layout() {
        let cursor = ConsumerCursor {
            epoch: 0x0102_0304_0506_0708,
            sequence: 0x1112_1314_1516_1718,
            height: 0x2122_2324,
            hash: Hash256::from_le_bytes(&[0x31; 32]),
        };
        let bytes = cursor.to_bytes();
        assert_eq!(bytes.len(), CURSOR_BYTE_LEN);
        assert_eq!(&bytes[..8], &0x0102_0304_0506_0708_u64.to_le_bytes());
        assert_eq!(&bytes[8..16], &0x1112_1314_1516_1718_u64.to_le_bytes());
        assert_eq!(&bytes[16..20], &0x2122_2324_u32.to_le_bytes());
        assert_eq!(ConsumerCursor::from_bytes(&bytes), Ok(cursor));
    }

    fn witness_header(prev: BlockHash, height: u32, branch: u8) -> Header {
        Header {
            version: 1,
            prev_blockhash: prev,
            merkle_root: Hash256::from_le_bytes(&[branch; 32]),
            time: height,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: u32::from(branch),
        }
    }

    // REO-04, IDX-06
    #[test]
    fn rollback_witness_names_each_disconnected_hash() -> Result<(), crate::portable::TestError> {
        let mut tree = BlockTree::new();
        let genesis_header = witness_header(BlockHash::default(), 0, 0);
        let genesis_id = tree.insert_header(genesis_header, NodeStatus::HeaderValid)?;
        let mut insert_branch = |branch| {
            let mut prev = genesis_header.compute_hash();
            let mut hashes = Vec::new();
            let mut active_tip = genesis_id;
            for height in 1..=3 {
                let header = witness_header(prev, height, branch);
                active_tip = tree.insert_header(header, NodeStatus::HeaderValid)?;
                prev = header.compute_hash();
                hashes.push(Hash256::from(prev));
            }
            Ok::<_, bitcoin_rs_chain::chain::ChainError>((hashes, active_tip))
        };
        let (a_hashes, _) = insert_branch(0)?;
        let (_, active_tip) = insert_branch(1)?;
        let witness = super::block_tree::rollback_witness(&tree, a_hashes[2], 3, active_tip, 3)
            .ok_or("fork witness")?;
        assert_eq!(witness.ancestor_height, 0);
        let expected: crate::writer::RollbackIdentities = a_hashes
            .iter()
            .zip(1..=3)
            .map(|(hash, height)| (height, hash.to_le_bytes()))
            .collect();
        assert_eq!(witness.identities, expected);
        Ok(())
    }

    // IDX-05
    #[test]
    fn cursor_decode_rejects_any_length_other_than_52() {
        for found in [0, CURSOR_BYTE_LEN - 1, CURSOR_BYTE_LEN + 1] {
            assert_eq!(
                ConsumerCursor::from_bytes(&vec![0_u8; found]),
                Err(CursorDecodeError::InvalidLength {
                    expected: CURSOR_BYTE_LEN,
                    found,
                }),
                "a {found}-byte cursor must not decode"
            );
        }
    }
}
