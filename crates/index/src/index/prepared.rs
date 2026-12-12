use super::write::commit_overhead_bytes;
use super::{capability::IndexCapabilities, capability::IndexWatermark, rows::PendingRows};
use crate::segment::tail::PreparedTail;
use bitcoin_rs_storage::{CommittedBlock, CommittedFacts, budget::ChargeHandle};
use std::sync::Arc;

pub(crate) use super::rows::IndexRowBytes;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PreparedBatchLimits {
    pub max_rows: usize,
    pub max_bytes: usize,
}

pub(crate) struct QueuedFacts {
    pub(crate) facts: Arc<CommittedFacts>,
    bytes: u64,
    _charge: Option<BuildCredit>,
}

impl QueuedFacts {
    pub(crate) fn new(facts: Arc<CommittedFacts>, charge: Option<ChargeHandle>) -> Self {
        let bytes = facts.size_bytes();
        Self {
            facts,
            bytes,
            _charge: charge.map(|charge| BuildCredit {
                charge: Some(charge),
                bytes,
            }),
        }
    }

    pub(crate) const fn bytes(&self) -> u64 {
        self.bytes
    }
}

pub(crate) enum PreparedFacts {
    Owned(Box<CommittedBlock>),
    Queued {
        owner: Arc<QueuedFacts>,
        index: usize,
    },
}

impl PreparedFacts {
    fn uncharged_owner(&self) -> Option<&Arc<QueuedFacts>> {
        match self {
            Self::Queued { owner, .. } if owner._charge.is_none() => Some(owner),
            _ => None,
        }
    }
}

impl std::ops::Deref for PreparedFacts {
    type Target = CommittedBlock;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(block) => block,
            Self::Queued { owner, index } => &owner.facts.blocks[*index],
        }
    }
}

pub(crate) struct BuildCredit {
    charge: Option<ChargeHandle>,
    pub(crate) bytes: u64,
}

impl BuildCredit {
    pub(crate) fn acquire(charge: Option<&ChargeHandle>, bytes: u64) -> Option<Self> {
        if let Some(charge) = charge {
            charge.charge(bytes).ok()?;
        }
        Some(Self {
            charge: charge.cloned(),
            bytes,
        })
    }

    pub(crate) fn resize(&mut self, bytes: u64) -> bool {
        if let Some(charge) = &self.charge {
            if bytes > self.bytes && charge.charge(bytes - self.bytes).is_err() {
                return false;
            }
            if bytes < self.bytes {
                charge.release(self.bytes - bytes);
            }
        }
        self.bytes = bytes;
        true
    }
}

impl Drop for BuildCredit {
    fn drop(&mut self) {
        if let Some(charge) = &self.charge {
            charge.release(self.bytes);
        }
    }
}

pub struct PreparedBlock {
    pub height: u32,
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub row_count: usize,
    pub encoded_bytes: usize,
    pub(crate) family_bytes: IndexRowBytes,
    pub(super) capabilities: IndexCapabilities,
    pub(super) rows: PendingRows,
    pub(super) committed: PreparedFacts,
    pub(super) tail: PreparedTail,
    pub(crate) build_credit: Option<BuildCredit>,
}

impl PreparedBlock {
    pub const fn watermark(&self) -> IndexWatermark {
        IndexWatermark {
            height: self.height,
            hash: self.hash,
        }
    }
}

pub struct PreparedBatch {
    limits: PreparedBatchLimits,
    blocks: Vec<PreparedBlock>,
    row_count: usize,
    encoded_bytes: usize,
    build_bytes: u64,
    family_bytes: IndexRowBytes,
    capabilities: Option<IndexCapabilities>,
    charged_owners: Vec<usize>,
}

impl PreparedBatch {
    pub const fn new(limits: PreparedBatchLimits) -> Self {
        Self {
            limits,
            blocks: Vec::new(),
            row_count: 0,
            encoded_bytes: 0,
            build_bytes: 0,
            family_bytes: IndexRowBytes::ZERO,
            capabilities: None,
            charged_owners: Vec::new(),
        }
    }

    #[expect(
        clippy::result_large_err,
        reason = "returning the prepared block avoids a hot-path allocation"
    )]
    pub fn try_push(&mut self, block: PreparedBlock) -> Result<(), PreparedBlock> {
        let capabilities = block.capabilities;
        if self
            .capabilities
            .is_some_and(|current| current != capabilities)
        {
            return Err(block);
        }
        let Some(new_family) = self.family_bytes.checked_add(&block.family_bytes).ok() else {
            return Err(block);
        };
        let new_rows = self.row_count.checked_add(block.row_count);
        let base_bytes = if self.blocks.is_empty() {
            commit_overhead_bytes(capabilities)
        } else {
            self.encoded_bytes
        };
        let new_bytes = base_bytes.checked_add(block.encoded_bytes);

        let fits = new_rows.is_some_and(|rows| rows <= self.limits.max_rows)
            && new_bytes.is_some_and(|bytes| bytes <= self.limits.max_bytes);
        if !self.blocks.is_empty() && !fits {
            return Err(block);
        }
        self.family_bytes = new_family;
        self.row_count = new_rows.unwrap_or(usize::MAX);
        self.encoded_bytes = new_bytes.unwrap_or(usize::MAX);
        self.build_bytes = self
            .build_bytes
            .saturating_add(block.build_credit.as_ref().map_or(0, |credit| credit.bytes));
        if let Some(owner) = block.committed.uncharged_owner()
            && !self.owner_is_charged(owner)
        {
            self.charged_owners.push(Arc::as_ptr(owner).addr());
        }
        self.blocks.push(block);
        self.capabilities.get_or_insert(capabilities);
        Ok(())
    }

    pub const fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    pub const fn len(&self) -> usize {
        self.blocks.len()
    }

    pub const fn row_count(&self) -> usize {
        self.row_count
    }

    pub const fn encoded_bytes(&self) -> usize {
        self.encoded_bytes
    }

    pub(crate) const fn build_bytes(&self) -> u64 {
        self.build_bytes
    }

    pub(crate) fn uncharged_owner_bytes(&self, facts: &PreparedFacts) -> u64 {
        facts
            .uncharged_owner()
            .filter(|owner| !self.owner_is_charged(owner))
            .map_or(0, |owner| owner.bytes())
    }

    fn owner_is_charged(&self, owner: &Arc<QueuedFacts>) -> bool {
        self.charged_owners.contains(&Arc::as_ptr(owner).addr())
    }

    pub(crate) const fn family_bytes(&self) -> IndexRowBytes {
        self.family_bytes
    }
    pub const fn is_full(&self) -> bool {
        self.row_count >= self.limits.max_rows || self.encoded_bytes >= self.limits.max_bytes
    }

    pub fn watermark(&self) -> Option<IndexWatermark> {
        self.blocks.last().map(PreparedBlock::watermark)
    }

    pub(crate) fn into_blocks(self) -> Vec<PreparedBlock> {
        self.blocks
    }

    pub(crate) const fn capabilities(&self) -> Option<IndexCapabilities> {
        self.capabilities
    }
}
