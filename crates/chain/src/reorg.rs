use crate::chain::{InvalidationOutcome, NodeId, ReorgPlan, plan_reorg};
use crate::{
    ApplyError, ChainTransition, Chainstate, ConnectOutcome, DisconnectError, DisconnectOutcome,
};
use bitcoin_rs_consensus::primitives::{BlockImage, DecodeError, Hash256};
use bitcoin_rs_storage::StorageError;

/// Maximum number of disconnect-side block bodies held in memory at once
/// during the streaming execution pass.
const DISCONNECT_STREAM_WINDOW: usize = 8;
const CONNECT_STREAM_WINDOW: usize = DISCONNECT_STREAM_WINDOW;
const STORELESS_MAX_CONNECT_BODIES: usize = 2 * CONNECT_STREAM_WINDOW;

pub trait ReorgObserver {
    fn begin(&mut self) -> Result<(), ApplyError> {
        Ok(())
    }

    fn disconnected(&mut self, outcome: &DisconnectOutcome);

    fn connected(&mut self, block: &BlockImage, outcome: &ConnectOutcome);

    fn reconsider_disconnected(&mut self, block: &BlockImage);
}

mod operator;
pub use operator::{invalidate_block, reconsider_block, restore_operator_invalidations};

fn embed_cleanup(
    error: ReorgError,
    invalidated: Vec<Hash256>,
    demoted_tip: Option<Hash256>,
) -> ReorgError {
    match error {
        ReorgError::ConnectFailed {
            disconnected,
            connected,
            hash,
            stopped_at,
            source,
            disposition,
            ..
        } => ReorgError::ConnectFailed {
            disconnected,
            connected,
            hash,
            stopped_at,
            source,
            disposition,
            invalidated: invalidated.into_boxed_slice(),
            demoted_tip,
        },
        error => ReorgError::InvalidatedCleanup {
            source: Box::new(error),
            invalidated: invalidated.into_boxed_slice(),
            demoted_tip,
        },
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum InvalidationError {
    #[error("unknown block {0}")]
    UnknownBlock(Hash256),
    #[error("invalidation left no valid chain tip")]
    NoValidTip,
    #[error("invalidation plan failed: {0}")]
    Plan(#[source] crate::chain::ChainError),
}

impl From<InvalidationError> for ReorgError {
    fn from(error: InvalidationError) -> Self {
        match error {
            InvalidationError::UnknownBlock(hash) => Self::UnknownBlock(hash),
            InvalidationError::NoValidTip => Self::NoValidTip,
            InvalidationError::Plan(source) => Self::Plan(source),
        }
    }
}

pub(super) fn invalidate_and_republish(
    handles: &Chainstate,
    hash: Hash256,
) -> core::result::Result<InvalidationOutcome, InvalidationError> {
    let mut tree = handles.block_tree.write();
    let root = tree
        .lookup(hash)
        .ok_or(InvalidationError::UnknownBlock(hash))?;
    let invalidated = tree
        .invalidate_subtree(root)
        .map_err(InvalidationError::Plan)?;
    let tip = tree.tip();
    #[cfg(test)]
    let tip = tip.filter(|_| !crate::window::invalidation_fault::armed());
    let tip = tip.ok_or(InvalidationError::NoValidTip)?;
    handles.publish_chain_tip(Some(tip), &tree);
    Ok(invalidated)
}

#[derive(Debug, thiserror::Error)]
pub enum ReorgError {
    #[error("unknown block {0}")]
    UnknownBlock(Hash256),
    #[error("cannot invalidate the genesis block")]
    CannotInvalidateGenesis,
    #[error("could not commit operator invalidation: {0}")]
    OperatorInvalidation(#[source] bitcoin_rs_storage::CommitError),
    #[error("could not publish committed operator invalidation: {0}")]
    OperatorPublication(#[source] crate::chain::ChainError),
    #[error("invalidation left no valid chain tip")]
    NoValidTip,
    #[error("no applied tip; the chain cannot be switched before genesis is applied")]
    NoAppliedTip,
    #[error("reorg planning failed: {0}")]
    Plan(#[source] crate::chain::ChainError),
    #[error("no stored body for block {hash} at height {height}")]
    MissingBody { hash: Hash256, height: u32 },
    #[error("failed to read body for block {hash} at height {height}: {source}")]
    BodyStore {
        hash: Hash256,
        height: u32,
        #[source]
        source: StorageError,
    },
    #[error("failed to persist body for block {hash} at height {height}: {source}")]
    BodyPersist {
        hash: Hash256,
        height: u32,
        #[source]
        source: StorageError,
    },
    #[error("failed to decode body for block {hash} at height {height}: {source}")]
    BodyDecode {
        hash: Hash256,
        height: u32,
        #[source]
        source: DecodeError,
    },
    #[error("body hash {actual} does not match planned block {expected} at height {height}")]
    BodyHashMismatch {
        expected: Hash256,
        actual: Hash256,
        height: u32,
    },
    #[error("preserved bytes do not match staged block {hash} at height {height}")]
    BodyBytesMismatch { hash: Hash256, height: u32 },
    #[error("reorg unavailable before mutation: {0}")]
    Unavailable(#[source] Box<ApplyError>),
    #[error("reorg stopped at height {stopped_at}: {source}")]
    Refused {
        disconnected: usize,
        stopped_at: u32,
        #[source]
        source: Box<DisconnectError>,
    },
    #[error(
        "reorg stopped at height {stopped_at} after {disconnected} disconnects: body lost mid-rollback: {source}"
    )]
    DisconnectBodyLost {
        disconnected: usize,
        stopped_at: u32,
        #[source]
        source: Box<Self>,
    },
    #[error(
        "reorg stopped at height {stopped_at} after {disconnected} disconnects and {connected} connects: body lost mid-switch: {source}"
    )]
    ConnectBodyLost {
        disconnected: usize,
        connected: usize,
        stopped_at: u32,
        #[source]
        source: Box<Self>,
    },
    #[error(
        "reorg target connect failed after reaching height {stopped_at} at block {hash}: {source}"
    )]
    ConnectFailed {
        disconnected: usize,
        connected: usize,
        hash: Hash256,
        stopped_at: u32,
        #[source]
        source: Box<ApplyError>,
        disposition: crate::WindowApplyDisposition,
        invalidated: Box<[Hash256]>,
        demoted_tip: Option<Hash256>,
    },
    #[error("post-connect invalidation failed: {source}; original: {original}")]
    Invalidation {
        #[source]
        source: Box<Self>,
        original: Box<Self>,
    },
    #[error(
        "reorg could not restore the previously applied branch: {source}; original: {original}"
    )]
    RestorationFailed {
        #[source]
        source: Box<Self>,
        original: Box<Self>,
    },
    #[error("reorg left the chainstate inconsistent: {0}")]
    Fatal(#[source] Box<DisconnectError>),
    #[error("reorg transition could not be settled: {source}")]
    TransitionSettlement {
        #[source]
        source: Box<ApplyError>,
        original: Option<Box<Self>>,
    },
    #[error("post-reorg disconnected-body reconsideration failed: {source}")]
    Reconsideration {
        #[source]
        source: Box<Self>,
        original: Option<Box<Self>>,
    },
    #[error("disconnect left a checkpoint debt the node could not settle: {source}")]
    CheckpointSettlement {
        #[source]
        source: crate::checkpoint::CheckpointError,
        original: Option<Box<Self>>,
    },
    #[error("reorg requires history at or above height {floor}, which is already pruned: {source}")]
    RetentionUnavailable {
        floor: u32,
        #[source]
        source: bitcoin_rs_storage::RetentionError,
    },
    #[error("reorg failed after invalidating blocks: {source}")]
    InvalidatedCleanup {
        #[source]
        source: Box<Self>,
        invalidated: Box<[Hash256]>,
        demoted_tip: Option<Hash256>,
    },
}

impl ReorgError {
    pub fn requires_recovery(&self) -> bool {
        match self {
            Self::Fatal(_)
            | Self::OperatorInvalidation(_)
            | Self::OperatorPublication(_)
            | Self::RestorationFailed { .. }
            | Self::BodyPersist { .. }
            | Self::TransitionSettlement { .. } => true,
            Self::ConnectFailed { source, .. } => {
                crate::classify_apply_error(source) == crate::WindowApplyDisposition::Fatal
            }
            Self::InvalidatedCleanup { source, .. } => source.requires_recovery(),
            Self::UnknownBlock(_)
            | Self::CannotInvalidateGenesis
            | Self::NoValidTip
            | Self::Plan(_)
            | Self::MissingBody { .. }
            | Self::BodyStore { .. }
            | Self::BodyDecode { .. }
            | Self::BodyHashMismatch { .. }
            | Self::BodyBytesMismatch { .. }
            | Self::Unavailable(_)
            | Self::Refused { .. }
            | Self::DisconnectBodyLost { .. }
            | Self::ConnectBodyLost { .. }
            | Self::NoAppliedTip
            | Self::Invalidation { .. }
            | Self::Reconsideration { .. }
            | Self::CheckpointSettlement { .. }
            | Self::RetentionUnavailable { .. } => false,
        }
    }

    #[must_use]
    pub fn reconsideration_failed(&self) -> bool {
        match self {
            Self::Reconsideration { .. } => true,
            Self::TransitionSettlement {
                original: Some(original),
                ..
            }
            | Self::CheckpointSettlement {
                original: Some(original),
                ..
            }
            | Self::Invalidation { original, .. } => original.reconsideration_failed(),
            Self::InvalidatedCleanup { source, .. } => source.reconsideration_failed(),
            _ => false,
        }
    }

    #[must_use]
    pub fn invalidated_cleanup(&self) -> (Vec<Hash256>, Option<Hash256>) {
        let mut invalidated = Vec::new();
        let mut demoted_tip = None;
        self.collect_cleanup(&mut invalidated, &mut demoted_tip);
        (invalidated, demoted_tip)
    }

    #[must_use]
    pub fn with_fallback_cleanup(
        self,
        invalid: Vec<Hash256>,
        demoted_tip: Option<Hash256>,
    ) -> Self {
        let (carried, carried_demoted) = self.invalidated_cleanup();
        if carried.is_empty()
            && carried_demoted.is_none()
            && (!invalid.is_empty() || demoted_tip.is_some())
        {
            return embed_cleanup(self, invalid, demoted_tip);
        }
        self
    }

    fn collect_cleanup(&self, invalidated: &mut Vec<Hash256>, demoted_tip: &mut Option<Hash256>) {
        match self {
            Self::ConnectFailed {
                invalidated: failed,
                demoted_tip: demoted,
                ..
            } => {
                for hash in failed.iter() {
                    if !invalidated.contains(hash) {
                        invalidated.push(*hash);
                    }
                }
                if demoted_tip.is_none() {
                    *demoted_tip = *demoted;
                }
            }
            Self::InvalidatedCleanup {
                source,
                invalidated: failed,
                demoted_tip: demoted,
            } => {
                for hash in failed.iter() {
                    if !invalidated.contains(hash) {
                        invalidated.push(*hash);
                    }
                }
                if demoted_tip.is_none() {
                    *demoted_tip = *demoted;
                }
                source.collect_cleanup(invalidated, demoted_tip);
            }
            Self::Invalidation { source, original }
            | Self::RestorationFailed { source, original } => {
                source.collect_cleanup(invalidated, demoted_tip);
                original.collect_cleanup(invalidated, demoted_tip);
            }
            Self::TransitionSettlement { original, .. }
            | Self::CheckpointSettlement { original, .. } => {
                if let Some(original) = original {
                    original.collect_cleanup(invalidated, demoted_tip);
                }
            }
            Self::Reconsideration { source, original } => {
                source.collect_cleanup(invalidated, demoted_tip);
                if let Some(original) = original {
                    original.collect_cleanup(invalidated, demoted_tip);
                }
            }
            _ => {}
        }
    }
}

fn retention_lease_for(
    handles: &Chainstate,
    disconnect_nodes: &[(Hash256, u32)],
    connect_nodes: &[(Hash256, u32)],
) -> core::result::Result<Option<bitcoin_rs_storage::RetentionLease>, ReorgError> {
    let Some(floor) = disconnect_nodes
        .iter()
        .chain(connect_nodes)
        .map(|(_, height)| *height)
        .min()
    else {
        return Ok(None);
    };
    handles
        .retention
        .acquire(floor)
        .map(Some)
        .map_err(|source| ReorgError::RetentionUnavailable { floor, source })
}

struct PreparedBranches {
    disconnect_nodes: Vec<(Hash256, u32)>,
    connect_nodes: Vec<(Hash256, u32)>,
    connect: Vec<LoadedBranchBody>,
    retention: Option<bitcoin_rs_storage::RetentionLease>,
}

pub(crate) struct PendingReorg {
    predecessor: Option<bitcoin_rs_storage::DurableHead>,
    target: NodeId,
    applied: Hash256,
    chain_tip: Option<NodeId>,
    plan: ReorgPlan,
    branches: PreparedBranches,
    pinned: usize,
}

impl PendingReorg {
    fn new(
        handles: &Chainstate,
        predecessor: Option<bitcoin_rs_storage::DurableHead>,
        target: NodeId,
        applied: Hash256,
        chain_tip: Option<NodeId>,
        plan: ReorgPlan,
    ) -> Result<Self, ReorgError> {
        let disconnect_nodes = branch_nodes(handles, &plan.disconnect)?;
        let connect_nodes = branch_nodes(handles, &plan.connect)?;
        let retain_tail = handles.block_body_store.is_none();
        if retain_tail && connect_nodes.len() > STORELESS_MAX_CONNECT_BODIES {
            let (hash, height) = connect_nodes[STORELESS_MAX_CONNECT_BODIES];
            return Err(ReorgError::MissingBody { hash, height });
        }
        let retention = retention_lease_for(handles, &disconnect_nodes, &connect_nodes)?;
        let limit = if retain_tail { connect_nodes.len() } else { 0 };
        let branches = PreparedBranches {
            disconnect_nodes,
            connect_nodes,
            connect: Vec::with_capacity(limit),
            retention,
        };
        Ok(Self {
            predecessor,
            target,
            applied,
            chain_tip,
            plan,
            branches,
            pinned: 0,
        })
    }

    fn matches_tips(&self, handles: &Chainstate, tree: Option<&crate::chain::BlockTree>) -> bool {
        handles.chain_tip.load().as_ref().map(|tip| tip.tip_id) == self.chain_tip
            && handles
                .applied_tip
                .load()
                .as_ref()
                .is_some_and(|tip| tip.hash == self.applied)
            && tree.is_none_or(|tree| {
                tree.node(self.target)
                    .is_ok_and(|node| node.status != crate::chain::NodeStatus::Invalid)
            })
    }

    fn prepare<F: FnMut(Hash256) -> Option<BlockImage>>(
        &mut self,
        handles: &Chainstate,
        staged_body: &mut F,
    ) -> Result<(), ReorgError> {
        let retain_tail = handles.block_body_store.is_none();
        let prepared = &mut self.branches;
        for &(hash, height) in &prepared.connect_nodes[self.pinned..] {
            let body = load_and_pin_branch_body(handles, hash, height, staged_body)?;
            if retain_tail {
                prepared.connect.push(body);
            }
            self.pinned += 1;
        }
        preflight_disconnect_bodies(handles, &prepared.disconnect_nodes, staged_body)
    }
}

impl Chainstate {
    pub(crate) fn retire_stale_reorg_preflight(&self) {
        self.retire_stale_reorg_preflight_inner(None);
    }

    pub(crate) fn retire_stale_reorg_preflight_with(&self, tree: &crate::chain::BlockTree) {
        self.retire_stale_reorg_preflight_inner(Some(tree));
    }

    fn retire_stale_reorg_preflight_inner(&self, tree: Option<&crate::chain::BlockTree>) {
        let mut slot = self.pending_reorg.lock();
        let retired = if slot
            .as_ref()
            .is_some_and(|preflight| !preflight.matches_tips(self, tree))
        {
            slot.take()
        } else {
            None
        };
        drop(slot);
        drop(retired);
    }
}

pub fn switch_to_branch<F, O, S>(
    handles: &Chainstate,
    target: NodeId,
    mut staged_body: F,
    observer: &mut O,
    mut settle: S,
) -> core::result::Result<(), ReorgError>
where
    F: FnMut(Hash256) -> Option<bitcoin_rs_consensus::primitives::BlockImage>,
    O: ReorgObserver + ?Sized,
    S: FnMut(&mut O, core::result::Result<(), ReorgError>) -> core::result::Result<(), ReorgError>,
{
    loop {
        let predecessor = handles.durable_head.load().map_err(|source| {
            ReorgError::Unavailable(Box::new(ApplyError::CoinStoreRead(source)))
        })?;
        let applied = handles.applied_tip_snapshot().map(|tip| tip.hash);
        let chain_tip = handles.chain_tip.load().as_ref().map(|tip| tip.tip_id);
        let cached = {
            let tree = handles.block_tree.read();
            let mut slot = handles.pending_reorg.lock();
            let taken = slot.take();
            let matches = taken.as_ref().is_some_and(|pending| {
                pending.target == target
                    && pending.predecessor == predecessor
                    && Some(pending.applied) == applied
                    && pending.matches_tips(handles, Some(&tree))
            });
            drop(slot);
            drop(tree);
            if matches { taken } else { None }
        };
        let mut pending = match cached {
            Some(pending) => pending,
            None => {
                let result = current_reorg_plan(handles, target).and_then(|plan| {
                    let applied = applied.ok_or(ReorgError::NoAppliedTip)?;
                    PendingReorg::new(handles, predecessor, target, applied, chain_tip, plan)
                });
                match result {
                    Ok(pending) => pending,
                    Err(error) => {
                        return settle_reorg_without_transition(
                            handles,
                            observer,
                            Err(error),
                            &mut settle,
                        );
                    }
                }
            }
        };
        if let Err(error) = pending.prepare(handles, &mut staged_body) {
            let settled =
                settle_reorg_without_transition(handles, observer, Err(error), &mut settle);
            if matches!(settled, Err(ReorgError::MissingBody { .. })) {
                let tree = handles.block_tree.read();
                let mut slot = handles.pending_reorg.lock();
                let retired = if !handles.shutdown_reader().is_triggered()
                    && pending.matches_tips(handles, Some(&tree))
                {
                    slot.replace(pending)
                } else {
                    None
                };
                drop(slot);
                drop(tree);
                drop(retired);
            }
            return settled;
        }
        let prepared = pending.branches;
        let _retention = &prepared.retention;

        let lock = handles
            .lock_transition()
            .map_err(|source| ReorgError::Unavailable(Box::new(source)));
        let lock = match lock {
            Ok(lock) => lock,
            Err(error) => {
                return settle_reorg_without_transition(handles, observer, Err(error), &mut settle);
            }
        };

        let authoritative = match current_reorg_plan(handles, target) {
            Ok(plan) => plan,
            Err(error) => {
                let transition = lock.into_transition();
                return settle_reorg_transition(transition, observer, Err(error), &mut settle);
            }
        };
        let current = handles.durable_head.load().map_err(|source| {
            ReorgError::Unavailable(Box::new(ApplyError::CoinStoreRead(source)))
        })?;
        if pending.plan != authoritative
            || predecessor != current
            || handles
                .applied_tip_snapshot()
                .is_none_or(|tip| tip.hash != pending.applied)
        {
            drop(lock);
            continue;
        }

        let transition = lock.into_transition();
        if let Err(source) = observer.begin() {
            return settle_reorg_transition(
                transition,
                observer,
                Err(ReorgError::Unavailable(Box::new(source))),
                &mut settle,
            );
        }
        let (progress, outcome) = execute_streamed_plan(
            &transition,
            observer,
            &prepared.disconnect_nodes,
            &prepared.connect_nodes,
            &prepared.connect,
            &mut staged_body,
        );
        let outcome = finish_reorg_attempt(
            &transition,
            observer,
            &prepared,
            progress,
            outcome,
            &mut staged_body,
        );
        return settle_reorg_transition(transition, observer, outcome, &mut settle);
    }
}

fn finish_reorg_attempt<F, O>(
    transition: &ChainTransition<'_>,
    observer: &mut O,
    prepared: &PreparedBranches,
    progress: LoadedPlanProgress,
    outcome: core::result::Result<(), ReorgError>,
    staged_body: &mut F,
) -> core::result::Result<(), ReorgError>
where
    F: FnMut(Hash256) -> Option<bitcoin_rs_consensus::primitives::BlockImage>,
    O: ReorgObserver + ?Sized,
{
    let outcome = match outcome {
        Err(
            original @ ReorgError::ConnectFailed {
                disposition: crate::WindowApplyDisposition::Permanent,
                ..
            },
        ) if progress.disconnected > 0 && progress.connected == 0 => {
            match restore_disconnected_branch(
                transition,
                observer,
                &prepared.disconnect_nodes[..progress.disconnected],
                staged_body,
            ) {
                Ok(()) => Err(original),
                Err(source) => Err(ReorgError::RestorationFailed {
                    source: Box::new(source),
                    original: Box::new(original),
                }),
            }
        }
        outcome => outcome,
    };
    if outcome.as_ref().is_err_and(ReorgError::requires_recovery) {
        return outcome;
    }
    attach_reconsideration(
        outcome,
        revisit_disconnected_blocks(
            transition.chainstate(),
            observer,
            &prepared.disconnect_nodes,
            progress.disconnected,
            staged_body,
        ),
    )
}

#[derive(Clone, Copy)]
struct LoadedPlanProgress {
    disconnected: usize,
    connected: usize,
}

struct LoadedBranchBody {
    hash: Hash256,
    payload: BlockImage,
    height: u32,
}

type LoadedBranchPrefix = (Vec<LoadedBranchBody>, Option<(Hash256, u32)>);

fn load_available_branch_prefix<F>(
    handles: &Chainstate,
    nodes: &[(Hash256, u32)],
    staged_body: &mut F,
) -> core::result::Result<LoadedBranchPrefix, ReorgError>
where
    F: FnMut(Hash256) -> Option<bitcoin_rs_consensus::primitives::BlockImage>,
{
    let window = &nodes[..nodes.len().min(CONNECT_STREAM_WINDOW)];
    let mut loaded = Vec::with_capacity(window.len());
    for &(hash, height) in window {
        match load_and_pin_branch_body(handles, hash, height, staged_body) {
            Ok(body) => loaded.push(body),
            Err(ReorgError::MissingBody { .. }) => {
                return Ok((loaded, Some((hash, height))));
            }
            Err(error) => return Err(error),
        }
    }
    Ok((loaded, None))
}

fn branch_nodes(
    handles: &Chainstate,
    ids: &[NodeId],
) -> core::result::Result<Vec<(Hash256, u32)>, ReorgError> {
    let tree = handles.block_tree.read();
    ids.iter()
        .map(|id| {
            let node = tree.node(*id).map_err(ReorgError::Plan)?;
            Ok((node.hash, node.height))
        })
        .collect()
}

fn load_and_pin_branch_body<F>(
    handles: &Chainstate,
    hash: Hash256,
    height: u32,
    staged_body: &mut F,
) -> core::result::Result<LoadedBranchBody, ReorgError>
where
    F: FnMut(Hash256) -> Option<bitcoin_rs_consensus::primitives::BlockImage>,
{
    if let Some(payload) = staged_body(hash) {
        let body = validate_branch_body(hash, height, payload)?;
        if let Some(store) = handles.block_body_store() {
            store
                .persist_block_body(height, hash, body.payload.bytes())
                .map_err(|source| ReorgError::BodyPersist {
                    hash,
                    height,
                    source,
                })?;
        }
        return Ok(body);
    }
    load_branch_body(handles, hash, height, staged_body)
}

fn load_branch_body<F>(
    handles: &Chainstate,
    hash: Hash256,
    height: u32,
    staged_body: &mut F,
) -> core::result::Result<LoadedBranchBody, ReorgError>
where
    F: FnMut(Hash256) -> Option<bitcoin_rs_consensus::primitives::BlockImage>,
{
    if let Some(payload) = staged_body(hash) {
        return validate_branch_body(hash, height, payload);
    }
    if let Some(store) = handles.block_body_store()
        && let Some(body) =
            store
                .load_block_body(height, hash)
                .map_err(|source| ReorgError::BodyStore {
                    hash,
                    height,
                    source,
                })?
    {
        return decode_branch_body(hash, height, bytes::Bytes::from(body));
    }
    Err(ReorgError::MissingBody { hash, height })
}

fn decode_branch_body(
    hash: Hash256,
    height: u32,
    serialized: bytes::Bytes,
) -> core::result::Result<LoadedBranchBody, ReorgError> {
    let payload = BlockImage::from_raw(serialized).map_err(|source| ReorgError::BodyDecode {
        hash,
        height,
        source,
    })?;
    validate_branch_body(hash, height, payload)
}

fn validate_branch_body(
    expected: Hash256,
    height: u32,
    payload: BlockImage,
) -> core::result::Result<LoadedBranchBody, ReorgError> {
    let actual = payload.block_hash().0;
    if actual != expected {
        return Err(ReorgError::BodyHashMismatch {
            expected,
            actual,
            height,
        });
    }
    if !crate::bytes_are_block(payload.bytes().as_ref(), &payload.materialize()) {
        return Err(ReorgError::BodyBytesMismatch {
            hash: expected,
            height,
        });
    }
    Ok(LoadedBranchBody {
        hash: expected,
        payload,
        height,
    })
}

fn preflight_disconnect_bodies<F>(
    handles: &Chainstate,
    nodes: &[(Hash256, u32)],
    staged_body: &mut F,
) -> core::result::Result<(), ReorgError>
where
    F: FnMut(Hash256) -> Option<bitcoin_rs_consensus::primitives::BlockImage>,
{
    for (hash, height) in nodes {
        load_and_pin_branch_body(handles, *hash, *height, staged_body).map(|_| ())?;
    }
    Ok(())
}

fn applied_tip_height(handles: &Chainstate) -> u32 {
    handles.applied_tip.load_full().map_or(0, |tip| tip.height)
}

fn restore_disconnected_branch<F, O>(
    transition: &ChainTransition<'_>,
    observer: &mut O,
    disconnected: &[(Hash256, u32)],
    staged_body: &mut F,
) -> core::result::Result<(), ReorgError>
where
    F: FnMut(Hash256) -> Option<bitcoin_rs_consensus::primitives::BlockImage>,
    O: ReorgObserver + ?Sized,
{
    let handles = transition.chainstate();
    for (connected, &(hash, height)) in disconnected.iter().rev().enumerate() {
        let body = load_branch_body(handles, hash, height, staged_body)?;
        match transition.connect(&body.payload) {
            Ok(outcome) => observer.connected(&body.payload, &outcome),
            Err(source) => {
                return Err(ReorgError::ConnectFailed {
                    disconnected: disconnected.len(),
                    connected,
                    hash,
                    stopped_at: applied_tip_height(handles),
                    disposition: crate::classify_apply_error(&source),
                    source: Box::new(source),
                    invalidated: Box::default(),
                    demoted_tip: None,
                });
            }
        }
    }
    Ok(())
}

fn execute_streamed_plan<F, O>(
    transition: &ChainTransition<'_>,
    observer: &mut O,
    disconnect_nodes: &[(Hash256, u32)],
    connect_nodes: &[(Hash256, u32)],
    connect_prefix: &[LoadedBranchBody],
    staged_body: &mut F,
) -> (LoadedPlanProgress, core::result::Result<(), ReorgError>)
where
    F: FnMut(Hash256) -> Option<bitcoin_rs_consensus::primitives::BlockImage>,
    O: ReorgObserver + ?Sized,
{
    let mut progress = LoadedPlanProgress {
        disconnected: 0,
        connected: 0,
    };
    let outcome = execute_disconnect_stream(
        transition,
        observer,
        disconnect_nodes,
        staged_body,
        bitcoin_rs_storage::commit::DisconnectMode::Ordinary,
        &mut progress,
    )
    .and_then(|()| {
        execute_connect_stream(
            transition,
            observer,
            connect_nodes,
            connect_prefix,
            staged_body,
            &mut progress,
        )
    });
    (progress, outcome)
}

fn execute_disconnect_stream<F, O>(
    transition: &ChainTransition<'_>,
    observer: &mut O,
    disconnect_nodes: &[(Hash256, u32)],
    staged_body: &mut F,
    final_mode: bitcoin_rs_storage::commit::DisconnectMode<'_>,
    progress: &mut LoadedPlanProgress,
) -> Result<(), ReorgError>
where
    F: FnMut(Hash256) -> Option<BlockImage>,
    O: ReorgObserver + ?Sized,
{
    let handles = transition.chainstate();
    for window in disconnect_nodes.chunks(DISCONNECT_STREAM_WINDOW) {
        let mut bodies = Vec::with_capacity(window.len());
        for (hash, height) in window {
            match load_branch_body(handles, *hash, *height, staged_body) {
                Ok(body) => bodies.push(body),
                Err(source) => {
                    return Err(ReorgError::DisconnectBodyLost {
                        disconnected: progress.disconnected,
                        stopped_at: applied_tip_height(handles),
                        source: Box::new(source),
                    });
                }
            }
        }
        for body in bodies {
            let mode = if progress.disconnected + 1 == disconnect_nodes.len() {
                final_mode
            } else {
                bitcoin_rs_storage::commit::DisconnectMode::Ordinary
            };
            match transition.disconnect(&body.payload.materialize(), mode) {
                Ok(outcome) => {
                    observer.disconnected(&outcome);
                    progress.disconnected += 1;
                }
                Err(
                    error @ (DisconnectError::Fatal { .. } | DisconnectError::MarkerStuck { .. }),
                ) => {
                    return Err(ReorgError::Fatal(Box::new(error)));
                }
                Err(error) => {
                    return Err(ReorgError::Refused {
                        disconnected: progress.disconnected,
                        stopped_at: body.height,
                        source: Box::new(error),
                    });
                }
            }
        }
    }
    Ok(())
}

fn execute_connect_stream<F, O>(
    transition: &ChainTransition<'_>,
    observer: &mut O,
    connect_nodes: &[(Hash256, u32)],
    connect_prefix: &[LoadedBranchBody],
    staged_body: &mut F,
    progress: &mut LoadedPlanProgress,
) -> core::result::Result<(), ReorgError>
where
    F: FnMut(Hash256) -> Option<bitcoin_rs_consensus::primitives::BlockImage>,
    O: ReorgObserver + ?Sized,
{
    let handles = transition.chainstate();
    for body in connect_prefix {
        connect_loaded_body(transition, observer, progress, body)?;
    }
    for window in connect_nodes[connect_prefix.len()..].chunks(CONNECT_STREAM_WINDOW) {
        let mut bodies = Vec::with_capacity(window.len());
        for (hash, height) in window {
            match load_branch_body(handles, *hash, *height, staged_body) {
                Ok(body) => bodies.push(body),
                Err(source) => {
                    return Err(ReorgError::ConnectBodyLost {
                        disconnected: progress.disconnected,
                        connected: progress.connected,
                        stopped_at: applied_tip_height(handles),
                        source: Box::new(source),
                    });
                }
            }
        }
        for body in &bodies {
            connect_loaded_body(transition, observer, progress, body)?;
        }
    }
    Ok(())
}

fn connect_loaded_body<O>(
    transition: &ChainTransition<'_>,
    observer: &mut O,
    progress: &mut LoadedPlanProgress,
    body: &LoadedBranchBody,
) -> core::result::Result<(), ReorgError>
where
    O: ReorgObserver + ?Sized,
{
    match transition.connect(&body.payload) {
        Ok(outcome) => {
            observer.connected(&body.payload, &outcome);
            progress.connected += 1;
            Ok(())
        }
        Err(source) => {
            let disposition = crate::classify_apply_error(&source);
            let InvalidationOutcome {
                invalid: invalidated,
                demoted_tip,
            } = if disposition == crate::WindowApplyDisposition::Permanent {
                match invalidate_and_republish(transition.chainstate(), body.hash) {
                    Ok(outcome) => outcome,
                    Err(invalidation) => {
                        let handles = transition.chainstate();
                        let tree = handles.block_tree.read();
                        handles.publish_chain_tip(tree.tip(), &tree);
                        drop(tree);
                        return Err(ReorgError::Invalidation {
                            source: Box::new(ReorgError::from(invalidation)),
                            original: Box::new(ReorgError::ConnectFailed {
                                disconnected: progress.disconnected,
                                connected: progress.connected,
                                hash: body.hash,
                                stopped_at: body.height.saturating_sub(1),
                                source: Box::new(source),
                                disposition,
                                invalidated: Box::default(),
                                demoted_tip: None,
                            }),
                        });
                    }
                }
            } else {
                InvalidationOutcome::default()
            };
            Err(ReorgError::ConnectFailed {
                disconnected: progress.disconnected,
                connected: progress.connected,
                hash: body.hash,
                stopped_at: body.height.saturating_sub(1),
                source: Box::new(source),
                disposition,
                invalidated: invalidated.into_boxed_slice(),
                demoted_tip,
            })
        }
    }
}

fn revisit_disconnected_blocks<F, O>(
    handles: &Chainstate,
    observer: &mut O,
    disconnect_nodes: &[(Hash256, u32)],
    disconnected_count: usize,
    staged_body: &mut F,
) -> core::result::Result<(), ReorgError>
where
    F: FnMut(Hash256) -> Option<bitcoin_rs_consensus::primitives::BlockImage>,
    O: ReorgObserver + ?Sized,
{
    for (hash, block_height) in disconnect_nodes[..disconnected_count].iter().rev() {
        let body = load_branch_body(handles, *hash, *block_height, staged_body)?;
        observer.reconsider_disconnected(&body.payload);
    }
    Ok(())
}

fn attach_reconsideration(
    outcome: core::result::Result<(), ReorgError>,
    reconsideration: core::result::Result<(), ReorgError>,
) -> core::result::Result<(), ReorgError> {
    match reconsideration {
        Ok(()) => outcome,
        Err(source) => Err(ReorgError::Reconsideration {
            source: Box::new(source),
            original: outcome.err().map(Box::new),
        }),
    }
}

fn current_reorg_plan(
    handles: &Chainstate,
    target: NodeId,
) -> core::result::Result<ReorgPlan, ReorgError> {
    let tree = handles.block_tree.read();
    let target_node = tree.node(target).map_err(ReorgError::Plan)?;
    if target_node.status == crate::chain::NodeStatus::Invalid {
        return Err(ReorgError::Plan(
            crate::chain::ChainError::KnownInvalidHeader {
                hash: target_node.hash,
            },
        ));
    }
    let Some(current) = handles.applied_tip.load_full() else {
        return Err(ReorgError::NoAppliedTip);
    };
    let Some(current_id) = tree.lookup(current.hash) else {
        return Err(ReorgError::Plan(crate::chain::ChainError::UnknownNode {
            id: target,
        }));
    };
    plan_reorg(&tree, current_id, target).map_err(ReorgError::Plan)
}

fn settle_reorg_transition<O, S>(
    transition: ChainTransition<'_>,
    observer: &mut O,
    outcome: core::result::Result<(), ReorgError>,
    settle: &mut S,
) -> core::result::Result<(), ReorgError>
where
    O: ReorgObserver + ?Sized,
    S: FnMut(&mut O, core::result::Result<(), ReorgError>) -> core::result::Result<(), ReorgError>,
{
    let outcome =
        settle_reorg_without_transition(transition.chainstate(), observer, outcome, settle);
    drop(transition);
    outcome
}

fn settle_reorg_without_transition<O, S>(
    handles: &Chainstate,
    observer: &mut O,
    outcome: core::result::Result<(), ReorgError>,
    settle: &mut S,
) -> core::result::Result<(), ReorgError>
where
    O: ReorgObserver + ?Sized,
    S: FnMut(&mut O, core::result::Result<(), ReorgError>) -> core::result::Result<(), ReorgError>,
{
    let outcome = settle(observer, outcome);
    if outcome.as_ref().is_err_and(ReorgError::requires_recovery) {
        handles.fail_closed_for_recovery();
    }
    outcome
}

#[cfg(test)]
mod tests {
    mod power_loss;

    use super::*;

    use crate::chain::regtest_fixture::{
        merkle_root, mine_block_to_declared_target, mined_regtest_child_at,
        mined_regtest_child_at_time,
    };
    use crate::test_fixtures::{TestError, TestResult, apply_headers, handles};
    use bitcoin_rs_consensus::primitives::{Amount, Network};
    use bitcoin_rs_storage::block_body::BlockBodyStore;
    use bitcoin_rs_storage::utxo::UtxoSet;

    use parking_lot::Mutex;

    use std::collections::HashMap;
    use std::sync::Arc;

    struct NoopObserver;

    impl ReorgObserver for NoopObserver {
        fn disconnected(&mut self, _: &DisconnectOutcome) {}

        fn connected(&mut self, _: &BlockImage, _: &ConnectOutcome) {}

        fn reconsider_disconnected(&mut self, _: &BlockImage) {}
    }

    #[test]
    fn fatal_pretransition_settlement_closes_admission() {
        let handles = crate::test_fixtures::handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let shutdown = handles.shutdown_reader();
        let mut observer = NoopObserver;
        let mut settle = |_: &mut NoopObserver, _: core::result::Result<(), ReorgError>| {
            Err(ReorgError::TransitionSettlement {
                source: Box::new(ApplyError::Shutdown),
                original: None,
            })
        };

        let result = settle_reorg_without_transition(&handles, &mut observer, Ok(()), &mut settle);

        assert!(matches!(
            result,
            Err(ReorgError::TransitionSettlement { .. })
        ));
        assert!(shutdown.is_triggered());
        assert!(matches!(
            handles.begin_transition(),
            Err(ApplyError::Shutdown)
        ));
    }

    #[derive(Default)]
    struct RefusingObserver {
        settlements: Vec<bool>,
    }

    impl ReorgObserver for RefusingObserver {
        fn begin(&mut self) -> Result<(), ApplyError> {
            Err(ApplyError::Shutdown)
        }

        fn disconnected(&mut self, _: &DisconnectOutcome) {}

        fn connected(&mut self, _: &BlockImage, _: &ConnectOutcome) {}

        fn reconsider_disconnected(&mut self, _: &BlockImage) {}
    }

    fn record_settlement(
        observer: &mut RefusingObserver,
        outcome: core::result::Result<(), ReorgError>,
    ) -> core::result::Result<(), ReorgError> {
        observer
            .settlements
            .push(matches!(outcome, Err(ReorgError::Unavailable(_))));
        outcome
    }

    #[test]
    fn refused_observer_begin_settles_the_invalidation_transition() -> TestResult {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let genesis = Network::Regtest.genesis_block();
        let block = mined_regtest_child_at(genesis.block_hash(), 1)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(block.clone()))?;
        let tip_before = chain.applied_tip_snapshot().map(|tip| tip.hash);
        let mut observer = RefusingObserver::default();
        let result = invalidate_block(
            &chain,
            &mut observer,
            Hash256::from(block.block_hash()),
            record_settlement,
        );
        assert!(matches!(result, Err(ReorgError::Unavailable(_))));
        assert_eq!(observer.settlements, [true]);
        assert_eq!(chain.applied_tip_snapshot().map(|tip| tip.hash), tip_before);
        assert!(!chain.is_closed_for_recovery());
        Ok(())
    }

    #[test]
    fn refused_observer_begin_settles_the_branch_switch_transition() -> TestResult {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let genesis = Network::Regtest.genesis_block();
        let genesis_time = genesis.header.time;
        let genesis_hash = genesis.block_hash();
        let applied = mined_regtest_child_at(genesis_hash, 1)?;
        let fork_first = mined_regtest_child_at_time(genesis_hash, genesis_time + 2, 1)?;
        let fork_first_hash = fork_first.block_hash();
        let fork_second = mined_regtest_child_at_time(fork_first_hash, genesis_time + 3, 2)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied.clone()))?;
        apply_headers(&chain, &[&fork_first, &fork_second])?;
        let target = chain
            .block_tree
            .read()
            .lookup(Hash256::from(fork_second.block_hash()))
            .ok_or(TestError::Missing("fork tip header"))?;
        let mut bodies = HashMap::new();
        for block in [&applied, &fork_first, &fork_second] {
            let payload = BlockImage::from_local(block.clone());
            bodies.insert(Hash256::from(block.block_hash()), payload);
        }
        let tip_before = chain.applied_tip_snapshot().map(|tip| tip.hash);
        let mut observer = RefusingObserver::default();
        let result = switch_to_branch(
            &chain,
            target,
            |hash| bodies.get(&hash).cloned(),
            &mut observer,
            record_settlement,
        );
        assert!(matches!(result, Err(ReorgError::Unavailable(_))));
        assert_eq!(observer.settlements, [true]);
        assert_eq!(chain.applied_tip_snapshot().map(|tip| tip.hash), tip_before);
        assert!(!chain.is_closed_for_recovery());
        Ok(())
    }

    #[derive(Default)]
    struct MapBodyStore {
        bodies: Mutex<HashMap<(u32, Hash256), Vec<u8>>>,
        reads: std::sync::atomic::AtomicUsize,
        fail_read: Mutex<Option<Hash256>>,
    }

    impl BlockBodyStore for MapBodyStore {
        fn persist_block_body(
            &self,
            height: u32,
            hash: Hash256,
            body: &[u8],
        ) -> Result<(), bitcoin_rs_storage::StorageError> {
            self.bodies.lock().insert((height, hash), body.to_vec());
            Ok(())
        }

        fn load_block_body(
            &self,
            height: u32,
            hash: Hash256,
        ) -> Result<Option<Vec<u8>>, bitcoin_rs_storage::StorageError> {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if self.fail_read.lock().as_ref() == Some(&hash) {
                return Err(bitcoin_rs_storage::StorageError::InvalidOperation(
                    "injected reorg body read failure",
                ));
            }
            Ok(self.bodies.lock().get(&(height, hash)).cloned())
        }

        fn sync(&self) -> Result<(), bitcoin_rs_storage::StorageError> {
            Ok(())
        }
    }

    // SYNC-03, SYNC-07
    #[test]
    fn receiving_one_fork_body_per_retry_does_not_reread_the_pinned_prefix() -> TestResult {
        use std::sync::atomic::Ordering;
        let mut chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        chain.chain_tip = chain.block_tree.write().tip_handle();
        let store = Arc::new(MapBodyStore::default());
        chain.block_body_store = Some(store.clone());
        let genesis = Network::Regtest.genesis_block();
        let time = genesis.header.time;
        let genesis_hash = genesis.block_hash();
        let applied = mined_regtest_child_at_time(genesis_hash, time + 1, 1)?;
        let applied_hash = applied.block_hash().0;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied))?;
        let mut fork = Vec::new();
        let mut prev = genesis_hash;
        for height in 1..=12 {
            let block = mined_regtest_child_at_time(prev, time + 20 + height, height)?;
            prev = block.block_hash();
            fork.push(block);
        }
        apply_headers(&chain, &fork.iter().collect::<Vec<_>>())?;
        let target = chain
            .block_tree
            .read()
            .lookup(prev.0)
            .ok_or(TestError::Missing("fork tip"))?;
        let mut observer = NoopObserver;
        for pair in fork.windows(2) {
            let body = BlockImage::from_local(pair[0].clone());
            let next = pair[1].block_hash().0;
            store.reads.store(0, Ordering::Relaxed);
            let result = switch_to_branch(
                &chain,
                target,
                |hash| (hash == body.block_hash().0).then(|| body.clone()),
                &mut observer,
                |_, outcome| outcome,
            );
            assert!(matches!(result, Err(ReorgError::MissingBody { hash, .. }) if hash == next));
            assert_eq!(
                chain.applied_tip_snapshot().map(|tip| tip.hash),
                Some(applied_hash)
            );
            assert!(
                store.reads.load(Ordering::Relaxed) <= 1,
                "only the still-missing body needs a store read"
            );
        }
        let last = fork.pop().ok_or(TestError::Missing("final fork body"))?;
        let body = BlockImage::from_local(last);
        switch_to_branch(
            &chain,
            target,
            |hash| (hash == prev.0).then(|| body.clone()),
            &mut observer,
            |_, outcome| outcome,
        )?;
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(prev.0)
        );
        Ok(())
    }

    #[test]
    fn side_branch_preflight_reuses_pinned_prefix_when_best_header_tip_differs() -> TestResult {
        use std::sync::atomic::Ordering;
        let mut chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        chain.chain_tip = chain.block_tree.write().tip_handle();
        let store = Arc::new(MapBodyStore::default());
        chain.block_body_store = Some(store.clone());
        let genesis = Network::Regtest.genesis_block();
        let time = genesis.header.time;
        let genesis_hash = genesis.block_hash();
        let applied = mined_regtest_child_at_time(genesis_hash, time + 1, 1)?;
        let applied_hash = applied.block_hash().0;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied))?;

        let mut heaviest = Vec::new();
        let mut heaviest_prev = genesis_hash;
        for height in 1..=14 {
            let block = mined_regtest_child_at_time(heaviest_prev, time + 100 + height, height)?;
            heaviest_prev = block.block_hash();
            heaviest.push(block);
        }
        apply_headers(&chain, &heaviest.iter().collect::<Vec<_>>())?;

        let mut fork = Vec::new();
        let mut prev = genesis_hash;
        for height in 1..=12 {
            let block = mined_regtest_child_at_time(prev, time + 20 + height, height)?;
            prev = block.block_hash();
            fork.push(block);
        }
        apply_headers(&chain, &fork.iter().collect::<Vec<_>>())?;
        let target = chain
            .block_tree
            .read()
            .lookup(prev.0)
            .ok_or(TestError::Missing("side fork tip"))?;
        assert_ne!(
            chain.chain_tip.load().as_ref().map(|tip| tip.tip_id),
            Some(target)
        );
        let mut observer = NoopObserver;
        for pair in fork.windows(2) {
            let body = BlockImage::from_local(pair[0].clone());
            let next = pair[1].block_hash().0;
            store.reads.store(0, Ordering::Relaxed);
            let result = switch_to_branch(
                &chain,
                target,
                |hash| (hash == body.block_hash().0).then(|| body.clone()),
                &mut observer,
                |_, outcome| outcome,
            );
            assert!(matches!(result, Err(ReorgError::MissingBody { hash, .. }) if hash == next));
            assert_eq!(
                chain.applied_tip_snapshot().map(|tip| tip.hash),
                Some(applied_hash)
            );
            assert!(
                store.reads.load(Ordering::Relaxed) <= 1,
                "only the still-missing side-branch body needs a store read"
            );
        }
        let last = fork.pop().ok_or(TestError::Missing("final fork body"))?;
        let body = BlockImage::from_local(last);
        switch_to_branch(
            &chain,
            target,
            |hash| (hash == prev.0).then(|| body.clone()),
            &mut observer,
            |_, outcome| outcome,
        )?;
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(prev.0)
        );
        Ok(())
    }

    #[test]
    fn invalidating_a_side_tip_activates_its_heavier_available_parent() -> TestResult {
        let mut chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let store = Arc::new(MapBodyStore::default());
        chain.block_body_store = Some(store.clone());
        let genesis = Network::Regtest.genesis_block();
        let hash = genesis.block_hash();
        let time = genesis.header.time;
        let applied = mined_regtest_child_at_time(hash, time + 1, 1)?;
        let b1 = mined_regtest_child_at_time(hash, time + 20, 1)?;
        let b2 = mined_regtest_child_at_time(b1.block_hash(), time + 21, 2)?;
        let b3 = mined_regtest_child_at_time(b2.block_hash(), time + 22, 3)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied))?;
        apply_headers(&chain, &[&b1, &b2, &b3])?;
        for (height, block) in [(1, &b1), (2, &b2)] {
            let image = BlockImage::from_local(block.clone());
            store.persist_block_body(height, block.block_hash().0, image.bytes())?;
        }
        invalidate_block(
            &chain,
            &mut NoopObserver,
            b3.block_hash().0,
            |_, outcome| outcome,
        )?;
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(b2.block_hash().0)
        );
        Ok(())
    }

    #[test]
    fn failed_alternative_keeps_the_explicit_invalidation_cleanup_on_the_error() -> TestResult {
        let mut chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let store = Arc::new(MapBodyStore::default());
        chain.block_body_store = Some(store.clone());
        let genesis = Network::Regtest.genesis_block();
        let genesis_time = genesis.header.time;
        let genesis_hash = genesis.block_hash();
        let applied = mined_regtest_child_at(genesis_hash, 1)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied.clone()))?;
        let applied_hash = Hash256::from(applied.block_hash());
        let mut bad_first = mined_regtest_child_at_time(genesis_hash, genesis_time + 2, 1)?;
        bad_first.txs[0].outputs[0].value = Amount::from_sat(u64::MAX);
        bad_first.header.merkle_root =
            merkle_root(&bad_first.txs).ok_or(TestError::Missing("bad first merkle root"))?;
        mine_block_to_declared_target(&mut bad_first)?;
        let bad_first_hash = Hash256::from(bad_first.block_hash());
        let bad_second = mined_regtest_child_at_time(bad_first.block_hash(), genesis_time + 3, 2)?;
        let bad_second_hash = Hash256::from(bad_second.block_hash());
        apply_headers(&chain, &[&bad_first, &bad_second])?;
        for (height, block) in [(1u32, &bad_first), (2u32, &bad_second)] {
            let image = BlockImage::from_local(block.clone());
            store.persist_block_body(height, Hash256::from(block.block_hash()), image.bytes())?;
        }
        let mut observer = NoopObserver;
        let result = invalidate_block(&chain, &mut observer, applied_hash, |_, outcome| outcome);
        let error = match result {
            Err(error) => error,
            Ok(outcome) => panic!("the permanent-invalid alternative must fail, got {outcome:?}"),
        };
        let invalidated = match &error {
            ReorgError::ConnectFailed { invalidated, .. } => invalidated.clone(),
            other => panic!("expected ConnectFailed, got {other:?}"),
        };
        assert!(
            invalidated.contains(&applied_hash),
            "explicit invalidation lost: {invalidated:?} in {error:?}"
        );
        assert!(invalidated.contains(&bad_first_hash));
        assert!(invalidated.contains(&bad_second_hash));
        Ok(())
    }

    #[test]
    fn retrying_reconsideration_activates_after_a_transient_body_read_failure() -> TestResult {
        let mut chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let store = Arc::new(MapBodyStore::default());
        chain.block_body_store = Some(store.clone());
        let genesis = Network::Regtest.genesis_block();
        let time = genesis.header.time;
        let hash = genesis.block_hash();
        let applied = mined_regtest_child_at_time(hash, time + 1, 1)?;
        let applied_hash = applied.block_hash().0;
        let b1 = mined_regtest_child_at_time(hash, time + 20, 1)?;
        let b1_hash = b1.block_hash().0;
        let b2 = mined_regtest_child_at_time(b1.block_hash(), time + 21, 2)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied))?;
        apply_headers(&chain, &[&b1, &b2])?;
        invalidate_block(&chain, &mut NoopObserver, b1_hash, |_, outcome| outcome)?;
        let b1 = BlockImage::from_local(b1);
        let b2 = BlockImage::from_local(b2);
        store.persist_block_body(1, b1_hash, b1.bytes())?;
        store.persist_block_body(2, b2.block_hash().0, b2.bytes())?;
        *store.fail_read.lock() = Some(b1_hash);
        let first =
            super::reconsider_block(&chain, &mut NoopObserver, b1_hash, |_, outcome| outcome);
        assert!(matches!(
            &first,
            Err(ReorgError::InvalidatedCleanup {
                source,
                invalidated,
                demoted_tip,
            }) if invalidated.is_empty()
                && *demoted_tip == Some(applied_hash)
                && matches!(source.as_ref(), ReorgError::BodyStore { hash, .. } if *hash == b1_hash)
        ));
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(applied_hash)
        );
        *store.fail_read.lock() = None;
        let second =
            super::reconsider_block(&chain, &mut NoopObserver, b1_hash, |_, outcome| outcome)?;
        assert_eq!(second.demoted_tip, None);
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(b2.block_hash().0)
        );
        Ok(())
    }

    #[test]
    fn cleanup_survives_settlement_wrappers() {
        let first = Hash256::from_le_bytes(&[1u8; 32]);
        let second = Hash256::from_le_bytes(&[2u8; 32]);
        let failed = ReorgError::ConnectFailed {
            disconnected: 1,
            connected: 0,
            hash: first,
            stopped_at: 0,
            source: Box::new(ApplyError::Shutdown),
            disposition: crate::WindowApplyDisposition::Permanent,
            invalidated: Box::new([first, second]),
            demoted_tip: Some(second),
        };
        let wrapped = ReorgError::TransitionSettlement {
            source: Box::new(ApplyError::Shutdown),
            original: Some(Box::new(failed)),
        };
        let wrapped = ReorgError::CheckpointSettlement {
            source: crate::checkpoint::CheckpointError::ClosedForRecovery,
            original: Some(Box::new(wrapped)),
        };
        let (invalidated, demoted_tip) = wrapped.invalidated_cleanup();
        assert_eq!(invalidated, vec![first, second]);
        assert_eq!(demoted_tip, Some(second));
        assert!(!wrapped.requires_recovery());
    }

    #[test]
    fn reconsidering_a_child_preserves_the_invalidity_of_its_sibling_branch() -> TestResult {
        let mut chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let store = Arc::new(MapBodyStore::default());
        chain.block_body_store = Some(store.clone());
        let genesis = Network::Regtest.genesis_block();
        let time = genesis.header.time;
        let parent = mined_regtest_child_at_time(genesis.block_hash(), time + 1, 1)?;
        let left = mined_regtest_child_at_time(parent.block_hash(), time + 2, 2)?;
        let right = mined_regtest_child_at_time(parent.block_hash(), time + 20, 2)?;
        let right_child = mined_regtest_child_at_time(right.block_hash(), time + 21, 3)?;
        for block in [&genesis, &parent, &left] {
            chain.apply_block(&BlockImage::from_local(block.clone()))?;
        }
        apply_headers(&chain, &[&right, &right_child])?;
        for (height, block) in [(2, &right), (3, &right_child)] {
            let image = BlockImage::from_local(block.clone());
            store.persist_block_body(height, block.block_hash().0, image.bytes())?;
        }
        invalidate_block(
            &chain,
            &mut NoopObserver,
            parent.block_hash().0,
            |_, outcome| outcome,
        )?;
        super::reconsider_block(
            &chain,
            &mut NoopObserver,
            left.block_hash().0,
            |_, outcome| outcome,
        )?;
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(left.block_hash().0)
        );
        let tree = chain.block_tree.read();
        for hash in [right.block_hash().0, right_child.block_hash().0] {
            assert_eq!(
                tree.node_by_hash(hash).map(|node| node.status),
                Some(crate::chain::NodeStatus::Invalid)
            );
        }
        Ok(())
    }

    struct CountingObserver {
        disconnected: usize,
        connected: usize,
    }

    impl ReorgObserver for CountingObserver {
        fn disconnected(&mut self, _: &DisconnectOutcome) {
            self.disconnected += 1;
        }

        fn connected(&mut self, _: &BlockImage, _: &ConnectOutcome) {
            self.connected += 1;
        }

        fn reconsider_disconnected(&mut self, _: &BlockImage) {}
    }

    #[test]
    fn missing_late_connect_body_refuses_before_any_disconnect() -> TestResult {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let genesis = Network::Regtest.genesis_block();
        let genesis_time = genesis.header.time;
        let genesis_hash = genesis.block_hash();
        let applied = mined_regtest_child_at(genesis_hash, 1)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied.clone()))?;
        let applied_hash = Hash256::from(applied.block_hash());
        let mut fork = Vec::new();
        let mut prev = genesis_hash;
        for height in 1..=10u32 {
            let block = mined_regtest_child_at_time(prev, genesis_time + 1 + height, height)?;
            prev = block.block_hash();
            fork.push(block);
        }
        let refs = fork.iter().collect::<Vec<_>>();
        apply_headers(&chain, &refs)?;
        let missing_hash = Hash256::from(fork[8].block_hash());
        let target_hash = Hash256::from(
            fork.last()
                .ok_or(TestError::Missing("fork tip"))?
                .block_hash(),
        );
        let target = chain
            .block_tree
            .read()
            .lookup(target_hash)
            .ok_or(TestError::Missing("fork tip node"))?;
        let mut bodies = HashMap::new();
        bodies.insert(applied_hash, BlockImage::from_local(applied.clone()));
        for (index, block) in fork.iter().enumerate() {
            if index != 8 {
                bodies.insert(
                    Hash256::from(block.block_hash()),
                    BlockImage::from_local(block.clone()),
                );
            }
        }
        let tip_before = chain.applied_tip_snapshot().map(|tip| tip.hash);
        let mut observer = CountingObserver {
            disconnected: 0,
            connected: 0,
        };
        let result = switch_to_branch(
            &chain,
            target,
            |hash| bodies.get(&hash).cloned(),
            &mut observer,
            |_, outcome| outcome,
        );
        assert!(
            matches!(result, Err(ReorgError::MissingBody { hash, .. }) if hash == missing_hash),
            "a body missing past the first window must refuse before mutation"
        );
        assert_eq!(observer.disconnected, 0);
        assert_eq!(observer.connected, 0);
        assert_eq!(chain.applied_tip_snapshot().map(|tip| tip.hash), tip_before);
        assert!(!chain.is_closed_for_recovery());
        Ok(())
    }

    #[test]
    fn evicted_late_connect_body_survives_on_the_pinned_store() -> TestResult {
        use std::cell::Cell;
        let mut chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let store = Arc::new(MapBodyStore::default());
        chain.block_body_store = Some(store.clone());
        let genesis = Network::Regtest.genesis_block();
        let genesis_time = genesis.header.time;
        let genesis_hash = genesis.block_hash();
        let applied = mined_regtest_child_at(genesis_hash, 1)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied.clone()))?;
        let applied_hash = Hash256::from(applied.block_hash());
        let mut fork = Vec::new();
        let mut prev = genesis_hash;
        for height in 1..=10u32 {
            let block = mined_regtest_child_at_time(prev, genesis_time + 1 + height, height)?;
            prev = block.block_hash();
            fork.push(block);
        }
        let refs = fork.iter().collect::<Vec<_>>();
        apply_headers(&chain, &refs)?;
        let pinned_hash = Hash256::from(fork[8].block_hash());
        let target_hash = Hash256::from(
            fork.last()
                .ok_or(TestError::Missing("fork tip"))?
                .block_hash(),
        );
        let target = chain
            .block_tree
            .read()
            .lookup(target_hash)
            .ok_or(TestError::Missing("fork tip node"))?;
        let mut bodies = HashMap::new();
        bodies.insert(applied_hash, BlockImage::from_local(applied.clone()));
        for block in &fork {
            bodies.insert(
                Hash256::from(block.block_hash()),
                BlockImage::from_local(block.clone()),
            );
        }
        let evicted = Cell::new(false);
        struct EvictingObserver<'a> {
            disconnected: usize,
            evicted: &'a Cell<bool>,
        }
        impl ReorgObserver for EvictingObserver<'_> {
            fn disconnected(&mut self, _: &DisconnectOutcome) {
                self.disconnected += 1;
                self.evicted.set(true);
            }

            fn connected(&mut self, _: &BlockImage, _: &ConnectOutcome) {}

            fn reconsider_disconnected(&mut self, _: &BlockImage) {}
        }
        let mut observer = EvictingObserver {
            disconnected: 0,
            evicted: &evicted,
        };
        let result = switch_to_branch(
            &chain,
            target,
            |hash| {
                if hash == pinned_hash && evicted.get() {
                    None
                } else {
                    bodies.get(&hash).cloned()
                }
            },
            &mut observer,
            |_, outcome| outcome,
        );
        assert!(
            result.is_ok(),
            "pinned bodies survive stager eviction: {result:?}"
        );
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(target_hash)
        );
        assert!(store.load_block_body(9, pinned_hash)?.is_some());
        Ok(())
    }
    #[test]
    fn settlement_failure_after_invalidation_keeps_cleanup_on_the_error() -> TestResult {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let genesis = Network::Regtest.genesis_block();
        let genesis_hash = genesis.block_hash();
        let genesis_time = genesis.header.time;
        let applied = mined_regtest_child_at_time(genesis_hash, genesis_time + 100, 1)?;
        chain.apply_block(&BlockImage::from_local(genesis.clone()))?;
        chain.apply_block(&BlockImage::from_local(applied.clone()))?;
        let mut fork = Vec::new();
        let mut prev = genesis_hash;
        for height in 1..=2u32 {
            let block = mined_regtest_child_at_time(prev, genesis_time + 1 + height, height)?;
            prev = block.block_hash();
            fork.push(block);
        }
        let refs = fork.iter().collect::<Vec<_>>();
        apply_headers(&chain, &refs)?;
        let expected: Vec<Hash256> = fork
            .iter()
            .map(|block| Hash256::from(block.block_hash()))
            .collect();
        let mut observer = NoopObserver;
        let result = invalidate_block(
            &chain,
            &mut observer,
            Hash256::from(fork[0].block_hash()),
            |_, _| {
                Err(ReorgError::TransitionSettlement {
                    source: Box::new(ApplyError::Shutdown),
                    original: None,
                })
            },
        );
        let error = match result {
            Err(error) => error,
            Ok(outcome) => panic!("settlement failure must surface, got {outcome:?}"),
        };
        let (cleanup, demoted) = error.invalidated_cleanup();
        for hash in &expected {
            assert!(
                cleanup.contains(hash),
                "settlement failure must keep invalidated {hash}: {error:?}"
            );
        }
        assert_eq!(demoted, None);
        Ok(())
    }
    #[test]
    fn storeless_late_connect_body_survives_stager_eviction() -> TestResult {
        use std::cell::Cell;
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let genesis = Network::Regtest.genesis_block();
        let genesis_time = genesis.header.time;
        let genesis_hash = genesis.block_hash();
        let applied = mined_regtest_child_at_time(genesis_hash, genesis_time + 100, 1)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied.clone()))?;
        let applied_hash = Hash256::from(applied.block_hash());
        let mut fork = Vec::new();
        let mut prev = genesis_hash;
        for height in 1..=10u32 {
            let block = mined_regtest_child_at_time(prev, genesis_time + 1 + height, height)?;
            prev = block.block_hash();
            fork.push(block);
        }
        let refs = fork.iter().collect::<Vec<_>>();
        apply_headers(&chain, &refs)?;
        let evicted_hash = Hash256::from(fork[8].block_hash());
        let target_hash = Hash256::from(
            fork.last()
                .ok_or(TestError::Missing("fork tip"))?
                .block_hash(),
        );
        let target = chain
            .block_tree
            .read()
            .lookup(target_hash)
            .ok_or(TestError::Missing("fork tip node"))?;
        let mut bodies = HashMap::new();
        bodies.insert(applied_hash, BlockImage::from_local(applied.clone()));
        for block in &fork {
            bodies.insert(
                Hash256::from(block.block_hash()),
                BlockImage::from_local(block.clone()),
            );
        }
        let evicted = Cell::new(false);
        struct EvictingStorelessObserver<'a> {
            disconnected: usize,
            connected_count: usize,
            evicted: &'a Cell<bool>,
        }
        impl ReorgObserver for EvictingStorelessObserver<'_> {
            fn disconnected(&mut self, _: &DisconnectOutcome) {
                self.disconnected += 1;
                self.evicted.set(true);
            }
            fn connected(&mut self, _: &BlockImage, _: &ConnectOutcome) {
                self.connected_count += 1;
            }
            fn reconsider_disconnected(&mut self, _: &BlockImage) {}
        }
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(applied_hash),
            "probe: the applied tip must be the fork base before the switch"
        );
        let mut observer = EvictingStorelessObserver {
            disconnected: 0,
            connected_count: 0,
            evicted: &evicted,
        };
        let result = switch_to_branch(
            &chain,
            target,
            |hash| {
                if hash == evicted_hash && evicted.get() {
                    None
                } else {
                    bodies.get(&hash).cloned()
                }
            },
            &mut observer,
            |_, outcome| outcome,
        );
        assert_eq!(
            observer.disconnected, 1,
            "eviction needs exactly one disconnect before the connect stream"
        );
        assert_eq!(
            observer.connected_count, 10,
            "all ten fork blocks must connect"
        );
        assert!(
            result.is_ok(),
            "storeless retained bodies survive stager eviction: {result:?}"
        );
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(target_hash)
        );
        Ok(())
    }
    #[test]
    fn storeless_missing_body_retry_reuses_preflight_prefix() -> TestResult {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let genesis = Network::Regtest.genesis_block();
        let genesis_time = genesis.header.time;
        let genesis_hash = genesis.block_hash();
        let applied = mined_regtest_child_at_time(genesis_hash, genesis_time + 100, 1)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied.clone()))?;
        let mut fork = Vec::new();
        let mut prev = genesis_hash;
        for height in 1..=8u32 {
            let block = mined_regtest_child_at_time(prev, genesis_time + 1 + height, height)?;
            prev = block.block_hash();
            fork.push(block);
        }
        let refs = fork.iter().collect::<Vec<_>>();
        apply_headers(&chain, &refs)?;
        let target_hash = Hash256::from(
            fork.last()
                .ok_or(TestError::Missing("fork tip"))?
                .block_hash(),
        );
        let target = chain
            .block_tree
            .read()
            .lookup(target_hash)
            .ok_or(TestError::Missing("fork tip node"))?;
        let mut bodies = HashMap::new();
        bodies.insert(
            Hash256::from(applied.block_hash()),
            BlockImage::from_local(applied.clone()),
        );
        for block in &fork {
            bodies.insert(
                Hash256::from(block.block_hash()),
                BlockImage::from_local(block.clone()),
            );
        }
        let missing = Hash256::from(fork[5].block_hash());
        let first = Hash256::from(fork[0].block_hash());
        let mut observer = NoopObserver;
        let first_result = switch_to_branch(
            &chain,
            target,
            |hash| {
                if hash == missing {
                    None
                } else {
                    bodies.get(&hash).cloned()
                }
            },
            &mut observer,
            |_, outcome| outcome,
        );
        assert!(
            matches!(first_result, Err(ReorgError::MissingBody { hash, .. }) if hash == missing),
            "the first pass must stop at the missing later body: {first_result:?}"
        );
        let retry_result = switch_to_branch(
            &chain,
            target,
            |hash| {
                if hash == first {
                    None
                } else {
                    bodies.get(&hash).cloned()
                }
            },
            &mut observer,
            |_, outcome| outcome,
        );
        assert!(
            retry_result.is_ok(),
            "the retry must reuse the preflight prefix even when its first body left the staged cache: {retry_result:?}"
        );
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(target_hash)
        );
        Ok(())
    }

    #[test]
    fn storeless_branch_beyond_the_retain_window_refuses_before_mutation() -> TestResult {
        let chain = handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let genesis = Network::Regtest.genesis_block();
        let genesis_time = genesis.header.time;
        let genesis_hash = genesis.block_hash();
        let applied = mined_regtest_child_at_time(genesis_hash, genesis_time + 100, 1)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied.clone()))?;
        let applied_hash = Hash256::from(applied.block_hash());
        let mut fork = Vec::new();
        let mut prev = genesis_hash;
        for height in 1..=20u32 {
            let block = mined_regtest_child_at_time(prev, genesis_time + 1 + height, height)?;
            prev = block.block_hash();
            fork.push(block);
        }
        let refs = fork.iter().collect::<Vec<_>>();
        apply_headers(&chain, &refs)?;
        let target_hash = Hash256::from(
            fork.last()
                .ok_or(TestError::Missing("fork tip"))?
                .block_hash(),
        );
        let target = chain
            .block_tree
            .read()
            .lookup(target_hash)
            .ok_or(TestError::Missing("fork tip node"))?;
        let mut bodies = HashMap::new();
        bodies.insert(applied_hash, BlockImage::from_local(applied.clone()));
        for block in &fork {
            bodies.insert(
                Hash256::from(block.block_hash()),
                BlockImage::from_local(block.clone()),
            );
        }
        let mut observer = CountingObserver {
            disconnected: 0,
            connected: 0,
        };
        let result = switch_to_branch(
            &chain,
            target,
            |hash| bodies.get(&hash).cloned(),
            &mut observer,
            |_, outcome| outcome,
        );
        assert!(
            matches!(result, Err(ReorgError::MissingBody { .. })),
            "a storeless branch beyond the retain window must refuse: {result:?}"
        );
        assert_eq!(observer.disconnected, 0);
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(applied_hash)
        );
        Ok(())
    }
    // SYNC-04
    #[test]
    fn unusable_body_store_persist_during_reorg_preflight_closes_for_recovery() -> TestResult {
        use crate::test_fixtures::handles_with_store;
        use bitcoin_rs_storage::block_body::IndexedBlockBodyStore;
        use bitcoin_rs_storage::{FlatFileBlockStore, KvStore, PersistFault, RocksDbStore};

        let dir = tempfile::tempdir()?;
        let index = Arc::new(RocksDbStore::open(dir.path().join("index"))?);
        let files = Arc::new(FlatFileBlockStore::open(dir.path())?);
        let mut chain = handles_with_store(
            Network::Regtest,
            Arc::new(UtxoSet::new()),
            Arc::clone(&index),
        );
        chain.block_body_store = Some(Arc::new(IndexedBlockBodyStore::new(
            Arc::clone(&index),
            Arc::clone(&files),
        )));
        let genesis = Network::Regtest.genesis_block();
        let genesis_time = genesis.header.time;
        let genesis_hash = genesis.block_hash();
        let applied = mined_regtest_child_at_time(genesis_hash, genesis_time + 100, 1)?;
        chain.apply_block(&BlockImage::from_local(genesis))?;
        chain.apply_block(&BlockImage::from_local(applied.clone()))?;
        let applied_hash = Hash256::from(applied.block_hash());
        let mut fork = Vec::new();
        let mut prev = genesis_hash;
        for height in 1..=2u32 {
            let block = mined_regtest_child_at_time(prev, genesis_time + 1 + height, height)?;
            prev = block.block_hash();
            fork.push(block);
        }
        let refs = fork.iter().collect::<Vec<_>>();
        apply_headers(&chain, &refs)?;
        let target_hash = Hash256::from(
            fork.last()
                .ok_or(TestError::Missing("fork tip"))?
                .block_hash(),
        );
        let target = chain
            .block_tree
            .read()
            .lookup(target_hash)
            .ok_or(TestError::Missing("fork tip node"))?;
        let mut bodies = HashMap::new();
        bodies.insert(applied_hash, BlockImage::from_local(applied.clone()));
        for block in &fork {
            bodies.insert(
                Hash256::from(block.block_hash()),
                BlockImage::from_local(block.clone()),
            );
        }
        let shutdown = chain.shutdown_reader();
        index.arm_persist_fault(PersistFault::FailApply);
        let mut observer = CountingObserver {
            disconnected: 0,
            connected: 0,
        };
        let result = switch_to_branch(
            &chain,
            target,
            |hash| bodies.get(&hash).cloned(),
            &mut observer,
            |_, outcome| outcome,
        );
        let error = match result {
            Err(error) => error,
            Ok(()) => panic!("an unusable block body store must refuse the branch switch"),
        };
        assert!(
            matches!(
                error,
                ReorgError::BodyPersist {
                    source: StorageError::Io(_),
                    ..
                }
            ),
            "an injected index write failure during preflight must surface as BodyPersist(Io): {error:?}"
        );
        assert!(
            error.requires_recovery(),
            "an unusable storage body persist failure must require recovery: {error:?}"
        );
        assert!(
            chain.is_closed_for_recovery(),
            "an unusable storage body persist failure must close chainstate admission"
        );
        assert!(
            shutdown.is_triggered(),
            "an unusable storage body persist failure must trip the shutdown latch"
        );
        assert_eq!(observer.disconnected, 0);
        assert_eq!(observer.connected, 0);
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(applied_hash)
        );
        let mut retried = CountingObserver {
            disconnected: 0,
            connected: 0,
        };
        let retried_result = switch_to_branch(
            &chain,
            target,
            |hash| bodies.get(&hash).cloned(),
            &mut retried,
            |_, outcome| outcome,
        );
        assert!(
            matches!(
                retried_result,
                Err(ReorgError::Unavailable(ref source))
                    if matches!(**source, ApplyError::Shutdown)
            ),
            "a closed chainstate must refuse later branch switches without retrying storage: {retried_result:?}"
        );
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(applied_hash)
        );
        Ok(())
    }
}
