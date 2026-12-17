use bitcoin_rs_consensus::bip9::versionbits_block_version;
use bitcoin_rs_consensus::bip30::BIP34_IMPLIES_BIP30_LIMIT;
use bitcoin_rs_consensus::primitives::Network;
use bitcoin_rs_consensus::{
    CSV_DEPLOYMENT_ID, DeploymentContext, DeploymentParams, DeploymentState, SEGWIT_DEPLOYMENT_ID,
    SoftforkState, compute_state, deployment_params,
};

use crate::chain::{BlockTree, NodeId};

struct DeploymentView<'a> {
    tree: &'a BlockTree,
    tip_id: NodeId,
    ancestry: Option<Vec<NodeId>>,
}

impl<'a> DeploymentView<'a> {
    #[must_use]
    const fn new(tree: &'a BlockTree, tip_id: NodeId) -> Self {
        Self {
            tree,
            tip_id,
            ancestry: None,
        }
    }

    fn for_query(
        tree: &'a BlockTree,
        tip_id: NodeId,
        budget: usize,
    ) -> Result<Self, DeploymentQueryError> {
        let node = tree.node(tip_id)?;
        if tree
            .active_node_at_height(node.height)
            .is_some_and(|active| active.hash == node.hash)
        {
            return Ok(Self::new(tree, tip_id));
        }
        let count = usize::try_from(node.height)
            .ok()
            .and_then(|height| height.checked_add(1))
            .filter(|count| *count <= budget)
            .ok_or(DeploymentQueryError::Budget { limit: budget })?;
        let mut ancestry = Vec::with_capacity(count);
        let mut cursor = Some(tip_id);
        for expected in (0..=node.height).rev() {
            let id = cursor.ok_or(DeploymentQueryError::IncompleteAncestry)?;
            let node = tree.node(id)?;
            if node.height != expected {
                return Err(DeploymentQueryError::IncompleteAncestry);
            }
            ancestry.push(id);
            cursor = node.parent;
        }
        Ok(Self {
            tree,
            tip_id,
            ancestry: Some(ancestry),
        })
    }

    fn node_at_height(&self, height: u32) -> Option<NodeId> {
        match &self.ancestry {
            Some(ancestry) => ancestry
                .len()
                .checked_sub(usize::try_from(height).ok()?.checked_add(1)?)
                .and_then(|index| ancestry.get(index))
                .copied(),
            None => self.tree.node_at_height_from(self.tip_id, height),
        }
    }
}

impl DeploymentContext for DeploymentView<'_> {
    fn block_version(&self, height: u32) -> Option<i32> {
        let node_id = self.node_at_height(height)?;
        let node = self.tree.node(node_id).ok()?;
        Some(node.header.version)
    }

    fn median_time_past(&self, height: u32) -> Option<u32> {
        let node_id = self.node_at_height(height)?;
        self.tree.median_time_past_at(node_id)
    }
}

#[must_use]
pub fn softfork_state(
    tree: &BlockTree,
    network: Network,
    previous_tip_id: Option<NodeId>,
    height: u32,
) -> SoftforkState {
    SoftforkState {
        csv_active: deployment_active(tree, network, previous_tip_id, height, CSV_DEPLOYMENT_ID)
            .unwrap_or_else(|| network.is_csv_active(height)),
        segwit_active: deployment_active(
            tree,
            network,
            previous_tip_id,
            height,
            SEGWIT_DEPLOYMENT_ID,
        )
        .unwrap_or_else(|| network.is_segwit_active(height)),
    }
}

#[derive(Debug)]
pub struct SignallingDeployment {
    pub name: &'static str,
    pub bit: u8,
}

const NAMED_DEPLOYMENTS: [(&str, u32); 2] =
    [("csv", CSV_DEPLOYMENT_ID), ("segwit", SEGWIT_DEPLOYMENT_ID)];

#[must_use]
pub fn signalling_deployments(
    tree: &BlockTree,
    network: Network,
    previous_tip_id: NodeId,
    height: u32,
) -> Vec<SignallingDeployment> {
    deployment_states(tree, network, previous_tip_id, height)
        .filter_map(|(name, params, state)| match state {
            DeploymentState::Started | DeploymentState::LockedIn => Some(SignallingDeployment {
                name,
                bit: params.bit,
            }),
            DeploymentState::Defined | DeploymentState::Active | DeploymentState::Failed => None,
        })
        .collect()
}

#[must_use]
pub fn candidate_version(
    tree: &BlockTree,
    network: Network,
    previous_tip_id: NodeId,
    height: u32,
) -> i32 {
    versionbits_block_version(
        deployment_states(tree, network, previous_tip_id, height)
            .map(|(_, params, state)| (params.bit, state)),
    )
}

fn deployment_states(
    tree: &BlockTree,
    network: Network,
    previous_tip_id: NodeId,
    height: u32,
) -> impl Iterator<Item = (&'static str, DeploymentParams, DeploymentState)> + '_ {
    let ctx = DeploymentView::new(tree, previous_tip_id);
    NAMED_DEPLOYMENTS
        .into_iter()
        .filter_map(move |(name, deployment_id)| {
            let params = deployment_params(network, deployment_id)?;
            let state = cached_deployment_state(tree, &ctx, height, deployment_id, params);
            Some((name, params, state))
        })
}

#[derive(Debug)]
pub struct DeploymentStatus {
    pub name: &'static str,
    pub height: Option<u32>,
    pub active: bool,
    pub active_at_block: bool,
    pub bip9: Option<VersionBitsStatus>,
}

#[derive(Debug)]
pub struct VersionBitsStatus {
    pub params: DeploymentParams,
    pub state: DeploymentState,
    pub next: DeploymentState,
    pub since: u32,
    pub signalling: Option<Vec<bool>>,
}

const MAX_DEPLOYMENT_QUERY_ANCESTORS: usize = 2_000_000;

#[derive(Debug, thiserror::Error)]
pub enum DeploymentQueryError {
    #[error(transparent)]
    Chain(#[from] crate::chain::ChainError),
    #[error("deployment query exceeds the {limit}-header ancestry budget")]
    Budget { limit: usize },
    #[error("deployment query has incomplete header ancestry")]
    IncompleteAncestry,
}

pub fn deployment_statuses(
    tree: &BlockTree,
    network: Network,
    block: Option<NodeId>,
) -> Result<Vec<DeploymentStatus>, DeploymentQueryError> {
    let height = block
        .map(|id| tree.node(id).map(|node| node.height))
        .transpose()?
        .unwrap_or(0);
    let next_height = height.saturating_add(1);
    let view = block
        .filter(|_| {
            NAMED_DEPLOYMENTS
                .iter()
                .any(|(_, id)| deployment_params(network, *id).is_some())
        })
        .map(|block| DeploymentView::for_query(tree, block, MAX_DEPLOYMENT_QUERY_ANCESTORS))
        .transpose()?;
    let mut statuses = Vec::with_capacity(6);
    for (name, activation, id) in [
        ("bip34", network.bip34_activation_height(), None),
        ("bip66", network.bip66_activation_height(), None),
        ("bip65", network.bip65_activation_height(), None),
        (
            "csv",
            network.csv_activation_height(),
            Some(CSV_DEPLOYMENT_ID),
        ),
        (
            "segwit",
            network.segwit_activation_height(),
            Some(SEGWIT_DEPLOYMENT_ID),
        ),
        ("taproot", network.taproot_activation_height(), None),
    ] {
        let versionbits =
            id.and_then(|id| deployment_params(network, id).map(|params| (id, params)));
        let Some((id, params)) = versionbits else {
            statuses.push(DeploymentStatus {
                name,
                height: Some(activation),
                active: next_height >= activation,
                active_at_block: height >= activation,
                bip9: None,
            });
            continue;
        };
        let Some(view) = &view else {
            statuses.push(DeploymentStatus {
                name,
                height: None,
                active: false,
                active_at_block: false,
                bip9: Some(VersionBitsStatus {
                    params,
                    state: DeploymentState::Defined,
                    next: DeploymentState::Defined,
                    since: 0,
                    signalling: None,
                }),
            });
            continue;
        };
        let state_at = |height| cached_deployment_state(tree, view, height, id, params);
        let state = state_at(height);
        let next = state_at(next_height);
        let mut low = 0;
        let mut high = height / params.period;
        while low < high {
            let mid = low + (high - low) / 2;
            if state_at(mid * params.period) == state {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        let since = low * params.period;
        let signalling = matches!(state, DeploymentState::Started | DeploymentState::LockedIn)
            .then(|| {
                ((height / params.period) * params.period..=height)
                    .map(|h| view.block_version(h).is_some_and(|v| params.signals(v)))
                    .collect()
            });
        statuses.push(DeploymentStatus {
            name,
            height: if state == DeploymentState::Active {
                Some(since)
            } else {
                (next == DeploymentState::Active).then_some(next_height)
            },
            active: next == DeploymentState::Active,
            active_at_block: state == DeploymentState::Active,
            bip9: Some(VersionBitsStatus {
                params,
                state,
                next,
                since,
                signalling,
            }),
        });
    }
    Ok(statuses)
}

#[must_use]
pub fn bip30_duplicate_scan_required(
    tree: &BlockTree,
    network: Network,
    height: u32,
    previous_tip: Option<NodeId>,
) -> bool {
    if height >= BIP34_IMPLIES_BIP30_LIMIT || !network.is_bip34_active(height) {
        return true;
    }

    let Some(expected_activation_hash) = network.bip34_activation_hash() else {
        return true;
    };
    let Some(previous_tip) = previous_tip else {
        return true;
    };

    let Some(activation_id) =
        tree.node_at_height_from(previous_tip, network.bip34_activation_height())
    else {
        return true;
    };
    let Ok(activation_node) = tree.node(activation_id) else {
        return true;
    };

    activation_node.hash != expected_activation_hash
}

fn deployment_active(
    tree: &BlockTree,
    network: Network,
    previous_tip_id: Option<NodeId>,
    height: u32,
    deployment_id: u32,
) -> Option<bool> {
    let params = deployment_params(network, deployment_id)?;
    let Some(previous_tip_id) = previous_tip_id else {
        return Some(false);
    };
    let ctx = DeploymentView::new(tree, previous_tip_id);
    Some(
        cached_deployment_state(tree, &ctx, height, deployment_id, params)
            == DeploymentState::Active,
    )
}

fn cached_deployment_state(
    tree: &BlockTree,
    ctx: &DeploymentView<'_>,
    height: u32,
    deployment_id: u32,
    params: DeploymentParams,
) -> DeploymentState {
    let period_start = (height / params.period).saturating_mul(params.period);
    if period_start == 0 {
        return compute_state(ctx, height, params);
    }

    let anchor_height = period_start.saturating_sub(1);
    let Some(anchor_node) = ctx.node_at_height(anchor_height) else {
        return compute_state(ctx, height, params);
    };
    if let Some(tag) = tree.cached_bip9_state(anchor_node, deployment_id)
        && let Some(state) = DeploymentState::from_cache_tag(tag)
    {
        return state;
    }

    let state = compute_state(ctx, height, params);
    tree.cache_bip9_state(anchor_node, deployment_id, state.cache_tag());
    state
}

#[cfg(test)]
mod tests {
    use crate::chain::node::NodeStatus;
    use bitcoin_rs_consensus::bip30::BIP34_IMPLIES_BIP30_LIMIT;
    use bitcoin_rs_consensus::primitives::{BlockHash, CompactTarget, Hash256, Header, Network};

    use super::softfork_state;
    use crate::chain::test_error::TestError;

    use crate::chain::BlockTree;

    fn synthetic_header(prev_blockhash: BlockHash, time: u32) -> Header {
        synthetic_header_with_version(prev_blockhash, time, 1)
    }

    fn synthetic_header_with_version(prev_blockhash: BlockHash, time: u32, version: i32) -> Header {
        Header {
            version,
            prev_blockhash,
            merkle_root: Hash256::default(),
            time,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        }
    }

    #[test]
    fn deployment_history_keeps_current_next_since_and_branch_signalling() -> Result<(), TestError>
    {
        use bitcoin_rs_consensus::DeploymentState::{Active, Defined, LockedIn, Started};
        let mut tree = BlockTree::new();
        let mut ids = Vec::new();
        let mut previous = BlockHash::default();
        for height in 0..=6048 {
            let mut header = synthetic_header_with_version(previous, 1_462_060_800, 0x2000_0001);
            header.nonce = height;
            let id = tree.insert_header(header, NodeStatus::HeaderValid)?;
            previous = tree.node(id)?.hash.into();
            ids.push(id);
        }
        for (height, state, next, since, active_height) in [
            (2015_usize, Defined, Started, 0, None),
            (2016, Started, Started, 2016, None),
            (4031, Started, LockedIn, 2016, None),
            (4032, LockedIn, LockedIn, 4032, None),
            (6047, LockedIn, Active, 4032, Some(6048)),
            (6048, Active, Active, 6048, Some(6048)),
        ] {
            let statuses = super::deployment_statuses(&tree, Network::Mainnet, Some(ids[height]))?;
            let csv = statuses
                .iter()
                .find(|status| status.name == "csv")
                .ok_or("CSV missing")?;
            let bip9 = csv.bip9.as_ref().ok_or("CSV BIP9 missing")?;
            assert_eq!((bip9.state, bip9.next, bip9.since), (state, next, since));
            assert_eq!(csv.height, active_height);
            assert_eq!(csv.active, next == Active);
            if let Some(signals) = &bip9.signalling {
                assert_eq!(signals.len(), height % 2016 + 1);
                assert!(signals.iter().all(|signal| *signal));
            }
        }
        previous = tree.node(ids[2015])?.hash.into();
        let mut fork = ids[2015];
        for height in 2016..=4031 {
            let mut header = synthetic_header_with_version(previous, 1_462_060_800, 0x2000_0000);
            header.nonce = height;
            fork = tree.insert_header(header, NodeStatus::HeaderValid)?;
            previous = tree.node(fork)?.hash.into();
        }
        let indexed = super::DeploymentView::for_query(&tree, fork, 4096)?;
        assert_eq!(indexed.ancestry.as_ref().map(Vec::len), Some(4032));
        assert!(matches!(
            super::DeploymentView::for_query(&tree, fork, 128),
            Err(super::DeploymentQueryError::Budget { limit: 128 })
        ));
        let statuses = super::deployment_statuses(&tree, Network::Mainnet, Some(fork))?;
        let csv = statuses
            .iter()
            .find(|status| status.name == "csv")
            .ok_or("CSV missing")?;
        let bip9 = csv.bip9.as_ref().ok_or("CSV BIP9 missing")?;
        assert_eq!((bip9.state, bip9.next), (Started, Started));
        assert!(
            bip9.signalling
                .as_ref()
                .ok_or("signalling missing")?
                .iter()
                .all(|signal| !signal)
        );
        Ok(())
    }

    fn seed_known_bip34_activation_chain(
        tree: &mut BlockTree,
        network: Network,
    ) -> Result<crate::chain::NodeId, TestError> {
        let activation_height = network.bip34_activation_height();
        let expected_hash = network
            .bip34_activation_hash()
            .ok_or("network has no fixed BIP34 activation hash")?;
        let mut prev_hash = BlockHash::default();
        let mut tip = None;
        let mut activation_id = None;
        for height in 0..=activation_height.saturating_add(1) {
            let header = synthetic_header(prev_hash, height);
            let node_id = if height == activation_height {
                tree.insert_header_with_hash(header, expected_hash, NodeStatus::HeaderValid)?
                    .id
            } else {
                tree.insert_header(header, NodeStatus::HeaderValid)?
            };
            if height == activation_height {
                activation_id = Some(node_id);
            }
            prev_hash = BlockHash::from(tree.node(node_id)?.hash);
            tip = Some(node_id);
        }
        activation_id.ok_or("missing activation node")?;
        tip.ok_or(TestError::Missing("missing previous tip"))
    }

    #[test]
    fn bip30_skips_duplicate_scan_after_known_bip34_activation() -> Result<(), TestError> {
        let network = Network::Testnet3;
        let height = network
            .bip34_activation_height()
            .checked_add(1)
            .ok_or("activation height overflow")?;
        let mut tree = BlockTree::new();
        let previous_tip = seed_known_bip34_activation_chain(&mut tree, network)?;
        let expected = network
            .bip34_activation_hash()
            .ok_or("network has no fixed BIP34 activation hash")?;
        let child_id = tree
            .node_at_height_from(previous_tip, height)
            .ok_or("seeded child missing")?;
        assert_eq!(
            tree.node(child_id)?.header.prev_blockhash,
            BlockHash::from(expected),
            "activation child must point at the authenticated activation hash"
        );
        assert!(
            !super::bip30_duplicate_scan_required(&tree, network, height, Some(previous_tip)),
            "known BIP34 activation must skip the duplicate scan"
        );
        Ok(())
    }

    #[test]
    fn bip30_duplicate_scan_runs_without_known_bip34_activation_hash() -> Result<(), TestError> {
        let network = Network::Regtest;
        let height = network
            .bip34_activation_height()
            .checked_add(1)
            .ok_or("activation height overflow")?;

        assert!(super::bip30_duplicate_scan_required(
            &BlockTree::new(),
            network,
            height,
            None,
        ));
        Ok(())
    }

    #[test]
    fn bip30_duplicate_scan_runs_at_core_recheck_limit() {
        assert!(super::bip30_duplicate_scan_required(
            &BlockTree::new(),
            Network::Mainnet,
            BIP34_IMPLIES_BIP30_LIMIT,
            None,
        ));
    }

    #[test]
    fn mainnet_csv_activation_matches_consensus_thresholds() -> Result<(), TestError> {
        let mut tree = BlockTree::new();
        let tip = append_chain(&mut tree, 6048, 1_462_060_800, |height| {
            if (2016..3932).contains(&height) {
                0x2000_0001
            } else {
                0x2000_0000
            }
        })?;

        let state = softfork_state(&tree, Network::Mainnet, Some(tip), 6048);

        assert!(state.csv_active);
        assert!(!state.segwit_active);
        Ok(())
    }

    #[test]
    fn testnet3_segwit_activation_matches_consensus_thresholds() -> Result<(), TestError> {
        let mut tree = BlockTree::new();
        let tip = append_chain(&mut tree, 6048, 1_462_060_800, |height| {
            if (2016..3528).contains(&height) {
                0x2000_0002
            } else {
                0x2000_0000
            }
        })?;

        let state = softfork_state(&tree, Network::Testnet3, Some(tip), 6048);

        assert!(!state.csv_active);
        assert!(state.segwit_active);
        Ok(())
    }

    fn append_chain(
        tree: &mut BlockTree,
        len: u32,
        start_time: u32,
        version_at: impl Fn(u32) -> i32,
    ) -> Result<crate::chain::NodeId, TestError> {
        let mut prev = BlockHash::default();
        let mut tip = None;
        for height in 0..len {
            let header = synthetic_header_with_version(
                prev,
                start_time.saturating_add(height.saturating_mul(600)),
                version_at(height),
            );
            prev = header.compute_hash();
            tip = Some(tree.insert_header(header, NodeStatus::HeaderValid)?);
        }
        let Some(tip) = tip else {
            panic!("synthetic chain length must be non-zero");
        };
        Ok(tip)
    }

    mod circuit_breaker {
        use super::{BlockHash, BlockTree, Hash256, Network, NodeStatus, synthetic_header};
        use crate::chain::{ChainError, NodeId};

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Mode {
            Soft,
            Armed,
            Hard,
        }

        #[derive(Clone, Copy)]
        enum Leaf {
            Protected,
            Transitional,
        }

        impl Mode {
            fn permits(self, leaf: Leaf, signature_valid: bool) -> bool {
                signature_valid && !matches!((self, leaf), (Self::Hard, Leaf::Transitional))
            }
        }

        #[derive(Debug, thiserror::Error)]
        enum Error {
            #[error(transparent)]
            Chain(#[from] ChainError),
            #[error("the experiment requires regtest")]
            Network,
            #[error("the activation delay must be nonzero and fit the height range")]
            Boundary,
            #[error("the candidate does not follow the supplied parent")]
            Height,
            #[error("the trigger ancestor is unavailable")]
            Ancestry,
            #[error(transparent)]
            Budget(#[from] crate::chain::AncestryBudgetExceeded),
        }

        struct Profile {
            height: u32,
            trigger: Hash256,
            boundary: u32,
        }

        impl Profile {
            fn new(height: u32, trigger: Hash256, delay: u32) -> Result<Self, Error> {
                let boundary = height
                    .checked_add(delay)
                    .filter(|next| *next > height)
                    .ok_or(Error::Boundary)?;
                Ok(Self {
                    height,
                    trigger,
                    boundary,
                })
            }

            fn mode(
                &self,
                tree: &BlockTree,
                network: Network,
                parent: NodeId,
                candidate: u32,
            ) -> Result<Mode, Error> {
                if network != Network::Regtest {
                    return Err(Error::Network);
                }
                let predecessor = tree.node(parent)?;
                if predecessor.height.checked_add(1) != Some(candidate) {
                    return Err(Error::Height);
                }
                if candidate <= self.height {
                    return Ok(Mode::Soft);
                }
                let mut budget = super::super::MAX_DEPLOYMENT_QUERY_ANCESTORS;
                let ancestor = tree
                    .node_at_height_from_bounded(parent, self.height, &mut budget)?
                    .ok_or(Error::Ancestry)?;
                if tree.node(ancestor)?.hash != self.trigger {
                    return Ok(Mode::Soft);
                }
                Ok(if candidate >= self.boundary {
                    Mode::Hard
                } else {
                    Mode::Armed
                })
            }
        }

        fn extend(tree: &mut BlockTree, parent: NodeId, nonce: u32) -> Result<NodeId, Error> {
            let prev = tree.node(parent)?;
            let mut header = synthetic_header(BlockHash::from(prev.hash), prev.header.time + 600);
            header.nonce = nonce;
            Ok(tree.insert_header(header, NodeStatus::HeaderValid)?)
        }

        fn fork() -> Result<(BlockTree, NodeId, NodeId, NodeId), Error> {
            let mut tree = BlockTree::new();
            let base = tree.insert_header(
                Network::Regtest.genesis_block().header,
                NodeStatus::HeaderValid,
            )?;
            let trigger = extend(&mut tree, base, 1)?;
            let other = extend(&mut tree, base, 2)?;
            Ok((tree, base, trigger, other))
        }

        #[test]
        fn activation_follows_ancestry_through_both_tip_switches() -> Result<(), Error> {
            use Mode::{Armed, Hard, Soft};
            let (mut tree, base, trigger, other) = fork()?;
            let profile = Profile::new(1, tree.node(trigger)?.hash, 2)?;
            let mode = |tree: &BlockTree, parent, height| {
                profile.mode(tree, Network::Regtest, parent, height)
            };
            assert_eq!(mode(&tree, base, 1)?, Soft);
            assert_eq!(mode(&tree, trigger, 2)?, Armed);
            assert_eq!(mode(&tree, other, 2)?, Soft);
            let first = extend(&mut tree, trigger, 3)?;
            assert_eq!(tree.tip_id(), Some(first));
            assert_eq!(mode(&tree, first, 3)?, Hard);
            let fork_child = extend(&mut tree, other, 4)?;
            let competing = extend(&mut tree, fork_child, 5)?;
            assert_eq!(tree.tip_id(), Some(competing));
            assert_eq!(mode(&tree, trigger, 2)?, Armed);
            assert_eq!(mode(&tree, competing, 4)?, Soft);
            assert_eq!(mode(&tree, first, 3)?, Hard);
            let boundary = extend(&mut tree, first, 6)?;
            let restored = extend(&mut tree, boundary, 7)?;
            assert_eq!(tree.tip_id(), Some(restored));
            assert_eq!(mode(&tree, trigger, 2)?, Armed);
            assert_eq!(mode(&tree, restored, 5)?, Hard);
            assert_eq!(mode(&tree, competing, 4)?, Soft);
            Ok(())
        }

        #[test]
        fn replay_uses_block_hash_not_insertion_order() -> Result<(), Error> {
            let (tree, _, trigger, _) = fork()?;
            let profile = Profile::new(1, tree.node(trigger)?.hash, 1)?;
            let mut replay = BlockTree::new();
            let base = replay.insert_header(
                Network::Regtest.genesis_block().header,
                NodeStatus::HeaderValid,
            )?;
            let other = extend(&mut replay, base, 2)?;
            let restored = extend(&mut replay, base, 1)?;
            assert_ne!(trigger, restored);
            assert_eq!(
                profile.mode(&replay, Network::Regtest, other, 2)?,
                Mode::Soft
            );
            assert_eq!(
                profile.mode(&replay, Network::Regtest, restored, 2)?,
                Mode::Hard
            );
            Ok(())
        }

        #[test]
        fn rejects_invalid_schedule_parent_height_and_network() -> Result<(), Error> {
            let (tree, _, trigger, _) = fork()?;
            let hash = tree.node(trigger)?.hash;
            assert!(matches!(Profile::new(1, hash, 0), Err(Error::Boundary)));
            assert!(matches!(
                Profile::new(u32::MAX, hash, 1),
                Err(Error::Boundary)
            ));
            let profile = Profile::new(1, hash, 1)?;
            for network in [
                Network::Mainnet,
                Network::Testnet3,
                Network::Testnet4,
                Network::Signet,
            ] {
                assert!(matches!(
                    profile.mode(&tree, network, trigger, 2),
                    Err(Error::Network)
                ));
            }
            for candidate in [1, 3] {
                assert!(matches!(
                    profile.mode(&tree, Network::Regtest, trigger, candidate),
                    Err(Error::Height)
                ));
            }
            assert!(matches!(
                profile.mode(&tree, Network::Regtest, NodeId::new(999), 1),
                Err(Error::Chain(_))
            ));
            Ok(())
        }

        #[test]
        fn unavailable_trigger_ancestor_returns_ancestry_error() -> Result<(), Error> {
            let (mut tree, base, trigger, other) = fork()?;
            let side = extend(&mut tree, other, 3)?;
            let first = extend(&mut tree, trigger, 4)?;
            let _ = extend(&mut tree, first, 5)?;
            tree.node_mut(side)?.parent = Some(base);
            let hash = tree.node(trigger)?.hash;
            let profile = Profile::new(1, hash, 1)?;
            assert!(matches!(
                profile.mode(&tree, Network::Regtest, side, 3),
                Err(Error::Ancestry)
            ));
            Ok(())
        }

        #[test]
        fn hard_mode_only_removes_the_transitional_spend() {
            for leaf in [Leaf::Protected, Leaf::Transitional] {
                for valid in [false, true] {
                    let soft = Mode::Soft.permits(leaf, valid);
                    let hard = Mode::Hard.permits(leaf, valid);
                    assert_eq!(soft, valid);
                    assert_eq!(Mode::Armed.permits(leaf, valid), soft);
                    assert!(!hard || soft);
                    assert_eq!(hard, valid && matches!(leaf, Leaf::Protected));
                }
            }
        }
    }
}
