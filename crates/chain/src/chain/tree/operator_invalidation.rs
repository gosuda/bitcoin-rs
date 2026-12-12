use bitcoin_rs_consensus::header_rules::ChainWork;
use bitcoin_rs_storage::commit::OperatorHeader;
use hashbrown::HashSet;

use super::{BlockTree, ChainError, Hash256, InvalidationOutcome, NodeId, NodeStatus};

pub(crate) struct OperatorReconsideration {
    pub(crate) cleared: Vec<Hash256>,
    pub(crate) retained: Vec<OperatorHeader>,
}

impl BlockTree {
    pub(crate) fn is_operator_invalid_root(&self, hash: Hash256) -> bool {
        self.operator_roots.contains(&hash)
    }

    pub(crate) fn is_invalid_header(&self, hash: Hash256) -> bool {
        self.is_operator_invalid_root(hash)
            || self
                .node_by_hash(hash)
                .is_some_and(|node| node.status == NodeStatus::Invalid)
    }

    pub(crate) fn operator_header_archive(
        &self,
        root: Hash256,
        applied_tip: Option<NodeId>,
    ) -> Result<Vec<OperatorHeader>, ChainError> {
        let root = self
            .lookup(root)
            .ok_or(ChainError::KnownInvalidHeader { hash: root })?;
        let root_node = self.node(root)?;
        let fork = applied_tip.and_then(|tip| self.find_common_ancestor(tip, root));
        let fork = if fork == Some(root) {
            root_node.parent
        } else {
            fork
        };
        let mut headers = Vec::new();
        let mut cursor = root_node.parent;
        while let Some(id) = cursor {
            if Some(id) == fork {
                break;
            }
            let node = self.node(id)?;
            if node.parent.is_some() {
                headers.push((node.hash, node.header.to_bytes()));
            }
            cursor = node.parent;
        }
        let mut descendants = HashSet::new();
        for (index, node) in &self.nodes {
            if node.height < root_node.height {
                continue;
            }
            let id = NodeId::new(
                u32::try_from(index).map_err(|_| ChainError::NodeIdOverflow { index })?,
            );
            if node.status == NodeStatus::Invalid && !self.operator_invalid.contains(&id) {
                continue;
            }
            if id == root || node.parent.is_some_and(|id| descendants.contains(&id)) {
                descendants.insert(id);
                headers.push((node.hash, node.header.to_bytes()));
            }
        }
        Ok(headers)
    }

    pub(crate) fn operator_invalidate(
        &mut self,
        root: Hash256,
    ) -> Result<InvalidationOutcome, ChainError> {
        self.operator_roots.insert(root);
        self.refresh_operator_invalidations()
    }

    pub(crate) fn restore_operator_invalidations(
        &mut self,
        roots: Vec<Hash256>,
    ) -> Result<(), ChainError> {
        if !roots.is_empty() {
            self.operator_roots.extend(roots);
            self.refresh_operator_invalidations()?;
        }
        Ok(())
    }

    pub(crate) fn operator_reconsideration(
        &self,
        hash: Hash256,
    ) -> Result<Option<OperatorReconsideration>, ChainError> {
        let Some(target) = self.lookup(hash) else {
            return Ok(self
                .operator_roots
                .contains(&hash)
                .then(|| OperatorReconsideration {
                    cleared: vec![hash],
                    retained: Vec::new(),
                }));
        };
        let cleared: Vec<Hash256> = self
            .operator_roots
            .iter()
            .copied()
            .filter(|root| {
                *root == hash
                    || self.lookup(*root).is_some_and(|id| {
                        self.find_common_ancestor(id, target)
                            .is_some_and(|ancestor| ancestor == id || ancestor == target)
                    })
            })
            .collect();
        if cleared.is_empty() {
            return Ok(Some(OperatorReconsideration {
                cleared,
                retained: Vec::new(),
            }));
        }
        let path: HashSet<_> = self.ancestor_chain(target)?.into_iter().collect();
        let mut retained = Vec::new();
        for (index, node) in &self.nodes {
            let Some(parent) = node.parent else {
                continue;
            };
            if parent == target
                || !path.contains(&parent)
                || !self.operator_invalid.contains(&parent)
                || self.operator_roots.contains(&node.hash)
            {
                continue;
            }
            let id = NodeId::new(
                u32::try_from(index).map_err(|_| ChainError::NodeIdOverflow { index })?,
            );
            if !path.contains(&id) && self.operator_invalid.contains(&id) {
                retained.push((node.hash, node.header.to_bytes()));
            }
        }
        Ok(Some(OperatorReconsideration { cleared, retained }))
    }

    pub(crate) fn reconsider_operator_roots(
        &mut self,
        plan: &OperatorReconsideration,
    ) -> Result<InvalidationOutcome, ChainError> {
        for hash in &plan.cleared {
            self.operator_roots.remove(hash);
        }
        self.operator_roots
            .extend(plan.retained.iter().map(|(hash, _)| *hash));
        self.refresh_operator_invalidations()
    }

    fn refresh_operator_invalidations(&mut self) -> Result<InvalidationOutcome, ChainError> {
        let mut invalid = Vec::new();
        for (index, node) in &mut self.nodes {
            let id = NodeId::new(
                u32::try_from(index).map_err(|_| ChainError::NodeIdOverflow { index })?,
            );
            let excluded = self.operator_roots.contains(&node.hash)
                || node
                    .parent
                    .is_some_and(|parent| self.operator_invalid.contains(&parent));
            if excluded && node.status != NodeStatus::Invalid {
                self.operator_invalid.insert(id);
                node.status = NodeStatus::Invalid;
                invalid.push(node.hash);
            } else if !excluded && self.operator_invalid.remove(&id) {
                node.status = NodeStatus::HeaderValid;
            }
        }
        self.bip9_cache
            .entries
            .write()
            .retain(|(id, _), _| !self.operator_invalid.contains(id));
        let old = self.tip();
        let best = self
            .nodes
            .iter()
            .filter(|(_, node)| node.status != NodeStatus::Invalid)
            .max_by(|(left_index, left), (right_index, right)| {
                left.chainwork
                    .cmp(&right.chainwork)
                    .then_with(|| right_index.cmp(left_index))
            })
            .map(|(index, _)| {
                u32::try_from(index)
                    .map(NodeId::new)
                    .map_err(|_| ChainError::NodeIdOverflow { index })
            })
            .transpose()?;
        let mut demoted_tip = None;
        if old.as_ref().map(|tip| tip.tip_id) != best {
            if let (Some(old), Some(best)) = (old, best)
                && self.node(old.tip_id)?.status != NodeStatus::Invalid
            {
                if self.find_common_ancestor(old.tip_id, best) != Some(old.tip_id) {
                    demoted_tip = Some(old.hash);
                }
                self.node_mut_without_index_invalidation(old.tip_id)?.status = NodeStatus::Stale;
            }
            self.tip.store(None);
            self.active_by_height.clear_tainted();
            if let Some(best) = best {
                self.publish_tip_if_best(best)?;
            }
        }
        Ok(InvalidationOutcome {
            invalid,
            demoted_tip,
        })
    }

    pub(crate) fn higher_work_leaves(
        &self,
        current: ChainWork,
    ) -> Result<Vec<(ChainWork, NodeId)>, ChainError> {
        let mut leaves = Vec::new();
        let mut non_leaves = HashSet::new();
        for (index, node) in &self.nodes {
            if node.status == NodeStatus::Invalid || node.chainwork <= current {
                continue;
            }
            if let Some(parent) = node.parent {
                non_leaves.insert(parent);
            }
            let id = NodeId::new(
                u32::try_from(index).map_err(|_| ChainError::NodeIdOverflow { index })?,
            );
            leaves.push((node.chainwork, id));
        }
        leaves.retain(|(_, id)| !non_leaves.contains(id));
        leaves.sort_unstable_by(|(lw, li), (rw, ri)| {
            rw.cmp(lw).then_with(|| li.index().cmp(&ri.index()))
        });
        Ok(leaves)
    }
}
