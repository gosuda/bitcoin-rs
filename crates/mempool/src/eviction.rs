use alloc::vec::Vec;

use hashbrown::HashMap;

use crate::mutation::{MutationChange, RemovalReason};
use crate::{EntryId, Mempool};

pub(crate) struct EvictionInputs {
    stamp: crate::pool::fee_policy::PolicyStamp,
    selected: Option<Vec<EntryId>>,
    rolling_fee_bump: Option<u64>,
}

impl EvictionInputs {
    pub(crate) fn verify(self) -> crate::rbf::PreparedPoolChange {
        let removals = self
            .selected
            .unwrap_or_default()
            .into_iter()
            .map(|id| (id, RemovalReason::PolicyEviction))
            .collect();
        crate::rbf::PreparedPoolChange {
            expiry_time: None,
            stamp: self.stamp,
            #[cfg(any(test, feature = "test-seam"))]
            evicted: Vec::new(),
            removals,
            entry: None,
            fee_estimation: crate::rbf::FeeEstimation::Estimate,
            rolling_fee_bump: self.rolling_fee_bump,
        }
    }
}

impl Mempool {
    pub(crate) fn eviction_release(&self, id: EntryId) -> Result<u64, crate::FeeDiagramError> {
        let entry = self.entry(id).ok_or(crate::FeeDiagramError::Dependencies)?;
        crate::pool::entry_memory_usage(&entry.tx)
            .checked_add(crate::pool::link_memory_usage(self.parents_of(id).len(), 2))
            .ok_or(crate::FeeDiagramError::Arithmetic)
    }

    pub(crate) fn capture_eviction(
        &self,
        target: u64,
    ) -> Result<EvictionInputs, crate::MempoolError> {
        let size = self.dynamic_memory_usage();
        if size <= target {
            return Ok(EvictionInputs {
                stamp: self.policy_stamp(),
                selected: None,
                rolling_fee_bump: None,
            });
        }
        let incremental = self.limits.incremental_relay_fee_sat_per_kvb;
        let mut projected = size;
        let mut selected = Vec::new();
        let mut bump = None;
        for chunk in self.chunks_by_feerate().rev() {
            if projected <= target {
                break;
            }
            bump = bump.max(crate::rbf::trim_bump(
                chunk.modified_fee,
                chunk.charged_weight,
                incremental,
            ));
            for &member in chunk.members {
                selected.push(member);
                let released = self.eviction_release(member)?;
                projected = projected
                    .checked_sub(released)
                    .ok_or(crate::FeeDiagramError::Arithmetic)?;
            }
        }
        if projected > target {
            return Err(crate::FeeDiagramError::Dependencies.into());
        }
        let parents = |id: EntryId| self.parents_of(id);
        let selected = order_removals(&selected, &parents)?;
        Ok(EvictionInputs {
            stamp: self.policy_stamp(),
            selected: Some(selected),
            rolling_fee_bump: bump,
        })
    }
}

pub(crate) fn order_removals<'a>(
    selected: &[EntryId],
    parents: &dyn Fn(EntryId) -> &'a [EntryId],
) -> Result<Vec<EntryId>, crate::MempoolError> {
    let positions: HashMap<EntryId, usize> = selected
        .iter()
        .enumerate()
        .map(|(position, &id)| (id, position))
        .collect();
    let graph: Vec<Vec<usize>> = selected
        .iter()
        .map(|&id| {
            parents(id)
                .iter()
                .filter_map(|parent| positions.get(parent).copied())
                .collect()
        })
        .collect();
    let priority: Vec<usize> = (0..selected.len()).collect();
    let ordered = crate::fee_diagram::topological(&graph, &priority)?;
    Ok(ordered
        .into_iter()
        .map(|position| selected[position])
        .collect())
}

pub(crate) fn evict_lowest_fee_packages(
    pool: &mut Mempool,
    target_size_bytes: u64,
) -> Result<Vec<MutationChange>, crate::MempoolError> {
    let plan = pool.capture_eviction(target_size_bytes)?.verify();
    pool.commit_pool_change(plan)
        .map(|result| result.changes)
        .map_err(crate::RbfError::into_pool_error)
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use alloc::sync::Arc;
    use bitcoin_rs_consensus::primitives::{
        Amount, Hash256, LockTime, OutPoint, Script, Sequence, Tx, TxIn, TxOut, Txid, Witness,
    };

    use super::evict_lowest_fee_packages;
    use crate::mutation::{MutationChange, MutationOutcome, RemovalReason};
    use crate::{Mempool, MempoolEntry, MempoolLimits};

    #[test]
    fn eviction_removes_lowest_descendant_package_first() {
        let mut pool = Mempool::new(MempoolLimits {
            min_relay_fee_sat_per_kvb: 0,
            max_total_bytes: 10_000,
            ..MempoolLimits::default()
        });
        let high = MempoolEntry::new(Arc::new(tx(2)), 100, 10_000, 1, 1, 0);
        let low = MempoolEntry::new(Arc::new(tx(3)), 100, 1_000, 2, 1, 0);
        pool.insert_entry(high).expect("high");
        pool.insert_entry(low).expect("low");

        let evicted = evict_lowest_fee_packages(&mut pool, unit(2)).expect("eviction policy");
        assert_eq!(
            evicted,
            vec![MutationChange {
                txid: Hash256::from_le_bytes(tx(3).txid().as_bytes()),
                outcome: MutationOutcome::Removed(RemovalReason::PolicyEviction),
            }],
            "the lowest-fee package leaves first, tagged PolicyEviction"
        );
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn multiple_evictions_preserve_fee_priority_and_dependency_order()
    -> Result<(), crate::MempoolError> {
        let mut pool = Mempool::new(MempoolLimits::default());
        for (tag, fee) in [(1, 3_000), (2, 1_000), (3, 2_000)] {
            pool.insert_entry(MempoolEntry::new(Arc::new(tx(tag)), 100, fee, 1, 1, 0))?;
        }
        let changes = evict_lowest_fee_packages(&mut pool, unit(1))?;
        let ids: Vec<_> = changes.iter().map(|change| change.txid).collect();
        assert_eq!(
            ids,
            vec![Hash256::from(tx(2).txid()), Hash256::from(tx(3).txid())]
        );

        let mut pool = Mempool::new(MempoolLimits::default());
        let mut parent = tx(4);
        parent.outputs[0].value = Amount::from_sat(5_000);
        parent.outputs[0].script_pubkey = vec![0x51].into();
        let mut child = tx(5);
        child.inputs[0].previous_output = OutPoint::new(parent.txid(), 0);
        child.outputs[0].value = Amount::from_sat(3_100);
        let expected = vec![
            Hash256::from(tx(6).txid()),
            Hash256::from(parent.txid()),
            Hash256::from(child.txid()),
        ];
        for (transaction, fee) in [(parent, 100), (child, 1_900), (tx(6), 500), (tx(7), 10_000)] {
            pool.insert_entry(MempoolEntry::new(Arc::new(transaction), 100, fee, 1, 1, 0))?;
        }
        let changes = evict_lowest_fee_packages(&mut pool, unit(7))?;
        assert_eq!(
            changes.iter().map(|change| change.txid).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(pool.len(), 1);
        Ok(())
    }

    // POL-03, POL-05
    #[test]
    fn eviction_releases_both_link_sides_when_a_parent_stays() -> Result<(), crate::MempoolError> {
        let mut pool = Mempool::new(MempoolLimits::default());
        let parent = tx(8);
        let id = parent.txid();
        pool.insert_entry(MempoolEntry::new(Arc::new(parent), 100, 5_000, 1, 1, 0))?;
        let target = pool.dynamic_memory_usage();
        let mut child = tx(9);
        child.inputs[0].previous_output = OutPoint::new(id, 0);
        let victim = child.txid();
        pool.insert_entry(MempoolEntry::new(Arc::new(child), 100, 1_000, 1, 1, 0))?;
        evict_lowest_fee_packages(&mut pool, target)?;
        assert_eq!(pool.dynamic_memory_usage(), target);
        assert!(pool.contains_txid(&id));
        assert!(!pool.contains_txid(&victim));
        Ok(())
    }

    #[test]
    fn insertion_preflight_keeps_the_same_lowest_first_removal_order()
    -> Result<(), crate::MempoolError> {
        let mut pool = Mempool::new(MempoolLimits::default());
        for (tag, fee) in [(1, 3_000), (2, 1_000), (3, 2_000)] {
            pool.insert_entry(MempoolEntry::new(Arc::new(tx(tag)), 100, fee, 1, 1, 0))?;
        }
        pool.limits.max_total_bytes = 2 * unit(1);
        let changes =
            pool.insert_entry(MempoolEntry::new(Arc::new(tx(4)), 100, 10_000, 1, 1, 0))?;
        assert_eq!(changes.removed_txids(), vec![tx(2).txid(), tx(3).txid()]);
        assert_eq!(pool.total_vsize(), 200);
        Ok(())
    }

    #[test]
    fn eviction_bumps_rolling_min_fee() {
        let mut pool = Mempool::new(MempoolLimits {
            min_relay_fee_sat_per_kvb: 1_000,
            incremental_relay_fee_sat_per_kvb: 1_000,
            max_total_bytes: 2 * unit(1),
            ..MempoolLimits::default()
        });
        let low = tx(1);
        let low_txid = low.txid();
        pool.insert_entry(MempoolEntry::new(Arc::new(low), 200, 400, 1, 1, 0))
            .expect("low");
        pool.insert_entry(MempoolEntry::new(Arc::new(tx(2)), 200, 800, 1, 1, 0))
            .expect("high");
        assert_eq!(pool.min_fee_sat_per_kvb(1_000), 1_000);

        let evicted = evict_lowest_fee_packages(&mut pool, unit(2)).expect("eviction policy");
        assert_eq!(evicted.len(), 1);
        assert_eq!(
            evicted[0].txid,
            Hash256::from(low_txid),
            "the lowest-fee package leaves first"
        );
        assert_eq!(
            evicted[0].outcome,
            MutationOutcome::Removed(RemovalReason::PolicyEviction),
            "eviction reports its PolicyEviction reason"
        );
        assert_eq!(pool.min_fee_sat_per_kvb(1_000), 3_000);
        assert_eq!(pool.min_fee_sat_per_kvb(1_000 + 12 * 60 * 60), 3_000);
    }

    #[test]
    fn eviction_of_a_negative_rate_chunk_leaves_the_floor() {
        let mut pool = Mempool::new(MempoolLimits {
            min_relay_fee_sat_per_kvb: 0,
            max_total_bytes: 2 * unit(11),
            ..MempoolLimits::default()
        });
        let low = tx(11);
        let low_txid = low.txid();
        pool.insert_entry(MempoolEntry::new(Arc::new(low), 3, 100, 1, 1, 0))
            .expect("low");
        pool.insert_entry(MempoolEntry::new(Arc::new(tx(12)), 3, 10_000, 1, 1, 0))
            .expect("high");
        pool.prioritise(low_txid, -1_100).expect("delta applies");
        let evicted = evict_lowest_fee_packages(&mut pool, unit(12)).expect("eviction policy");
        assert_eq!(evicted.len(), 1);
        assert_eq!(pool.min_fee_sat_per_kvb(1_000), 0);
    }

    #[test]
    fn stale_eviction_plan_neither_commits_nor_bumps() {
        let mut pool = Mempool::new(MempoolLimits {
            min_relay_fee_sat_per_kvb: 0,
            max_total_bytes: 2 * unit(21),
            ..MempoolLimits::default()
        });
        let low = tx(21);
        let low_txid = low.txid();
        pool.insert_entry(MempoolEntry::new(Arc::new(low), 200, 400, 1, 1, 0))
            .expect("low");
        pool.insert_entry(MempoolEntry::new(Arc::new(tx(22)), 200, 800, 1, 1, 0))
            .expect("high");
        let plan = pool.capture_eviction(unit(22)).expect("capture").verify();
        pool.prioritise(low_txid, 1).expect("delta moves the stamp");
        assert!(matches!(
            pool.commit_pool_change(plan),
            Err(crate::RbfError::StalePlan)
        ));
        assert_eq!(pool.len(), 2);
        assert_eq!(pool.min_fee_sat_per_kvb(1_000), 0);
    }

    #[test]
    fn memory_bounds_the_pool_even_when_virtual_size_fits() {
        let heavy = |label: u8| {
            let mut heavy = tx(label);
            heavy.outputs[0].script_pubkey = vec![label; 4_000].into();
            heavy
        };
        let each = crate::pool::entry_memory_usage(&heavy(1));
        let mut pool = Mempool::new(MempoolLimits {
            min_relay_fee_sat_per_kvb: 0,
            max_total_bytes: 3 * each + each / 2,
            ..MempoolLimits::default()
        });
        for label in 1..=4_u8 {
            let fee = 1_000 * u64::from(label);
            pool.insert_entry(MempoolEntry::new(Arc::new(heavy(label)), 100, fee, 1, 1, 0))
                .expect("a higher-paying arrival displaces the cheapest");
        }
        assert!(
            pool.total_vsize() < pool.limits.max_total_bytes,
            "control: the virtual sizes alone never reach the limit"
        );
        assert_eq!(
            pool.len(),
            3,
            "four 4 KB transactions exceed a 3.5-transaction memory budget, so one is evicted"
        );
        assert!(
            !pool.contains_txid(&heavy(1).txid()),
            "the cheapest leaves first"
        );
    }

    fn unit(label: u8) -> u64 {
        crate::pool::entry_memory_usage(&tx(label))
    }

    fn tx(label: u8) -> Tx {
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid(Hash256::from_le_bytes(&[label; 32])), 0),
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: vec![0x51, label].into(),
            }],
        }
    }
}
