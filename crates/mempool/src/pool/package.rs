use super::{Mempool, PreparedInsert, entry_memory_usage, link_memory_usage};
use crate::rbf::{
    FeeEstimation, LimitEnforcement, PreparedPoolChange, Refusal, RemovalInputs, ReplacementFees,
};
use crate::standardness::AcceptanceRejectReason;
use crate::{EntryId, MempoolEntry, MempoolError, MutationResult, PolicyError, RbfError};
use alloc::vec::Vec;
use bitcoin_rs_consensus::primitives::Txid;
use hashbrown::HashSet;

pub(crate) struct PackageInputs {
    removals: RemovalInputs,
    inserts: Vec<PreparedInsert>,
    below_floor: bool,
    modified_fee: i128,
    vsize: u32,
}

pub(crate) struct PreparedPackage {
    pub(crate) change: PreparedPoolChange,
    pub(crate) effective_fee_rate: Option<u64>,
    inserts: Vec<PreparedInsert>,
}

fn package_error(error: RbfError) -> AcceptanceRejectReason {
    match error {
        RbfError::Mempool(MempoolError::Policy(
            PolicyError::ClusterCountLimit | PolicyError::ClusterSizeLimit,
        )) => AcceptanceRejectReason::PackageCluster,
        RbfError::Mempool(error) => error.into(),
        other => other.into(),
    }
}

impl PackageInputs {
    pub(crate) fn verify(self) -> Result<PreparedPackage, AcceptanceRejectReason> {
        let change = match self.removals.verify() {
            Err(Refusal::Full(_)) => return Err(MempoolError::Full.into()),
            _ if self.below_floor => return Err(AcceptanceRejectReason::MinRelayFeeNotMet),
            Err(Refusal::Reject(error)) => return Err(package_error(error)),
            Ok(change) => change,
        };
        Ok(PreparedPackage {
            change,
            effective_fee_rate: self
                .modified_fee
                .max(0)
                .checked_mul(1_000)
                .and_then(|fee| fee.checked_div(i128::from(self.vsize)))
                .and_then(|rate| u64::try_from(rate).ok()),
            inserts: self.inserts,
        })
    }
}

impl Mempool {
    pub(crate) fn admission_projection(
        &self,
        entries: &[MempoolEntry],
        enforcement: LimitEnforcement,
        expired: &HashSet<EntryId>,
        removed: &HashSet<EntryId>,
    ) -> Result<(u64, HashSet<Txid>), RbfError> {
        let cutoff = match enforcement {
            LimitEnforcement::ExpireBeforeTrim(now) => {
                now.saturating_sub(crate::policy::MEMPOOL_EXPIRY_SECS)
            }
            _ => 0,
        };
        let mut expired_pending = HashSet::new();
        let mut members = HashSet::new();
        let mut added = 0_u64;
        for entry in entries {
            let parents = self.in_pool_parents(&entry.tx);
            if entry.time < cutoff
                || parents.iter().any(|id| expired.contains(id))
                || (!expired_pending.is_empty()
                    && entry
                        .tx
                        .inputs
                        .iter()
                        .any(|input| expired_pending.contains(&input.previous_output.txid)))
            {
                expired_pending.insert(entry.txid);
                continue;
            }
            let children = self.in_pool_children(entry.txid);
            let mut edges =
                parents.len() + children.iter().filter(|id| !removed.contains(*id)).count();
            if entries.len() > 1 {
                edges += entry
                    .tx
                    .inputs
                    .iter()
                    .map(|input| input.previous_output.txid)
                    .filter(|parent| members.contains(parent))
                    .collect::<HashSet<Txid>>()
                    .len();
                members.insert(entry.txid);
            }
            added = added
                .checked_add(entry_memory_usage(&entry.tx))
                .and_then(|size| size.checked_add(link_memory_usage(edges, 2)))
                .ok_or(RbfError::ArithmeticOverflow)?;
        }
        Ok((added, expired_pending))
    }

    #[cfg(test)]
    pub(crate) fn prepare_package(
        &self,
        entries: Vec<MempoolEntry>,
        now: u64,
    ) -> Result<PreparedPackage, AcceptanceRejectReason> {
        self.capture_package(entries, now, Vec::new(), false)?
            .verify()
    }

    pub(crate) fn capture_package(
        &self,
        entries: Vec<MempoolEntry>,
        now: u64,
        conflicts: Vec<EntryId>,
        sibling_eviction: bool,
    ) -> Result<PackageInputs, AcceptanceRejectReason> {
        let expiry_time = entries.iter().map(|entry| entry.time).max().unwrap_or(0);
        let mut modified_fee = 0_i128;
        let mut vsize = 0_u32;
        for entry in &entries {
            modified_fee = modified_fee
                .checked_add(self.modified_fee_for(entry.txid, entry.fee)?)
                .ok_or(PolicyError::FeeArithmetic)?;
            vsize = vsize
                .checked_add(entry.vsize)
                .ok_or(PolicyError::FeeArithmetic)?;
        }
        let floor = self.min_fee_sat_per_kvb(now);
        let below_floor = modified_fee < crate::rbf::required_fee(floor, vsize)?;
        let removals = self
            .capture_removals(
                &entries,
                ReplacementFees {
                    conflicts,
                    sibling_eviction,
                    modified_fee,
                    vsize,
                    incremental_fee_rate: self.policy_snapshot().incremental_relay_fee_sat_per_kvb,
                },
                FeeEstimation::Skip,
                LimitEnforcement::ExpireBeforeTrim(expiry_time),
            )
            .map_err(package_error)?;
        let available = self.entries.free.len() + removals.evicted.len();
        if self
            .entries
            .capacity()
            .checked_add(entries.len().saturating_sub(available))
            .and_then(|capacity| capacity.checked_sub(1))
            .and_then(|last| u32::try_from(last).ok())
            .is_none()
        {
            return Err(MempoolError::TooManyEntries.into());
        }
        let single = entries.len() == 1;
        let inserts = entries
            .into_iter()
            .map(|entry| {
                if single {
                    self.validate_insert(entry, &removals.evicted, LimitEnforcement::Deferred)
                } else {
                    self.prepare_insert(entry, &removals.evicted, LimitEnforcement::Deferred)
                }
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| package_error(error.into()))?;
        Ok(PackageInputs {
            removals,
            inserts,
            below_floor,
            modified_fee,
            vsize,
        })
    }

    pub(crate) fn commit_package(
        &mut self,
        prepared: PreparedPackage,
    ) -> Result<MutationResult, MempoolError> {
        self.commit_with_inserts(prepared.change, prepared.inserts)
            .map_err(RbfError::into_pool_error)
    }
}
