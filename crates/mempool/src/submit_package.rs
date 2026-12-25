use crate::admission::{
    AdmissionFence, MAX_ADMISSION_RETRIES, batch_requests, resolve_mempool_inputs,
};
use crate::gateway::AdmissionMode;
use crate::standardness::AcceptanceRejectReason;
use crate::{
    AdmissionChain, AdmissionOrigin, LocalOrigin, MempoolGateway, MutationResult, PeerToken,
    SubmitError,
};
use alloc::borrow::Cow;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bitcoin_rs_consensus::primitives::{Tx, Txid, Wtxid, unix_time_secs};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackageTxResult {
    Accepted {
        vsize: u32,
        base_fee: u64,
        effective_fee_rate: Option<u64>,
        effective_includes: Vec<Wtxid>,
    },
    DifferentWitness(Wtxid),
    Rejected(SubmitError),
    Unvalidated,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageSubmission {
    pub package_error: Option<AcceptanceRejectReason>,
    pub tx_results: Vec<PackageTxResult>,
    pub replaced_transactions: Vec<Txid>,
}

#[derive(Clone, Copy)]
enum PackagePass {
    Atomic,
    Individual { index: usize, count: usize },
    Reconsider { count: usize },
}

impl PackagePass {
    fn conflicts(
        self,
        original_count: usize,
        pending: &[Tx],
        prepared: &[crate::gateway::PreparedAdmission],
    ) -> Result<(Vec<crate::EntryId>, bool), AcceptanceRejectReason> {
        let mut direct = Vec::new();
        let mut sibling = false;
        for job in prepared {
            let (conflicts, sibling_eviction) = job.package_conflicts();
            direct.extend_from_slice(conflicts);
            sibling |= sibling_eviction;
        }
        if direct.is_empty() {
            return Ok((direct, false));
        }
        let allowed = match self {
            Self::Atomic => original_count <= 2,
            Self::Individual { index, count } => count <= 2 && index + 1 == count,
            Self::Reconsider { count } => count == 2,
        };
        let connected = match pending {
            [_] => true,
            [parent, child] => {
                let id = parent.txid();
                child
                    .inputs
                    .iter()
                    .any(|input| input.previous_output.txid == id)
            }
            _ => false,
        };
        if !allowed || !connected {
            return Err(AcceptanceRejectReason::MempoolConflict);
        }
        direct.sort_unstable();
        direct.dedup();
        Ok((direct, sibling))
    }
}

impl PackageSubmission {
    fn record_replacements(&mut self, mutation: &MutationResult) {
        use crate::mutation::{MutationOutcome, RemovalReason};
        self.replaced_transactions.extend(
            mutation
                .changes
                .iter()
                .filter(|change| {
                    matches!(
                        change.outcome,
                        MutationOutcome::Removed(
                            RemovalReason::Replaced | RemovalReason::Descendant
                        )
                    )
                })
                .map(|change| Txid::from(change.txid)),
        );
    }
}

struct PackageAttempt {
    mutation: MutationResult,
    results: Vec<PackageTxResult>,
    error: Option<SubmitError>,
    package_error: Option<AcceptanceRejectReason>,
}

fn ordered(mut txs: Vec<Tx>) -> Result<Vec<Tx>, SubmitError> {
    if txs.is_empty() || txs.len() > crate::standardness::MAX_PACKAGE_COUNT {
        return Err(AcceptanceRejectReason::PackageCount.into());
    }
    if txs.len() > 1 {
        let ids: hashbrown::HashSet<_> = txs.iter().map(Tx::txid).collect();
        if ids.len() != txs.len() {
            return Err(AcceptanceRejectReason::PackageDuplicates.into());
        }
        let child = txs
            .iter()
            .position(|tx| {
                let parents: hashbrown::HashSet<_> = tx
                    .inputs
                    .iter()
                    .map(|input| input.previous_output.txid)
                    .filter(|id| ids.contains(id))
                    .collect();
                parents.len() == txs.len() - 1 && !parents.contains(&tx.txid())
            })
            .ok_or(AcceptanceRejectReason::PackageTopology)?;
        let child = txs.remove(child);
        if txs.iter().any(|tx| {
            tx.inputs
                .iter()
                .any(|input| ids.contains(&input.previous_output.txid))
        }) {
            return Err(AcceptanceRejectReason::PackageTopology.into());
        }
        txs.sort_by_key(Tx::txid);
        txs.push(child);
    }
    Ok(txs)
}

fn ancestors_in_topological_order(txs: &[Tx]) -> Cow<'_, [Tx]> {
    let Some((_, ancestors)) = txs.split_last() else {
        return Cow::Borrowed(txs);
    };
    if txs.len() > crate::standardness::MAX_PACKAGE_COUNT {
        return Cow::Borrowed(txs);
    }
    let ids: Vec<Txid> = txs.iter().map(Tx::txid).collect();
    let mut placed = alloc::vec![false; txs.len()];
    let mut order = Vec::with_capacity(txs.len());
    while order.len() < ancestors.len() {
        let next = ancestors.iter().enumerate().position(|(index, tx)| {
            !placed[index]
                && tx.inputs.iter().all(|input| {
                    ids.iter()
                        .enumerate()
                        .filter(|(other, id)| *other != index && **id == input.previous_output.txid)
                        .all(|(other, _)| placed[other])
                })
        });
        let Some(next) = next else {
            return Cow::Borrowed(txs);
        };
        placed[next] = true;
        order.push(next);
    }
    if order.iter().enumerate().all(|(at, index)| at == *index) {
        return Cow::Borrowed(txs);
    }
    order.push(ancestors.len());
    Cow::Owned(order.into_iter().map(|index| txs[index].clone()).collect())
}

fn check_ancestor_shape(txs: &[Tx]) -> Result<(), AcceptanceRejectReason> {
    let Some(subject) = txs.last() else {
        return Err(AcceptanceRejectReason::PackageCount);
    };
    let mut needed: hashbrown::HashSet<Txid> = hashbrown::HashSet::new();
    needed.insert(subject.txid());
    for tx in txs.iter().rev() {
        if !needed.contains(&tx.txid()) {
            return Err(AcceptanceRejectReason::PackageTopology);
        }
        needed.extend(tx.inputs.iter().map(|input| input.previous_output.txid));
    }
    Ok(())
}

impl MempoolGateway {
    pub fn submit_rpc_package(
        &self,
        txs: &[Tx],
        max_rate: Option<u64>,
        time: u64,
        chain: &dyn AdmissionChain,
    ) -> Result<PackageSubmission, SubmitError> {
        if txs.len() > crate::standardness::MAX_PACKAGE_COUNT {
            return Err(AcceptanceRejectReason::PackageCount.into());
        }
        let structure_error = crate::package::check_structure(txs).err();
        if let Some((child, parents)) = txs.split_last()
            && !parents.is_empty()
        {
            let mut required: hashbrown::HashSet<_> = parents.iter().map(Tx::txid).collect();
            let child_id = child.txid();
            if parents.iter().any(|parent| {
                parent.inputs.iter().any(|input| {
                    input.previous_output.txid == child_id
                        || required.contains(&input.previous_output.txid)
                })
            }) {
                return Err(AcceptanceRejectReason::PackageTopology.into());
            }
            for input in &child.inputs {
                required.remove(&input.previous_output.txid);
            }
            if !required.is_empty() {
                return Err(AcceptanceRejectReason::PackageTopology.into());
            }
        }
        if let Some(reason) = structure_error {
            return Ok(PackageSubmission {
                package_error: Some(reason),
                tx_results: vec![PackageTxResult::Unvalidated; txs.len()],
                replaced_transactions: Vec::new(),
            });
        }
        let mut result = PackageSubmission {
            package_error: None,
            tx_results: Vec::with_capacity(txs.len()),
            replaced_transactions: Vec::new(),
        };
        let mut reconsider: Vec<(usize, Arc<Tx>)> = Vec::new();
        let mut quit_early = false;
        for (index, tx) in txs.iter().enumerate() {
            let single = Arc::new(tx.clone());
            let row = match self.submit_package_attempt(
                core::slice::from_ref(&single),
                AdmissionOrigin::from(LocalOrigin::Rpc),
                max_rate,
                |_| time,
                chain,
                PackagePass::Individual {
                    index,
                    count: txs.len(),
                },
            ) {
                Ok(attempt) => {
                    result.record_replacements(&attempt.mutation);
                    attempt
                        .results
                        .into_iter()
                        .next()
                        .unwrap_or(PackageTxResult::Unvalidated)
                }
                Err(error) => PackageTxResult::Rejected(error),
            };
            if let PackageTxResult::Rejected(error) = row {
                if matches!(
                    error,
                    SubmitError::Policy(
                        AcceptanceRejectReason::MinRelayFeeNotMet
                            | AcceptanceRejectReason::MissingInputs
                            | AcceptanceRejectReason::MissingEphemeralSpends
                            | AcceptanceRejectReason::PackageCluster
                            | AcceptanceRejectReason::MempoolConflict
                            | AcceptanceRejectReason::Mempool(crate::MempoolError::Full)
                    )
                ) {
                    reconsider.push((index, single));
                } else {
                    quit_early = true;
                }
            }
            result.tx_results.push(row);
        }
        if !quit_early
            && reconsider.len() > 1
            && reconsider
                .last()
                .is_some_and(|(index, _)| *index + 1 == txs.len())
        {
            let pending: Vec<Arc<Tx>> = reconsider.iter().map(|(_, tx)| Arc::clone(tx)).collect();
            match self.submit_package_attempt(
                &pending,
                AdmissionOrigin::from(LocalOrigin::Rpc),
                max_rate,
                |_| time,
                chain,
                PackagePass::Reconsider { count: txs.len() },
            ) {
                Ok(attempt) => {
                    result.record_replacements(&attempt.mutation);
                    result.package_error = attempt.package_error;
                    if attempt.results.iter().any(|row| {
                        matches!(
                            row,
                            PackageTxResult::Rejected(SubmitError::Policy(
                                AcceptanceRejectReason::MissingEphemeralSpends
                            ))
                        )
                    }) {
                        result.package_error = Some(AcceptanceRejectReason::MissingEphemeralSpends);
                    }
                    for ((index, _), row) in reconsider.into_iter().zip(attempt.results) {
                        if row != PackageTxResult::Unvalidated {
                            result.tx_results[index] = row;
                        }
                    }
                }
                Err(error) => {
                    for (index, _) in &reconsider {
                        result.tx_results[*index] = PackageTxResult::Rejected(error);
                    }
                }
            }
        }
        let pool = self.read();
        for (tx, row) in txs.iter().zip(&mut result.tx_results) {
            if !matches!(
                row,
                PackageTxResult::Accepted { .. } | PackageTxResult::DifferentWitness(_)
            ) {
                continue;
            }
            match pool.entry_by_txid(&tx.txid()) {
                Some(entry) if entry.wtxid == tx.wtxid() => {}
                Some(entry) => *row = PackageTxResult::DifferentWitness(entry.wtxid),
                None => {
                    *row = PackageTxResult::Rejected(AcceptanceRejectReason::MissingInputs.into());
                }
            }
        }
        Ok(result)
    }

    pub fn submit_local_package(
        &self,
        txs: Vec<Tx>,
        origin: LocalOrigin,
        max_rate: Option<u64>,
        time: u64,
        chain: &dyn AdmissionChain,
    ) -> Result<MutationResult, SubmitError> {
        let txs = ordered(txs)?;
        crate::package::check_structure(&txs)?;
        let shared: Vec<Arc<Tx>> = txs.into_iter().map(Arc::new).collect();
        self.submit_package_atomic(
            &shared,
            AdmissionOrigin::from(origin),
            max_rate,
            |_| time,
            chain,
        )
    }

    pub(crate) fn submit_snapshot_cluster(
        &self,
        txs: &[Arc<Tx>],
        time: impl Fn(&Tx) -> u64,
        chain: &dyn AdmissionChain,
    ) -> Result<MutationResult, SubmitError> {
        let limits = self.read().limits;
        crate::package::check_structure_with_limits(
            txs,
            usize::try_from(limits.cluster_count).unwrap_or(usize::MAX),
            limits.cluster_size_vbytes.saturating_mul(4),
        )?;
        self.submit_package_atomic(txs, AdmissionOrigin::Snapshot, None, time, chain)
    }

    pub fn submit_peer_package(
        &self,
        txs: &[Tx],
        source: PeerToken,
        time: u64,
        chain: &dyn AdmissionChain,
    ) -> Result<MutationResult, SubmitError> {
        let txs = ancestors_in_topological_order(txs);
        crate::package::check_structure(&txs)?;
        check_ancestor_shape(&txs)?;
        let shared: Vec<Arc<Tx>> = match txs {
            Cow::Owned(txs) => txs.into_iter().map(Arc::new).collect(),
            Cow::Borrowed(txs) => txs.iter().map(|tx| Arc::new(tx.clone())).collect(),
        };
        self.submit_package_atomic(
            &shared,
            AdmissionOrigin::Peer(source),
            None,
            |_| time,
            chain,
        )
    }

    #[must_use]
    pub fn ancestor_package_wtxids(&self, tip: Wtxid) -> Option<Vec<Wtxid>> {
        self.read().ancestor_package_wtxids(&tip)
    }

    #[must_use]
    pub fn resident_package(&self, wtxids: &[Wtxid]) -> Option<Vec<Arc<Tx>>> {
        let pool = self.read();
        let mut bodies = Vec::with_capacity(wtxids.len());
        for wtxid in wtxids {
            bodies.push(Arc::clone(&pool.entry_by_wtxid(wtxid)?.tx));
        }
        Some(bodies)
    }

    #[must_use]
    pub fn ancestor_package_for_relay(
        &self,
        tip: Wtxid,
        last_inv_sequence: u64,
    ) -> Option<Vec<Wtxid>> {
        let pool = self.read();
        let wtxids = pool.ancestor_package_wtxids(&tip)?;
        for wtxid in &wtxids {
            let entry = pool.entry_by_wtxid(wtxid)?;
            pool.entry_by_txid_for_relay(&entry.txid, last_inv_sequence)?;
        }
        Some(wtxids)
    }

    #[must_use]
    pub fn package_for_relay(
        &self,
        wtxids: &[Wtxid],
        last_inv_sequence: u64,
    ) -> Option<Vec<Arc<Tx>>> {
        let pool = self.read();
        wtxids
            .iter()
            .map(|wtxid| {
                let entry = pool.entry_by_wtxid(wtxid)?;
                pool.entry_by_txid_for_relay(&entry.txid, last_inv_sequence)
                    .map(|entry| Arc::clone(&entry.tx))
            })
            .collect()
    }

    fn submit_package_atomic(
        &self,
        txs: &[Arc<Tx>],
        origin: AdmissionOrigin,
        max_rate: Option<u64>,
        time: impl Fn(&Tx) -> u64,
        chain: &dyn AdmissionChain,
    ) -> Result<MutationResult, SubmitError> {
        let attempt =
            self.submit_package_attempt(txs, origin, max_rate, time, chain, PackagePass::Atomic)?;
        if let Some(error) = attempt.error {
            return Err(error);
        }
        Ok(attempt.mutation)
    }

    fn submit_package_attempt(
        &self,
        txs: &[Arc<Tx>],
        origin: AdmissionOrigin,
        max_rate: Option<u64>,
        time: impl Fn(&Tx) -> u64,
        chain: &dyn AdmissionChain,
        pass: PackagePass,
    ) -> Result<PackageAttempt, SubmitError> {
        let mode = match pass {
            PackagePass::Atomic => AdmissionMode::PackageSubmit,
            _ => AdmissionMode::PackageRpcSubmit(max_rate.filter(|rate| *rate != 0)),
        };
        'attempt: for _ in 0..MAX_ADMISSION_RETRIES {
            let Some(generation) = AdmissionFence::Stable.current(self) else {
                continue;
            };
            let (pending, sequence, stamp, inputs, mut results) = {
                let pool = self.read();
                let pending: Vec<Arc<Tx>> = txs
                    .iter()
                    .filter(|tx| !pool.contains_txid(&tx.txid()))
                    .map(Arc::clone)
                    .collect();
                let sequence = pool.sequence_number();
                if self
                    .check_admission_state(
                        &pool,
                        generation,
                        sequence,
                        AdmissionFence::Stable,
                        None,
                    )
                    .is_err()
                {
                    continue;
                }
                let results = txs
                    .iter()
                    .map(|tx| {
                        pool.entry_by_txid(&tx.txid()).map_or(
                            PackageTxResult::Unvalidated,
                            |entry| {
                                if entry.wtxid == tx.wtxid() {
                                    PackageTxResult::Accepted {
                                        vsize: entry.vsize,
                                        base_fee: entry.fee,
                                        effective_fee_rate: None,
                                        effective_includes: Vec::new(),
                                    }
                                } else {
                                    PackageTxResult::DifferentWitness(entry.wtxid)
                                }
                            },
                        )
                    })
                    .collect::<Vec<_>>();
                if pending.is_empty() {
                    return Ok(PackageAttempt {
                        mutation: MutationResult::empty(),
                        results,
                        error: None,
                        package_error: None,
                    });
                }
                let inputs = pending
                    .iter()
                    .map(|tx| resolve_mempool_inputs(&pool, tx))
                    .collect();
                (pending, sequence, pool.policy_stamp(), inputs, results)
            };
            let Some(mut requests) = batch_requests(
                &pending,
                inputs,
                chain,
                max_rate,
                0,
                origin,
                (generation, sequence),
                mode,
            ) else {
                continue;
            };
            for request in &mut requests {
                request.time = time(&request.tx);
            }
            let pending: Vec<_> = requests
                .iter()
                .map(|request| (*request.tx).clone())
                .collect();
            let (mut prepared, checks, plan) = {
                let pool = self.read();
                if self
                    .check_admission_state(
                        &pool,
                        generation,
                        sequence,
                        AdmissionFence::Stable,
                        Some(stamp),
                    )
                    .is_err()
                {
                    continue;
                }
                if pending.is_empty() {
                    return Ok(PackageAttempt {
                        mutation: MutationResult::empty(),
                        results,
                        error: None,
                        package_error: None,
                    });
                }
                let prepared: Vec<_> = requests
                    .iter()
                    .map(|request| {
                        Self::prepare_admission(
                            &pool,
                            request,
                            mode,
                            AdmissionFence::Stable,
                            self.engine(),
                        )
                    })
                    .collect();
                let entries = crate::package::package_entries(&requests, &prepared);
                let checks =
                    crate::package::capture_submission_checks(&pool, &pending, &entries, mode);
                let plan =
                    pass.conflicts(txs.len(), &pending, &prepared)
                        .and_then(|(direct, sibling)| {
                            pool.capture_package(entries, unix_time_secs(), direct, sibling)
                        });
                (prepared, checks, plan)
            };
            let plan = plan.and_then(|inputs| inputs.verify());
            let aggregate_error = plan.as_ref().err().copied();
            let facts = crate::package::finish_package(
                &pending,
                &requests,
                &mut prepared,
                Some(checks),
                aggregate_error,
                mode,
                self.script_cache(),
            );
            let verdict = facts
                .package_error
                .map(crate::AdmitError::Policy)
                .or_else(|| {
                    facts.results.iter().zip(&prepared).find_map(|(row, job)| {
                        row.reject_reason.map(|reason| {
                            job.rejection
                                .map_or(crate::AdmitError::Policy(reason), |(error, _)| error)
                        })
                    })
                });
            let cache_keys: Vec<_> = prepared
                .iter()
                .filter_map(|job| job.script_cache_key)
                .collect();
            let effective_rate = plan.as_ref().ok().and_then(|plan| plan.effective_fee_rate);
            let includes: Vec<_> = pending.iter().map(Tx::wtxid).collect();
            for ((tx, row), job) in pending.iter().zip(&facts.results).zip(&prepared) {
                if let Some(index) = txs.iter().position(|original| original.txid() == tx.txid()) {
                    results[index] = if let Some(reason) = row.reject_reason {
                        PackageTxResult::Rejected(match job.rejection {
                            Some((crate::AdmitError::Consensus, _)) => SubmitError::Consensus,
                            _ => SubmitError::Policy(reason),
                        })
                    } else if let Some(reason) = facts.package_error
                        && (pending.last().is_some_and(|last| last.txid() == row.txid)
                            || !job.package_conflicts().0.is_empty())
                    {
                        PackageTxResult::Rejected(reason.into())
                    } else if verdict.is_none() {
                        PackageTxResult::Accepted {
                            vsize: row.vsize,
                            base_fee: row.base_fee.unwrap_or(0),
                            effective_fee_rate: effective_rate,
                            effective_includes: includes.clone(),
                        }
                    } else {
                        PackageTxResult::Unvalidated
                    };
                }
            }
            let result = self.commit(
                origin,
                |pool, lifecycle| {
                    self.check_admission_state(
                        pool,
                        generation,
                        sequence,
                        AdmissionFence::Stable,
                        Some(stamp),
                    )?;
                    if let Some(error) = verdict {
                        self.record_peer_package_refusal(
                            pool,
                            &mut *lifecycle,
                            &requests,
                            &prepared,
                        );
                        return Err(error);
                    }
                    let plan = plan.map_err(crate::AdmitError::Policy)?;
                    let replaced: Vec<_> = plan
                        .change
                        .replaced_entries(pool)
                        .map(|entry| (entry.txid, entry.wtxid, Arc::clone(&entry.tx)))
                        .collect();
                    pool.commit_package(plan)
                        .inspect(|_| {
                            if crate::rbf::FeeEstimation::from_origin(&origin)
                                == crate::rbf::FeeEstimation::Estimate
                            {
                                pool.record_package_arrival(&facts.results);
                            }
                            self.retain_replaced(&replaced);
                        })
                        .map_err(|error| match error {
                            crate::MempoolError::StalePolicy => crate::AdmitError::MempoolChanged,
                            other => crate::AdmitError::Policy(other.into()),
                        })
                },
                |result| Some(result),
                || crate::AdmitError::DeliveryQueueFull,
            );
            match result {
                Ok(result) => {
                    if let Some(cache) = self.script_cache() {
                        for (wtxid, flags) in cache_keys {
                            cache.insert(wtxid, flags);
                        }
                    }
                    let admitted: Vec<_> = pending.iter().map(Tx::txid).collect();
                    let error = self
                        .check_admitted_residency(origin, AdmissionFence::Stable, &admitted)
                        .err();
                    if let Some(error) = error {
                        results.fill(PackageTxResult::Rejected(error));
                    }
                    return Ok(PackageAttempt {
                        mutation: result,
                        results,
                        error,
                        package_error: None,
                    });
                }
                Err(crate::AdmitError::GenerationChanged | crate::AdmitError::MempoolChanged) => {
                    continue 'attempt;
                }
                Err(error) => {
                    let error = match error {
                        crate::AdmitError::Policy(reason) => SubmitError::Policy(reason),
                        crate::AdmitError::DeliveryQueueFull => SubmitError::RetryExhausted,
                        _ => SubmitError::Consensus,
                    };
                    if txs.len() == 1 {
                        results[0] = PackageTxResult::Rejected(error);
                    }
                    return Ok(PackageAttempt {
                        mutation: MutationResult::empty(),
                        results,
                        error: Some(error),
                        package_error: facts.package_error,
                    });
                }
            }
        }
        Err(SubmitError::RetryExhausted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{p2sh_true_script, true_redeem_script_sig};
    use crate::{
        ChainAdmissionSnapshot, Mempool, MempoolLimits, MempoolObserver, MutationEnvelope,
    };
    use bitcoin::hashes::{Hash as _, sha256};
    use bitcoin_rs_consensus::ValidationEngine;
    use bitcoin_rs_consensus::primitives::{
        Amount, Hash256, LockTime, OutPoint, PeerEndpoint, Script, Sequence, TxIn, TxOut, Witness,
    };

    type TestResult = Result<(), crate::test_error::TestError>;

    #[derive(Default)]
    struct Seen(parking_lot::Mutex<Vec<MutationEnvelope>>);

    impl MempoolObserver for Seen {
        fn on_mutation(&self, envelope: &MutationEnvelope) {
            self.0.lock().push(envelope.clone());
        }
    }

    struct Coins(Vec<(OutPoint, TxOut)>);

    impl AdmissionChain for Coins {
        fn is_confirmed(&self, _txid: Txid) -> Option<bool> {
            Some(false)
        }
        fn snapshot(&self, _: &Tx) -> Option<ChainAdmissionSnapshot> {
            Some(ChainAdmissionSnapshot {
                prevouts: self.0.clone(),
                height: 200,
                csv_active: true,
                ..ChainAdmissionSnapshot::default()
            })
        }
    }

    fn source() -> PeerToken {
        let endpoint = PeerEndpoint::Ip(core::net::SocketAddr::from(([127, 0, 0, 1], 8333)));
        PeerToken {
            endpoint: Some(endpoint),
            addr: Some(endpoint),
            connection_id: 7,
        }
    }

    fn coin(tag: u32) -> OutPoint {
        let mut bytes = [0_u8; 32];
        bytes[..4].copy_from_slice(&tag.to_le_bytes());
        OutPoint::new(Txid(Hash256::from_le_bytes(&bytes)), 0)
    }

    fn funded(tags: &[u32]) -> Coins {
        Coins(
            tags.iter()
                .map(|tag| {
                    (
                        coin(*tag),
                        TxOut {
                            value: Amount::from_sat(100_000),
                            script_pubkey: Script::from_bytes(p2sh_true_script()),
                        },
                    )
                })
                .collect(),
        )
    }

    fn output(value: u64) -> TxOut {
        let hash = sha256::Hash::hash(&[0x51]);
        TxOut {
            value: Amount::from_sat(value),
            script_pubkey: Script::from_bytes(
                [vec![0, 32], hash.to_byte_array().to_vec()].concat(),
            ),
        }
    }

    fn spend_coins(inputs: &[OutPoint], outputs: &[u64]) -> Tx {
        spend_with(inputs, outputs, &true_redeem_script_sig(), &Witness::new())
    }

    fn spend_outputs(inputs: &[OutPoint], outputs: &[u64]) -> Tx {
        spend_with(inputs, outputs, &[], &Witness::from_stack(vec![vec![0x51]]))
    }

    fn spend_with(
        inputs: &[OutPoint],
        outputs: &[u64],
        script_sig: &[u8],
        witness: &Witness,
    ) -> Tx {
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: inputs
                .iter()
                .map(|outpoint| TxIn {
                    previous_output: *outpoint,
                    sequence: Sequence::MAX,
                    script_sig: Script::from_bytes(script_sig.to_vec()),
                    witness: witness.clone(),
                })
                .collect(),
            outputs: outputs.iter().copied().map(output).collect(),
        }
    }

    fn gateway(min_relay: u64, observer: Option<Arc<dyn MempoolObserver>>) -> MempoolGateway {
        MempoolGateway::new(
            Arc::new(parking_lot::RwLock::new(Mempool::new(MempoolLimits {
                min_relay_fee_sat_per_kvb: min_relay,
                ..MempoolLimits::default()
            }))),
            observer.map(|observer| (observer, crate::BodyInterest::Metadata)),
            ValidationEngine::Native,
            None,
        )
    }

    fn txids(result: &MutationResult) -> Vec<Hash256> {
        result.changes.iter().map(|change| change.txid).collect()
    }

    fn ids(txs: &[Tx]) -> Vec<Hash256> {
        txs.iter().map(|tx| Hash256::from(tx.txid())).collect()
    }

    // MPL-01, MPL-04
    #[test]
    fn stop_waits_for_single_and_package_writers_past_the_final_check() -> TestResult {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let bound = Duration::from_secs(2);
        for count in [1, 2] {
            let observer = Arc::new(Seen::default());
            let gateway = gateway(1_000, Some(observer.clone()));
            let chain = funded(&[1]);
            let mut txs = chain_of(count);
            let expected = ids(&txs);
            let committed =
                std::thread::scope(|scope| -> Result<_, crate::test_error::TestError> {
                    let (armed, gate) = mpsc::sync_channel(1);
                    let (finished, done) = mpsc::sync_channel(1);
                    let (gateway, chain) = (&gateway, &chain);
                    let writer = scope.spawn(move || {
                        let pause = bitcoin_rs_consensus::test_gate::arm("mempool::before_install");
                        assert!(armed.send(pause).is_ok());
                        let now = unix_time_secs();
                        if count == 1 {
                            gateway.submit_local_transaction(
                                Arc::new(txs.remove(0)),
                                LocalOrigin::Rpc,
                                None,
                                now,
                                chain,
                            )
                        } else {
                            gateway.submit_local_package(txs, LocalOrigin::Rpc, None, now, chain)
                        }
                    });
                    let gate = gate.recv_timeout(bound)?;
                    assert!(
                        gate.wait_reached(bound).is_ok(),
                        "writer missed the final check"
                    );
                    scope.spawn(move || {
                        gateway.stop_admission();
                        let _ = finished.send(());
                    });
                    let deadline = Instant::now() + bound;
                    while gateway.admission_generation().is_some() {
                        assert!(Instant::now() < deadline, "admission never closed");
                        std::thread::yield_now();
                    }
                    let early = done.recv_timeout(Duration::from_millis(50));
                    drop(gate);
                    let committed = writer.join().map_err(|_| "writer panicked")??;
                    assert_eq!(
                        early,
                        Err(mpsc::RecvTimeoutError::Timeout),
                        "stop returned before the verified writer installed its transactions"
                    );
                    done.recv_timeout(bound)?;
                    Ok(committed)
                })?;
            assert_eq!(txids(&committed), expected);
            assert_eq!(gateway.read().sequence_number(), u64::try_from(count)?);
            let seen = observer.0.lock();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].result, committed);
        }
        Ok(())
    }

    // MPL-04
    #[test]
    fn stop_does_not_wait_for_a_writer_queued_behind_a_pool_reader() -> TestResult {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        let gateway = gateway(1_000, None);
        let bound = Duration::from_secs(2);
        std::thread::scope(|scope| -> TestResult {
            let reader = gateway.read();
            let writer = scope.spawn(|| {
                gateway.submit_local_package(
                    chain_of(2),
                    LocalOrigin::Rpc,
                    None,
                    unix_time_secs(),
                    &funded(&[1]),
                )
            });
            let deadline = Instant::now() + bound;
            while gateway.pool.try_read().is_some() {
                assert!(
                    Instant::now() < deadline,
                    "writer did not wait for the pool"
                );
                std::thread::yield_now();
            }
            let (finished, done) = mpsc::sync_channel(1);
            let gateway = &gateway;
            scope.spawn(move || {
                gateway.stop_admission();
                let _ = finished.send(());
            });
            let stopped = done.recv_timeout(bound);
            drop(reader);
            stopped?;
            assert_eq!(
                writer.join().map_err(|_| "writer panicked")?,
                Err(SubmitError::RetryExhausted)
            );
            Ok(())
        })?;
        assert!(gateway.read().is_empty());
        assert_eq!(gateway.read().sequence_number(), 0);
        Ok(())
    }

    // MPL-04
    #[test]
    fn stopped_admission_cannot_install_a_package_from_in_flight_chain_facts() -> TestResult {
        struct ClosingView<'a> {
            gateway: &'a MempoolGateway,
            coins: Coins,
        }
        impl AdmissionChain for ClosingView<'_> {
            fn snapshot(&self, tx: &Tx) -> Option<ChainAdmissionSnapshot> {
                let snapshot = self.coins.snapshot(tx);
                self.gateway.stop_admission();
                snapshot
            }

            fn is_confirmed(&self, txid: Txid) -> Option<bool> {
                self.coins.is_confirmed(txid)
            }
        }

        let observer = Arc::new(Seen::default());
        let stopped = gateway(1_000, Some(observer.clone()));
        let chain = ClosingView {
            gateway: &stopped,
            coins: funded(&[1]),
        };
        let now = unix_time_secs();
        let package = chain_of(2);
        let open = gateway(1_000, None);
        let accepted =
            open.submit_local_package(package.clone(), LocalOrigin::Rpc, None, now, &chain.coins)?;
        assert_eq!(txids(&accepted), ids(&package));
        let sequence = stopped.read().sequence_number();
        let result = stopped.submit_local_package(package, LocalOrigin::Rpc, None, now, &chain);
        assert_eq!(result, Err(SubmitError::RetryExhausted));
        assert!(stopped.read().is_empty());
        assert_eq!(stopped.read().sequence_number(), sequence);
        assert!(observer.0.lock().is_empty());
        Ok(())
    }

    #[test]
    fn rpc_package_accepts_twenty_four_parents_but_not_a_chain() -> TestResult {
        let gateway = gateway(1_000, None);
        let tags: Vec<u32> = (1..=24).collect();
        let chain = funded(&tags);
        let mut txs: Vec<_> = tags
            .iter()
            .rev()
            .map(|tag| spend_coins(&[coin(*tag)], &[100_000]))
            .collect();
        let inputs: Vec<_> = txs.iter().map(|tx| OutPoint::new(tx.txid(), 0)).collect();
        txs.push(spend_outputs(&inputs, &[2_390_000]));
        let now = unix_time_secs();
        assert_eq!(
            gateway.submit_rpc_package(&chain_of(3), None, now, &chain),
            Err(AcceptanceRejectReason::PackageTopology.into())
        );
        assert_eq!(
            gateway.submit_rpc_package(&chain_of(26), None, now, &chain),
            Err(AcceptanceRejectReason::PackageCount.into())
        );
        assert!(gateway.read().is_empty());
        let result = gateway.submit_rpc_package(&txs, None, now, &chain)?;
        assert_eq!(gateway.read().len(), 25);
        let includes: Vec<_> = txs.iter().map(Tx::wtxid).collect();
        assert!(result.tx_results.iter().all(|row| matches!(
            row,
            PackageTxResult::Accepted {
                effective_includes,
                ..
            } if *effective_includes == includes
        )));
        Ok(())
    }

    #[test]
    fn rpc_package_zero_floor_dust_waits_for_a_valid_spend() -> TestResult {
        let gateway = gateway(0, None);
        let chain = funded(&[1]);
        let parent = spend_coins(&[coin(1)], &[100_000, 0]);
        let spend = OutPoint::new(parent.txid(), 0);
        let anchor = OutPoint::new(parent.txid(), 1);
        let now = unix_time_secs();
        let alone =
            gateway.submit_rpc_package(core::slice::from_ref(&parent), None, now, &chain)?;
        assert_eq!(
            alone.tx_results,
            vec![PackageTxResult::Rejected(
                AcceptanceRejectReason::MissingEphemeralSpends.into()
            )]
        );
        let missing = spend_outputs(&[spend], &[97_000]);
        let refused = gateway.submit_rpc_package(&[parent.clone(), missing], None, now, &chain)?;
        assert_eq!(
            refused.package_error,
            Some(AcceptanceRejectReason::MissingEphemeralSpends)
        );
        assert_eq!(gateway.read().sequence_number(), 0);
        let child = spend_outputs(&[spend, anchor], &[97_000]);
        let accepted = gateway.submit_rpc_package(&[parent, child], None, now, &chain)?;
        assert_eq!(accepted.package_error, None);
        assert_eq!(gateway.read().len(), 2);
        Ok(())
    }

    // POL-03, POL-05
    #[test]
    fn rpc_package_reconsiders_a_cluster_refusal_that_the_child_relieves() -> TestResult {
        let gateway = gateway(0, None);
        gateway.pool.write().limits.cluster_count = 3;
        let chain = funded(&[1]);
        let now = unix_time_secs();
        let root = spend_coins(&[coin(1)], &[50_000, 49_000]);
        let branch_parent = spend_outputs(&[OutPoint::new(root.txid(), 0)], &[49_000]);
        let branch_child = spend_outputs(&[OutPoint::new(branch_parent.txid(), 0)], &[48_000]);
        for tx in [&root, &branch_parent, &branch_child] {
            gateway.insert_entry(
                AdmissionOrigin::Rpc,
                crate::MempoolEntry::new(
                    Arc::new(tx.clone()),
                    u32::try_from(tx.vsize())?,
                    1_000,
                    now,
                    0,
                    0,
                ),
            )?;
        }
        let parent = spend_outputs(&[OutPoint::new(root.txid(), 1)], &[49_000, 0]);
        let child = spend_outputs(
            &[
                OutPoint::new(parent.txid(), 1),
                OutPoint::new(root.txid(), 0),
            ],
            &[45_000],
        );

        let result =
            gateway.submit_rpc_package(&[parent.clone(), child.clone()], None, now, &chain)?;

        assert_eq!(result.package_error, None);
        assert!(
            result
                .tx_results
                .iter()
                .all(|row| matches!(row, PackageTxResult::Accepted { .. })),
            "{result:?}"
        );
        assert_eq!(
            result.replaced_transactions,
            vec![branch_parent.txid(), branch_child.txid()]
        );
        let pool = gateway.read();
        assert!(pool.contains_txid(&root.txid()));
        assert!(pool.contains_txid(&parent.txid()));
        assert!(pool.contains_txid(&child.txid()));
        assert!(!pool.contains_txid(&branch_parent.txid()));
        assert!(!pool.contains_txid(&branch_child.txid()));
        assert_eq!(pool.len(), 3);
        Ok(())
    }

    // API-10, POL-02
    #[test]
    fn rpc_replacement_receipts_survive_reentrant_clear() -> TestResult {
        use crate::mutation::{MutationOutcome, RemovalReason};
        use alloc::sync::Weak;
        use std::sync::OnceLock;

        #[derive(Default)]
        struct ClearOnReplacement(OnceLock<Weak<MempoolGateway>>);

        impl MempoolObserver for ClearOnReplacement {
            fn on_mutation(&self, envelope: &MutationEnvelope) {
                if envelope.result.changes.iter().any(|change| {
                    change.outcome == MutationOutcome::Removed(RemovalReason::Replaced)
                }) && let Some(gateway) = self.0.get().and_then(Weak::upgrade)
                {
                    let _ = gateway.clear(AdmissionOrigin::Rpc);
                }
            }
        }

        let chain = funded(&[1]);
        let now = unix_time_secs();
        let old = chain_of(2);
        let single = spend_coins(&[coin(1)], &[90_000]);
        let parent = spend_coins(&[coin(1)], &[100_000]);
        let child = spend_outputs(&[OutPoint::new(parent.txid(), 0)], &[88_000]);
        let full = SubmitError::Policy(AcceptanceRejectReason::Mempool(crate::MempoolError::Full));
        for incoming in [vec![single], vec![parent, child]] {
            let observer = Arc::new(ClearOnReplacement::default());
            let gateway = Arc::new(gateway(1_000, Some(observer.clone())));
            assert!(observer.0.set(Arc::downgrade(&gateway)).is_ok());
            let submit_victims = || -> TestResult {
                gateway.submit_rpc_package(&old, None, now, &chain)?;
                let pool = gateway.read();
                assert!(old.iter().all(|tx| pool.contains_txid(&tx.txid())));
                Ok(())
            };
            submit_victims()?;

            let result = gateway.submit_rpc_package(&incoming, None, now, &chain)?;
            assert!(gateway.read().is_empty());
            assert_eq!(result.package_error, None);
            assert_eq!(
                result.tx_results,
                vec![PackageTxResult::Rejected(full); incoming.len()]
            );
            assert_eq!(
                result.replaced_transactions,
                vec![old[0].txid(), old[1].txid()]
            );

            submit_victims()?;
            assert_eq!(
                gateway.submit_local_package(incoming, LocalOrigin::Rpc, None, now, &chain),
                Err(full)
            );
            assert!(gateway.read().is_empty());
        }
        Ok(())
    }

    #[test]
    fn rpc_package_replacement_rolls_back_bad_child_and_reports_all_victims() -> TestResult {
        let gateway = gateway(1_000, None);
        let chain = funded(&[1]);
        let now = unix_time_secs();
        let old = chain_of(2);
        gateway.submit_rpc_package(&old, None, now, &chain)?;
        let before = gateway.read().sequence_number();
        let parent = spend_coins(&[coin(1)], &[96_000]);
        let child = spend_outputs(&[OutPoint::new(parent.txid(), 0)], &[90_000]);
        let mut bad = child.clone();
        bad.inputs[0].witness = Witness::from_stack(vec![vec![0x00]]);
        let failed = gateway.submit_rpc_package(&[parent.clone(), bad], None, now, &chain)?;
        assert_eq!(
            failed.tx_results[1],
            PackageTxResult::Rejected(SubmitError::Consensus)
        );
        assert!(failed.replaced_transactions.is_empty());
        assert_eq!(gateway.read().sequence_number(), before);
        assert!(
            old.iter()
                .all(|tx| gateway.read().contains_txid(&tx.txid()))
        );
        let result = gateway.submit_rpc_package(&[parent, child], None, now, &chain)?;
        assert_eq!(
            result.replaced_transactions,
            vec![old[0].txid(), old[1].txid()]
        );
        assert_eq!(gateway.read().len(), 2);
        assert!(
            old.iter()
                .all(|tx| !gateway.read().contains_txid(&tx.txid()))
        );
        Ok(())
    }

    #[test]
    fn rpc_package_truc_sibling_pays_for_its_eviction() -> TestResult {
        let gateway = gateway(1_000, None);
        let chain = funded(&[1]);
        let now = unix_time_secs();
        let mut parent = spend_coins(&[coin(1)], &[49_000, 49_000]);
        parent.version = 3;
        let child = |vout, value| {
            let mut tx = spend_outputs(&[OutPoint::new(parent.txid(), vout)], &[value]);
            tx.version = 3;
            tx
        };
        let old = child(0, 47_000);
        gateway.submit_rpc_package(&[parent.clone(), old.clone()], None, now, &chain)?;
        let refused =
            gateway.submit_rpc_package(&[parent.clone(), child(1, 48_000)], None, now, &chain)?;
        assert_eq!(
            refused.tx_results[1],
            PackageTxResult::Rejected(
                AcceptanceRejectReason::Replacement(crate::RbfError::SiblingAbsoluteFee).into()
            )
        );
        assert!(gateway.read().contains_txid(&old.txid()));
        let strong = child(1, 43_000);
        let accepted = gateway.submit_rpc_package(&[parent, strong.clone()], None, now, &chain)?;
        assert_eq!(accepted.replaced_transactions, vec![old.txid()]);
        assert!(gateway.read().contains_txid(&strong.txid()));
        assert_eq!(gateway.read().len(), 2);
        Ok(())
    }

    #[test]
    fn rpc_package_capacity_trims_only_the_lower_rate_chunk() -> TestResult {
        let gateway = gateway(1_000, None);
        let chain = funded(&[1, 2, 3]);
        let now = unix_time_secs();
        let cheap = spend_coins(&[coin(1)], &[99_000]);
        let dear = spend_coins(&[coin(2)], &[80_000]);
        for tx in [&cheap, &dear] {
            gateway.submit_rpc_package(core::slice::from_ref(tx), None, now, &chain)?;
        }
        let parent = spend_coins(&[coin(3)], &[100_000]);
        let child = spend_outputs(&[OutPoint::new(parent.txid(), 0)], &[90_000]);
        let target = gateway.read().dynamic_memory_usage()
            + crate::pool::entry_memory_usage(&child)
            + crate::pool::link_memory_usage(1, 2);
        gateway.pool.write().limits.max_total_bytes = target;
        let result =
            gateway.submit_rpc_package(&[parent.clone(), child.clone()], None, now, &chain)?;
        assert_eq!(result.package_error, None);
        assert!(result.replaced_transactions.is_empty());
        let pool = gateway.read();
        assert!(!pool.contains_txid(&cheap.txid()));
        assert!(pool.contains_txid(&dear.txid()));
        assert!(pool.contains_txid(&parent.txid()));
        assert!(pool.contains_txid(&child.txid()));
        assert_eq!(pool.dynamic_memory_usage(), target);
        assert!(pool.min_fee_sat_per_kvb(now) > 1_000);
        Ok(())
    }

    #[test]
    fn rpc_package_fee_increase_must_also_improve_the_diagram() -> TestResult {
        let gateway = gateway(1_000, None);
        let chain = funded(&[1]);
        let now = unix_time_secs();
        let old = spend_coins(&[coin(1)], &[96_000]);
        gateway.submit_rpc_package(core::slice::from_ref(&old), None, now, &chain)?;
        let parent = spend_coins(&[coin(1)], &[100_000]);
        let spend = OutPoint::new(parent.txid(), 0);
        let weak = spend_outputs(&[spend], &[95_000]);
        let refused = gateway.submit_rpc_package(&[parent.clone(), weak], None, now, &chain)?;
        assert_eq!(
            refused.package_error,
            Some(AcceptanceRejectReason::Replacement(
                crate::RbfError::InsufficientFeerateDiagram
            ))
        );
        assert_eq!(gateway.read().sequence_number(), 1);
        assert!(gateway.read().contains_txid(&old.txid()));
        let strong = spend_outputs(&[spend], &[88_000]);
        let result = gateway.submit_rpc_package(&[parent, strong], None, now, &chain)?;
        assert_eq!(result.replaced_transactions, vec![old.txid()]);
        assert_eq!(gateway.read().len(), 2);
        Ok(())
    }

    #[test]
    fn rpc_package_resident_parent_does_not_turn_wider_replacement_into_one_pair() -> TestResult {
        let gateway = gateway(1_000, None);
        let chain = funded(&[1, 2]);
        let now = unix_time_secs();
        let old = spend_coins(&[coin(1)], &[99_000]);
        let resident = spend_coins(&[coin(2)], &[99_000]);
        for tx in [&old, &resident] {
            gateway.submit_rpc_package(core::slice::from_ref(tx), None, now, &chain)?;
        }
        let replacement = spend_coins(&[coin(1)], &[100_000]);
        let child = spend_outputs(
            &[
                OutPoint::new(replacement.txid(), 0),
                OutPoint::new(resident.txid(), 0),
            ],
            &[175_000],
        );
        let result =
            gateway.submit_rpc_package(&[resident, replacement, child], None, now, &chain)?;
        assert_eq!(
            result.package_error,
            Some(AcceptanceRejectReason::MempoolConflict)
        );
        assert!(result.replaced_transactions.is_empty());
        assert!(gateway.read().contains_txid(&old.txid()));
        assert_eq!(gateway.read().sequence_number(), 2);
        Ok(())
    }

    fn chain_of(length: usize) -> Vec<Tx> {
        let mut txs: Vec<Tx> = Vec::with_capacity(length);
        let mut value = 100_000_u64;
        for index in 0..length {
            let input = txs
                .last()
                .map_or_else(|| coin(1), |previous| OutPoint::new(previous.txid(), 0));
            value -= 1_000;
            txs.push(if index > 0 {
                spend_outputs(&[input], &[value])
            } else {
                spend_coins(&[input], &[value])
            });
        }
        txs
    }

    // P2P-01
    #[test]
    fn package_serving_requires_every_members_admission_within_cutoff() -> TestResult {
        let gateway = gateway(1_000, None);
        let chain = chain_of(2);
        let parent = Arc::new(chain[0].clone());
        let child = Arc::new(chain[1].clone());
        gateway.insert_entry(
            AdmissionOrigin::Rpc,
            crate::MempoolEntry::new(Arc::clone(&parent), 100, 1_000, 1, 0, 0),
        )?;
        let cutoff = gateway.read().sequence_number();
        gateway.insert_entry(
            AdmissionOrigin::Rpc,
            crate::MempoolEntry::new(Arc::clone(&child), 100, 1_000, 1, 0, 0),
        )?;
        let sequence = gateway.read().sequence_number();
        let requested = [child.wtxid(), parent.wtxid(), child.wtxid()];

        assert!(gateway.resident_package(&requested).is_some());
        assert!(gateway.package_for_relay(&requested, cutoff).is_none());
        assert_eq!(
            gateway.ancestor_package_for_relay(child.wtxid(), cutoff),
            None
        );
        assert_eq!(
            gateway.ancestor_package_for_relay(parent.wtxid(), cutoff),
            Some(vec![parent.wtxid()])
        );
        let bodies = gateway
            .package_for_relay(&requested, sequence)
            .ok_or("announced package")?;
        assert_eq!(
            bodies.iter().map(|tx| tx.wtxid()).collect::<Vec<_>>(),
            requested
        );
        assert_eq!(
            gateway.ancestor_package_for_relay(child.wtxid(), sequence),
            Some(vec![parent.wtxid(), child.wtxid()])
        );
        assert_eq!(gateway.read().sequence_number(), sequence);
        assert_eq!(gateway.read().unbroadcast_transactions().count(), 2);
        Ok(())
    }

    #[test]
    fn peer_ancestor_package_commits_an_unpaid_chain_under_its_paying_subject() -> TestResult {
        let seen = Arc::new(Seen::default());
        let gateway = gateway(1_000, Some(seen.clone()));
        let chain = funded(&[1]);
        let grandparent = spend_coins(&[coin(1)], &[100_000]);
        let parent = spend_outputs(&[OutPoint::new(grandparent.txid(), 0)], &[100_000]);
        let subject = spend_outputs(&[OutPoint::new(parent.txid(), 0)], &[96_000]);
        let now = unix_time_secs();

        assert_eq!(
            gateway.submit_peer_package(
                &[grandparent.clone(), parent.clone()],
                source(),
                now,
                &chain
            ),
            Err(SubmitError::Policy(
                AcceptanceRejectReason::MinRelayFeeNotMet
            ))
        );
        assert!(gateway.read().is_empty());
        assert_eq!(gateway.orphan_count(), 0);
        assert_eq!(gateway.recent_rejects_count(), 0);
        assert!(seen.0.lock().is_empty());

        let package = vec![grandparent.clone(), parent.clone(), subject.clone()];
        let result = gateway.submit_peer_package(&package, source(), now, &chain)?;
        assert_eq!(txids(&result), ids(&package));
        assert_eq!(gateway.read().len(), 3);
        assert_eq!(
            seen.0.lock().as_slice(),
            &[MutationEnvelope {
                origin: AdmissionOrigin::Peer(source()),
                result,
                accepted_transactions: Vec::new(),
            }]
        );
        assert_eq!(
            gateway.ancestor_package_wtxids(subject.wtxid()),
            Some(vec![grandparent.wtxid(), parent.wtxid(), subject.wtxid()])
        );
        assert_eq!(
            gateway.ancestor_package_wtxids(grandparent.wtxid()),
            Some(vec![grandparent.wtxid()])
        );
        let outsider = spend_coins(&[coin(2)], &[100_000]);
        assert_eq!(gateway.ancestor_package_wtxids(outsider.wtxid()), None);

        let requested = [subject.wtxid(), grandparent.wtxid(), subject.wtxid()];
        let bodies = gateway
            .resident_package(&requested)
            .ok_or("every member is resident")?;
        assert_eq!(
            bodies.iter().map(|tx| tx.wtxid()).collect::<Vec<_>>(),
            requested
        );
        assert!(
            gateway
                .resident_package(&[grandparent.wtxid(), outsider.wtxid()])
                .is_none()
        );
        assert!(
            gateway
                .resident_package(&[])
                .is_some_and(|bodies| bodies.is_empty())
        );

        assert!(
            gateway
                .submit_peer_package(&package, source(), now, &chain)?
                .is_empty()
        );
        assert_eq!(seen.0.lock().len(), 1);
        Ok(())
    }

    #[test]
    fn peer_package_keeps_the_senders_order_where_the_local_path_sorts() -> TestResult {
        let chain = funded(&[1, 2]);
        let mut parents = [
            spend_coins(&[coin(1)], &[100_000]),
            spend_coins(&[coin(2)], &[100_000]),
        ];
        parents.sort_by_key(Tx::txid);
        let subject = spend_outputs(
            &[
                OutPoint::new(parents[0].txid(), 0),
                OutPoint::new(parents[1].txid(), 0),
            ],
            &[196_000],
        );
        let descending = vec![parents[1].clone(), parents[0].clone(), subject.clone()];
        let ascending = vec![parents[0].clone(), parents[1].clone(), subject];
        let now = unix_time_secs();

        let peer = gateway(1_000, None);
        let result = peer.submit_peer_package(&descending, source(), now, &chain)?;
        assert_eq!(txids(&result), ids(&descending));

        let local = gateway(1_000, None);
        let result = local.submit_local_package(descending, LocalOrigin::Rpc, None, now, &chain)?;
        assert_eq!(txids(&result), ids(&ascending));
        Ok(())
    }

    #[test]
    fn peer_package_admits_ancestors_the_sender_did_not_sort() -> TestResult {
        let chain = funded(&[1]);
        let grandparent = spend_coins(&[coin(1)], &[100_000]);
        let parent = spend_outputs(&[OutPoint::new(grandparent.txid(), 0)], &[98_000]);
        let subject = spend_outputs(&[OutPoint::new(parent.txid(), 0)], &[96_000]);
        let unsorted = vec![parent.clone(), grandparent.clone(), subject.clone()];

        let peer = gateway(1_000, None);
        let result = peer.submit_peer_package(&unsorted, source(), unix_time_secs(), &chain)?;
        assert_eq!(txids(&result), ids(&[grandparent, parent, subject]));
        Ok(())
    }

    #[test]
    fn peer_package_structure_failures_touch_nothing() -> TestResult {
        let seen = Arc::new(Seen::default());
        let gateway = gateway(0, Some(seen.clone()));
        let chain = funded(&[1, 2]);
        let parent = spend_coins(&[coin(1)], &[100_000]);
        let child = spend_outputs(&[OutPoint::new(parent.txid(), 0)], &[96_000]);
        let unrelated = spend_coins(&[coin(2)], &[100_000]);
        let oversized: Vec<_> = (10..=10 + u32::try_from(crate::standardness::MAX_PACKAGE_COUNT)?)
            .map(|tag| spend_coins(&[coin(tag)], &[100_000]))
            .collect();
        assert_eq!(oversized.len(), crate::standardness::MAX_PACKAGE_COUNT + 1);
        let cases = [
            (vec![], AcceptanceRejectReason::PackageCount),
            (oversized, AcceptanceRejectReason::PackageCount),
            (
                vec![child.clone(), parent.clone()],
                AcceptanceRejectReason::PackageOrder,
            ),
            (
                vec![parent.clone(), parent.clone()],
                AcceptanceRejectReason::PackageDuplicates,
            ),
            (
                vec![parent.clone(), unrelated.clone()],
                AcceptanceRejectReason::PackageTopology,
            ),
            (
                vec![parent, child, unrelated],
                AcceptanceRejectReason::PackageTopology,
            ),
        ];
        let sequence = gateway.read().sequence_number();
        for (txs, reason) in cases {
            assert_eq!(
                gateway.submit_peer_package(&txs, source(), 1, &chain),
                Err(SubmitError::Policy(reason))
            );
        }
        assert!(gateway.read().is_empty());
        assert_eq!(gateway.read().sequence_number(), sequence);
        assert!(seen.0.lock().is_empty());
        assert_eq!(gateway.orphan_count(), 0);
        assert_eq!(gateway.recent_rejects_count(), 0);
        Ok(())
    }

    #[test]
    fn refused_peer_package_rolls_back_and_caches_only_the_member_it_refused() -> TestResult {
        let seen = Arc::new(Seen::default());
        let gateway = gateway(0, Some(seen.clone()));
        let chain = funded(&[1]);
        let parent = spend_coins(&[coin(1)], &[100_000]);
        let child = spend_outputs(&[OutPoint::new(parent.txid(), 0)], &[96_000]);
        let mut inflating = child.clone();
        inflating.outputs[0].value = Amount::from_sat(200_000);
        let sequence = gateway.read().sequence_number();
        let now = unix_time_secs();

        assert_eq!(
            gateway.submit_peer_package(
                &[parent.clone(), inflating.clone()],
                source(),
                now,
                &chain
            ),
            Err(SubmitError::Consensus)
        );
        assert!(gateway.read().is_empty());
        assert_eq!(gateway.read().sequence_number(), sequence);
        assert!(seen.0.lock().is_empty());
        assert!(gateway.is_rejected(Hash256::from(inflating.wtxid())));
        assert!(!gateway.is_rejected(Hash256::from(parent.wtxid())));
        assert_eq!(gateway.recent_rejects_count(), 1);
        assert_eq!(gateway.orphan_count(), 0);

        let result = gateway.submit_peer_package(&[parent, child], source(), now, &chain)?;
        assert_eq!(result.len(), 2);
        assert_eq!(seen.0.lock().len(), 1);
        Ok(())
    }

    #[test]
    fn peer_package_with_an_unavailable_input_holds_the_orphan_and_reports_the_first_refusal() {
        let seen = Arc::new(Seen::default());
        let gateway = gateway(0, Some(seen.clone()));
        let chain = funded(&[1]);
        let parent = spend_coins(&[coin(1)], &[100_000]);
        let orphaned = spend_outputs(&[OutPoint::new(parent.txid(), 0), coin(9)], &[96_000]);
        let sequence = gateway.read().sequence_number();

        assert_eq!(
            gateway.submit_peer_package(
                &[parent, orphaned.clone()],
                source(),
                unix_time_secs(),
                &chain
            ),
            Err(SubmitError::Policy(AcceptanceRejectReason::MissingInputs))
        );
        assert!(gateway.read().is_empty());
        assert_eq!(gateway.read().sequence_number(), sequence);
        assert!(seen.0.lock().is_empty());
        assert_eq!(gateway.orphan_count(), 1);
        assert_eq!(gateway.recent_rejects_count(), 0);
        assert!(gateway.have_tx(Hash256::from(orphaned.wtxid()), true));
        assert_eq!(gateway.ancestor_package_wtxids(orphaned.wtxid()), None);
        assert!(gateway.resident_package(&[orphaned.wtxid()]).is_none());

        let first = spend_outputs(&[coin(9)], &[100_000]);
        let second = spend_outputs(&[OutPoint::new(first.txid(), 0)], &[200_000]);
        let fresh = self::gateway(0, None);
        assert_eq!(
            fresh.submit_peer_package(&[first, second], source(), unix_time_secs(), &chain),
            Err(SubmitError::Policy(AcceptanceRejectReason::MissingInputs))
        );
        assert_eq!(fresh.orphan_count(), 1);
        assert_eq!(fresh.recent_rejects_count(), 0);
    }

    #[test]
    fn peer_package_admits_exactly_the_count_bound_atomically_and_serves_no_more() -> TestResult {
        let seen = Arc::new(Seen::default());
        let gateway = gateway(0, Some(seen.clone()));
        let chain = funded(&[1]);
        let count = crate::standardness::MAX_PACKAGE_COUNT;
        let txs = chain_of(count);
        let result = gateway.submit_peer_package(&txs, source(), unix_time_secs(), &chain)?;
        assert_eq!(txids(&result), ids(&txs));
        assert_eq!(seen.0.lock().len(), 1);
        assert_eq!(seen.0.lock()[0].result.len(), count);

        let tip = txs.last().ok_or("chain is not empty")?;
        let served = gateway
            .ancestor_package_wtxids(tip.wtxid())
            .ok_or("the 25-member package is servable")?;
        assert_eq!(
            served,
            txs.iter().map(Tx::wtxid).collect::<Vec<_>>(),
            "ancestors then the tip"
        );

        let next = spend_outputs(&[OutPoint::new(tip.txid(), 0)], &[74_000]);
        let extended = gateway.submit_peer_package(
            std::slice::from_ref(&next),
            source(),
            unix_time_secs(),
            &chain,
        )?;
        assert_eq!(extended.len(), 1);
        assert_eq!(gateway.ancestor_package_wtxids(next.wtxid()), None);
        assert_eq!(
            gateway
                .ancestor_package_wtxids(tip.wtxid())
                .map(|served| served.len()),
            Some(count)
        );

        let refused = self::gateway(0, None).submit_peer_package(
            &chain_of(count + 1),
            source(),
            unix_time_secs(),
            &chain,
        );
        assert_eq!(
            refused,
            Err(SubmitError::Policy(AcceptanceRejectReason::PackageCount))
        );
        Ok(())
    }
}
