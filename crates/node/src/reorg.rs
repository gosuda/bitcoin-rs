use std::sync::Arc;

use crate::chain_effects::ChainFollowers;
use bitcoin_rs_chain::chain::{InvalidationOutcome, NodeId};
pub use bitcoin_rs_chain::reorg::ReorgError;
use bitcoin_rs_chain::reorg::ReorgObserver;
use bitcoin_rs_chain::{ApplyError, Chainstate, ConnectOutcome, DisconnectOutcome};
use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Tx, Txid};
use hashbrown::HashSet;

const MAX_DISCONNECTED_TX_BYTES: usize = 20_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReorgRecoverySummary {
    pub collected_bytes: usize,
    pub candidate_count: usize,
    pub committed_count: usize,
    pub truncated: bool,
}

struct DisconnectedTxCollector {
    limit: usize,
    bytes: usize,
    candidate_count: usize,
    full: bool,
    txs: Vec<Arc<Tx>>,
}

impl DisconnectedTxCollector {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            bytes: 0,
            candidate_count: 0,
            full: false,
            txs: Vec::new(),
        }
    }

    fn collect(&mut self, block: &BlockImage, reconnected: &HashSet<Txid>) {
        if self.full {
            return;
        }
        for index in 0..block.tx_count() {
            let tx = block.tx(index).materialize();
            let coinbase = tx.inputs.len() == 1 && tx.inputs[0].previous_output.is_null();
            if reconnected.contains(&tx.txid()) || coinbase {
                continue;
            }
            let tx_size = tx.total_size();
            if self.bytes + tx_size > self.limit {
                self.full = true;
                return;
            }
            self.bytes += tx_size;
            self.candidate_count += 1;
            self.txs.push(Arc::new(tx));
        }
    }

    fn take_txs(&mut self) -> Vec<Arc<Tx>> {
        std::mem::take(&mut self.txs)
    }

    fn summary(&self, committed_count: usize) -> ReorgRecoverySummary {
        ReorgRecoverySummary {
            collected_bytes: self.bytes,
            candidate_count: self.candidate_count,
            committed_count,
            truncated: self.full,
        }
    }
}

fn metric_value(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

fn publish_reorg_recovery_summary(summary: ReorgRecoverySummary) {
    metrics::counter!("node.sync.reorg_recovery_summaries").increment(1);
    metrics::gauge!("node.sync.reorg_disconnected_tx_bytes")
        .set(metric_value(summary.collected_bytes));
    metrics::gauge!("node.sync.reorg_disconnected_tx_candidates")
        .set(metric_value(summary.candidate_count));
    metrics::gauge!("node.sync.reorg_disconnected_tx_committed")
        .set(metric_value(summary.committed_count));
    metrics::gauge!("node.sync.reorg_disconnected_tx_truncated").set(if summary.truncated {
        1.0
    } else {
        0.0
    });
    if summary.truncated {
        log::warn!(
            "reorg transaction recovery truncated: collected_bytes={} candidates={} committed={}",
            summary.collected_bytes,
            summary.candidate_count,
            summary.committed_count
        );
    } else {
        log::info!(
            "reorg transaction recovery: collected_bytes={} candidates={} committed={}",
            summary.collected_bytes,
            summary.candidate_count,
            summary.committed_count
        );
    }
}

struct NodeReorgObserver<'a> {
    chain: &'a Chainstate,
    followers: &'a ChainFollowers,
    connected_body: &'a mut dyn FnMut(Hash256),
    reconnected: HashSet<Txid>,
    disconnected_txs: DisconnectedTxCollector,
    disconnected_blocks: usize,
    connect_failed: bool,
    mempool_change: Option<bitcoin_rs_mempool::ChainChangeGuard>,
}

impl<'a> NodeReorgObserver<'a> {
    fn new(
        chain: &'a Chainstate,
        followers: &'a ChainFollowers,
        connected_body: &'a mut dyn FnMut(Hash256),
    ) -> Self {
        Self {
            chain,
            followers,
            connected_body,
            reconnected: HashSet::new(),
            disconnected_txs: DisconnectedTxCollector::new(MAX_DISCONNECTED_TX_BYTES),
            disconnected_blocks: 0,
            connect_failed: false,
            mempool_change: None,
        }
    }

    fn switch_to_branch(
        &mut self,
        target: NodeId,
        staged_body: impl FnMut(Hash256) -> Option<BlockImage>,
    ) -> Result<(), ReorgError> {
        let handles = self.chain;
        let outcome = bitcoin_rs_chain::reorg::switch_to_branch(
            handles,
            target,
            staged_body,
            self,
            |observer, outcome| settle_node_reorg(handles, observer, outcome),
        );
        settle_checkpoint_debt(handles, outcome)
    }
}

impl ReorgObserver for NodeReorgObserver<'_> {
    fn begin(&mut self) -> Result<(), ApplyError> {
        self.mempool_change = self.followers.begin_mempool_change()?;
        Ok(())
    }

    fn disconnected(&mut self, outcome: &DisconnectOutcome) {
        self.disconnected_blocks += 1;
        if let Some(index) = self.followers.derived_index()
            && let Some(parent) = self.chain.applied_tip_snapshot()
        {
            index.note_filter_disconnect(outcome, &parent);
        }
        self.followers.on_disconnect(outcome);
    }

    fn connected(&mut self, block: &BlockImage, outcome: &ConnectOutcome) {
        self.reconnected
            .extend((0..block.tx_count()).map(|tx| block.identity(tx).txid()));
        if self.followers.on_connect(block, outcome).is_err() {
            self.connect_failed = true;
        }
        (self.connected_body)(outcome.hash);
    }

    fn reconsider_disconnected(&mut self, block: &BlockImage) {
        self.disconnected_txs.collect(block, &self.reconnected);
    }
}

fn trim_after_reorg(
    gateway: &bitcoin_rs_mempool::MempoolGateway,
) -> Result<(), bitcoin_rs_mempool::MempoolError> {
    gateway.expire(
        bitcoin_rs_mempool::AdmissionOrigin::Reorg,
        bitcoin_rs_consensus::primitives::unix_time_secs(),
    )?;
    let max_bytes = gateway.max_total_bytes();
    if max_bytes == 0 || gateway.read().dynamic_memory_usage() <= max_bytes {
        return Ok(());
    }
    gateway
        .enforce_size_limit(bitcoin_rs_mempool::AdmissionOrigin::Reorg, max_bytes)
        .map(|_| ())
}

fn settle_node_reorg(
    handles: &Chainstate,
    observer: &mut NodeReorgObserver<'_>,
    outcome: core::result::Result<(), ReorgError>,
) -> core::result::Result<(), ReorgError> {
    let mempool_change = &mut observer.mempool_change;
    if outcome.as_ref().is_err_and(ReorgError::requires_recovery) {
        if observer.disconnected_blocks > 0 {
            publish_reorg_recovery_summary(observer.disconnected_txs.summary(0));
        }
        drop(mempool_change.take());
        return outcome;
    }

    let settlement_failed = (|| {
        if observer.disconnected_blocks == 0 {
            return observer.connect_failed
                || mempool_change
                    .take()
                    .is_some_and(|change| change.finish().is_err());
        }
        let mut settle_failed = observer.connect_failed;
        let mut committed_count = 0;
        if let (Some(change), Some(gateway)) = (
            mempool_change.as_ref(),
            observer.followers.mempool_gateway(),
        ) {
            let chain = bitcoin_rs_wire::context::ChainAdmissionView::new(
                handles.utxo_reader(),
                handles.applied_tip_reader(),
                handles.block_tree_reader(),
                handles.network(),
                handles.rule_profile(),
            );
            let reconsidered = !outcome
                .as_ref()
                .is_err_and(ReorgError::reconsideration_failed);
            if reconsidered {
                let candidates = observer.disconnected_txs.take_txs();
                committed_count = gateway
                    .reconsider_disconnected(
                        change,
                        &chain,
                        bitcoin_rs_consensus::primitives::unix_time_secs(),
                        candidates,
                    )
                    .len();
            }
            let commit_id = handles.durable_commit_id();
            if observer.connect_failed
                || gateway.remove_for_reorg(change, &chain, commit_id).is_err()
                || (reconsidered && trim_after_reorg(gateway.as_ref()).is_err())
            {
                settle_failed = true;
            } else if let Some(tip) = handles.applied_tip_snapshot() {
                observer
                    .followers
                    .epoch()
                    .advance((*tip).clone(), commit_id);
                observer.followers.mining().publish_generation();
            }
        }
        publish_reorg_recovery_summary(observer.disconnected_txs.summary(committed_count));
        settle_failed
            || mempool_change
                .take()
                .is_some_and(|change| change.finish().is_err())
    })();
    if settlement_failed {
        return Err(ReorgError::TransitionSettlement {
            source: Box::new(ApplyError::Shutdown),
            original: outcome.err().map(Box::new),
        });
    }
    outcome
}

fn settle_checkpoint_debt<T>(
    handles: &Chainstate,
    outcome: core::result::Result<T, ReorgError>,
) -> core::result::Result<T, ReorgError> {
    if outcome.as_ref().is_err_and(ReorgError::requires_recovery) {
        return outcome;
    }
    match handles.settle_disconnect_debt() {
        Ok(true) => {
            tracing::info!("published checkpoint after branch switch");
            outcome
        }
        Ok(false) => outcome,
        Err(source) => {
            tracing::error!(%source, "reorg checkpoint debt remains unsettled");
            Err(ReorgError::CheckpointSettlement {
                source,
                original: outcome.err().map(Box::new),
            })
        }
    }
}

fn settle_operator_outcome(
    handles: &Chainstate,
    outcome: core::result::Result<InvalidationOutcome, ReorgError>,
) -> core::result::Result<InvalidationOutcome, ReorgError> {
    let fallback = match &outcome {
        Ok(outcome) => Some((outcome.invalid.clone(), outcome.demoted_tip)),
        Err(_) => None,
    };
    match (settle_checkpoint_debt(handles, outcome), fallback) {
        (Err(error), Some((invalid, demoted_tip))) => {
            Err(error.with_fallback_cleanup(invalid, demoted_tip))
        }
        (outcome, _) => outcome,
    }
}

pub fn invalidate_block(
    handles: &Chainstate,
    followers: &ChainFollowers,
    hash: Hash256,
) -> core::result::Result<InvalidationOutcome, ReorgError> {
    let mut connected_body = |_| {};
    let mut observer = NodeReorgObserver::new(handles, followers, &mut connected_body);
    let outcome = bitcoin_rs_chain::reorg::invalidate_block(
        handles,
        &mut observer,
        hash,
        |observer, outcome| settle_node_reorg(handles, observer, outcome),
    );
    settle_operator_outcome(handles, outcome)
}

pub fn reconsider_block(
    handles: &Chainstate,
    followers: &ChainFollowers,
    hash: Hash256,
) -> core::result::Result<InvalidationOutcome, ReorgError> {
    let mut connected_body = |_| {};
    let mut observer = NodeReorgObserver::new(handles, followers, &mut connected_body);
    let outcome = bitcoin_rs_chain::reorg::reconsider_block(
        handles,
        &mut observer,
        hash,
        |observer, outcome| settle_node_reorg(handles, observer, outcome),
    );
    settle_operator_outcome(handles, outcome)
}

pub fn switch_to_branch<F, G>(
    handles: &Chainstate,
    followers: &ChainFollowers,
    target: NodeId,
    staged_body: F,
    mut connected_body: G,
) -> core::result::Result<(), ReorgError>
where
    F: FnMut(Hash256) -> Option<bitcoin_rs_consensus::primitives::BlockImage>,
    G: FnMut(Hash256),
{
    NodeReorgObserver::new(handles, followers, &mut connected_body)
        .switch_to_branch(target, staged_body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Network, NodeConfig, state::NodeState, test_support::TestResult};
    use bitcoin_rs_chain::chain::regtest_fixture::{
        coinbase, mined_block_with_prev_hash, mined_regtest_child_at,
    };
    use bitcoin_rs_consensus::primitives::{
        Amount, Block, Header, LockTime, OutPoint, Script, Sequence, TxIn, TxOut, Witness,
    };
    use bitcoin_rs_mempool::{
        AdmissionOrigin, BodyInterest, MempoolObserver, MutationEnvelope, MutationOutcome,
        entry_memory_usage,
    };
    use bitcoin_rs_storage::utxo::contract::{BlockChanges, UtxoAdd, populate_block_changes};
    use parking_lot::Mutex;

    #[derive(Default)]
    struct ReorgAdmissions(Mutex<Vec<Txid>>);

    impl MempoolObserver for ReorgAdmissions {
        fn on_mutation(&self, envelope: &MutationEnvelope) {
            if envelope.origin != AdmissionOrigin::Reorg {
                return;
            }
            let mut accepted = self.0.lock();
            for change in &envelope.result.changes {
                if change.outcome == MutationOutcome::Accepted {
                    accepted.push(Txid::from(change.txid));
                }
            }
        }
    }

    fn funded_spend(marker: u8, output_sats: u64) -> Tx {
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid(Hash256::from_le_bytes(&[marker; 32])), 0),
                script_sig: Script::from_bytes(vec![0x01, 0x51]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(output_sats),
                script_pubkey: Script::from_bytes(vec![0x6a, 0x04, 0xaa, 0xbb, 0xcc, 0xdd]),
            }],
        }
    }

    fn open_recovery_node(
        genesis: &Block,
        spends: &[&Tx],
    ) -> Result<(NodeState, tempfile::TempDir), crate::test_support::TestError> {
        let dir = tempfile::tempdir()?;
        let mut config = NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = dir.path().join("node");
        config.p2p.listen.clear();
        let state = NodeState::open(config, None)?;
        state.apply_block(&BlockImage::from_local(genesis.clone()))?;
        let mut funding = BlockChanges::with_capacity(spends.len(), 0);
        let script = bitcoin::ScriptBuf::from_bytes(vec![0x51]).to_p2sh();
        for tx in spends {
            funding.add(UtxoAdd::new(
                tx.inputs[0].previous_output,
                TxOut {
                    value: Amount::from_sat(50_000),
                    script_pubkey: Script::from_bytes(script.as_bytes().to_vec()),
                },
                false,
                0,
            ));
        }
        populate_block_changes(state.chainstate().coins(), &funding)
            .map_err(|error| crate::test_support::TestError::message(error.to_string()))?;
        Ok((state, dir))
    }

    #[test]
    fn switch_reports_exact_and_one_byte_short_recovery_against_the_same_tip() -> TestResult {
        let first = funded_spend(1, 20_000);
        let shared = funded_spend(2, 30_000);
        let second = funded_spend(3, 49_500);
        let confirmed = funded_spend(4, 30_000);
        let exact = first.total_size() + second.total_size();
        let accepted = [first.txid(), second.txid()];
        let genesis = Network::Regtest.genesis_block();
        let old = mined_block_with_prev_hash(
            genesis.block_hash(),
            1,
            vec![coinbase(1), first.clone(), shared.clone(), second.clone()],
        )?;
        let old_with_conflict = mined_block_with_prev_hash(
            genesis.block_hash(),
            1,
            vec![
                coinbase(1),
                first.clone(),
                shared.clone(),
                funded_spend(4, 49_500),
            ],
        )?;
        let mut replacement_coinbase = coinbase(1);
        replacement_coinbase.outputs[0].script_pubkey = Script::from_bytes(vec![0x51]);
        let fork = mined_block_with_prev_hash(
            genesis.block_hash(),
            1,
            vec![replacement_coinbase, shared.clone(), confirmed.clone()],
        )?;
        let tip = mined_regtest_child_at(fork.block_hash(), 2)?;
        let winning_hash = tip.block_hash().0;

        for (old, limit, bytes, candidates, expected, truncated) in [
            (&old, exact, exact, 2, &accepted[..], 0),
            (&old, exact - 1, first.total_size(), 1, &accepted[..1], 1),
            (&old_with_conflict, exact, exact, 2, &accepted[..1], 0),
        ] {
            let (state, _dir) =
                open_recovery_node(&genesis, &[&first, &shared, &second, &confirmed])?;
            let chain = state.chainstate();
            let old_tip = state.apply_block(&BlockImage::from_local(old.clone()))?;
            assert_eq!(old_tip.hash, old.block_hash().0);
            chain.admit_headers(&[fork.header, tip.header])?;
            let target = chain
                .block_tree_reader()
                .read()
                .lookup(winning_hash)
                .ok_or("winning header")?;

            let pool = state.mempool();
            let unit = entry_memory_usage(&first);
            let ceiling = unit + unit / 2;
            pool.write().limits.max_total_bytes = ceiling;
            let admissions = Arc::new(ReorgAdmissions::default());
            state.mempool_gateway().attach_observer_leg(
                "reorg-admissions",
                admissions.clone(),
                BodyInterest::Metadata,
            )?;
            let followers = state.chain_followers();
            let mut connected = |_| {};
            let mut observer = NodeReorgObserver::new(&chain, &followers, &mut connected);
            observer.disconnected_txs.limit = limit;
            let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
            metrics::with_local_recorder(&recorder, || {
                observer.switch_to_branch(target, |hash| {
                    [old, &fork, &tip]
                        .into_iter()
                        .find(|block| block.block_hash().0 == hash)
                        .map(|block| BlockImage::from_local(block.clone()))
                })
            })?;

            assert_eq!(
                chain
                    .applied_tip_snapshot()
                    .map(|tip| (tip.hash, tip.height)),
                Some((winning_hash, 2)),
            );
            let admitted = std::mem::take(&mut *admissions.0.lock());
            assert_eq!(admitted.as_slice(), expected);
            let samples = recorder.handle().render();
            let assert_sample = |name: &str, expected: usize| -> TestResult {
                let value = samples.lines().find_map(|line| {
                    let (key, value) = line.split_once(' ')?;
                    if key != name {
                        return None;
                    }
                    value.trim().parse::<f64>().ok()
                });
                assert_eq!(value, Some(f64::from(u32::try_from(expected)?)), "{name}");
                Ok(())
            };
            assert_sample("node_sync_reorg_recovery_summaries", 1)?;
            assert_sample("node_sync_reorg_disconnected_tx_bytes", bytes)?;
            assert_sample("node_sync_reorg_disconnected_tx_candidates", candidates)?;
            assert_sample("node_sync_reorg_disconnected_tx_committed", admitted.len())?;
            assert_sample("node_sync_reorg_disconnected_tx_truncated", truncated)?;
            let pool = pool.read();
            assert!(pool.dynamic_memory_usage() <= ceiling);
            assert_eq!(pool.len(), 1);
            assert!(pool.contains_txid(&first.txid()));
            assert!(!pool.contains_txid(&shared.txid()));
            assert!(!pool.contains_txid(&second.txid()));
        }
        Ok(())
    }

    fn coinbase_tx() -> Tx {
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid(Hash256::from_le_bytes(&[0; 32])), u32::MAX),
                script_sig: Script::from_bytes(vec![0xaa]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(50),
                script_pubkey: Script::from_bytes(vec![0x51]),
            }],
        }
    }

    fn eligible_tx(marker: u8, script_len: usize) -> Tx {
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid(Hash256::from_le_bytes(&[marker; 32])), 0),
                script_sig: Script::from_bytes(vec![0xbb]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: Script::from_bytes(vec![marker; script_len]),
            }],
        }
    }

    fn block_image(txs: Vec<Tx>) -> BlockImage {
        BlockImage::from_local(Block {
            header: Header::default(),
            txs,
        })
    }

    // D09
    #[test]
    fn disconnected_collector_reports_truncation_only_below_the_exact_limit() {
        let first = eligible_tx(1, 4);
        let reconnected_tx = eligible_tx(2, 8);
        let second = eligible_tx(3, 12);
        let third = eligible_tx(4, 16);
        let mut reconnected: HashSet<Txid> = HashSet::new();
        reconnected.insert(reconnected_tx.txid());

        let exact_block = block_image(vec![
            coinbase_tx(),
            first.clone(),
            reconnected_tx.clone(),
            second.clone(),
        ]);
        let exact = first.total_size() + second.total_size();
        let mut collector = DisconnectedTxCollector::new(exact);
        collector.collect(&exact_block, &reconnected);
        assert_eq!(
            collector.summary(2),
            ReorgRecoverySummary {
                collected_bytes: exact,
                candidate_count: 2,
                committed_count: 2,
                truncated: false,
            }
        );
        assert_eq!(
            collector
                .take_txs()
                .iter()
                .map(|tx| tx.txid())
                .collect::<Vec<_>>(),
            vec![first.txid(), second.txid()],
            "coinbase and reconnected transactions are excluded"
        );

        let truncated_block = block_image(vec![
            coinbase_tx(),
            first.clone(),
            reconnected_tx,
            second,
            third,
        ]);
        let mut collector = DisconnectedTxCollector::new(exact - 1);
        collector.collect(&truncated_block, &reconnected);
        assert_eq!(
            collector.summary(0),
            ReorgRecoverySummary {
                collected_bytes: first.total_size(),
                candidate_count: 1,
                committed_count: 0,
                truncated: true,
            }
        );
        assert_eq!(
            collector
                .take_txs()
                .iter()
                .map(|tx| tx.txid())
                .collect::<Vec<_>>(),
            vec![first.txid()],
            "collection stops at the transaction that would exceed the limit"
        );
    }
}
