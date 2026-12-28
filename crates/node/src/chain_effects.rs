use crate::facts_queue::FactsQueue;
use std::sync::Arc;

use bitcoin_rs_consensus::primitives::{BlockHash, BlockImage, Hash256, OutPoint, Txid};
use bitcoin_rs_index::block_log::{BlockLog, BlockRecord};
use parking_lot::RwLock;

use bitcoin_rs_chain::mutation::{ConnectFailure, ConnectObserver};
use bitcoin_rs_chain::{ConnectOutcome, DisconnectOutcome};
use bitcoin_rs_index::runtime::DerivedIndexRuntime;
use bitcoin_rs_mempool::AdmissionOrigin;
use bitcoin_rs_mempool::ChainChangeGuard;
use bitcoin_rs_mempool::MempoolGateway;
use bitcoin_rs_mempool::MutationResult;
use bitcoin_rs_mempool::TransitionFacts;
use bitcoin_rs_storage::CommittedFacts;
use bitcoin_rs_wire::zmq::{SequenceEvent, ZmqPublisher};

#[derive(Debug, thiserror::Error)]
pub enum ConnectMutationError {
    #[error("connect did not produce a committed outcome: {0}")]
    NotCommitted(#[source] bitcoin_rs_chain::ApplyError),
    #[error("authoritative connect committed, but node settlement failed: {source}")]
    CommittedButSettlementFailed {
        outcome: Box<ConnectOutcome>,
        #[source]
        source: bitcoin_rs_chain::ApplyError,
    },
    #[error("authoritative connect committed, but mempool settlement was refused: {source}")]
    CommittedButMempoolSettlementRefused {
        outcome: Box<ConnectOutcome>,
        #[source]
        source: bitcoin_rs_mempool::MempoolError,
    },
}
#[derive(Clone, Debug)]
pub struct EpochCell {
    inner: Arc<parking_lot::RwLock<Option<bitcoin_rs_chain::chain::AppliedEpoch>>>,
}

impl Default for EpochCell {
    fn default() -> Self {
        Self {
            inner: Arc::new(parking_lot::RwLock::new(None)),
        }
    }
}

impl EpochCell {
    #[must_use]
    pub fn new(initial: Option<bitcoin_rs_chain::chain::AppliedEpoch>) -> Self {
        Self {
            inner: Arc::new(parking_lot::RwLock::new(initial)),
        }
    }

    #[must_use]
    pub fn current(&self) -> Option<bitcoin_rs_chain::chain::AppliedEpoch> {
        self.inner.read().clone()
    }

    pub fn advance(&self, tip: bitcoin_rs_chain::chain::TipSnapshot, commit_id: u64) {
        *self.inner.write() = Some(bitcoin_rs_chain::chain::AppliedEpoch::new(tip, commit_id));
    }

    pub fn reset(&self) {
        *self.inner.write() = None;
    }
}

#[cfg(test)]
type BeforeFinish = dyn Fn() -> Result<(), bitcoin_rs_chain::ApplyError> + Send + Sync;

#[derive(Clone)]
pub struct ChainFollowers {
    blocks: Arc<RwLock<BlockLog>>,
    zmq: Arc<dyn ZmqPublisher>,
    derived_index: Option<Arc<DerivedIndexRuntime>>,
    facts_queue: Option<Arc<FactsQueue>>,
    mining: Arc<crate::mining::MiningGenerationSignal>,
    mempool: Option<Arc<MempoolGateway>>,
    block_announcer: Option<crate::p2p::block_announce::BlockAnnounceQueue>,
    epoch: EpochCell,
    #[cfg(test)]
    pub(crate) before_finish: Option<Arc<BeforeFinish>>,
}

impl ChainFollowers {
    #[must_use]
    pub(crate) fn new(
        blocks: Arc<RwLock<BlockLog>>,
        zmq: Arc<dyn ZmqPublisher>,
        derived_index: Option<Arc<DerivedIndexRuntime>>,
        facts_queue: Option<Arc<FactsQueue>>,
        mining: Arc<crate::mining::MiningGenerationSignal>,
        mempool: Option<Arc<MempoolGateway>>,
    ) -> Self {
        Self {
            blocks,
            zmq,
            derived_index,
            facts_queue,
            mining,
            mempool,
            block_announcer: None,
            epoch: EpochCell::default(),
            #[cfg(test)]
            before_finish: None,
        }
    }

    #[must_use]
    pub fn noop() -> Self {
        Self::new(
            Arc::new(RwLock::new(BlockLog::new())),
            Arc::new(crate::NoOpZmqPublisher),
            None,
            None,
            Arc::new(crate::mining::MiningGenerationSignal::new()),
            None,
        )
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_zmq_publisher(mut self, publisher: Arc<dyn ZmqPublisher>) -> Self {
        self.zmq = publisher;
        self
    }

    #[must_use]
    pub fn with_tx_index(mut self, derived_index: Option<Arc<DerivedIndexRuntime>>) -> Self {
        self.derived_index = derived_index;
        self
    }
    #[must_use]
    pub fn epoch(&self) -> EpochCell {
        self.epoch.clone()
    }

    #[must_use]
    pub fn with_facts_queue(mut self, facts_queue: Option<Arc<FactsQueue>>) -> Self {
        self.facts_queue = facts_queue;
        self
    }

    #[must_use]
    pub fn with_block_announcer(
        mut self,
        block_announcer: Option<crate::p2p::block_announce::BlockAnnounceQueue>,
    ) -> Self {
        self.block_announcer = block_announcer;
        self
    }

    #[must_use]
    pub(crate) fn wants_committed_facts(&self) -> bool {
        self.facts_queue.is_some()
    }

    #[must_use]
    pub fn needs_rawtx(&self) -> bool {
        self.zmq.wants_rawtx()
    }

    #[must_use]
    pub fn needs_block_bytes(&self) -> bool {
        self.zmq.wants_rawblock()
    }

    #[must_use]
    pub fn block_log_reader(&self) -> bitcoin_rs_index::BlockLogReader {
        bitcoin_rs_index::BlockLogReader::new(Arc::clone(&self.blocks))
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn block_log(&self) -> &Arc<RwLock<BlockLog>> {
        &self.blocks
    }

    #[must_use]
    pub(crate) fn zmq_publisher(&self) -> Arc<dyn ZmqPublisher> {
        Arc::clone(&self.zmq)
    }

    #[must_use]
    pub(crate) fn derived_index(&self) -> Option<&Arc<DerivedIndexRuntime>> {
        self.derived_index.as_ref()
    }

    #[must_use]
    pub(crate) fn mining(&self) -> &Arc<crate::mining::MiningGenerationSignal> {
        &self.mining
    }

    #[must_use]
    pub(crate) fn mempool_gateway(&self) -> Option<&Arc<MempoolGateway>> {
        self.mempool.as_ref()
    }

    pub(crate) fn begin_mempool_change(
        &self,
    ) -> core::result::Result<Option<ChainChangeGuard>, bitcoin_rs_chain::ApplyError> {
        self.mempool
            .as_ref()
            .map(|gateway| {
                gateway.begin_chain_change().map_err(|error| match error {
                    bitcoin_rs_mempool::ChainChangeError::AlreadyActive
                    | bitcoin_rs_mempool::ChainChangeError::GenerationMoved
                    | bitcoin_rs_mempool::ChainChangeError::ForeignGuard
                    | bitcoin_rs_mempool::ChainChangeError::DeliveryQueueFull
                    | bitcoin_rs_mempool::ChainChangeError::SnapshotUnavailable => {
                        bitcoin_rs_chain::ApplyError::ConcurrentChainChange
                    }
                    bitcoin_rs_mempool::ChainChangeError::Overflow => {
                        bitcoin_rs_chain::ApplyError::ChainChangeGenerationOverflow
                    }
                })
            })
            .transpose()
    }

    pub(crate) fn finish_mempool_change(
        mempool_change: Option<ChainChangeGuard>,
    ) -> core::result::Result<(), bitcoin_rs_chain::ApplyError> {
        if let Some(change) = mempool_change
            && change.finish().is_err()
        {
            return Err(bitcoin_rs_chain::ApplyError::Shutdown);
        }
        Ok(())
    }

    pub(crate) fn on_connect(
        &self,
        payload: &BlockImage,
        outcome: &ConnectOutcome,
    ) -> Result<(), bitcoin_rs_mempool::MempoolError> {
        let on_connect_started = quanta::Instant::now();
        let block_removals = if let Some(gateway) = &self.mempool {
            let facts = match &outcome.committed_facts {
                Some(committed) => mempool_facts_from_commit(committed),
                None => TransitionFacts::from_block(payload),
            };
            gateway.settle_block_facts(
                AdmissionOrigin::Block,
                &facts,
                outcome.commit_id,
                outcome.height,
                bitcoin_rs_consensus::primitives::unix_time_secs(),
            )?
        } else {
            MutationResult::empty()
        };
        self.epoch.advance(outcome.tip.clone(), outcome.commit_id);
        self.blocks
            .write()
            .push(BlockRecord::from_image(outcome.height, payload));
        self.publish_block(outcome);
        if let Some(facts_queue) = &self.facts_queue {
            if let Some(facts) = &outcome.committed_facts {
                facts_queue.try_push(Arc::clone(facts));
            } else {
                facts_queue.set_gap();
            }
        }
        self.wake_index();
        if self.zmq.wants_notifications() {
            self.zmq
                .publish_sequence(SequenceEvent::Connected(outcome.hash));
        }
        self.mining
            .publish_block_generation(outcome.hash, &block_removals);
        if let Some(admission) = &self.mempool {
            admission.chain_changed(&outcome.txids);
        }
        if let Some(announcer) = &self.block_announcer {
            announcer.wake();
        }
        tracing::debug!(
            height = outcome.height,
            tip_hash = %outcome.hash,
            on_connect_us = on_connect_started.elapsed().as_micros(),
            "chain_effects: on_connect profile"
        );
        Ok(())
    }

    pub(crate) fn on_disconnect(&self, outcome: &DisconnectOutcome) {
        if let Some(facts_queue) = &self.facts_queue {
            facts_queue.set_gap();
        }
        self.pop_matching_tail(outcome.hash);
        self.wake_index();
        if self.zmq.wants_notifications() {
            self.zmq
                .publish_sequence(SequenceEvent::Disconnected(outcome.hash));
        }
        self.mining.publish_generation();
        if let Some(admission) = &self.mempool {
            admission.chain_changed(&outcome.restored_parents);
        }
    }

    fn publish_block(&self, outcome: &ConnectOutcome) {
        if !self.zmq.wants_notifications() {
            return;
        }
        self.zmq.publish_hashblock(outcome.hash);
        if self.zmq.wants_rawblock() {
            self.zmq.publish_rawblock(&outcome.block_bytes);
        }
        if let Some(raw_txs) = &outcome.raw_txs {
            for (txid, rawtx_bytes) in outcome.txids.iter().zip(raw_txs) {
                self.zmq.publish_hashtx(*txid);
                self.zmq.publish_rawtx(rawtx_bytes);
            }
        } else {
            for txid in &outcome.txids {
                self.zmq.publish_hashtx(*txid);
            }
        }
    }

    fn pop_matching_tail(&self, hash: Hash256) {
        let mut blocks = self.blocks.write();
        if blocks
            .last()
            .is_some_and(|record| record.hash == BlockHash::from(hash))
        {
            blocks.pop();
        }
    }

    fn wake_index(&self) {
        if let Some(runtime) = &self.derived_index {
            runtime.wake();
        }
    }

    pub(crate) fn apply_connect(
        &self,
        handles: &bitcoin_rs_chain::Chainstate,
        payload: &BlockImage,
    ) -> core::result::Result<ConnectOutcome, ConnectMutationError> {
        match handles.connect_window(&[payload], self) {
            Ok(mut outcomes) => outcomes.pop().ok_or_else(|| {
                ConnectMutationError::NotCommitted(bitcoin_rs_chain::ApplyError::DurableHeadCommit(
                    bitcoin_rs_storage::StorageError::InvalidOperation(
                        "connect produced no outcome",
                    ),
                ))
            }),
            Err(mut error) => match (*error.source, error.committed.pop()) {
                (ConnectFailure::Follower(source), Some(outcome)) => {
                    Err(ConnectMutationError::CommittedButMempoolSettlementRefused {
                        outcome: Box::new(outcome),
                        source,
                    })
                }
                (ConnectFailure::Settlement(source), Some(outcome)) => {
                    Err(ConnectMutationError::CommittedButSettlementFailed {
                        outcome: Box::new(outcome),
                        source,
                    })
                }
                (ConnectFailure::Apply(source) | ConnectFailure::Settlement(source), _) => {
                    Err(ConnectMutationError::NotCommitted(source))
                }
                (ConnectFailure::Follower(_) | ConnectFailure::Superseded, _) => Err(
                    ConnectMutationError::NotCommitted(bitcoin_rs_chain::ApplyError::Shutdown),
                ),
            },
        }
    }
}

impl ConnectObserver for ChainFollowers {
    type Change = Option<ChainChangeGuard>;
    type Error = bitcoin_rs_mempool::MempoolError;

    fn begin(&self) -> Result<Self::Change, bitcoin_rs_chain::ApplyError> {
        self.begin_mempool_change()
    }

    fn connected(&self, block: &BlockImage, outcome: &ConnectOutcome) -> Result<(), Self::Error> {
        self.on_connect(block, outcome)
    }

    fn finish(&self, change: Self::Change) -> Result<(), bitcoin_rs_chain::ApplyError> {
        #[cfg(test)]
        if let Some(before_finish) = &self.before_finish {
            before_finish()?;
        }
        Self::finish_mempool_change(change)
    }
}

pub(crate) fn bootstrap_genesis(
    handles: &bitcoin_rs_chain::Chainstate,
    followers: &ChainFollowers,
) -> Result<(), ConnectMutationError> {
    if handles.applied_tip_snapshot().is_some() {
        return Ok(());
    }
    let genesis = handles.network().genesis_block();
    let payload = BlockImage::from_local(genesis);
    followers.apply_connect(handles, &payload).map(|_| ())
}

fn mempool_facts_from_commit(facts: &CommittedFacts) -> TransitionFacts {
    let tx_count: usize = facts.blocks.iter().map(|block| block.txs.len()).sum();
    let mut out = TransitionFacts {
        confirmed: Vec::with_capacity(tx_count),
        spent: Vec::with_capacity(tx_count),
    };
    for block in &facts.blocks {
        for tx in &block.txs {
            out.confirmed
                .push(Txid::from(Hash256::from_le_bytes(&tx.txid)));
            out.spent.push(
                tx.inputs
                    .iter()
                    .map(|input| {
                        OutPoint::new(Txid::from(Hash256::from_le_bytes(&input.txid)), input.vout)
                    })
                    .collect(),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestError;
    use bitcoin_rs_chain::chain::{BlockTree, NodeStatus, TipSnapshot};
    use bitcoin_rs_consensus::ValidationEngine;
    use bitcoin_rs_consensus::primitives::{
        Amount, Block, BlockImage, Header, LockTime, Network, OutPoint, Script, Sequence, Tx, TxIn,
        TxOut, Witness,
    };
    use bitcoin_rs_mempool::{
        AdmissionChain, AdmissionOrigin, ChainAdmissionSnapshot, Mempool, MempoolLimits,
        MutationOutcome, PeerToken, SubmitError, SubmitOutcome,
    };
    use bitcoin_rs_storage::committed_facts::{CommittedBlock, SpentPrevout, TxFacts};
    use bitcoin_rs_wire::mining::{BlockValidationResult, MiningControl};
    use parking_lot::Mutex;

    fn coinbase_tx() -> Tx {
        Tx {
            version: 1,
            inputs: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: Script::from(vec![0x51]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(50),
                script_pubkey: Script::from(vec![0x51]),
            }],
            lock_time: LockTime::ZERO,
        }
    }

    fn spend_tx(prev_txid: Txid) -> Tx {
        Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(prev_txid, 0),
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(49),
                script_pubkey: Script::from(vec![0x52]),
            }],
            lock_time: LockTime::ZERO,
        }
    }

    fn committed_facts(coinbase: &Tx, spend: &Tx) -> CommittedFacts {
        CommittedFacts {
            commit_id: 7,
            blocks: vec![CommittedBlock {
                height: 1,
                hash: [0xAA; 32],
                parent_hash: [0u8; 32],
                header: [0u8; 80],
                txs: vec![
                    TxFacts {
                        txid: *coinbase.txid().as_bytes(),
                        offset: 0,
                        len: 0,
                        inputs: Vec::new(),
                        outputs: Vec::new(),
                    },
                    TxFacts {
                        txid: *spend.txid().as_bytes(),
                        offset: 0,
                        len: 0,
                        inputs: vec![SpentPrevout {
                            txid: *coinbase.txid().as_bytes(),
                            vout: 0,
                            value: 50,
                            script: bitcoin_rs_storage::FactsScript::copy_from_slice(&[0x51]),
                            height: 1,
                            coinbase: true,
                        }],
                        outputs: Vec::new(),
                    },
                ],
            }],
        }
    }

    // MPS-01
    #[test]
    fn settlement_facts_come_from_the_commit() {
        let coinbase = coinbase_tx();
        let spend = spend_tx(coinbase.txid());
        let image = BlockImage::from_local(Block {
            header: Header::default(),
            txs: vec![coinbase.clone(), spend.clone()],
        });
        let committed = mempool_facts_from_commit(&committed_facts(&coinbase, &spend));
        let from_image = TransitionFacts::from_block(&image);
        assert_eq!(committed, from_image);
        assert!(
            committed.spent[0].is_empty(),
            "a coinbase spends no prevout"
        );
        assert_eq!(committed.spent[1], vec![OutPoint::new(coinbase.txid(), 0)]);
    }

    #[derive(Debug, Default)]
    struct RecordingPublisher {
        events: Mutex<Vec<String>>,
    }

    impl RecordingPublisher {
        fn events(&self) -> Vec<String> {
            self.events.lock().clone()
        }
    }

    impl ZmqPublisher for RecordingPublisher {
        fn wants_rawblock(&self) -> bool {
            false
        }

        fn publish_hashblock(&self, hash: Hash256) {
            self.events.lock().push(format!("hashblock:{hash}"));
        }

        fn publish_hashtx(&self, txid: bitcoin_rs_consensus::primitives::Txid) {
            self.events.lock().push(format!("hashtx:{txid}"));
        }

        fn publish_rawblock(&self, _: &[u8]) {}

        fn publish_rawtx(&self, raw: &[u8]) {
            self.events.lock().push(format!("rawtx:{}", raw.len()));
        }

        fn publish_sequence(&self, event: SequenceEvent) {
            let label = match event {
                SequenceEvent::Connected(hash) => format!("C:{hash}"),
                SequenceEvent::Disconnected(hash) => format!("D:{hash}"),
                SequenceEvent::Added(txid, sequence) => format!("A:{txid}:{sequence}"),
                SequenceEvent::Removed(txid, sequence) => format!("R:{txid}:{sequence}"),
            };
            self.events.lock().push(label);
        }
    }

    #[derive(Debug)]
    struct MoveGenerationOnBlockEvent {
        gateway: Arc<MempoolGateway>,
        generation: u64,
    }

    impl ZmqPublisher for MoveGenerationOnBlockEvent {
        fn wants_rawtx(&self) -> bool {
            false
        }

        fn wants_rawblock(&self) -> bool {
            false
        }

        fn publish_hashblock(&self, _: Hash256) {}

        fn publish_hashtx(&self, _: bitcoin_rs_consensus::primitives::Txid) {}

        fn publish_rawblock(&self, _: &[u8]) {}

        fn publish_rawtx(&self, _: &[u8]) {}

        fn publish_sequence(&self, event: SequenceEvent) {
            if matches!(
                event,
                SequenceEvent::Connected(_) | SequenceEvent::Disconnected(_)
            ) {
                self.gateway.force_chain_generation(self.generation);
            }
        }
    }

    fn settlement_breaking_followers(
        gateway: Arc<MempoolGateway>,
        generation: u64,
    ) -> ChainFollowers {
        ChainFollowers::new(
            Arc::new(RwLock::new(BlockLog::new())),
            Arc::new(MoveGenerationOnBlockEvent {
                gateway: Arc::clone(&gateway),
                generation,
            }),
            None,
            None,
            Arc::new(crate::mining::MiningGenerationSignal::new()),
            Some(gateway),
        )
    }

    #[test]
    fn noop_asks_for_no_payloads() {
        let followers = ChainFollowers::noop();
        assert!(!followers.needs_rawtx());
        assert!(!followers.needs_block_bytes());
        assert!(followers.derived_index().is_none());
        assert!(followers.block_log().read().is_empty());
    }

    fn connect_outcome(tip: &TipSnapshot, block: &BlockImage) -> ConnectOutcome {
        ConnectOutcome {
            commit_id: 0,
            height: tip.height,
            hash: tip.hash,
            tip: tip.clone(),
            txids: (0..block.tx_count())
                .map(|tx| block.identity(tx).txid())
                .collect(),
            block_bytes: bytes::Bytes::new(),
            raw_txs: None,
            committed_facts: None,
        }
    }

    #[test]
    fn missing_committed_facts_require_history_reconciliation() -> Result<(), TestError> {
        use bitcoin_rs_storage::budget::{BudgetOwner, ChargeHandle};

        let budget = Arc::new(crate::budget::NodeBudget::from_chainstate_cache_budget(
            bitcoin_rs_storage::split_chainstate_cache_budget(32 << 20),
            1,
        ));
        let queue = Arc::new(FactsQueue::new(
            1,
            ChargeHandle::new(budget, BudgetOwner::FactsQueue),
        ));
        let followers = ChainFollowers::noop().with_facts_queue(Some(Arc::clone(&queue)));
        let genesis = Network::Regtest.genesis_block();
        let tip = genesis_tip(&genesis)?;
        let image = BlockImage::from_local(genesis);
        assert!(!queue.has_gap());
        followers.on_connect(&image, &connect_outcome(&tip, &image))?;
        assert!(queue.has_gap());
        Ok(())
    }

    // EVT-02
    #[test]
    fn connect_then_disconnect_rewinds_the_rpc_log_and_emits_in_order() -> Result<(), TestError> {
        let genesis = Network::Regtest.genesis_block();
        let hash = Hash256::from(genesis.block_hash());
        let publisher = Arc::new(RecordingPublisher::default());
        let zmq: Arc<dyn ZmqPublisher> = publisher.clone();
        let followers = ChainFollowers::noop().with_zmq_publisher(zmq);
        let tip = genesis_tip(&genesis)?;

        let image = BlockImage::from_local(genesis.clone());
        followers.on_connect(&image, &connect_outcome(&tip, &image))?;
        assert_eq!(followers.block_log().read().len(), 1);
        assert_eq!(
            publisher.events(),
            vec![
                format!("hashblock:{hash}"),
                format!("hashtx:{}", genesis.txs[0].txid()),
                format!("C:{hash}"),
            ],
            "the block record and its transactions publish before sequence C"
        );

        followers.on_disconnect(&DisconnectOutcome {
            hash,
            restored_parents: Vec::new(),
        });
        assert!(followers.block_log().read().is_empty());
        assert_eq!(
            publisher.events().last(),
            Some(&format!("D:{hash}")),
            "sequence D closes the disconnect"
        );
        Ok(())
    }

    #[test]
    fn disconnect_does_not_pop_a_different_tail() -> Result<(), TestError> {
        let genesis = Network::Regtest.genesis_block();
        let tip = genesis_tip(&genesis)?;
        let followers = ChainFollowers::noop();
        let image = BlockImage::from_local(genesis.clone());
        followers.on_connect(&image, &connect_outcome(&tip, &image))?;
        followers.on_disconnect(&DisconnectOutcome {
            hash: Hash256::from_le_bytes(&[0xAB; 32]),
            restored_parents: Vec::new(),
        });
        assert_eq!(followers.block_log().read().len(), 1);
        Ok(())
    }

    #[derive(Default)]
    struct ReceiptWake {
        receipts: Mutex<Vec<(Hash256, usize)>>,
    }

    impl bitcoin_rs_wire::mining::MempoolSequenceWake for ReceiptWake {
        fn publish_generation_from(&self, _: u64) {}

        fn stage_tip(&self, _: &TipSnapshot, _: &BlockImage) {}

        fn publish_block_generation(&self, tip_hash: Hash256, removals: &MutationResult) {
            self.receipts
                .lock()
                .push((tip_hash, removals.changes.len()));
        }
    }

    #[test]
    fn gatewayless_connect_publishes_an_empty_receipt_for_the_tip() -> Result<(), TestError> {
        let genesis = Network::Regtest.genesis_block();
        let tip = genesis_tip(&genesis)?;
        let wake = Arc::new(ReceiptWake::default());
        let wake_handle: Arc<dyn bitcoin_rs_wire::mining::MempoolSequenceWake> = wake.clone();
        let followers = ChainFollowers::noop();
        followers.mining().attach_sequence_wake(&wake_handle);
        assert!(followers.mempool_gateway().is_none());

        let image = BlockImage::from_local(genesis.clone());
        followers.on_connect(&image, &connect_outcome(&tip, &image))?;
        assert_eq!(
            *wake.receipts.lock(),
            vec![(tip.hash, 0)],
            "one receipt for the connected tip, naming no removals"
        );
        Ok(())
    }

    #[derive(Default)]
    struct AdmissionCoins {
        prevouts: RwLock<Vec<(OutPoint, TxOut)>>,
    }

    impl AdmissionChain for AdmissionCoins {
        fn is_confirmed(&self, _txid: Txid) -> Option<bool> {
            Some(false)
        }
        fn snapshot(&self, _tx: &Tx) -> Option<ChainAdmissionSnapshot> {
            Some(ChainAdmissionSnapshot {
                prevouts: self.prevouts.read().clone(),
                height: 100,
                locktime_cutoff: 0,
                prevout_meta: hashbrown::HashMap::new(),
                csv_active: false,
                next_block_script_flags: bitcoin_rs_consensus::script::VerifyFlags::STANDARD,
            })
        }
    }

    fn p2sh_true_output() -> Script {
        let redeem = bitcoin::ScriptBuf::from_bytes(vec![0x51]);
        Script::from_bytes(redeem.to_p2sh().into_bytes())
    }

    fn orphan_child(outpoint: OutPoint) -> Arc<Tx> {
        Arc::new(Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: outpoint,
                script_sig: Script::from_bytes(vec![0x01, 0x51]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(49_000),
                script_pubkey: Script::from_bytes(vec![0x6a, 0x04, 0xaa, 0xbb, 0xcc, 0xdd]),
            }],
            lock_time: LockTime::ZERO,
        })
    }

    fn genesis_tip(
        block: &bitcoin_rs_consensus::primitives::Block,
    ) -> Result<TipSnapshot, TestError> {
        let mut tree = BlockTree::new();
        let tip_id = tree.insert_node(None, block.header, NodeStatus::HeaderValid)?;
        let node = tree.node(tip_id)?;
        Ok(TipSnapshot {
            tip_id,
            height: node.height,
            chainwork: node.chainwork,
            hash: node.hash,
            chain_tx_count: node.chain_tx_count,
        })
    }

    fn followers_with_gateway(gateway: &Arc<MempoolGateway>) -> ChainFollowers {
        ChainFollowers::new(
            Arc::new(RwLock::new(BlockLog::new())),
            Arc::new(crate::NoOpZmqPublisher),
            None,
            None,
            Arc::new(crate::mining::MiningGenerationSignal::new()),
            Some(Arc::clone(gateway)),
        )
    }

    fn assert_admission_followers_after_chain_change(connect: bool) -> Result<(), TestError> {
        let gateway = Arc::new(MempoolGateway::new(
            Arc::new(RwLock::new(Mempool::new(MempoolLimits::default()))),
            None,
            ValidationEngine::Native,
            None,
        ));
        let followers = followers_with_gateway(&gateway);
        let now = bitcoin_rs_consensus::primitives::unix_time_secs();
        let block = Network::Regtest.genesis_block();
        let parent = block.txs[0].txid();
        let outpoint = OutPoint::new(parent, 0);
        let child = orphan_child(outpoint);
        let source = PeerToken {
            endpoint: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 18444)).into()),
            addr: Some(std::net::SocketAddr::from(([127, 0, 0, 1], 18444)).into()),
            connection_id: 7,
        };
        let chain = AdmissionCoins::default();
        assert_eq!(
            gateway.submit_transaction(
                Arc::clone(&child),
                AdmissionOrigin::Peer(source),
                None,
                now,
                &chain,
            ),
            Ok(SubmitOutcome::Held {
                missing_parents: vec![parent],
            }),
        );
        let mut rejected = (*child).clone();
        rejected.version = 4;
        let rejected_txid = rejected.txid();
        assert!(matches!(
            gateway.submit_transaction(
                Arc::new(rejected),
                AdmissionOrigin::Peer(source),
                None,
                now,
                &chain,
            ),
            Err(SubmitError::Policy(_)),
        ));
        assert!(gateway.is_rejected(Hash256::from(rejected_txid)));
        assert_eq!(gateway.orphan_count(), 1);
        assert_eq!(gateway.read().sequence_number(), 0);
        assert!(!gateway.has_observer());

        let tip = genesis_tip(&block)?;
        let hash = tip.hash;
        let image = BlockImage::from_local(block.clone());
        let change = gateway.begin_chain_change()?;
        if connect {
            followers.on_connect(&image, &connect_outcome(&tip, &image))?;
        } else {
            followers.on_disconnect(&DisconnectOutcome {
                hash,
                restored_parents: vec![parent],
            });
        }

        assert_eq!(gateway.recent_rejects_count(), 0);
        assert!(!gateway.is_rejected(Hash256::from(rejected_txid)));
        assert_eq!(gateway.read().sequence_number(), 0);
        *chain.prevouts.write() = vec![(
            outpoint,
            TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: p2sh_true_output(),
            },
        )];
        assert!(gateway.stable_generation().is_none());
        assert_eq!(gateway.retry_orphans(&chain, now), []);
        assert!(gateway.have_tx(Hash256::from(child.wtxid()), true));
        assert_eq!(gateway.held_orphan(child.wtxid()), Some((*child).clone()));
        assert_eq!(gateway.get_tx_by_wtxid(child.wtxid()), None);
        assert_eq!(gateway.orphan_count(), 1);
        assert_eq!(gateway.read().sequence_number(), 0);

        change.finish()?;
        let retries = gateway.retry_orphans(&chain, now);
        assert_eq!(retries.len(), 1);
        assert_eq!(retries[0].source, source);
        assert_eq!(retries[0].txid, child.txid());
        assert!(matches!(
            &retries[0].result,
            Ok(SubmitOutcome::Committed(result)) if result.changes.iter().any(|change| {
                change.txid == Hash256::from(child.txid())
                    && change.outcome == MutationOutcome::Accepted
            }),
        ));
        assert!(gateway.read().contains_txid(&child.txid()));
        assert_eq!(gateway.orphan_count(), 0);
        assert_eq!(gateway.read().sequence_number(), 1);
        assert_eq!(gateway.retry_orphans(&chain, now), []);
        Ok(())
    }

    #[test]
    fn connect_without_pool_mutations_resets_rejects_and_preserves_orphan_retry()
    -> Result<(), TestError> {
        assert_admission_followers_after_chain_change(true)
    }

    #[test]
    fn disconnect_without_pool_mutations_resets_rejects_and_preserves_orphan_retry()
    -> Result<(), TestError> {
        assert_admission_followers_after_chain_change(false)
    }

    #[test]
    fn active_chain_change_is_retryable_not_shutdown() -> Result<(), TestError> {
        let gateway = Arc::new(MempoolGateway::new(
            Arc::new(RwLock::new(Mempool::new(MempoolLimits::default()))),
            None,
            ValidationEngine::Native,
            None,
        ));
        let followers = followers_with_gateway(&gateway);
        let active = gateway.begin_chain_change()?;

        assert!(matches!(
            followers.begin_mempool_change(),
            Err(bitcoin_rs_chain::ApplyError::ConcurrentChainChange)
        ));
        active.finish()?;
        assert!(followers.begin_mempool_change()?.is_some());
        Ok(())
    }

    // EVT-02
    #[test]
    fn committed_connect_settlement_failure_retains_outcome_and_forbids_retry()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = dir.path().join("node");
        config.p2p.listen.clear();
        let state = crate::state::NodeState::open(config, None)?;
        let followers = settlement_breaking_followers(state.mempool_gateway(), 3);
        let genesis = BlockImage::from_local(Network::Regtest.genesis_block());
        let hash = Hash256::from(genesis.block_hash());
        let error = match followers.apply_connect(&state.chainstate(), &genesis) {
            Ok(outcome) => panic!("forced generation move settled connect {outcome:?}"),
            Err(error) => error,
        };
        let (outcome, source) = match error {
            ConnectMutationError::CommittedButSettlementFailed { outcome, source } => {
                (outcome, source)
            }
            other @ (ConnectMutationError::NotCommitted(_)
            | ConnectMutationError::CommittedButMempoolSettlementRefused { .. }) => {
                panic!("committed connect must retain its outcome: {other:?}")
            }
        };
        assert_eq!(outcome.hash, hash);
        assert!(matches!(source, bitcoin_rs_chain::ApplyError::Shutdown));
        let Some(committed_tip) = state.chainstate().applied_tip_snapshot() else {
            panic!("committed tip missing");
        };
        assert_eq!(committed_tip.hash, hash);
        assert!(matches!(
            followers.apply_connect(&state.chainstate(), &genesis),
            Err(ConnectMutationError::NotCommitted(
                bitcoin_rs_chain::ApplyError::Shutdown
            ))
        ));
        Ok(())
    }

    #[test]
    fn mining_reports_a_committed_settlement_failure_as_accepted() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = dir.path().join("node");
        config.p2p.listen.clear();
        let state = crate::state::NodeState::open(config, None)?;
        let followers = settlement_breaking_followers(state.mempool_gateway(), 3);
        let mining = crate::MiningCoordinator::new(
            state.mempool_reader(),
            state.chainstate(),
            state.block_memory(),
            state.stable_read(),
            followers,
            Vec::new(),
            state.config().mining.coinbase_reserve,
        );

        assert_eq!(
            mining.submit_block(BlockImage::from_local(Network::Regtest.genesis_block()))?,
            BlockValidationResult::Accepted,
            "submitblock must not invite retry after authoritative commit"
        );
        assert!(state.chainstate().shutdown_reader().is_triggered());
        Ok(())
    }

    use crate::state::NodeState;
    use bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at;
    use std::path::Path;

    const RECOVERY_DIR: &str = "BITCOIN_RS_CONNECT_RECOVERY_DIR";
    const RECOVERY_FAULT: &str = "BITCOIN_RS_CONNECT_RECOVERY_FAULT";
    const FAILURE_OBSERVED: i32 = 42;

    fn recovery_config(data_dir: &Path) -> crate::NodeConfig {
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = data_dir.to_owned();
        config.p2p.listen.clear();
        config
    }

    fn assert_recovery_prefix(
        state: &NodeState,
        height: u32,
        hash: Hash256,
    ) -> Result<u64, TestError> {
        let tip = state
            .chainstate()
            .applied_tip_snapshot()
            .ok_or(TestError::Missing("published tip"))?;
        assert_eq!((tip.height, tip.hash), (height, hash));
        let durable = state
            .durable_head()
            .load()?
            .ok_or(TestError::Missing("durable head"))?;
        assert_eq!((durable.height, durable.tip), (height, hash));
        Ok(durable.commit_id)
    }

    struct RefuseChildCommit(Hash256);

    impl bitcoin_rs_storage::commit::CommitFault for RefuseChildCommit {
        fn before_commit(
            &self,
            prefix: &bitcoin_rs_storage::commit::AcceptedPrefix,
        ) -> Result<(), bitcoin_rs_storage::CommitError> {
            assert_eq!((prefix.next_head.height, prefix.next_head.tip), (1, self.0));
            Err(bitcoin_rs_storage::CommitError::Storage(
                bitcoin_rs_storage::StorageError::Io(std::io::ErrorKind::Interrupted.into()),
            ))
        }
    }

    #[test]
    #[ignore = "spawned explicitly by the connect recovery tests"]
    fn connect_failure_subprocess_worker() -> Result<(), TestError> {
        let data_dir = std::env::var_os(RECOVERY_DIR)
            .ok_or(TestError::Missing("connect recovery directory"))?;
        let state = NodeState::open(recovery_config(Path::new(&data_dir)), None)?;
        let genesis = Network::Regtest.genesis_block().block_hash();
        let parent_id = assert_recovery_prefix(&state, 0, genesis.into())?;
        let first = mined_regtest_child_at(genesis, 1)?;
        let first_hash = first.block_hash();
        let image = BlockImage::from_local(first);
        match std::env::var(RECOVERY_FAULT).as_deref() {
            Ok("settlement") => {
                let inactive_generation = state
                    .mempool_gateway()
                    .stable_generation()
                    .ok_or(TestError::Missing("initial stable generation"))?
                    + 3;
                let followers =
                    settlement_breaking_followers(state.mempool_gateway(), inactive_generation);
                match followers.apply_connect(&state.chainstate(), &image) {
                    Err(ConnectMutationError::CommittedButSettlementFailed {
                        outcome,
                        source: bitcoin_rs_chain::ApplyError::Shutdown,
                    }) => {
                        assert_eq!((outcome.height, outcome.hash), (1, first_hash.into()));
                        assert_eq!(outcome.commit_id, parent_id + 1);
                    }
                    other => panic!("committed block must retain its outcome: {other:?}"),
                }
                assert!(state.chainstate().is_closed_for_recovery());
                let next = BlockImage::from_local(mined_regtest_child_at(first_hash, 2)?);
                for block in [&image, &next] {
                    assert!(matches!(
                        state.apply_block(block),
                        Err(ConnectMutationError::NotCommitted(
                            bitcoin_rs_chain::ApplyError::Shutdown
                        ))
                    ));
                }
                assert_eq!(
                    assert_recovery_prefix(&state, 1, first_hash.into())?,
                    parent_id + 1
                );
            }
            Ok("commit") => {
                state
                    .chainstate()
                    .set_commit_fault(Arc::new(RefuseChildCommit(first_hash.into())));
                match state.apply_block(&image) {
                    Err(ConnectMutationError::NotCommitted(
                        bitcoin_rs_chain::ApplyError::DurableHeadCommit(
                            bitcoin_rs_storage::StorageError::Io(error),
                        ),
                    )) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    other => panic!("durable commit refusal must not retain an outcome: {other:?}"),
                }
                assert_eq!(
                    assert_recovery_prefix(&state, 0, genesis.into())?,
                    parent_id
                );
            }
            _ => return Err(TestError::Missing("connect recovery fault")),
        }
        std::process::exit(FAILURE_OBSERVED);
    }

    fn restart_after_connect_failure(
        data_dir: &Path,
        fault: &str,
    ) -> Result<(NodeState, u64), TestError> {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let config = recovery_config(data_dir);
        let parent_id = {
            let state = NodeState::open(config.clone(), None)?;
            let genesis = Network::Regtest.genesis_block();
            let hash = genesis.block_hash();
            state.apply_block(&BlockImage::from_local(genesis))?;
            assert_recovery_prefix(&state, 0, hash.into())?
        };
        let mut child = Command::new(std::env::current_exe()?)
            .args([
                "--ignored",
                "--exact",
                "chain_effects::tests::connect_failure_subprocess_worker",
                "--nocapture",
            ])
            .env(RECOVERY_DIR, data_dir)
            .env(RECOVERY_FAULT, fault)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let status = child.try_wait()?;
            if let Some(status) = status {
                assert_eq!(status.code(), Some(FAILURE_OBSERVED), "{fault}: {status}");
                break;
            }
            if Instant::now() >= deadline {
                child.kill()?;
                let _ = child.wait()?;
                return Err(TestError::Timeout("connect recovery child"));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let reopened = NodeState::open(config, None)?;
        assert!(!reopened.chainstate().is_closed_for_recovery());
        Ok((reopened, parent_id))
    }

    // EVT-02, SYNC-02, SYNC-05
    #[test]
    fn committed_settlement_failure_survives_reopen_and_next_block_extends_it()
    -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (reopened, parent_id) =
            restart_after_connect_failure(&dir.path().join("node"), "settlement")?;
        let first = mined_regtest_child_at(Network::Regtest.genesis_block().block_hash(), 1)?;
        assert_eq!(
            assert_recovery_prefix(&reopened, 1, first.block_hash().into())?,
            parent_id + 1,
            "the committed block must survive restart exactly once"
        );
        let next = mined_regtest_child_at(first.block_hash(), 2)?;
        let next_hash = Hash256::from(next.block_hash());
        let extended = reopened.apply_block(&BlockImage::from_local(next))?;
        assert_eq!((extended.height, extended.hash), (2, next_hash));
        assert_eq!(
            assert_recovery_prefix(&reopened, 2, next_hash)?,
            parent_id + 2
        );
        Ok(())
    }

    // EVT-02, SYNC-02, SYNC-05
    #[test]
    fn durable_commit_failure_reopens_at_parent_and_block_still_applies() -> Result<(), TestError> {
        let dir = tempfile::tempdir()?;
        let (reopened, parent_id) =
            restart_after_connect_failure(&dir.path().join("node"), "commit")?;
        let genesis = Network::Regtest.genesis_block().block_hash();
        assert_eq!(
            assert_recovery_prefix(&reopened, 0, genesis.into())?,
            parent_id,
            "failure before commit must reopen at the parent"
        );
        let first = mined_regtest_child_at(genesis, 1)?;
        let first_hash = Hash256::from(first.block_hash());
        let applied = reopened.apply_block(&BlockImage::from_local(first))?;
        assert_eq!((applied.height, applied.hash), (1, first_hash));
        assert_eq!(
            assert_recovery_prefix(&reopened, 1, first_hash)?,
            parent_id + 1
        );
        Ok(())
    }

    use bitcoin_rs_mempool::{BodyInterest, MempoolEntry, MempoolObserver, MutationEnvelope};

    fn flood_tx(thread: u8, index: u32) -> Tx {
        let mut bytes = [thread; 32];
        bytes[0..4].copy_from_slice(&index.to_le_bytes());
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(
                    bitcoin_rs_consensus::primitives::Txid(Hash256::from_le_bytes(&bytes)),
                    0,
                ),
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: vec![0x51, thread].into(),
            }],
        }
    }

    struct ReentrantConnectObserver {
        gateway: Mutex<Option<Arc<MempoolGateway>>>,
        followers: Mutex<Option<Arc<ChainFollowers>>>,
        entered: Mutex<Option<crossbeam_channel::Sender<()>>>,
        release: Mutex<Option<crossbeam_channel::Receiver<()>>>,
        stream: Mutex<Vec<u64>>,
        connect: Mutex<Vec<Result<(), bitcoin_rs_mempool::MempoolError>>>,
    }

    impl MempoolObserver for ReentrantConnectObserver {
        fn on_mutation(&self, envelope: &MutationEnvelope) {
            let result = &envelope.result;
            {
                let mut stream = self.stream.lock();
                for index in 0..result.len() {
                    stream.push(result.sequence_of(index).unwrap_or(u64::MAX));
                }
            }
            if result.sequence_base == 1 {
                let Some(entered) = self.entered.lock().take() else {
                    panic!("entered armed once");
                };
                if entered.send(()).is_err() {
                    panic!("main thread waiting");
                }
                let Some(release) = self.release.lock().take() else {
                    panic!("release armed once");
                };
                if release.recv().is_err() {
                    panic!("main thread alive");
                }
                let gateway = self.gateway.lock().clone();
                let followers = self.followers.lock().clone();
                if let (Some(gateway), Some(followers)) = (gateway, followers) {
                    for index in 0..8u32 {
                        if gateway
                            .insert_entry(
                                AdmissionOrigin::Rpc,
                                MempoolEntry::new(
                                    Arc::new(flood_tx(40, index)),
                                    100,
                                    1_000,
                                    1,
                                    0,
                                    0,
                                ),
                            )
                            .is_err()
                        {
                            panic!("nested admission fits under the ceiling");
                        }
                    }
                    let genesis = Network::Regtest.genesis_block();
                    let image = BlockImage::from_local(genesis.clone());
                    let Ok(tip) = genesis_tip(&genesis) else {
                        panic!("regtest tip builds");
                    };
                    self.connect
                        .lock()
                        .push(followers.on_connect(&image, &connect_outcome(&tip, &image)));
                }
            }
        }
    }

    // MPS-04
    #[test]
    fn reentrant_connect_past_the_ceiling_is_refused_before_the_epoch_advances()
    -> Result<(), TestError> {
        let (entered_tx, entered_rx) = crossbeam_channel::bounded::<()>(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(1);
        let observer = Arc::new(ReentrantConnectObserver {
            gateway: Mutex::new(None),
            followers: Mutex::new(None),
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(Some(release_rx)),
            stream: Mutex::new(Vec::new()),
            connect: Mutex::new(Vec::new()),
        });
        let observer_handle: Arc<dyn MempoolObserver> = observer.clone();
        let gateway = Arc::new(MempoolGateway::new(
            Arc::new(RwLock::new(Mempool::new(MempoolLimits::default()))),
            Some((observer_handle, BodyInterest::Metadata)),
            ValidationEngine::Native,
            None,
        ));
        *observer.gateway.lock() = Some(Arc::clone(&gateway));
        let publisher = Arc::new(RecordingPublisher::default());
        let followers =
            Arc::new(followers_with_gateway(&gateway).with_zmq_publisher(publisher.clone()));
        *observer.followers.lock() = Some(Arc::clone(&followers));
        let first = Arc::clone(&gateway);
        let first_handle = std::thread::spawn(move || {
            first
                .insert_entry(
                    AdmissionOrigin::Rpc,
                    MempoolEntry::new(Arc::new(flood_tx(200, 0)), 100, 1_000, 1, 0, 0),
                )
                .map_err(TestError::Mempool)
        });
        entered_rx.recv_timeout(std::time::Duration::from_secs(10))?;
        for index in 0..100u32 {
            gateway.insert_entry(
                AdmissionOrigin::Rpc,
                MempoolEntry::new(Arc::new(flood_tx(10, index)), 100, 1_000, 1, 0, 0),
            )?;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while gateway.publish_len() != 100 {
            assert!(
                std::time::Instant::now() < deadline,
                "the delivery queue never filled"
            );
            std::thread::yield_now();
        }
        release_tx.send(())?;
        let first_result = first_handle
            .join()
            .map_err(|_| TestError::Missing("first publisher"))?;
        first_result?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let sequence = gateway.read().sequence_number();
            let published = u64::try_from(observer.stream.lock().len())?;
            if published == sequence {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "publication never settled: {published} of {sequence} batches published"
            );
            std::thread::yield_now();
        }
        assert_eq!(
            *observer.connect.lock(),
            [Err(bitcoin_rs_mempool::MempoolError::DeliveryQueueFull)],
            "a reentrant connect past the ceiling reports the refusal"
        );
        assert!(
            followers.epoch().current().is_none(),
            "a refused settlement never advances the epoch"
        );
        assert!(
            followers.block_log().read().is_empty(),
            "a refused settlement publishes nothing"
        );
        assert_eq!(
            gateway.read().len(),
            109,
            "a refused settlement commits nothing and drops nothing"
        );
        let expected: Vec<u64> = (1..=109).collect();
        assert_eq!(
            *observer.stream.lock(),
            expected,
            "every committed event arrives exactly once in sequence order"
        );
        Ok(())
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum NestedApply {
        Refused,
        Other,
    }

    struct RefusedSettlementObserver {
        gateway: Mutex<Option<Arc<MempoolGateway>>>,
        followers: Mutex<Option<Arc<ChainFollowers>>>,
        chainstate: Mutex<Option<Arc<bitcoin_rs_chain::Chainstate>>>,
        entered: Mutex<Option<crossbeam_channel::Sender<()>>>,
        release: Mutex<Option<crossbeam_channel::Receiver<()>>>,
        outcome: Mutex<Option<NestedApply>>,
    }

    impl MempoolObserver for RefusedSettlementObserver {
        fn on_mutation(&self, envelope: &MutationEnvelope) {
            if envelope.result.sequence_base != 1 {
                return;
            }
            let Some(entered) = self.entered.lock().take() else {
                return;
            };
            if entered.send(()).is_err() {
                return;
            }
            let Some(release) = self.release.lock().take() else {
                return;
            };
            if release.recv().is_err() {
                return;
            }
            let (Some(gateway), Some(followers), Some(chainstate)) = (
                self.gateway.lock().clone(),
                self.followers.lock().clone(),
                self.chainstate.lock().clone(),
            ) else {
                return;
            };
            for index in 0..8u32 {
                if gateway
                    .insert_entry(
                        AdmissionOrigin::Rpc,
                        MempoolEntry::new(Arc::new(flood_tx(40, index)), 100, 1_000, 1, 0, 0),
                    )
                    .is_err()
                {
                    *self.outcome.lock() = Some(NestedApply::Other);
                    return;
                }
            }
            let image = BlockImage::from_local(Network::Regtest.genesis_block());
            let applied = match followers.apply_connect(&chainstate, &image) {
                Err(ConnectMutationError::CommittedButMempoolSettlementRefused { .. }) => {
                    NestedApply::Refused
                }
                _ => NestedApply::Other,
            };
            *self.outcome.lock() = Some(applied);
        }
    }

    // EVT-02
    #[test]
    fn refused_mempool_settlement_closes_the_chain_for_recovery() -> Result<(), TestError> {
        let (entered_tx, entered_rx) = crossbeam_channel::bounded::<()>(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(1);
        let observer = Arc::new(RefusedSettlementObserver {
            gateway: Mutex::new(None),
            followers: Mutex::new(None),
            chainstate: Mutex::new(None),
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(Some(release_rx)),
            outcome: Mutex::new(None),
        });
        let observer_handle: Arc<dyn MempoolObserver> = observer.clone();
        let dir = tempfile::tempdir()?;
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = dir.path().join("node");
        config.p2p.listen.clear();
        let state = crate::state::NodeState::open(config, None)?;
        state
            .mempool_gateway()
            .attach_observer_leg(
                "refused-settlement",
                observer_handle,
                BodyInterest::Metadata,
            )
            .map_err(TestError::message)?;
        let followers = Arc::new(followers_with_gateway(&state.mempool_gateway()));
        *observer.gateway.lock() = Some(state.mempool_gateway());
        *observer.followers.lock() = Some(Arc::clone(&followers));
        *observer.chainstate.lock() = Some(state.chainstate());
        let gateway = state.mempool_gateway();
        let first = Arc::clone(&gateway);
        let first_handle = std::thread::spawn(move || {
            first
                .insert_entry(
                    AdmissionOrigin::Rpc,
                    MempoolEntry::new(Arc::new(flood_tx(200, 0)), 100, 1_000, 1, 0, 0),
                )
                .map_err(TestError::Mempool)
        });
        entered_rx.recv_timeout(std::time::Duration::from_secs(10))?;
        for index in 0..100u32 {
            gateway.insert_entry(
                AdmissionOrigin::Rpc,
                MempoolEntry::new(Arc::new(flood_tx(10, index)), 100, 1_000, 1, 0, 0),
            )?;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while gateway.publish_len() != 100 {
            assert!(
                std::time::Instant::now() < deadline,
                "the delivery queue never filled"
            );
            std::thread::yield_now();
        }
        release_tx.send(())?;
        first_handle
            .join()
            .map_err(|_| TestError::Missing("first publisher"))??;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while observer.outcome.lock().is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "the nested connect never settled"
            );
            std::thread::yield_now();
        }
        assert_eq!(
            observer.outcome.lock().clone(),
            Some(NestedApply::Refused),
            "a connect past the ceiling keeps its committed outcome with the refusal"
        );
        let committed = state
            .chainstate()
            .applied_tip_snapshot()
            .ok_or(TestError::Missing("committed tip"))?;
        assert_eq!(
            committed.hash,
            Hash256::from(Network::Regtest.genesis_block().block_hash())
        );
        assert!(
            state.chainstate().is_closed_for_recovery(),
            "a refused settlement after commit leaves the fence closed until recovery"
        );
        assert!(
            gateway.stable_generation().is_none(),
            "a refused settlement publishes no stable generation"
        );
        assert!(
            followers.epoch().current().is_none(),
            "a refused settlement never advances the epoch"
        );
        Ok(())
    }
}
