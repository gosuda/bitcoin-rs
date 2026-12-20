use alloc::sync::Arc;

use bitcoin_rs_chain::chain::HeaderAdmission;
use bitcoin_rs_chain::mutation::{ConnectFailure, HeldEpoch};
use bitcoin_rs_chain::reorg::ReorgError;
use bitcoin_rs_chain::{WindowApplyDisposition, WindowApplyError};
use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Header, Network};
use bitcoin_rs_mempool::MempoolError;

pub use crate::p2p::sync::{BlockSync, default_sync_budget};

#[derive(Debug, thiserror::Error)]
#[error("window stopped after {applied} committed blocks: {source}")]
pub struct WindowStop {
    pub(crate) applied: usize,
    pub(crate) disposition: WindowApplyDisposition,
    pub(crate) invalidated: Box<[Hash256]>,
    pub(crate) source: Box<ConnectFailure<MempoolError>>,
}

impl From<WindowApplyError<ConnectFailure<MempoolError>>> for WindowStop {
    fn from(error: WindowApplyError<ConnectFailure<MempoolError>>) -> Self {
        Self {
            applied: error.applied,
            disposition: error.disposition,
            invalidated: error.invalidated,
            source: error.source,
        }
    }
}

pub struct SyncEndpoint {
    handles: Arc<bitcoin_rs_chain::Chainstate>,
    block_tree: bitcoin_rs_chain::chain::BlockTreeReader,
    followers: crate::chain_effects::ChainFollowers,
    budget: Arc<crate::budget::NodeBudget>,
    minimum_chain_work: bitcoin_rs_consensus::header_rules::ChainWork,
    epoch: parking_lot::Mutex<Option<HeldEpoch<crate::chain_effects::ChainFollowers>>>,
    connected: arc_swap::ArcSwapOption<bitcoin_rs_chain::chain::TipSnapshot>,
    #[cfg(test)]
    pub(crate) commit_fixture_epoch: bool,
    #[cfg(test)]
    pub(crate) refuse_next_close: core::sync::atomic::AtomicBool,
}

#[cfg(feature = "test-seam")]
pub(crate) const CONNECT_SUB_WINDOW_POINT: &str = "node::sync::connect_sub_window";

impl SyncEndpoint {
    #[must_use]
    pub fn new(
        handles: Arc<bitcoin_rs_chain::Chainstate>,
        followers: crate::chain_effects::ChainFollowers,
        budget: Arc<crate::budget::NodeBudget>,
    ) -> Self {
        Self {
            block_tree: handles.block_tree_reader(),
            minimum_chain_work: bitcoin_rs_consensus::header_rules::ChainWork::from_be_bytes(
                handles.network().minimum_chain_work(),
            ),
            handles,
            followers,
            budget,
            epoch: parking_lot::Mutex::new(None),
            connected: arc_swap::ArcSwapOption::empty(),
            #[cfg(test)]
            commit_fixture_epoch: false,
            #[cfg(test)]
            refuse_next_close: core::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn minimum_chain_work(&self) -> bitcoin_rs_consensus::header_rules::ChainWork {
        self.minimum_chain_work
    }

    pub(crate) fn staged_image_charge(&self) -> usize {
        usize::try_from(
            self.budget
                .committed_bytes(bitcoin_rs_storage::budget::BudgetOwner::StagedImages),
        )
        .unwrap_or(usize::MAX)
    }

    pub(crate) fn connect_window(&self, payloads: &[&BlockImage]) -> Result<usize, WindowStop> {
        let mut slot = self.epoch.lock();
        let epoch = match slot.as_mut() {
            Some(epoch) => epoch,
            None if payloads.is_empty() => return Ok(0),
            None => slot.insert(self.handles.hold_epoch(self.followers.clone())?),
        };
        let mut settled = 0;
        let shutdown = self.handles.shutdown_reader();
        let mut start = epoch.len().min(payloads.len());
        loop {
            #[cfg(feature = "test-seam")]
            bitcoin_rs_consensus::test_gate::point(CONNECT_SUB_WINDOW_POINT);
            if shutdown.is_triggered() {
                break;
            }
            let end = start
                + bitcoin_rs_chain::window_len_within(
                    payloads[start..]
                        .iter()
                        .map(|payload| payload.bytes().len()),
                    self.budget.script_batch_limits(),
                );
            match epoch.connect_window(&payloads[settled..end]) {
                Ok(committed) => settled += committed.len(),
                Err(mut error) => {
                    error.applied += settled;
                    self.connected.store(None);
                    slot.take();
                    return Err(error.into());
                }
            }
            if end == payloads.len() {
                break;
            }
            start = end;
        }
        let close = epoch.is_empty();
        #[cfg(test)]
        let close = close || self.commit_fixture_epoch;
        if !close {
            self.connected.store(epoch.tip().cloned().map(Arc::new));
            return Ok(settled);
        }
        let result = slot.take().map_or_else(
            || Ok(Vec::new()),
            |epoch| epoch.commit(&payloads[settled..]),
        );
        self.connected.store(None);
        result
            .map(|committed| settled + committed.len())
            .map_err(|mut error| {
                error.applied += settled;
                error.into()
            })
    }

    #[cfg(test)]
    pub(crate) fn with_minimum_chain_work(
        mut self,
        minimum: bitcoin_rs_consensus::header_rules::ChainWork,
    ) -> Self {
        self.minimum_chain_work = minimum;
        self
    }

    #[cfg(test)]
    pub(crate) fn close_for_recovery(&self) {
        self.handles.fail_closed_for_recovery();
    }
    #[cfg(test)]
    pub(crate) fn fail_next_commit(&self) {
        self.handles
            .commit_authority()
            .store()
            .arm_persist_fault(bitcoin_rs_storage::PersistFault::FailApply);
    }

    pub(crate) fn closed_for_recovery(&self) -> bool {
        self.handles.is_closed_for_recovery()
    }

    #[cfg(test)]
    pub(crate) fn request_shutdown(&self) {
        self.handles.request_shutdown();
    }

    #[cfg(test)]
    pub(crate) fn shutdown_reader(&self) -> bitcoin_rs_consensus::latch::LatchReader {
        self.handles.shutdown_reader()
    }

    pub(crate) fn network(&self) -> Network {
        self.handles.network()
    }

    pub(crate) fn block_tree(
        &self,
    ) -> parking_lot::RwLockReadGuard<'_, bitcoin_rs_chain::chain::BlockTree> {
        self.block_tree.read()
    }

    pub(crate) fn chain_tip(&self) -> Option<Arc<bitcoin_rs_chain::chain::TipSnapshot>> {
        self.handles.header_tip()
    }

    pub(crate) fn connected_tip(&self) -> Option<Arc<bitcoin_rs_chain::chain::TipSnapshot>> {
        self.connected
            .load_full()
            .or_else(|| self.handles.applied_tip_snapshot())
    }

    pub(crate) fn durable_height(&self) -> u32 {
        self.handles
            .applied_tip_snapshot()
            .map_or(0, |tip| tip.height)
    }

    pub(crate) fn bootstrap_genesis(&self) {
        if let Err(error) = crate::chain_effects::bootstrap_genesis(&self.handles, &self.followers)
        {
            tracing::warn!(%error, "failed to bootstrap genesis");
        }
    }

    pub(crate) fn admit_headers(&self, headers: &[Header]) -> HeaderAdmission {
        let admitted = match self.epoch.lock().as_ref() {
            Some(epoch) => epoch.admit_headers(headers),
            None => self.handles.admit_headers(headers),
        };
        match admitted {
            Ok(outcome) => HeaderAdmission::Accepted {
                accepted: outcome.accepted,
                announced_tip: outcome.announced_tip,
                active_height: outcome.active_height,
                demoted_tip: outcome.demoted_tip,
            },
            Err(bitcoin_rs_chain::HeaderAdmissionError::Rejected(error)) => {
                HeaderAdmission::Rejected(error)
            }
            Err(bitcoin_rs_chain::HeaderAdmissionError::Refused(error)) => {
                HeaderAdmission::Refused(bitcoin_rs_chain::chain::HeaderRefusal::from_cause(&error))
            }
        }
    }

    pub(crate) fn check_body_binding(
        &self,
        block: &BlockImage,
    ) -> Result<(), bitcoin_rs_consensus::ConsensusError> {
        let hash = Hash256::from(block.block_hash());
        let segwit_active = {
            let tree = self.block_tree.read();
            tree.lookup(hash)
                .and_then(|node_id| tree.node(node_id).ok())
                .is_none_or(|node| {
                    bitcoin_rs_chain::chain::softfork_state(
                        &tree,
                        self.handles.network(),
                        node.parent,
                        node.height,
                    )
                    .segwit_active
                })
        };
        bitcoin_rs_consensus::check_image_body_binding(
            block,
            bitcoin_rs_consensus::BlockRuleContext { segwit_active },
        )
    }

    pub(crate) fn connect_and_close_epoch(
        &self,
        payloads: &[&BlockImage],
    ) -> Result<usize, WindowStop> {
        let durable = self.connect_window(payloads)?;
        let committed = self
            .close_epoch(&payloads[durable..])
            .map_err(|mut error| {
                error.applied += durable;
                error
            })?;
        Ok(durable + committed)
    }

    pub(crate) fn close_epoch(&self, payloads: &[&BlockImage]) -> Result<usize, WindowStop> {
        let mut slot = self.epoch.lock();
        #[cfg(test)]
        if self
            .refuse_next_close
            .swap(false, core::sync::atomic::Ordering::AcqRel)
        {
            return Err(WindowStop {
                applied: 0,
                disposition: WindowApplyDisposition::Operational,
                invalidated: Box::default(),
                source: Box::new(ConnectFailure::Apply(
                    bitcoin_rs_chain::ApplyError::ConcurrentChainChange,
                )),
            });
        }
        let Some(epoch) = slot.take() else {
            return Ok(0);
        };
        let result = epoch
            .commit(payloads)
            .map(|committed| committed.len())
            .map_err(WindowStop::from);
        self.connected.store(None);
        result
    }

    pub(crate) fn epoch_contended(&self) -> bool {
        self.epoch.lock().as_ref().is_some_and(HeldEpoch::contended)
    }

    pub(crate) fn switch_to_branch(
        &self,
        target: bitcoin_rs_chain::chain::NodeId,
        staged_body: &mut dyn FnMut(Hash256) -> Option<BlockImage>,
        connected_body: &mut dyn FnMut(Hash256),
    ) -> Result<(), ReorgError> {
        crate::reorg::switch_to_branch(
            &self.handles,
            &self.followers,
            target,
            staged_body,
            connected_body,
        )
        .inspect_err(|error| {
            if matches!(error, ReorgError::ConnectFailed { invalidated, .. } if !invalidated.is_empty()) {
                self.handles.reevaluate_assume_valid();
            }
        })
    }

    #[must_use]
    pub(crate) fn has_block_body_store(&self) -> bool {
        self.handles.block_body_store().is_some()
    }
}

#[cfg(test)]
pub(crate) fn fixture_insert_header_node(
    handles: &bitcoin_rs_chain::Chainstate,
    parent: bitcoin_rs_chain::chain::NodeId,
    header: bitcoin_rs_consensus::primitives::Header,
    status: bitcoin_rs_chain::chain::NodeStatus,
) -> Result<bitcoin_rs_chain::chain::NodeId, bitcoin_rs_chain::chain::ChainError> {
    let mut tree = handles.block_tree().write();
    tree.insert_node(Some(parent), header, status)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arc_swap::ArcSwapOption;
    use bitcoin_rs_chain::chain::{BlockTree, NodeStatus, TipSnapshot, regtest_fixture};
    use bitcoin_rs_consensus::primitives::{
        Block, BlockHash, BlockImage, Hash256, Header, Network, OutPoint, Tx, TxIn, TxOut, Txid,
    };
    use bitcoin_rs_consensus::script::push_int;
    use bitcoin_rs_storage::{split_chainstate_cache_budget, utxo::UtxoSet};
    use hashbrown::HashMap;
    use parking_lot::{Mutex, RwLock};

    use super::WindowStop;
    use crate::test_support::TestError;
    use bitcoin_rs_chain::{Chainstate, WindowApplyDisposition};

    fn sync_unit_test_budget() -> Arc<crate::budget::NodeBudget> {
        Arc::new(crate::budget::NodeBudget::from_chainstate_cache_budget(
            split_chainstate_cache_budget(16),
            1,
        ))
    }

    #[test]
    fn window_failure_keeps_committed_followers_and_native_retry_policy()
    -> Result<(), crate::test_support::TestError> {
        let genesis = Network::Regtest.genesis_block();
        let first = regtest_fixture::mined_block_with_prev_hash(
            genesis.block_hash(),
            1,
            vec![regtest_fixture::coinbase(1)],
        )?;
        let invalid = regtest_fixture::mined_block_with_prev_hash(
            first.block_hash(),
            2,
            vec![regtest_fixture::coinbase(2), regtest_fixture::coinbase(3)],
        )?;
        let child = regtest_fixture::mined_block_with_prev_hash(
            invalid.block_hash(),
            3,
            vec![regtest_fixture::coinbase(3)],
        )?;
        let invalid_hashes = vec![
            Hash256::from(invalid.block_hash()),
            Hash256::from(child.block_hash()),
        ];
        let mut tree = BlockTree::new();
        let mut parent = tree.insert_node(None, genesis.header, NodeStatus::HeaderValid)?;
        for block in [&first, &invalid, &child] {
            parent = tree.insert_node(Some(parent), block.header, NodeStatus::HeaderValid)?;
        }
        let handles = Arc::new(apply_handles(
            tree.tip_handle(),
            Arc::new(ArcSwapOption::empty()),
            Arc::new(RwLock::new(tree)),
        ));
        let followers = crate::chain_effects::ChainFollowers::noop();
        let adapter = super::SyncEndpoint::new(
            Arc::clone(&handles),
            followers.clone(),
            sync_unit_test_budget(),
        );
        adapter.bootstrap_genesis();
        let mut mutated = invalid.clone();
        mutated.txs.pop();
        for (blocks, disposition, applied, invalidated) in [
            (
                vec![&first, &mutated, &child],
                WindowApplyDisposition::BodyMutated,
                1,
                vec![],
            ),
            (
                vec![&invalid, &child],
                WindowApplyDisposition::Permanent,
                0,
                invalid_hashes,
            ),
        ] {
            let owned_payloads = blocks
                .iter()
                .map(|block| BlockImage::from_local((*block).clone()))
                .collect::<Vec<_>>();
            let payloads: Vec<&BlockImage> = owned_payloads.iter().collect();
            let error = match adapter.connect_window(&payloads) {
                Ok(count) => panic!("invalid window committed {count} blocks"),
                Err(error) => error,
            };
            assert_eq!(error.disposition, disposition);
            assert_eq!(error.applied, applied);
            assert_eq!(error.invalidated.as_ref(), invalidated);
            let tip = adapter
                .connected_tip()
                .ok_or(TestError::Missing("committed tip"))?;
            assert_eq!(
                (tip.height, tip.hash),
                (1, Hash256::from(first.block_hash()))
            );
            let log = followers.block_log();
            let log = log.read();
            assert_eq!(log.len(), 2);
            assert_eq!(
                log.last()
                    .ok_or(TestError::Missing("committed follower"))?
                    .hash,
                first.block_hash()
            );
        }
        Ok(())
    }

    // RCV-02, WIN-08, SYNC-04
    #[test]
    fn a_failure_after_several_windows_settles_exactly_the_committed_prefix()
    -> Result<(), crate::test_support::TestError> {
        const INVALID_AT: usize = 4;
        let genesis = Network::Regtest.genesis_block();
        let mut blocks = Vec::new();
        let mut parent = genesis.block_hash();
        for height in 1..=u32::try_from(INVALID_AT)? {
            let block = regtest_fixture::mined_block_with_prev_hash(
                parent,
                height,
                vec![regtest_fixture::coinbase(height)],
            )?;
            parent = block.block_hash();
            blocks.push(block);
        }
        let invalid_height = u32::try_from(INVALID_AT + 1)?;
        let invalid = regtest_fixture::mined_block_with_prev_hash(
            parent,
            invalid_height,
            vec![
                regtest_fixture::coinbase(invalid_height),
                regtest_fixture::coinbase(invalid_height + 1),
            ],
        )?;
        let child = regtest_fixture::mined_block_with_prev_hash(
            invalid.block_hash(),
            invalid_height + 1,
            vec![regtest_fixture::coinbase(invalid_height + 1)],
        )?;
        blocks.push(invalid);
        blocks.push(child);

        let mut tree = BlockTree::new();
        let mut node = tree.insert_node(None, genesis.header, NodeStatus::HeaderValid)?;
        for block in &blocks {
            node = tree.insert_node(Some(node), block.header, NodeStatus::HeaderValid)?;
        }
        let budget = Arc::new(crate::budget::NodeBudget::new(
            crate::budget::BudgetCaps {
                staged_images: 256,
                engine_cache: 0,
                coin_cache: 0,
                facts_queue: 0,
                index_builder: 0,
                query_views: 0,
                peer_outbound: 0,
                foreground_reserve: 0,
            },
            1,
        ));
        let mut chainstate = apply_handles(
            tree.tip_handle(),
            Arc::new(ArcSwapOption::empty()),
            Arc::new(RwLock::new(tree)),
        );
        chainstate.set_prevout_charge(bitcoin_rs_storage::budget::ChargeHandle::new(
            budget.clone(),
            bitcoin_rs_storage::budget::BudgetOwner::StagedImages,
        ));
        let handles = Arc::new(chainstate);
        let followers = crate::chain_effects::ChainFollowers::noop();
        let adapter =
            super::SyncEndpoint::new(Arc::clone(&handles), followers.clone(), Arc::clone(&budget));
        adapter.bootstrap_genesis();

        let owned_payloads: Vec<BlockImage> = blocks
            .iter()
            .map(|block| BlockImage::from_local(block.clone()))
            .collect();
        let largest = owned_payloads
            .iter()
            .map(|payload| payload.bytes().len())
            .max()
            .ok_or(TestError::Missing("payloads"))?;
        assert!(
            budget.script_batch_limits().max_bytes < 2 * largest,
            "each script window must hold one block"
        );
        let payloads: Vec<&BlockImage> = owned_payloads.iter().collect();
        let error = match adapter.connect_window(&payloads) {
            Ok(count) => panic!("a window with an invalid block committed {count} blocks"),
            Err(error) => error,
        };

        assert_eq!(error.disposition, WindowApplyDisposition::Permanent);
        assert_eq!(error.applied, INVALID_AT);
        assert_eq!(
            error.invalidated.as_ref(),
            [
                Hash256::from(blocks[INVALID_AT].block_hash()),
                Hash256::from(blocks[INVALID_AT + 1].block_hash()),
            ]
        );
        let tip = adapter
            .connected_tip()
            .ok_or(TestError::Missing("committed tip"))?;
        assert_eq!(
            (tip.height, tip.hash),
            (
                u32::try_from(INVALID_AT)?,
                Hash256::from(blocks[INVALID_AT - 1].block_hash())
            )
        );
        let log = followers.block_log();
        let settled: Vec<BlockHash> = log.read().iter().skip(1).map(|entry| entry.hash).collect();
        let expected: Vec<BlockHash> = blocks[..INVALID_AT].iter().map(Block::block_hash).collect();
        assert_eq!(settled, expected);
        assert_eq!(
            budget.charged_bytes(bitcoin_rs_storage::budget::BudgetOwner::StagedImages),
            0
        );
        Ok(())
    }

    fn apply_handles(
        chain_tip: Arc<ArcSwapOption<TipSnapshot>>,
        applied_tip: Arc<ArcSwapOption<TipSnapshot>>,
        block_tree: Arc<RwLock<BlockTree>>,
    ) -> Chainstate {
        Chainstate::new(
            Network::Regtest,
            chain_tip,
            applied_tip,
            block_tree,
            Arc::new(UtxoSet::new()),
            Arc::new(bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(
                bitcoin_rs_storage::utxo::stats::CoinStats::default(),
            )),
            Arc::new(bitcoin_rs_chain::events::ChainEventPublisher::detached(0)),
        )
    }

    const GENESIS_TIME: u32 = 1_296_688_602;

    fn mined_block_with_prev_hash(
        prev_blockhash: BlockHash,
        height: u32,
        txdata: Vec<Tx>,
    ) -> Block {
        use bitcoin_rs_consensus::primitives::CompactTarget;
        let mut block = Block {
            header: Header {
                version: 4,
                prev_blockhash,
                merkle_root: Hash256::default(),
                time: GENESIS_TIME.saturating_add(height),
                bits: CompactTarget::from_consensus(regtest_fixture::REGTEST_BITS),
                nonce: 0,
            },
            txs: txdata,
        };
        block.header.merkle_root = regtest_fixture::merkle_root(&block.txs).unwrap_or_default();
        if let Err(error) = regtest_fixture::mine_block_to_declared_target(&mut block) {
            panic!("regtest target must be reachable: {error}");
        }
        block
    }

    type MaturedChain = (Chainstate, Vec<Block>, HashMap<Hash256, BlockImage>);

    fn matured_chain(depth: u32) -> Result<MaturedChain, crate::test_support::TestError> {
        use bitcoin_rs_consensus::primitives::{Amount, LockTime, Script, Sequence, Witness};
        let genesis = Network::Regtest.genesis_block();
        let mut tree = BlockTree::new();
        let mut parent = tree.insert_node(None, genesis.header, NodeStatus::HeaderValid)?;
        let subsidy = 5_000_000_000_u64;
        let mut prev_hash = genesis.block_hash();
        let mut blocks: Vec<Block> = Vec::new();
        for height in 1..=depth {
            let mut coinbase = regtest_fixture::coinbase(height);
            if height == 1 {
                coinbase.outputs[0].value = Amount::from_sat(subsidy);
            }
            let mut txs = vec![coinbase];
            if height == depth {
                let first_txid = blocks[0].txs[0].txid();
                txs.push(Tx {
                    version: 2,
                    inputs: vec![TxIn {
                        previous_output: OutPoint::new(first_txid, 0),
                        script_sig: Script::from_bytes(push_int(1)),
                        sequence: Sequence::MAX,
                        witness: Witness::new(),
                    }],
                    outputs: vec![TxOut {
                        value: Amount::from_sat(subsidy - 100_000),
                        script_pubkey: Script::new(),
                    }],
                    lock_time: LockTime::ZERO,
                });
            }
            let block = mined_block_with_prev_hash(prev_hash, height, txs);
            parent = tree.insert_node(Some(parent), block.header, NodeStatus::HeaderValid)?;
            prev_hash = block.block_hash();
            blocks.push(block);
        }
        let handles = apply_handles(
            tree.tip_handle(),
            Arc::new(ArcSwapOption::empty()),
            Arc::new(RwLock::new(tree)),
        );
        handles.apply_block(&BlockImage::from_local(genesis))?;
        for block in &blocks {
            handles.apply_block(&BlockImage::from_local(block.clone()))?;
        }
        let bodies = blocks
            .iter()
            .map(|block| {
                (
                    Hash256::from_le_bytes(block.block_hash().as_bytes()),
                    BlockImage::from_local(block.clone()),
                )
            })
            .collect();
        Ok((handles, blocks, bodies))
    }

    #[cfg(test)]
    mod staged_branch_switch {
        use super::*;
        use crate::test_support::TestError;

        #[test]
        fn branch_switch_uses_staged_bodies_without_durable_store()
        -> Result<(), crate::test_support::TestError> {
            use bitcoin_rs_consensus::primitives::Script;
            let (handles, main, mut bodies) = matured_chain(101)?;
            assert!(
                handles.block_body_store().is_none(),
                "fixture must not fall back to durable body storage"
            );
            let followers = crate::chain_effects::ChainFollowers::noop();
            let applied_tip = handles.applied_tip_reader();

            let fork_root_hash = main[99].block_hash();
            let mut fork_parent = handles
                .block_tree()
                .read()
                .lookup(Hash256::from_le_bytes(fork_root_hash.as_bytes()))
                .ok_or(TestError::Missing("fork root node"))?;
            let mut fork_prev = fork_root_hash;
            let mut fork = Vec::new();
            for height in 101..=103_u32 {
                let mut coinbase = regtest_fixture::coinbase(height);
                coinbase.outputs[0].script_pubkey = Script::from_bytes(push_int(2));
                let block = mined_block_with_prev_hash(fork_prev, height, vec![coinbase]);
                fork_parent = crate::sync::fixture_insert_header_node(
                    &handles,
                    fork_parent,
                    block.header,
                    NodeStatus::HeaderValid,
                )?;
                fork_prev = block.block_hash();
                bodies.insert(
                    Hash256::from_le_bytes(block.block_hash().as_bytes()),
                    BlockImage::from_local(block.clone()),
                );
                fork.push(block);
            }
            let fork_tip = fork_parent;
            let main_tip_hash = Hash256::from_le_bytes(main[100].block_hash().as_bytes());

            let staged = &bodies;
            let mut retired = Vec::new();
            crate::reorg::switch_to_branch(
                &handles,
                &followers,
                fork_tip,
                |hash| staged.get(&hash).cloned(),
                |hash| retired.push(hash),
            )?;
            let tip = applied_tip
                .load_full()
                .ok_or(TestError::Missing("published branch-switch tip"))?;
            assert_eq!(
                tip.hash,
                Hash256::from_le_bytes(fork[2].block_hash().as_bytes()),
                "the switch must reach the fork tip using staged bodies alone"
            );
            assert_eq!(
                retired.len(),
                3,
                "every connected body retires once, in connect order"
            );

            let main_target = handles
                .block_tree()
                .read()
                .lookup(main_tip_hash)
                .ok_or(TestError::Missing("original branch tip"))?;
            crate::reorg::switch_to_branch(
                &handles,
                &followers,
                main_target,
                |hash| staged.get(&hash).cloned(),
                |hash| retired.push(hash),
            )?;
            let restored = applied_tip
                .load_full()
                .ok_or(TestError::Missing("published reverse-switch tip"))?;
            assert_eq!(
                restored.hash, main_tip_hash,
                "bounded staging must supply the reverse branch switch without durable storage"
            );
            assert_eq!(
                retired.len(),
                4,
                "the reconnected main body retires as well"
            );
            Ok(())
        }

        #[test]
        fn branch_switch_replans_after_a_competing_connect_before_transition()
        -> Result<(), crate::test_support::TestError> {
            use bitcoin_rs_consensus::primitives::Script;
            let (handles, main, mut bodies) = matured_chain(101)?;
            let followers = crate::chain_effects::ChainFollowers::noop();
            let applied_tip = handles.applied_tip_reader();

            let fork_root_hash = main[99].block_hash();
            let mut fork_parent = handles
                .block_tree()
                .read()
                .lookup(Hash256::from_le_bytes(fork_root_hash.as_bytes()))
                .ok_or(TestError::Missing("fork root node"))?;
            let mut fork_prev = fork_root_hash;
            let mut fork = Vec::new();
            for height in 101..=103_u32 {
                let mut coinbase = regtest_fixture::coinbase(height);
                coinbase.outputs[0].script_pubkey = Script::from_bytes(push_int(2));
                let block = mined_block_with_prev_hash(fork_prev, height, vec![coinbase]);
                fork_parent = crate::sync::fixture_insert_header_node(
                    &handles,
                    fork_parent,
                    block.header,
                    NodeStatus::HeaderValid,
                )?;
                fork_prev = block.block_hash();
                bodies.insert(
                    Hash256::from_le_bytes(block.block_hash().as_bytes()),
                    BlockImage::from_local(block.clone()),
                );
                fork.push(block);
            }

            let main_tip_id = handles
                .block_tree()
                .read()
                .lookup(Hash256::from_le_bytes(main[100].block_hash().as_bytes()))
                .ok_or(TestError::Missing("main branch tip"))?;
            let mut racing_coinbase = regtest_fixture::coinbase(102);
            racing_coinbase.outputs[0].script_pubkey = Script::from_bytes(push_int(3));
            let racing =
                mined_block_with_prev_hash(main[100].block_hash(), 102, vec![racing_coinbase]);
            crate::sync::fixture_insert_header_node(
                &handles,
                main_tip_id,
                racing.header,
                NodeStatus::HeaderValid,
            )?;
            bodies.insert(
                Hash256::from_le_bytes(racing.block_hash().as_bytes()),
                BlockImage::from_local(racing.clone()),
            );

            let (preloaded_tx, preloaded_rx) = std::sync::mpsc::sync_channel(0);
            let (continue_tx, continue_rx) = std::sync::mpsc::sync_channel(0);
            std::thread::scope(|scope| -> Result<(), crate::test_support::TestError> {
                let handles = &handles;
                let bodies = &bodies;
                let worker = scope.spawn(move || {
                    let mut paused = false;
                    crate::reorg::switch_to_branch(
                        handles,
                        &followers,
                        fork_parent,
                        |hash| {
                            let body = bodies.get(&hash).cloned();
                            if !paused {
                                paused = true;
                                assert!(preloaded_tx.send(()).is_ok());
                                assert!(continue_rx.recv().is_ok());
                            }
                            body
                        },
                        |_| {},
                    )
                });
                preloaded_rx
                    .recv()
                    .map_err(|_| TestError::Timeout("branch switch pauses after preloading"))?;
                handles.apply_block(&BlockImage::from_local(racing))?;
                continue_tx
                    .send(())
                    .map_err(|_| TestError::ExpectationFailed("branch switch replans"))?;
                worker.join().map_err(|_| TestError::ThreadPanicked)??;
                Ok(())
            })?;

            let tip = applied_tip
                .load_full()
                .ok_or(TestError::Missing("published branch-switch tip"))?;
            assert_eq!(
                tip.hash,
                Hash256::from_le_bytes(fork[2].block_hash().as_bytes()),
                "the locked replan must absorb the competing connect and still reach the target"
            );
            Ok(())
        }
    }

    #[cfg(test)]
    mod reorg_invalidation {
        use super::*;
        use crate::test_support::TestError;

        use bitcoin_rs_storage::StorageError;
        use bitcoin_rs_storage::block_body::BlockBodyStore;
        use bitcoin_rs_storage::memory_kv::MemoryKvStore;
        use bitcoin_rs_storage::{
            CoinStore, CommitAuthority, KvDurableHeadStore, KvStore, KvUndoStore,
        };
        use parking_lot::Mutex;

        #[derive(Default)]
        struct Bodies {
            bodies: Mutex<HashMap<(u32, Hash256), Vec<u8>>>,
        }

        impl BlockBodyStore for Bodies {
            fn persist_block_body(
                &self,
                height: u32,
                hash: Hash256,
                body: &[u8],
            ) -> Result<(), StorageError> {
                self.bodies.lock().insert((height, hash), body.to_vec());
                Ok(())
            }

            fn load_block_body(
                &self,
                height: u32,
                hash: Hash256,
            ) -> Result<Option<Vec<u8>>, StorageError> {
                Ok(self.bodies.lock().get(&(height, hash)).cloned())
            }

            fn sync(&self) -> Result<(), StorageError> {
                Ok(())
            }
        }

        type MaturedBodyStore = (
            Chainstate,
            Vec<Block>,
            HashMap<Hash256, BlockImage>,
            Arc<Bodies>,
        );

        fn matured_chain_with_body_store()
        -> Result<MaturedBodyStore, crate::test_support::TestError> {
            let (_, main, _) = matured_chain(101)?;
            let genesis = Network::Regtest.genesis_block();
            let mut tree = BlockTree::new();
            let mut parent = tree.insert_node(None, genesis.header, NodeStatus::HeaderValid)?;
            for block in &main {
                parent = tree.insert_node(Some(parent), block.header, NodeStatus::HeaderValid)?;
            }
            let bodies_store = Arc::new(Bodies::default());
            let retention = Arc::new(bitcoin_rs_storage::RetentionRegistry::new());
            let mem_store = Arc::new(MemoryKvStore::default());
            let durable_head = Arc::new(KvDurableHeadStore::new(Arc::clone(&mem_store)));
            let undo_store = Arc::new(KvUndoStore::new(Arc::clone(&mem_store)));
            let dyn_store: Arc<dyn KvStore> = mem_store;
            let coins = Arc::new(CoinStore::open(Arc::clone(&dyn_store), 64 * 1024 * 1024));
            let commit_authority = Arc::new(CommitAuthority::new(dyn_store, Arc::clone(&coins)));
            let handles =
                bitcoin_rs_chain::Chainstate::from_parts(bitcoin_rs_chain::ChainstateParts {
                    network: Network::Regtest,
                    block_tree: tree,
                    restored_applied_tip: None,
                    utxo: Arc::new(UtxoSet::new()),
                    coin_stats: Arc::new(bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(
                        bitcoin_rs_storage::utxo::stats::CoinStats::default(),
                    )),
                    chain_events: Arc::new(
                        bitcoin_rs_chain::events::ChainEventPublisher::detached(0),
                    ),
                    block_body_store: Some(bodies_store.clone()),
                    undo_store,
                    durable_head,
                    coins,
                    commit_authority,
                    chain_transition: bitcoin_rs_chain::chain::TransitionDomain::new().authority(),
                    assume_valid_height: 0,
                    validation_mode: bitcoin_rs_chain::ValidationMode::AssumeValid,
                    validation_engine: bitcoin_rs_consensus::ValidationEngine::Native,
                    rule_profile: bitcoin_rs_consensus::verify_block::RuleProfile::BITCOIN,
                    script_cache: None,
                    capture_rawtx: false,
                    capture_block_bytes: true,
                    retention: bitcoin_rs_storage::MandatoryRetention::new(Arc::clone(&retention)),
                    history: bitcoin_rs_storage::pruning::HistoryAccess::new(
                        retention,
                        bitcoin_rs_storage::pruning::RetentionBudget::from_blocks(288),
                    ),
                    consensus_quarantine:
                        bitcoin_rs_chain::quarantine::ConsensusQuarantine::detached(
                            Network::Regtest,
                        ),
                });
            handles.apply_block(&BlockImage::from_local(genesis))?;
            for block in &main {
                handles.apply_block(&BlockImage::from_local(block.clone()))?;
            }
            let bodies = main
                .iter()
                .map(|block| {
                    (
                        Hash256::from_le_bytes(block.block_hash().as_bytes()),
                        BlockImage::from_local(block.clone()),
                    )
                })
                .collect();
            Ok((handles, main, bodies, bodies_store))
        }

        #[test]
        fn branch_switch_retires_only_the_connected_prefix_after_connect_failure()
        -> Result<(), crate::test_support::TestError> {
            use bitcoin_rs_consensus::primitives::{Amount, Script};
            let (handles, main, mut bodies) = matured_chain(101)?;
            let handles = Arc::new(handles);
            let followers = crate::chain_effects::ChainFollowers::noop();
            let adapter = super::super::SyncEndpoint::new(
                Arc::clone(&handles),
                followers,
                super::sync_unit_test_budget(),
            );
            let applied_tip = handles.applied_tip_reader();
            let main_tip_hash = Hash256::from_le_bytes(main[100].block_hash().as_bytes());

            let fork_root_hash = main[99].block_hash();
            let mut fork_parent = handles
                .block_tree()
                .read()
                .lookup(Hash256::from_le_bytes(fork_root_hash.as_bytes()))
                .ok_or(TestError::Missing("fork root node"))?;
            let mut fork_prev = fork_root_hash;
            let mut fork = Vec::new();
            for height in 101..=102_u32 {
                let mut coinbase = regtest_fixture::coinbase(height);
                coinbase.outputs[0].script_pubkey = Script::from_bytes(push_int(2));
                let mut block = mined_block_with_prev_hash(fork_prev, height, vec![coinbase]);
                fork_parent = crate::sync::fixture_insert_header_node(
                    &handles,
                    fork_parent,
                    block.header,
                    NodeStatus::HeaderValid,
                )?;
                fork_prev = block.block_hash();
                if height == 102 {
                    block.txs[0].outputs[0].value = Amount::from_sat(2);
                }
                bodies.insert(
                    Hash256::from_le_bytes(block.block_hash().as_bytes()),
                    BlockImage::from_local(block.clone()),
                );
                fork.push(block);
            }

            let mut retired = Vec::new();
            let outcome = adapter.switch_to_branch(
                fork_parent,
                &mut |hash| bodies.get(&hash).cloned(),
                &mut |hash| retired.push(hash),
            );
            assert!(
                matches!(
                    outcome,
                    Err(crate::reorg::ReorgError::ConnectFailed {
                        stopped_at: 101,
                        connected: 1,
                        ref disposition,
                        ref invalidated,
                        ..
                    }) if *disposition == bitcoin_rs_chain::WindowApplyDisposition::BodyMutated
                        && invalidated.is_empty()
                ),
                "the mutated second body must fail as BodyMutated after one committed connect, \
         got {outcome:?}"
            );

            let tip = applied_tip
                .load_full()
                .ok_or(TestError::Missing("published partial-switch tip"))?;
            assert_eq!(
                tip.hash,
                Hash256::from_le_bytes(fork[0].block_hash().as_bytes()),
                "the valid prefix must remain committed"
            );
            let first = Hash256::from_le_bytes(fork[0].block_hash().as_bytes());
            let failed = Hash256::from_le_bytes(fork[1].block_hash().as_bytes());
            assert_eq!(
                retired,
                vec![first],
                "only the connected prefix body retires"
            );
            assert!(
                bodies.contains_key(&failed) && bodies.contains_key(&main_tip_hash),
                "the failed and disconnected bodies stay staged for a later switch"
            );
            assert_ne!(
                handles
                    .block_tree()
                    .read()
                    .node_by_hash(failed)
                    .map(|node| node.status),
                Some(NodeStatus::Invalid),
                "a mutated body must not invalidate the header subtree"
            );
            Ok(())
        }

        #[test]
        fn permanent_reorg_failure_invalidates_descendants()
        -> Result<(), crate::test_support::TestError> {
            let (handles, main, mut bodies) = matured_chain(101)?;
            let handles = Arc::new(handles);
            let followers = crate::chain_effects::ChainFollowers::noop();
            let adapter = super::super::SyncEndpoint::new(
                Arc::clone(&handles),
                followers,
                super::sync_unit_test_budget(),
            );
            let applied_tip = handles.applied_tip_reader();

            let main_tip_hash = Hash256::from_le_bytes(main[100].block_hash().as_bytes());
            let main_coin = OutPoint::new(main[100].txs[1].txid(), 0);
            let main_coin_before = handles.utxo_reader().get_entry(&main_coin)?;
            let utxo_len_before = handles.utxo().len();
            assert!(main_coin_before.is_some(), "main-tip spend must be live");
            let fork_root_hash = main[99].block_hash();
            let fork_root_id = handles
                .block_tree()
                .read()
                .lookup(Hash256::from_le_bytes(fork_root_hash.as_bytes()))
                .ok_or(TestError::Missing("fork root node"))?;
            let invalid = mined_block_with_prev_hash(fork_root_hash, 101, Vec::new());
            let invalid_id = crate::sync::fixture_insert_header_node(
                &handles,
                fork_root_id,
                invalid.header,
                NodeStatus::HeaderValid,
            )?;
            let descendant = mined_block_with_prev_hash(
                invalid.block_hash(),
                102,
                vec![regtest_fixture::coinbase(102)],
            );
            let descendant_id = crate::sync::fixture_insert_header_node(
                &handles,
                invalid_id,
                descendant.header,
                NodeStatus::HeaderValid,
            )?;
            for block in [&invalid, &descendant] {
                let staged = (*block).clone();
                bodies.insert(
                    Hash256::from_le_bytes(staged.block_hash().as_bytes()),
                    BlockImage::from_local(staged),
                );
            }

            let outcome = adapter.switch_to_branch(
                descendant_id,
                &mut |hash| bodies.get(&hash).cloned(),
                &mut |_| {},
            );
            assert!(
                matches!(
                    &outcome,
                    Err(crate::reorg::ReorgError::ConnectFailed {
                        disposition: bitcoin_rs_chain::WindowApplyDisposition::Permanent,
                        invalidated,
                        ..
                    }) if invalidated.len() == 2
                ),
                "an empty-block connect must fail Permanent and report the invalidated subtree, \
         got {outcome:?}"
            );

            {
                let tree = handles.block_tree().read();
                assert_eq!(tree.node(invalid_id)?.status, NodeStatus::Invalid);
                assert_eq!(tree.node(descendant_id)?.status, NodeStatus::Invalid);
                assert_eq!(
                    tree.tip().map(|tip| tip.hash),
                    Some(main_tip_hash),
                    "the valid main branch must win after subtree invalidation"
                );
            }
            assert_eq!(
                applied_tip.load_full().map(|tip| tip.hash),
                Some(main_tip_hash)
            );
            assert_eq!(handles.utxo().len(), utxo_len_before);
            assert_eq!(
                handles.utxo_reader().get_entry(&main_coin)?,
                main_coin_before
            );
            Ok(())
        }

        #[test]
        fn invalid_first_reorg_body_closes_if_old_body_disappears_during_restoration()
        -> Result<(), crate::test_support::TestError> {
            let (handles, main, mut bodies) = matured_chain(101)?;
            let handles = Arc::new(handles);
            let adapter = super::super::SyncEndpoint::new(
                Arc::clone(&handles),
                crate::chain_effects::ChainFollowers::noop(),
                super::sync_unit_test_budget(),
            );
            let old_tip_hash = Hash256::from_le_bytes(main[100].block_hash().as_bytes());
            let fork_root_hash = main[99].block_hash();
            let fork_root_id = handles
                .block_tree()
                .read()
                .lookup(Hash256::from_le_bytes(fork_root_hash.as_bytes()))
                .ok_or(TestError::Missing("fork root node"))?;
            let invalid = mined_block_with_prev_hash(fork_root_hash, 101, Vec::new());
            let invalid_id = crate::sync::fixture_insert_header_node(
                &handles,
                fork_root_id,
                invalid.header,
                NodeStatus::HeaderValid,
            )?;
            bodies.insert(
                Hash256::from_le_bytes(invalid.block_hash().as_bytes()),
                BlockImage::from_local(invalid),
            );

            let mut old_body_reads = 0;
            let outcome = adapter.switch_to_branch(
                invalid_id,
                &mut |hash| {
                    if hash == old_tip_hash {
                        old_body_reads += 1;
                        if old_body_reads == 3 {
                            return None;
                        }
                    }
                    bodies.get(&hash).cloned()
                },
                &mut |_| {},
            );
            let Err(crate::reorg::ReorgError::RestorationFailed { source, original }) = outcome
            else {
                panic!("restoration body loss must require recovery, got {outcome:?}");
            };
            assert!(matches!(
                *source,
                crate::reorg::ReorgError::MissingBody { hash, height: 101 }
                    if hash == old_tip_hash
            ));
            assert!(matches!(
                *original,
                crate::reorg::ReorgError::ConnectFailed {
                    disposition: bitcoin_rs_chain::WindowApplyDisposition::Permanent,
                    ..
                }
            ));
            assert_eq!(old_body_reads, 3);
            assert!(handles.is_closed_for_recovery());
            Ok(())
        }

        #[test]
        fn branch_switch_rejects_a_body_for_another_header_before_mutation()
        -> Result<(), crate::test_support::TestError> {
            use bitcoin_rs_consensus::primitives::Script;
            let (handles, main, mut bodies) = matured_chain(101)?;
            let followers = crate::chain_effects::ChainFollowers::noop();
            let applied_tip = handles.applied_tip_reader();
            let applied_before = applied_tip
                .load_full()
                .ok_or(TestError::Missing("applied tip"))?;
            let utxo_len_before = handles.utxo().len();

            let fork_root_hash = main[99].block_hash();
            let fork_root_id = handles
                .block_tree()
                .read()
                .lookup(Hash256::from_le_bytes(fork_root_hash.as_bytes()))
                .ok_or(TestError::Missing("fork root node"))?;
            let mut target_coinbase = regtest_fixture::coinbase(101);
            target_coinbase.outputs[0].script_pubkey = Script::from_bytes(push_int(2));
            let target = mined_block_with_prev_hash(fork_root_hash, 101, vec![target_coinbase]);
            let target_id = crate::sync::fixture_insert_header_node(
                &handles,
                fork_root_id,
                target.header,
                NodeStatus::HeaderValid,
            )?;
            let target_hash = Hash256::from_le_bytes(target.block_hash().as_bytes());
            let mut wrong_coinbase = regtest_fixture::coinbase(101);
            wrong_coinbase.outputs[0].script_pubkey = Script::from_bytes(push_int(3));
            let wrong = mined_block_with_prev_hash(fork_root_hash, 101, vec![wrong_coinbase]);
            bodies.insert(target_hash, BlockImage::from_local(wrong));

            let outcome = crate::reorg::switch_to_branch(
                &handles,
                &followers,
                target_id,
                |hash| bodies.get(&hash).cloned(),
                |_| {},
            );
            assert!(
                matches!(
                    outcome,
                    Err(crate::reorg::ReorgError::BodyHashMismatch { height: 101, .. })
                ),
                "a body keyed for another header must refuse before mutation, got {outcome:?}"
            );
            assert_eq!(
                applied_tip.load_full().map(|tip| tip.hash),
                Some(applied_before.hash),
                "a pre-mutation refusal must leave the applied tip untouched"
            );
            assert_eq!(
                handles.utxo().len(),
                utxo_len_before,
                "a pre-mutation refusal must leave the UTXO set untouched"
            );
            Ok(())
        }

        #[test]
        fn branch_switch_rejects_malformed_body_before_mutation()
        -> Result<(), crate::test_support::TestError> {
            use bitcoin_rs_consensus::primitives::Script;
            let (handles, main, bodies, bodies_store) = matured_chain_with_body_store()?;
            let followers = crate::chain_effects::ChainFollowers::noop();
            let applied_tip = handles.applied_tip_reader();
            let applied_before = applied_tip
                .load_full()
                .ok_or(TestError::Missing("applied tip"))?;
            let utxo_len_before = handles.utxo().len();

            let fork_root_hash = main[99].block_hash();
            let fork_root_id = handles
                .block_tree()
                .read()
                .lookup(Hash256::from_le_bytes(fork_root_hash.as_bytes()))
                .ok_or(TestError::Missing("fork root node"))?;
            let mut target_coinbase = regtest_fixture::coinbase(101);
            target_coinbase.outputs[0].script_pubkey = Script::from_bytes(push_int(2));
            let target = mined_block_with_prev_hash(fork_root_hash, 101, vec![target_coinbase]);
            let target_id = crate::sync::fixture_insert_header_node(
                &handles,
                fork_root_id,
                target.header,
                NodeStatus::HeaderValid,
            )?;
            let target_hash = Hash256::from_le_bytes(target.block_hash().as_bytes());
            let mut malformed = BlockImage::from_local(target).bytes().clone();
            malformed.truncate(malformed.len() - 1);
            bodies_store
                .persist_block_body(101, target_hash, &malformed)
                .map_err(|_| TestError::ExpectationFailed("malformed fixture persists"))?;

            let outcome = crate::reorg::switch_to_branch(
                &handles,
                &followers,
                target_id,
                |hash| {
                    if hash == target_hash {
                        return None;
                    }
                    bodies.get(&hash).cloned()
                },
                |_| {},
            );
            assert!(
                matches!(
                    outcome,
                    Err(crate::reorg::ReorgError::BodyDecode { height: 101, .. })
                ),
                "malformed body bytes must refuse before mutation, got {outcome:?}"
            );
            assert_eq!(
                applied_tip.load_full().map(|tip| tip.hash),
                Some(applied_before.hash),
                "a pre-mutation refusal must leave the applied tip untouched"
            );
            assert_eq!(
                handles.utxo().len(),
                utxo_len_before,
                "a pre-mutation refusal must leave the UTXO set untouched"
            );
            Ok(())
        }
    }

    #[cfg(test)]
    mod branch_connect_mempool {
        use super::*;
        use crate::test_support::TestError;
        use bitcoin_rs_consensus::ValidationEngine;

        #[test]
        fn mutated_connect_body_through_switch_to_branch_preserves_subtree()
        -> Result<(), crate::test_support::TestError> {
            use bitcoin_rs_consensus::primitives::{Amount, Script};
            let (handles, main, mut bodies) = matured_chain(101)?;
            let fork_root_hash = main[49].block_hash();
            let mut fork_parent = handles
                .block_tree()
                .read()
                .lookup(Hash256::from_le_bytes(fork_root_hash.as_bytes()))
                .ok_or(TestError::Missing("fork root node"))?;
            let mut fork_prev = fork_root_hash;
            let mut fork_blocks = Vec::new();
            for height in 51..=52_u32 {
                let mut coinbase = regtest_fixture::coinbase(height);
                coinbase.outputs[0].script_pubkey = Script::from_bytes(push_int(2));
                let block = mined_block_with_prev_hash(fork_prev, height, vec![coinbase]);
                fork_parent = crate::sync::fixture_insert_header_node(
                    &handles,
                    fork_parent,
                    block.header,
                    NodeStatus::HeaderValid,
                )?;
                fork_prev = block.block_hash();
                fork_blocks.push(block);
            }
            let fork_target = fork_parent;
            let invalid_id = handles
                .block_tree()
                .read()
                .lookup(Hash256::from_le_bytes(
                    fork_blocks[0].block_hash().as_bytes(),
                ))
                .ok_or(TestError::Missing("invalid fork node"))?;
            let descendant_id = handles
                .block_tree()
                .read()
                .lookup(Hash256::from_le_bytes(
                    fork_blocks[1].block_hash().as_bytes(),
                ))
                .ok_or(TestError::Missing("descendant fork node"))?;

            let mut corrupt = fork_blocks[0].clone();
            corrupt.txs[0].outputs[0].value = Amount::from_sat(2);
            fork_blocks[0] = corrupt;
            for block in &fork_blocks {
                bodies.insert(
                    Hash256::from_le_bytes(block.block_hash().as_bytes()),
                    BlockImage::from_local(block.clone()),
                );
            }

            let outcome = crate::reorg::switch_to_branch(
                &handles,
                &crate::chain_effects::ChainFollowers::noop(),
                fork_target,
                |hash| bodies.get(&hash).cloned(),
                |_| {},
            );

            let Err(crate::reorg::ReorgError::ConnectFailed {
                disconnected,
                connected,
                disposition,
                invalidated,
                ..
            }) = outcome
            else {
                panic!("mutated connect body must return ConnectFailed");
            };
            assert_eq!(
                disconnected, 51,
                "the full disconnect prefix must be reported"
            );
            assert_eq!(connected, 0, "nothing connected before the body mutation");
            assert_eq!(
                disposition,
                bitcoin_rs_chain::WindowApplyDisposition::BodyMutated
            );
            assert!(
                invalidated.is_empty(),
                "body mutation cannot poison headers"
            );
            {
                let tree = handles.block_tree().read();
                assert_eq!(tree.node(invalid_id)?.status, NodeStatus::HeaderValid);
                assert_eq!(tree.node(descendant_id)?.status, NodeStatus::HeaderValid);
            }
            let fork_root_id_hash = Hash256::from_le_bytes(fork_root_hash.as_bytes());
            assert_eq!(
                handles.applied_tip().load_full().map(|tip| tip.hash),
                Some(fork_root_id_hash),
                "the applied tip must be the fork root after disconnecting back to it"
            );
            Ok(())
        }

        #[test]
        fn disconnect_readmits_the_package_in_order_and_drops_the_nonfinal_member()
        -> Result<(), crate::test_support::TestError> {
            use bitcoin::hashes::{Hash as _, hash160};
            use bitcoin_rs_consensus::primitives::{
                Amount, LockTime, Script, Sequence, TxIn, TxOut, Witness,
            };
            use bitcoin_rs_mempool::{
                AdmissionOrigin, BodyInterest, Mempool, MempoolGateway, MempoolLimits,
                MempoolObserver, MutationEnvelope,
            };
            use bitcoin_rs_storage::StorageError;
            use bitcoin_rs_storage::block_body::BlockBodyStore;
            use bitcoin_rs_wire::mining::{
                BlockTemplateMode, BlockTemplateRequest, BlockTemplateResult, CoinbaseReserve,
                MiningControl,
            };
            use parking_lot::Mutex;

            #[derive(Default)]
            struct Stream(Mutex<Vec<(Txid, bitcoin_rs_mempool::MutationOutcome, AdmissionOrigin)>>);

            impl MempoolObserver for Stream {
                fn on_mutation(&self, envelope: &MutationEnvelope) {
                    let mut seen = self.0.lock();
                    for change in &envelope.result.changes {
                        seen.push((Txid::from(change.txid), change.outcome, envelope.origin));
                    }
                }
            }

            #[derive(Default)]
            struct Bodies {
                bodies: Mutex<HashMap<(u32, Hash256), Vec<u8>>>,
            }

            impl BlockBodyStore for Bodies {
                fn persist_block_body(
                    &self,
                    height: u32,
                    hash: Hash256,
                    body: &[u8],
                ) -> Result<(), StorageError> {
                    self.bodies.lock().insert((height, hash), body.to_vec());
                    Ok(())
                }

                fn load_block_body(
                    &self,
                    height: u32,
                    hash: Hash256,
                ) -> Result<Option<Vec<u8>>, StorageError> {
                    Ok(self.bodies.lock().get(&(height, hash)).cloned())
                }

                fn sync(&self) -> Result<(), StorageError> {
                    Ok(())
                }
            }

            let stream = Arc::new(Stream::default());
            let gateway = Arc::new(MempoolGateway::new(
                Arc::new(RwLock::new(Mempool::new(MempoolLimits::default()))),
                Some((stream.clone(), BodyInterest::Metadata)),
                ValidationEngine::Native,
                None,
            ));
            let followers = crate::chain_effects::ChainFollowers::new(
                Arc::new(RwLock::new(bitcoin_rs_index::block_log::BlockLog::new())),
                Arc::new(crate::NoOpZmqPublisher),
                None,
                None,
                Arc::new(crate::mining::MiningGenerationSignal::new()),
                Some(Arc::clone(&gateway)),
            );

            let redeem: Vec<u8> = vec![0x51];
            let p2sh = Script::from_bytes(
                [
                    vec![0xa9, 0x14],
                    hash160::Hash::hash(&redeem).to_byte_array().to_vec(),
                    vec![0x87],
                ]
                .concat(),
            );
            let redeem_sig = Script::from_bytes(bitcoin_rs_consensus::script::push_data(&redeem));

            let genesis = Network::Regtest.genesis_block();
            let mut tree = BlockTree::new();
            let mut parent_id = tree.insert_node(None, genesis.header, NodeStatus::HeaderValid)?;
            let mut prev_hash = genesis.block_hash();
            let mut blocks: Vec<Block> = Vec::new();
            let subsidy = 5_000_000_000_u64;
            let mut parent_tx: Option<Tx> = None;
            for height in 1..=101_u32 {
                let mut coinbase = regtest_fixture::coinbase(height);
                if height == 1 {
                    coinbase.outputs[0].value = Amount::from_sat(subsidy);
                    coinbase.outputs[0].script_pubkey = p2sh.clone();
                }
                let mut txs = vec![coinbase];
                if height == 101 {
                    let first_txid = blocks[0].txs[0].txid();
                    let parent = Tx {
                        version: 2,
                        inputs: vec![TxIn {
                            previous_output: OutPoint::new(first_txid, 0),
                            script_sig: redeem_sig.clone(),
                            sequence: Sequence::MAX,
                            witness: Witness::new(),
                        }],
                        outputs: vec![
                            TxOut {
                                value: Amount::from_sat(2_000_000_000),
                                script_pubkey: p2sh.clone(),
                            },
                            TxOut {
                                value: Amount::from_sat(2_900_000_000),
                                script_pubkey: p2sh.clone(),
                            },
                        ],
                        lock_time: LockTime::ZERO,
                    };
                    let child = Tx {
                        version: 2,
                        inputs: vec![TxIn {
                            previous_output: OutPoint::new(parent.txid(), 0),
                            script_sig: redeem_sig.clone(),
                            sequence: Sequence::MAX,
                            witness: Witness::new(),
                        }],
                        outputs: vec![TxOut {
                            value: Amount::from_sat(1_900_000_000),
                            script_pubkey: p2sh.clone(),
                        }],
                        lock_time: LockTime::ZERO,
                    };
                    txs.push(parent.clone());
                    txs.push(child);
                    parent_tx = Some(parent.clone());
                }
                let block = mined_block_with_prev_hash(prev_hash, height, txs);
                parent_id =
                    tree.insert_node(Some(parent_id), block.header, NodeStatus::HeaderValid)?;
                prev_hash = block.block_hash();
                blocks.push(block);
            }
            let retention = Arc::new(bitcoin_rs_storage::RetentionRegistry::new());
            let mem_store = Arc::new(bitcoin_rs_storage::memory_kv::MemoryKvStore::default());
            let durable_head = Arc::new(bitcoin_rs_storage::KvDurableHeadStore::new(Arc::clone(
                &mem_store,
            )));
            let undo_store = Arc::new(bitcoin_rs_storage::KvUndoStore::new(Arc::clone(&mem_store)));
            let dyn_store: Arc<dyn bitcoin_rs_storage::KvStore> = mem_store;
            let coins = Arc::new(bitcoin_rs_storage::CoinStore::open(
                Arc::clone(&dyn_store),
                64 * 1024 * 1024,
            ));
            let commit_authority = Arc::new(bitcoin_rs_storage::CommitAuthority::new(
                dyn_store,
                Arc::clone(&coins),
            ));
            let transition = bitcoin_rs_chain::chain::TransitionDomain::new();
            let handles = Arc::new(bitcoin_rs_chain::Chainstate::from_parts(
                bitcoin_rs_chain::ChainstateParts {
                    network: Network::Regtest,
                    block_tree: tree,
                    restored_applied_tip: None,
                    utxo: Arc::new(UtxoSet::new()),
                    coin_stats: Arc::new(bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(
                        bitcoin_rs_storage::utxo::stats::CoinStats::default(),
                    )),
                    chain_events: Arc::new(
                        bitcoin_rs_chain::events::ChainEventPublisher::detached(0),
                    ),
                    block_body_store: Some(Arc::new(Bodies::default())),
                    undo_store,
                    durable_head,
                    coins,
                    commit_authority,
                    chain_transition: transition.authority(),
                    assume_valid_height: 0,
                    validation_mode: bitcoin_rs_chain::ValidationMode::AssumeValid,
                    validation_engine: bitcoin_rs_consensus::ValidationEngine::Native,
                    rule_profile: bitcoin_rs_consensus::verify_block::RuleProfile::BITCOIN,
                    script_cache: None,
                    capture_rawtx: false,
                    capture_block_bytes: true,
                    retention: bitcoin_rs_storage::MandatoryRetention::new(Arc::clone(&retention)),
                    history: bitcoin_rs_storage::pruning::HistoryAccess::new(
                        retention,
                        bitcoin_rs_storage::pruning::RetentionBudget::from_blocks(288),
                    ),
                    consensus_quarantine:
                        bitcoin_rs_chain::quarantine::ConsensusQuarantine::detached(
                            Network::Regtest,
                        ),
                },
            ));
            handles.apply_block(&BlockImage::from_local(genesis))?;
            for block in &blocks[..100] {
                handles.apply_block(&BlockImage::from_local(block.clone()))?;
            }

            let parent = parent_tx.ok_or(TestError::Missing("built package transaction"))?;
            let tip = &blocks[100];
            followers.apply_connect(&handles, &BlockImage::from_local(tip.clone()))?;
            let child_txid = tip.txs[2].txid();

            let nonfinal = Tx {
                version: 2,
                inputs: vec![TxIn {
                    previous_output: OutPoint::new(parent.txid(), 1),
                    script_sig: redeem_sig,
                    sequence: Sequence::from_consensus(0xffff_fffe),
                    witness: Witness::new(),
                }],
                outputs: vec![TxOut {
                    value: Amount::from_sat(2_800_000_000),
                    script_pubkey: p2sh,
                }],
                lock_time: LockTime::from_consensus(GENESIS_TIME + 95),
            };
            let nonfinal_txid = nonfinal.txid();
            let view = bitcoin_rs_wire::context::ChainAdmissionView::new(
                handles.utxo_reader(),
                handles.applied_tip_reader(),
                handles.block_tree_reader(),
                handles.network(),
                handles.rule_profile(),
            );
            let submitted = gateway.submit_transaction(
                Arc::new(nonfinal),
                bitcoin_rs_mempool::AdmissionOrigin::Rpc,
                None,
                bitcoin_rs_consensus::primitives::unix_time_secs(),
                &view,
            );
            assert!(
                submitted.is_ok(),
                "the resident fixture must be admitted before the disconnect, got {submitted:?}"
            );
            assert!(gateway.read().contains_txid(&nonfinal_txid));

            let block_memory = Arc::new(bitcoin_rs_p2p::inbound::block_memory::BlockMemory::new(
                Arc::new(crate::budget::BudgetedIngressLedger::for_execution(
                    super::sync_unit_test_budget(),
                )),
            ));
            let mining: Arc<dyn MiningControl> = Arc::new(crate::mining::MiningCoordinator::new(
                gateway.reader(),
                Arc::clone(&handles),
                block_memory,
                transition.stable_read(),
                followers.clone(),
                vec![0x51],
                CoinbaseReserve::default(),
            ));
            followers.mining().attach(&mining);
            let mine = || match mining.get_block_template(BlockTemplateRequest {
                mode: BlockTemplateMode::Template,
                capabilities: Vec::new(),
                rules: Vec::new(),
                long_poll_id: None,
                coinbase_budget: None,
            })? {
                BlockTemplateResult::Template(template) => Ok(template.candidate),
                BlockTemplateResult::Proposal(_) => {
                    Err(TestError::ExpectationFailed("mining template"))
                }
            };
            let old_tip_hash = Hash256::from(tip.block_hash());
            let old_commit = handles.durable_commit_id();
            let old_candidate = mine()?;
            assert_eq!(old_candidate.previous_block_hash, old_tip_hash);
            assert!(
                old_candidate
                    .transactions
                    .iter()
                    .map(|tx| tx.txid)
                    .eq([nonfinal_txid])
            );
            let retired_candidate = Arc::downgrade(&old_candidate);
            drop(old_candidate);
            assert!(retired_candidate.upgrade().is_some());

            let invalidation = crate::reorg::invalidate_block(&handles, &followers, old_tip_hash)?;
            assert_eq!(
                *invalidation
                    .invalid
                    .first()
                    .ok_or(TestError::Missing("invalidated block"))?,
                old_tip_hash
            );
            assert_eq!(
                invalidation.demoted_tip, None,
                "an invalidated old tip is Invalid, never a stale-tip candidate"
            );
            let settled_hash = Hash256::from(blocks[99].block_hash());
            let applied = handles
                .applied_tip_snapshot()
                .ok_or(TestError::Missing("applied reorg tip"))?;
            assert_eq!((applied.height, applied.hash), (100, settled_hash));
            let settled_commit = handles.durable_commit_id();
            assert!(settled_commit > old_commit);
            let epoch = followers
                .epoch()
                .current()
                .ok_or(TestError::Missing("settled reorg epoch"))?;
            assert_eq!(
                (epoch.tip.height, epoch.tip.hash, epoch.commit_id),
                (100, settled_hash, settled_commit)
            );
            assert!(
                retired_candidate.upgrade().is_none(),
                "settlement must release the obsolete mining candidate before another request"
            );
            assert!(gateway.stable_generation().is_some());

            let pool = gateway.read();
            assert_eq!(pool.settled_at_commit(), settled_commit);
            let settled_sequence = pool.sequence_number();
            assert!(pool.contains_txid(&parent.txid()));
            assert!(pool.contains_txid(&child_txid));
            assert!(
                !pool.contains_txid(&nonfinal_txid),
                "the resident entry made nonfinal by the lower tip must be swept"
            );
            drop(pool);
            let candidate = mine()?;
            assert_eq!(
                (
                    candidate.height,
                    candidate.previous_block_hash,
                    candidate.mempool_sequence
                ),
                (101, settled_hash, settled_sequence)
            );
            assert!(
                candidate
                    .transactions
                    .iter()
                    .map(|tx| tx.txid)
                    .eq([parent.txid(), child_txid])
            );
            drop(candidate);
            let seen = stream.0.lock().clone();
            let reorg: Vec<(Txid, bitcoin_rs_mempool::MutationOutcome)> = seen
                .iter()
                .filter(|(_, _, origin)| *origin == AdmissionOrigin::Reorg)
                .map(|(txid, outcome, _)| (*txid, *outcome))
                .collect();
            assert_eq!(
                reorg,
                vec![
                    (parent.txid(), bitcoin_rs_mempool::MutationOutcome::Accepted),
                    (child_txid, bitcoin_rs_mempool::MutationOutcome::Accepted),
                    (
                        nonfinal_txid,
                        bitcoin_rs_mempool::MutationOutcome::Removed(
                            bitcoin_rs_mempool::RemovalReason::Reorg,
                        ),
                    ),
                ],
                "one ordered stream: dependency-ordered re-admission, then the sweep"
            );

            let fork_root = applied.tip_id;
            let root_hash = blocks[99].block_hash();
            let first =
                mined_block_with_prev_hash(root_hash, 101, vec![regtest_fixture::coinbase(101)]);
            let last = mined_block_with_prev_hash(
                first.block_hash(),
                102,
                vec![regtest_fixture::coinbase(102)],
            );
            let first_id = crate::sync::fixture_insert_header_node(
                &handles,
                fork_root,
                first.header,
                NodeStatus::HeaderValid,
            )?;
            let target = crate::sync::fixture_insert_header_node(
                &handles,
                first_id,
                last.header,
                NodeStatus::HeaderValid,
            )?;
            let target_hash = Hash256::from(last.block_hash());
            let staged = [first, last].map(BlockImage::from_local);

            let parent_txid = parent.txid();
            let mut competing_txs = tip.txs.clone();
            competing_txs[0].outputs[0].script_pubkey = Script::from_bytes(push_int(3));
            let competing = mined_block_with_prev_hash(root_hash, 101, competing_txs);
            let competing_hash = Hash256::from(competing.block_hash());
            crate::sync::fixture_insert_header_node(
                &handles,
                fork_root,
                competing.header,
                NodeStatus::HeaderValid,
            )?;
            let mut competing = Some(BlockImage::from_local(competing));
            let mut competing_connect = None;
            crate::reorg::switch_to_branch(
                &handles,
                &followers,
                target,
                |hash| {
                    if let Some(block) = competing.take() {
                        let result = followers.apply_connect(&handles, &block);
                        if result.is_ok() {
                            let pool = gateway.read();
                            assert!(!pool.contains_txid(&parent_txid));
                            assert!(!pool.contains_txid(&child_txid));
                        }
                        competing_connect = Some(result);
                    }
                    staged
                        .iter()
                        .find(|body| Hash256::from(body.block_hash()) == hash)
                        .cloned()
                },
                |_| {},
            )?;
            let connected = competing_connect.ok_or(TestError::Missing("competing connect"))??;
            assert_eq!(connected.hash, competing_hash);
            let epoch = followers
                .epoch()
                .current()
                .ok_or(TestError::Missing("settled fork epoch"))?;
            assert_eq!(
                (epoch.tip.height, epoch.tip.hash, epoch.commit_id),
                (102, target_hash, handles.durable_commit_id())
            );
            assert_eq!(gateway.settled_at_commit(), epoch.commit_id);
            let candidate = mine()?;
            assert_eq!(
                (candidate.height, candidate.previous_block_hash),
                (103, target_hash)
            );
            assert!(
                candidate
                    .transactions
                    .iter()
                    .map(|tx| tx.txid)
                    .eq([parent_txid, child_txid])
            );
            Ok(())
        }

        #[test]
        fn admit_headers_reports_the_tip_a_heavier_fork_displaced()
        -> Result<(), crate::test_support::TestError> {
            use crate::p2p::sync::chain::HeaderAdmission;
            let genesis = Network::Regtest.genesis_block();
            let mut tree = BlockTree::new();
            tree.insert_node(None, genesis.header, NodeStatus::HeaderValid)?;
            let handles = Arc::new(apply_handles(
                tree.tip_handle(),
                Arc::new(ArcSwapOption::empty()),
                Arc::new(RwLock::new(tree)),
            ));
            let adapter = super::super::SyncEndpoint::new(
                Arc::clone(&handles),
                crate::chain_effects::ChainFollowers::noop(),
                super::sync_unit_test_budget(),
            );
            let headers = |heights: std::ops::RangeInclusive<u32>| -> Vec<Header> {
                let mut prev = genesis.block_hash();
                heights
                    .map(|height| {
                        let header = regtest_fixture::mined_regtest_header(prev, height)
                            .unwrap_or_else(|error| panic!("regtest header must mine: {error}"));
                        prev = header.compute_hash();
                        header
                    })
                    .collect()
            };
            let main = headers(1..=2);
            let fork = headers(11..=13);
            let demoted = |batch: &[Header]| match adapter.admit_headers(batch) {
                HeaderAdmission::Accepted { demoted_tip, .. } => demoted_tip,
                HeaderAdmission::Rejected(_) | HeaderAdmission::Refused(_) => {
                    panic!("fixture headers must be accepted")
                }
            };

            assert_eq!(demoted(&main), None, "a linear extension displaces no tip");
            assert_eq!(
                demoted(&fork),
                Some(Hash256::from(main[1].compute_hash())),
                "the heavier fork displaces the tip it overtook"
            );
            Ok(())
        }
    }

    #[cfg(test)]
    mod fatal_halt {
        #![allow(clippy::expect_used)]

        use std::sync::Arc;
        use std::time::Duration;

        use bitcoin_rs_chain::chain::{BlockTree, NodeStatus, regtest_fixture};
        use bitcoin_rs_consensus::primitives::{Block, BlockImage, Network};
        use bitcoin_rs_p2p::PeerTable;
        use bitcoin_rs_storage::memory_kv::MemoryKvStore;
        use bitcoin_rs_storage::pruning::{HistoryAccess, RetentionBudget};
        use bitcoin_rs_storage::utxo::UtxoSet;
        use bitcoin_rs_storage::{
            CoinStore, CommitAuthority, KvDurableHeadStore, KvStore, KvUndoStore,
            MandatoryRetention, PersistFault, RetentionRegistry,
        };
        use crossbeam_channel::{bounded, unbounded};

        use crate::event_loop::EventLoop;
        use crate::test_support::TestError;

        fn failing_commit_chain(
            depth: u32,
        ) -> Result<(Arc<bitcoin_rs_chain::Chainstate>, Vec<Block>), TestError> {
            let (handles, blocks, mem_store) = regtest_chainstate(depth)?;
            mem_store.arm_persist_fault(PersistFault::FailApply);
            Ok((handles, blocks))
        }

        pub(super) type RegtestChainstate = (
            Arc<bitcoin_rs_chain::Chainstate>,
            Vec<Block>,
            Arc<MemoryKvStore>,
        );

        pub(super) fn regtest_chainstate(depth: u32) -> Result<RegtestChainstate, TestError> {
            regtest_chainstate_from(depth, None)
        }

        pub(super) fn regtest_chainstate_from(
            depth: u32,
            first_time: Option<u32>,
        ) -> Result<RegtestChainstate, TestError> {
            use bitcoin_rs_chain::{Chainstate, ChainstateParts, ValidationMode};

            let genesis = Network::Regtest.genesis_block();
            let mut tree = BlockTree::new();
            let mut parent = tree.insert_node(None, genesis.header, NodeStatus::HeaderValid)?;
            let mut blocks = Vec::new();
            let mut prev_hash = genesis.block_hash();
            for height in 1..=depth {
                let block = match first_time {
                    Some(time) => regtest_fixture::mined_regtest_child_at_time(
                        prev_hash,
                        time.saturating_add(height),
                        height,
                    )?,
                    None => regtest_fixture::mined_block_with_prev_hash(
                        prev_hash,
                        height,
                        vec![regtest_fixture::coinbase(height)],
                    )?,
                };
                prev_hash = block.block_hash();
                parent = tree.insert_node(Some(parent), block.header, NodeStatus::HeaderValid)?;
                blocks.push(block);
            }
            let retention = Arc::new(RetentionRegistry::new());
            let mem_store = Arc::new(MemoryKvStore::default());
            let durable_head = Arc::new(KvDurableHeadStore::new(Arc::clone(&mem_store)));
            let undo_store = Arc::new(KvUndoStore::new(Arc::clone(&mem_store)));
            let dyn_store: Arc<dyn KvStore> = mem_store.clone();
            let coins = Arc::new(CoinStore::open(Arc::clone(&dyn_store), 64 * 1024 * 1024));
            let commit_authority = Arc::new(CommitAuthority::new(dyn_store, Arc::clone(&coins)));
            let handles = Arc::new(Chainstate::from_parts(ChainstateParts {
                network: Network::Regtest,
                block_tree: tree,
                restored_applied_tip: None,
                utxo: Arc::new(UtxoSet::new()),
                coin_stats: Arc::new(bitcoin_rs_storage::utxo::stats::CoinStatsListener::new(
                    bitcoin_rs_storage::utxo::stats::CoinStats::default(),
                )),
                chain_events: Arc::new(bitcoin_rs_chain::events::ChainEventPublisher::detached(0)),
                block_body_store: None,
                undo_store,
                durable_head,
                coins,
                commit_authority,
                chain_transition: bitcoin_rs_chain::chain::TransitionDomain::new().authority(),
                assume_valid_height: 0,
                validation_mode: ValidationMode::AssumeValid,
                validation_engine: bitcoin_rs_consensus::ValidationEngine::Native,
                rule_profile: bitcoin_rs_consensus::verify_block::RuleProfile::BITCOIN,
                script_cache: None,
                capture_rawtx: false,
                capture_block_bytes: false,
                retention: MandatoryRetention::new(Arc::clone(&retention)),
                history: HistoryAccess::new(retention, RetentionBudget::from_blocks(288)),
                consensus_quarantine: bitcoin_rs_chain::quarantine::ConsensusQuarantine::detached(
                    Network::Regtest,
                ),
            }));
            handles
                .apply_block(&BlockImage::from_local(genesis))
                .map_err(|error| TestError::Apply(Box::new(error)))?;
            Ok((handles, blocks, mem_store))
        }

        pub(super) fn live_sync(
            handles: &Arc<bitcoin_rs_chain::Chainstate>,
        ) -> (
            Arc<crate::sync::BlockSync>,
            crossbeam_channel::Sender<bitcoin_rs_p2p::InboundBlock>,
        ) {
            live_sync_with(
                handles,
                crate::chain_effects::ChainFollowers::noop(),
                Arc::default(),
            )
        }

        pub(super) fn live_sync_with(
            handles: &Arc<bitcoin_rs_chain::Chainstate>,
            followers: crate::chain_effects::ChainFollowers,
            peers: Arc<PeerTable>,
        ) -> (
            Arc<crate::sync::BlockSync>,
            crossbeam_channel::Sender<bitcoin_rs_p2p::InboundBlock>,
        ) {
            let (_inbound_headers_tx, inbound_headers_rx) = unbounded();
            let (inbound_blocks_tx, inbound_blocks_rx) = unbounded();
            let ibd = Arc::new(bitcoin_rs_chain::chain::InitialBlockDownload::new(
                handles.applied_tip_reader(),
                handles.block_tree_reader(),
            ));
            let sync = Arc::new(crate::p2p::BlockSync::new(
                Arc::new(crate::sync::SyncEndpoint::new(
                    Arc::clone(handles),
                    followers,
                    super::sync_unit_test_budget(),
                )),
                peers,
                inbound_headers_rx,
                inbound_blocks_rx,
                ibd,
            ));
            (sync, inbound_blocks_tx)
        }

        // P2P-08, SYNC-04, SYNC-06
        #[test]
        fn fatal_epoch_close_credits_only_durable_blocks_from_current_sessions()
        -> Result<(), TestError> {
            use bitcoin_rs_consensus::primitives::Hash256;
            use bitcoin_rs_p2p::test_support::{
                connect_peer, current_source, synthetic_peer, test_addr,
            };
            use bitcoin_rs_storage::DurableHeadStore;

            enum Failure {
                Persistence,
                Settlement,
            }

            for failure in [Failure::Persistence, Failure::Settlement] {
                let (handles, blocks, store) = regtest_chainstate(3)?;
                let durable = KvDurableHeadStore::new(Arc::clone(&store));
                let genesis = Hash256::from(Network::Regtest.genesis_block().block_hash());
                let tip = Hash256::from(blocks[1].block_hash());
                let mut followers = crate::chain_effects::ChainFollowers::noop();
                let (expected_tip, expected_credit) = match failure {
                    Failure::Persistence => {
                        store.arm_persist_fault(PersistFault::FailApply);
                        (genesis, 0)
                    }
                    Failure::Settlement => {
                        followers.before_finish =
                            Some(Arc::new(|| Err(bitcoin_rs_chain::ApplyError::Shutdown)));
                        (tip, 1)
                    }
                };
                let peers = Arc::new(PeerTable::new());
                let (sync, inbound) = live_sync_with(&handles, followers, Arc::clone(&peers));
                let first = test_addr(9771, 0)?;
                let second = test_addr(9771, 1)?;
                let _first_rx = connect_peer(&peers, synthetic_peer(first, 3));
                let _second_rx = connect_peer(&peers, synthetic_peer(second, 3));
                let live = current_source(&peers, first);
                let retired = current_source(&peers, second);
                let credit = |source| {
                    peers
                        .announcement_state(source)
                        .map(|state| state.useful_block_sequence)
                };
                for (block, source) in blocks.into_iter().zip([retired, live]) {
                    let mut body = bitcoin_rs_p2p::InboundBlock::from_local(block);
                    body.source = Some(source);
                    inbound.send(body)?;
                }
                sync.tick();
                assert_eq!(sync.chain.connected_tip().map(|t| t.hash), Some(tip));
                assert_eq!(
                    handles.applied_tip_snapshot().map(|t| t.hash),
                    Some(genesis)
                );
                assert_eq!(durable.load()?.map(|head| head.tip), Some(genesis));
                assert_eq!(credit(live), Some(0));
                assert_eq!(credit(retired), Some(0));

                assert!(peers.disconnect_source(retired));
                let _replacement_rx = connect_peer(&peers, synthetic_peer(second, 3));
                let replacement = current_source(&peers, second);
                assert_ne!(retired, replacement);
                for reason in ["explicit close", "shutdown"] {
                    sync.close_epoch_now(reason);
                    assert!(handles.is_closed_for_recovery());
                    assert_eq!(durable.load()?.map(|head| head.tip), Some(expected_tip));
                    assert_eq!(
                        handles.applied_tip_snapshot().map(|t| t.hash),
                        Some(expected_tip)
                    );
                    assert_eq!(credit(replacement), Some(0));
                    assert_eq!(credit(live), Some(expected_credit));
                }
            }
            Ok(())
        }

        // SYNC-04, SYNC-06
        #[test]
        fn failed_durable_commit_halts_apply_and_trips_the_shutdown_latch() -> Result<(), TestError>
        {
            let (handles, blocks) = failing_commit_chain(2)?;
            let (sync, inbound_blocks_tx) = live_sync(&handles);

            inbound_blocks_tx
                .send(bitcoin_rs_p2p::InboundBlock::from_local(blocks[0].clone()))
                .map_err(|_| TestError::Missing("inbound block channel closed"))?;
            sync.tick();
            sync.close_epoch_now("test");
            assert!(
                handles.is_closed_for_recovery(),
                "a failed durable commit must settle fatal and close the chainstate for recovery"
            );
            assert_eq!(
                handles.applied_tip_snapshot().map(|tip| tip.height),
                Some(0),
                "failed undo persistence must not publish a tip"
            );

            for block in [&blocks[1], &blocks[0]] {
                inbound_blocks_tx
                    .send(bitcoin_rs_p2p::InboundBlock::from_local(block.clone()))
                    .map_err(|_| TestError::Missing("inbound block channel closed"))?;
            }
            sync.tick();
            assert!(
                handles.is_closed_for_recovery(),
                "the recovery closure must stay raised; a closed chainstate never retries apply"
            );
            assert_eq!(
                handles.applied_tip_snapshot().map(|tip| tip.height),
                Some(0),
                "a halted sync must not commit the redelivered blocks"
            );

            let latch = Arc::new(bitcoin_rs_consensus::latch::LatchWriter::new());
            let verify_reader = latch.reader();
            let loop_reader = latch.reader();
            let shutdown_for_request = Arc::clone(&latch);
            let shutdown_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let requests_for_closure = Arc::clone(&shutdown_requests);
            let (wake_tx, wake_rx) = bounded::<()>(1);
            let (requested_tx, requested_rx) = bounded::<()>(1);
            let (writer_wake, _writer_rx) = bounded(1);
            let loop_handle = EventLoop::with_sync_wake(Arc::clone(&sync), wake_rx, writer_wake);
            let spinner = std::thread::Builder::new()
                .name("fatal-halt-spinner".into())
                .spawn(move || {
                    loop_handle.spin(&loop_reader, move || {
                        requests_for_closure.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        shutdown_for_request.trigger();
                        let _ = requested_tx.try_send(());
                    });
                })?;
            wake_tx
                .send(())
                .map_err(|_| TestError::Missing("event loop stopped before the wake"))?;
            match requested_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(()) => {}
                Err(_) => {
                    latch.trigger();
                    let _ = spinner.join();
                    return Err(TestError::Missing(
                        "the apply halt never reached the shutdown latch",
                    ));
                }
            }
            spinner
                .join()
                .map_err(|_| TestError::Missing("event loop thread panicked"))?;
            assert_eq!(
                shutdown_requests.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "one halt settlement must request shutdown exactly once"
            );
            assert!(
                verify_reader.is_triggered(),
                "requesting shutdown must trigger the node shutdown latch"
            );
            Ok(())
        }
    }

    struct RefusedWindowObserver {
        gateway: Mutex<Option<Arc<bitcoin_rs_mempool::MempoolGateway>>>,
        adapter: Mutex<Option<Arc<super::SyncEndpoint>>>,
        payloads: Mutex<Vec<BlockImage>>,
        entered: Mutex<Option<crossbeam_channel::Sender<()>>>,
        release: Mutex<Option<crossbeam_channel::Receiver<()>>>,
        outcome: Mutex<Option<ObservedWindow>>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ObservedWindow {
        Committed {
            applied: usize,
        },
        Refused {
            applied: usize,
            disposition: WindowApplyDisposition,
            invalidated: Vec<Hash256>,
            settlement_refused: bool,
        },
    }

    impl bitcoin_rs_mempool::MempoolObserver for RefusedWindowObserver {
        fn on_mutation(&self, envelope: &bitcoin_rs_mempool::MutationEnvelope) {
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
            let (Some(gateway), Some(adapter)) =
                (self.gateway.lock().clone(), self.adapter.lock().clone())
            else {
                return;
            };
            for index in 0..8u32 {
                if gateway
                    .insert_entry(
                        bitcoin_rs_mempool::AdmissionOrigin::Rpc,
                        bitcoin_rs_mempool::MempoolEntry::new(
                            Arc::new(refusal_probe_tx(40, index)),
                            100,
                            1_000,
                            1,
                            0,
                            0,
                        ),
                    )
                    .is_err()
                {
                    panic!("nested admission must fit under the delivery ceiling");
                }
            }
            let payloads = self.payloads.lock().clone();
            let window: Vec<&BlockImage> = payloads.iter().collect();
            let closed = match adapter.connect_window(&window) {
                Ok(durable) => adapter
                    .close_epoch(&window[durable..])
                    .map(|committed| durable + committed)
                    .map_err(|mut error| {
                        error.applied += durable;
                        error
                    }),
                Err(error) => Err(error),
            };
            let observed = match closed {
                Ok(applied) => ObservedWindow::Committed { applied },
                Err(WindowStop {
                    applied,
                    disposition,
                    invalidated,
                    source,
                }) => ObservedWindow::Refused {
                    applied,
                    disposition,
                    invalidated: invalidated.to_vec(),
                    settlement_refused: matches!(
                        *source,
                        bitcoin_rs_chain::mutation::ConnectFailure::Follower(_)
                    ),
                },
            };
            *self.outcome.lock() = Some(observed);
        }
    }

    fn refusal_probe_tx(thread: u8, index: u32) -> Tx {
        use bitcoin_rs_consensus::primitives::{Amount, LockTime, Script, Sequence};

        let mut bytes = [thread; 32];
        bytes[0..4].copy_from_slice(&index.to_le_bytes());
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid(Hash256::from_le_bytes(&bytes)), 0),
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: bitcoin_rs_consensus::primitives::Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: Script::from_bytes(vec![0x51, thread]),
            }],
        }
    }

    struct RefusalWindowFixture {
        handles: Arc<Chainstate>,
        gateway: Arc<bitcoin_rs_mempool::MempoolGateway>,
        followers: crate::chain_effects::ChainFollowers,
        adapter: Arc<super::SyncEndpoint>,
        observer: Arc<RefusedWindowObserver>,
        entered: crossbeam_channel::Receiver<()>,
        release: crossbeam_channel::Sender<()>,
    }

    fn refusal_window_fixture(payload_blocks: &[Block]) -> Result<RefusalWindowFixture, TestError> {
        use bitcoin_rs_consensus::ValidationEngine;
        use bitcoin_rs_mempool::{BodyInterest, Mempool, MempoolGateway, MempoolLimits};

        let (entered_tx, entered_rx) = crossbeam_channel::bounded::<()>(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded::<()>(1);
        let observer = Arc::new(RefusedWindowObserver {
            gateway: Mutex::new(None),
            adapter: Mutex::new(None),
            payloads: Mutex::new(Vec::new()),
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(Some(release_rx)),
            outcome: Mutex::new(None),
        });
        let observer_handle: Arc<dyn bitcoin_rs_mempool::MempoolObserver> = observer.clone();
        let gateway = Arc::new(MempoolGateway::new(
            Arc::new(RwLock::new(Mempool::new(MempoolLimits::default()))),
            Some((observer_handle, BodyInterest::Metadata)),
            ValidationEngine::Native,
            None,
        ));
        *observer.gateway.lock() = Some(Arc::clone(&gateway));
        let followers = crate::chain_effects::ChainFollowers::new(
            Arc::new(RwLock::new(bitcoin_rs_index::block_log::BlockLog::new())),
            Arc::new(crate::NoOpZmqPublisher),
            None,
            None,
            Arc::new(crate::mining::MiningGenerationSignal::new()),
            Some(Arc::clone(&gateway)),
        );
        let genesis = Network::Regtest.genesis_block();
        let mut tree = BlockTree::new();
        let mut parent = tree.insert_node(None, genesis.header, NodeStatus::HeaderValid)?;
        for block in payload_blocks {
            parent = tree.insert_node(Some(parent), block.header, NodeStatus::HeaderValid)?;
        }
        let handles = Arc::new(apply_handles(
            tree.tip_handle(),
            Arc::new(ArcSwapOption::empty()),
            Arc::new(RwLock::new(tree)),
        ));
        let adapter = Arc::new(super::SyncEndpoint::new(
            Arc::clone(&handles),
            followers.clone(),
            sync_unit_test_budget(),
        ));
        adapter.bootstrap_genesis();
        assert!(
            handles.applied_tip_snapshot().is_some(),
            "genesis must bootstrap before the refusal probe runs"
        );
        assert!(
            gateway.stable_generation().is_some(),
            "bootstrap must settle the mempool fence before the probe floods it"
        );
        Ok(RefusalWindowFixture {
            handles,
            gateway,
            followers,
            adapter,
            observer,
            entered: entered_rx,
            release: release_tx,
        })
    }

    fn drive_refused_window(
        fixture: RefusalWindowFixture,
        payloads: Vec<BlockImage>,
    ) -> Result<(ObservedWindow, RefusalWindowFixture), TestError> {
        *fixture.observer.payloads.lock() = payloads;
        *fixture.observer.adapter.lock() = Some(Arc::clone(&fixture.adapter));
        let parked_gateway = Arc::clone(&fixture.gateway);
        let parked = std::thread::spawn(move || {
            parked_gateway.insert_entry(
                bitcoin_rs_mempool::AdmissionOrigin::Rpc,
                bitcoin_rs_mempool::MempoolEntry::new(
                    Arc::new(refusal_probe_tx(200, 0)),
                    100,
                    1_000,
                    1,
                    0,
                    0,
                ),
            )
        });
        fixture
            .entered
            .recv_timeout(std::time::Duration::from_secs(10))?;
        for index in 0..100u32 {
            fixture.gateway.insert_entry(
                bitcoin_rs_mempool::AdmissionOrigin::Rpc,
                bitcoin_rs_mempool::MempoolEntry::new(
                    Arc::new(refusal_probe_tx(10, index)),
                    100,
                    1_000,
                    1,
                    0,
                    0,
                ),
            )?;
        }
        assert_eq!(
            fixture.gateway.publish_len(),
            100,
            "the flood must park exactly at the delivery bound before release"
        );
        fixture
            .release
            .send(())
            .map_err(|error| TestError::message(error.to_string()))?;
        parked
            .join()
            .map_err(|_| TestError::ThreadPanicked)?
            .map_err(TestError::Mempool)?;
        let observed = fixture
            .observer
            .outcome
            .lock()
            .clone()
            .ok_or(TestError::Missing("window outcome"))?;
        Ok((observed, fixture))
    }

    fn assert_refused_window_state(
        fixture: &RefusalWindowFixture,
        genesis: &Block,
    ) -> Result<(), TestError> {
        assert!(
            fixture.handles.is_closed_for_recovery(),
            "a post-commit follower refusal must close the chain for recovery"
        );
        assert!(
            fixture.handles.shutdown_reader().is_triggered(),
            "a post-commit follower refusal must request node shutdown"
        );
        assert!(
            matches!(
                fixture.handles.prune_at_applied_tip(|_| ()),
                Err(bitcoin_rs_chain::ApplyError::Shutdown)
            ),
            "a halted chain must refuse the next transition instead of reopening"
        );
        assert!(
            fixture.gateway.stable_generation().is_none(),
            "a post-commit follower refusal must never finish the mempool generation"
        );
        let log = fixture.followers.block_log();
        let log = log.read();
        assert_eq!(
            log.len(),
            1,
            "the refused window must record no follower entries beyond genesis"
        );
        assert_eq!(
            log.last()
                .ok_or(TestError::Missing("genesis follower record"))?
                .hash,
            genesis.block_hash(),
            "the follower stream must stop at the bootstrapped genesis"
        );
        assert_eq!(
            fixture
                .followers
                .epoch()
                .current()
                .map(|epoch| epoch.tip.hash),
            Some(Hash256::from(genesis.block_hash())),
            "the refused window must not advance the follower epoch"
        );
        Ok(())
    }

    // SYNC-04, SYNC-06, MPL-04
    #[test]
    fn a_fully_committed_window_halts_when_a_follower_refuses_settlement() -> Result<(), TestError>
    {
        let genesis = Network::Regtest.genesis_block();
        let first =
            mined_block_with_prev_hash(genesis.block_hash(), 1, vec![regtest_fixture::coinbase(1)]);
        let second =
            mined_block_with_prev_hash(first.block_hash(), 2, vec![regtest_fixture::coinbase(2)]);
        let payloads = vec![
            BlockImage::from_local(first.clone()),
            BlockImage::from_local(second.clone()),
        ];
        let fixture = refusal_window_fixture(&[first.clone(), second.clone()])?;
        let (observed, fixture) = drive_refused_window(fixture, payloads)?;
        assert_eq!(
            observed,
            ObservedWindow::Refused {
                applied: 2,
                disposition: WindowApplyDisposition::Fatal,
                invalidated: Vec::new(),
                settlement_refused: true,
            },
            "a fully committed window reports every durable outcome and settles Fatal"
        );
        let tip = fixture
            .handles
            .applied_tip_snapshot()
            .ok_or(TestError::Missing("committed tip"))?;
        assert_eq!(
            (tip.height, tip.hash),
            (2, Hash256::from(second.block_hash())),
            "the durably committed tip must stand with no rollback"
        );
        assert_refused_window_state(&fixture, &genesis)
    }

    // SYNC-04, SYNC-06, MPL-04
    #[test]
    fn a_partially_committed_window_halts_when_a_follower_refuses_settlement()
    -> Result<(), TestError> {
        let genesis = Network::Regtest.genesis_block();
        let first =
            mined_block_with_prev_hash(genesis.block_hash(), 1, vec![regtest_fixture::coinbase(1)]);
        let invalid = mined_block_with_prev_hash(
            first.block_hash(),
            2,
            vec![regtest_fixture::coinbase(2), regtest_fixture::coinbase(3)],
        );
        let child =
            mined_block_with_prev_hash(invalid.block_hash(), 3, vec![regtest_fixture::coinbase(3)]);
        let payloads = vec![
            BlockImage::from_local(first.clone()),
            BlockImage::from_local(invalid.clone()),
            BlockImage::from_local(child.clone()),
        ];
        let fixture = refusal_window_fixture(&[first.clone(), invalid.clone(), child.clone()])?;
        let (observed, fixture) = drive_refused_window(fixture, payloads)?;
        assert_eq!(
            observed,
            ObservedWindow::Refused {
                applied: 1,
                disposition: WindowApplyDisposition::Fatal,
                invalidated: vec![
                    Hash256::from(invalid.block_hash()),
                    Hash256::from(child.block_hash()),
                ],
                settlement_refused: true,
            },
            "a partially committed window keeps its durable applied prefix and invalidated set"
        );
        let tip = fixture
            .handles
            .applied_tip_snapshot()
            .ok_or(TestError::Missing("committed tip"))?;
        assert_eq!(
            (tip.height, tip.hash),
            (1, Hash256::from(first.block_hash())),
            "only the durably committed prefix stands with no rollback"
        );
        assert_refused_window_state(&fixture, &genesis)
    }

    mod live_epoch {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        use bitcoin_rs_consensus::primitives::{Block, BlockImage, Hash256};
        use crossbeam_channel::{Sender, bounded};

        use super::super::SyncEndpoint;
        use super::fatal_halt::{live_sync, regtest_chainstate};
        use super::sync_unit_test_budget;
        use crate::event_loop::EventLoop;
        use crate::test_support::TestError;

        fn deliver(
            inbound: &Sender<bitcoin_rs_p2p::InboundBlock>,
            blocks: &[Block],
        ) -> Result<(), TestError> {
            for block in blocks {
                inbound
                    .send(bitcoin_rs_p2p::InboundBlock::from_local(block.clone()))
                    .map_err(|_| TestError::Missing("inbound block channel closed"))?;
            }
            Ok(())
        }

        fn applied_height(handles: &bitcoin_rs_chain::Chainstate) -> Option<u32> {
            handles.applied_tip_snapshot().map(|tip| tip.height)
        }

        fn blocks_below_header_frontier() -> Result<super::fatal_halt::RegtestChainstate, TestError>
        {
            let (handles, mut blocks, store) = regtest_chainstate(4)?;
            blocks.truncate(3);
            Ok((handles, blocks, store))
        }

        fn assert_epoch_exclusion_during_settlement(
            settle: impl FnOnce(&SyncEndpoint, &BlockImage) -> Result<(), TestError>,
        ) -> Result<(), TestError> {
            use std::sync::atomic::{AtomicBool, Ordering};

            use bitcoin_rs_chain::chain::{
                BlockTree, NodeStatus, TransitionDomain, regtest_fixture,
            };
            use bitcoin_rs_chain::{Chainstate, ChainstateParts, ValidationMode};
            use bitcoin_rs_consensus::ValidationEngine;
            use bitcoin_rs_consensus::primitives::Network;
            use bitcoin_rs_mempool::{Mempool, MempoolGateway, MempoolLimits};
            use bitcoin_rs_storage::memory_kv::MemoryKvStore;
            use bitcoin_rs_storage::pruning::{HistoryAccess, RetentionBudget};
            use bitcoin_rs_storage::utxo::UtxoSet;
            use bitcoin_rs_storage::utxo::stats::{CoinStats, CoinStatsListener};
            use bitcoin_rs_storage::{
                CoinStore, CommitAuthority, KvDurableHeadStore, KvStore, KvUndoStore,
                MandatoryRetention, RetentionRegistry,
            };
            use parking_lot::RwLock;

            let genesis = Network::Regtest.genesis_block();
            let child = regtest_fixture::mined_regtest_child_at(genesis.block_hash(), 1)?;
            let mut tree = BlockTree::new();
            let parent = tree.insert_node(None, genesis.header, NodeStatus::HeaderValid)?;
            tree.insert_node(Some(parent), child.header, NodeStatus::HeaderValid)?;
            let transition = TransitionDomain::new().authority();
            let store = Arc::new(MemoryKvStore::default());
            let undo_store = Arc::new(KvUndoStore::new(Arc::clone(&store)));
            let durable_head = Arc::new(KvDurableHeadStore::new(Arc::clone(&store)));
            let store: Arc<dyn KvStore> = store;
            let coins = Arc::new(CoinStore::open(Arc::clone(&store), 64 * 1024 * 1024));
            let commit_authority = Arc::new(CommitAuthority::new(store, Arc::clone(&coins)));
            let retention = Arc::new(RetentionRegistry::new());
            let handles = Arc::new(Chainstate::from_parts(ChainstateParts {
                network: Network::Regtest,
                block_tree: tree,
                restored_applied_tip: None,
                utxo: Arc::new(UtxoSet::new()),
                coin_stats: Arc::new(CoinStatsListener::new(CoinStats::default())),
                chain_events: Arc::new(bitcoin_rs_chain::events::ChainEventPublisher::detached(0)),
                block_body_store: None,
                undo_store,
                durable_head,
                coins,
                commit_authority,
                chain_transition: transition.clone(),
                assume_valid_height: 0,
                validation_mode: ValidationMode::AssumeValid,
                validation_engine: ValidationEngine::Native,
                rule_profile: bitcoin_rs_consensus::verify_block::RuleProfile::BITCOIN,
                script_cache: None,
                capture_rawtx: false,
                capture_block_bytes: false,
                retention: MandatoryRetention::new(Arc::clone(&retention)),
                history: HistoryAccess::new(retention, RetentionBudget::from_blocks(288)),
                consensus_quarantine: bitcoin_rs_chain::quarantine::ConsensusQuarantine::detached(
                    Network::Regtest,
                ),
            }));
            handles.apply_block(&BlockImage::from_local(genesis))?;
            let gateway = Arc::new(MempoolGateway::new(
                Arc::new(RwLock::new(Mempool::new(MempoolLimits::default()))),
                None,
                ValidationEngine::Native,
                None,
            ));
            let mut followers = crate::chain_effects::ChainFollowers::new(
                Arc::new(RwLock::new(bitcoin_rs_index::block_log::BlockLog::new())),
                Arc::new(crate::NoOpZmqPublisher),
                None,
                None,
                Arc::new(crate::mining::MiningGenerationSignal::new()),
                Some(Arc::clone(&gateway)),
            );
            let payload = BlockImage::from_local(child);
            let committed_tip = Hash256::from(payload.block_hash());
            let follower_epoch = followers.epoch();
            let competing_transition = transition.clone();
            let fenced_gateway = Arc::clone(&gateway);
            let settlement_seen = Arc::new(AtomicBool::new(false));
            let settled = Arc::clone(&settlement_seen);
            followers.before_finish = Some(Arc::new(move || {
                assert_eq!(
                    follower_epoch.current().map(|epoch| epoch.tip.hash),
                    Some(committed_tip),
                    "the committed child has reached the followers"
                );
                assert_eq!(fenced_gateway.stable_generation(), None);
                assert!(
                    competing_transition.try_lock_for(Duration::ZERO).is_none(),
                    "chain mutation acquired its reservation before mempool settlement"
                );
                settled.store(true, Ordering::Relaxed);
                Ok(())
            }));
            let adapter = SyncEndpoint::new(handles, followers, sync_unit_test_budget());

            let durable = adapter
                .connect_window(&[&payload])
                .map_err(|error| TestError::message(error.to_string()))?;
            assert_eq!(durable, 0, "the child must first remain in the open epoch");
            settle(&adapter, &payload)?;

            assert!(
                settlement_seen.load(Ordering::Relaxed),
                "settlement did not run"
            );
            assert!(gateway.stable_generation().is_some());
            assert!(
                transition.try_lock_for(Duration::ZERO).is_some(),
                "settlement must release the chain reservation"
            );
            Ok(())
        }

        // ARCH-07, EVT-02, MPL-04, SYNC-03
        #[test]
        fn explicit_epoch_close_excludes_chain_mutation_until_mempool_settlement()
        -> Result<(), TestError> {
            assert_epoch_exclusion_during_settlement(|adapter, held| {
                adapter
                    .close_epoch(&[held])
                    .map_err(|error| TestError::message(error.to_string()))
                    .map(|_| ())
            })
        }

        // ARCH-07, EVT-02, MPL-04, SYNC-03
        #[test]
        fn stopped_connect_window_excludes_chain_mutation_until_mempool_settlement()
        -> Result<(), TestError> {
            use bitcoin_rs_chain::ApplyError;
            use bitcoin_rs_chain::chain::regtest_fixture;

            use bitcoin_rs_chain::WindowApplyDisposition;
            use bitcoin_rs_chain::mutation::ConnectFailure;

            assert_epoch_exclusion_during_settlement(|adapter, held| {
                let header = held.header();
                let sibling = BlockImage::from_local(regtest_fixture::mined_regtest_child_at_time(
                    header.prev_blockhash,
                    header.time + 1,
                    1,
                )?);
                let error = adapter.connect_window(&[held, &sibling]).err().ok_or(
                    TestError::UnexpectedSuccess("connected a sibling of the held block"),
                )?;
                assert_eq!(error.applied, 1, "the held prefix must settle");
                assert_eq!(error.disposition, WindowApplyDisposition::Operational);
                assert!(
                    matches!(
                        error.source.as_ref(),
                        ConnectFailure::Apply(ApplyError::PrevHashMismatch { tip, prev })
                            if *tip == Hash256::from(held.block_hash())
                                && *prev == Hash256::from(header.prev_blockhash)
                    ),
                    "the valid sibling cannot extend the held tip: {error:?}"
                );
                Ok(())
            })
        }

        // SYNC-02, RCV-02
        #[test]
        fn shutdown_before_the_first_sub_window_reports_zero_committed() -> Result<(), TestError> {
            let (handles, blocks, _store) = regtest_chainstate(2)?;
            let adapter = SyncEndpoint::new(
                Arc::clone(&handles),
                crate::chain_effects::ChainFollowers::noop(),
                sync_unit_test_budget(),
            );
            adapter.bootstrap_genesis();
            let images: Vec<BlockImage> =
                blocks.iter().cloned().map(BlockImage::from_local).collect();
            let payloads: Vec<&BlockImage> = images.iter().collect();
            let durable_before = handles.durable_commit_id();
            let applied = std::thread::scope(|scope| {
                let gate =
                    bitcoin_rs_consensus::test_gate::arm(crate::sync::CONNECT_SUB_WINDOW_POINT);
                let gated = &handles;
                let shutdown = scope.spawn(move || {
                    gate.wait_reached(std::time::Duration::from_secs(30))?;
                    gated.request_shutdown();
                    Ok::<_, bitcoin_rs_consensus::test_gate::WaitError>(())
                });
                let applied = adapter.connect_and_close_epoch(&payloads);
                shutdown
                    .join()
                    .map_err(|_| TestError::ThreadPanicked)?
                    .map_err(std::io::Error::other)?;
                applied.map_err(|error| TestError::message(error.to_string()))
            })?;
            assert_eq!(
                applied, 0,
                "a shutdown-stopped window must not report applied blocks"
            );
            assert_eq!(applied_height(&handles), Some(0));
            assert_eq!(handles.durable_commit_id(), durable_before);
            Ok(())
        }

        // SYNC-02, RCV-02
        #[test]
        fn shutdown_within_one_tick_commits_only_the_connected_prefix() -> Result<(), TestError> {
            use bitcoin_rs_consensus::test_gate::arm;
            use bitcoin_rs_p2p::service::{JoinOutcome, join_with_deadline};
            use bitcoin_rs_storage::budget::BudgetOwner;
            use bitcoin_rs_storage::{DurableHeadStore, KvDurableHeadStore};

            for prefix in 1..=2_usize {
                let (handles, blocks, store) = regtest_chainstate(3)?;
                let (sync, inbound) = live_sync(&handles);
                let budget = &sync.chain.budget;
                let owner = BudgetOwner::StagedImages;
                let reserved = budget.available(owner);
                budget
                    .reserve(owner, reserved)
                    .and_then(|()| budget.allocate(owner, reserved))
                    .map_err(std::io::Error::other)?;
                deliver(&inbound, &blocks)?;
                let before = handles.durable_commit_id();
                let timeout = Duration::from_secs(5);
                let (send, gates) = bounded(1);
                let running = Arc::clone(&sync);
                let tick = std::thread::spawn(move || {
                    let point = crate::sync::CONNECT_SUB_WINDOW_POINT;
                    let admitted: Vec<_> = (0..prefix).map(|_| arm(point)).collect();
                    if send.send((admitted, arm(point))).is_ok() {
                        running.tick();
                    }
                });
                let (admitted, stop) = gates.recv_timeout(timeout)?;
                for gate in admitted {
                    gate.wait_reached(timeout).map_err(std::io::Error::other)?;
                }
                stop.wait_reached(timeout).map_err(std::io::Error::other)?;
                let stopping = Arc::clone(&handles);
                let shutdown = std::thread::spawn(move || stopping.request_shutdown());
                let outcome = join_with_deadline(shutdown, Instant::now() + timeout, "shutdown");
                drop(stop);
                let tick_outcome = join_with_deadline(tick, Instant::now() + timeout, "sync tick");
                for (result, name) in [(outcome, "shutdown"), (tick_outcome, "sync tick")] {
                    match result {
                        JoinOutcome::Joined(Ok(())) => {}
                        JoinOutcome::Joined(Err(_)) => return Err(TestError::ThreadPanicked),
                        JoinOutcome::TimedOut => return Err(TestError::Timeout(name)),
                    }
                }
                budget
                    .release(owner, reserved)
                    .map_err(std::io::Error::other)?;
                sync.close_epoch_now("shutdown");
                let height = u32::try_from(prefix)?;
                let tip = Hash256::from(blocks[prefix - 1].block_hash());
                let durable = KvDurableHeadStore::new(store)
                    .load()?
                    .ok_or(TestError::Missing("committed prefix"))?;
                assert_eq!(durable.commit_id, before + 1);
                assert_eq!(durable.height, height);
                assert_eq!(durable.tip, tip);
                assert_eq!(applied_height(&handles), Some(height));
                assert_eq!(handles.durable_commit_id(), durable.commit_id);
                assert_eq!(sync.chain.connected_tip().map(|tip| tip.hash), Some(tip));
            }
            Ok(())
        }

        // SYNC-02, SYNC-03, RCV-02
        #[test]
        fn one_live_epoch_spans_apply_passes_and_commits_once() -> Result<(), TestError> {
            let (handles, blocks, _store) = regtest_chainstate(6)?;
            let (sync, inbound) = live_sync(&handles);
            let before = handles.durable_commit_id();
            deliver(&inbound, &blocks[..2])?;
            sync.tick();
            deliver(&inbound, &blocks[2..4])?;
            sync.tick();
            assert_eq!(
                applied_height(&handles),
                Some(0),
                "an open epoch publishes no block"
            );
            assert_eq!(
                handles.durable_commit_id(),
                before,
                "an open epoch commits nothing"
            );
            assert_eq!(
                sync.chain.connected_tip().map(|tip| (tip.height, tip.hash)),
                Some((4, Hash256::from(blocks[3].block_hash()))),
                "the sync owner schedules from the newest connected block"
            );

            deliver(&inbound, &blocks[1..2])?;
            deliver(&inbound, &blocks[4..5])?;
            sync.tick();
            assert_eq!(
                sync.chain.connected_tip().map(|tip| tip.height),
                Some(5),
                "the next block after the connected tip connects; a redelivered connected block does not"
            );

            sync.close_epoch_now("test");
            assert_eq!(applied_height(&handles), Some(5));
            assert_eq!(
                handles.durable_commit_id(),
                before + 1,
                "three apply passes commit as one epoch"
            );
            Ok(())
        }

        // SYNC-03
        #[test]
        fn a_waiting_transition_ends_the_live_epoch_on_the_next_tick() -> Result<(), TestError> {
            let (handles, blocks, _store) = blocks_below_header_frontier()?;
            let (sync, inbound) = live_sync(&handles);
            deliver(&inbound, &blocks)?;
            sync.tick();
            assert_eq!(applied_height(&handles), Some(0));

            let hash = blocks
                .last()
                .ok_or(TestError::Missing("last block"))?
                .block_hash()
                .0;
            let waiter_handles = Arc::clone(&handles);
            let (acquired_tx, acquired_rx) = bounded(1);
            let waiter = std::thread::spawn(move || {
                let acquired = waiter_handles
                    .committed_submission(hash)
                    .is_ok_and(|committed| committed);
                let _ = acquired_tx.send((acquired, applied_height(&waiter_handles)));
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            while !sync.chain.epoch_contended() {
                if Instant::now() > deadline {
                    return Err(TestError::Missing("the waiter never queued"));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            sync.tick();
            let (acquired, height) = acquired_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| TestError::Missing("the waiter never got the transition"))?;
            waiter.join().map_err(|_| TestError::ThreadPanicked)?;
            assert!(acquired);
            assert_eq!(height, Some(3), "the waiter sees the committed epoch");
            Ok(())
        }

        // SYNC-03
        #[test]
        fn the_live_epoch_closes_after_one_second_without_a_connected_block()
        -> Result<(), TestError> {
            let (handles, blocks, _store) = blocks_below_header_frontier()?;
            let (sync, inbound) = live_sync(&handles);
            deliver(&inbound, &blocks)?;
            sync.tick();
            sync.close_idle_epoch(Instant::now());
            assert_eq!(applied_height(&handles), Some(0), "a busy epoch stays open");
            sync.close_idle_epoch(Instant::now() + Duration::from_secs(1));
            assert_eq!(applied_height(&handles), Some(3));
            Ok(())
        }

        // RCV-02, SYNC-03
        #[test]
        fn a_stopping_event_loop_commits_the_open_epoch() -> Result<(), TestError> {
            let (handles, blocks, _store) = blocks_below_header_frontier()?;
            let (sync, inbound) = live_sync(&handles);
            deliver(&inbound, &blocks)?;
            sync.tick();
            assert_eq!(applied_height(&handles), Some(0));

            let latch = bitcoin_rs_consensus::latch::LatchWriter::new();
            latch.trigger();
            let (_wake_tx, wake_rx) = bounded::<()>(1);
            let (writer_wake, _writer_rx) = bounded(1);
            EventLoop::with_sync_wake(Arc::clone(&sync), wake_rx, writer_wake)
                .spin(&latch.reader(), || {});
            assert_eq!(applied_height(&handles), Some(3));
            Ok(())
        }

        // RCV-02
        #[test]
        fn the_mempool_generation_fence_stays_closed_while_the_live_epoch_holds_blocks()
        -> Result<(), TestError> {
            use bitcoin_rs_mempool::{Mempool, MempoolGateway, MempoolLimits};

            let (handles, blocks, _store) = regtest_chainstate(3)?;
            let gateway = Arc::new(MempoolGateway::new(
                Arc::new(parking_lot::RwLock::new(Mempool::new(
                    MempoolLimits::default(),
                ))),
                None,
                bitcoin_rs_consensus::ValidationEngine::Native,
                None,
            ));
            let followers = crate::chain_effects::ChainFollowers::new(
                Arc::new(parking_lot::RwLock::new(
                    bitcoin_rs_index::block_log::BlockLog::new(),
                )),
                Arc::new(crate::NoOpZmqPublisher),
                None,
                None,
                Arc::new(crate::mining::MiningGenerationSignal::new()),
                Some(Arc::clone(&gateway)),
            );
            let (sync, inbound) =
                super::fatal_halt::live_sync_with(&handles, followers, Arc::default());
            deliver(&inbound, &blocks[..2])?;
            sync.tick();
            assert!(
                gateway.stable_generation().is_none(),
                "between apply passes, mempool admission must not read the dirty coins of the open epoch"
            );
            sync.close_epoch_now("test");
            assert!(gateway.stable_generation().is_some());
            assert_eq!(applied_height(&handles), Some(2));
            Ok(())
        }

        // BUD-06, SYNC-03
        #[test]
        fn a_staged_image_reclaim_ends_the_live_epoch() -> Result<(), TestError> {
            let (handles, blocks, _store) = blocks_below_header_frontier()?;
            let (sync, inbound) = live_sync(&handles);
            deliver(&inbound, &blocks)?;
            sync.tick();
            assert_eq!(applied_height(&handles), Some(0));
            sync.staged_image_reclaimer(&super::sync_unit_test_budget())
                .reclaim(1);
            sync.close_idle_epoch(Instant::now());
            assert_eq!(
                applied_height(&handles),
                Some(3),
                "reclaim releases the staged-image credits of the epoch"
            );
            Ok(())
        }

        // SYNC-03
        #[test]
        fn after_initial_block_download_each_apply_pass_commits() -> Result<(), TestError> {
            let now = u32::try_from(bitcoin_rs_consensus::primitives::unix_time_secs())?;
            let (handles, blocks, _store) =
                super::fatal_halt::regtest_chainstate_from(4, Some(now.saturating_sub(600)))?;
            let (sync, inbound) = live_sync(&handles);
            deliver(&inbound, &blocks[..3])?;
            sync.tick();
            assert_eq!(applied_height(&handles), Some(0));
            sync.close_idle_epoch(Instant::now() + Duration::from_secs(1));
            assert_eq!(applied_height(&handles), Some(3));

            deliver(&inbound, &blocks[3..])?;
            sync.tick();
            assert_eq!(
                applied_height(&handles),
                Some(4),
                "a recent applied tip ends initial block download, so the pass commits its block"
            );
            Ok(())
        }

        // SYNC-03, REO-01
        #[test]
        fn a_branch_switch_commits_the_open_epoch_before_it_takes_the_transition()
        -> Result<(), TestError> {
            let (handles, blocks, _store) = blocks_below_header_frontier()?;
            let (sync, inbound) = live_sync(&handles);
            deliver(&inbound, &blocks)?;
            sync.tick();
            assert_eq!(applied_height(&handles), Some(0));

            let genesis = bitcoin_rs_consensus::primitives::Network::Regtest.genesis_block();
            let mut prev = genesis.block_hash();
            let mut fork = Vec::new();
            for height in 1..=5_u32 {
                let block = bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at_time(
                    prev,
                    genesis.header.time.saturating_add(height + 1000),
                    height,
                )?;
                prev = block.block_hash();
                fork.push(block);
            }
            let fork_headers: Vec<_> = fork.iter().map(|block| block.header).collect();
            assert!(
                matches!(
                    sync.chain.admit_headers(&fork_headers),
                    crate::p2p::sync::chain::HeaderAdmission::Accepted { accepted: 5, .. }
                ),
                "the sync owner admits headers under the held epoch"
            );
            let (done_tx, done_rx) = bounded(1);
            let switching = Arc::clone(&sync);
            let fork_body = fork[4].clone();
            std::thread::spawn(move || {
                let _ = inbound.send(bitcoin_rs_p2p::InboundBlock::from_local(fork_body));
                switching.tick();
                let _ = done_tx.send(());
            });
            done_rx
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| TestError::Missing("the branch switch hung on the held epoch"))?;
            assert_eq!(
                applied_height(&handles),
                Some(3),
                "the open epoch commits before the switch"
            );
            assert!(!handles.is_closed_for_recovery());
            Ok(())
        }
    }
}
