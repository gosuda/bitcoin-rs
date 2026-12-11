use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use bitcoin_rs_chain::chain::regtest_fixture::{
    coinbase, mined_block_with_prev_hash, script_num_push,
};
use bitcoin_rs_chain::chain::{NodeStatus, TransitionDomain};
use bitcoin_rs_chain::events::{ChainEventPublisher, initialize_data_dir};
use bitcoin_rs_chain::quarantine::ConsensusQuarantine;
use bitcoin_rs_chain::recovery::{
    ResumeSource, install_engine_checkpoint, prepare_initial_state_with_engine,
};
use bitcoin_rs_chain::reorg::{
    ReorgObserver, invalidate_block, reconsider_block, restore_operator_invalidations,
    switch_to_branch,
};
use bitcoin_rs_chain::{
    Chainstate, ChainstateParts, ConnectOutcome, DisconnectOutcome, ValidationMode,
};
use bitcoin_rs_consensus::ValidationEngine;
use bitcoin_rs_consensus::primitives::chain_constants::CORE_REORG_SAFETY_MARGIN;
use bitcoin_rs_consensus::primitives::{Block, BlockHash, BlockImage, Hash256, Network, Script};
use bitcoin_rs_consensus::verify_block::RuleProfile;
use bitcoin_rs_storage::block_body::IndexedBlockBodyStore;
use bitcoin_rs_storage::data_dir_lock::DataDirLock;
use bitcoin_rs_storage::pruning::{
    HistoryAccess, PruneError, RetentionBudget, load_executed_frontier, load_pruneheight,
    prune_to_height,
};
use bitcoin_rs_storage::utxo::stats::CoinStatsListener;
use bitcoin_rs_storage::{
    CoinStore, CommitAuthority, FlatFileBlockStore, KvDurableHeadStore, KvUndoStore,
    MandatoryRetention, RetentionRegistry, RocksDbStore, StorageError,
};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use proptest_state_machine::{ReferenceStateMachine, StateMachineTest, prop_state_machine};

const NETWORK: Network = Network::Regtest;

#[derive(Clone, Copy, Debug)]
enum Action {
    Mine,
    Fork {
        height: u32,
        length: u32,
        stored: u32,
    },
    Invalidate(usize),
    Reconsider(usize),
    Prune(u32),
    Reopen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TipStatus {
    Active,
    ValidFork,
    HeadersOnly,
    Invalid,
}

#[derive(Clone, Copy, Debug)]
struct ModelBlock {
    parent: Option<usize>,
    height: u32,
    body: bool,
    validation_known: bool,
    invalid: bool,
}

#[derive(Clone, Debug)]
struct Model {
    blocks: Vec<ModelBlock>,
    applied: usize,
    disconnected: Vec<usize>,
}

impl Model {
    fn ancestors(&self, block: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(Some(block), |&id| self.blocks[id].parent)
    }

    fn at_height(&self, height: u32) -> Option<usize> {
        self.ancestors(self.applied)
            .find(|&id| self.blocks[id].height == height)
    }

    fn add(&mut self, parent: usize, body: bool) -> usize {
        let id = self.blocks.len();
        self.blocks.push(ModelBlock {
            parent: Some(parent),
            height: self.blocks[parent].height + 1,
            body,
            validation_known: false,
            invalid: false,
        });
        id
    }

    fn select_most_work_with_bodies(&mut self) {
        for id in 1..self.blocks.len() {
            if self.blocks[id].height > self.blocks[self.applied].height
                && self
                    .ancestors(id)
                    .all(|ancestor| self.blocks[ancestor].body && !self.blocks[ancestor].invalid)
            {
                self.applied = id;
            }
        }
        let mut id = Some(self.applied);
        while let Some(current) = id {
            self.blocks[current].validation_known = true;
            id = self.blocks[current].parent;
        }
    }

    fn invalidate(&mut self, root: usize) {
        for id in root..self.blocks.len() {
            if self.ancestors(id).any(|ancestor| ancestor == root) {
                self.blocks[id].invalid = true;
            }
        }
    }
}

struct CoreRegtest;

impl ReferenceStateMachine for CoreRegtest {
    type State = Model;
    type Transition = Action;

    fn init_state() -> BoxedStrategy<Model> {
        Just(Model {
            blocks: vec![ModelBlock {
                parent: None,
                height: 0,
                body: true,
                validation_known: true,
                invalid: false,
            }],
            applied: 0,
            disconnected: Vec::new(),
        })
        .boxed()
    }

    fn transitions(state: &Model) -> BoxedStrategy<Action> {
        let height = state.blocks[state.applied].height;
        prop_oneof![
            4 => Just(Action::Mine),
            3 => (0..=height, 0..=3_u32, 0..=3_u32).prop_map(|(height, stored, missing)| Action::Fork { height, length: (stored + missing).clamp(1, 3), stored }),
            2 => (1..state.blocks.len().max(2)).prop_map(Action::Invalidate),
            2 => (1..state.blocks.len().max(2)).prop_map(Action::Reconsider),
            1 => (1..=height.max(1)).prop_map(Action::Prune),
            1 => Just(Action::Reopen),
        ]
        .boxed()
    }

    fn preconditions(state: &Model, action: &Action) -> bool {
        match *action {
            Action::Fork { height, .. } => state.at_height(height).is_some(),
            Action::Invalidate(id) => state.blocks.get(id).is_some_and(|block| !block.invalid),
            Action::Reconsider(id) => state.blocks.get(id).is_some(),
            Action::Prune(height) => height <= state.blocks[state.applied].height,
            Action::Mine | Action::Reopen => true,
        }
    }

    fn apply(mut state: Model, action: &Action) -> Model {
        state.disconnected.clear();
        match *action {
            Action::Mine => {
                state.add(state.applied, true);
            }
            Action::Fork {
                height,
                length,
                stored,
            } => {
                let Some(mut parent) = state.at_height(height) else {
                    panic!("fork height {height} must be on the applied chain");
                };
                for offset in 0..length {
                    parent = state.add(parent, offset < stored);
                }
            }
            Action::Invalidate(id) => {
                state.invalidate(id);
                state.disconnected = state
                    .ancestors(state.applied)
                    .take_while(|&block| state.blocks[block].invalid)
                    .collect();
                let retained_tip = state
                    .ancestors(state.applied)
                    .find(|&id| !state.blocks[id].invalid)
                    .unwrap_or(0);
                state.applied = retained_tip;
            }
            Action::Reconsider(root) => {
                let ancestors: Vec<usize> = state.ancestors(root).collect();
                for id in 0..state.blocks.len() {
                    let clear = ancestors.contains(&id)
                        || state.ancestors(id).any(|ancestor| ancestor == root);
                    if clear {
                        state.blocks[id].invalid = false;
                    }
                }
            }
            Action::Prune(_) => {}
            Action::Reopen => {
                let applied_ancestry: Vec<_> = state.ancestors(state.applied).collect();
                for (id, node) in state.blocks.iter_mut().enumerate() {
                    if !applied_ancestry.contains(&id) {
                        node.validation_known = false;
                    }
                }
            }
        }
        state.select_most_work_with_bodies();
        state
    }
}

#[derive(Default)]
struct ReorgTrace {
    disconnected: Vec<Hash256>,
}

impl ReorgObserver for ReorgTrace {
    fn disconnected(&mut self, outcome: &DisconnectOutcome) {
        self.disconnected.push(outcome.hash);
    }
    fn connected(&mut self, _: &BlockImage, _: &ConnectOutcome) {}
    fn reconsider_disconnected(&mut self, _: &BlockImage) {}
}

struct RunningChain {
    chain: Chainstate,
    store: Arc<RocksDbStore>,
    files: Arc<FlatFileBlockStore>,
    retained: Arc<RetentionRegistry>,
    hashes: Vec<BlockHash>,
    dir: tempfile::TempDir,
}

impl RunningChain {
    fn open(dir: tempfile::TempDir, hashes: Vec<BlockHash>) -> Self {
        let store = Arc::new(
            RocksDbStore::open_with_cache(dir.path().join("chainstate"), 1024 * 1024)
                .unwrap_or_else(|error| panic!("open chainstate RocksDB store: {error:?}")),
        );
        let files = Arc::new(
            FlatFileBlockStore::open(dir.path())
                .unwrap_or_else(|error| panic!("open block files: {error:?}")),
        );
        let retained = Arc::new(RetentionRegistry::new());
        let engine: Arc<dyn bitcoin_rs_storage::KvStore> = store.clone();
        let restored = prepare_initial_state_with_engine(dir.path(), NETWORK)
            .unwrap_or_else(|error| panic!("read the chainstate checkpoint: {error:?}"));
        let initial = restored.initial;
        let coins = Arc::new(CoinStore::open(Arc::clone(&engine), 0));
        let mut chain = Chainstate::from_parts(ChainstateParts {
            network: NETWORK,
            block_tree: initial.tree,
            restored_applied_tip: initial.applied_tip,
            utxo: Arc::new(initial.utxo),
            coin_stats: Arc::new(CoinStatsListener::new(initial.coin_stats)),
            chain_events: Arc::new(ChainEventPublisher::detached(0)),
            block_body_store: Some(Arc::new(IndexedBlockBodyStore::new(
                Arc::clone(&store),
                Arc::clone(&files),
            ))),
            undo_store: Arc::new(KvUndoStore::new(Arc::clone(&engine))),
            durable_head: Arc::new(KvDurableHeadStore::new(Arc::clone(&store))),
            coins: Arc::clone(&coins),
            commit_authority: Arc::new(CommitAuthority::new(engine, coins)),
            chain_transition: TransitionDomain::new().authority(),
            assume_valid_height: 0,
            validation_mode: ValidationMode::Full,
            validation_engine: ValidationEngine::Native,
            rule_profile: RuleProfile::BITCOIN,
            script_cache: None,
            capture_rawtx: false,
            capture_block_bytes: false,
            retention: MandatoryRetention::new(Arc::clone(&retained)),
            history: HistoryAccess::new(
                Arc::clone(&retained),
                RetentionBudget::from_blocks(CORE_REORG_SAFETY_MARGIN),
            ),
            consensus_quarantine: ConsensusQuarantine::detached(NETWORK),
        });
        if restored.engine.is_some() || initial.resume_source == ResumeSource::Cold {
            install_engine_checkpoint(&chain, restored.engine.as_ref())
                .unwrap_or_else(|error| panic!("install the engine checkpoint: {error:?}"));
        }
        restore_operator_invalidations(&chain)
            .unwrap_or_else(|error| panic!("restore operator invalidations: {error:?}"));
        chain
            .configure_checkpointing(dir.path(), Arc::new(AtomicU32::new(0)))
            .unwrap_or_else(|error| panic!("configure chainstate checkpoint: {error:?}"));
        Self {
            chain,
            store,
            files,
            retained,
            hashes,
            dir,
        }
    }

    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap_or_else(|error| panic!("regtest datadir: {error}"));
        let lock = DataDirLock::acquire(dir.path())
            .unwrap_or_else(|error| panic!("lock regtest datadir: {error:?}"));
        initialize_data_dir(dir.path(), RuleProfile::BITCOIN)
            .unwrap_or_else(|error| panic!("initialize regtest datadir: {error:?}"));
        drop(lock);
        let genesis = NETWORK.genesis_block();
        let sut = Self::open(dir, vec![genesis.block_hash()]);
        sut.chain
            .apply_block(&BlockImage::from_local(genesis))
            .unwrap_or_else(|error| panic!("apply genesis: {error:?}"));
        sut
    }

    fn build(&mut self, parent: usize, height: u32) -> Block {
        let ordinal = i64::try_from(self.hashes.len())
            .unwrap_or_else(|error| panic!("block ordinal: {error}"));
        let mut tx = coinbase(height);
        let mut script = script_num_push(i64::from(height));
        script.extend_from_slice(&script_num_push(ordinal));
        tx.inputs[0].script_sig = Script::from_bytes(script);
        let block = mined_block_with_prev_hash(self.hashes[parent], height, vec![tx])
            .unwrap_or_else(|error| panic!("mine a unique height-{height} block: {error:?}"));
        self.hashes.push(block.block_hash());
        block
    }

    fn fork(&mut self, mut parent: usize, height: u32, length: u32, stored: u32) {
        let stored = stored.min(length);
        for offset in 0..length {
            let block = self.build(parent, height + offset + 1);
            parent = self.hashes.len() - 1;
            self.chain
                .admit_headers(&[block.header])
                .unwrap_or_else(|error| panic!("admit fork header: {error:?}"));
            if offset < stored {
                let image = BlockImage::from_local(block);
                self.chain
                    .block_body_store()
                    .unwrap_or_else(|| panic!("chainstate has no body store"))
                    .persist_block_body(
                        height + offset + 1,
                        self.hashes[parent].into(),
                        image.bytes(),
                    )
                    .unwrap_or_else(|error| panic!("store fork body: {error:?}"));
            }
        }
        let should_activate = stored > 0
            && self
                .chain
                .applied_tip_snapshot()
                .is_some_and(|tip| height + stored > tip.height);
        if should_activate {
            let index = self.hashes.len()
                - 1
                - usize::try_from(length - stored)
                    .unwrap_or_else(|error| panic!("fork length: {error}"));
            let tree = self.chain.block_tree_reader();
            let target = tree.read().lookup(self.hashes[index].into());
            let Some(target) = target else {
                panic!("stored fork tip has no admitted header");
            };
            switch_to_branch(
                &self.chain,
                target,
                |_| None,
                &mut ReorgTrace::default(),
                |_, result| result,
            )
            .unwrap_or_else(|error| panic!("activate the greater-work complete branch: {error:?}"));
        }
    }

    fn prune(&self, height: u32, model: &Model) {
        let result = self.chain.prune_at_applied_tip(|tip| {
            let tip = tip.unwrap_or_else(|| panic!("genesis is applied"));
            prune_to_height(
                &*self.store,
                &self.files,
                &self.retained,
                tip,
                tip,
                height,
                |_| Ok(()),
            )
        });
        assert!(
            matches!(
                result,
                Ok(Err(PruneError::Storage(StorageError::InvalidOperation(_))))
            ),
            "a positive prune height on a sub-30-block chain must be refused: {result:?}"
        );
        assert_eq!(
            load_pruneheight(&*self.store).ok(),
            Some(None),
            "no prune height is published"
        );
        assert_eq!(
            load_executed_frontier(&*self.store).ok(),
            Some(None),
            "the first unpruned height remains genesis"
        );
        let Some(bodies) = self.chain.block_body_store() else {
            panic!("chainstate has no body store");
        };
        for (hash, block) in self.hashes.iter().zip(&model.blocks) {
            let actual = bodies.load_block_body(block.height, (*hash).into());
            assert_eq!(
                actual.ok().map(|body| body.is_some()),
                Some(block.body),
                "prune refusal must preserve body availability at {hash}"
            );
        }
    }

    fn reopen(self) -> Self {
        let Self {
            chain,
            store,
            files,
            retained: _,
            hashes,
            dir,
        } = self;
        let published = chain
            .publish_checkpoint()
            .unwrap_or_else(|error| panic!("publish the checkpoint before closing: {error:?}"));
        assert!(
            published.is_some(),
            "an applied chain must produce a checkpoint"
        );
        drop(chain);
        drop(store);
        drop(files);
        Self::open(dir, hashes)
    }
}

struct RegtestMachine;

impl StateMachineTest for RegtestMachine {
    type SystemUnderTest = RunningChain;
    type Reference = CoreRegtest;

    fn init_test(_: &Model) -> RunningChain {
        RunningChain::new()
    }

    fn apply(mut sut: RunningChain, model: &Model, action: Action) -> RunningChain {
        match action {
            Action::Mine => {
                let mined = model.blocks[sut.hashes.len()];
                let parent = mined
                    .parent
                    .unwrap_or_else(|| panic!("a mined block always has a parent"));
                let block = sut.build(parent, mined.height);
                sut.chain
                    .admit_headers(&[block.header])
                    .unwrap_or_else(|error| panic!("admit the mined block header: {error:?}"));
                sut.chain
                    .apply_block(&BlockImage::from_local(block))
                    .unwrap_or_else(|error| panic!("apply a mined block: {error:?}"));
            }
            Action::Fork {
                height,
                length,
                stored,
            } => {
                let parent = model.blocks[sut.hashes.len()]
                    .parent
                    .unwrap_or_else(|| panic!("fork height {height} must be on the applied chain"));
                sut.fork(parent, height, length, stored);
            }
            Action::Invalidate(id) => {
                let before_hash = sut
                    .chain
                    .applied_tip_snapshot()
                    .unwrap_or_else(|| panic!("an applied tip exists before invalidation"))
                    .hash;
                let before = sut
                    .hashes
                    .iter()
                    .position(|hash| Hash256::from(*hash) == before_hash)
                    .unwrap_or_else(|| panic!("the applied tip is a modeled block"));
                let mut trace = ReorgTrace::default();
                let result = invalidate_block(
                    &sut.chain,
                    &mut trace,
                    sut.hashes[id].into(),
                    |_, result| result,
                );
                assert!(
                    result.is_ok(),
                    "operator invalidation must succeed without downloading alternate headers' bodies; active tip {:?}; result {result:?}",
                    sut.chain
                        .applied_tip_snapshot()
                        .map(|tip| (tip.height, tip.hash))
                );
                let expected: Vec<Hash256> = model
                    .disconnected
                    .iter()
                    .copied()
                    .map(|id| Hash256::from(sut.hashes[id]))
                    .collect();
                assert!(
                    trace.disconnected.starts_with(&expected),
                    "invalidation must disconnect the applied invalid descendants first, from tip to root"
                );
                let activated_ancestry: Vec<_> = model.ancestors(model.applied).collect();
                let expected_tail: Vec<Hash256> = model
                    .ancestors(before)
                    .skip(model.disconnected.len())
                    .take_while(|id| !activated_ancestry.contains(id))
                    .map(|id| Hash256::from(sut.hashes[id]))
                    .collect();
                assert_eq!(
                    &trace.disconnected[expected.len()..],
                    expected_tail.as_slice(),
                    "invalidation must then roll back the remaining applied blocks toward the fork point, from tip to root"
                );
            }
            Action::Reconsider(id) => {
                reconsider_block(
                    &sut.chain,
                    &mut ReorgTrace::default(),
                    sut.hashes[id].into(),
                    |_, result| result,
                )
                .unwrap_or_else(|error| panic!("reconsider a known block: {error:?}"));
            }
            Action::Prune(height) => sut.prune(height, model),
            Action::Reopen => return sut.reopen(),
        }
        sut
    }

    fn check_invariants(sut: &RunningChain, model: &Model) {
        let tip = sut.chain.applied_tip_snapshot();
        let applied = Hash256::from(sut.hashes[model.applied]);
        let header_target = sut.chain.header_tip();
        assert_eq!(
            tip.as_ref().map(|tip| (tip.hash, tip.height)),
            Some((applied, model.blocks[model.applied].height)),
            "applied tip has maximum work among unmarked branches with bodies"
        );
        assert_eq!(
            header_target.as_ref().map(|tip| tip.height),
            model
                .blocks
                .iter()
                .filter(|block| !block.invalid)
                .map(|block| block.height)
                .max(),
            "the published header target has maximum valid work even without bodies"
        );

        let tree = sut.chain.block_tree_reader();
        let tree = tree.read();
        for (hash, node) in sut.hashes.iter().zip(&model.blocks) {
            let mark = tree
                .lookup((*hash).into())
                .and_then(|id| tree.node(id).ok())
                .map(|node| node.status == NodeStatus::Invalid);
            assert_eq!(
                mark,
                Some(node.invalid),
                "invalid flag and known header must survive for {hash}"
            );
            if header_target
                .as_ref()
                .is_some_and(|tip| tip.hash == Hash256::from(*hash))
            {
                assert!(
                    !node.invalid,
                    "the published header target must not be invalid"
                );
            }
        }

        let expected: BTreeMap<_, _> = model
            .blocks
            .iter()
            .enumerate()
            .filter(|(id, _)| {
                *id == model.applied || !model.blocks.iter().any(|child| child.parent == Some(*id))
            })
            .map(|(id, node)| {
                let status = if id == model.applied {
                    TipStatus::Active
                } else if node.invalid {
                    TipStatus::Invalid
                } else if node.validation_known {
                    TipStatus::ValidFork
                } else {
                    TipStatus::HeadersOnly
                };
                (Hash256::from(sut.hashes[id]), (node.height, status))
            })
            .collect();
        let mut actual = BTreeMap::new();
        for id in tree.leaf_node_ids() {
            let node = tree
                .node(id)
                .unwrap_or_else(|error| panic!("leaf ID is present: {error:?}"));
            let status = if tip.as_ref().is_some_and(|tip| tip.hash == node.hash) {
                TipStatus::Active
            } else if node.status == NodeStatus::Invalid {
                TipStatus::Invalid
            } else if node.chain_tx_count.get().is_some() {
                TipStatus::ValidFork
            } else {
                TipStatus::HeadersOnly
            };
            actual.insert(node.hash, (node.height, status));
        }
        if let Some(tip) = tip {
            actual.insert(tip.hash, (tip.height, TipStatus::Active));
        }
        assert_eq!(
            actual, expected,
            "chain tips contain each leaf and the applied tip with its status"
        );
    }
}

prop_state_machine! {
    #![proptest_config(ProptestConfig {
        cases: 24,
        rng_seed: RngSeed::Fixed(2036),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]
    #[test]
    fn applied_tip_invalid_marks_and_prune_floor_match_regtest_model(sequential 4..10 => RegtestMachine);
}

fn replay(actions: impl IntoIterator<Item = Action>) {
    use proptest::strategy::ValueTree as _;
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let initial = CoreRegtest::init_state()
        .new_tree(&mut runner)
        .unwrap_or_else(|error| panic!("initial model: {error}"));
    let mut model = initial.current();
    let mut sut = RegtestMachine::init_test(&model);
    for action in actions {
        model = CoreRegtest::apply(model, &action);
        sut = RegtestMachine::apply(sut, &model, action);
        RegtestMachine::check_invariants(&sut, &model);
    }
}

#[test]
fn invalidate_does_not_require_body_of_alternative_header_tip_issue_2036() {
    replay([
        Action::Mine,
        Action::Mine,
        Action::Mine,
        Action::Fork {
            height: 0,
            length: 2,
            stored: 1,
        },
        Action::Invalidate(1),
    ]);
}

#[test]
fn invalidate_marks_survive_checkpoint_and_reopen_issue_2036() {
    replay([
        Action::Mine,
        Action::Mine,
        Action::Mine,
        Action::Mine,
        Action::Invalidate(4),
        Action::Reopen,
        Action::Reconsider(4),
        Action::Reopen,
    ]);
}

#[test]
fn invalidate_header_only_descendants_without_fetching_surviving_header_body() {
    replay([
        Action::Fork {
            height: 0,
            length: 3,
            stored: 0,
        },
        Action::Invalidate(2),
    ]);
}

#[test]
fn reopen_retains_a_side_header_but_drops_its_validation_count() {
    replay([
        Action::Mine,
        Action::Fork {
            height: 0,
            length: 2,
            stored: 2,
        },
        Action::Reopen,
    ]);
}

#[test]
fn short_chain_prune_refusal_preserves_headers_and_bodies_through_reopen() {
    replay([
        Action::Mine,
        Action::Fork {
            height: 1,
            length: 2,
            stored: 0,
        },
        Action::Prune(1),
        Action::Reopen,
        Action::Prune(1),
    ]);
}
