use crate::chain_effects::ChainFollowers;
use alloc::sync::Arc;
use bitcoin_rs_chain::ApplyError;
use bitcoin_rs_chain::Chainstate;
use bitcoin_rs_chain::chain::ChainError;
use bitcoin_rs_chain::chain::NodeStatus;
use bitcoin_rs_chain::chain::StableRead;
use bitcoin_rs_chain::chain::TipSnapshot;
use bitcoin_rs_chain::chain::signalling_deployments;
use bitcoin_rs_chain::chain::{BlockTreeReader, TipReader};
use bitcoin_rs_chain::mutation::{BlockSubmission, ConnectFailure};
use bitcoin_rs_mempool::MempoolMiningSnapshot;
use bitcoin_rs_mempool::MempoolReader;
use bitcoin_rs_mempool::MutationResult;
use bitcoin_rs_p2p::inbound::block_memory::{BlockMemory, BlockMemoryCredit};
pub mod coordinator;
pub use coordinator::*;

use bitcoin_rs_consensus::primitives::Block;
use bitcoin_rs_consensus::primitives::BlockImage;
use bitcoin_rs_consensus::primitives::CompactTarget;
use bitcoin_rs_consensus::primitives::Hash256;
use bitcoin_rs_consensus::primitives::Header;
use bitcoin_rs_consensus::primitives::Network;
use bitcoin_rs_wire::mining::AppliedTipSource;
use bitcoin_rs_wire::mining::AvailableMiningRule;
use bitcoin_rs_wire::mining::BlockTemplateMode;
use bitcoin_rs_wire::mining::BlockTemplateRequest;
use bitcoin_rs_wire::mining::BlockTemplateResult;
use bitcoin_rs_wire::mining::BlockValidationResult;
use bitcoin_rs_wire::mining::Candidate;
use bitcoin_rs_wire::mining::CandidateContext;
use bitcoin_rs_wire::mining::ChainContextSource;
use bitcoin_rs_wire::mining::CoinbaseBudget;
use bitcoin_rs_wire::mining::CoinbaseReserve;
use bitcoin_rs_wire::mining::GenerateRequest;
use bitcoin_rs_wire::mining::GenerateSelection;
use bitcoin_rs_wire::mining::GenerateTx;
use bitcoin_rs_wire::mining::GeneratedBlock;
use bitcoin_rs_wire::mining::MempoolSequenceWake;
use bitcoin_rs_wire::mining::MempoolSnapshotSource;
use bitcoin_rs_wire::mining::MiningChainContext;
use bitcoin_rs_wire::mining::MiningControl;
use bitcoin_rs_wire::mining::MiningControlError;
pub use bitcoin_rs_wire::mining::MiningGenerationSignal;
use bitcoin_rs_wire::mining::MiningInfo;
use bitcoin_rs_wire::mining::MiningRule;
use bitcoin_rs_wire::mining::PreparedTemplateBody;
use bitcoin_rs_wire::mining::SelectedBody;
use bitcoin_rs_wire::mining::header_reject_reason;
use bitcoin_rs_wire::mining::image_needs_witness_reserved_value;
use bitcoin_rs_wire::mining::select_template_body;
use bitcoin_rs_wire::mining::select_template_body_after;
use bitcoin_rs_wire::mining::solve_block_with_budget;
use bitcoin_rs_wire::mining::update_uncommitted_block_structures;
use compact_str::CompactString;

/// The image owns its raw receipt; the layout receipt follows this local owner.
struct AccountedBlock {
    image: BlockImage,
    _layout_credit: BlockMemoryCredit,
}

impl AccountedBlock {
    fn encode(memory: &Arc<BlockMemory>, block: Block) -> Result<Self, MiningControlError> {
        let mut credit = memory
            .try_reserve(
                bitcoin_rs_consensus::primitives::layout::decode_reservation(block.total_size()),
            )
            .map_err(mining_memory_refusal)?;
        let image = BlockImage::from_local(block)
            .with_owned_backing(|bytes| credit.split_off(bytes))
            .map_err(mining_memory_refusal)?;
        credit
            .retain(image.retained_heap_bytes())
            .map_err(mining_memory_refusal)?;
        Ok(Self {
            image,
            _layout_credit: credit,
        })
    }
}

pub struct MiningCoordinator {
    chainstate: Arc<Chainstate>,
    block_memory: Arc<BlockMemory>,
    block_tree: BlockTreeReader,
    followers: ChainFollowers,
    shutdown: bitcoin_rs_consensus::latch::LatchReader,
    quarantine: bitcoin_rs_chain::quarantine::ConsensusQuarantineReader,
    service: MiningService,
}

impl MiningCoordinator {
    #[must_use]
    pub fn new(
        mempool: MempoolReader,
        chainstate: Arc<Chainstate>,
        block_memory: Arc<BlockMemory>,
        stable: StableRead,
        followers: ChainFollowers,
        coinbase_script: Vec<u8>,
        coinbase_reserve: CoinbaseReserve,
    ) -> Self {
        let network = chainstate.network();
        let applied_tip = chainstate.applied_tip_reader();
        let block_tree = chainstate.block_tree_reader();
        let shutdown = chainstate.shutdown_reader();
        let service = MiningService::new(
            network,
            Arc::new(AppliedTipAdapter {
                tip: applied_tip,
                epoch: followers.epoch(),
            }),
            Arc::new(MempoolAdapter {
                mempool,
                chainstate: Arc::clone(&chainstate),
                stable,
            }),
            Arc::new(ChainContextAdapter {
                block_tree,
                network,
                chainstate: Arc::clone(&chainstate),
                block_memory: Arc::clone(&block_memory),
            }),
            coinbase_script,
            coinbase_reserve,
            shutdown.clone(),
        );
        let block_tree = chainstate.block_tree_reader();
        let quarantine = chainstate.consensus_quarantine_reader();
        Self {
            chainstate,
            block_memory,
            block_tree,
            followers,
            shutdown,
            quarantine,
            service,
        }
    }

    fn hold_clear(
        &self,
    ) -> Result<bitcoin_rs_chain::quarantine::ClearGuard<'_>, MiningControlError> {
        self.quarantine
            .clear_guard()
            .ok_or(MiningControlError::Quarantined)
    }

    fn refuse_while_quarantined(&self) -> Result<(), MiningControlError> {
        if self.quarantine.is_quarantined() {
            return Err(MiningControlError::Quarantined);
        }
        Ok(())
    }

    #[cfg(feature = "test-seam")]
    #[must_use]
    pub fn parked_long_poll_waiters(&self) -> usize {
        self.service.parked_long_poll_waiters()
    }

    #[cfg(any(test, feature = "test-seam"))]
    pub fn wait_for_prepared_candidate(
        &self,
        tip_hash: Hash256,
        timeout: core::time::Duration,
    ) -> Option<Arc<Candidate>> {
        self.service.wait_for_prepared_candidate(tip_hash, timeout)
    }

    fn propose(&self, payload: &BlockImage) -> Result<BlockValidationResult, MiningControlError> {
        if let Some(known) = self.known_block_result(payload.block_hash().into()) {
            return Ok(known);
        }
        match self.chainstate.validate_block(payload) {
            Ok(()) => Ok(BlockValidationResult::Accepted),
            Err(error) => map_apply_error(error),
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "tree.node cannot fail after successful tree.lookup under the same read guard"
    )]
    fn known_block_result(&self, block_hash: Hash256) -> Option<BlockValidationResult> {
        let tree = self.block_tree.read();
        let node_id = tree.lookup(block_hash)?;
        let node = tree
            .node(node_id)
            .expect("node exists for looked-up id under block_tree read guard");
        if node.status == NodeStatus::Invalid {
            return Some(BlockValidationResult::DuplicateInvalid);
        }
        let on_applied = self
            .chainstate
            .applied_tip_snapshot()
            .is_some_and(|tip| tree.node_at_height_from(tip.tip_id, node.height) == Some(node_id));
        if on_applied || node.chain_tx_count.get().is_some() {
            return Some(BlockValidationResult::Duplicate);
        }
        Some(BlockValidationResult::DuplicateInconclusive)
    }

    fn fill_uncommitted_witness(&self, block: &mut Block) -> bool {
        let tree = self.block_tree.read();
        let Some(prev_id) = tree.lookup(block.header.prev_blockhash.into()) else {
            return false;
        };
        let Ok(prev) = tree.node(prev_id) else {
            return false;
        };
        let height = prev.height.saturating_add(1);
        let segwit_active = self.chainstate.network().is_segwit_active(height);
        drop(tree);
        let witness_len = block
            .txs
            .first()
            .and_then(|tx| tx.inputs.first())
            .map(|input| input.witness.len());
        update_uncommitted_block_structures(block, segwit_active);
        witness_len
            != block
                .txs
                .first()
                .and_then(|tx| tx.inputs.first())
                .map(|input| input.witness.len())
    }

    fn account_image(&self, payload: BlockImage) -> Result<AccountedBlock, MiningControlError> {
        let layout_credit = self
            .block_memory
            .try_reserve(payload.retained_heap_bytes())
            .map_err(mining_memory_refusal)?;
        let image = payload
            .with_owned_backing(|bytes| self.block_memory.try_reserve(bytes))
            .map_err(mining_memory_refusal)?;
        Ok(AccountedBlock {
            image,
            _layout_credit: layout_credit,
        })
    }

    fn submit(
        &self,
        payload: &AccountedBlock,
        generation: Option<coordinator::GenerationKey>,
    ) -> Result<BlockValidationResult, MiningControlError> {
        let still_current = generation.map(|key| move || self.service.chain_is_current(key));
        match self
            .chainstate
            .submit_block(&payload.image, &self.followers, still_current)
        {
            Ok(BlockSubmission::Committed(_)) => Ok(BlockValidationResult::Accepted),
            Ok(BlockSubmission::Duplicate)
                if generation.is_some_and(|key| !self.service.chain_is_current(key)) =>
            {
                let tree = self.block_tree.read();
                let hash = payload.image.block_hash().into();
                if self
                    .chainstate
                    .applied_tip_snapshot()
                    .is_some_and(|tip| tree.active_height_of(tip.tip_id, hash).is_some())
                {
                    Ok(BlockValidationResult::Accepted)
                } else {
                    Err(coordinator::generation_race())
                }
            }
            Ok(BlockSubmission::Duplicate) => Ok(BlockValidationResult::Duplicate),
            Err(error) if error.applied != 0 => {
                log::error!(
                    "submitblock committed but follower settlement failed; retry is forbidden: {error}"
                );
                Ok(BlockValidationResult::Accepted)
            }
            Err(error) => match *error.source {
                ConnectFailure::Apply(ApplyError::ConcurrentChainChange)
                    if generation.is_some() =>
                {
                    Err(coordinator::generation_race())
                }
                ConnectFailure::Apply(source) | ConnectFailure::Settlement(source) => {
                    map_apply_error(source)
                }
                ConnectFailure::Superseded => Err(coordinator::generation_race()),
                ConnectFailure::Follower(source) => Err(MiningControlError::Failed(
                    CompactString::from(source.to_string()),
                )),
            },
        }
    }
}

fn mining_memory_refusal(error: bitcoin_rs_p2p::PeerError) -> MiningControlError {
    MiningControlError::Unavailable(CompactString::from(error.to_string()))
}

struct AppliedTipAdapter {
    tip: TipReader,
    epoch: crate::chain_effects::EpochCell,
}

impl AppliedTipSource for AppliedTipAdapter {
    fn applied_tip(&self) -> Option<TipSnapshot> {
        self.tip.load_full().map(|snapshot| (*snapshot).clone())
    }

    fn applied_epoch(&self) -> Option<bitcoin_rs_chain::chain::AppliedEpoch> {
        self.epoch.current().or_else(|| {
            self.applied_tip()
                .map(|tip| bitcoin_rs_chain::chain::AppliedEpoch::new(tip, 0))
        })
    }
}

struct MempoolAdapter {
    mempool: MempoolReader,
    chainstate: Arc<Chainstate>,
    stable: StableRead,
}

impl MempoolSnapshotSource for MempoolAdapter {
    fn current_revisions(&self) -> (u64, u64) {
        let mempool = self.mempool.read();
        (
            mempool.sequence_number(),
            mempool.fee_delta_sequence_number(),
        )
    }

    fn settled_generation(&self) -> (u64, u64, u64) {
        let mempool = self.mempool.read();
        (
            mempool.settled_at_commit(),
            mempool.sequence_number(),
            mempool.fee_delta_sequence_number(),
        )
    }

    fn select_template(
        &self,
        expected_sequences: Option<(u64, u64)>,
        context: &CandidateContext,
        payout: &[u8],
        budget: Option<CoinbaseBudget>,
    ) -> Result<Option<SelectedBody>, MiningControlError> {
        let pool = self.mempool.read();
        if expected_sequences.is_some_and(|(sequence, fee_delta_sequence)| {
            pool.sequence_number() != sequence
                || pool.fee_delta_sequence_number() != fee_delta_sequence
        }) {
            return Ok(None);
        }
        select_template_body(&pool, context, payout, budget)
            .map(Some)
            .map_err(|error| MiningControlError::Failed(CompactString::from(error.to_string())))
    }

    fn select_template_after(
        &self,
        block: &bitcoin_rs_consensus::primitives::BlockImage,
        context: &CandidateContext,
        payout: &[u8],
    ) -> Result<PreparedTemplateBody, MiningControlError> {
        let pool = self.mempool.read();
        let source_sequences = (pool.sequence_number(), pool.fee_delta_sequence_number());
        let facts = bitcoin_rs_mempool::TransitionFacts::from_block(block);
        let plan = pool.plan_block_removals(&facts);
        let body = select_template_body_after(&pool, &plan, context, payout)
            .map_err(|error| MiningControlError::Failed(CompactString::from(error.to_string())))?;
        let removals = plan
            .removals
            .iter()
            .filter_map(|(id, reason)| pool.entry(*id).map(|entry| (entry.txid, *reason)))
            .collect();
        Ok(PreparedTemplateBody {
            body,
            source_sequences,
            removals,
        })
    }

    fn pooled_transaction_count(&self) -> u64 {
        u64::try_from(self.mempool.read().len()).unwrap_or(u64::MAX)
    }

    fn selection_snapshot(
        &self,
        selection: &GenerateSelection,
        context: &CandidateContext,
    ) -> Result<Arc<MempoolMiningSnapshot>, MiningControlError> {
        if !matches!(selection, GenerateSelection::Ordered(items) if items.iter().any(|item| matches!(item, GenerateTx::Raw(_))))
        {
            return snapshot_for_selection(self.mempool.read().mining_snapshot(), selection, &[]);
        }
        let (snapshot, prevouts) = {
            let _guard = self.stable.lock();
            if self
                .chainstate
                .applied_tip_snapshot()
                .is_none_or(|tip| tip.hash != context.previous_block_hash)
            {
                return Err(coordinator::generation_race());
            }
            let snapshot = self.mempool.read().mining_snapshot();
            let mut prevouts = hashbrown::HashMap::new();
            if let GenerateSelection::Ordered(items) = selection {
                for item in items {
                    if let GenerateTx::Raw(tx) = item {
                        for input in &tx.inputs {
                            let outpoint = input.previous_output;
                            if let hashbrown::hash_map::Entry::Vacant(slot) =
                                prevouts.entry(outpoint)
                                && let Some(coin) =
                                    self.chainstate.utxo_reader().get_entry(&outpoint).map_err(
                                        |error| {
                                            MiningControlError::Failed(CompactString::from(
                                                error.to_string(),
                                            ))
                                        },
                                    )?
                            {
                                slot.insert(coin.txout);
                            }
                        }
                    }
                }
            }
            (snapshot, prevouts.into_iter().collect::<Vec<_>>())
        };
        snapshot_for_selection(snapshot, selection, &prevouts)
    }

    fn min_relay_fee_sat_per_kvb(&self) -> u64 {
        self.mempool.read().min_relay_fee_sat_per_kvb()
    }
}

struct ChainContextAdapter {
    block_tree: BlockTreeReader,
    network: Network,
    chainstate: Arc<Chainstate>,
    block_memory: Arc<BlockMemory>,
}

impl ChainContextSource for ChainContextAdapter {
    fn validate_candidate(&self, candidate: &Candidate) -> Result<(), MiningControlError> {
        let transactions = core::iter::once(&candidate.coinbase)
            .chain(candidate.transactions.iter().map(|tx| tx.tx.as_ref()));
        let count = candidate.transactions.len().saturating_add(1);
        let scratch = transactions.fold(
            count.saturating_mul(
                size_of::<bitcoin_rs_consensus::primitives::Tx>() + size_of::<Hash256>(),
            ),
            |bytes, transaction| bytes.saturating_add(transaction.retained_heap_bytes()),
        );
        let _materialization = self
            .block_memory
            .try_reserve(scratch)
            .map_err(mining_memory_refusal)?;
        let block = candidate
            .into_unsolved_block()
            .map_err(|error| MiningControlError::Failed(CompactString::from(error.to_string())))?;
        let payload = AccountedBlock::encode(&self.block_memory, block)?;
        self.chainstate
            .validate_mining_candidate(&payload.image)
            .map_err(|error| test_block_validity_error(&error))
    }

    fn resolve_mining_context(
        &self,
        tip: &TipSnapshot,
        candidate_time: u32,
    ) -> Result<MiningChainContext, ChainError> {
        MiningChainContext::resolve(
            &self.block_tree.read(),
            self.network,
            tip.tip_id,
            candidate_time,
        )
    }

    fn tip_bits(&self, tip: &TipSnapshot) -> Result<CompactTarget, ChainError> {
        self.block_tree
            .read()
            .node(tip.tip_id)
            .map(|node| node.header.bits)
    }

    fn signalling_rules(&self, tip: &TipSnapshot, height: u32) -> Vec<AvailableMiningRule> {
        signalling_deployments(&self.block_tree.read(), self.network, tip.tip_id, height)
            .into_iter()
            .map(|deployment| AvailableMiningRule {
                rule: MiningRule::new(deployment.name),
                bit: deployment.bit,
            })
            .collect()
    }
}

impl MempoolSequenceWake for MiningCoordinator {
    fn publish_generation_from(&self, sequence: u64) {
        self.service.publish_generation_from(sequence);
    }

    fn stage_tip(&self, tip: &TipSnapshot, block: &BlockImage) {
        self.service.stage_tip(tip, block);
    }

    fn publish_block_generation(&self, tip_hash: Hash256, removals: &MutationResult) {
        self.service.publish_block_generation(tip_hash, removals);
    }
}

fn get_block_template_inner(
    coordinator: &MiningCoordinator,
    request: BlockTemplateRequest,
    cancel: Option<&bitcoin_rs_consensus::latch::LatchReader>,
) -> Result<BlockTemplateResult, MiningControlError> {
    match request.mode {
        BlockTemplateMode::Proposal(block) => {
            if let Some(known) = coordinator.known_block_result(block.block_hash().into()) {
                return Ok(BlockTemplateResult::Proposal(known));
            }
            let _materialization = coordinator
                .block_memory
                .try_reserve(block.retained_heap_bytes())
                .map_err(mining_memory_refusal)?;
            let payload = AccountedBlock::encode(&coordinator.block_memory, block)?;
            Ok(BlockTemplateResult::Proposal(
                coordinator.propose(&payload.image)?,
            ))
        }
        BlockTemplateMode::Template => {
            coordinator.refuse_while_quarantined()?;
            let template = coordinator.service.get_block_template_cancel(
                request.long_poll_id.as_deref(),
                request.coinbase_budget,
                cancel,
            )?;
            coordinator.refuse_while_quarantined()?;
            Ok(BlockTemplateResult::Template(template))
        }
    }
}

impl MiningControl for MiningCoordinator {
    fn get_block_template(
        &self,
        request: BlockTemplateRequest,
    ) -> Result<BlockTemplateResult, MiningControlError> {
        get_block_template_inner(self, request, None)
    }

    fn get_block_template_cancel(
        &self,
        request: BlockTemplateRequest,
        cancel: &bitcoin_rs_consensus::latch::LatchReader,
    ) -> Result<BlockTemplateResult, MiningControlError> {
        get_block_template_inner(self, request, Some(cancel))
    }

    fn mining_info(&self) -> Result<MiningInfo, MiningControlError> {
        let tip = self.chainstate.applied_tip_snapshot();
        let network_hashes_per_second = {
            let tree = self.block_tree.read();
            tip.as_ref().map_or(0.0, |tip| {
                bitcoin_rs_wire::mining::estimate_network_hashps(
                    &tree,
                    tip.tip_id,
                    120,
                    self.chainstate.network(),
                )
            })
        };
        let warnings = Vec::new();
        self.service
            .mining_info(network_hashes_per_second, warnings, tip.as_deref())
    }

    fn network_hash_ps(&self, lookup: i64, height: i64) -> Result<f64, MiningControlError> {
        let tree = self.block_tree.read();
        let tip = self.chainstate.applied_tip_snapshot();
        bitcoin_rs_wire::mining::network_hash_ps(
            &tree,
            tip.as_deref(),
            lookup,
            height,
            self.chainstate.network(),
        )
    }

    #[expect(
        clippy::expect_used,
        reason = "tree.node cannot fail after successful tree.lookup under the same read guard"
    )]
    fn submit_block(
        &self,
        payload: BlockImage,
    ) -> Result<BlockValidationResult, MiningControlError> {
        let block_hash: Hash256 = payload.block_hash().into();
        match self.chainstate.committed_submission(block_hash) {
            Ok(false) => {}
            Ok(true) => return Ok(BlockValidationResult::Duplicate),
            Err(error) => return map_apply_error(error),
        }
        let payload = match self.account_image(payload) {
            Ok(accounted) => accounted,
            Err(refusal) => {
                match self.chainstate.committed_submission(block_hash) {
                    Ok(false) => {}
                    Ok(true) => return Ok(BlockValidationResult::Duplicate),
                    Err(error) => return map_apply_error(error),
                }
                return Err(refusal);
            }
        };
        let segwit_active = {
            let tree = self.block_tree.read();
            tree.lookup(payload.image.header().prev_blockhash.into())
                .map(|prev_id| {
                    tree.node(prev_id)
                        .expect("node exists for looked-up id under block_tree read guard")
                })
                .map(|prev| {
                    self.chainstate
                        .network()
                        .is_segwit_active(prev.height.saturating_add(1))
                })
        };
        if image_needs_witness_reserved_value(&payload.image, segwit_active == Some(true)) {
            let mut trial = payload.image.materialize();
            if self.fill_uncommitted_witness(&mut trial) {
                drop(payload);
                let filled = AccountedBlock::encode(&self.block_memory, trial)?;
                return self.submit(&filled, None);
            }
        }
        self.submit(&payload, None)
    }

    fn submit_pool_block(
        &self,
        payload: BlockImage,
    ) -> Result<BlockValidationResult, MiningControlError> {
        let _clear = self.hold_clear()?;
        self.submit_block(payload)
    }

    fn submit_header(&self, header: Header) -> Result<(), MiningControlError> {
        {
            let tree = self.block_tree.read();
            let hash = header.compute_hash().into();
            let is_genesis_root =
                tree.is_empty() && hash == self.chainstate.network().genesis_block_hash();
            if !is_genesis_root
                && tree.lookup(hash).is_none()
                && tree.lookup(header.prev_blockhash.into()).is_none()
            {
                return Err(header_reject_reason(ChainError::MissingParent {
                    prev_hash: header.prev_blockhash.into(),
                }));
            }
        }
        match self.chainstate.admit_headers(std::slice::from_ref(&header)) {
            Ok(_) => Ok(()),
            Err(bitcoin_rs_chain::HeaderAdmissionError::Rejected(error)) => {
                Err(header_reject_reason(error))
            }
            Err(bitcoin_rs_chain::HeaderAdmissionError::Refused(error)) => Err(
                MiningControlError::Unavailable(CompactString::from(error.to_string())),
            ),
        }
    }

    fn publish_generation(&self) {
        self.service.publish_generation();
    }

    fn publish_fee_delta_generation(&self, fee_delta_sequence: u64) {
        self.service
            .publish_fee_delta_generation(fee_delta_sequence);
    }

    fn generate(
        &self,
        request: GenerateRequest,
    ) -> Result<Vec<GeneratedBlock>, MiningControlError> {
        if request.count == 0 {
            return Ok(Vec::new());
        }
        if !request.submit && request.count != 1 {
            return Err(MiningControlError::InvalidRequest(CompactString::from(
                "submit=false requires nblocks=1",
            )));
        }
        let mut generated = Vec::new();
        'blocks: for _ in 0..request.count {
            let mut remaining = request.max_tries;
            for _ in 0..coordinator::CANDIDATE_GENERATION_RETRIES {
                if self.shutdown.is_triggered() {
                    return Err(MiningControlError::Unavailable(CompactString::from(
                        "node is shutting down",
                    )));
                }
                self.refuse_while_quarantined()?;
                let generation = self.service.live_generation_key();
                let assembled = match &request.selection {
                    GenerateSelection::Mempool => self
                        .service
                        .assemble_fresh_for_generation(generation, &request.payout),
                    selection => self.service.assemble_fresh(&request.payout, selection),
                };
                if !self.service.chain_is_current(generation) {
                    continue;
                }
                let candidate = match assembled {
                    Err(error) if error.is_template_generation_race() => continue,
                    result => result?,
                };
                let mut block = candidate.into_unsolved_block().map_err(|error| {
                    MiningControlError::Failed(CompactString::from(error.to_string()))
                })?;
                if matches!(request.selection, GenerateSelection::Ordered(_)) {
                    let payload = AccountedBlock::encode(&self.block_memory, block)?;
                    match self.chainstate.validate_block(&payload.image) {
                        Ok(()) => {}
                        Err(
                            ApplyError::PrevHashMismatch { .. } | ApplyError::ConcurrentChainChange,
                        ) => continue,
                        Err(error) => return Err(test_block_validity_error(&error)),
                    }
                    block = payload.image.into_block();
                }
                if !self.service.chain_is_current(generation) {
                    continue;
                }
                let solved = solve_block_with_budget(&mut block, &mut remaining);
                if !self.service.chain_is_current(generation) {
                    continue;
                }
                solved.map_err(|error| {
                    let error = match error {
                        bitcoin_rs_wire::mining::MiningError::Unsolved { .. } => {
                            bitcoin_rs_wire::mining::MiningError::Unsolved {
                                tries: request.max_tries - remaining,
                            }
                        }
                        other => other,
                    };
                    MiningControlError::Failed(CompactString::from(error.to_string()))
                })?;
                let hash = block.block_hash();
                let payload = AccountedBlock::encode(&self.block_memory, block)?;
                let hex = bitcoin_rs_consensus::primitives::hex::hex_encode(payload.image.bytes());
                if !self.service.chain_is_current(generation) {
                    continue;
                }
                let verdict = if request.submit {
                    let _clear = self.hold_clear()?;
                    #[cfg(feature = "test-seam")]
                    if self.chainstate.network() == Network::Regtest {
                        wait_at_generated_submit(&self.shutdown).map_err(|error| {
                            MiningControlError::Failed(CompactString::from(error.to_string()))
                        })?;
                    }
                    self.submit(&payload, Some(generation))
                } else {
                    let validation = self.propose(&payload.image);
                    if !self.service.chain_is_current(generation) {
                        continue;
                    }
                    self.refuse_while_quarantined()?;
                    validation
                };
                match verdict {
                    Ok(BlockValidationResult::Accepted) => {}
                    Ok(BlockValidationResult::Rejected(reason))
                        if reason.as_str() == bitcoin_rs_wire::mining::STALE_PARENT_REASON =>
                    {
                        continue;
                    }
                    Err(error) if error.is_template_generation_race() => continue,
                    Err(error) => return Err(error),
                    Ok(other) => {
                        let reason = if request.submit {
                            "was not accepted"
                        } else {
                            "failed validation"
                        };
                        return Err(MiningControlError::Failed(CompactString::from(format!(
                            "generated block {reason}: {other:?}"
                        ))));
                    }
                }
                generated.push(GeneratedBlock { hash, hex });
                continue 'blocks;
            }
            return Err(coordinator::generation_race());
        }
        Ok(generated)
    }
}

#[cfg(feature = "test-seam")]
fn wait_at_generated_submit(
    shutdown: &bitcoin_rs_consensus::latch::LatchReader,
) -> std::io::Result<()> {
    use std::time::{Duration, Instant};

    let args = std::env::args_os();
    let Some(data_dir) = args.skip_while(|arg| arg != "--data-dir").nth(1) else {
        return Ok(());
    };
    let gate = std::path::PathBuf::from(data_dir).join("test-hold-generated-submit");
    if !gate.try_exists()? {
        return Ok(());
    }
    std::fs::File::create_new(gate.join("held"))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    while gate.try_exists()? {
        if shutdown.is_triggered() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "node stopped while waiting to submit the generated block",
            ));
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "test did not release the generated block submission",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

fn map_apply_error(error: ApplyError) -> Result<BlockValidationResult, MiningControlError> {
    match error {
        ApplyError::Shutdown => Ok(BlockValidationResult::Inconclusive),
        ApplyError::ConcurrentChainChange => Err(MiningControlError::Unavailable(
            CompactString::from(error.to_string()),
        )),
        ApplyError::ChainChangeGenerationOverflow => Err(MiningControlError::Failed(
            CompactString::from(error.to_string()),
        )),
        other => bip22_reject_reason(&other).map(BlockValidationResult::Rejected),
    }
}

fn test_block_validity_error(error: &ApplyError) -> MiningControlError {
    if matches!(error, ApplyError::ConcurrentChainChange) {
        return coordinator::generation_race();
    }
    match bip22_reject_reason(error) {
        Ok(reason) => MiningControlError::Rejected(CompactString::from(format!(
            "TestBlockValidity failed: {reason}"
        ))),
        Err(error) => error,
    }
}

fn bip22_reject_reason(error: &ApplyError) -> Result<CompactString, MiningControlError> {
    let reason = match error {
        ApplyError::ProofOfWork { .. } => CompactString::from("high-hash"),
        ApplyError::PrevHashMismatch { .. } => {
            CompactString::from(bitcoin_rs_wire::mining::STALE_PARENT_REASON)
        }
        ApplyError::BlockOutputsExceedInputs | ApplyError::BlockValueOverflow => {
            CompactString::from("bad-cb-amount")
        }
        ApplyError::UndoPrevoutMissing { .. } => {
            CompactString::from("bad-txns-inputs-missingorspent")
        }
        ApplyError::Consensus(_)
            if bitcoin_rs_chain::classify_apply_error(error)
                == bitcoin_rs_chain::WindowApplyDisposition::Operational =>
        {
            return Err(MiningControlError::Failed(CompactString::from(
                error.to_string(),
            )));
        }
        ApplyError::Consensus(consensus) => {
            bitcoin_rs_wire::mining::consensus_reject_reason(consensus)
        }
        ApplyError::Chain(
            chain @ (ChainError::MissingParent { .. }
            | ChainError::InvalidParent { .. }
            | ChainError::KnownInvalidHeader { .. }
            | ChainError::NonContinuousHeader { .. }
            | ChainError::ZeroTarget { .. }
            | ChainError::TargetExceedsLimit { .. }
            | ChainError::TargetBitsOverflow { .. }
            | ChainError::InvalidPow { .. }
            | ChainError::NbitsMismatch { .. }
            | ChainError::TimestampTooEarly { .. }
            | ChainError::TimestampTooFarAhead { .. }
            | ChainError::BadVersion { .. }
            | ChainError::TimewarpAttack { .. }),
        ) => bitcoin_rs_wire::mining::chain_reject_reason(chain),
        ApplyError::Shutdown
        | ApplyError::ConcurrentChainChange
        | ApplyError::StagedBudgetExhausted => {
            return Err(MiningControlError::Unavailable(CompactString::from(
                error.to_string(),
            )));
        }
        ApplyError::HeightOverflow(_)
        | ApplyError::VoutOverflow { .. }
        | ApplyError::TxidCountMismatch { .. }
        | ApplyError::ChainChangeGenerationOverflow
        | ApplyError::Chain(
            ChainError::NodeIdOverflow { .. }
            | ChainError::UnknownNode { .. }
            | ChainError::DuplicateHeader { .. }
            | ChainError::ChainworkOverflow { .. }
            | ChainError::HeightOverflow { .. }
            | ChainError::NoCommonAncestor { .. },
        )
        | ApplyError::UtxoCommit(_)
        | ApplyError::BlockBodyPersistence(_)
        | ApplyError::UndoPersistence(_)
        | ApplyError::UndoLoad(_)
        | ApplyError::DisconnectNotTip { .. }
        | ApplyError::DisconnectBodyMismatch { .. }
        | ApplyError::DurableHeadCommit(_)
        | ApplyError::DurableHeadLineage { .. }
        | ApplyError::DisconnectOffDurableHead { .. }
        | ApplyError::DurableHeadGapUnrecoverable { .. }
        | ApplyError::WindowWorkspaceIncomplete { .. }
        | ApplyError::EpochPrefixMismatch
        | ApplyError::RecoveryPublication(_)
        | ApplyError::RecoveryCoinStats(_)
        | ApplyError::CoinStoreRead(_)
        | ApplyError::CoinStatsRewind(_) => {
            return Err(MiningControlError::Failed(CompactString::from(
                error.to_string(),
            )));
        }
    };
    Ok(reason)
}

#[cfg(test)]
mod tests {
    use super::{map_apply_error, test_block_validity_error};
    use bitcoin_rs_chain::ApplyError;
    use bitcoin_rs_chain::chain::ChainError;
    use bitcoin_rs_chain::chain::NodeId;
    use bitcoin_rs_consensus::ConsensusError;
    use bitcoin_rs_consensus::header_rules::ChainWork;
    use bitcoin_rs_consensus::primitives::Hash256;
    use bitcoin_rs_consensus::primitives::Txid;
    use bitcoin_rs_wire::mining::BlockValidationResult;
    use bitcoin_rs_wire::mining::MiningControlError;
    use compact_str::CompactString;

    fn mining_state_at_genesis() -> Result<
        (
            tempfile::TempDir,
            crate::state::NodeState,
            super::MiningCoordinator,
        ),
        crate::test_support::TestError,
    > {
        use bitcoin_rs_consensus::primitives::{BlockImage, Network};
        let directory = tempfile::tempdir()?;
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = directory.path().join("node");
        config.p2p.listen.clear();
        let state = crate::state::NodeState::open(config, None)?;
        state.apply_block(&BlockImage::from_local(Network::Regtest.genesis_block()))?;
        let mining = super::MiningCoordinator::new(
            state.mempool_reader(),
            state.chainstate(),
            state.block_memory(),
            state.stable_read(),
            state.chain_followers(),
            vec![0x51],
            bitcoin_rs_wire::mining::CoinbaseReserve::default(),
        );
        Ok((directory, state, mining))
    }

    // API-39, POOL-10
    #[test]
    fn consensus_quarantine_refuses_local_production_but_applies_an_operator_block()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin::hex::FromHex as _;
        use bitcoin_rs_consensus::primitives::BlockImage;
        use bitcoin_rs_wire::mining::{
            BlockTemplateMode, BlockTemplateRequest, BlockTemplateResult, GenerateRequest,
            GenerateSelection, MiningControl,
        };

        let (_directory, state, mining) = mining_state_at_genesis()?;
        let template_request = || BlockTemplateRequest {
            mode: BlockTemplateMode::Template,
            capabilities: Vec::new(),
            rules: Vec::new(),
            long_poll_id: None,
            coinbase_budget: None,
        };
        let generate_request = |submit| GenerateRequest {
            payout: vec![0x51],
            count: 1,
            max_tries: GenerateRequest::DEFAULT_MAX_TRIES,
            selection: GenerateSelection::Mempool,
            submit,
        };
        assert!(matches!(
            mining.get_block_template(template_request())?,
            BlockTemplateResult::Template(_)
        ));
        let prepared = mining.generate(generate_request(false))?;
        let raw = Vec::<u8>::from_hex(&prepared[0].hex)
            .map_err(|_| crate::test_support::TestError::ExpectationFailed("generated hex"))?;
        let image = || {
            BlockImage::from_raw(raw.clone().into())
                .map_err(|_| crate::test_support::TestError::ExpectationFailed("generated block"))
        };

        state
            .chainstate()
            .set_consensus_quarantine(
                bitcoin_rs_storage::recovery_evidence::ConsensusQuarantineEvidence {
                    source: "operator".to_owned(),
                    reason: "suspected split".to_owned(),
                    block_hash: None,
                    block_height: None,
                    detail: String::new(),
                },
            )
            .map_err(|_| crate::test_support::TestError::ExpectationFailed("quarantine set"))?;
        let genesis_tip = state
            .chainstate()
            .applied_tip_snapshot()
            .map(|tip| tip.hash);

        assert_eq!(
            mining.get_block_template(template_request()).err(),
            Some(MiningControlError::Quarantined)
        );
        assert_eq!(
            mining.generate(generate_request(true)).err(),
            Some(MiningControlError::Quarantined)
        );
        assert_eq!(
            mining.submit_pool_block(image()?).err(),
            Some(MiningControlError::Quarantined),
            "a block prepared before the quarantine is not accepted for local production after it"
        );
        assert_eq!(
            state
                .chainstate()
                .applied_tip_snapshot()
                .map(|tip| tip.hash),
            genesis_tip
        );

        assert_eq!(
            mining.submit_block(image()?)?,
            BlockValidationResult::Accepted
        );
        assert_eq!(
            state
                .chainstate()
                .applied_tip_snapshot()
                .map(|tip| tip.hash),
            Some(Hash256::from(prepared[0].hash))
        );
        Ok(())
    }

    fn set_while_a_commit_is_parked<Commit: Send>(
        state: &crate::state::NodeState,
        commit: impl FnOnce() -> Commit + Send,
    ) -> Result<
        crate::test_support::SetWhileParked<
            Commit,
            Result<Option<Hash256>, crate::test_support::TestError>,
        >,
        crate::test_support::TestError,
    > {
        let (point, handle) = crate::test_support::park_point();
        state
            .chainstate()
            .set_pow_valid_block(std::sync::Arc::new(move |_, _, _| point.park()))
            .map_err(|_| crate::test_support::TestError::ExpectationFailed("one raw owner hook"))?;
        let chain = state.chainstate();
        let quarantine = chain.consensus_quarantine_reader();
        handle.set_while_parked(
            || quarantine.is_quarantined(),
            commit,
            || {
                chain
                    .set_consensus_quarantine(
                        bitcoin_rs_storage::recovery_evidence::ConsensusQuarantineEvidence {
                            source: "operator".to_owned(),
                            reason: "suspected split".to_owned(),
                            block_hash: None,
                            block_height: None,
                            detail: String::new(),
                        },
                    )
                    .map_err(|_| {
                        crate::test_support::TestError::ExpectationFailed("quarantine set")
                    })?;
                Ok(chain.applied_tip_snapshot().map(|tip| tip.hash))
            },
        )
    }

    // API-39, POOL-10
    #[test]
    fn a_set_waits_for_a_pool_block_submission_in_progress()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin::hex::FromHex as _;
        use bitcoin_rs_consensus::primitives::BlockImage;
        use bitcoin_rs_wire::mining::{GenerateRequest, GenerateSelection, MiningControl};

        let (_directory, state, mining) = mining_state_at_genesis()?;
        let prepared = mining.generate(GenerateRequest {
            payout: vec![0x51],
            count: 1,
            max_tries: GenerateRequest::DEFAULT_MAX_TRIES,
            selection: GenerateSelection::Mempool,
            submit: false,
        })?;
        let raw = Vec::<u8>::from_hex(&prepared[0].hex)
            .map_err(|_| crate::test_support::TestError::ExpectationFailed("generated hex"))?;
        let image = BlockImage::from_raw(raw.into())
            .map_err(|_| crate::test_support::TestError::ExpectationFailed("generated block"))?;

        let staged = set_while_a_commit_is_parked(&state, || mining.submit_pool_block(image))?;

        assert!(
            !staged.returned_while_parked,
            "a set answered while a pool block was still being applied"
        );
        assert_eq!(staged.guarded?, BlockValidationResult::Accepted);
        assert_eq!(
            staged.set?,
            Some(Hash256::from(prepared[0].hash)),
            "the set answered before the pool block committed"
        );
        Ok(())
    }

    // API-39
    #[test]
    fn a_set_waits_for_a_generated_block_submission_in_progress()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin_rs_wire::mining::{GenerateRequest, GenerateSelection, MiningControl};

        let (_directory, state, mining) = mining_state_at_genesis()?;

        let staged = set_while_a_commit_is_parked(&state, || {
            mining.generate(GenerateRequest {
                payout: vec![0x51],
                count: 1,
                max_tries: GenerateRequest::DEFAULT_MAX_TRIES,
                selection: GenerateSelection::Mempool,
                submit: true,
            })
        })?;

        assert!(
            !staged.returned_while_parked,
            "a set answered while a generated block was still being applied"
        );
        let generated = staged.guarded?;
        assert_eq!(generated.len(), 1);
        assert_eq!(
            staged.set?,
            Some(Hash256::from(generated[0].hash)),
            "the set answered before the generated block committed"
        );
        Ok(())
    }

    // API-30, BUD-01, BUD-02, BUD-06
    #[test]
    fn local_generated_backing_stays_charged_until_last_reader()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin_rs_storage::budget::BudgetOwner;
        use bitcoin_rs_wire::mining::{GenerateRequest, GenerateSelection, MiningControl};
        use std::sync::Arc;

        let (_directory, state, mining) = mining_state_at_genesis()?;
        let budget = state.budget();
        let before = budget.charged_bytes(BudgetOwner::StagedImages);
        let captured = Arc::new(parking_lot::Mutex::new(None));
        let hook_capture = Arc::clone(&captured);
        state
            .chainstate()
            .set_pow_valid_block(Arc::new(move |image, _, _| {
                assert!(hook_capture.lock().replace(image.bytes().clone()).is_none());
            }))
            .map_err(|_| crate::test_support::TestError::ExpectationFailed("one raw owner hook"))?;
        let generated = mining.generate(GenerateRequest {
            payout: vec![0x51],
            count: 1,
            max_tries: GenerateRequest::DEFAULT_MAX_TRIES,
            selection: GenerateSelection::Mempool,
            submit: true,
        })?;
        assert_eq!(generated.len(), 1);
        let raw = captured
            .lock()
            .take()
            .ok_or(crate::test_support::TestError::Missing(
                "generated raw backing",
            ))?;
        let retained = u64::try_from(generated[0].hex.len() / 2)?;
        assert_eq!(u64::try_from(raw.len())?, retained);
        assert_eq!(
            budget.charged_bytes(BudgetOwner::StagedImages),
            before + retained
        );
        let reader = raw.clone();
        let header = reader.slice(..80);
        drop(raw);
        drop(reader);
        assert_eq!(
            budget.charged_bytes(BudgetOwner::StagedImages),
            before + retained
        );
        drop(header);
        assert_eq!(budget.charged_bytes(BudgetOwner::StagedImages), before);
        assert_eq!(
            state
                .chainstate()
                .applied_tip_snapshot()
                .map(|tip| tip.hash),
            Some(generated[0].hash.into())
        );
        Ok(())
    }

    // API-15, BUD-01, BUD-02, BUD-06
    #[test]
    fn local_submissions_account_backing_and_witness_rebuilds()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin_rs_consensus::primitives::{BlockImage, consensus_bytes};
        use bitcoin_rs_p2p::inbound::block_memory::BlockMemoryCredit;
        use bitcoin_rs_storage::budget::BudgetOwner;
        use bitcoin_rs_wire::mining::{GenerateRequest, MiningControl, solve_block};
        use std::sync::Arc;

        struct ChargedSource {
            bytes: Vec<u8>,
            _credit: BlockMemoryCredit,
        }

        impl AsRef<[u8]> for ChargedSource {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }

        for source in ["unique", "shared", "charged", "witness"] {
            let (_directory, state, mining) = mining_state_at_genesis()?;
            let budget = state.budget();
            let before = budget.charged_bytes(BudgetOwner::StagedImages);
            let generation = mining.service.live_generation_key();
            let mut block = mining
                .service
                .assemble_fresh_for_generation(generation, &[0x51])?
                .into_unsolved_block()?;
            solve_block(&mut block, GenerateRequest::DEFAULT_MAX_TRIES)?;
            let encoded = consensus_bytes(&block);
            let submitted = if source == "witness" {
                let mut uncommitted = block.clone();
                assert!(!uncommitted.txs[0].inputs[0].witness.is_empty());
                uncommitted.txs[0].inputs[0].witness = Default::default();
                consensus_bytes(&uncommitted)
            } else {
                encoded.clone()
            };
            let mut raw = Vec::with_capacity(submitted.len() + 97);
            raw.extend_from_slice(&submitted);
            let source_capacity = raw.capacity();
            let source_pointer = raw.as_ptr();
            let bytes = if source == "charged" {
                let credit = state.block_memory().try_reserve(source_capacity)?;
                bytes::Bytes::from_owner(ChargedSource {
                    bytes: raw,
                    _credit: credit,
                })
            } else {
                bytes::Bytes::from(raw)
            };
            let payload = BlockImage::from_raw(bytes)?;
            let original_reader =
                matches!(source, "shared" | "charged").then(|| payload.bytes().clone());
            let original_charge = if source == "charged" {
                source_capacity
            } else {
                0
            };
            let metadata_bytes = payload.retained_heap_bytes();
            let accounted = mining.account_image(payload.clone())?;
            let accounted_reader = accounted.image.bytes().clone();
            assert_eq!(
                budget.charged_bytes(BudgetOwner::StagedImages),
                before + u64::try_from(original_charge + submitted.len() + metadata_bytes)?
            );
            drop(accounted);
            assert_eq!(
                budget.charged_bytes(BudgetOwner::StagedImages),
                before + u64::try_from(original_charge + submitted.len())?
            );
            drop(accounted_reader);
            assert_eq!(
                budget.charged_bytes(BudgetOwner::StagedImages),
                before + u64::try_from(original_charge)?
            );
            let captured = Arc::new(parking_lot::Mutex::new(None));
            let hook_capture = Arc::clone(&captured);
            state
                .chainstate()
                .set_pow_valid_block(Arc::new(move |image, _, _| {
                    assert!(hook_capture.lock().replace(image.bytes().clone()).is_none());
                }))
                .map_err(|_| {
                    crate::test_support::TestError::ExpectationFailed("one raw owner hook")
                })?;
            assert_eq!(
                mining.submit_block(payload)?,
                BlockValidationResult::Accepted
            );
            let retained =
                captured
                    .lock()
                    .take()
                    .ok_or(crate::test_support::TestError::Missing(
                        "submitted raw backing",
                    ))?;
            assert_eq!(retained.as_ref(), encoded.as_slice());
            let new_charge = if source == "unique" {
                assert_eq!(retained.as_ptr(), source_pointer);
                source_capacity
            } else {
                assert_ne!(retained.as_ptr(), source_pointer);
                encoded.len()
            };
            let old_charge = if source == "charged" {
                source_capacity
            } else {
                0
            };
            assert_eq!(
                budget.charged_bytes(BudgetOwner::StagedImages),
                before + u64::try_from(new_charge + old_charge)?
            );
            assert_eq!(
                state
                    .chainstate()
                    .applied_tip_snapshot()
                    .map(|tip| tip.hash),
                Some(block.block_hash().into())
            );
            drop(retained);
            assert_eq!(
                budget.charged_bytes(BudgetOwner::StagedImages),
                before + u64::try_from(old_charge)?
            );
            drop(original_reader);
            assert_eq!(budget.charged_bytes(BudgetOwner::StagedImages), before);
        }
        Ok(())
    }

    #[test]
    fn proposal_reports_committed_duplicate_without_image_headroom()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin_rs_consensus::primitives::Network;
        use bitcoin_rs_storage::budget::BudgetOwner;
        use bitcoin_rs_wire::mining::{
            BlockTemplateMode, BlockTemplateRequest, BlockTemplateResult, GenerateRequest,
            MiningControl, solve_block,
        };

        let (_directory, state, mining) = mining_state_at_genesis()?;
        let mut candidate = mining
            .service
            .assemble_fresh_for_generation(mining.service.live_generation_key(), &[0x51])?
            .into_unsolved_block()?;
        solve_block(&mut candidate, GenerateRequest::DEFAULT_MAX_TRIES)?;
        let propose = |block| {
            mining.get_block_template(BlockTemplateRequest {
                mode: BlockTemplateMode::Proposal(block),
                capabilities: Vec::new(),
                rules: Vec::new(),
                long_poll_id: None,
                coinbase_budget: None,
            })
        };
        assert!(matches!(
            propose(candidate.clone())?,
            BlockTemplateResult::Proposal(BlockValidationResult::Accepted)
        ));

        let memory = state.block_memory();
        let budget = state.budget();
        let baseline = budget.charged_bytes(BudgetOwner::StagedImages);
        let pressure =
            memory.try_reserve(memory.ledger().capacity() - usize::try_from(baseline)?)?;
        assert!(matches!(
            propose(candidate),
            Err(MiningControlError::Unavailable(_))
        ));
        assert!(matches!(
            propose(Network::Regtest.genesis_block())?,
            BlockTemplateResult::Proposal(BlockValidationResult::Duplicate)
        ));
        drop(pressure);
        assert_eq!(budget.charged_bytes(BudgetOwner::StagedImages), baseline);
        Ok(())
    }

    // API-15, API-18, BUD-02, BUD-03, BUD-07, SYNC-03, SYNC-05
    #[test]
    fn local_submission_budget_refusal_preserves_state_and_duplicate_results()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin_rs_consensus::primitives::BlockImage;
        use bitcoin_rs_storage::budget::BudgetOwner;
        use bitcoin_rs_wire::mining::{GenerateRequest, MiningControl, solve_block};

        let (_directory, state, mining) = mining_state_at_genesis()?;
        let generation = mining.service.live_generation_key();
        let mut block = mining
            .service
            .assemble_fresh_for_generation(generation, &[0x51])?
            .into_unsolved_block()?;
        solve_block(&mut block, GenerateRequest::DEFAULT_MAX_TRIES)?;
        let payload = BlockImage::from_local(block);
        let expected_hash = Hash256::from(payload.block_hash());
        let chain = state.chainstate();
        let durable = state.durable_head();
        let gateway = state.mempool_gateway();
        let before_head = durable
            .load()?
            .map(|head| (head.tip, head.height, head.commit_id));
        let before_tip = chain
            .applied_tip_snapshot()
            .map(|tip| (tip.hash, tip.height));
        let before_pool = gateway.read().settled_generation();
        let before_gate = gateway.stable_generation();
        let before_lookup = chain.block_tree_reader().read().lookup(expected_hash);
        let budget = state.budget();
        let baseline = budget.charged_bytes(BudgetOwner::StagedImages);
        let memory = state.block_memory();
        for available in [0, payload.retained_heap_bytes()] {
            let pressure_bytes =
                memory.ledger().capacity() - usize::try_from(baseline)? - available;
            let pressure = memory.try_reserve(pressure_bytes)?;
            assert!(matches!(
                mining.submit_block(payload.clone()),
                Err(MiningControlError::Unavailable(_))
            ));
            assert_eq!(
                durable
                    .load()?
                    .map(|head| (head.tip, head.height, head.commit_id)),
                before_head
            );
            assert_eq!(
                chain
                    .applied_tip_snapshot()
                    .map(|tip| (tip.hash, tip.height)),
                before_tip
            );
            assert_eq!(gateway.read().settled_generation(), before_pool);
            assert_eq!(gateway.stable_generation(), before_gate);
            assert_eq!(
                chain.block_tree_reader().read().lookup(expected_hash),
                before_lookup
            );
            assert!(!chain.is_closed_for_recovery());
            assert_eq!(
                budget.charged_bytes(BudgetOwner::StagedImages),
                baseline + u64::try_from(pressure_bytes)?
            );
            drop(pressure);
            assert_eq!(budget.charged_bytes(BudgetOwner::StagedImages), baseline);
        }
        assert_eq!(
            mining.submit_block(payload.clone())?,
            BlockValidationResult::Accepted
        );
        assert_eq!(
            chain.applied_tip_snapshot().map(|tip| tip.hash),
            Some(expected_hash)
        );
        assert_eq!(budget.charged_bytes(BudgetOwner::StagedImages), baseline);
        let pressure =
            memory.try_reserve(memory.ledger().capacity() - usize::try_from(baseline)?)?;
        let committed = durable
            .load()?
            .map(|head| (head.tip, head.height, head.commit_id));
        let settled = gateway.read().settled_generation();
        let gate = gateway.stable_generation();
        assert_eq!(
            mining.submit_block(payload)?,
            BlockValidationResult::Duplicate
        );
        assert_eq!(
            durable
                .load()?
                .map(|head| (head.tip, head.height, head.commit_id)),
            committed
        );
        assert_eq!(gateway.read().settled_generation(), settled);
        assert_eq!(gateway.stable_generation(), gate);
        drop(pressure);
        assert_eq!(budget.charged_bytes(BudgetOwner::StagedImages), baseline);
        Ok(())
    }

    // API-18, API-30, SYNC-05
    #[test]
    fn generated_duplicate_succeeds_only_on_the_applied_chain()
    -> Result<(), crate::test_support::TestError> {
        use crate::test_support::TestError;
        use bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at_time;
        use bitcoin_rs_consensus::primitives::BlockImage;
        use bitcoin_rs_wire::mining::{GenerateRequest, MiningControl, solve_block};

        let (_directory, state, mining) = mining_state_at_genesis()?;
        let chain = state.chainstate();
        let genesis = chain
            .applied_tip_snapshot()
            .ok_or(TestError::Missing("applied genesis"))?;
        let generation = mining.service.live_generation_key();
        let mut block = mining
            .service
            .assemble_fresh_for_generation(generation, &[0x51])?
            .into_unsolved_block()?;
        solve_block(&mut block, GenerateRequest::DEFAULT_MAX_TRIES)?;
        let child = mined_regtest_child_at_time(block.block_hash(), block.header.time + 1, 2)?;
        let payload = super::AccountedBlock::encode(&mining.block_memory, block)?;
        let descendant = BlockImage::from_local(child);
        let gateway = state.mempool_gateway();
        let durable = state.durable_head();
        for winner in [&payload.image, &descendant] {
            state.apply_block(winner)?;
            let head = durable
                .load()?
                .ok_or(TestError::Missing("committed head"))?;
            assert_eq!(head.tip, Hash256::from(winner.block_hash()));
            let published = chain.chain_snapshot();
            let gate = gateway
                .stable_generation()
                .ok_or(TestError::Missing("open admission"))?;
            assert_eq!(
                mining.submit(&payload, Some(generation))?,
                BlockValidationResult::Accepted
            );
            assert_eq!(
                mining.submit(&payload, None)?,
                BlockValidationResult::Duplicate
            );
            assert_eq!(durable.load()?, Some(head));
            assert_eq!(chain.chain_snapshot(), published);
            assert_eq!(gateway.stable_generation(), Some(gate));
        }

        crate::reorg::switch_to_branch(
            &chain,
            &state.chain_followers(),
            genesis.tip_id,
            |_| None,
            |_| {},
        )?;
        let restored = durable.load()?.ok_or(TestError::Missing("restored head"))?;
        assert_eq!(restored.tip, genesis.hash);
        assert!(matches!(
            mining.submit(&payload, Some(generation)),
            Err(error) if error.is_template_generation_race()
        ));
        assert_eq!(
            mining.submit(&payload, Some(mining.service.live_generation_key()))?,
            BlockValidationResult::Duplicate
        );
        assert_eq!(
            mining.submit_block(payload.image)?,
            BlockValidationResult::Duplicate
        );
        assert_eq!(durable.load()?, Some(restored));
        Ok(())
    }

    // API-30, MPS-03, SYNC-05
    #[test]
    fn fresh_submission_rechecks_generation_under_transition_and_reopens_admission()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin_rs_consensus::primitives::{BlockImage, Network};
        use bitcoin_rs_wire::mining::{
            CoinbaseReserve, GenerateRequest, GenerateSelection, MiningControl, solve_block,
        };

        let directory = tempfile::tempdir()?;
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = directory.path().join("node");
        config.p2p.listen.clear();
        let state = crate::state::NodeState::open(config, None)?;
        state.apply_block(&BlockImage::from_local(Network::Regtest.genesis_block()))?;
        let mining = super::MiningCoordinator::new(
            state.mempool_reader(),
            state.chainstate(),
            state.block_memory(),
            state.stable_read(),
            state.chain_followers(),
            vec![0x51],
            CoinbaseReserve::default(),
        );
        let generation = mining.service.live_generation_key();
        let mut stale = mining
            .service
            .assemble_fresh_for_generation(generation, &[0x51])?
            .into_unsolved_block()?;
        solve_block(&mut stale, GenerateRequest::DEFAULT_MAX_TRIES)?;
        let stale = super::AccountedBlock::encode(&mining.block_memory, stale)?;
        let request = || GenerateRequest {
            payout: vec![0x52],
            count: 1,
            max_tries: GenerateRequest::DEFAULT_MAX_TRIES,
            selection: GenerateSelection::Mempool,
            submit: true,
        };
        mining.generate(request())?;
        let committed = state.chainstate().applied_tip_snapshot();
        let before_gate = state
            .mempool_gateway()
            .stable_generation()
            .ok_or(crate::test_support::TestError::Missing("open admission"))?;
        assert!(matches!(
            mining.submit(&stale, Some(generation)),
            Err(error) if error.is_template_generation_race()
        ));
        assert_eq!(
            state
                .chainstate()
                .applied_tip_snapshot()
                .map(|tip| tip.hash),
            committed.map(|tip| tip.hash)
        );
        assert_eq!(
            state.mempool_gateway().stable_generation(),
            Some(before_gate + 2)
        );
        assert_eq!(mining.generate(request())?.len(), 1);
        assert_eq!(
            state
                .chainstate()
                .applied_tip_snapshot()
                .map(|tip| tip.height),
            Some(2)
        );
        Ok(())
    }

    // API-11, API-30, SYNC-05
    #[test]
    fn fresh_submission_commits_across_fee_changes_while_waiting_for_admission()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin_rs_consensus::primitives::{BlockImage, Network};
        use bitcoin_rs_wire::mining::{CoinbaseReserve, GenerateRequest, solve_block};
        use std::{sync::mpsc, time::Duration};

        let directory = tempfile::tempdir()?;
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = directory.path().join("node");
        config.p2p.listen.clear();
        let state = crate::state::NodeState::open(config, None)?;
        state.apply_block(&BlockImage::from_local(Network::Regtest.genesis_block()))?;
        let mining = super::MiningCoordinator::new(
            state.mempool_reader(),
            state.chainstate(),
            state.block_memory(),
            state.stable_read(),
            state.chain_followers(),
            vec![0x51],
            CoinbaseReserve::default(),
        );
        let generation = mining.service.live_generation_key();
        let mut candidate = mining
            .service
            .assemble_fresh_for_generation(generation, &[0x51])?
            .into_unsolved_block()?;
        solve_block(&mut candidate, GenerateRequest::DEFAULT_MAX_TRIES)?;
        let payload = super::AccountedBlock::encode(&mining.block_memory, candidate)?;
        let gateway = state.mempool_gateway();
        let before_gate = gateway
            .stable_generation()
            .ok_or(crate::test_support::TestError::Missing("open admission"))?;
        let expected = Hash256::from(payload.image.block_hash());
        let result = std::thread::scope(|scope| {
            let mut pool = gateway.pool().write();
            let (entered_tx, entered_rx) = mpsc::channel();
            let (locked_tx, locked_rx) = mpsc::channel();
            let (resume_tx, resume_rx) = mpsc::channel();
            gateway.install_begin_chain_change_probes(
                entered_tx,
                locked_tx,
                resume_rx,
                Box::new(|| true),
            );
            let submitted = scope.spawn(|| mining.submit(&payload, Some(generation)));
            entered_rx.recv_timeout(Duration::from_secs(10))?;
            assert_eq!(gateway.stable_generation(), Some(before_gate));
            pool.prioritise(Txid::from(Hash256::from_le_bytes(&[92; 32])), 900)?;
            drop(pool);
            assert!(locked_rx.recv_timeout(Duration::from_secs(10))?);
            resume_tx.send(()).map_err(|_| {
                crate::test_support::TestError::ChannelSend("resume chain admission")
            })?;
            submitted.join().map_err(|_| {
                crate::test_support::TestError::ExpectationFailed("submission thread panicked")
            })
        })?;
        assert_eq!(result?, BlockValidationResult::Accepted);
        assert_eq!(
            state
                .chainstate()
                .applied_tip_snapshot()
                .map(|tip| tip.hash),
            Some(expected)
        );
        assert_eq!(gateway.stable_generation(), Some(before_gate + 2));
        let fresh = mining.service.live_generation_key();
        assert_ne!(fresh, generation);
        assert!(
            mining
                .service
                .assemble_fresh_for_generation(fresh, &[0x51])
                .is_ok()
        );
        Ok(())
    }

    // API-11, API-30, SYNC-05
    #[test]
    fn submission_rechecks_fee_generation_after_admission()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin_rs_chain::ConnectOutcome;
        use bitcoin_rs_chain::mutation::{ConnectFailure, ConnectObserver};
        use bitcoin_rs_consensus::primitives::BlockImage;
        use bitcoin_rs_mempool::{ChainChangeGuard, MempoolError};
        use bitcoin_rs_wire::mining::{GenerateRequest, solve_block};

        struct FeeBeforeAdmission<'a> {
            followers: &'a crate::chain_effects::ChainFollowers,
            gateway: &'a bitcoin_rs_mempool::MempoolGateway,
            prioritised: Txid,
        }

        impl ConnectObserver for FeeBeforeAdmission<'_> {
            type Change = Option<ChainChangeGuard>;
            type Error = MempoolError;

            fn begin(&self) -> Result<Self::Change, ApplyError> {
                let prioritised = self.gateway.prioritise(self.prioritised, 900);
                assert!(
                    prioritised.is_ok(),
                    "fee delta before admission: {prioritised:?}"
                );
                self.followers.begin_mempool_change()
            }

            fn connected(
                &self,
                block: &BlockImage,
                outcome: &ConnectOutcome,
            ) -> Result<(), Self::Error> {
                self.followers.on_connect(block, outcome)
            }

            fn finish(&self, change: Self::Change) -> Result<(), ApplyError> {
                crate::chain_effects::ChainFollowers::finish_mempool_change(change)
            }
        }

        let (_directory, state, mining) = mining_state_at_genesis()?;
        let generation = mining.service.live_generation_key();
        let mut candidate = mining
            .service
            .assemble_fresh_for_generation(generation, &[0x51])?
            .into_unsolved_block()?;
        solve_block(&mut candidate, GenerateRequest::DEFAULT_MAX_TRIES)?;
        let payload = super::AccountedBlock::encode(&mining.block_memory, candidate)?;
        let gateway = state.mempool_gateway();
        let before_gate = gateway
            .stable_generation()
            .ok_or(crate::test_support::TestError::Missing("open admission"))?;
        let before_tip = state
            .chainstate()
            .applied_tip_snapshot()
            .map(|tip| tip.hash);
        let prioritised = Txid::from(Hash256::from_le_bytes(&[92; 32]));
        let observer = FeeBeforeAdmission {
            followers: &mining.followers,
            gateway: &gateway,
            prioritised,
        };
        let result = state.chainstate().submit_block(
            &payload.image,
            &observer,
            Some(|| mining.service.live_generation_key() == generation),
        );
        assert!(matches!(result, Err(error) if error.applied == 0
            && matches!(*error.source, ConnectFailure::Superseded)));
        assert_eq!(
            state
                .chainstate()
                .applied_tip_snapshot()
                .map(|tip| tip.hash),
            before_tip
        );
        assert_eq!(gateway.stable_generation(), Some(before_gate + 2));
        assert!(matches!(gateway.prioritised_transactions().as_slice(),
            [entry] if entry.txid == prioritised && entry.fee_delta == 900));
        assert_ne!(mining.service.live_generation_key(), generation);
        Ok(())
    }

    // API-30, MPS-03, SYNC-05
    #[test]
    fn fresh_submission_commits_after_fee_changes_past_generation_check()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin_rs_consensus::primitives::{BlockImage, Network};
        use bitcoin_rs_wire::mining::{CoinbaseReserve, GenerateRequest, solve_block};
        use std::{
            sync::{Arc, mpsc},
            time::Duration,
        };

        let directory = tempfile::tempdir()?;
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = directory.path().join("node");
        config.p2p.listen.clear();
        let state = crate::state::NodeState::open(config, None)?;
        state.apply_block(&BlockImage::from_local(Network::Regtest.genesis_block()))?;
        let chain = state.chainstate();
        let gateway = state.mempool_gateway();
        let durable = state.durable_head();
        let mining = super::MiningCoordinator::new(
            state.mempool_reader(),
            Arc::clone(&chain),
            state.block_memory(),
            state.stable_read(),
            state.chain_followers(),
            vec![0x51],
            CoinbaseReserve::default(),
        );
        let generation = mining.service.live_generation_key();
        let mut candidate = mining
            .service
            .assemble_fresh_for_generation(generation, &[0x51])?
            .into_unsolved_block()?;
        solve_block(&mut candidate, GenerateRequest::DEFAULT_MAX_TRIES)?;
        let payload = super::AccountedBlock::encode(&mining.block_memory, candidate)?;
        let expected_hash = Hash256::from(payload.image.block_hash());
        let before_head = durable
            .load()?
            .ok_or(crate::test_support::TestError::Missing("committed genesis"))?;
        let before_hash = before_head.tip;
        let before_pool = gateway.read().settled_generation();
        let before_gate = gateway
            .stable_generation()
            .ok_or(crate::test_support::TestError::Missing("open admission"))?;
        let prioritised = Txid::from(Hash256::from_le_bytes(&[93; 32]));
        let hook_gateway = Arc::clone(&gateway);
        let hook_durable = Arc::clone(&durable);
        let applied = chain.applied_tip_reader();
        let (edited_tx, edited_rx) = mpsc::channel();
        chain
            .set_pow_valid_block(Arc::new(move |_block, hash, height| {
                assert_eq!((hash, height), (expected_hash, 1));
                assert_eq!(hook_gateway.stable_generation(), None);
                assert_eq!(applied.load_full().map(|tip| tip.hash), Some(before_hash));
                let head = hook_durable.load();
                let edit = hook_gateway.prioritise(prioritised, 900);
                let changed_pool = hook_gateway.read().settled_generation();
                assert!(edited_tx.send((head, edit, changed_pool)).is_ok());
            }))
            .map_err(|_| {
                crate::test_support::TestError::ExpectationFailed("pow-valid hook installs once")
            })?;

        assert_eq!(
            mining.submit(&payload, Some(generation))?,
            BlockValidationResult::Accepted
        );
        let (hook_head, edit, changed_pool) = edited_rx.recv_timeout(Duration::from_secs(10))?;
        edit?;
        assert_eq!(
            hook_head?.map(|head| (head.tip, head.commit_id)),
            Some((before_head.tip, before_head.commit_id))
        );
        assert_eq!(
            changed_pool,
            (before_pool.0, before_pool.1, before_pool.2 + 1)
        );
        let committed = durable
            .load()?
            .ok_or(crate::test_support::TestError::Missing(
                "committed generated block",
            ))?;
        assert_eq!(
            (committed.tip, committed.height, committed.commit_id),
            (expected_hash, 1, before_head.commit_id + 1)
        );
        assert_eq!(
            chain
                .applied_tip_snapshot()
                .map(|tip| (tip.hash, tip.height)),
            Some((expected_hash, 1))
        );
        let settled = gateway.read().settled_generation();
        assert_eq!(settled.0, committed.commit_id);
        assert_eq!(settled.2, changed_pool.2);
        assert!(matches!(
            gateway.prioritised_transactions().as_slice(),
            [entry] if entry.txid == prioritised && entry.fee_delta == 900
        ));
        assert_eq!(gateway.stable_generation(), Some(before_gate + 2));
        assert!(!chain.is_closed_for_recovery());
        Ok(())
    }

    // API-11, API-30, SYNC-05
    #[test]
    fn templates_reject_missing_inputs_without_mutating_chainstate()
    -> Result<(), crate::test_support::TestError> {
        use bitcoin_rs_consensus::primitives::{
            Amount, BlockImage, LockTime, Network, OutPoint, Sequence, Tx, TxIn, TxOut, Witness,
        };
        use bitcoin_rs_mempool::MempoolEntry;
        use bitcoin_rs_wire::mining::{
            BlockTemplateMode, BlockTemplateRequest, CoinbaseBudget, CoinbaseReserve,
            GenerateRequest, GenerateSelection, MiningControl,
        };
        use std::sync::Arc;

        let directory = tempfile::tempdir()?;
        let mut config = crate::NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = directory.path().join("node");
        config.p2p.listen.clear();
        let state = crate::state::NodeState::open(config, None)?;
        let _ = state.apply_block(&BlockImage::from_local(Network::Regtest.genesis_block()))?;
        let mining = super::MiningCoordinator::new(
            state.mempool_reader(),
            state.chainstate(),
            state.block_memory(),
            state.stable_read(),
            state.chain_followers(),
            vec![0x51],
            CoinbaseReserve::default(),
        );
        let request = |coinbase_budget| BlockTemplateRequest {
            mode: BlockTemplateMode::Template,
            capabilities: Vec::new(),
            rules: Vec::new(),
            long_poll_id: None,
            coinbase_budget,
        };
        mining.generate(GenerateRequest {
            payout: vec![0x51],
            count: 1,
            max_tries: GenerateRequest::DEFAULT_MAX_TRIES,
            selection: GenerateSelection::Ordered(Vec::new()),
            submit: true,
        })?;
        assert_eq!(
            state
                .chainstate()
                .utxo_reader()
                .with_stable_view(|view| view.len())?,
            1
        );
        mining.get_block_template(request(None))?;
        let missing = Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::new(Txid::from(Hash256::from_le_bytes(&[1; 32])), 0),
                script_sig: Vec::new().into(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: vec![0x51].into(),
            }],
            lock_time: LockTime::ZERO,
        };
        let txid = missing.txid();
        let vsize = u32::try_from(missing.vsize())?;
        state.mempool().write().insert_entry(MempoolEntry::new(
            Arc::new(missing),
            vsize,
            10_000,
            0,
            0,
            0,
        ))?;
        state.mempool().write().prioritise(txid, 200)?;
        mining.publish_generation();
        let capture_state = || -> Result<_, crate::test_support::TestError> {
            let chain = state.chainstate();
            let tip = chain
                .applied_tip_snapshot()
                .map(|tip| (tip.hash, tip.height, tip.chainwork, tip.chain_tx_count));
            let coins = chain.utxo_reader().with_stable_view(|view| {
                let mut coins = std::collections::HashMap::new();
                view.for_each_all(|outpoint, bytes| {
                    coins.insert(*outpoint, bytes.to_vec());
                });
                coins
            })?;
            let coin_stats = chain.coin_stats_handle().snapshot();
            let pool_handle = state.mempool();
            let pool = pool_handle.read();
            let entries = pool
                .iter_entries()
                .map(|entry| {
                    (
                        entry.txid,
                        (
                            Arc::clone(&entry.tx),
                            entry.wtxid,
                            (entry.vsize, entry.bip141_vsize, entry.size, entry.weight),
                            (entry.fee, entry.fee_rate, entry.fee_delta),
                            (
                                entry.ancestor_size,
                                entry.ancestor_fee,
                                entry.ancestor_fee_delta,
                            ),
                            (
                                entry.descendant_size,
                                entry.descendant_fee,
                                entry.descendant_fee_delta,
                            ),
                            (entry.time, entry.height, entry.sigop_cost),
                            (
                                entry.unbroadcast,
                                entry.broadcast_pending,
                                entry.broadcast_done,
                                entry.broadcast_marks,
                            ),
                        ),
                    )
                })
                .collect::<std::collections::BTreeMap<_, _>>();
            let priorities = pool.prioritised_transactions();
            Ok((
                tip,
                coins,
                coin_stats,
                entries,
                priorities,
                pool.stats(),
                pool.sequence_number(),
                pool.fee_delta_sequence_number(),
                pool.settled_at_commit(),
            ))
        };
        for budget in [
            None,
            Some(CoinbaseBudget {
                additional_size: 1_000,
                additional_sigops: 100,
            }),
        ] {
            let before = capture_state()?;
            assert!(matches!(
                mining.get_block_template(request(budget)),
                Err(MiningControlError::Rejected(reason))
                    if reason == "TestBlockValidity failed: bad-txns-inputs-missingorspent"
            ));
            assert_eq!(capture_state()?, before);
        }
        let before = capture_state()?;
        assert!(matches!(
            mining.generate(GenerateRequest {
                payout: vec![0x51],
                count: 1,
                max_tries: 0,
                selection: GenerateSelection::Mempool,
                submit: false,
            }),
            Err(MiningControlError::Rejected(reason))
                if reason == "TestBlockValidity failed: bad-txns-inputs-missingorspent"
        ));
        assert_eq!(capture_state()?, before);
        state.mempool().write().clear();
        mining.publish_generation();
        mining.get_block_template(request(None))?;
        Ok(())
    }

    #[test]
    fn operational_failures_are_not_block_rejections() {
        fn failures() -> Vec<ApplyError> {
            use bitcoin_rs_storage::StorageError;
            vec![
                ApplyError::UtxoCommit(bitcoin_rs_storage::utxo::UtxoError::CorruptRecord),
                ApplyError::BlockBodyPersistence(StorageError::InvalidOperation(
                    "body write failed",
                )),
                ApplyError::UndoPersistence(StorageError::InvalidOperation("undo write failed")),
                ApplyError::DurableHeadCommit(StorageError::InvalidOperation("head write failed")),
                ApplyError::DurableHeadLineage {
                    head: Hash256::default(),
                    prev: Hash256::from_le_bytes(&[1; 32]),
                },
                ApplyError::WindowWorkspaceIncomplete {
                    staged: 2,
                    covered: 1,
                },
                ApplyError::RecoveryCoinStats(Box::new(
                    bitcoin_rs_chain::recovery::RecoveryError::Storage(
                        StorageError::InvalidOperation("recovery coin statistics read failed"),
                    ),
                )),
                ApplyError::CoinStoreRead(StorageError::InvalidOperation("coin read failed")),
                ApplyError::Consensus(ConsensusError::Kernel("verifier unavailable".to_owned())),
                ApplyError::Consensus(ConsensusError::PrevoutMatrixSize {
                    expected: 1,
                    actual: 0,
                }),
            ]
        }

        for error in failures() {
            let result = map_apply_error(error);
            assert!(
                matches!(result, Err(MiningControlError::Failed(_))),
                "operational failure became a block verdict: {result:?}"
            );
        }
        for error in failures() {
            let result = test_block_validity_error(&error);
            assert!(
                matches!(result, MiningControlError::Failed(_)),
                "generateblock hid an operational error: {result:?}"
            );
        }
    }

    fn rejected(error: ApplyError) -> CompactString {
        match map_apply_error(error) {
            Ok(BlockValidationResult::Rejected(reason)) => reason,
            other => panic!("expected rejected, got {other:?}"),
        }
    }

    // API-30
    #[test]
    fn generateblock_validity_wraps_bip22_reason() {
        let error = test_block_validity_error(&ApplyError::UndoPrevoutMissing {
            txid: Txid::from(Hash256::from_le_bytes(&[0x11; 32])),
            vout: 0,
        });
        match error {
            MiningControlError::Rejected(reason) => {
                assert_eq!(
                    reason.as_str(),
                    "TestBlockValidity failed: bad-txns-inputs-missingorspent"
                );
            }
            other => panic!("expected rejected, got {other:?}"),
        }
    }

    #[test]
    fn generateblock_validity_keeps_shutdown_operational() {
        assert!(matches!(
            test_block_validity_error(&ApplyError::Shutdown),
            MiningControlError::Unavailable(_)
        ));
    }

    #[test]
    fn apply_errors_delegate_consensus_and_chain_reasons() {
        assert_eq!(
            rejected(ApplyError::Consensus(ConsensusError::MissingCoinbase)),
            "bad-cb-missing"
        );
        assert_eq!(
            rejected(ApplyError::Consensus(ConsensusError::SixtyFourByteMutation)),
            "bad-cb-missing"
        );
        assert_eq!(
            rejected(ApplyError::Chain(ChainError::InvalidPow {
                hash: Hash256::default(),
                target: ChainWork::ZERO,
            })),
            "high-hash"
        );
        assert_eq!(
            rejected(ApplyError::Chain(ChainError::TargetBitsOverflow {
                bits: 0x2300_0001,
            })),
            "high-hash"
        );
        assert_eq!(
            rejected(ApplyError::Chain(ChainError::KnownInvalidHeader {
                hash: Hash256::default(),
            })),
            "duplicate-invalid"
        );
        assert_eq!(
            rejected(ApplyError::Chain(ChainError::BadVersion {
                version: 1,
                required: 2,
                height: 500,
            })),
            "bad-version(0x00000001)"
        );
        assert_eq!(
            rejected(ApplyError::Chain(ChainError::TimewarpAttack {
                height: 2016,
                timestamp: 1,
                minimum: 601,
            })),
            "time-timewarp-attack"
        );
        assert_eq!(
            rejected(ApplyError::Chain(ChainError::InvalidParent {
                parent: NodeId::new(3),
            })),
            "bad-prevblk"
        );
    }

    #[test]
    fn generation_overflow_is_terminal_unavailability_is_transient() {
        assert!(
            matches!(
                map_apply_error(ApplyError::ChainChangeGenerationOverflow),
                Err(MiningControlError::Failed(_))
            ),
            "a generation overflow requires restart, not a retry hint"
        );
        assert!(matches!(
            test_block_validity_error(&ApplyError::ChainChangeGenerationOverflow),
            MiningControlError::Failed(_)
        ));
        assert!(
            matches!(
                map_apply_error(ApplyError::ConcurrentChainChange),
                Err(MiningControlError::Unavailable(_))
            ),
            "an in-flight chain change is a transient refusal"
        );
    }

    // POOL-03
    #[cfg(feature = "pool")]
    #[test]
    fn submit_block_on_half_the_sv1_default_stack_connects_a_consensus_limit_tapscript_block()
    -> Result<(), crate::test_support::TestError> {
        use crate::test_support::TestError;
        use bitcoin::hashes::Hash as _;
        use bitcoin::hex::FromHex as _;
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
        use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
        use bitcoin::taproot::{LeafVersion, TapLeafHash, TaprootBuilder};
        use bitcoin::{ScriptBuf, opcodes::all};
        use bitcoin_rs_consensus::primitives::BlockImage;
        use bitcoin_rs_wire::mining::pool::stratum::sv1::{DifficultyPolicy, ServerConfig};
        use bitcoin_rs_wire::mining::{
            GenerateRequest, GenerateSelection, GenerateTx, MiningControl,
        };

        let policy = DifficultyPolicy::new("1", "1", "1")
            .map_err(|_| TestError::ExpectationFailed("difficulty policy"))?;
        let half_default_stack = ServerConfig::new(policy).thread_stack_bytes / 2;

        let secp = Secp256k1::new();
        let key = |byte| {
            SecretKey::from_slice(&[byte; 32])
                .map(|secret| Keypair::from_secret_key(&secp, &secret))
                .map_err(|_| TestError::ExpectationFailed("secret key"))
        };
        let signer = key(1)?;
        let mut leaf = bitcoin::script::Builder::new()
            .push_x_only_key(&signer.x_only_public_key().0)
            .push_opcode(all::OP_CHECKSIGVERIFY)
            .push_opcode(all::OP_PUSHNUM_1)
            .into_bytes();
        leaf.extend(std::iter::repeat_n(all::OP_DUP.to_u8(), 998));
        leaf.extend([all::OP_PUSHDATA2.to_u8(), 0x08, 0x02]);
        leaf.extend([0x42; 520]);
        leaf.extend([all::OP_SHA256.to_u8(), all::OP_DROP.to_u8()]);
        leaf.extend(std::iter::repeat_n(all::OP_DROP.to_u8(), 998));
        let leaf = ScriptBuf::from_bytes(leaf);
        let mut tree = TaprootBuilder::new();
        for depth in 1..=128_u8 {
            let filler = bitcoin::script::Builder::new()
                .push_opcode(all::OP_RETURN)
                .push_int(i64::from(depth))
                .into_script();
            tree = tree
                .add_leaf(depth, filler)
                .map_err(|_| TestError::ExpectationFailed("filler leaf"))?;
        }
        let tree = tree
            .add_leaf(128, leaf.clone())
            .map_err(|_| TestError::ExpectationFailed("spent leaf"))?
            .finalize(&secp, key(2)?.x_only_public_key().0)
            .map_err(|_| TestError::ExpectationFailed("complete tree"))?;
        let control = tree
            .control_block(&(leaf.clone(), LeafVersion::TapScript))
            .ok_or(TestError::Missing("control block"))?
            .serialize();
        assert_eq!(control.len(), 33 + 32 * 128, "BIP341 maximum control block");
        let p2tr = ScriptBuf::new_p2tr_tweaked(tree.output_key());

        let (_directory, _state, mining) = mining_state_at_genesis()?;
        let mine = |payout: Vec<u8>, count, selection, submit| {
            mining.generate(GenerateRequest {
                payout,
                count,
                max_tries: GenerateRequest::DEFAULT_MAX_TRIES,
                selection,
                submit,
            })
        };
        let funded = mine(
            p2tr.to_bytes(),
            1,
            GenerateSelection::Ordered(Vec::new()),
            true,
        )?;
        let funded: bitcoin::Block =
            bitcoin::consensus::deserialize(&Vec::<u8>::from_hex(&funded[0].hex)?)?;
        let vout = funded.txdata[0]
            .output
            .iter()
            .position(|output| output.script_pubkey == p2tr)
            .ok_or(TestError::Missing("taproot coinbase output"))?;
        let prevout = funded.txdata[0].output[vout].clone();
        mine(
            vec![0x51],
            100,
            GenerateSelection::Ordered(Vec::new()),
            true,
        )?;

        let mut spend = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(
                    funded.txdata[0].compute_txid(),
                    u32::try_from(vout)?,
                ),
                ..bitcoin::TxIn::default()
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let sighash = SighashCache::new(&spend)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[prevout]),
                TapLeafHash::from_script(&leaf, LeafVersion::TapScript),
                TapSighashType::Default,
            )
            .map_err(|_| TestError::ExpectationFailed("taproot sighash"))?;
        let signature =
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &signer);
        spend.input[0].witness =
            bitcoin::Witness::from_slice(&[signature.as_ref().to_vec(), leaf.to_bytes(), control]);
        let spend =
            bitcoin_rs_consensus::primitives::deserialize(&bitcoin::consensus::serialize(&spend))?;
        let solved = mine(
            vec![0x51],
            1,
            GenerateSelection::Ordered(vec![GenerateTx::Raw(spend)]),
            false,
        )?;
        let image = BlockImage::from_raw(bytes::Bytes::from(Vec::<u8>::from_hex(&solved[0].hex)?))?;

        let submitted = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name("pool-03-sv1-stack".into())
                .stack_size(half_default_stack)
                .spawn_scoped(scope, || mining.submit_block(image))
                .map_err(TestError::Io)?
                .join()
                .map_err(|_| TestError::ThreadPanicked)
        })??;
        assert_eq!(submitted, BlockValidationResult::Accepted);
        Ok(())
    }
}
