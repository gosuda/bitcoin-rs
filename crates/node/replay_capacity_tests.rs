use std::time::{Duration, Instant};

use bitcoin_rs_chain::{ValidationMode, chain::regtest_fixture};
use bitcoin_rs_consensus::primitives::{
    Amount, Block, BlockHash, BlockImage, Hash256, Header, LockTime, Network, OutPoint, Script,
    Sequence, Tx, TxIn, TxOut, Txid, Witness, encode::double_sha256, varint,
};
use bitcoin_rs_consensus::{MAX_BLOCK_WEIGHT, WITNESS_SCALE_FACTOR, script::opcode::OP_PUSHNUM_1};
use bitcoin_rs_index::{
    CapabilityState, ScriptHash, ScriptHistoryRecord, ScriptIndexRecord, SpendingRecord,
    TransactionBlock,
};
use bitcoin_rs_node::state::NodeState;
use bitcoin_rs_node::{NodeConfig, ScriptIndexMode, TestError, ValidationEngine};
use bitcoin_rs_storage::{StorageBackend, budget::BudgetOwner};
use bitcoin_rs_wire::mining::{WITNESS_RESERVED_VALUE, witness_commitment_script};
use sha2::{Digest, Sha256};

const FUNDING_HEIGHT: u32 = 1;
const REPLAY_HEIGHT: u32 = FUNDING_HEIGHT + 100;
const INPUTS: u32 = 20;
const FUNDING_VALUE: u64 = 1_000;
const OUTPUT_VALUE: u64 = 19_000;
const OUTPUT_SCRIPT: [u8; 1] = [OP_PUSHNUM_1];
const OP_2DROP: u8 = 0x6d;
const PAIR_DROPS: usize = 200;
const ITEMS_PER_INPUT: usize = 2 * PAIR_DROPS;
const WITNESS_ELEMENT_MAX: usize = 520;
const INDEX_DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
enum ReplayCapacityError {
    #[error(transparent)]
    Fixture(#[from] TestError),
    #[error("retained replay worker stopped: {0:?}")]
    WorkerStopped(CapabilityState),
    #[error("retained replay did not reach the head: {state:?}, coverage {coverage:?}")]
    IndexDeadline {
        state: CapabilityState,
        coverage: [Option<u32>; 4],
    },
}

fn mature_funding(
    state: &NodeState,
    funding_script: &[u8],
) -> Result<(BlockHash, Txid), TestError> {
    let genesis = BlockImage::from_local(Network::Regtest.genesis_block());
    state.apply_block(&genesis)?;
    let mut coinbase = regtest_fixture::coinbase(FUNDING_HEIGHT);
    coinbase.outputs = (0..INPUTS)
        .map(|_| TxOut {
            value: Amount::from_sat(FUNDING_VALUE),
            script_pubkey: Script::from_bytes(funding_script.to_vec()),
        })
        .collect();
    let funding_txid = coinbase.txid();
    let funding = regtest_fixture::mined_block_with_prev_hash(
        genesis.block_hash(),
        FUNDING_HEIGHT,
        vec![coinbase],
    )?;
    let mut tip = funding.block_hash();
    state.apply_block(&BlockImage::from_local(funding))?;
    for height in FUNDING_HEIGHT + 1..REPLAY_HEIGHT {
        let block = regtest_fixture::mined_regtest_child_at(tip, height)?;
        tip = block.block_hash();
        state.apply_block(&BlockImage::from_local(block))?;
    }
    Ok((tip, funding_txid))
}

fn maximum_weight_block(
    parent: BlockHash,
    funding_txid: Txid,
    witness_script: &[u8],
) -> Result<Block, TestError> {
    let mut coinbase = regtest_fixture::coinbase(REPLAY_HEIGHT);
    coinbase.inputs[0].witness.push(&WITNESS_RESERVED_VALUE);
    coinbase.outputs.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: witness_commitment_script(&Hash256::default()).into(),
    });
    let mut spend = Tx {
        version: 2,
        lock_time: LockTime::ZERO,
        inputs: (0..INPUTS)
            .map(|vout| TxIn {
                previous_output: OutPoint::new(funding_txid, vout),
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        outputs: vec![TxOut {
            value: Amount::from_sat(OUTPUT_VALUE),
            script_pubkey: Script::from_bytes(OUTPUT_SCRIPT.to_vec()),
        }],
    };

    let framing_weight =
        u64::try_from(Header::LEN + varint::encoded_len(2))? * WITNESS_SCALE_FACTOR;
    let witness_stack_prefix = varint::encoded_len(u64::try_from(ITEMS_PER_INPUT + 1)?);
    let witness_script_bytes =
        varint::encoded_len(u64::try_from(witness_script.len())?) + witness_script.len();
    let spend_witness_fixed_bytes =
        2 + spend.inputs.len() * (witness_stack_prefix + witness_script_bytes);
    let fixed_weight = framing_weight
        + coinbase.weight()
        + spend.weight()
        + u64::try_from(spend_witness_fixed_bytes)?;
    let item_count = spend.inputs.len() * ITEMS_PER_INPUT;
    let item_prefix_bytes = varint::encoded_len(u64::try_from(WITNESS_ELEMENT_MAX)?);
    let payload_bytes =
        usize::try_from(MAX_BLOCK_WEIGHT - fixed_weight)? - item_count * item_prefix_bytes;
    let (item_len, one_byte_larger) = (payload_bytes / item_count, payload_bytes % item_count);
    assert!((253..WITNESS_ELEMENT_MAX).contains(&item_len));
    let payload = [0x42; WITNESS_ELEMENT_MAX];
    for (input_index, input) in spend.inputs.iter_mut().enumerate() {
        let extra_items = one_byte_larger
            .saturating_sub(input_index * ITEMS_PER_INPUT)
            .min(ITEMS_PER_INPUT);
        let mut witness = Witness::with_capacity(
            ITEMS_PER_INPUT + 1,
            item_len * ITEMS_PER_INPUT + extra_items + witness_script.len(),
        );
        for item in 0..ITEMS_PER_INPUT {
            let len = item_len + usize::from(item < extra_items);
            witness.push(&payload[..len]);
        }
        witness.push(witness_script);
        input.witness = witness;
    }

    let mut pair = [0_u8; 64];
    pair[32..].copy_from_slice(spend.wtxid().as_bytes());
    let witness_root = double_sha256(&pair);
    pair[..32].copy_from_slice(witness_root.as_byte_array());
    pair[32..].copy_from_slice(&WITNESS_RESERVED_VALUE);
    let commitment = double_sha256(&pair);
    coinbase.outputs[1].script_pubkey = witness_commitment_script(&commitment).into();
    regtest_fixture::mined_block_with_prev_hash(parent, REPLAY_HEIGHT, vec![coinbase, spend])
        .map_err(TestError::from)
}

// BUD-05, IDX-01, IDX-03, RCV-01
#[test]
fn retained_maximum_weight_block_advances_all_required_indexes() -> Result<(), ReplayCapacityError>
{
    let dir = tempfile::tempdir().map_err(TestError::from)?;
    let mut config = NodeConfig::default_for_network(Network::Regtest);
    config.data_dir = dir.path().join("node");
    config.p2p.listen.clear();
    config.storage.backend = StorageBackend::RocksDb;
    config.storage.dbcache_mb = 16;
    config.indexes.txindex = false;
    config.indexes.script_index = ScriptIndexMode::Disabled;
    config.indexes.blockfilterindex = false;
    config.validation.mode = ValidationMode::Full;
    config.validation.engine = ValidationEngine::Native;
    config.validation.assume_valid_height = 0;

    let mut witness_script = [OP_2DROP; PAIR_DROPS + 1];
    witness_script[PAIR_DROPS] = OP_PUSHNUM_1;
    let mut funding_script = [0_u8; 34];
    funding_script[1] = 32;
    funding_script[2..].copy_from_slice(&Sha256::digest(witness_script));
    let chain_only = NodeState::open(config.clone(), None).map_err(TestError::from)?;
    let (parent, funding_txid) = mature_funding(&chain_only, &funding_script)?;
    let block = maximum_weight_block(parent, funding_txid, &witness_script)?;
    let spend_txid = block.txs[1].txid();
    let spend_wtxid = block.txs[1].wtxid();
    let stripped = u64::try_from(block.stripped_size()).map_err(TestError::from)?;
    let image = BlockImage::from_local(block);
    let serialized_len = u64::try_from(image.bytes().len()).map_err(TestError::from)?;
    assert_eq!(
        (WITNESS_SCALE_FACTOR - 1) * stripped + serialized_len,
        MAX_BLOCK_WEIGHT
    );
    let body_digest = double_sha256(image.bytes());
    let head = Hash256::from(image.block_hash());
    let applied = chain_only.apply_block(&image).map_err(TestError::from)?;
    assert_eq!((applied.height, applied.hash), (REPLAY_HEIGHT, head));
    drop(image);
    drop(chain_only);

    config.indexes.txindex = true;
    config.indexes.script_index = ScriptIndexMode::Full;
    let mut state = NodeState::open(config, None).map_err(TestError::from)?;
    let chain = state.chainstate();
    let retained_body = chain
        .block_body_store()
        .ok_or(TestError::Missing("block body store"))?
        .load_block_body(REPLAY_HEIGHT, head)
        .map_err(TestError::from)?
        .ok_or(TestError::Missing("retained maximum-weight block body"))?;
    assert_eq!(double_sha256(&retained_body), body_digest);
    drop(retained_body);
    assert!(
        state
            .undo_store()
            .load_undo(REPLAY_HEIGHT, head)
            .map_err(TestError::from)?
            .is_some(),
        "the spend must leave undo at its exact block identity"
    );

    let budget = state.budget();
    let caps = budget.caps();
    assert_eq!(budget.charged_bytes(BudgetOwner::FactsQueue), 0);
    let status = state.derived_index_status();
    assert_eq!(status.capability_coverage(), [None; 4]);
    state.start_index_workers().map_err(TestError::from)?;
    let deadline = Instant::now() + INDEX_DEADLINE;
    loop {
        let engine_bytes = budget.charged_bytes(BudgetOwner::EngineCache);
        assert!((1..=caps.engine_cache).contains(&engine_bytes));
        assert!(budget.charged_bytes(BudgetOwner::IndexBuilder) <= caps.index_builder);
        assert!(budget.total_committed() <= caps.total());
        let state = status.capability().state;
        if matches!(
            state,
            CapabilityState::Failed { .. }
                | CapabilityState::Disabled
                | CapabilityState::ShutdownAbandoned
        ) {
            return Err(ReplayCapacityError::WorkerStopped(state));
        }
        let coverage = status.capability_coverage();
        if state == CapabilityState::Ready
            && coverage.iter().flatten().copied().eq([REPLAY_HEIGHT; 3])
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err(ReplayCapacityError::IndexDeadline { state, coverage });
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let tip = chain
        .applied_tip_snapshot()
        .ok_or(TestError::Missing("applied head"))?;
    let durable = state
        .durable_head()
        .load()
        .map_err(TestError::from)?
        .ok_or(TestError::Missing("durable head"))?;
    assert_eq!((tip.height, tip.hash), (REPLAY_HEIGHT, head));
    assert_eq!((durable.height, durable.tip), (REPLAY_HEIGHT, head));

    let tx_index = state
        .derived_index_query()
        .ok_or(TestError::Missing("transaction index"))?;
    let info = tx_index.index_info().map_err(TestError::from)?;
    assert!(info.synced);
    assert_eq!(info.best_block_height, REPLAY_HEIGHT);
    let (tx, location) = tx_index
        .transaction_block(&spend_txid)
        .map_err(TestError::from)?
        .ok_or(TestError::Missing("indexed maximum-weight block spend"))?;
    assert_eq!(
        location,
        TransactionBlock {
            height: REPLAY_HEIGHT,
            hash: head,
        },
    );
    assert_eq!((tx.txid(), tx.wtxid()), (spend_txid, spend_wtxid));
    drop(tx);

    let scripts = state
        .script_index_query()
        .ok_or(TestError::Missing("script index"))?;
    let funded = ScriptHash::from_script_bytes(&funding_script);
    let payee = ScriptHash::from_script_bytes(&OUTPUT_SCRIPT);
    assert!(
        scripts
            .unspent_outputs(funded)
            .map_err(TestError::from)?
            .is_empty()
    );
    assert_eq!(
        scripts.unspent_outputs(payee).map_err(TestError::from)?,
        [ScriptIndexRecord {
            txid: spend_txid,
            height: REPLAY_HEIGHT,
            value: OUTPUT_VALUE,
            vout: 0,
        }],
    );
    let mut history = scripts.confirmed_history(funded).map_err(TestError::from)?;
    history.sort_unstable_by_key(|row| row.height);
    assert_eq!(
        history,
        [
            ScriptHistoryRecord {
                txid: funding_txid,
                height: FUNDING_HEIGHT,
            },
            ScriptHistoryRecord {
                txid: spend_txid,
                height: REPLAY_HEIGHT,
            },
        ],
    );
    assert_eq!(
        scripts.confirmed_history(payee).map_err(TestError::from)?,
        [ScriptHistoryRecord {
            txid: spend_txid,
            height: REPLAY_HEIGHT,
        }],
    );
    let last_vout = INPUTS - 1;
    assert_eq!(
        scripts
            .spender(OutPoint::new(funding_txid, last_vout))
            .map_err(TestError::from)?,
        Some(SpendingRecord {
            txid: spend_txid,
            height: REPLAY_HEIGHT,
            vin: last_vout,
        }),
    );
    Ok(())
}
