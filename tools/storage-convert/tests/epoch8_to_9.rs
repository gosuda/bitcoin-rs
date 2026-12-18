use std::fs;
use std::path::Path;
use std::sync::Arc;

use bitcoin_rs_chain::chain::{BlockTree, TransitionDomain, regtest_fixture};
use bitcoin_rs_chain::events::ChainEventPublisher;
use bitcoin_rs_chain::quarantine::ConsensusQuarantine;
use bitcoin_rs_chain::recovery::{
    ResumeSource, install_restored_state, prepare_initial_state_with_engine,
};
use bitcoin_rs_chain::{Chainstate, ChainstateParts, ValidationMode};
use bitcoin_rs_consensus::ValidationEngine;
use bitcoin_rs_consensus::primitives::chain_constants::CORE_REORG_SAFETY_MARGIN;
use bitcoin_rs_consensus::primitives::{
    Amount, Block, BlockImage, LockTime, Network, OutPoint, Script, Sequence, Tx, TxIn, TxOut,
    Witness, deserialize,
};
use bitcoin_rs_consensus::verify_block::RuleProfile;
use bitcoin_rs_storage::block_body::IndexedBlockBodyStore;
use bitcoin_rs_storage::checkpoint::{ensure_current_schema, open_data_dir};
use bitcoin_rs_storage::pruning::{HistoryAccess, RetentionBudget};
use bitcoin_rs_storage::utxo::UtxoSet;
use bitcoin_rs_storage::utxo::stats::{CoinStats, CoinStatsListener};
use bitcoin_rs_storage::{
    CoinStore, ColumnFamily, CommitAuthority, FlatFileBlockStore, KvDurableHeadStore, KvStore,
    KvUndoStore, MandatoryRetention, RetentionRegistry, RocksDbStore,
};
use tempfile::tempdir;

use super::support::error::TestResult;
use super::support::harness::{parse_report, recursive_dir_digest, run_converter};
use super::support::oracle::{FamilyRows, KvRow, write_schema_marker};

pub(super) fn legacy_coin_value(key: &[u8], payload: &[u8]) -> Vec<u8> {
    assert_eq!(key.len(), 32);
    [key, payload].concat()
}

fn regtest_chain(root: &Path, store: &Arc<RocksDbStore>) -> TestResult<Chainstate> {
    let network = Network::Regtest;
    let coins = Arc::new(CoinStore::open(store.clone(), 1024 * 1024));
    let coin_stats = Arc::new(CoinStatsListener::new(CoinStats::default()));
    coins.track_coin_stats((*coin_stats).clone());
    let retention = Arc::new(RetentionRegistry::new());
    let files = Arc::new(FlatFileBlockStore::open(root)?);
    let bodies = IndexedBlockBodyStore::new(store.clone(), files);
    Ok(Chainstate::from_parts(ChainstateParts {
        network,
        block_tree: BlockTree::new(),
        restored_applied_tip: None,
        utxo: Arc::new(UtxoSet::new()),
        coin_stats,
        chain_events: Arc::new(ChainEventPublisher::detached(1)),
        block_body_store: Some(Arc::new(bodies)),
        undo_store: Arc::new(KvUndoStore::new(store.clone())),
        durable_head: Arc::new(KvDurableHeadStore::new(store.clone())),
        commit_authority: Arc::new(CommitAuthority::new(store.clone(), coins.clone())),
        coins,
        chain_transition: TransitionDomain::new().authority(),
        assume_valid_height: 0,
        validation_mode: ValidationMode::Full,
        validation_engine: ValidationEngine::Native,
        rule_profile: RuleProfile::BITCOIN,
        script_cache: None,
        capture_rawtx: false,
        capture_block_bytes: false,
        retention: MandatoryRetention::new(retention.clone()),
        history: HistoryAccess::new(
            retention,
            RetentionBudget::from_blocks(CORE_REORG_SAFETY_MARGIN),
        ),
        consensus_quarantine: ConsensusQuarantine::detached(network),
    }))
}

fn rows(store: &dyn KvStore, family: ColumnFamily) -> TestResult<Vec<KvRow>> {
    Ok(store.iter_prefix(family, &[])?.collect::<Result<_, _>>()?)
}

struct Epoch8Fixture {
    tip: BlockImage,
    parent_coins: Vec<KvRow>,
    tip_coins: Vec<KvRow>,
    unchanged: Vec<FamilyRows>,
}

fn stage_epoch8(root: &Path) -> TestResult<Epoch8Fixture> {
    let store = Arc::new(RocksDbStore::open_with_cache(root.join("chainstate"), 0)?);
    let mut chain = regtest_chain(root, &store)?;
    let mut blocks = vec![BlockImage::from_local(Network::Regtest.genesis_block())];
    for height in 1..=100 {
        let prev = blocks.last().expect("genesis").block_hash();
        let block = regtest_fixture::mined_regtest_child_at(prev, height).expect("regtest child");
        blocks.push(BlockImage::from_local(block));
    }
    chain
        .apply_window(&blocks.iter().collect::<Vec<_>>())
        .expect("mature the first coinbase");
    let parent_coins = rows(store.as_ref(), ColumnFamily::Coins)?;
    let spend = Tx {
        version: 2,
        lock_time: LockTime::ZERO,
        inputs: vec![TxIn {
            previous_output: OutPoint::new(blocks[1].tx(0).txid(), 0),
            script_sig: Script::from_bytes(vec![0x51]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        outputs: vec![
            TxOut {
                value: Amount::from_sat(12_345),
                script_pubkey: Script::from_bytes(vec![0x51]),
            },
            TxOut {
                value: Amount::from_sat(98_765),
                script_pubkey: Script::from_bytes(vec![0x52]),
            },
        ],
    };
    let tip = BlockImage::from_local(
        regtest_fixture::mined_block_with_prev_hash(
            blocks[100].block_hash(),
            101,
            vec![regtest_fixture::coinbase(101), spend],
        )
        .expect("regtest spend"),
    );
    chain.apply_block(&tip).expect("spend the matured coinbase");

    let tip_coins = rows(store.as_ref(), ColumnFamily::Coins)?;
    assert_eq!(tip_coins.len(), 101);
    let mut legacy = store.new_batch();
    for (key, payload) in &tip_coins {
        legacy.put(ColumnFamily::Coins, key, &legacy_coin_value(key, payload));
    }
    store.write_durable(legacy)?;
    let reward = blocks[2].tx(0).txid();
    let value = store
        .get(ColumnFamily::Coins, reward.as_bytes())?
        .expect("unspent height-2 coinbase");
    let (txid, packed) = value.split_at(32);
    assert_eq!(txid, reward.as_bytes());
    assert_eq!(packed, [1, 0, 0, 0, 0x81, 0x11, 0, 3, 50, 5, 6]);
    chain
        .configure_checkpointing(root, Arc::default())
        .expect("checkpoint setup");
    chain
        .publish_checkpoint()
        .expect("checkpoint publication")
        .expect("epoch-8 generation");
    write_schema_marker(root, 8)?;
    let mut unchanged = Vec::new();
    for family in [
        ColumnFamily::UtxoMeta,
        ColumnFamily::BlockBodies,
        ColumnFamily::UndoData,
    ] {
        unchanged.push((family, rows(store.as_ref(), family)?));
    }
    Ok(Epoch8Fixture {
        tip,
        parent_coins,
        tip_coins,
        unchanged,
    })
}

// RCV-08, RCV-09, RCV-10
#[test]
fn epoch8_conversion_preserves_source_and_reopens_and_disconnects_the_spending_tip() -> TestResult {
    let source = tempdir()?;
    let destination = tempdir()?;
    let from = source.path();
    let to = destination.path().join("converted");
    let fixture = stage_epoch8(from)?;
    let original = recursive_dir_digest(from)?;
    let refused =
        ensure_current_schema(&open_data_dir(from)?).expect_err("epoch 8 is offline-only");
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
    let source_path = from.to_str().expect("UTF-8 test path");
    let in_place = run_converter(&["--from", source_path, "--to", source_path])?;
    assert!(!in_place.status.success());
    assert_eq!(recursive_dir_digest(from)?, original);

    let report = parse_report(&run_converter(&[
        "--from",
        source_path,
        "--to",
        to.to_str().expect("UTF-8 test path"),
    ])?)?;
    assert_eq!((report.source_epoch, report.target_epoch), (8, 9));
    assert_eq!(fs::read(to.join("CURRENT_SCHEMA"))?, b"9\n");
    assert_eq!(recursive_dir_digest(from)?, original);
    assert_eq!(
        recursive_dir_digest(&to.join("blocks"))?,
        recursive_dir_digest(&from.join("blocks"))?
    );
    ensure_current_schema(&open_data_dir(&to)?)?;
    let store = Arc::new(RocksDbStore::open_with_cache(to.join("chainstate"), 0)?);
    let restored = prepare_initial_state_with_engine(&to, Network::Regtest).expect("warm restart");
    assert_eq!(restored.initial.resume_source, ResumeSource::Checkpoint);
    let checkpoint = restored.engine.as_deref().expect("restored engine");
    let engines: [&dyn KvStore; 2] = [store.as_ref(), checkpoint];
    for engine in engines {
        assert_eq!(rows(engine, ColumnFamily::Coins)?, fixture.tip_coins);
        for (family, expected) in &fixture.unchanged {
            assert_eq!(&rows(engine, *family)?, expected, "{family:?}");
        }
    }
    let mut chain = regtest_chain(&to, &store)?;
    install_restored_state(&mut chain, restored, ValidationMode::Full).expect("install checkpoint");
    let tip = chain.applied_tip_snapshot().expect("restored tip");
    assert_eq!((tip.height, tip.hash), (101, fixture.tip.block_hash().0));
    let stored = chain
        .block_body_store()
        .expect("indexed block files")
        .load_block_body(tip.height, tip.hash)?
        .expect("converted tip body");
    assert_eq!(stored.as_slice(), fixture.tip.bytes().as_ref());
    let block: Block = deserialize(&stored).expect("tip block");
    let reader = chain.utxo_reader();
    let spent = block.txs[1].inputs[0].previous_output;
    assert_eq!(reader.get(&spent).expect("read spent coin"), None);
    for tx in &block.txs {
        for (vout, output) in tx.outputs.iter().enumerate() {
            let op = OutPoint::new(tx.txid(), u32::try_from(vout)?);
            let coin = reader.get_entry(&op).expect("read coin").expect("tip coin");
            assert_eq!(&coin.txout, output);
            assert_eq!((coin.height, coin.coinbase), (101, tx.is_coinbase()));
        }
    }
    chain.disconnect_block(&block).expect("use epoch-8 undo");
    let parent = chain.applied_tip_snapshot().expect("rewound tip");
    assert_eq!(
        (parent.height, parent.hash),
        (100, block.header.prev_blockhash.0)
    );
    assert_eq!(
        rows(store.as_ref(), ColumnFamily::Coins)?,
        fixture.parent_coins
    );
    let funding = reader
        .get_entry(&spent)
        .expect("read restored coin")
        .expect("restored coinbase");
    assert_eq!(funding.txout, regtest_fixture::coinbase(1).outputs[0]);
    assert_eq!((funding.height, funding.coinbase), (1, true));
    assert_eq!(recursive_dir_digest(from)?, original);
    Ok(())
}
