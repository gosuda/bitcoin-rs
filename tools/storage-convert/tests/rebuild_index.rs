use bitcoin::absolute::LockTime;
use bitcoin::hashes::{Hash as _, sha256d};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, BlockHash, CompactTarget, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, Witness,
};
use bitcoin_rs_consensus::primitives::BlockImage;
use bitcoin_rs_consensus::primitives::chain_constants::CORE_REORG_SAFETY_MARGIN;
use bitcoin_rs_consensus::primitives::{Hash256, OutPoint, Txid};
use bitcoin_rs_index::IndexCapabilities;
use bitcoin_rs_index::runtime::{DEFAULT_BATCH_LIMITS, open_derived_index_store_with_scratch};
use bitcoin_rs_index::segment::bulk_builder::BulkSegmentBuilder;
use bitcoin_rs_index::segment::{
    Coverage, GenerationDescriptor, IndexGeneration, TailDescriptor, TailWriterState,
    append_tail_block, meta_gen_key, seal_tail_generation,
};
use bitcoin_rs_index::{IndexCapability, IndexWatermark, IndexWriter};
use bitcoin_rs_storage::checkpoint::current_schema_bytes;
use bitcoin_rs_storage::committed_facts::{
    CommittedBlock, CreatedOutput, FactsScript, SpentPrevout, TxFacts,
};
use bitcoin_rs_storage::data_dir_lock::DataDirLock;
use bitcoin_rs_storage::durable_head::{DURABLE_HEAD_KEY, DurableHead};
use bitcoin_rs_storage::pruning::{load_executed_frontier, prune_to_height};
use bitcoin_rs_storage::utxo::contract::decode_undo_record;
use bitcoin_rs_storage::{ColumnFamily, KvStore, RetentionRegistry, RocksDbStore, block_undo_key};
use bytes::Bytes;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;

use crate::support::error::{TestError, TestResult};
use crate::support::harness::run_converter;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
struct FamilyResetReport {
    family: String,
    rows_removed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
struct RebuildIndexReport {
    datadir: String,
    engine: String,
    format_version: u32,
    budget_refusals: u64,
    families: Vec<FamilyResetReport>,
}

fn parse_rebuild_report(output: &Output) -> TestResult<RebuildIndexReport> {
    if !output.status.success() {
        return Err(TestError::Assertion(format!(
            "rebuild-index exited with status {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    let report: RebuildIndexReport = sonic_rs::from_slice(&output.stdout)?;
    Ok(report)
}

fn seeded_datadir(root: &Path) -> TestResult<PathBuf> {
    let datadir = root.join("datadir");
    fs::create_dir_all(datadir.join("txindex"))?;
    fs::write(datadir.join("CURRENT_SCHEMA"), current_schema_bytes())?;
    let store = Arc::new(RocksDbStore::open(datadir.join("txindex"))?);
    let mut writer = IndexWriter::open(Arc::clone(&store), 1)?;
    let scripthash = bitcoin_rs_index::ScriptHash::from_script_bytes(&[0x51, 0x01]);
    let coins = (0_u32..3)
        .map(|vout| {
            (
                OutPoint::new(Txid(Hash256::from_le_bytes(&[0x11_u8; 32])), vout),
                bitcoin_rs_index::ScriptLiveCoin::new(scripthash, 1_000, 5, false),
            )
        })
        .collect::<Vec<_>>();
    writer.seed_script_live(
        coins,
        IndexWatermark {
            height: 5,
            hash: [0x05_u8; 32],
        },
    )?;
    let mut batch = store.new_batch();
    batch.put(ColumnFamily::Funding, &[0xAA; 10], &[0x01, 0x02]);
    batch.put(ColumnFamily::TxConfirmed, &[0xBB; 10], &[0x03]);
    store.write_durable(batch)?;
    drop(writer);
    drop(store);
    Ok(datadir)
}

fn count_rows(store: &RocksDbStore, cf: ColumnFamily) -> TestResult<u64> {
    let scan = store.scan_prefix_bounded(
        cf,
        &[],
        bitcoin_rs_storage::PrefixScanLimit {
            max_rows: 100_000,
            max_bytes: usize::MAX,
        },
    )?;
    Ok(u64::try_from(scan.rows.len())?)
}

fn family_removed(report: &RebuildIndexReport, family: &str) -> u64 {
    report
        .families
        .iter()
        .find(|entry| entry.family == family)
        .map_or(0, |entry| entry.rows_removed)
}

#[test]
fn rebuild_index_resets_derived_rows_and_stamps_the_current_format() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = seeded_datadir(root.path())?;

    let output = rebuild(&datadir)?;
    let report = parse_rebuild_report(&output)?;
    assert_eq!(report.engine, "rocksdb");
    assert_eq!(report.format_version, 11);
    assert_eq!(family_removed(&report, "script_live"), 3);
    assert_eq!(family_removed(&report, "funding"), 1);
    assert_eq!(family_removed(&report, "tx_confirmed"), 1);

    let store = RocksDbStore::open(datadir.join("txindex"))?;
    let marker = store
        .get(ColumnFamily::UtxoMeta, &[0x00, b'V'])?
        .expect("format marker row");
    assert_eq!(marker.as_slice(), &[0x0b, 0x00, 0x00, 0x00]);
    assert_eq!(count_rows(&store, ColumnFamily::ScriptLive)?, 0);
    assert_eq!(count_rows(&store, ColumnFamily::Funding)?, 0);
    assert_eq!(count_rows(&store, ColumnFamily::TxConfirmed)?, 0);
    drop(store);

    let store = Arc::new(RocksDbStore::open(datadir.join("txindex"))?);
    let writer = IndexWriter::open(Arc::clone(&store), 2)?;
    assert_eq!(writer.watermarks()?.script_live, None);
    Ok(())
}

// IDX-05
#[test]
fn rebuild_index_refuses_a_locked_data_dir_before_opening_backends() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = seeded_datadir(root.path())?;
    let lock = DataDirLock::acquire(&datadir)
        .map_err(|error| TestError::Assertion(format!("fixture lock must acquire: {error}")))?;

    let output = rebuild(&datadir)?;
    assert!(
        !output.status.success(),
        "a locked data directory must refuse the rebuild"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Cannot obtain a lock"),
        "refusal must name the data directory lock: {stderr}"
    );
    assert!(!datadir.join("txindex_rebuild_scratch").try_exists()?);
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    assert_eq!(count_rows(&store, ColumnFamily::ScriptLive)?, 3);
    assert_eq!(
        store.get(ColumnFamily::Funding, &[0xAA; 10])?.as_deref(),
        Some([0x01_u8, 0x02].as_slice())
    );
    drop(store);
    drop(lock);

    let output = rebuild(&datadir)?;
    parse_rebuild_report(&output)?;
    Ok(())
}

#[test]
fn rebuild_index_is_idempotent_on_a_reset_datadir() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = seeded_datadir(root.path())?;
    for _ in 0..2 {
        let output = rebuild(&datadir)?;
        parse_rebuild_report(&output)?;
    }
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    assert_eq!(count_rows(&store, ColumnFamily::ScriptLive)?, 0);
    Ok(())
}

fn snapshot_source(root: &Path) -> TestResult {
    use bitcoin_rs_chain::chain::{BlockTree, TransitionDomain, regtest_fixture};
    use bitcoin_rs_chain::events::ChainEventPublisher;
    use bitcoin_rs_chain::quarantine::ConsensusQuarantine;
    use bitcoin_rs_chain::{Chainstate, ChainstateParts, ValidationMode};
    use bitcoin_rs_consensus::ValidationEngine;
    use bitcoin_rs_consensus::primitives::Network;
    use bitcoin_rs_consensus::verify_block::RuleProfile;
    use bitcoin_rs_storage::block_body::IndexedBlockBodyStore;
    use bitcoin_rs_storage::pruning::{HistoryAccess, RetentionBudget};
    use bitcoin_rs_storage::utxo::UtxoSet;
    use bitcoin_rs_storage::utxo::stats::{CoinStats, CoinStatsListener};
    use bitcoin_rs_storage::{
        CoinStore, CommitAuthority, FlatFileBlockStore, KvDurableHeadStore, KvUndoStore,
        MandatoryRetention,
    };

    let network = Network::Regtest;
    let store = Arc::new(RocksDbStore::open(root.join("chainstate"))?);
    let coins = Arc::new(CoinStore::open(store.clone(), 1024 * 1024));
    let coin_stats = Arc::new(CoinStatsListener::new(CoinStats::default()));
    coins.track_coin_stats((*coin_stats).clone());
    let retention = Arc::new(RetentionRegistry::new());
    let files = Arc::new(FlatFileBlockStore::open(root)?);
    let bodies = IndexedBlockBodyStore::new(store.clone(), files);
    let mut chain = Chainstate::from_parts(ChainstateParts {
        network,
        block_tree: BlockTree::new(),
        restored_applied_tip: None,
        utxo: Arc::new(UtxoSet::new()),
        coin_stats,
        chain_events: Arc::new(ChainEventPublisher::detached(1)),
        block_body_store: Some(Arc::new(bodies)),
        undo_store: Arc::new(KvUndoStore::new(store.clone())),
        durable_head: Arc::new(KvDurableHeadStore::new(store.clone())),
        commit_authority: Arc::new(CommitAuthority::new(store, coins.clone())),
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
    });
    let genesis = BlockImage::from_local(network.genesis_block());
    let child = BlockImage::from_local(
        regtest_fixture::mined_regtest_child_at(genesis.block_hash(), 1).expect("regtest child"),
    );
    chain
        .apply_window(&[&genesis, &child])
        .expect("apply regtest blocks");
    chain
        .configure_checkpointing(root, Arc::default())
        .expect("checkpoint setup");
    chain
        .publish_checkpoint()
        .expect("publish checkpoint")
        .expect("generation");
    Ok(())
}

// RCV-09
#[test]
fn current_commands_require_exact_schema_before_backend_open_or_publication() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = seeded_datadir(root.path())?;
    snapshot_source(&datadir)?;
    let marker = datadir.join("CURRENT_SCHEMA");
    let out = root.path().join("export");
    let export = || {
        run_converter(&[
            "snapshot-export",
            "--datadir",
            datadir.to_string_lossy().as_ref(),
            "--network",
            "regtest",
            "--out",
            out.to_string_lossy().as_ref(),
            "--utxo-only",
        ])
    };
    let index = RocksDbStore::open(datadir.join("txindex"))?;
    let chain = RocksDbStore::open(datadir.join("chainstate"))?;
    let head = chain.get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?;
    assert!(head.is_some());
    for bytes in [b"09\n".as_slice(), b"9", b"9\r\n"] {
        fs::write(&marker, bytes)?;
        for output in [rebuild(&datadir)?, export()?] {
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "accepted marker {bytes:?}");
            assert!(stderr.contains("schema epoch"), "{stderr}");
            assert_eq!(fs::read(&marker)?, bytes);
            assert!(!out.try_exists()?);
            assert!(!datadir.join("txindex_rebuild_scratch").try_exists()?);
            assert_eq!(chain.get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?, head);
            assert_eq!(count_rows(&index, ColumnFamily::ScriptLive)?, 3);
        }
    }
    drop(index);
    drop(chain);
    fs::write(&marker, b"9\n")?;
    let output = export()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(out.join("manifest.json").is_file());
    parse_rebuild_report(&rebuild(&datadir)?)?;
    assert_eq!(fs::read(marker)?, b"9\n");
    Ok(())
}

#[test]
fn rebuild_index_refuses_an_unknown_epoch() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = seeded_datadir(root.path())?;
    for epoch in [8, 10] {
        fs::write(datadir.join("CURRENT_SCHEMA"), format!("{epoch}\n"))?;
        let output = rebuild(&datadir)?;
        assert!(!output.status.success(), "accepted epoch {epoch}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("epoch"),
            "refusal must name the epoch problem: {stderr}"
        );
        let store = RocksDbStore::open(datadir.join("txindex"))?;
        assert_eq!(count_rows(&store, ColumnFamily::ScriptLive)?, 3);
    }
    Ok(())
}

#[test]
fn rebuild_index_refuses_a_datadir_without_txindex() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = root.path().join("datadir");
    fs::create_dir_all(&datadir)?;
    fs::write(datadir.join("CURRENT_SCHEMA"), current_schema_bytes())?;
    let output = rebuild(&datadir)?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("txindex"),
        "refusal must name the missing namespace: {stderr}"
    );
    Ok(())
}

#[test]
fn rebuild_index_refuses_missing_current_schema() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = seeded_datadir(root.path())?;
    fs::remove_file(datadir.join("CURRENT_SCHEMA"))?;
    let output = rebuild(&datadir)?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("epoch"),
        "missing CURRENT_SCHEMA must be refused with epoch error: {stderr}"
    );
    Ok(())
}

#[test]
fn rebuild_index_refuses_empty_txindex_when_chainstate_engine_undetectable() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = root.path().join("datadir");
    fs::create_dir_all(datadir.join("txindex"))?;
    fs::write(datadir.join("CURRENT_SCHEMA"), current_schema_bytes())?;
    let output = rebuild(&datadir)?;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot detect storage engine"),
        "empty txindex without chainstate engine must refuse: {stderr}"
    );
    Ok(())
}

#[test]
fn rebuild_index_empty_txindex_follows_detected_chainstate_engine() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = root.path().join("datadir");
    fs::create_dir_all(datadir.join("txindex"))?;
    fs::create_dir_all(datadir.join("chainstate"))?;
    fs::write(datadir.join("CURRENT_SCHEMA"), current_schema_bytes())?;
    let cs_store = RocksDbStore::open(datadir.join("chainstate"))?;
    drop(cs_store);

    let output = rebuild(&datadir)?;
    let report = parse_rebuild_report(&output)?;
    assert_eq!(report.engine, "rocksdb");
    assert_eq!(report.format_version, 11);
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    let marker = store
        .get(ColumnFamily::UtxoMeta, &[0x00, b'V'])?
        .expect("format marker row");
    assert_eq!(marker.as_slice(), &[0x0b, 0x00, 0x00, 0x00]);
    let desc = store
        .get(
            ColumnFamily::IdxMeta,
            &bitcoin_rs_index::segment::meta_gen_key(bitcoin_rs_index::IndexCapability::TxLookup),
        )?
        .expect("generation descriptor in IdxMeta");
    assert!(!desc.is_empty());
    let idx_meta_marker = store.get(ColumnFamily::IdxMeta, &[0x00, b'V'])?;
    assert!(idx_meta_marker.is_none());
    let writer = IndexWriter::open(Arc::new(store), 2)?;
    assert_eq!(writer.watermarks()?.script_live, None);
    Ok(())
}

const BULK_GEN_ID: u64 = 1;

const PRUNE_HEIGHT: u32 = 3;

type CoinLedger = HashMap<([u8; 32], u32), (u64, Vec<u8>, u32, bool)>;

type RestoreSpec = ([u8; 32], u32, u64, Vec<u8>, bool, u32);

type CreatedCoin = (u64, FactsScript, u32, bool);

#[derive(Clone)]
struct FixtureBlock {
    height: u32,
    hash: [u8; 32],
    body: Vec<u8>,
    facts: CommittedBlock,
    undo: Vec<u8>,
}

fn push_compact_size(out: &mut Vec<u8>, value: usize) {
    let value = u64::try_from(value).expect("fixture size fits u64");
    assert!(value < 0xFD, "fixture count stays in one compact-size byte");
    out.push(u8::try_from(value).expect("fixture count fits u8"));
}

fn fixture_outputs(spec: &[(u64, Vec<u8>)]) -> Vec<bitcoin::TxOut> {
    spec.iter()
        .map(|(value, script)| bitcoin::TxOut {
            value: Amount::from_sat(*value),
            script_pubkey: ScriptBuf::from_bytes(script.clone()),
        })
        .collect()
}

fn coinbase_tx(tag: u8, outputs: &[(u64, Vec<u8>)]) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: bitcoin::OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![tag]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: fixture_outputs(outputs),
    }
}

fn spending_tx(prev: ([u8; 32], u32), witness: Witness, outputs: &[(u64, Vec<u8>)]) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: bitcoin::OutPoint {
                txid: bitcoin::Txid::from_byte_array(prev.0),
                vout: prev.1,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness,
        }],
        output: fixture_outputs(outputs),
    }
}

fn encode_undo(
    block_hash: [u8; 32],
    restores: &[RestoreSpec],
    block_inputs: &[bitcoin_rs_consensus::primitives::OutPoint],
) -> Vec<u8> {
    use bitcoin_rs_consensus::primitives::{Amount, OutPoint, Script, TxOut};
    use bitcoin_rs_storage::utxo::contract::{UndoBatch, UtxoAdd, encode_undo_record};
    let adds = restores
        .iter()
        .map(|(txid, vout, value, script, coinbase, height)| {
            UtxoAdd::new(
                OutPoint::new(Hash256::from_le_bytes(txid).into(), *vout),
                TxOut {
                    value: Amount::from_sat(*value),
                    script_pubkey: Script::from_bytes(script.clone()),
                },
                *coinbase,
                *height,
            )
        })
        .collect();
    encode_undo_record(
        &UndoBatch::from_parts(adds, Vec::new()),
        Hash256::from_le_bytes(&block_hash),
        block_inputs,
    )
    .expect("fixture undo record encodes")
}

struct BlockSpec {
    height: u32,
    parent: [u8; 32],
    nonce: u32,
    txs: Vec<Transaction>,
}

// PRJ-09
fn assemble_block(spec: BlockSpec, ledger: &mut CoinLedger) -> FixtureBlock {
    let BlockSpec {
        height,
        parent,
        nonce,
        txs,
    } = spec;
    let merkle_root =
        bitcoin::merkle_tree::calculate_root(txs.iter().map(bitcoin::Transaction::compute_txid))
            .map_or_else(
                || TxMerkleNode::from_byte_array([0u8; 32]),
                |root| TxMerkleNode::from_byte_array(root.to_byte_array()),
            );
    let header = bitcoin::block::Header {
        version: bitcoin::block::Version::ONE,
        prev_blockhash: BlockHash::from_byte_array(parent),
        merkle_root,
        time: height,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce,
    };
    let header_bytes = bitcoin::consensus::serialize(&header);
    assert_eq!(header_bytes.len(), 80);
    let hash = sha256d::Hash::hash(&header_bytes).to_byte_array();

    let mut body = Vec::new();
    body.extend_from_slice(&header_bytes);
    push_compact_size(&mut body, txs.len());
    let mut spans = Vec::with_capacity(txs.len());
    for tx in &txs {
        let encoded = bitcoin::consensus::serialize(tx);
        let start = body.len();
        body.extend_from_slice(&encoded);
        spans.push((start, encoded.len()));
    }

    let image = BlockImage::from_raw(Bytes::copy_from_slice(&body)).expect("fixture block parses");
    assert_eq!(image.block_hash().0.to_le_bytes(), hash);
    assert_eq!(&image.header_bytes()[..], header_bytes.as_slice());
    assert_eq!(
        image.header().merkle_root.to_le_bytes(),
        merkle_root.to_byte_array()
    );
    assert_eq!(image.tx_count(), txs.len());

    let mut created: HashMap<([u8; 32], u32), CreatedCoin> = HashMap::new();
    let mut restores: Vec<RestoreSpec> = Vec::new();
    let block_inputs = bitcoin_rs_storage::utxo::contract::block_image_input_outpoints(&image);
    let mut facts_txs = Vec::with_capacity(txs.len());
    for (tx, (start, len)) in txs.iter().zip(spans.iter()) {
        let txid = tx.compute_txid().to_byte_array();
        let is_coinbase = tx.is_coinbase();
        let mut inputs = Vec::new();
        if !is_coinbase {
            for input in &tx.input {
                let prev_txid = input.previous_output.txid.to_byte_array();
                let prev_vout = input.previous_output.vout;
                let (value, script, coin_height, coinbase) =
                    if let Some((value, script, coin_height, coinbase)) =
                        created.get(&(prev_txid, prev_vout))
                    {
                        (*value, script.clone(), *coin_height, *coinbase)
                    } else {
                        let (value, script, coin_height, coinbase) = ledger
                            .get(&(prev_txid, prev_vout))
                            .expect("fixture spends a known coin")
                            .clone();
                        restores.push((
                            prev_txid,
                            prev_vout,
                            value,
                            script.clone(),
                            coinbase,
                            coin_height,
                        ));
                        (
                            value,
                            FactsScript::copy_from_slice(&script),
                            coin_height,
                            coinbase,
                        )
                    };
                inputs.push(SpentPrevout {
                    txid: prev_txid,
                    vout: prev_vout,
                    value,
                    script,
                    height: coin_height,
                    coinbase,
                });
            }
        }
        let mut outputs = Vec::new();
        for (vout, output) in tx.output.iter().enumerate() {
            let vout = u32::try_from(vout).expect("fixture vout fits u32");
            let script = output.script_pubkey.as_bytes().to_vec();
            let value = output.value.to_sat();
            let script_bytes = FactsScript::copy_from_slice(&script);
            outputs.push(CreatedOutput {
                vout,
                value,
                script: script_bytes.clone(),
            });
            created.insert((txid, vout), (value, script_bytes, height, is_coinbase));
            ledger.insert((txid, vout), (value, script, height, is_coinbase));
        }
        facts_txs.push(TxFacts {
            txid,
            offset: u32::try_from(*start).expect("fixture offset fits u32"),
            len: u32::try_from(*len).expect("fixture length fits u32"),
            inputs,
            outputs,
        });
    }

    let undo = encode_undo(hash, &restores, &block_inputs);
    let decoded = decode_undo_record(&undo, Hash256::from_le_bytes(&hash), &block_inputs)
        .expect("fixture undo record decodes");
    assert_eq!(decoded.restores().len(), restores.len());
    assert!(decoded.removes().is_empty());
    for (add, (txid, vout, value, script, coinbase, coin_height)) in
        decoded.restores().iter().zip(restores.iter())
    {
        let decoded_txid = add.outpoint.txid;
        let decoded_vout = add.outpoint.vout;
        assert_eq!(decoded_txid.as_bytes(), txid);
        assert_eq!(decoded_vout, *vout);
        assert_eq!(add.txout.value.to_sat(), *value);
        assert_eq!(
            &Bytes::copy_from_slice(&add.txout.script_pubkey)[..],
            script
        );
        assert_eq!(add.coinbase, *coinbase);
        assert_eq!(add.height, *coin_height);
    }

    FixtureBlock {
        height,
        hash,
        body,
        facts: CommittedBlock {
            height,
            hash,
            parent_hash: parent,
            header: image.header_bytes(),
            txs: facts_txs,
        },
        undo,
    }
}

fn p2wpkh_script(tag: u8) -> Vec<u8> {
    let mut script = vec![0x00, 0x14];
    script.extend_from_slice(&[tag; 20]);
    script
}

fn p2pkh_script(tag: u8) -> Vec<u8> {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend_from_slice(&[tag; 20]);
    script.push(0x88);
    script.push(0xac);
    script
}

fn creating_chain() -> Vec<FixtureBlock> {
    let mut ledger = CoinLedger::new();
    let mut blocks = Vec::new();
    let mut parent = [0u8; 32];

    let coinbase = coinbase_tx(1, &[(50_000, p2wpkh_script(0xA1))]);
    let block = assemble_block(
        BlockSpec {
            height: 0,
            parent,
            nonce: 0,
            txs: vec![coinbase],
        },
        &mut ledger,
    );
    parent = block.hash;
    blocks.push(block);

    let coinbase = coinbase_tx(2, &[(50_000, p2pkh_script(0xB1))]);
    let coinbase_txid = coinbase.compute_txid().to_byte_array();
    let spend = spending_tx(
        (coinbase_txid, 0),
        Witness::new(),
        &[(49_000, p2pkh_script(0xB2))],
    );
    let block = assemble_block(
        BlockSpec {
            height: 1,
            parent,
            nonce: 1,
            txs: vec![coinbase, spend],
        },
        &mut ledger,
    );
    parent = block.hash;
    blocks.push(block);

    let coinbase = coinbase_tx(3, &[(50_000, p2wpkh_script(0xC1))]);
    let block = assemble_block(
        BlockSpec {
            height: 2,
            parent,
            nonce: 2,
            txs: vec![coinbase],
        },
        &mut ledger,
    );
    parent = block.hash;
    blocks.push(block);

    let coinbase = coinbase_tx(4, &[(50_000, p2pkh_script(0xD1))]);
    let coinbase_txid = coinbase.compute_txid().to_byte_array();
    let spend = spending_tx(
        (coinbase_txid, 0),
        Witness::from_slice(&[vec![0x30; 71], vec![0x02; 33]]),
        &[(49_500, p2pkh_script(0xD2))],
    );
    let block = assemble_block(
        BlockSpec {
            height: 3,
            parent,
            nonce: 3,
            txs: vec![coinbase, spend],
        },
        &mut ledger,
    );
    blocks.push(block);
    blocks
}

fn crossing_chain() -> Vec<FixtureBlock> {
    crossing_chain_and_ledger().0
}

fn crossing_chain_and_ledger() -> (Vec<FixtureBlock>, CoinLedger) {
    let mut ledger = CoinLedger::new();
    let mut blocks = Vec::new();
    let mut parent = [0u8; 32];

    let coinbase = coinbase_tx(11, &[(50_000, p2wpkh_script(0xE1))]);
    let coinbase_txid = coinbase.compute_txid().to_byte_array();
    let block = assemble_block(
        BlockSpec {
            height: 0,
            parent,
            nonce: 0,
            txs: vec![coinbase],
        },
        &mut ledger,
    );
    parent = block.hash;
    blocks.push(block);

    let coinbase = coinbase_tx(12, &[(50_000, p2pkh_script(0xE2))]);
    let spend = spending_tx(
        (coinbase_txid, 0),
        Witness::from_slice(&[vec![0x30; 72], vec![0x02; 33]]),
        &[(30_000, p2pkh_script(0xE3)), (19_000, p2wpkh_script(0xE4))],
    );
    let spend_txid = spend.compute_txid().to_byte_array();
    let block = assemble_block(
        BlockSpec {
            height: 1,
            parent,
            nonce: 1,
            txs: vec![coinbase, spend],
        },
        &mut ledger,
    );
    parent = block.hash;
    blocks.push(block);

    let coinbase = coinbase_tx(13, &[(50_000, p2wpkh_script(0xF1))]);
    let coinbase_txid = coinbase.compute_txid().to_byte_array();
    let external = spending_tx(
        (spend_txid, 0),
        Witness::new(),
        &[(29_000, p2pkh_script(0xF2))],
    );
    let same_block = spending_tx(
        (coinbase_txid, 0),
        Witness::new(),
        &[(49_000, p2wpkh_script(0xF3))],
    );
    let block = assemble_block(
        BlockSpec {
            height: 2,
            parent,
            nonce: 2,
            txs: vec![coinbase, external, same_block],
        },
        &mut ledger,
    );
    parent = block.hash;
    blocks.push(block);

    let coinbase = coinbase_tx(14, &[(50_000, p2pkh_script(0xF4))]);
    let block = assemble_block(
        BlockSpec {
            height: 3,
            parent,
            nonce: 3,
            txs: vec![coinbase],
        },
        &mut ledger,
    );
    blocks.push(block);
    (blocks, ledger)
}

fn prepare_datadir(root: &Path) -> TestResult<PathBuf> {
    let datadir = root.join("datadir");
    fs::create_dir_all(datadir.join("txindex"))?;
    fs::create_dir_all(datadir.join("blocks"))?;
    fs::write(datadir.join("CURRENT_SCHEMA"), current_schema_bytes())?;
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    drop(store);
    Ok(datadir)
}

fn write_chainstate(
    datadir: &Path,
    undo_blocks: &[&FixtureBlock],
    tip: Option<&FixtureBlock>,
    chain_blocks: &[&FixtureBlock],
) -> TestResult<()> {
    let store = RocksDbStore::open(datadir.join("chainstate"))?;
    let mut batch = store.new_batch();
    for block in undo_blocks {
        batch.put(
            ColumnFamily::UndoData,
            &block_undo_key(block.height, Hash256::from_le_bytes(&block.hash)),
            &block.undo,
        );
    }
    if let Some(tip) = tip {
        let chain_tx_count = chain_blocks
            .iter()
            .map(|block| u64::try_from(block.facts.txs.len()).expect("fits"))
            .sum();
        let head = DurableHead {
            commit_id: 1,
            height: tip.height,
            tip: Hash256::from_le_bytes(&tip.hash),
            chain_tx_count,
            body_extent: None,
            undo_extent: Some((tip.height, Hash256::from_le_bytes(&tip.hash))),
        };
        batch.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &head.encode());
    }
    store.write_durable(batch)?;
    drop(store);
    Ok(())
}

fn write_block_records(datadir: &Path, records: &[&FixtureBlock]) -> TestResult<()> {
    let store = bitcoin_rs_storage::FlatFileBlockStore::open(datadir)?;
    for block in records {
        store.append(block.height, block.hash, &block.body)?;
    }
    drop(store);
    Ok(())
}

fn coverage_for(blocks: &[FixtureBlock]) -> Coverage {
    let first = blocks.first().expect("fixture chain is not empty");
    let last = blocks.last().expect("fixture chain is not empty");
    Coverage::new(first.height, last.height, last.hash)
}

fn hash_cf_entry(hasher: &mut Sha256, key: &[u8], value: &[u8]) {
    hasher.update(u32::try_from(key.len()).expect("fits").to_le_bytes());
    hasher.update(key);
    hasher.update(u32::try_from(value.len()).expect("fits").to_le_bytes());
    hasher.update(value);
}

fn family_digest(store: &RocksDbStore, cf: ColumnFamily, gen_id: u64) -> [u8; 32] {
    let start = gen_id.to_be_bytes();
    let end = gen_id.saturating_add(1).to_be_bytes();
    let mut hasher = Sha256::new();
    let snapshot = store.snapshot().expect("snapshot");
    let iter = snapshot.iter_prefix(cf, &start).expect("prefix scan");
    for item in iter {
        let (key, value) = item.expect("scan row");
        if key.as_slice() >= end.as_slice() {
            break;
        }
        hash_cf_entry(&mut hasher, &key, &value);
    }
    hasher.finalize().into()
}

struct Reference {
    store: RocksDbStore,
    _dir: tempfile::TempDir,
}

fn bulk_reference(blocks: &[FixtureBlock]) -> TestResult<Reference> {
    let dir = tempfile::tempdir()?;
    let scratch = tempfile::tempdir()?;
    let store = RocksDbStore::open(dir.path())?;
    let facts = blocks
        .iter()
        .map(|block| block.facts.clone())
        .collect::<Vec<_>>();
    let builder = BulkSegmentBuilder::new(
        std::sync::Arc::new(bitcoin_rs_storage::budget::UnboundedBudget),
        None,
        scratch.path().to_path_buf(),
    );
    builder
        .build_and_ingest(&store, BULK_GEN_ID, &facts)
        .map_err(|error| TestError::Assertion(error.to_string()))?;
    Ok(Reference { store, _dir: dir })
}

fn live_reference(blocks: &[FixtureBlock]) -> TestResult<Reference> {
    let dir = tempfile::tempdir()?;
    let scratch = tempfile::tempdir()?;
    let store = RocksDbStore::open(dir.path())?;
    let mut state = TailWriterState::new();
    for block in blocks {
        let mut batch = store.new_batch();
        append_tail_block(&mut batch, &block.facts, &mut state)?;
        store.write_durable(batch)?;
    }
    seal_tail_generation(
        &store,
        BULK_GEN_ID,
        coverage_for(blocks).last_height,
        IndexCapabilities::ALL,
        scratch.path(),
    )?;
    Ok(Reference { store, _dir: dir })
}

const GENERATION_FAMILIES: [ColumnFamily; 6] = [
    ColumnFamily::TxDir,
    ColumnFamily::ScriptDict,
    ColumnFamily::ScriptPost,
    ColumnFamily::SpendDir,
    ColumnFamily::ScriptStats,
    ColumnFamily::Filters,
];

fn assert_generation_matches(converter: &RocksDbStore, reference: &RocksDbStore) {
    for cf in GENERATION_FAMILIES {
        assert_eq!(
            family_digest(converter, cf, BULK_GEN_ID),
            family_digest(reference, cf, BULK_GEN_ID),
            "family {cf:?} differs between the converter rebuild and the reference build"
        );
    }
}

fn assert_descriptors(store: &RocksDbStore, blocks: &[FixtureBlock]) -> TestResult<()> {
    let coverage = coverage_for(blocks);
    let expected = IndexGeneration::encode_meta_value(&GenerationDescriptor {
        gen_id: BULK_GEN_ID,
        coverage,
        tail: TailDescriptor {
            tail_lo: coverage.last_height.saturating_add(1),
            tail_hi: coverage.last_height,
            tail_hash: coverage.last_hash,
        },
    });
    for capability in IndexCapability::ALL {
        let actual = store
            .get(ColumnFamily::IdxMeta, &meta_gen_key(capability))?
            .expect("generation descriptor");
        assert_eq!(actual, expected, "descriptor for {capability:?}");
    }
    Ok(())
}

fn rebuild(datadir: &Path) -> TestResult<Output> {
    Ok(run_converter(&[
        "rebuild-index",
        "--datadir",
        datadir.to_string_lossy().as_ref(),
    ])?)
}

// PRJ-09
#[test]
fn rebuild_index_refuses_a_block_without_its_undo_row() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = prepare_datadir(root.path())?;
    let blocks = crossing_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    let undo_blocks = refs
        .iter()
        .copied()
        .enumerate()
        .filter(|(index, _)| *index != 1)
        .map(|(_, block)| block)
        .collect::<Vec<_>>();
    write_chainstate(&datadir, &undo_blocks, refs.last().copied(), &refs)?;
    write_block_records(&datadir, &refs)?;
    let scratch = datadir.join("txindex_rebuild_scratch");
    let stale_run = scratch.join("run-previous");
    fs::create_dir_all(&stale_run)?;
    let sentinel = stale_run.join("keep");
    fs::write(&sentinel, b"prior run")?;

    let output = rebuild(&datadir)?;
    assert!(
        !output.status.success(),
        "a missing undo row must abort the rebuild"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no undo row"),
        "refusal must name the missing undo row: {stderr}"
    );
    assert!(
        stderr.contains("staging") && stderr.contains("not reset"),
        "{stderr}"
    );
    assert_eq!(fs::read(&sentinel)?, b"prior run");
    assert_eq!(fs::read_dir(&scratch)?.count(), 1);
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    parse_rebuild_report(&rebuild(&datadir)?)?;
    assert_eq!(fs::read(sentinel)?, b"prior run");
    assert_eq!(fs::read_dir(scratch)?.count(), 1);
    Ok(())
}

// IDX-05
#[test]
fn rebuild_index_refuses_a_body_not_bound_to_its_header() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = seeded_datadir(root.path())?;
    let mut blocks = crossing_chain();
    let block = &mut blocks[2];
    let mut body: bitcoin::Block = bitcoin::consensus::deserialize(&block.body)
        .map_err(|error| TestError::Assertion(format!("fixture block must decode: {error}")))?;
    body.txdata[1].output[0].value = Amount::from_sat(28_999);
    block.body = bitcoin::consensus::serialize(&body);
    let refs = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    write_block_records(&datadir, &refs)?;

    let output = run_converter(&[
        "rebuild-index",
        "--datadir",
        datadir.to_string_lossy().as_ref(),
        "--budget-mb",
        "0",
    ])?;
    assert!(!output.status.success());
    assert!(!datadir.join("txindex_rebuild_scratch").try_exists()?);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid transaction commitment"),
        "refusal must identify the invalid commitment: {stderr}"
    );
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    assert_eq!(
        store.get(ColumnFamily::Funding, &[0xAA; 10])?.as_deref(),
        Some([0x01_u8, 0x02].as_slice())
    );
    Ok(())
}

// PRJ-09
#[test]
fn rebuild_index_refuses_a_truncated_block_record() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = prepare_datadir(root.path())?;
    let blocks = creating_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    write_block_records(&datadir, &refs)?;

    let path = datadir.join("blocks").join("blk00000.dat");
    let mut bytes = fs::read(&path)?;
    let len = bytes.len();
    bytes.truncate(len - 3);
    fs::write(&path, bytes)?;

    let output = rebuild(&datadir)?;
    assert!(
        !output.status.success(),
        "a truncated block record must abort the rebuild"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("truncated"),
        "refusal must name the truncation: {stderr}"
    );
    Ok(())
}

// PRJ-09
#[test]
fn rebuild_index_refuses_an_oversize_block_record() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = prepare_datadir(root.path())?;
    let blocks = creating_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    write_block_records(&datadir, &refs)?;

    let path = datadir.join("blocks").join("blk00000.dat");
    let mut bytes = fs::read(&path)?;
    bytes[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    fs::write(&path, bytes)?;

    let output = rebuild(&datadir)?;
    assert!(
        !output.status.success(),
        "an oversize block record must abort the rebuild"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("record limit"),
        "refusal must name the record limit: {stderr}"
    );
    Ok(())
}

// PRJ-05, PRJ-09
#[test]
fn rebuild_index_excludes_orphan_blocks() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = prepare_datadir(root.path())?;
    let blocks = crossing_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    let mut orphan_ledger = CoinLedger::new();
    let orphan = assemble_block(
        BlockSpec {
            height: 1,
            parent: blocks[0].hash,
            nonce: 1000,
            txs: vec![coinbase_tx(99, &[(7_000, p2pkh_script(0x99))])],
        },
        &mut orphan_ledger,
    );
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    let records = vec![refs[0], refs[1], &orphan, refs[2], refs[3]];
    write_block_records(&datadir, &records)?;

    let output = rebuild(&datadir)?;
    parse_rebuild_report(&output)?;
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    let reference = bulk_reference(&blocks)?;
    assert_generation_matches(&store, &reference.store);
    assert_descriptors(&store, &blocks)?;
    Ok(())
}

fn assert_directory_error_preserves_index(datadir: &Path, name: &str) -> TestResult {
    let output = rebuild(datadir)?;
    assert_eq!(output.status.code(), Some(1), "ignored unreadable {name}");
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    assert_eq!(
        store.get(ColumnFamily::Funding, &[0xAA; 10])?.as_deref(),
        Some([0x01_u8, 0x02].as_slice())
    );
    drop(store);
    fs::remove_file(datadir.join(name))?;
    let report = parse_rebuild_report(&rebuild(datadir)?)?;
    assert_eq!(family_removed(&report, "funding"), 1);
    Ok(())
}

// IDX-05, PRJ-09
#[test]
fn rebuild_index_refuses_a_file_in_place_of_an_input_directory() -> TestResult {
    for name in ["blocks", "chainstate"] {
        let root = tempfile::tempdir()?;
        let datadir = seeded_datadir(root.path())?;
        fs::write(datadir.join(name), b"occupied")?;
        assert_directory_error_preserves_index(&datadir, name)?;
    }
    Ok(())
}

// IDX-05, PRJ-09
#[cfg(unix)]
#[test]
fn rebuild_index_refuses_a_dangling_link_to_an_input_directory() -> TestResult {
    for name in ["blocks", "chainstate"] {
        let root = tempfile::tempdir()?;
        let datadir = seeded_datadir(root.path())?;
        std::os::unix::fs::symlink("missing-volume", datadir.join(name))?;
        assert_directory_error_preserves_index(&datadir, name)?;
    }
    Ok(())
}

// IDX-05, PRJ-09
#[test]
fn rebuild_index_rejects_ambiguous_block_file_names_before_reset() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = seeded_datadir(root.path())?;
    let blocks = crossing_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    write_block_records(&datadir, &refs)?;
    let dir = datadir.join("blocks");
    let original = fs::read(dir.join("blk00000.dat"))?;
    for (name, bytes) in [
        ("blk000000.dat", original.as_slice()),
        ("blk01.dat", original.as_slice()),
        ("blk4294967296.dat", &[]),
    ] {
        let path = dir.join(name);
        fs::write(&path, bytes)?;
        let output = rebuild(&datadir)?;
        assert_eq!(output.status.code(), Some(1), "accepted {name}");
        fs::remove_file(path)?;
    }
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    assert_eq!(
        store.get(ColumnFamily::Funding, &[0xAA; 10])?.as_deref(),
        Some([0x01_u8, 0x02].as_slice())
    );
    drop(store);
    let report = parse_rebuild_report(&rebuild(&datadir)?)?;
    assert_eq!(family_removed(&report, "funding"), 1);
    Ok(())
}

// PRJ-05, PRJ-09
#[test]
fn rebuild_index_seeks_across_sparse_block_files_in_chain_order() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = prepare_datadir(root.path())?;
    let blocks = crossing_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    for (name, order) in [("blk00007.dat", [0, 3]), ("blk100000.dat", [2, 1])] {
        let mut file = Vec::new();
        for index in order {
            let block = refs[index];
            file.extend(bitcoin_rs_storage::encode_block_record(
                block.height,
                block.hash,
                &block.body,
            )?);
        }
        fs::write(datadir.join("blocks").join(name), file)?;
    }

    parse_rebuild_report(&rebuild(&datadir)?)?;
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    let reference = bulk_reference(&blocks)?;
    assert_generation_matches(&store, &reference.store);
    assert_descriptors(&store, &blocks)?;
    Ok(())
}

// PRJ-05, PRJ-09
#[test]
fn rebuild_index_matches_the_bulk_generation_for_the_same_chain() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = prepare_datadir(root.path())?;
    let blocks = crossing_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    write_block_records(&datadir, &refs)?;

    let output = rebuild(&datadir)?;
    parse_rebuild_report(&output)?;
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    let reference = bulk_reference(&blocks)?;
    assert_generation_matches(&store, &reference.store);
    assert_descriptors(&store, &blocks)?;
    Ok(())
}

fn bulk_owned_row_counts(store: &RocksDbStore) -> TestResult<Vec<u64>> {
    GENERATION_FAMILIES
        .into_iter()
        .chain([ColumnFamily::IdxMeta])
        .map(|cf| count_rows(store, cf))
        .collect()
}

// IDX-05, PRJ-05, PRJ-09
#[test]
fn rebuild_index_generation_opens_on_the_node_path_without_writes() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = prepare_datadir(root.path())?;
    let blocks = crossing_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    write_block_records(&datadir, &refs)?;

    let output = rebuild(&datadir)?;
    parse_rebuild_report(&output)?;

    let store = Arc::new(RocksDbStore::open(datadir.join("txindex"))?);
    let before = bulk_owned_row_counts(&store)?;

    let scratch = tempfile::tempdir()?;
    let open = open_derived_index_store_with_scratch(
        Arc::clone(&store),
        DEFAULT_BATCH_LIMITS,
        BULK_GEN_ID,
        scratch.path().to_path_buf(),
    )
    .map_err(|error| TestError::Assertion(error.to_string()))?;
    let (_fence, marks) = open.writer().fenced_watermarks()?;

    let coverage = coverage_for(&blocks);
    let tip = IndexWatermark {
        height: coverage.last_height,
        hash: coverage.last_hash,
    };
    assert_eq!(
        marks.tx_lookup,
        Some(tip),
        "tx_lookup must sit at the rebuilt tip"
    );
    assert_eq!(
        marks.script_history,
        Some(tip),
        "script_history must sit at the rebuilt tip"
    );
    assert_eq!(
        marks.compact_filters,
        Some(tip),
        "compact_filters must sit at the rebuilt tip"
    );

    let after = bulk_owned_row_counts(&store)?;
    assert_eq!(
        after, before,
        "opening the rebuilt index must write no bulk-owned or IdxMeta rows"
    );
    Ok(())
}

fn prunable_chain() -> TestResult<Vec<FixtureBlock>> {
    let (mut blocks, mut ledger) = crossing_chain_and_ledger();
    let replaced = blocks
        .pop()
        .ok_or_else(|| TestError::Assertion("the crossing chain is empty".to_owned()))?;
    let mut below_frontier = vec![
        (blocks[1].facts.txs[1].txid, 1),
        (blocks[2].facts.txs[1].txid, 0),
    ]
    .into_iter();
    while let Some(parent) = blocks.last() {
        let height = parent.height + 1;
        if height > PRUNE_HEIGHT + CORE_REORG_SAFETY_MARGIN {
            break;
        }
        let mut txs = vec![if height == replaced.height {
            coinbase_tx(14, &[(50_000, p2pkh_script(0xF4))])
        } else {
            coinbase_tx(
                u8::try_from(height % 256)?,
                &[(50_000 + u64::from(height), p2wpkh_script(0xA2))],
            )
        }];
        if height >= PRUNE_HEIGHT
            && let Some(prev) = below_frontier.next()
        {
            txs.push(spending_tx(
                prev,
                Witness::new(),
                &[(10_000 + u64::from(height), p2wpkh_script(0xA3))],
            ));
        }
        let block = assemble_block(
            BlockSpec {
                height,
                parent: parent.hash,
                nonce: height,
                txs,
            },
            &mut ledger,
        );
        blocks.push(block);
    }
    Ok(blocks)
}

struct PrunedDatadir {
    datadir: PathBuf,
    blocks: Vec<FixtureBlock>,
    frontier: u32,
}

fn pruned_datadir(root: &Path) -> TestResult<PrunedDatadir> {
    let datadir = prepare_datadir(root)?;
    let blocks = prunable_chain()?;
    let all = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&datadir, &all, all.last().copied(), &all)?;
    write_block_records(&datadir, &all)?;
    let tip = blocks.last().expect("fixture has a tip");
    let chainstate = RocksDbStore::open(datadir.join("chainstate"))?;
    let block_files = bitcoin_rs_storage::FlatFileBlockStore::open(&datadir)?;
    prune_to_height(
        &chainstate,
        &block_files,
        &Arc::new(RetentionRegistry::new()),
        tip.height,
        tip.height,
        PRUNE_HEIGHT,
        |_| Ok(()),
    )?;
    let frontier = load_executed_frontier(&chainstate)?
        .expect("the pruner records its executed frontier")
        .height();
    drop((chainstate, block_files));
    assert!(
        frontier > 1,
        "the spend at height 1 must lie below the frontier"
    );
    Ok(PrunedDatadir {
        datadir,
        blocks,
        frontier,
    })
}

// IDX-05, PRJ-09
#[test]
fn pruned_rebuild_starts_at_the_executed_prune_frontier() -> TestResult {
    let root = tempfile::tempdir()?;
    let PrunedDatadir {
        datadir,
        blocks,
        frontier,
    } = pruned_datadir(root.path())?;
    let tip = blocks.last().expect("fixture has a tip");
    let archive = fs::read(datadir.join("blocks").join("blk00000.dat"))?;
    for block in blocks.iter().filter(|block| block.height < frontier) {
        assert!(
            archive
                .windows(block.body.len())
                .any(|record| record == block.body.as_slice()),
            "pruned block {} must stay in the archive",
            block.height
        );
    }

    parse_rebuild_report(&rebuild(&datadir)?)?;
    let store = Arc::new(RocksDbStore::open(datadir.join("txindex"))?);
    let mut writer = IndexWriter::open(Arc::clone(&store), BULK_GEN_ID)?;
    let (_, marks) = writer.fenced_watermarks()?;
    let expected = Some(IndexWatermark {
        height: tip.height,
        hash: tip.hash,
    });
    assert_eq!(marks.tx_lookup, expected);
    assert_eq!(marks.script_history, expected);
    assert_eq!(marks.compact_filters, None);
    assert_eq!(
        store.get(
            ColumnFamily::IdxMeta,
            &meta_gen_key(IndexCapability::CompactFilters),
        )?,
        None
    );
    assert_eq!(count_rows(&store, ColumnFamily::Filters)?, 0);
    use bitcoin_rs_index::IndexReader as _;

    let snapshot = writer.snapshot()?;
    assert!(!snapshot.capability_published(IndexCapability::CompactFilters)?);
    assert_eq!(
        snapshot.capability_floor(IndexCapability::TxLookup)?,
        frontier
    );
    assert_eq!(
        snapshot.capability_floor(IndexCapability::ScriptHistory)?,
        frontier
    );
    let limit = bitcoin_rs_storage::PrefixScanLimit {
        max_rows: 100,
        max_bytes: 1_000_000,
    };
    let mut spends_below_frontier = Vec::new();
    for block in &blocks {
        for tx in &block.facts.txs {
            let rows =
                snapshot.transaction_rows(&Txid::from(Hash256::from_le_bytes(&tx.txid)), limit)?;
            assert!(rows.complete);
            let heights = rows
                .rows
                .iter()
                .map(|row| row.row.height())
                .collect::<Vec<_>>();
            let covered = if block.height >= frontier {
                vec![block.height]
            } else {
                Vec::new()
            };
            assert_eq!(heights, covered, "rows for block {}", block.height);
            if block.height < frontier {
                continue;
            }
            for input in tx.inputs.iter().filter(|input| input.height < frontier) {
                let outpoint = OutPoint::new(Txid(Hash256::from_le_bytes(&input.txid)), input.vout);
                let rows = snapshot.spending_rows(&outpoint, limit)?;
                assert!(rows.complete);
                let heights = rows
                    .rows
                    .iter()
                    .map(|row| row.row.height())
                    .collect::<Vec<_>>();
                assert_eq!(
                    heights,
                    vec![block.height],
                    "spend rows for a coin from height {}",
                    input.height
                );
                spends_below_frontier.push(block.height);
            }
        }
    }
    assert_eq!(
        spends_below_frontier,
        vec![frontier, frontier + 1],
        "the fixture spends coins from below the frontier in the frontier block and the block above it"
    );
    Ok(())
}

// IDX-05
#[test]
fn pruned_rebuild_refuses_a_missing_block_at_the_frontier() -> TestResult {
    let root = tempfile::tempdir()?;
    let PrunedDatadir {
        datadir,
        blocks,
        frontier,
    } = pruned_datadir(root.path())?;
    let blocks_dir = datadir.join("blocks");
    fs::remove_dir_all(&blocks_dir)?;
    fs::create_dir(&blocks_dir)?;
    let above = blocks
        .iter()
        .filter(|block| block.height > frontier)
        .collect::<Vec<_>>();
    write_block_records(&datadir, &above)?;

    let output = rebuild(&datadir)?;
    assert!(
        !output.status.success(),
        "a missing canonical block at the frontier must abort the rebuild"
    );
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    assert!(
        bulk_owned_row_counts(&store)?.iter().all(|rows| *rows == 0),
        "the refused rebuild must publish no index rows"
    );
    drop(store);

    let at_frontier = blocks
        .iter()
        .find(|block| block.height == frontier)
        .expect("the frontier lies inside the fixture chain");
    write_block_records(&datadir, &[at_frontier])?;
    parse_rebuild_report(&rebuild(&datadir)?)?;
    Ok(())
}

// IDX-05
#[test]
fn pruned_rebuild_refuses_a_frontier_above_the_durable_head() -> TestResult {
    let root = tempfile::tempdir()?;
    let PrunedDatadir {
        datadir,
        blocks,
        frontier,
    } = pruned_datadir(root.path())?;
    let below = blocks
        .iter()
        .filter(|block| block.height < frontier)
        .collect::<Vec<_>>();
    write_chainstate(&datadir, &below, below.last().copied(), &below)?;

    let output = rebuild(&datadir)?;
    assert!(
        !output.status.success(),
        "an executed prune frontier above the durable head must abort the rebuild"
    );
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    assert!(
        bulk_owned_row_counts(&store)?.iter().all(|rows| *rows == 0),
        "the refused rebuild must publish no index rows"
    );
    Ok(())
}

// PRJ-05
#[test]
fn rebuild_index_matches_the_live_tail_and_seal_generation() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = prepare_datadir(root.path())?;
    let blocks = creating_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    write_block_records(&datadir, &refs)?;

    let output = rebuild(&datadir)?;
    parse_rebuild_report(&output)?;
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    let reference = live_reference(&blocks)?;
    assert_generation_matches(&store, &reference.store);
    Ok(())
}

// PRJ-05, PRJ-09
#[test]
fn rebuild_index_replaces_stale_generations_instead_of_overlaying() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = prepare_datadir(root.path())?;
    let blocks = crossing_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    write_block_records(&datadir, &refs)?;

    let stale_key = [BULK_GEN_ID.to_be_bytes().as_slice(), &[0xDE, 0xAD]].concat();
    {
        let store = RocksDbStore::open(datadir.join("txindex"))?;
        let mut batch = store.new_batch();
        for cf in GENERATION_FAMILIES {
            batch.put(cf, &stale_key, b"stale");
        }
        batch.put(ColumnFamily::IdxMeta, b"gen/stale", b"stale");
        store.write_durable(batch)?;
    }

    let mut expected = vec![(ColumnFamily::UtxoMeta, 0), (ColumnFamily::IdxMeta, 1)];
    expected.extend(GENERATION_FAMILIES.map(|cf| (cf, 1)));
    for _ in 0..2 {
        let output = rebuild(&datadir)?;
        let report = parse_rebuild_report(&output)?;
        let store = RocksDbStore::open(datadir.join("txindex"))?;
        for (cf, rows) in &mut expected {
            assert_eq!(family_removed(&report, cf.name()), *rows, "{cf:?}");
            *rows = count_rows(&store, *cf)?;
        }
        for cf in GENERATION_FAMILIES {
            assert!(store.get(cf, &stale_key)?.is_none(), "{cf:?}");
        }
        assert!(store.get(ColumnFamily::IdxMeta, b"gen/stale")?.is_none());
        let reference = bulk_reference(&blocks)?;
        assert_generation_matches(&store, &reference.store);
        assert_descriptors(&store, &blocks)?;
    }
    Ok(())
}

const WIDE_OUTPUTS: u32 = 40_000;

fn wide_chain() -> Vec<FixtureBlock> {
    let mut ledger = CoinLedger::new();
    let genesis = assemble_block(
        BlockSpec {
            height: 0,
            parent: [0u8; 32],
            nonce: 0,
            txs: vec![coinbase_tx(6, &[(50_000, p2wpkh_script(0xE1))])],
        },
        &mut ledger,
    );
    let outputs = (0..WIDE_OUTPUTS)
        .map(|i| {
            (
                1_000 + u64::from(i),
                p2wpkh_script(u8::try_from(i % 256).expect("byte")),
            )
        })
        .collect::<Vec<_>>();
    let wide = assemble_block(
        BlockSpec {
            height: 1,
            parent: genesis.hash,
            nonce: 1,
            txs: vec![coinbase_tx(7, &outputs)],
        },
        &mut ledger,
    );
    vec![genesis, wide]
}

#[test]
fn rebuild_index_spills_under_a_one_mib_budget_and_matches_unbounded() -> TestResult {
    let tight_root = tempfile::tempdir()?;
    let tight = prepare_datadir(tight_root.path())?;
    let blocks = wide_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&tight, &refs, refs.last().copied(), &refs)?;
    write_block_records(&tight, &[refs[1], refs[0]])?;
    let output = run_converter(&[
        "rebuild-index",
        "--datadir",
        tight.to_string_lossy().as_ref(),
        "--budget-mb",
        "1",
    ])?;
    let tight_report = parse_rebuild_report(&output)?;
    assert!(
        tight_report.budget_refusals > 0,
        "a 1 MiB budget over a >1 MiB row set must refuse reservations and spill runs: {tight_report:?}"
    );

    let wide_root = tempfile::tempdir()?;
    let wide = prepare_datadir(wide_root.path())?;
    write_chainstate(&wide, &refs, refs.last().copied(), &refs)?;
    write_block_records(&wide, &refs)?;
    let output = run_converter(&[
        "rebuild-index",
        "--datadir",
        wide.to_string_lossy().as_ref(),
        "--budget-mb",
        "1024",
    ])?;
    let wide_report = parse_rebuild_report(&output)?;
    assert_eq!(wide_report.budget_refusals, 0);

    let tight_store = RocksDbStore::open(tight.join("txindex"))?;
    let wide_store = RocksDbStore::open(wide.join("txindex"))?;
    assert_generation_matches(&tight_store, &wide_store);
    Ok(())
}

#[cfg(unix)]
#[test]
fn rebuild_index_refuses_symlinked_txindex_before_any_wipe() -> TestResult {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir()?;
    let victim = root.path().join("victim");
    fs::create_dir_all(&victim)?;
    let store = RocksDbStore::open(&victim)?;
    let mut batch = store.new_batch();
    batch.put(ColumnFamily::Funding, &[0xAA; 10], &[0x01, 0x02]);
    store.write_durable(batch)?;
    drop(store);
    let datadir = root.path().join("datadir");
    fs::create_dir_all(&datadir)?;
    fs::write(datadir.join("CURRENT_SCHEMA"), current_schema_bytes())?;
    symlink(&victim, datadir.join("txindex"))?;
    let output = rebuild(&datadir)?;
    assert!(
        !output.status.success(),
        "a symlinked txindex namespace must abort the rebuild"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("symlink"),
        "refusal must name the symlinked namespace: {stderr}"
    );
    let store = RocksDbStore::open(&victim)?;
    let Some(value) = store.get(ColumnFamily::Funding, &[0xAA; 10])? else {
        return Err(TestError::Assertion(
            "refused rebuild wiped the symlink target".to_owned(),
        ));
    };
    assert_eq!(value.as_slice(), &[0x01, 0x02]);
    Ok(())
}

#[test]
fn rebuild_index_corrupt_source_leaves_existing_index_intact() -> TestResult {
    let root = tempfile::tempdir()?;
    let datadir = prepare_datadir(root.path())?;
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    let mut batch = store.new_batch();
    batch.put(ColumnFamily::Funding, &[0xCC; 10], &[0x07, 0x08]);
    store.write_durable(batch)?;
    drop(store);
    let blocks = creating_chain();
    let refs = blocks.iter().collect::<Vec<_>>();
    write_chainstate(&datadir, &refs, refs.last().copied(), &refs)?;
    write_block_records(&datadir, &refs)?;
    let path = datadir.join("blocks").join("blk00000.dat");
    let mut bytes = fs::read(&path)?;
    let stored_len = u32::from_le_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]);
    let second_record = 48 + usize::try_from(stored_len)?;
    bytes[second_record] = b'X';
    fs::write(&path, bytes)?;
    let output = rebuild(&datadir)?;
    assert!(
        !output.status.success(),
        "a corrupt block record must abort the rebuild"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("magic"),
        "refusal must name the bad magic: {stderr}"
    );
    let store = RocksDbStore::open(datadir.join("txindex"))?;
    let Some(value) = store.get(ColumnFamily::Funding, &[0xCC; 10])? else {
        return Err(TestError::Assertion(
            "aborted rebuild wiped the live index".to_owned(),
        ));
    };
    assert_eq!(value.as_slice(), &[0x07, 0x08]);
    Ok(())
}

#[cfg(target_os = "linux")]
const LONG_CHAIN_BLOCKS: u32 = 100;

#[cfg(target_os = "linux")]
const SHORT_CHAIN_BLOCKS: u32 = 8;

#[cfg(target_os = "linux")]
const CHAIN_OUTPUTS_PER_BLOCK: u32 = 1_000;

#[cfg(target_os = "linux")]
const CHAIN_SCRIPT_LEN: usize = 512;

#[cfg(target_os = "linux")]
const CHAIN_PEAK_SLACK_KB: u64 = 24 * 1024;

#[cfg(target_os = "linux")]
fn chain_script() -> Vec<u8> {
    vec![0x42; CHAIN_SCRIPT_LEN]
}

#[cfg(target_os = "linux")]
fn uniform_chain(blocks: u32) -> TestResult<Vec<FixtureBlock>> {
    let mut ledger = CoinLedger::new();
    let mut out = Vec::new();
    let mut parent = [0u8; 32];
    for height in 0..blocks {
        let tag = u8::try_from(height % 256)?;
        let outputs = (0..CHAIN_OUTPUTS_PER_BLOCK)
            .map(|i| (1_000 + u64::from(i), chain_script()))
            .collect::<Vec<_>>();
        let block = assemble_block(
            BlockSpec {
                height,
                parent,
                nonce: height,
                txs: vec![coinbase_tx(tag, &outputs)],
            },
            &mut ledger,
        );
        parent = block.hash;
        out.push(block);
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn timed_rebuild_peak(datadir: &Path) -> TestResult<(RebuildIndexReport, u64)> {
    let bin = env!("CARGO_BIN_EXE_bitcoin-rs-storage-convert");
    let output = std::process::Command::new("/usr/bin/time")
        .args([
            "-v",
            bin,
            "rebuild-index",
            "--datadir",
            datadir.to_string_lossy().as_ref(),
            "--budget-mb",
            "1",
        ])
        .output()?;
    if !output.status.success() {
        return Err(TestError::Assertion(format!(
            "rebuild-index failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    let report: RebuildIndexReport = sonic_rs::from_slice(&output.stdout)?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut peak = None;
    for line in stderr.lines() {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim() == "Maximum resident set size (kbytes)" {
                peak = value
                    .split_whitespace()
                    .next()
                    .and_then(|text| text.parse::<u64>().ok());
            }
        }
    }
    let Some(peak) = peak else {
        return Err(TestError::Assertion(
            "time reported no peak resident set size".to_owned(),
        ));
    };
    Ok((report, peak))
}

#[cfg(target_os = "linux")]
#[test]
fn rebuild_index_long_chain_peak_stays_near_short_chain_peak() -> TestResult {
    let short_root = tempfile::tempdir()?;
    let short_dir = prepare_datadir(short_root.path())?;
    let short_blocks = uniform_chain(SHORT_CHAIN_BLOCKS)?;
    let short_refs = short_blocks.iter().collect::<Vec<_>>();
    write_chainstate(
        &short_dir,
        &short_refs,
        short_refs.last().copied(),
        &short_refs,
    )?;
    write_block_records(&short_dir, &short_refs)?;
    let (_, short_peak) = timed_rebuild_peak(&short_dir)?;
    let long_root = tempfile::tempdir()?;
    let long_dir = prepare_datadir(long_root.path())?;
    let long_blocks = uniform_chain(LONG_CHAIN_BLOCKS)?;
    let long_refs = long_blocks.iter().collect::<Vec<_>>();
    write_chainstate(&long_dir, &long_refs, long_refs.last().copied(), &long_refs)?;
    write_block_records(&long_dir, &long_refs)?;
    let (long_report, long_peak) = timed_rebuild_peak(&long_dir)?;
    assert!(
        long_report.budget_refusals > 0,
        "a 1 MiB budget over a long chain must refuse and spill: {long_report:?}"
    );
    let bound = short_peak.saturating_add(CHAIN_PEAK_SLACK_KB);
    assert!(
        long_peak <= bound,
        "long-chain peak {long_peak} KiB exceeds short-chain peak {short_peak} KiB plus {CHAIN_PEAK_SLACK_KB} KiB"
    );
    Ok(())
}
