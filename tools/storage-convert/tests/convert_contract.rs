use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use bitcoin_rs_chain::chain::{BlockTree, TransitionDomain, regtest_fixture};
use bitcoin_rs_chain::events::ChainEventPublisher;
use bitcoin_rs_chain::quarantine::ConsensusQuarantine;
use bitcoin_rs_chain::recovery::{
    ResumeSource, install_restored_state, prepare_initial_state_with_engine,
    requires_full_revalidation,
};
use bitcoin_rs_chain::{Chainstate, ChainstateParts, ValidationMode};
use bitcoin_rs_consensus::ValidationEngine;
use bitcoin_rs_consensus::primitives::chain_constants::CORE_REORG_SAFETY_MARGIN;
use bitcoin_rs_consensus::primitives::hex::hex_encode;
use bitcoin_rs_consensus::primitives::{
    Amount, Block, BlockImage, Hash256, LockTime, Network, OutPoint, Script, Sequence, Tx, TxIn,
    TxOut, Witness, deserialize,
};
use bitcoin_rs_consensus::verify_block::RuleProfile;
use bitcoin_rs_storage::block_body::{BlockBodyStore as _, IndexedBlockBodyStore};
use bitcoin_rs_storage::checkpoint::{
    CHECKPOINT_ROOT, CURRENT_FILE, CheckpointManifestV1, CurrentV1, MANIFEST_FILE,
    digest_engine_dir, ensure_current_schema, open_data_dir, verify_engine_artifact,
};
use bitcoin_rs_storage::durable_head::{DURABLE_HEAD_KEY, DurableHead};
use bitcoin_rs_storage::pruning::{HistoryAccess, RetentionBudget};
use bitcoin_rs_storage::recovery_evidence::FULL_REVALIDATION_MARKER;
use bitcoin_rs_storage::utxo::UtxoSet;
use bitcoin_rs_storage::utxo::stats::{CoinStats, CoinStatsListener};
use bitcoin_rs_storage::{
    CoinStore, ColumnFamily, CommitAuthority, FlatFileBlockStore, KvDurableHeadStore, KvStore,
    KvUndoStore, MandatoryRetention, RetentionRegistry, RocksDbStore,
};
use cap_std::ambient_authority;
use cap_std::fs::Dir;
use sha2::{Digest, Sha256};
use tempfile::tempdir;

use super::support::error::{TestError, TestResult};
use super::support::harness::{
    compute_oracle_digest, parse_report, recursive_dir_digest, run_converter,
};
use super::support::oracle::{
    FamilyRows, KvRow, LEGACY_V4_STATUS_LEN, assert_block_reads_in_current_format,
    assert_independent_files_copied_and_ignored_skipped, encode_v4_durable_head,
    read_rocksdb_all_rows, write_ignored_files, write_independent_files, write_rocksdb_namespace,
    write_schema_marker,
};

fn path_str(path: &Path) -> TestResult<&str> {
    path.to_str()
        .ok_or_else(|| TestError::Assertion("non-UTF-8 test path".into()))
}

fn assert_refused_preserving_source(
    source: &Path,
    before_digest: &str,
    dest: &Path,
    args: &[&str],
) -> TestResult {
    assert_refusal_error_preserving_source(source, before_digest, dest, args, None)
}

fn assert_refusal_error_preserving_source(
    source: &Path,
    before_digest: &str,
    dest: &Path,
    args: &[&str],
    expected_error: Option<&str>,
) -> TestResult {
    let output = run_converter(args)?;
    if output.status.success() {
        return Err(TestError::Assertion(format!(
            "converter unexpectedly succeeded for args {args:?}"
        )));
    }
    if let Some(expected_error) = expected_error {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.contains(expected_error) {
            return Err(TestError::Assertion(format!(
                "converter refusal for args {args:?} lacks {expected_error:?}: {stderr}"
            )));
        }
    }
    if recursive_dir_digest(source)? != before_digest {
        return Err(TestError::Assertion(format!(
            "source directory mutated on refusal for args {args:?}"
        )));
    }
    if dest != source && dest.join("CURRENT_SCHEMA").exists() {
        return Err(TestError::Assertion(format!(
            "destination CURRENT_SCHEMA published on refusal for args {args:?}"
        )));
    }
    Ok(())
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

fn rewrite_checkpoint_head_to_v4(
    root: &Path,
    status_tail: &[u8; LEGACY_V4_STATUS_LEN],
) -> TestResult {
    let checkpoint_root = root.join(CHECKPOINT_ROOT);
    let current_path = checkpoint_root.join(CURRENT_FILE);
    let mut current: CurrentV1 = sonic_rs::from_slice(&fs::read(&current_path)?)?;
    let gen_dir = checkpoint_root.join(&current.directory);
    let engine_path = gen_dir.join("chainstate");
    let scratch = tempdir()?;
    let scratch_work = scratch.path().join("work");
    fs::rename(&engine_path, &scratch_work)?;
    {
        let image = RocksDbStore::open_with_cache(&scratch_work, 0)?;
        let raw = image
            .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
            .expect("checkpoint durable head");
        let head = DurableHead::decode(&raw).expect("v5 checkpoint durable head");
        let mut batch = image.new_batch();
        batch.put(
            ColumnFamily::UtxoMeta,
            DURABLE_HEAD_KEY,
            &encode_v4_durable_head(&head, status_tail),
        );
        image.write_durable(batch)?;
        image.checkpoint(&engine_path)?;
    }
    let cap_engine = Dir::open_ambient_dir(&engine_path, ambient_authority())?;
    let artifact = digest_engine_dir(&cap_engine)
        .map_err(|error| TestError::Assertion(format!("digest checkpoint image: {error}")))?;
    drop(cap_engine);

    let manifest_path = gen_dir.join(MANIFEST_FILE);
    let mut manifest: CheckpointManifestV1 = sonic_rs::from_slice(&fs::read(&manifest_path)?)?;
    manifest.engine = Some(artifact);
    let manifest_bytes = sonic_rs::to_vec(&manifest)?;
    fs::write(&manifest_path, &manifest_bytes)?;
    current.manifest_sha256 = hex_encode(&Sha256::digest(&manifest_bytes));
    fs::write(current_path, sonic_rs::to_vec(&current)?)?;
    Ok(())
}

struct Epoch9Fixture {
    tip: BlockImage,
    parent_coins: Vec<KvRow>,
    tip_coins: Vec<KvRow>,
    expected_head: DurableHead,
    unchanged: Vec<FamilyRows>,
}

fn stage_epoch9(
    root: &Path,
    status_tail: &[u8; LEGACY_V4_STATUS_LEN],
) -> TestResult<Epoch9Fixture> {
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
    let raw_head = store
        .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
        .expect("committed v5 durable head");
    let expected_head = DurableHead::decode(&raw_head).expect("decode v5 head");

    chain
        .configure_checkpointing(root, Arc::default())
        .expect("checkpoint setup");
    chain
        .publish_checkpoint()
        .expect("checkpoint publication")
        .expect("checkpoint generation");

    let mut batch = store.new_batch();
    batch.put(
        ColumnFamily::UtxoMeta,
        DURABLE_HEAD_KEY,
        &encode_v4_durable_head(&expected_head, status_tail),
    );
    store.write_durable(batch)?;
    store.flush()?;
    drop(chain);
    drop(store);

    rewrite_checkpoint_head_to_v4(root, status_tail)?;
    write_schema_marker(root, 9)?;

    let reopened = RocksDbStore::open_with_cache(root.join("chainstate"), 0)?;
    let mut unchanged = Vec::new();
    for family in [
        ColumnFamily::Coins,
        ColumnFamily::BlockBodies,
        ColumnFamily::UndoData,
    ] {
        unchanged.push((family, rows(&reopened, family)?));
    }
    drop(reopened);

    Ok(Epoch9Fixture {
        tip,
        parent_coins,
        tip_coins,
        expected_head,
        unchanged,
    })
}

// RCV-09
#[test]
fn offline_conversion_refuses_invalid_admissions_and_preserves_inputs() -> TestResult {
    let missing = tempdir()?;
    let missing_dst = tempdir()?;
    fs::write(missing.path().join("operator_data.bin"), b"intact")?;
    let missing_before = recursive_dir_digest(missing.path())?;
    let missing_to = missing_dst.path().join("converted");
    assert_refused_preserving_source(
        missing.path(),
        &missing_before,
        &missing_to,
        &[
            "--from",
            path_str(missing.path())?,
            "--to",
            path_str(&missing_to)?,
        ],
    )?;

    for raw in [
        b"0\n".as_slice(),
        b"2\n",
        b"3\n",
        b"4\n",
        b"5\n",
        b"6\n",
        b"7\n",
        b"8\n",
        b"10\n",
        b"01\n",
        b"09\n",
        b"1",
        b"9",
        b"1\r\n",
        b"9\r\n",
        b"9\n               ",
    ] {
        let src = tempdir()?;
        let dst = tempdir()?;
        fs::write(src.path().join("CURRENT_SCHEMA"), raw)?;
        let before = recursive_dir_digest(src.path())?;
        let to = dst.path().join("converted");
        assert_refused_preserving_source(
            src.path(),
            &before,
            &to,
            &["--from", path_str(src.path())?, "--to", path_str(&to)?],
        )?;
    }

    let valid_src = tempdir()?;
    write_schema_marker(valid_src.path(), 9)?;
    let valid_before = recursive_dir_digest(valid_src.path())?;
    let valid_from = path_str(valid_src.path())?;

    let occupied = tempdir()?;
    let pre_existing = occupied.path().join("existing.txt");
    fs::write(&pre_existing, b"keep")?;
    assert_refused_preserving_source(
        valid_src.path(),
        &valid_before,
        occupied.path(),
        &["--from", valid_from, "--to", path_str(occupied.path())?],
    )?;
    assert_eq!(fs::read(&pre_existing)?, b"keep");

    assert_refused_preserving_source(
        valid_src.path(),
        &valid_before,
        valid_src.path(),
        &["--from", valid_from, "--to", valid_from],
    )?;

    let nested_to = valid_src.path().join("nested_to");
    assert_refused_preserving_source(
        valid_src.path(),
        &valid_before,
        &nested_to,
        &["--from", valid_from, "--to", path_str(&nested_to)?],
    )?;

    let outer_to = tempdir()?;
    let inner_from = outer_to.path().join("inner_from");
    write_schema_marker(&inner_from, 9)?;
    let inner_before = recursive_dir_digest(&inner_from)?;
    assert_refused_preserving_source(
        &inner_from,
        &inner_before,
        outer_to.path(),
        &[
            "--from",
            path_str(&inner_from)?,
            "--to",
            path_str(outer_to.path())?,
        ],
    )?;

    let pool_tmp = tempdir()?;
    let dst_tmp = tempdir()?;
    let fresh_to = dst_tmp.path().join("converted");
    let pool_to = dst_tmp.path().join("converted_pool");
    for bad_args in [
        vec![
            "--from",
            valid_from,
            "--to",
            path_str(&fresh_to)?,
            "--pool-from",
            path_str(pool_tmp.path())?,
        ],
        vec![
            "--from",
            valid_from,
            "--to",
            path_str(&fresh_to)?,
            "--pool-to",
            path_str(&pool_to)?,
        ],
        vec![
            "--from",
            valid_from,
            "--to",
            path_str(&fresh_to)?,
            "--pool-from",
            valid_from,
            "--pool-to",
            path_str(&pool_to)?,
        ],
        vec![
            "--from",
            valid_from,
            "--to",
            path_str(&fresh_to)?,
            "--to-engine",
            "fjall",
        ],
        vec![
            "--from",
            valid_from,
            "--to",
            path_str(&fresh_to)?,
            "--to-engine",
            "redb",
        ],
    ] {
        assert_refused_preserving_source(valid_src.path(), &valid_before, &fresh_to, &bad_args)?;
    }

    #[cfg(not(feature = "mdbx"))]
    {
        let output = run_converter(&[
            "--from",
            valid_from,
            "--to",
            path_str(&fresh_to)?,
            "--to-engine",
            "mdbx",
        ])?;
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("mdbx"));
    }

    #[cfg(not(feature = "surrealkv"))]
    {
        let output = run_converter(&[
            "--from",
            valid_from,
            "--to",
            path_str(&fresh_to)?,
            "--to-engine",
            "surrealkv",
        ])?;
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("surrealkv"));
    }

    let foreign_src = tempdir()?;
    write_schema_marker(foreign_src.path(), 9)?;
    fs::create_dir_all(foreign_src.path().join("chainstate"))?;
    fs::write(
        foreign_src.path().join("chainstate/foreign.dat"),
        b"foreign",
    )?;
    let foreign_before = recursive_dir_digest(foreign_src.path())?;
    let foreign_to = dst_tmp.path().join("foreign_out");
    assert_refused_preserving_source(
        foreign_src.path(),
        &foreign_before,
        &foreign_to,
        &[
            "--from",
            path_str(foreign_src.path())?,
            "--to",
            path_str(&foreign_to)?,
        ],
    )?;

    let overlaid_src = tempdir()?;
    write_schema_marker(overlaid_src.path(), 9)?;
    write_rocksdb_namespace(
        &overlaid_src.path().join("chainstate"),
        &[(
            ColumnFamily::UtxoMeta,
            vec![(b"meta:k".to_vec(), b"v".to_vec())],
        )],
    )?;
    fs::write(overlaid_src.path().join("chainstate/mdbx.dat"), b"mdbx")?;
    let overlaid_before = recursive_dir_digest(overlaid_src.path())?;
    let overlaid_to = dst_tmp.path().join("overlaid_out");
    assert_refused_preserving_source(
        overlaid_src.path(),
        &overlaid_before,
        &overlaid_to,
        &[
            "--from",
            path_str(overlaid_src.path())?,
            "--to",
            path_str(&overlaid_to)?,
        ],
    )?;

    let mut unsettled_tail = [0_u8; LEGACY_V4_STATUS_LEN];
    unsettled_tail[0] = 1;
    let tail_src = tempdir()?;
    stage_epoch9(tail_src.path(), &unsettled_tail)?;
    let tail_before = recursive_dir_digest(tail_src.path())?;
    let tail_to = dst_tmp.path().join("tail_out");
    assert_refused_preserving_source(
        tail_src.path(),
        &tail_before,
        &tail_to,
        &[
            "--from",
            path_str(tail_src.path())?,
            "--to",
            path_str(&tail_to)?,
        ],
    )?;

    let act_src = tempdir()?;
    write_schema_marker(act_src.path(), 9)?;
    write_rocksdb_namespace(
        &act_src.path().join("chainstate"),
        &[(
            ColumnFamily::UtxoMeta,
            vec![(b"node:snapshot-activation".to_vec(), b"1".to_vec())],
        )],
    )?;
    let act_before = recursive_dir_digest(act_src.path())?;
    let act_to = dst_tmp.path().join("act_out");
    assert_refused_preserving_source(
        act_src.path(),
        &act_before,
        &act_to,
        &[
            "--from",
            path_str(act_src.path())?,
            "--to",
            path_str(&act_to)?,
        ],
    )?;

    for (epoch, bad_frame, expected_error) in [
        (9, vec![0_u8; 10], "corrupt epoch 9 durable head frame"),
        (1, vec![0_u8; 10], "corrupt durable head frame"),
    ] {
        let frame_src = tempdir()?;
        write_schema_marker(frame_src.path(), epoch)?;
        write_rocksdb_namespace(
            &frame_src.path().join("chainstate"),
            &[(
                ColumnFamily::UtxoMeta,
                vec![(DURABLE_HEAD_KEY.to_vec(), bad_frame)],
            )],
        )?;
        let frame_before = recursive_dir_digest(frame_src.path())?;
        let frame_to = dst_tmp.path().join(format!("bad_frame_{epoch}_out"));
        assert_refusal_error_preserving_source(
            frame_src.path(),
            &frame_before,
            &frame_to,
            &[
                "--from",
                path_str(frame_src.path())?,
                "--to",
                path_str(&frame_to)?,
            ],
            Some(expected_error),
        )?;
    }

    #[cfg(unix)]
    {
        let link_dir = tempdir()?;
        let symlink_from = link_dir.path().join("symlink_from");
        std::os::unix::fs::symlink(valid_src.path(), &symlink_from)?;
        let trailing = format!("{}/", symlink_from.display());
        for candidate in [path_str(&symlink_from)?, trailing.as_str()] {
            let out_dir = dst_tmp.path().join("sym_out");
            let out = run_converter(&["--from", candidate, "--to", path_str(&out_dir)?])?;
            assert!(!out.status.success());
            assert!(!out_dir.join("CURRENT_SCHEMA").exists());
        }

        let block_sym_src = tempdir()?;
        let outside = tempdir()?;
        write_schema_marker(block_sym_src.path(), 9)?;
        fs::create_dir_all(block_sym_src.path().join("blocks"))?;
        let outside_file = outside.path().join("outside.dat");
        fs::write(&outside_file, b"outside")?;
        std::os::unix::fs::symlink(
            &outside_file,
            block_sym_src.path().join("blocks/blk00000.dat"),
        )?;
        let block_sym_to = dst_tmp.path().join("block_sym_out");
        let out = run_converter(&[
            "--from",
            path_str(block_sym_src.path())?,
            "--to",
            path_str(&block_sym_to)?,
        ])?;
        assert!(!out.status.success());
        assert!(!block_sym_to.join("CURRENT_SCHEMA").exists());
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        let raw_src = tempfile::tempdir_in("/tmp")?;
        write_schema_marker(raw_src.path(), 9)?;
        let ns = raw_src.path().join("chainstate");
        fs::create_dir_all(&ns)?;
        fs::write(
            ns.join(OsString::from_vec(vec![b'b', b'a', b'd', 0xff, 0xfe])),
            b"nonempty",
        )?;
        let raw_before = recursive_dir_digest(raw_src.path())?;
        let raw_to = dst_tmp.path().join("non_utf8_out");
        assert_refused_preserving_source(
            raw_src.path(),
            &raw_before,
            &raw_to,
            &[
                "--from",
                path_str(raw_src.path())?,
                "--to",
                path_str(&raw_to)?,
            ],
        )?;
    }

    Ok(())
}

// RCV-08, RCV-09, RCV-10
#[test]
fn epoch9_to_1_compacts_settled_v4_heads_rebinds_checkpoints_and_disconnects_tip() -> TestResult {
    let source = tempdir()?;
    let destination = tempdir()?;
    let pool_source = tempdir()?;
    let pool_destination = tempdir()?;

    let from = source.path();
    let to = destination.path().join("converted");
    let pool_from = pool_source.path();
    let pool_to = pool_destination.path().join("converted_pool");

    let fixture = stage_epoch9(from, &[0_u8; LEGACY_V4_STATUS_LEN])?;
    fs::create_dir_all(from.join("txindex"))?;

    let pool_rows = vec![
        (
            b"pool-ledger/v1/payout/00000001".to_vec(),
            b"payout_gamma".to_vec(),
        ),
        (
            b"pool-ledger/v1/share/00000001".to_vec(),
            b"share_alpha".to_vec(),
        ),
    ];
    write_rocksdb_namespace(
        &pool_from.join("ledger"),
        &[(ColumnFamily::PoolLedger, pool_rows.clone())],
    )?;

    let original_node = recursive_dir_digest(from)?;
    let original_pool = recursive_dir_digest(pool_from)?;

    let refused =
        ensure_current_schema(&open_data_dir(from)?).expect_err("epoch 9 is offline-only");
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);

    let report = parse_report(&run_converter(&[
        "--from",
        path_str(from)?,
        "--to",
        path_str(&to)?,
        "--pool-from",
        path_str(pool_from)?,
        "--pool-to",
        path_str(&pool_to)?,
    ])?)?;
    assert_eq!((report.source_epoch, report.target_epoch), (9, 1));
    assert_eq!(fs::read(to.join("CURRENT_SCHEMA"))?, b"1\n");
    assert_eq!(recursive_dir_digest(from)?, original_node);
    assert_eq!(recursive_dir_digest(pool_from)?, original_pool);
    assert_eq!(
        recursive_dir_digest(&to.join("blocks"))?,
        recursive_dir_digest(&from.join("blocks"))?
    );

    if let Some(tx_rep) = report.namespaces.iter().find(|n| n.namespace == "txindex") {
        let total_rows: u64 = tx_rep.families.iter().map(|f| f.row_count).sum();
        assert_eq!(total_rows, 0);
    }

    let pool_db = read_rocksdb_all_rows(&pool_to.join("ledger"))?;
    let (_, actual_pool) = pool_db
        .iter()
        .find(|(cf, _)| *cf == ColumnFamily::PoolLedger)
        .expect("PoolLedger CF");
    assert_eq!(actual_pool, &pool_rows);
    let pool_rep = report
        .namespaces
        .iter()
        .find(|n| n.namespace == "pool" || n.namespace == "ledger")
        .expect("pool report");
    let pool_fam = pool_rep
        .families
        .iter()
        .find(|f| f.family == ColumnFamily::PoolLedger.name())
        .expect("PoolLedger family report");
    assert_eq!(pool_fam.row_count, 2);
    assert_eq!(pool_fam.digest, compute_oracle_digest(&pool_rows));

    let current: CurrentV1 =
        sonic_rs::from_slice(&fs::read(to.join(CHECKPOINT_ROOT).join(CURRENT_FILE))?)?;
    let ckpt_gen = to.join(CHECKPOINT_ROOT).join(&current.directory);
    let manifest_bytes = fs::read(ckpt_gen.join(MANIFEST_FILE))?;
    assert_eq!(
        current.manifest_sha256,
        hex_encode(&Sha256::digest(&manifest_bytes))
    );
    let manifest: CheckpointManifestV1 = sonic_rs::from_slice(&manifest_bytes)?;
    let cap_ckpt = Dir::open_ambient_dir(ckpt_gen.join("chainstate"), ambient_authority())?;
    verify_engine_artifact(&cap_ckpt, manifest.engine.as_ref().expect("engine digest"))
        .map_err(|error| TestError::Assertion(format!("checkpoint engine verify: {error}")))?;
    drop(cap_ckpt);

    ensure_current_schema(&open_data_dir(&to)?)?;
    let store = Arc::new(RocksDbStore::open_with_cache(to.join("chainstate"), 0)?);
    let converted_raw_head = store
        .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
        .expect("converted head row");
    assert_eq!(converted_raw_head.len(), 111);
    assert_eq!(
        DurableHead::decode(&converted_raw_head),
        Some(fixture.expected_head)
    );
    for (family, expected) in &fixture.unchanged {
        assert_eq!(&rows(store.as_ref(), *family)?, expected);
    }

    let restored = prepare_initial_state_with_engine(&to, Network::Regtest).expect("warm restart");
    assert_eq!(restored.initial.resume_source, ResumeSource::Checkpoint);
    let mut chain = regtest_chain(&to, &store)?;
    install_restored_state(&mut chain, restored, ValidationMode::Full)
        .expect("install converted checkpoint");
    assert_eq!(
        rows(store.as_ref(), ColumnFamily::Coins)?,
        fixture.tip_coins
    );

    let bodies =
        IndexedBlockBodyStore::new(store.clone(), Arc::new(FlatFileBlockStore::open(&to)?));
    let raw_tip = bodies
        .load_block_body(101, fixture.tip.block_hash().into())
        .expect("read converted block")
        .expect("tip block body");
    let decoded_tip: Block = deserialize(&raw_tip).expect("decode tip block");
    chain
        .disconnect_block(&decoded_tip)
        .expect("disconnect spending tip");
    assert_eq!(
        rows(store.as_ref(), ColumnFamily::Coins)?,
        fixture.parent_coins
    );
    Ok(())
}

// RCV-09
#[test]
fn epoch1_copy_preserves_namespaces_owner_local_files_and_full_revalidation_route() -> TestResult {
    let source = tempdir()?;
    let run_dir = tempdir()?;
    let from = source.path();

    write_schema_marker(from, 1)?;
    let expected_files = write_independent_files(from)?;
    write_ignored_files(from)?;
    fs::write(from.join(FULL_REVALIDATION_MARKER), b"required\n")?;

    let head = DurableHead {
        commit_id: 3,
        height: 0,
        tip: Network::Regtest.genesis_block_hash(),
        chain_tx_count: 1,
        body_extent: None,
        undo_extent: Some((0, Hash256::from_le_bytes(&[0x33; 32]))),
    };
    write_rocksdb_namespace(
        &from.join("chainstate"),
        &[(
            ColumnFamily::UtxoMeta,
            vec![(DURABLE_HEAD_KEY.to_vec(), head.encode().to_vec())],
        )],
    )?;
    let txindex_rows = vec![(
        ColumnFamily::BlockHeaders,
        vec![(b"hdr:1".to_vec(), vec![0xAB; 80])],
    )];
    write_rocksdb_namespace(&from.join("txindex"), &txindex_rows)?;
    let before = recursive_dir_digest(from)?;

    let output = Command::new(env!("CARGO_BIN_EXE_bitcoin-rs-storage-convert"))
        .args(["--from", path_str(from)?, "--to", "bare_converted_dest"])
        .current_dir(run_dir.path())
        .output()?;
    let report = parse_report(&output)?;
    let to = run_dir.path().join("bare_converted_dest");

    assert_eq!((report.source_epoch, report.target_epoch), (1, 1));
    assert_eq!(fs::read(to.join("CURRENT_SCHEMA"))?, b"1\n");
    assert_eq!(recursive_dir_digest(from)?, before);
    assert_independent_files_copied_and_ignored_skipped(&to, &expected_files)?;
    assert_block_reads_in_current_format(&to)?;
    assert_eq!(report.carried_markers, vec![FULL_REVALIDATION_MARKER]);
    assert_eq!(fs::read(to.join(FULL_REVALIDATION_MARKER))?, b"required\n");
    assert!(requires_full_revalidation(&to));

    let txindex_out = read_rocksdb_all_rows(&to.join("txindex"))?;
    let (_, hdr_rows) = txindex_out
        .iter()
        .find(|(cf, _)| *cf == ColumnFamily::BlockHeaders)
        .expect("BlockHeaders CF");
    assert_eq!(hdr_rows, &txindex_rows[0].1);

    let state = prepare_initial_state_with_engine(&to, Network::Regtest)
        .map_err(|error| TestError::Assertion(error.to_string()))?;
    assert_eq!(state.initial.resume_source, ResumeSource::Cold);
    assert!(state.engine.is_none());

    let unmarked_src = tempdir()?;
    let unmarked_dst = tempdir()?;
    write_schema_marker(unmarked_src.path(), 1)?;
    let unmarked_to = unmarked_dst.path().join("converted");
    let unmarked_report = parse_report(&run_converter(&[
        "--from",
        path_str(unmarked_src.path())?,
        "--to",
        path_str(&unmarked_to)?,
    ])?)?;
    assert!(unmarked_report.carried_markers.is_empty());
    assert!(!requires_full_revalidation(&unmarked_to));
    Ok(())
}
