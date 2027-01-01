use bitcoin_rs_node::test_support::TestError;

type Result<T, E = TestError> = core::result::Result<T, E>;

use bitcoin_rs_chain::chain::regtest_fixture;
use bitcoin_rs_chain::mutation::ConnectFailure;
use bitcoin_rs_node::{Network, NodeConfig, NodeOpenError, state::NodeState};
use bitcoin_rs_storage::durable_head::DURABLE_HEAD_KEY;
use bitcoin_rs_storage::utxo::stats::CoinStats;
use bitcoin_rs_storage::{ColumnFamily, DurableHead, KvStore, PersistFault, StorageBackend};

use bitcoin_rs_consensus::primitives::{
    Amount, Block, BlockHash, CompactTarget, Hash256, Header, LockTime, OutPoint, Script, Sequence,
    Tx, TxIn, TxOut, Witness,
};

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const CHILD_ENV: &str = "BITCOIN_RS_CRASH_TEST_CHILD";
const DATA_DIR_ENV: &str = "BITCOIN_RS_CRASH_TEST_DATADIR";
const SCENARIO_ENV: &str = "BITCOIN_RS_CRASH_TEST_SCENARIO";
const CRASH_TEST_BACKEND_ENV: &str = "BITCOIN_RS_CRASH_TEST_BACKEND";
const PRE_READY_DELAY_ENV: &str = "BITCOIN_RS_CRASH_TEST_PRE_READY_DELAY_MS";

#[test]
fn sigkill_restarts_at_the_engine_commit_frontier() -> Result<()> {
    for scenario in ["apply", "reorg", "publication"] {
        run_sigkill_scenario(scenario)?;
    }
    Ok(())
}
#[test]
fn torn_disconnect_replays_parent_tip() -> Result<()> {
    let (_temp, _config, state) = run_marker_scenario("disconnect-rolledback")?;
    let genesis = Network::Regtest.genesis_block();
    assert_eq!(
        state
            .chainstate()
            .applied_tip_snapshot()
            .map(|tip| (tip.hash, tip.height)),
        Some((Hash256::from(genesis.block_hash()), 0)),
        "recovery must land on the disconnect parent the durable head certifies"
    );
    assert!(
        state.undo_store().load_disconnect_marker()?.is_none(),
        "the marker retires once the repaired state is durable"
    );
    Ok(())
}

#[test]
fn torn_disconnect_cold_replays_head() -> Result<()> {
    let (_temp, _config, state) = run_marker_scenario("inflight-cold")?;
    let genesis = Network::Regtest.genesis_block();
    let block1 = mined_regtest_child_at(genesis.block_hash(), 1)?;
    assert_eq!(
        state
            .chainstate()
            .applied_tip_snapshot()
            .map(|tip| (tip.hash, tip.height)),
        Some((Hash256::from(block1.block_hash()), 1)),
        "cold replay must reconstruct the chain the durable head certifies"
    );
    assert!(
        state.undo_store().load_disconnect_marker()?.is_none(),
        "the marker retires once the repaired state is durable"
    );
    Ok(())
}

#[test]
fn torn_disconnect_checkpoint_above_head_rewinds_to_head() -> Result<()> {
    let (_temp, config, state) = run_marker_scenario("disconnect-above-head")?;
    let genesis = Network::Regtest.genesis_block();
    let landed = Some((Hash256::from(genesis.block_hash()), 0));
    assert_eq!(
        state
            .chainstate()
            .applied_tip_snapshot()
            .map(|tip| (tip.hash, tip.height)),
        landed,
        "the rewind must land on the durable head the disconnect certified"
    );
    assert!(
        state.undo_store().load_disconnect_marker()?.is_none(),
        "the marker retires once the repaired state is durable"
    );
    assert_eq!(
        state.chainstate().coin_stats_handle().snapshot().height,
        0,
        "the coin statistics must rewind to the durable head with the applied tip"
    );
    let recovered = state
        .durable_head()
        .load()?
        .ok_or_else(|| TestError::message("the durable head must survive recovery"))?;
    drop(state);
    let reopened = NodeState::open(config, None)?;
    assert_eq!(
        reopened
            .chainstate()
            .applied_tip_snapshot()
            .map(|tip| (tip.hash, tip.height)),
        landed,
        "the repaired state must be what the next restart restores"
    );
    assert!(
        reopened.undo_store().load_disconnect_marker()?.is_none(),
        "the retired marker must stay retired across restarts"
    );
    let after = reopened
        .durable_head()
        .load()?
        .ok_or_else(|| TestError::message("the durable head must survive the second restart"))?;
    assert_eq!(
        after.commit_id, recovered.commit_id,
        "recovery rewinds the applied state; it must not re-commit the durable head"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriterStatsRow {
    Missing,
    Genesis,
    Matching,
}

// RCV-22
#[test]
#[ignore = "requires the two epoch 6 crash workers and storage converter in RCV-22"]
fn older_writer_missing_and_stale_coin_stats_recover_to_the_committed_scan() -> Result<()> {
    let executable = recovery_tool("BITCOIN_RS_CRASH_RECOVERY_E5A4F8D70A")?;
    for row in [WriterStatsRow::Missing, WriterStatsRow::Genesis] {
        check_writer_coin_stats(&executable, row)?;
    }
    Ok(())
}

fn recovery_tool(name: &str) -> Result<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && path.is_file())
        .ok_or_else(|| {
            TestError::message(format!("set {name} to the absolute path of the executable"))
        })
}

// RCV-22
#[test]
fn current_writer_matching_coin_stats_restore_without_scanning() -> Result<()> {
    check_writer_coin_stats(&std::env::current_exe()?, WriterStatsRow::Matching)
}

fn stats_head(state: &NodeState) -> Result<DurableHead> {
    state
        .durable_head()
        .load()?
        .ok_or_else(|| TestError::message("missing durable head for coin statistics"))
}

fn assert_stats_scan(stats: &CoinStats, scan: &CoinStats, head: &DurableHead) {
    assert_eq!(
        (stats.height, stats.tx_count),
        (head.height, head.chain_tx_count)
    );
    assert_eq!(
        (stats.total_amount, stats.utxo_count, stats.bogo_size),
        (scan.total_amount, scan.utxo_count, scan.bogo_size)
    );
    assert_eq!(stats.muhash.finalize_hash(), scan.muhash.finalize_hash());
}

fn convert_history(source: &Path, target: &Path) -> Result<()> {
    use bitcoin_rs_chain::recovery::{RecoveryError, prepare_initial_chainstate};
    use bitcoin_rs_storage::checkpoint::{CURRENT_SCHEMA_FILE, current_schema_bytes};

    let marker = source.join(CURRENT_SCHEMA_FILE);
    assert_eq!(std::fs::read(&marker)?, b"6\n");
    assert!(matches!(
        prepare_initial_chainstate(source, Network::Regtest),
        Err(RecoveryError::ValidateSchema { source, .. })
            if source.kind() == std::io::ErrorKind::InvalidData
    ));
    let result = Command::new(recovery_tool("BITCOIN_RS_STORAGE_CONVERT")?)
        .arg("--from")
        .arg(source)
        .arg("--to")
        .arg(target)
        .stdin(Stdio::null())
        .output()?;
    assert!(
        result.status.success(),
        "offline conversion failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(std::fs::read(marker)?, b"6\n");
    assert_eq!(
        std::fs::read(target.join(CURRENT_SCHEMA_FILE))?,
        current_schema_bytes()
    );
    Ok(())
}

fn prior_genesis_stats(source: &Path, target: PathBuf) -> Result<(DurableHead, CoinStats)> {
    let writer = recovery_tool("BITCOIN_RS_CRASH_RECOVERY_BA1050563D")?;
    spawn_and_kill_worker("genesis", source, Duration::from_secs(120), Some(&writer))?;
    std::fs::remove_file(source.join("crash-test-ready"))?;
    convert_history(source, &target)?;
    let state = NodeState::open(test_config(target), None)?;
    let head = stats_head(&state)?;
    assert_eq!(
        (head.height, head.tip),
        (0, Network::Regtest.genesis_block_hash())
    );
    let stats = state
        .coins()
        .committed_stats(&head)?
        .ok_or_else(|| TestError::message("missing genesis statistics from the epoch 6 writer"))?;
    Ok((head, stats))
}

fn check_writer_coin_stats(executable: &Path, row: WriterStatsRow) -> Result<()> {
    use bitcoin_rs_chain::recovery::{ResumeSource, prepare_initial_chainstate};
    use bitcoin_rs_storage::coins::CoinCommitment;

    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join("node");
    let config = test_config(data_dir.clone());
    let genesis = Network::Regtest.genesis_block();
    let source = temp.path().join("epoch-six");
    let (scenario, prior) = match row {
        WriterStatsRow::Genesis => (
            "apply",
            Some(prior_genesis_stats(&source, temp.path().join("prior"))?),
        ),
        WriterStatsRow::Missing | WriterStatsRow::Matching => ("publication", None),
    };
    let input = if row == WriterStatsRow::Matching {
        &data_dir
    } else {
        &source
    };
    spawn_and_kill_worker(scenario, input, Duration::from_secs(120), Some(executable))?;
    if row != WriterStatsRow::Matching {
        convert_history(&source, &data_dir)?;
    }

    let base = prepare_initial_chainstate(&data_dir, Network::Regtest)?;
    assert_eq!(base.resume_source, ResumeSource::Checkpoint, "{row:?}");
    let restored = base
        .applied_tip
        .ok_or_else(|| TestError::message("missing checkpoint tip"))?;
    assert_eq!(
        (restored.height, restored.hash),
        (0, genesis.block_hash().0)
    );
    let (height, rows) = engine_state(&data_dir)?;
    assert_eq!(height, 1, "{row:?}: writer must commit past the checkpoint");
    let scan = CoinCommitment::from_rows(rows.into_iter().map(Ok), 1, None)?.stats;
    assert_eq!((scan.utxo_count, scan.total_amount), (1, 1), "{row:?}");

    let state = NodeState::open(config.clone(), None)?;
    let first = state.chainstate().coin_stats_handle().snapshot();
    let head = stats_head(&state)?;
    assert_eq!((head.height, head.chain_tx_count), (1, 2), "{row:?}");
    assert_eq!(
        state
            .chainstate()
            .applied_tip_snapshot()
            .map(|tip| tip.hash),
        Some(head.tip)
    );
    assert_stats_scan(&first, &scan, &head);
    let coins = state.coins();
    let accepted = coins.committed_stats(&head)?;
    match row {
        WriterStatsRow::Missing => {
            assert!(
                coins
                    .store()
                    .get(ColumnFamily::UtxoMeta, b"node:coin-stats")?
                    .is_none()
            );
            assert!(accepted.is_none());
        }
        WriterStatsRow::Genesis => {
            let (genesis_head, genesis_stats) =
                prior.ok_or_else(|| TestError::message("missing genesis control"))?;
            assert!(head.commit_id > genesis_head.commit_id);
            assert_eq!(coins.committed_stats(&genesis_head)?, Some(genesis_stats));
            assert!(
                accepted.is_none(),
                "the preceding commit must not seed the new head"
            );
        }
        WriterStatsRow::Matching => {
            assert_eq!(accepted.as_ref(), Some(&first));
            assert_matching_row_skips_scan(&state, &restored, base.coin_stats, &first)?;
        }
    }
    drop(coins);
    check_extended_stats(state, config, head)
}

fn check_extended_stats(state: NodeState, config: NodeConfig, head: DurableHead) -> Result<()> {
    use bitcoin_rs_consensus::primitives::BlockImage;

    let next = mined_regtest_child_at(BlockHash(head.tip), 2)?;
    let next_hash = next.block_hash().0;
    state.apply_block(&BlockImage::from_local(next))?;
    let extended = stats_head(&state)?;
    assert!(extended.commit_id > head.commit_id);
    assert_eq!(
        (extended.height, extended.tip, extended.chain_tx_count),
        (2, next_hash, 3)
    );
    let committed = state
        .coins()
        .committed_stats(&extended)?
        .ok_or_else(|| TestError::message("the extension did not commit its statistics"))?;
    drop(state);

    let reopened = NodeState::open(config, None)?;
    assert_eq!(stats_head(&reopened)?, extended);
    assert_eq!(
        reopened
            .chainstate()
            .applied_tip_snapshot()
            .map(|tip| tip.hash),
        Some(next_hash)
    );
    let coins = reopened.coins();
    assert_eq!(coins.committed_stats(&extended)?.as_ref(), Some(&committed));
    assert!(coins.committed_stats(&head)?.is_none());
    let scan = coins.commitment(extended.height, None)?.stats;
    assert_eq!((scan.utxo_count, scan.total_amount), (2, 2));
    assert_stats_scan(&committed, &scan, &extended);
    assert_stats_scan(
        &reopened.chainstate().coin_stats_handle().snapshot(),
        &scan,
        &extended,
    );
    Ok(())
}

fn assert_matching_row_skips_scan(
    state: &NodeState,
    restored: &bitcoin_rs_chain::chain::TipSnapshot,
    checkpoint_stats: CoinStats,
    expected: &CoinStats,
) -> Result<()> {
    use bitcoin_rs_chain::recovery::settle_restored_coin_stats;

    let coins = state.coins();
    let store = coins.store();
    let invalid_key = [0_u8; 31];
    store.put(ColumnFamily::Coins, &invalid_key, b"scan trap")?;
    let scan = coins.commitment(expected.height, None);
    let chain = state.chainstate();
    chain.coin_stats_handle().reset(checkpoint_stats);
    let settled = settle_restored_coin_stats(&chain, Some(restored));
    let mut cleanup = store.new_batch();
    cleanup.delete(ColumnFamily::Coins, &invalid_key);
    store.write(cleanup)?;
    assert!(matches!(
        scan,
        Err(bitcoin_rs_storage::utxo::UtxoError::Storage(
            bitcoin_rs_storage::StorageError::InvalidOperation(_)
        ))
    ));
    settled?;
    assert_eq!(&chain.coin_stats_handle().snapshot(), expected);
    Ok(())
}

#[test]
fn checkpoint_fallback_replays_wide_gap_to_durable_head() -> Result<()> {
    const GAP_BLOCKS: u32 = 65;
    let temp = tempfile::tempdir()?;
    let config = test_config(temp.path().join("node"));
    let genesis = Network::Regtest.genesis_block();
    let state = NodeState::open(config.clone(), None)?;
    state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
        genesis.clone(),
    ))?;
    state.publish_checkpoint()?;
    let mut parent = genesis.block_hash();
    for height in 1..=GAP_BLOCKS {
        let block = mined_regtest_child_at(parent, height)?;
        parent = block.block_hash();
        state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
            block,
        ))?;
    }
    let before = state
        .durable_head()
        .load()?
        .ok_or_else(|| TestError::message("durable head must be committed"))?;
    drop(state);

    let state = NodeState::open(config, None)?;
    let landed = state
        .chainstate()
        .applied_tip_snapshot()
        .ok_or_else(|| TestError::message("recovery must publish a tip"))?;
    assert_eq!(landed.hash, Hash256::from(parent));
    assert_eq!(landed.height, GAP_BLOCKS);
    let after = state
        .durable_head()
        .load()?
        .ok_or_else(|| TestError::message("durable head must survive"))?;
    assert_eq!(
        after.commit_id, before.commit_id,
        "recovery replays the committed gap; it must not re-commit the head"
    );
    Ok(())
}

#[test]
fn pruned_frontier_survives_sigkill_and_preserves_boundary() -> Result<()> {
    const FRONTIER: u32 = 12;
    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join("prune-node");
    let config = prune_test_config(data_dir.clone());

    crash_child("prune", &data_dir, Duration::from_mins(2))?;

    let resumed = NodeState::open(config, None)?;
    let tree = resumed.chainstate().block_tree_handle();
    let hash_at = |height: u32| -> Result<Hash256> {
        let tree = tree.read();
        let tip = tree
            .tip()
            .ok_or_else(|| TestError::message("restarted node has no chain tip"))?;
        let id = tree
            .node_at_height_from(tip.tip_id, height)
            .ok_or_else(|| TestError::message("chain is shorter than the sample height"))?;
        Ok(tree.node(id)?.hash)
    };
    let bodies = resumed
        .chainstate()
        .block_body_store_handle()
        .ok_or_else(|| TestError::message("pruned node has a body store"))?;
    let deleted_height = FRONTIER - 7;
    assert!(
        bodies
            .load_block_body(deleted_height, hash_at(deleted_height)?)?
            .is_none(),
        "a body the killed pass deleted stays gone"
    );
    let retained_height = FRONTIER + 8;
    assert!(
        bodies
            .load_block_body(retained_height, hash_at(retained_height)?)?
            .is_some(),
        "history the frontier retains survives the restart"
    );
    Ok(())
}

#[test]
fn upgrade_matrix_falls_back_without_misclassifying_corruption() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join("upgrade-node");
    let genesis = Network::Regtest.genesis_block();

    let old_config = test_config(data_dir.clone());
    let old = NodeState::open(old_config.clone(), None)?;
    let genesis_tip = old.apply_block(
        &bitcoin_rs_consensus::primitives::BlockImage::from_local(genesis.clone()),
    )?;
    old.publish_checkpoint()?;
    drop(old);

    std::fs::write(data_dir.join("recovery_meta.json"), b"stale v1 sidecar")?;

    let enabled = test_config(data_dir.clone());
    let recovered = NodeState::open(enabled.clone(), None)?;
    assert_tip(&recovered, &genesis_tip)?;
    drop(recovered);

    let generation_change = NodeState::open(old_config, None)?;
    let block1 = mined_regtest_child_at(genesis.block_hash(), 1)?;
    let block1_tip = generation_change.apply_block(
        &bitcoin_rs_consensus::primitives::BlockImage::from_local(block1),
    )?;
    generation_change.publish_checkpoint()?;
    drop(generation_change);

    let generation_fallback = NodeState::open(enabled.clone(), None)?;
    assert_tip(&generation_fallback, &block1_tip)?;
    drop(generation_fallback);

    corrupt_durable_head_row(&data_dir.join("chainstate"), enabled.storage.backend)?;
    let refusal = NodeState::open(enabled, None)
        .err()
        .ok_or_else(|| TestError::message("a corrupt durable head row must refuse startup"))?;
    assert!(
        matches!(
            &refusal,
            NodeOpenError::Storage(
                bitcoin_rs_storage::StorageError::IncompatibleData(message),
            ) if message.contains("refusing to treat it as absent"),
        ),
        "a corrupt durable head row must be refused as unreadable, not treated as absent: {refusal:#}"
    );
    Ok(())
}

#[test]
#[ignore = "spawned explicitly by the SIGKILL scenario runners in this file"]
fn crash_recovery_subprocess_worker() -> Result<()> {
    if std::env::var_os(CHILD_ENV).is_none() {
        return Ok(());
    }
    let data_dir = PathBuf::from(
        std::env::var(DATA_DIR_ENV).map_err(|error| TestError::message(error.to_string()))?,
    );
    let scenario =
        std::env::var(SCENARIO_ENV).map_err(|error| TestError::message(error.to_string()))?;
    eprintln!("crash worker {scenario} started");
    if let Some(delay) = std::env::var_os(PRE_READY_DELAY_ENV) {
        let delay = delay
            .into_string()
            .map_err(|_| TestError::message("invalid pre-ready delay"))?;
        let delay = delay
            .parse::<u64>()
            .map_err(|_| TestError::message("invalid pre-ready delay"))?;
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
    }
    let config = if scenario == "prune" {
        prune_test_config(data_dir.clone())
    } else if scenario == "index-before-commit" || scenario == "index-after-commit" {
        index_test_config(data_dir.clone())
    } else {
        crash_config(&scenario, data_dir.clone())
    };
    let genesis = Network::Regtest.genesis_block();
    let mut state = NodeState::open(config, None)?;
    let block1 = mined_regtest_child_at(genesis.block_hash(), 1)?;

    match scenario.as_str() {
        "apply" => {
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block1,
            ))?;
        }
        "reorg" => {
            let tip1 = state.apply_block(
                &bitcoin_rs_consensus::primitives::BlockImage::from_local(block1),
            )?;
            let block2 = mined_regtest_child_at(BlockHash(tip1.hash), 2)?;
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block2.clone(),
            ))?;
            state.chainstate().disconnect_block(&block2)?;
        }
        "publication" => {
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                genesis,
            ))?;
            state.publish_checkpoint()?;
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block1,
            ))?;
        }
        "disconnect-rolledback" => {
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block1.clone(),
            ))?;
            state.chainstate().disconnect_block(&block1)?;
        }
        "inflight-cold" => {
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block1.clone(),
            ))?;
            state
                .undo_store()
                .arm_disconnect(1, Hash256::from(block1.block_hash()))?;
        }
        "disconnect-above-head" => {
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block1.clone(),
            ))?;
            state.publish_checkpoint()?;
            state.chainstate().disconnect_block(&block1)?;
        }
        "prune" => {
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                genesis.clone(),
            ))?;
            let mut previous = genesis.block_hash();
            for height in 1..=300_u32 {
                let block = mined_regtest_child_at(previous, height)?;
                state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                    block.clone(),
                ))?;
                previous = block.block_hash();
            }
            state.publish_checkpoint()?;
            let Some(service) = state.prune_service() else {
                return Err(TestError::message("prune scenario needs the prune service"));
            };
            service.prune_to_height(12)?;
        }
        "index-before-commit" | "index-after-commit" => {
            run_index_commit_worker(&mut state, &data_dir, &scenario)?;
        }
        "window-commit" => {
            run_window_commit_worker(&state, &data_dir)?;
        }
        "epoch-open" | "epoch-before-batch" | "epoch-after-batch" | "epoch-inside-batch" => {
            run_epoch_worker(&state, &data_dir, &scenario)?;
        }
        other => {
            return Err(TestError::message(format!(
                "unknown crash scenario {other}"
            )));
        }
    }

    std::fs::write(data_dir.join("crash-test-ready"), scenario.as_bytes())?;
    loop {
        std::thread::sleep(Duration::from_mins(1));
    }
}

fn run_sigkill_scenario(scenario: &str) -> Result<()> {
    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join(format!("{scenario}-node"));
    let config = crash_config(scenario, data_dir.clone());
    let genesis = Network::Regtest.genesis_block();
    if scenario != "publication" {
        let base = NodeState::open(config.clone(), None)?;
        base.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
            genesis.clone(),
        ))?;
        base.publish_checkpoint()?;
        drop(base);
    }

    spawn_and_kill_worker(scenario, &data_dir, Duration::from_secs(120), None)?;

    let resumed = NodeState::open(config, None)?;
    let block1 = mined_regtest_child_at(genesis.block_hash(), 1)?;
    let expected_hash = block1.block_hash().0;
    let tip = resumed
        .chainstate()
        .applied_tip_snapshot()
        .ok_or_else(|| std::io::Error::other("restarted node has no applied tip"))?;
    assert_eq!(tip.height, 1, "scenario {scenario}");
    assert_eq!(tip.hash, expected_hash, "scenario {scenario}");
    Ok(())
}
fn spawn_and_kill_worker(
    scenario: &str,
    data_dir: &Path,
    ready_after: Duration,
    executable: Option<&Path>,
) -> Result<()> {
    let (mut child, stderr_path) = spawn_worker_from(executable, scenario, data_dir, None)?;
    await_worker_ready(&mut child, &stderr_path, data_dir, scenario, ready_after)?;
    kill_and_require_signal(&mut child, scenario)
}

fn await_worker_ready(
    child: &mut std::process::Child,
    stderr_path: &Path,
    data_dir: &Path,
    scenario: &str,
    ready_after: Duration,
) -> Result<()> {
    let ready = data_dir.join("crash-test-ready");
    let deadline = Instant::now() + ready_after;
    while !ready.exists() {
        if let Some(status) = child.try_wait()? {
            let stderr = worker_stderr(stderr_path);
            return Err(TestError::message(format!(
                "crash worker {scenario} died before ready: {status}: {stderr}"
            )));
        }
        if Instant::now() > deadline {
            child.kill()?;
            let _ = child.wait();
            return Err(TestError::WorkerReadinessTimeout {
                scenario: scenario.to_owned(),
                stderr: worker_stderr(stderr_path),
            });
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(())
}

fn await_worker_started(
    child: &mut std::process::Child,
    stderr_path: &Path,
    scenario: &str,
    start_budget: Duration,
) -> Result<()> {
    let marker = format!("crash worker {scenario} started");
    let deadline = Instant::now() + start_budget;
    loop {
        if worker_stderr(stderr_path).contains(&marker) {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            let stderr = worker_stderr(stderr_path);
            return Err(TestError::message(format!(
                "crash worker {scenario} died before starting: {status}: {stderr}"
            )));
        }
        if Instant::now() >= deadline {
            child.kill()?;
            let _ = child.wait();
            let stderr = worker_stderr(stderr_path);
            return Err(TestError::message(format!(
                "crash worker for {scenario} did not start: {stderr}"
            )));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn kill_and_require_signal(child: &mut std::process::Child, scenario: &str) -> Result<()> {
    child.kill()?;
    let status = child.wait()?;
    if status.success() {
        return Err(TestError::message(format!(
            "crash worker for {scenario} exited successfully instead of being killed"
        )));
    }
    Ok(())
}

fn crash_config(_scenario: &str, data_dir: PathBuf) -> NodeConfig {
    test_config(data_dir)
}

fn run_marker_scenario(scenario: &str) -> Result<(tempfile::TempDir, NodeConfig, NodeState)> {
    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join(format!("{scenario}-node"));
    let config = crash_config(scenario, data_dir.clone());
    let genesis = Network::Regtest.genesis_block();
    let base = NodeState::open(config.clone(), None)?;
    base.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
        genesis,
    ))?;
    base.publish_checkpoint()?;
    drop(base);

    spawn_and_kill_worker(scenario, &data_dir, Duration::from_secs(120), None)?;

    let resumed = NodeState::open(config.clone(), None)?;
    Ok((temp, config, resumed))
}

fn spawn_worker(
    scenario: &str,
    data_dir: &Path,
    pre_ready_delay: Option<Duration>,
) -> Result<(std::process::Child, PathBuf)> {
    spawn_worker_from(None, scenario, data_dir, pre_ready_delay)
}

fn spawn_worker_from(
    executable: Option<&Path>,
    scenario: &str,
    data_dir: &Path,
    pre_ready_delay: Option<Duration>,
) -> Result<(std::process::Child, PathBuf)> {
    let stderr_path = data_dir.with_extension("stderr");
    let mut child = match executable {
        Some(path) => Command::new(path),
        None => Command::new(std::env::current_exe()?),
    };
    child
        .args([
            "--ignored",
            "--exact",
            "crash_recovery_subprocess_worker",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .env(DATA_DIR_ENV, data_dir)
        .env(SCENARIO_ENV, scenario)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&stderr_path)?);
    if let Some(delay) = pre_ready_delay {
        child.env(PRE_READY_DELAY_ENV, delay.as_millis().to_string());
    }
    Ok((child.spawn()?, stderr_path))
}

fn worker_stderr(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}
fn crash_child(scenario: &str, data_dir: &Path, budget: Duration) -> Result<()> {
    spawn_and_kill_worker(scenario, data_dir, budget, None)
}
#[test]
fn readiness_timeout_reports_worker_stderr() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join("timeout-probe-node");
    let (mut child, stderr_path) = spawn_worker("apply", &data_dir, Some(Duration::from_secs(60)))?;
    await_worker_started(&mut child, &stderr_path, "apply", Duration::from_secs(60))?;
    let error = match await_worker_ready(
        &mut child,
        &stderr_path,
        &data_dir,
        "apply",
        Duration::from_millis(300),
    ) {
        Ok(()) => {
            child.kill()?;
            let _ = child.wait();
            return Err(TestError::message(
                "a delayed child must miss the short readiness bound",
            ));
        }
        Err(error) => error,
    };
    let message = error.to_string();
    let TestError::WorkerReadinessTimeout { scenario, stderr } = error else {
        panic!("the short bound must surface a readiness timeout: {error:?}")
    };
    assert_eq!(
        scenario, "apply",
        "the timeout must name the scenario that missed its bound"
    );
    assert!(
        message.contains("did not become ready") && message.contains("crash worker apply started"),
        "the timeout Display must carry the worker stderr: {message}"
    );
    assert!(
        stderr.contains("crash worker apply started"),
        "the timeout must carry the worker stderr: {stderr}"
    );
    Ok(())
}

fn crash_test_backend(
    default: bitcoin_rs_storage::StorageBackend,
) -> bitcoin_rs_storage::StorageBackend {
    let value = match std::env::var(CRASH_TEST_BACKEND_ENV) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return default,
        Err(error) => panic!("invalid {CRASH_TEST_BACKEND_ENV}: {error}"),
    };
    let backend: bitcoin_rs_storage::StorageBackend = match value.parse() {
        Ok(backend) => backend,
        Err(error) => panic!("invalid {CRASH_TEST_BACKEND_ENV} {value:?}: {error}"),
    };
    assert!(
        backend.is_compiled_in(),
        "BITCOIN_RS_CRASH_TEST_BACKEND {value:?} is not compiled into this test binary"
    );
    backend
}
fn selected_backend_is_rocksdb() -> bool {
    crash_test_backend(StorageBackend::RocksDb) == StorageBackend::RocksDb
}
fn corrupt_durable_head_row(chainstate_dir: &Path, backend: StorageBackend) -> Result<()> {
    fn flip_payload_bit<S: KvStore>(store: &S) -> Result<()> {
        let frame = store
            .get(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY)?
            .ok_or_else(|| TestError::message("the durable head row must exist"))?;
        let mut corrupted = frame;
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x80;
        store.put(ColumnFamily::UtxoMeta, DURABLE_HEAD_KEY, &corrupted)?;
        Ok(())
    }
    match backend {
        StorageBackend::RocksDb => {
            flip_payload_bit(&bitcoin_rs_storage::RocksDbStore::open_with_cache(
                chainstate_dir,
                0,
            )?)?;
        }
        #[cfg(feature = "surrealkv")]
        StorageBackend::SurrealKv => {
            flip_payload_bit(&bitcoin_rs_storage::SurrealKvStore::open_with_cache(
                chainstate_dir,
                0,
            )?)?;
        }
        #[cfg(not(feature = "surrealkv"))]
        StorageBackend::SurrealKv => {
            return Err(TestError::message(
                "surrealkv is not compiled into this test binary",
            ));
        }
        #[cfg(feature = "mdbx")]
        StorageBackend::Mdbx => {
            flip_payload_bit(&bitcoin_rs_storage::MdbxStore::open_with_cache(
                chainstate_dir,
                0,
            )?)?;
        }
        #[cfg(not(feature = "mdbx"))]
        StorageBackend::Mdbx => {
            return Err(TestError::message(
                "mdbx is not compiled into this test binary",
            ));
        }
    }
    Ok(())
}

fn test_config(data_dir: PathBuf) -> NodeConfig {
    let mut config = NodeConfig::default_for_network(Network::Regtest);
    config.data_dir = data_dir;
    config.p2p.listen.clear();
    config.storage.backend = crash_test_backend(config.storage.backend);
    config
}

fn prune_test_config(data_dir: PathBuf) -> NodeConfig {
    let mut config = test_config(data_dir);
    config.storage.prune_target_mb = 1;
    config
}

fn assert_tip(state: &NodeState, expected: &bitcoin_rs_chain::chain::TipSnapshot) -> Result<()> {
    let tip = state
        .chainstate()
        .applied_tip_snapshot()
        .ok_or_else(|| std::io::Error::other("recovered node has no applied tip"))?;
    assert_eq!(tip.as_ref(), expected);
    Ok(())
}

fn mined_regtest_child_at(prev_blockhash: BlockHash, height: u32) -> Result<Block> {
    let coinbase = Tx {
        version: 2,
        lock_time: LockTime::ZERO,
        inputs: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Script::from_bytes(coinbase_height_push(height)),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        outputs: vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: Script::new(),
        }],
    };
    let mut block = Block {
        header: Header {
            version: 4,
            prev_blockhash,
            merkle_root: Hash256::default(),
            time: Network::Regtest.genesis_block().header.time + height,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txs: vec![coinbase],
    };
    block.header.merkle_root = regtest_fixture::merkle_root(&block.txs)
        .ok_or_else(|| std::io::Error::other("test block has no merkle root"))?;
    regtest_fixture::mine_block_to_declared_target(&mut block)?;

    Ok(block)
}

fn coinbase_height_push(height: u32) -> Vec<u8> {
    let mut push = regtest_fixture::script_num_push(i64::from(height));
    push.push(0x00);
    push
}

const WINDOW_OUTPUT_SAT: u64 = 1;

struct BlockCommitUntilKilled {
    marker: PathBuf,
    height: u32,
}

impl bitcoin_rs_storage::commit::CommitFault for BlockCommitUntilKilled {
    fn before_commit(
        &self,
        prefix: &bitcoin_rs_storage::commit::AcceptedPrefix,
    ) -> core::result::Result<(), bitcoin_rs_storage::CommitError> {
        if prefix.next_head.height != self.height {
            return Ok(());
        }
        std::fs::write(&self.marker, b"window-commit").map_err(|error| {
            bitcoin_rs_storage::CommitError::Storage(bitcoin_rs_storage::StorageError::backend(
                error.to_string(),
            ))
        })?;
        loop {
            std::thread::sleep(Duration::from_mins(1));
        }
    }
}

fn window_spend_tx(previous_output: OutPoint) -> Tx {
    Tx {
        version: 2,
        lock_time: LockTime::ZERO,
        inputs: vec![TxIn {
            previous_output,
            script_sig: Script::from_bytes(vec![0x51]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        outputs: vec![TxOut {
            value: Amount::from_sat(WINDOW_OUTPUT_SAT),
            script_pubkey: Script::from_bytes(vec![0x51]),
        }],
    }
}

fn mined_block_with_txs(prev_blockhash: BlockHash, height: u32, txs: Vec<Tx>) -> Result<Block> {
    let mut block = mined_regtest_child_at(prev_blockhash, height)?;
    block.txs.extend(txs);
    block.header.merkle_root = regtest_fixture::merkle_root(&block.txs)
        .ok_or_else(|| std::io::Error::other("test block has no merkle root"))?;
    regtest_fixture::mine_block_to_declared_target(&mut block)?;
    Ok(block)
}

fn window_commit_blocks() -> Result<(Vec<Block>, Vec<Block>, Vec<Block>)> {
    let mut parent = Network::Regtest.genesis_block().block_hash();
    let mut prefix = Vec::new();
    for height in 1..=100_u32 {
        let block = mined_regtest_child_at(parent, height)?;
        parent = block.block_hash();
        prefix.push(block);
    }
    let funding = OutPoint::new(prefix[0].txs[0].txid(), 0);
    let a1 = window_spend_tx(funding);
    let a1_out = OutPoint::new(a1.txid(), 0);
    let block101 = mined_block_with_txs(parent, 101, vec![a1])?;
    let a2 = window_spend_tx(a1_out);
    let a2_out = OutPoint::new(a2.txid(), 0);
    let a3 = window_spend_tx(a2_out);
    let a3_out = OutPoint::new(a3.txid(), 0);
    let block102 = mined_block_with_txs(block101.block_hash(), 102, vec![a2, a3])?;
    let b1 = window_spend_tx(a3_out);
    let block103 = mined_block_with_txs(block102.block_hash(), 103, vec![b1])?;
    Ok((prefix, vec![block101, block102], vec![block103]))
}

fn run_window_commit_worker(state: &NodeState, data_dir: &Path) -> Result<()> {
    let (prefix, window_a, window_b) = window_commit_blocks()?;
    state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
        Network::Regtest.genesis_block(),
    ))?;
    for block in &prefix {
        state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
            block.clone(),
        ))?;
    }
    let chain = state.chainstate();
    let window_a_images: Vec<_> = window_a
        .iter()
        .cloned()
        .map(bitcoin_rs_consensus::primitives::BlockImage::from_local)
        .collect();
    let window_a_refs: Vec<_> = window_a_images.iter().collect();
    chain
        .apply_window(&window_a_refs)
        .map_err(|error| TestError::message(format!("{error:?}")))?;

    chain.set_commit_fault(std::sync::Arc::new(BlockCommitUntilKilled {
        marker: data_dir.join("crash-test-ready"),
        height: 103,
    }));
    let window_b_images: Vec<_> = window_b
        .iter()
        .cloned()
        .map(bitcoin_rs_consensus::primitives::BlockImage::from_local)
        .collect();
    let window_b_refs: Vec<_> = window_b_images.iter().collect();
    chain
        .apply_window(&window_b_refs)
        .map_err(|error| TestError::message(format!("{error:?}")))?;
    Ok(())
}

// RCV-04
#[test]
fn sigkill_during_window_commit_restarts_to_sequential_prefix() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join("window-commit-node");
    spawn_and_kill_worker("window-commit", &data_dir, Duration::from_secs(120), None)?;

    let (prefix, window_a, window_b) = window_commit_blocks()?;
    let chain: Vec<Block> = prefix
        .iter()
        .chain(&window_a)
        .chain(&window_b)
        .cloned()
        .collect();
    assert_eq!(
        restart_at_replayed_head(
            &data_dir,
            temp.path().join("oracle-node"),
            &chain,
            "window-commit"
        )?,
        prefix.len() + window_a.len(),
        "a window killed inside its commit must leave the last durable window as the tip"
    );
    Ok(())
}

struct EpochCommitUntilKilled {
    marker: PathBuf,
    after_batch: bool,
}

impl EpochCommitUntilKilled {
    fn hold(&self) -> core::result::Result<(), bitcoin_rs_storage::CommitError> {
        std::fs::write(&self.marker, b"epoch-commit").map_err(|error| {
            bitcoin_rs_storage::CommitError::Storage(bitcoin_rs_storage::StorageError::backend(
                error.to_string(),
            ))
        })?;
        loop {
            std::thread::sleep(Duration::from_mins(1));
        }
    }
}

impl bitcoin_rs_storage::commit::CommitFault for EpochCommitUntilKilled {
    fn before_commit(
        &self,
        _prefix: &bitcoin_rs_storage::commit::AcceptedPrefix,
    ) -> core::result::Result<(), bitcoin_rs_storage::CommitError> {
        if self.after_batch {
            return Ok(());
        }
        self.hold()
    }

    fn after_commit(
        &self,
        _prefix: &bitcoin_rs_storage::commit::AcceptedPrefix,
        _receipt: &bitcoin_rs_storage::DurableReceipt,
    ) {
        if self.after_batch {
            let _ = self.hold();
        }
    }
}

fn run_epoch_worker(state: &NodeState, data_dir: &Path, scenario: &str) -> Result<()> {
    let (prefix, window_a, window_b) = window_commit_blocks()?;
    state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
        Network::Regtest.genesis_block(),
    ))?;
    for block in &prefix {
        state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
            block.clone(),
        ))?;
    }
    state.publish_checkpoint()?;
    let chain = state.chainstate();
    let marker = data_dir.join("crash-test-ready");
    if matches!(scenario, "epoch-before-batch" | "epoch-after-batch") {
        chain.set_commit_fault(std::sync::Arc::new(EpochCommitUntilKilled {
            marker: marker.clone(),
            after_batch: scenario == "epoch-after-batch",
        }));
    }
    let images: Vec<_> = window_a
        .iter()
        .chain(&window_b)
        .cloned()
        .map(bitcoin_rs_consensus::primitives::BlockImage::from_local)
        .collect();
    let refs: Vec<_> = images.iter().collect();
    let mut epoch = chain
        .hold_epoch(state.chain_followers())
        .map_err(|error| TestError::message(error.to_string()))?;
    for end in [window_a.len(), refs.len()] {
        let committed = epoch
            .connect_window(&refs[..end])
            .map_err(|error| TestError::message(format!("{error:?}")))?;
        if !committed.is_empty() {
            return Err(TestError::message("the epoch committed before its close"));
        }
    }
    if scenario == "epoch-open" {
        std::fs::write(&marker, b"epoch-open")?;
        loop {
            std::thread::sleep(Duration::from_mins(1));
        }
    }
    if scenario == "epoch-inside-batch" {
        let (name, len) = newest_wal(data_dir)?;
        std::fs::write(data_dir.join(WAL_BEFORE_BATCH), format!("{name}\n{len}"))?;
        chain
            .commit_authority()
            .store()
            .arm_persist_fault(PersistFault::KillBeforeSync);
    }
    epoch
        .commit(&refs)
        .map_err(|error| TestError::message(format!("{error:?}")))?;
    Err(TestError::message(
        "the epoch commit returned instead of holding or killing the process",
    ))
}

fn coin_family(state: &NodeState) -> Result<CoinRows> {
    Ok(state
        .coins()
        .store()
        .iter_prefix(ColumnFamily::Coins, &[])?
        .collect::<core::result::Result<Vec<_>, _>>()?)
}

fn epoch_chain() -> Result<(usize, Vec<Block>)> {
    let (prefix, window_a, window_b) = window_commit_blocks()?;
    let chain = prefix
        .iter()
        .chain(&window_a)
        .chain(&window_b)
        .cloned()
        .collect();
    Ok((prefix.len(), chain))
}

type CoinRows = Vec<(Vec<u8>, Vec<u8>)>;

fn engine_state(data_dir: &Path) -> Result<(usize, CoinRows)> {
    let backend = test_config(data_dir.to_path_buf()).storage.backend;
    let chainstate_dir = data_dir.join("chainstate");
    match backend {
        StorageBackend::RocksDb => engine_state_from(std::sync::Arc::new(
            bitcoin_rs_storage::RocksDbStore::open_with_cache(chainstate_dir, 0)?,
        )),
        #[cfg(feature = "surrealkv")]
        StorageBackend::SurrealKv => engine_state_from(std::sync::Arc::new(
            bitcoin_rs_storage::SurrealKvStore::open_with_cache(chainstate_dir, 0)?,
        )),
        #[cfg(not(feature = "surrealkv"))]
        StorageBackend::SurrealKv => Err(TestError::message(
            "surrealkv is not compiled into this test binary",
        )),
        #[cfg(feature = "mdbx")]
        StorageBackend::Mdbx => engine_state_from(std::sync::Arc::new(
            bitcoin_rs_storage::MdbxStore::open_with_cache(chainstate_dir, 0)?,
        )),
        #[cfg(not(feature = "mdbx"))]
        StorageBackend::Mdbx => Err(TestError::message(
            "mdbx is not compiled into this test binary",
        )),
    }
}

fn engine_state_from<S: KvStore>(store: std::sync::Arc<S>) -> Result<(usize, CoinRows)> {
    let snapshot = durable_snapshot_from(store)?;
    Ok((snapshot.height, snapshot.coins))
}

struct DurableSnapshot {
    height: usize,
    tip: Hash256,
    undo_extent: Option<(u32, Hash256)>,
    coins: CoinRows,
    head_undo: Option<Vec<u8>>,
}

fn durable_snapshot_from<S: KvStore>(store: std::sync::Arc<S>) -> Result<DurableSnapshot> {
    let head = bitcoin_rs_storage::DurableHeadStore::load(
        &bitcoin_rs_storage::KvDurableHeadStore::new(store.clone()),
    )?
    .ok_or_else(|| TestError::message("the engine holds no durable head"))?;
    let coins = store
        .iter_prefix(ColumnFamily::Coins, &[])?
        .collect::<core::result::Result<Vec<_>, _>>()?;
    let head_undo = bitcoin_rs_storage::UndoStore::load_undo(
        &bitcoin_rs_storage::KvUndoStore::new(store.clone()),
        head.height,
        head.tip,
    )?;
    let undo_extent = head.undo_extent;
    Ok(DurableSnapshot {
        height: usize::try_from(head.height)?,
        tip: head.tip,
        undo_extent,
        coins,
        head_undo,
    })
}

fn durable_snapshot(data_dir: &Path) -> Result<DurableSnapshot> {
    let backend = test_config(data_dir.to_path_buf()).storage.backend;
    let chainstate_dir = data_dir.join("chainstate");
    match backend {
        StorageBackend::RocksDb => durable_snapshot_from(std::sync::Arc::new(
            bitcoin_rs_storage::RocksDbStore::open_with_cache(chainstate_dir, 0)?,
        )),
        #[cfg(feature = "surrealkv")]
        StorageBackend::SurrealKv => durable_snapshot_from(std::sync::Arc::new(
            bitcoin_rs_storage::SurrealKvStore::open_with_cache(chainstate_dir, 0)?,
        )),
        #[cfg(not(feature = "surrealkv"))]
        StorageBackend::SurrealKv => Err(TestError::message(
            "surrealkv is not compiled into this test binary",
        )),
        #[cfg(feature = "mdbx")]
        StorageBackend::Mdbx => durable_snapshot_from(std::sync::Arc::new(
            bitcoin_rs_storage::MdbxStore::open_with_cache(chainstate_dir, 0)?,
        )),
        #[cfg(not(feature = "mdbx"))]
        StorageBackend::Mdbx => Err(TestError::message(
            "mdbx is not compiled into this test binary",
        )),
    }
}

fn restart_at_replayed_head(
    data_dir: &Path,
    oracle_dir: PathBuf,
    chain: &[Block],
    context: &str,
) -> Result<usize> {
    let (height, engine_coins) = engine_state(data_dir)?;
    let resumed = NodeState::open(crash_config(context, data_dir.to_path_buf()), None)?;
    let tip = resumed
        .chainstate()
        .applied_tip_snapshot()
        .ok_or_else(|| std::io::Error::other("restarted node has no applied tip"))?;
    assert_eq!(
        usize::try_from(tip.height)?,
        height,
        "{context}: restart lands on the durable head the engine holds"
    );
    let head = height
        .checked_sub(1)
        .and_then(|index| chain.get(index))
        .ok_or_else(|| {
            TestError::message(format!("{context}: head height {height} is off the chain"))
        })?;
    assert_eq!(
        tip.hash,
        head.block_hash().0,
        "{context}: the tip is a block of the chain"
    );
    let oracle = NodeState::open(crash_config(context, oracle_dir), None)?;
    oracle.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
        Network::Regtest.genesis_block(),
    ))?;
    for block in &chain[..height] {
        oracle.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
            block.clone(),
        ))?;
    }
    let replayed = coin_family(&oracle)?;
    assert!(
        engine_coins == replayed,
        "{context}: engine coins before restart ({} rows) differ from sequential execution to the durable head ({} rows)",
        engine_coins.len(),
        replayed.len()
    );
    let restarted = coin_family(&resumed)?;
    assert!(
        restarted == replayed,
        "{context}: restarted coins ({} rows) differ from sequential execution to the durable head ({} rows)",
        restarted.len(),
        replayed.len()
    );
    let (restarted, replayed) = (
        resumed.chainstate().coin_stats_handle().snapshot(),
        oracle.chainstate().coin_stats_handle().snapshot(),
    );
    assert_eq!(
        (
            restarted.muhash.finalize_hash(),
            restarted.height,
            restarted.total_amount,
            restarted.bogo_size,
            restarted.tx_count,
            restarted.utxo_count,
        ),
        (
            replayed.muhash.finalize_hash(),
            replayed.height,
            replayed.total_amount,
            replayed.bogo_size,
            replayed.tx_count,
            replayed.utxo_count,
        ),
        "{context}: restarted coin statistics equal sequential execution to the durable head"
    );
    Ok(height)
}

// RCV-03, RCV-04, SYNC-02
#[test]
fn sigkill_around_an_epoch_commit_restarts_at_the_old_or_the_new_head() -> Result<()> {
    let (old, chain) = epoch_chain()?;
    for (scenario, head) in [
        ("epoch-open", old),
        ("epoch-before-batch", old),
        ("epoch-after-batch", chain.len()),
    ] {
        let temp = tempfile::tempdir()?;
        let data_dir = temp.path().join(format!("{scenario}-node"));
        spawn_and_kill_worker(scenario, &data_dir, Duration::from_secs(120), None)?;

        assert_eq!(
            restart_at_replayed_head(&data_dir, temp.path().join("oracle-node"), &chain, scenario)?,
            head,
            "scenario {scenario} restarts at the head its last durable batch names"
        );
    }
    Ok(())
}

const WAL_BEFORE_BATCH: &str = "wal-before-batch";
#[cfg(unix)]
const SIGKILL: i32 = 9;

fn newest_wal(data_dir: &Path) -> Result<(String, u64)> {
    let mut newest: Option<(u64, String, u64)> = None;
    for entry in std::fs::read_dir(data_dir.join("chainstate"))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(number) = name
            .strip_suffix(".log")
            .and_then(|stem| stem.parse::<u64>().ok())
        else {
            continue;
        };
        if newest.as_ref().is_none_or(|(best, _, _)| number > *best) {
            newest = Some((number, name, entry.metadata()?.len()));
        }
    }
    newest
        .map(|(_, name, len)| (name, len))
        .ok_or_else(|| TestError::message("the chainstate engine has no write-ahead log"))
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
enum WalCut {
    Whole,
    LostBatch,
    LastByte,
}

#[cfg(unix)]
fn cut_wal(data_dir: &Path, cut: WalCut) -> Result<()> {
    let record = std::fs::read_to_string(data_dir.join(WAL_BEFORE_BATCH))?;
    let (name, before) = record
        .split_once('\n')
        .ok_or_else(|| TestError::message("malformed write-ahead log record"))?;
    let before: u64 = before
        .parse()
        .map_err(|error: std::num::ParseIntError| TestError::message(error.to_string()))?;
    let (newest, after) = newest_wal(data_dir)?;
    assert_eq!(
        newest, name,
        "the killed batch went to the recorded write-ahead log"
    );
    assert!(
        after > before,
        "the killed batch reached the write-ahead log"
    );
    let len = match cut {
        WalCut::Whole => return Ok(()),
        WalCut::LostBatch => before,
        WalCut::LastByte => after - 1,
    };
    std::fs::OpenOptions::new()
        .write(true)
        .open(data_dir.join("chainstate").join(name))?
        .set_len(len)?;
    Ok(())
}

#[cfg(unix)]
fn await_self_kill(scenario: &str, data_dir: &Path, budget: Duration) -> Result<()> {
    use std::os::unix::process::ExitStatusExt as _;
    let (mut child, stderr_path) = spawn_worker(scenario, data_dir, None)?;
    let deadline = Instant::now() + budget;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill()?;
            let _ = child.wait();
            return Err(TestError::message(format!(
                "crash worker for {scenario} did not reach the kill seam"
            )));
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    if status.signal() != Some(SIGKILL) {
        let stderr = worker_stderr(&stderr_path);
        return Err(TestError::message(format!(
            "crash worker for {scenario} ended with {status} instead of SIGKILL: {stderr}"
        )));
    }
    Ok(())
}

// RCV-03, RCV-04
#[cfg(unix)]
#[test]
fn sigkill_inside_the_epoch_batch_write_restarts_at_the_old_or_the_new_head() -> Result<()> {
    if !selected_backend_is_rocksdb() {
        return Ok(());
    }
    let (old, chain) = epoch_chain()?;
    for (cut, head) in [
        (WalCut::Whole, chain.len()),
        (WalCut::LostBatch, old),
        (WalCut::LastByte, old),
    ] {
        let context = format!("{cut:?}");
        let temp = tempfile::tempdir()?;
        let data_dir = temp.path().join("epoch-inside-batch-node");
        await_self_kill("epoch-inside-batch", &data_dir, Duration::from_secs(120))?;
        cut_wal(&data_dir, cut)?;

        assert_eq!(
            restart_at_replayed_head(&data_dir, temp.path().join("oracle-node"), &chain, &context)?,
            head,
            "{context}: the engine resolves the killed batch to the whole batch or none of it"
        );
    }
    Ok(())
}

// RCV-04, CMT-04
#[test]
fn a_faulted_epoch_batch_closes_admission_and_restarts_at_a_replayed_head() -> Result<()> {
    if !selected_backend_is_rocksdb() {
        return Ok(());
    }
    let (old, chain) = epoch_chain()?;
    let epoch_blocks: Vec<_> = chain[old..]
        .iter()
        .cloned()
        .map(bitcoin_rs_consensus::primitives::BlockImage::from_local)
        .collect();
    for (fault, head) in [
        (PersistFault::FailApply, old),
        (PersistFault::FailSync, chain.len()),
    ] {
        let context = format!("{fault:?}");
        let temp = tempfile::tempdir()?;
        let data_dir = temp.path().join("faulted-node");
        let state = NodeState::open(crash_config(&context, data_dir.clone()), None)?;
        state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
            Network::Regtest.genesis_block(),
        ))?;
        for block in &chain[..old] {
            state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                block.clone(),
            ))?;
        }
        state.publish_checkpoint()?;
        let chainstate = state.chainstate();
        let error = {
            let mut epoch = chainstate
                .hold_epoch(state.chain_followers())
                .map_err(|error| TestError::message(error.to_string()))?;
            let refs: Vec<_> = epoch_blocks.iter().collect();
            if !epoch
                .connect_window(&refs)
                .map_err(|error| TestError::message(format!("{error:?}")))?
                .is_empty()
            {
                return Err(TestError::message("the epoch committed before its close"));
            }
            chainstate
                .commit_authority()
                .store()
                .arm_persist_fault(fault);
            epoch.commit(&refs).err().ok_or_else(|| {
                TestError::message(format!("{context}: the faulted batch committed"))
            })?
        };
        assert_eq!(
            error.disposition,
            bitcoin_rs_chain::WindowApplyDisposition::Fatal,
            "{context}: a failed epoch batch is fatal"
        );
        assert!(
            chainstate.commit_authority().is_admission_closed(),
            "{context}: a failed epoch batch closes mutation admission"
        );
        assert!(
            !chainstate.coins().has_dirty(),
            "{context}: a failed epoch batch drops every dirty coin record"
        );
        drop(chainstate);
        drop(state);

        assert_eq!(
            restart_at_replayed_head(&data_dir, temp.path().join("oracle-node"), &chain, &context)?,
            head,
            "{context}: restart resolves the failed batch by the durable head"
        );
    }
    Ok(())
}

const CORE_SUBSIDY_SAT: u64 = 5_000_000_000;
const CORE_SPEND_SAT: u64 = 100_000_000;
const OP_1: u8 = 0x51;
const OP_2: u8 = 0x52;
const OP_EQUAL: u8 = 0x87;

struct CoreVector {
    prefix: Vec<Block>,
    window_a: Vec<Block>,
    window_b: Vec<Block>,
}

fn core_spend(previous_output: OutPoint, script_sig: Vec<u8>, outputs: &[&[u8]]) -> Tx {
    Tx {
        version: 2,
        lock_time: LockTime::ZERO,
        inputs: vec![TxIn {
            previous_output,
            script_sig: Script::from_bytes(script_sig),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        outputs: outputs
            .iter()
            .map(|script| TxOut {
                value: Amount::from_sat(CORE_SPEND_SAT),
                script_pubkey: Script::from_bytes(script.to_vec()),
            })
            .collect(),
    }
}

fn core_block(prev_blockhash: BlockHash, height: u32, txs: Vec<Tx>) -> Result<Block> {
    let mut height_push = regtest_fixture::script_num_push(i64::from(height));
    height_push.resize(height_push.len().max(2), 0x00);
    let coinbase = Tx {
        version: 2,
        lock_time: LockTime::ZERO,
        inputs: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Script::from_bytes(height_push),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        outputs: vec![TxOut {
            value: Amount::from_sat(CORE_SUBSIDY_SAT),
            script_pubkey: Script::from_bytes(vec![OP_1]),
        }],
    };
    let mut block = Block {
        header: Header {
            version: 4,
            prev_blockhash,
            merkle_root: Hash256::default(),
            time: Network::Regtest.genesis_block().header.time + height,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: 0,
        },
        txs: core::iter::once(coinbase).chain(txs).collect(),
    };
    block.header.merkle_root = regtest_fixture::merkle_root(&block.txs)
        .ok_or_else(|| std::io::Error::other("test block has no merkle root"))?;
    regtest_fixture::mine_block_to_declared_target(&mut block)?;
    Ok(block)
}

fn core_vector() -> Result<CoreVector> {
    let mut parent = Network::Regtest.genesis_block().block_hash();
    let mut prefix = Vec::new();
    for height in 1..=100_u32 {
        let block = core_block(parent, height, Vec::new())?;
        parent = block.block_hash();
        prefix.push(block);
    }
    let coinbase_of = |height: usize| OutPoint::new(prefix[height - 1].txs[0].txid(), 0);
    let equal_two: &[u8] = &[OP_2, OP_EQUAL];
    let locked = core_spend(coinbase_of(1), Vec::new(), &[equal_two, equal_two]);
    let locked_txid = locked.txid();
    let block101 = core_block(parent, 101, vec![locked])?;
    let unlock = core_spend(OutPoint::new(locked_txid, 0), vec![OP_2], &[&[OP_1]]);
    let block102 = core_block(block101.block_hash(), 102, vec![unlock])?;
    let plain = core_spend(coinbase_of(2), Vec::new(), &[&[OP_1]]);
    let block103 = core_block(block102.block_hash(), 103, vec![plain])?;
    let false_unlock = core_spend(OutPoint::new(locked_txid, 1), vec![OP_1], &[&[OP_1]]);
    let block104 = core_block(block103.block_hash(), 104, vec![false_unlock])?;
    let block105 = core_block(block104.block_hash(), 105, Vec::new())?;
    Ok(CoreVector {
        prefix,
        window_a: vec![block101, block102],
        window_b: vec![block103, block104, block105],
    })
}

const CORE_TIP: &str = "097ce04d1066197a9af853d0bd917d26c923f591ca02425370017ec042a6a07d";
const CORE_REJECTED: &str = "50bdcb5fcee9cb996dc824893f8b390d78bf3ef23f577823e4623f1acb0a4334";
const CORE_REJECT_CLASS: &str = "block-script-verify-flag-failed";
const CORE_MUHASH: &str = "59f07fb9ef9c032fc055e5134b303d3d95bec97a7b0ae328b1179886f7377d45";
const CORE_TXOUTS: u64 = 104;

fn assert_core_tip(state: &NodeState, context: &str) -> Result<()> {
    let chainstate = state.chainstate();
    let tip = chainstate
        .applied_tip_snapshot()
        .ok_or_else(|| std::io::Error::other("the node has no applied tip"))?;
    assert_eq!(tip.hash.to_string(), CORE_TIP, "{context}: applied tip");
    let head = state
        .durable_head()
        .load()?
        .ok_or_else(|| TestError::message("the durable head must exist"))?;
    assert_eq!(head.tip.to_string(), CORE_TIP, "{context}: durable head");
    let stats = chainstate.coin_stats_handle().snapshot();
    assert_eq!(
        stats.muhash.finalize_hash().to_string_be(),
        CORE_MUHASH,
        "{context}: coins at the head"
    );
    assert_eq!(stats.utxo_count, CORE_TXOUTS, "{context}: coin count");
    Ok(())
}

// WIN-08, RCV-04, SYNC-02
#[test]
fn an_invalid_script_inside_an_open_epoch_fails_and_lands_where_core_does() -> Result<()> {
    let vector = core_vector()?;
    let temp = tempfile::tempdir()?;
    let data_dir = temp.path().join("core-vector-node");
    let config = crash_config("core-vector", data_dir.clone());
    let state = NodeState::open(config.clone(), None)?;
    state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
        Network::Regtest.genesis_block(),
    ))?;
    for block in &vector.prefix {
        state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
            block.clone(),
        ))?;
    }
    let images = |blocks: &[Block]| -> Vec<bitcoin_rs_consensus::primitives::BlockImage> {
        blocks
            .iter()
            .cloned()
            .map(bitcoin_rs_consensus::primitives::BlockImage::from_local)
            .collect()
    };
    let (window_a, window_b) = (images(&vector.window_a), images(&vector.window_b));
    let refs: Vec<_> = window_a.iter().chain(&window_b).collect();
    let chainstate = state.chainstate();
    let error = {
        let mut epoch = chainstate
            .hold_epoch(state.chain_followers())
            .map_err(|error| TestError::message(error.to_string()))?;
        if !epoch
            .connect_window(&refs[..window_a.len()])
            .map_err(|error| TestError::message(format!("{error:?}")))?
            .is_empty()
        {
            return Err(TestError::message("the epoch committed before the failure"));
        }
        epoch
            .connect_window(&refs)
            .err()
            .ok_or_else(|| TestError::message("the epoch connects the invalid script"))?
    };

    let applied_in_window_b = error
        .applied
        .checked_sub(window_a.len())
        .ok_or_else(|| TestError::message("the epoch did not commit the first window"))?;
    let first_failure = vector
        .window_b
        .get(applied_in_window_b)
        .ok_or_else(|| TestError::message("the failure names no block of the window"))?;
    assert_eq!(first_failure.block_hash().0.to_string(), CORE_REJECTED);
    let ConnectFailure::Apply(bitcoin_rs_chain::ApplyError::Consensus(consensus)) =
        error.source.as_ref()
    else {
        return Err(TestError::message(format!(
            "the first failure is not a consensus rejection: {}",
            error.source
        )));
    };
    let invalid_code = bitcoin_rs_consensus::script::ScriptError::Invalid {
        code: bitcoin_rs_consensus::script::ScriptErrCode::EvalFalse,
    }
    .to_string();
    assert!(
        matches!(
            consensus,
            bitcoin_rs_consensus::ConsensusError::Script { reason, .. } if *reason == invalid_code
        ),
        "the first failure is Core's SCRIPT_ERR_EVAL_FALSE: {consensus}"
    );
    assert_eq!(
        bitcoin_rs_wire::mining::consensus_reject_reason(consensus)
            .split_once(' ')
            .map(|(class, _)| class),
        Some(CORE_REJECT_CLASS)
    );
    assert_eq!(
        error
            .committed
            .iter()
            .map(|outcome| outcome.hash.to_string())
            .collect::<Vec<_>>(),
        vector
            .window_a
            .iter()
            .chain(&vector.window_b[..applied_in_window_b])
            .map(|block| block.block_hash().0.to_string())
            .collect::<Vec<_>>(),
        "the epoch commits every block before the first failure"
    );
    assert_core_tip(&state, "after the failure")?;
    drop(chainstate);
    drop(state);

    let chain: Vec<Block> = vector
        .prefix
        .iter()
        .chain(&vector.window_a)
        .chain(&vector.window_b)
        .cloned()
        .collect();
    assert_eq!(
        restart_at_replayed_head(
            &data_dir,
            temp.path().join("oracle-node"),
            &chain,
            "core-vector"
        )?,
        vector.prefix.len() + vector.window_a.len() + applied_in_window_b,
        "the engine holds the head before the first failure"
    );
    assert_core_tip(&NodeState::open(config, None)?, "after a restart")
}

use bitcoin_rs_index::{
    BasicFilter, CapabilityState, DerivedIndexInfo, IndexCapability, IndexWatermark, Indexer,
    ScriptHash, ScriptHistoryRecord, ScriptIndexRecord, TransactionBlock, TxQueryError,
};

const INDEX_READY_BUDGET: Duration = Duration::from_secs(120);

fn index_test_config(data_dir: PathBuf) -> NodeConfig {
    let mut config = test_config(data_dir);
    config.indexes.txindex = true;
    config.indexes.blockfilterindex = true;
    config.indexes.script_index = bitcoin_rs_node::ScriptIndexMode::Full;
    config
}

fn index_chain() -> Result<Vec<Block>> {
    let (mut prefix, spends, _) = window_commit_blocks()?;
    prefix.extend(spends.into_iter().take(1));
    Ok(prefix)
}

struct IndexCommitUntilKilled {
    marker: PathBuf,
    height: u32,
    after_batch: bool,
}

impl IndexCommitUntilKilled {
    fn hold(&self) -> core::result::Result<(), bitcoin_rs_storage::CommitError> {
        std::fs::write(&self.marker, b"index-commit").map_err(|error| {
            bitcoin_rs_storage::CommitError::Storage(bitcoin_rs_storage::StorageError::backend(
                error.to_string(),
            ))
        })?;
        loop {
            std::thread::sleep(Duration::from_mins(1));
        }
    }
}

impl bitcoin_rs_storage::commit::CommitFault for IndexCommitUntilKilled {
    fn before_commit(
        &self,
        prefix: &bitcoin_rs_storage::commit::AcceptedPrefix,
    ) -> core::result::Result<(), bitcoin_rs_storage::CommitError> {
        if !self.after_batch && prefix.next_head.height == self.height {
            self.hold()
        } else {
            Ok(())
        }
    }

    fn after_commit(
        &self,
        prefix: &bitcoin_rs_storage::commit::AcceptedPrefix,
        _receipt: &bitcoin_rs_storage::DurableReceipt,
    ) {
        if self.after_batch && prefix.next_head.height == self.height {
            let _ = self.hold();
        }
    }
}

fn wait_for_index_ready(state: &NodeState, context: &str) -> Result<()> {
    let deadline = Instant::now() + INDEX_READY_BUDGET;
    loop {
        match &state.derived_index_status().capability().state {
            CapabilityState::Ready => return Ok(()),
            CapabilityState::Failed { reason } => {
                return Err(TestError::message(format!(
                    "{context}: derived index failed while catching up: {reason}"
                )));
            }
            other => {
                if Instant::now() >= deadline {
                    return Err(TestError::message(format!(
                        "{context}: index not ready within {INDEX_READY_BUDGET:?}: {other:?}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn run_index_commit_worker(state: &mut NodeState, data_dir: &Path, scenario: &str) -> Result<()> {
    let mut chain = index_chain()?;
    let spend = chain
        .pop()
        .ok_or_else(|| TestError::message("index fixture ends with the first spend"))?;
    let height = u32::try_from(chain.len() + 1)?;
    for block in std::iter::once(Network::Regtest.genesis_block()).chain(chain) {
        state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
            block,
        ))?;
    }
    state.start_index_workers()?;
    wait_for_index_ready(state, scenario)?;
    let chainstate = state.chainstate();
    chainstate.set_commit_fault(std::sync::Arc::new(IndexCommitUntilKilled {
        marker: data_dir.join("crash-test-ready"),
        height,
        after_batch: scenario == "index-after-commit",
    }));
    state.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
        spend,
    ))?;
    Err(TestError::message(
        "the index commit returned instead of holding for the kill",
    ))
}

fn persisted_tx_lookup(data_dir: &Path) -> Result<Option<IndexWatermark>> {
    fn read(store: impl KvStore) -> Result<Option<IndexWatermark>> {
        let watermark = Indexer::new(std::sync::Arc::new(store))
            .capability_watermark(IndexCapability::TxLookup)
            .map_err(bitcoin_rs_index::runtime::DerivedIndexWorkerError::from)?;
        Ok(watermark)
    }

    let dir = data_dir.join("txindex");
    match test_config(data_dir.to_path_buf()).storage.backend {
        StorageBackend::RocksDb => read(bitcoin_rs_storage::RocksDbStore::open_with_cache(dir, 0)?),
        #[cfg(feature = "surrealkv")]
        StorageBackend::SurrealKv => {
            read(bitcoin_rs_storage::SurrealKvStore::open_with_cache(dir, 0)?)
        }
        #[cfg(not(feature = "surrealkv"))]
        StorageBackend::SurrealKv => Err(TestError::message(
            "surrealkv is not compiled into this test binary",
        )),
        #[cfg(feature = "mdbx")]
        StorageBackend::Mdbx => read(bitcoin_rs_storage::MdbxStore::open_with_cache(dir, 0)?),
        #[cfg(not(feature = "mdbx"))]
        StorageBackend::Mdbx => Err(TestError::message(
            "mdbx is not compiled into this test binary",
        )),
    }
}

#[derive(Debug, PartialEq)]
struct IndexAnswers {
    transactions: Vec<Option<(Tx, TransactionBlock)>>,
    history: Vec<ScriptHistoryRecord>,
    unspent: Vec<ScriptIndexRecord>,
    filters: Vec<Option<BasicFilter>>,
    index_info: DerivedIndexInfo,
    filter_info: DerivedIndexInfo,
}

fn capture_index_answers(
    state: &NodeState,
    chain: &[Block],
    allowed_height: usize,
    spend_script: &ScriptHash,
) -> Result<IndexAnswers> {
    let genesis = Network::Regtest.genesis_block();
    let blocks = || std::iter::once(&genesis).chain(&chain[..allowed_height]);
    let index = state
        .derived_index_query()
        .ok_or_else(|| TestError::message("txindex query must exist"))?;
    let transactions = blocks()
        .flat_map(|block| block.txs.iter())
        .map(|tx| index.transaction_block(&tx.txid()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let scripts = state
        .script_index_query()
        .ok_or_else(|| TestError::message("script index query must exist"))?;
    let history = scripts.history_page(*spend_script, None, 100)?;
    let unspent = scripts.unspent_outputs(*spend_script)?;
    let filters_query = state
        .compact_filter_query()
        .ok_or_else(|| TestError::message("compact filter query must exist"))?;
    let filters = blocks()
        .map(|block| filters_query.block_filter(Hash256::from(block.block_hash())))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(IndexAnswers {
        transactions,
        history,
        unspent,
        filters,
        index_info: index.index_info()?,
        filter_info: filters_query.filter_index_info()?,
    })
}

fn assert_index_unavailable(
    state: &NodeState,
    chain: &[Block],
    allowed_height: usize,
    spend_script: &ScriptHash,
) -> Result<()> {
    let tip = &chain[allowed_height - 1];
    let probe = tip.txs[0].txid();
    let index = state
        .derived_index_query()
        .ok_or_else(|| TestError::message("txindex query must exist"))?;
    assert!(
        matches!(index.transaction(&probe), Err(TxQueryError::Unavailable(_))),
        "txindex must answer unavailable before the index opens, not an empty miss"
    );
    let scripts = state
        .script_index_query()
        .ok_or_else(|| TestError::message("script index query must exist"))?;
    assert!(
        matches!(
            scripts.history_page(*spend_script, None, 100),
            Err(TxQueryError::Unavailable(_))
        ),
        "script history must answer unavailable before the index opens, not an empty page"
    );
    let filters_query = state
        .compact_filter_query()
        .ok_or_else(|| TestError::message("compact filter query must exist"))?;
    assert!(
        matches!(
            filters_query.block_filter(Hash256::from(tip.block_hash())),
            Err(TxQueryError::Unavailable(_))
        ),
        "compact filters must answer unavailable before the index opens, not an empty miss"
    );
    match filters_query.filter_index_info() {
        Ok(info) => assert!(
            !info.synced,
            "filter index must not claim synced before the index opens"
        ),
        Err(TxQueryError::Unavailable(_)) => {}
        Err(error) => {
            return Err(TestError::message(format!(
                "filter index info before the index opens must be unavailable or unsynced, not {error}"
            )));
        }
    }
    Ok(())
}

// RCV-02, RCV-04, IDX-03, IDX-05
#[test]
fn sigkill_around_a_durable_commit_replays_bodies_and_resumes_derived_indexes() -> Result<()> {
    let chain = index_chain()?;
    let prefix_height = chain.len() - 1;
    let before_spend = IndexWatermark {
        height: u32::try_from(prefix_height)?,
        hash: *chain[prefix_height - 1].block_hash().as_bytes(),
    };
    let spend_script = ScriptHash::from_script_bytes(&[0x51]);
    for (scenario, allowed_height) in [
        ("index-before-commit", prefix_height),
        ("index-after-commit", chain.len()),
    ] {
        let temp = tempfile::tempdir()?;
        let data_dir = temp.path().join(format!("{scenario}-node"));
        spawn_and_kill_worker(scenario, &data_dir, Duration::from_secs(120), None)?;
        assert_eq!(
            persisted_tx_lookup(&data_dir)?,
            Some(before_spend),
            "{scenario}: persisted TxLookup must end at the block before the spend"
        );
        let allowed_height_u32 = u32::try_from(allowed_height)?;
        let allowed_tip = Hash256::from(chain[allowed_height - 1].block_hash());
        let oracle_dir = temp.path().join("oracle-node");
        let (oracle_answers, oracle_coins, oracle_undo, oracle_undo_extent) = {
            let mut oracle = NodeState::open(index_test_config(oracle_dir.clone()), None)?;
            oracle.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                Network::Regtest.genesis_block(),
            ))?;
            for block in &chain[..allowed_height] {
                oracle.apply_block(&bitcoin_rs_consensus::primitives::BlockImage::from_local(
                    block.clone(),
                ))?;
            }
            oracle.start_index_workers()?;
            wait_for_index_ready(&oracle, scenario)?;
            let answers = capture_index_answers(&oracle, &chain, allowed_height, &spend_script)?;
            let coins = coin_family(&oracle)?;
            let undo = bitcoin_rs_storage::UndoStore::load_undo(
                &*oracle.undo_store(),
                allowed_height_u32,
                allowed_tip,
            )?;
            let head = bitcoin_rs_storage::DurableHeadStore::load(&*oracle.durable_head())?
                .ok_or_else(|| TestError::message("the oracle holds no durable head"))?;
            assert_eq!(
                (head.height, head.tip),
                (allowed_height_u32, allowed_tip),
                "{scenario}: oracle head"
            );
            (answers, coins, undo, head.undo_extent)
        };
        let crashed = durable_snapshot(&data_dir)?;
        assert_eq!(
            crashed.height, allowed_height,
            "{scenario}: durable head height before replay"
        );
        assert_eq!(
            crashed.tip, allowed_tip,
            "{scenario}: durable head hash before replay"
        );
        assert_eq!(
            crashed.undo_extent, oracle_undo_extent,
            "{scenario}: referenced undo extent before replay"
        );
        assert_eq!(
            crashed.head_undo, oracle_undo,
            "{scenario}: referenced undo bytes before replay"
        );
        assert_eq!(
            crashed.coins, oracle_coins,
            "{scenario}: engine coins before replay"
        );
        if allowed_height == chain.len() {
            assert!(
                crashed
                    .head_undo
                    .as_ref()
                    .is_some_and(|undo| !undo.is_empty()),
                "{scenario}: the applied spend must leave a restorable undo record"
            );
        }
        let restart_answers = |context: &str, expected: IndexWatermark| -> Result<IndexAnswers> {
            let mut resumed = NodeState::open(index_test_config(data_dir.clone()), None)?;
            let tip = resumed
                .chainstate()
                .applied_tip_snapshot()
                .ok_or_else(|| std::io::Error::other("restarted node has no applied tip"))?;
            assert_eq!(
                (tip.height, tip.hash),
                (allowed_height_u32, allowed_tip),
                "{context}: restart replays to the durable head"
            );
            assert_eq!(
                coin_family(&resumed)?,
                oracle_coins,
                "{context}: restarted engine coins"
            );
            let undo = bitcoin_rs_storage::UndoStore::load_undo(
                &*resumed.undo_store(),
                allowed_height_u32,
                allowed_tip,
            )?;
            assert_eq!(undo, oracle_undo, "{context}: restarted referenced undo");
            assert_index_unavailable(&resumed, &chain, allowed_height, &spend_script)?;
            assert_eq!(
                persisted_tx_lookup(&data_dir)?,
                Some(expected),
                "{context}: opening the node must preserve the saved TxLookup frontier"
            );
            resumed.start_index_workers()?;
            wait_for_index_ready(&resumed, context)?;
            capture_index_answers(&resumed, &chain, allowed_height, &spend_script)
        };
        let first = restart_answers(&format!("{scenario} first restart"), before_spend)?;
        assert_eq!(
            first, oracle_answers,
            "{scenario}: derived indexes after catch-up equal the clean replay"
        );
        let second = restart_answers(
            &format!("{scenario} second restart"),
            IndexWatermark {
                height: allowed_height_u32,
                hash: *chain[allowed_height - 1].block_hash().as_bytes(),
            },
        )?;
        assert_eq!(
            second, oracle_answers,
            "{scenario}: derived indexes survive a second restart unchanged"
        );
        if allowed_height < chain.len() {
            assert!(
                first.history.is_empty(),
                "{scenario}: the unapplied spend must not appear in script history"
            );
        } else {
            assert_eq!(
                first.history,
                vec![ScriptHistoryRecord {
                    txid: chain[allowed_height - 1].txs[1].txid(),
                    height: allowed_height_u32
                }],
                "{scenario}: script history names the applied spend"
            );
        }
        assert!(
            matches!(first.filters.last(), Some(Some(_))),
            "{scenario}: the tip block must publish a compact filter after catch-up"
        );
    }
    Ok(())
}
