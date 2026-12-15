# Startup

The binary parses the CLI, resolves config, opens the data directory under a lock, restores chainstate from an accepted checkpoint or cold, verifies the recent tip, then binds services in a fixed order: metrics, RPC sockets, optional pool listeners, RPC serving threads, P2P, and finally the event loop. Most steps log one INFO or DEBUG line you can match against a real run; the metrics bind and ZMQ bind emit no line. [run/first-start.md](../run/first-start.md) covers the operator procedure, [embed/lifecycle.md](../embed/lifecycle.md) covers embedding, and `EVT-02` in `docs/contracts/chain-events.md` owns the event contract.

## From main to open

`main` (`bin/bitcoin-rs/src/main.rs`) parses `CliArgs` and calls `config::resolve` to combine the optional `--config` and `--bitcoin-conf` files with environment and CLI settings. `bitcoin_rs_node::run` (`crates/node/src/run.rs`) calls `start_node_with_logging` in `crates/node/src/lifecycle.rs`. The embedded `start_node` entry uses the same startup path:

1. `config.validate()` again at the node boundary (`lifecycle.rs`).
2. Register consensus trace probes. Initialize the global Rayon pool to the lower of the available parallelism and 8 threads (`cap_global_thread_pool`, `lifecycle.rs`). If the process configured the pool before startup, keep that pool.
   The node uses its actual worker count to size the CPU permits for validation and live index preparation.
3. `NodeState::open` (`crates/node/src/state/open.rs`), the storage and chainstate open described next.
4. Start index workers, then log `bitcoin-rs node booting` with the full config (`lifecycle.rs`).
5. Init metrics (`init_metrics_services`, `lifecycle.rs`) when `--metrics-bind` is set, plus the readiness sampler.
6. Attach the `on_cancel` hook to the external shutdown latch (after RPC sockets bind and the pool starts, `lifecycle.rs`) so cancellation triggers both the state shutdown latch and the chainstate shutdown request. When signals are enabled, `ShutdownHandler::install` runs earlier, before `NodeState::open`, and triggers only that external shutdown latch under the admission lock.

## Opening the state

`NodeState::open_inner` (`open.rs`) runs in this order:

1. `config.validate()`, create the data dir, acquire the data-dir lock (`DataDirLock::acquire`, `open.rs`). A second process on the same datadir fails here with a `DataDirLock` error.
2. `initialize_data_dir` (`open.rs`) creates the process epoch used by recovery evidence.
3. Clamp the dbcache budget to `[16 MiB, 1 TiB]`, then split it between chainstate and derived indexes: when any derived index is enabled, the index allowance receives 20%, floored to whole bytes, and chainstate receives the remainder. With all derived indexes disabled, chainstate receives the whole budget. With MDBX, give the entire chainstate allowance to `CoinStore`. With RocksDB or SurrealKV, give half to the engine, rounded down to whole bytes, and the rest to coins. Use these shares as the node ledger's engine and coin owner caps, then call `NodeStorage::open` (`open.rs`). The startup log's `chainstate_cache_bytes` still reports the full chainstate allowance before this split. `txindex_cache_bytes` names the derived-index allowance, and `total_cache_bytes` retains its meaning. These allowances and the ledger's resident accounting are not a process RSS limit.
4. Bind ZMQ publisher sockets from `[[notifications.zmq]]` TOML endpoints (`open.rs`; key form in [reference/config-keys.md](../reference/config-keys.md)).
5. `require_full_script_attestation` then `prepare_initial_state_with_engine` (`open.rs`): check the durable head script attestation, then restore the selected ordinary checkpoint or start cold.

   ```
   INFO bitcoin_rs_node::state::open: restored chainstate checkpoint height=5 hash=0ef5cd...
   INFO bitcoin_rs_chain::recovery: chainstate restore selected restore_source="cold" reason="no_complete_checkpoint"
   ```

   The cold variant reconciles the durable head from canonical block bodies and undo records. A checkpoint fallback with a gap above `STALE_RESTORE_ERROR_THRESHOLD` logs the `stale checkpoint restore` error (`open.rs`).
6. Open the mempool, script cache, and fee history; build `Chainstate::from_parts` (`open.rs`).
7. Construct the P2P service with resolved slots: `FAST_OUTBOUND_PEER_TARGET` under `--fast-sync`, otherwise `P2P_OUTBOUND_FULL_RELAY_SLOTS`; services flags include `NETWORK_LIMITED` when pruning (`open.rs`).
8. Install the tip-staged hook for mining, the mempool gateway, block-announce queue, and chain followers (`open.rs`).
9. Configure checkpointing and clear any disconnect marker (`open.rs`); an unrecoverable durable-head gap returns `UnrecoverableDurableHeadGap` naming the three on-disk paths to fix or wipe.
10. Restore the mempool snapshot (`open.rs`) with its `mempool snapshot revalidation finished` line, then open the block sync.
11. `verify_startup_window` (`open.rs`) re-verifies the last `STARTUP_VERIFY_DEPTH = 6` blocks (`crates/chain/src/verify.rs`) at `CheckLevel::CheckUndoAndCommitments`, logging `startup verification passed blocks=5` (`open.rs`). Failure returns `StartupVerification` with the four paths to inspect.

One real cold start, trimmed (timestamps and LSM-tree table recovery removed; `$DATA` is the data directory):

```
INFO bitcoin_rs_chain::recovery: chainstate restore selected restore_source="cold" reason="no_complete_checkpoint"
INFO bitcoin_rs_node::state::open: no mempool snapshot; starting with an empty pool status="missing"
INFO bitcoin_rs_node::state::open: opened storage backend with effective cache capacities backend="rocksdb" chainstate_cache_bytes=471859200 txindex_cache_bytes=0 total_cache_bytes=471859200
INFO bitcoin_rs_node::lifecycle: bitcoin-rs node booting config=NodeConfig { network: Regtest, data_dir: "$DATA", ... }
DEBUG bitcoin_rs_node::state::open: startup verification passed blocks=0
```

## Binding services

After `NodeState::open`, `start_node_with_logging` sets up the remaining services in `lifecycle.rs`: P2P chain query, mining coordinator, block announcer (with the stale-tip retainer from [header-sync-and-block-download.md](header-sync-and-block-download.md)), the pow-valid announce hook, tx relay and tx ingress workers, then genesis bootstrap.

The bind order is:

1. RPC: `bind_rpc` binds the RPC sockets first; after the pool starts, `start_rpc_listeners` spawns one thread per surface and logs one line per surface (`lifecycle.rs`):
   `INFO bitcoin_rs_node::lifecycle: rpc listener bound addr=127.0.0.1:46733 surface=Shared`
2. Pool (feature-gated): `pool.start()` binds its listeners after `bind_rpc` and before `start_rpc_listeners` (`lifecycle.rs`, `crates/node/src/pool.rs`).
3. P2P: `P2pService::start` (`lifecycle.rs`) binds the listener:
   `INFO bitcoin_rs_p2p::service: p2p listener bound addr=127.0.0.1:0` (port `:0` on regtest; the log shows the requested value, the actual socket appears in `ss`/metrics).
4. Chainstate maintenance worker, then the event loop thread (`lifecycle.rs`).

`bind 127.0.0.1:0` in the booting config line is what was requested; use the `rpc listener bound` line for the real RPC address, or `--rpc-bind 127.0.0.1:8332` style fixed ports to make it predictable.

## The event loop

The event loop waits for shutdown, the one-second sync timer, or a peer wake. A timer or wake offers work to the chain writer. At most one wake can wait while that writer runs `BlockSync::tick` (see [header-sync-and-block-download.md](header-sync-and-block-download.md)). The loop requests shutdown if chainstate closes for recovery. It reports sync progress by elapsed time, regardless of the number of wakes.

Every 1,024 iterations (`STATS_INTERVAL`), `event_loop.rs` logs `event loop heartbeat` at debug level with the iteration count and the number of sync wake requests.

## Shutdown

`teardown` (`crates/node/src/lifecycle.rs`) signals shutdown and drains commit producers before stopping the indexes. On a clean shutdown outside recovery, `publish_clean_checkpoint_if_eligible` publishes a checkpoint for the applied tip before the node saves the optional mempool snapshot. The success log ends with `INFO bitcoin_rs_node::lifecycle: bitcoin-rs node exited cleanly`. Signal handling, clean-checkpoint eligibility, and upgrade behavior are in [run/shutdown-and-upgrade.md](../run/shutdown-and-upgrade.md).

## Failure modes at startup

| Symptom | Owner | Error or log |
|---|---|---|
| Another process holds the datadir | `DataDirLock::acquire` (`open.rs`) | `DataDirLock` error from `NodeOpenError` |
| Durable head gap that replay cannot close | `recover_disconnect_marker` (`open.rs`) | `UnrecoverableDurableHeadGap { chainstate, checkpoints, txindex, source }` |
| Last 6 blocks fail undo/commitment checks | `verify_startup_window` (`open.rs`) | `StartupVerification` naming blocks, chainstate, checkpoints, txindex paths |
| Stored chain was not fully script-validated | `require_full_script_attestation` (`open.rs`) | warning `the stored chain was not fully script-validated; rebuilding it with full validation` (`require_full_script_attestation` in `crates/chain/src/recovery.rs`) |
| RPC port taken | `bind_rpc` | `failed to bind RPC listener at {address}` (`run.rs`) |
| Metrics evidence identity mismatch | `init_metrics_services` | `metrics recorder already serves a different evidence identity` (`run.rs`) |

## Where this is proven

| Invariant | Test | Location |
|---|---|---|
| Event-loop progress uses elapsed time | `telemetry_uses_elapsed_time_not_wake_count` | `crates/node/src/event_loop.rs` |
| Startup window depth and level | `STARTUP_VERIFY_DEPTH = 6`, `CheckLevel::CheckUndoAndCommitments` | `crates/chain/src/verify.rs`, `open.rs` |
| Durable head recovery | `torn_disconnect_replays_parent_tip` | `crates/node/crash_recovery_tests.rs` |
| Crash recovery end to end | crash-recovery suite | `crates/node/crash_recovery_tests.rs` (clause `SYNC-05` evidence) |

Commands run for this page: the regtest traces above come from `./target/release/bitcoin-rs --network regtest --data-dir $DATA --log-level debug` with `generatetoaddress` over RPC; the restart traces (checkpoint restore lines) come from a second and third start on the same datadir.

Contracts named: `EVT-02`, `SYNC-05` (`docs/contracts/chain-events.md`, `docs/contracts/synchronization.md`).

## Limits

- ZMQ bind lines are not shown here: the traced run configured no `[[notifications.zmq]]` endpoints (the booting line shows `zmq: []`), so no ZMQ socket was bound and no bind line was logged (`open.rs`).
- The traced run had `pool: None` in its config (visible in the booting line), so `pool.start()` was skipped; the pool bind step is read from source only (`lifecycle.rs`).
- The `stale checkpoint restore` error line was read from source (`open.rs`), not reproduced; producing it requires a witness gap above `STALE_RESTORE_ERROR_THRESHOLD`.
