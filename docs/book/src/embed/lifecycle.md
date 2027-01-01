# Node lifecycle

`Node::start` returns a running node. `Node::shutdown` stops it and publishes a checkpoint when shutdown is clean and an applied tip exists. Dropping the node without calling `shutdown` runs the same ordered teardown in startup-abort mode and publishes no checkpoint (`EMB-07`).

`Node::start` uses `crates/node/src/lifecycle.rs::start_node`. Both shutdown paths use `NodeServices::teardown` (`EMB-01`).

## Start

`Node::start(config, RuntimeInputs)` does the following before it returns:

1. `config.validate()` refuses an empty data directory and an uncompiled storage backend.
2. `NodeState::open` acquires the data-directory lock, opens the selected storage engine, restores or validates chainstate, and restores the mempool snapshot when one exists.
3. `start_index_workers` starts the derived index worker when an index is enabled.
4. Metrics, RPC listeners, P2P listeners, and the event loop start.

Every worker, socket owner, and channel end is recorded in a startup guard at creation. A later bootstrap failure rolls back through the same ordered teardown in `StartupAbort` mode and never publishes a checkpoint.

`Node::start` passes `install_signals = false` to `start_node`, so an embedded node does not install process signal handlers. The daemon's `run()` passes `true` and wires `SIGTERM` and `SIGINT` into the same shutdown path. An embedder that wants signal-driven shutdown passes its own receiver through `RuntimeInputs::with_shutdown`.

The node never creates, enters, or retains a runtime. Both `start` and `shutdown` are futures that the caller polls on its executor (`EMB-02`); `Node::start` and `Node::shutdown` run lifecycle work on a spawned `bitcoin-rs-embed-lifecycle` thread, and `Node::start` also starts the `bitcoin-rs-embed` request worker for async `Node` calls.

## Readiness

`Node::start` returns after storage open, recovery, and thread spawn. The first `snapshot()` reflects the resumed applied tip, not node readiness; call `Node::is_ready()` for the readiness predicate (`SYNC-01`).

```rust
let node = runtime.block_on(Node::start(config, RuntimeInputs::default()))?;
let tip = node.snapshot();
assert_eq!(tip.tip_height, 0, "fresh regtest chain holds genesis only");
```

A node reopened on a cleanly shut down data directory returns the stored height. The in-process test [`embedded_node_lifecycle_round_trip`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/node/tests.rs) seeds 100 regtest blocks, restarts, and asserts the resumed height.

## Bound addresses

RPC listeners bind, and the node records the real bound address with its surface:

```text
{"timestamp":"2026-11-01T16:44:24.418584Z","level":"INFO","fields":{"message":"rpc listener bound","addr":"127.0.0.1:44089","surface":"Shared"},"target":"bitcoin_rs_node::lifecycle"}
```

The record lives in `NodeServices::rpc_addresses` and is filled from `TcpListener::local_addr`, so binding `127.0.0.1:0` yields the kernel-assigned port. The accessor on `NodeServices` is crate-private and compiled for tests only. The public `Node` has no address accessor.

Choose a known free port, or, if you bind to `:0`, install a logger compatible with the `log` crate that preserves key/value fields before calling `Node::start`. Enable `INFO` for `bitcoin_rs_node::lifecycle` and read the structured `addr` field of the `rpc listener bound` record at `INFO` level. A `tracing` subscriber alone does not receive `log` records. The test harness reaches the crate-private accessor because it lives inside the crate.

The P2P listener logs its configured address, not the bound one. A run with `--p2p-listen 127.0.0.1:0` prints `addr=127.0.0.1:0`, so that log line does not tell you which port the kernel chose.

## Shutdown

`Node::shutdown(self)` consumes the node and runs the ordered sequence exactly once; repeated entry is inert (`EMB-07`). `EMB-01` defines the shutdown order.

1. The node signals shutdown to node and chainstate workers and requests P2P shutdown.
2. The node drains commit producers, including the event loop, then stops the automatic prune worker. If either stage times out, the node skips the index join and the clean checkpoint.
3. Once those workers stop, the node joins the derived-index worker within the remaining drain deadline. A timeout records `JoinDeadlineExceeded` and poisons the namespace.
4. The node joins the remaining services, including RPC listeners, metrics, P2P workers, and bootstrap, checkpoint, and signal workers.
5. The node publishes a clean checkpoint only after the index releases its stores and every prior stage succeeds. The first failure is remembered while later stages still run.
6. Once commit producers stop, fee-estimator history is saved, and the mempool snapshot is saved when `persist_mempool` is on and the teardown is clean.

The shutdown forwarder waits for the injected receiver or a stop signal from teardown. It can exit even when the caller keeps its sender open (`EMB-09`). A timed-out index worker can still hold a store handle. The node reports an error and refuses to publish a clean checkpoint.

If an embedded request misses the drain deadline, shutdown returns an error. The node skips the checkpoint, fee history, and mempool snapshot. A running callback can still hold the data directory lock. Let the callback finish before you reopen the directory. Once teardown closes admission, the node refuses any broadcast that has not passed its final check. Dropping a broadcast future does not undo a transaction the node has already accepted.

After a clean shutdown, the log ends with:

```text
INFO bitcoin_rs_node::lifecycle published clean chainstate checkpoint generation=1
INFO bitcoin_rs_node::lifecycle bitcoin-rs node exited cleanly
```

The checkpoint line comes from `publish_clean_checkpoint_if_eligible`; a dropped node skips it.

## Data directory lock

Opening a data directory takes an exclusive POSIX lock on `.lock` and records the directory identity. In-process registry state also prevents two nodes in one process from sharing a directory.

A second node on the same directory fails with:

```text
Cannot obtain a lock on directory /path/to/data. bitcoin-rs is probably already running.
```

`DataDirLockError::InUse` maps to `NodeError::Startup`. The lock is carried as a `StoreGuard` by every store handle, so the directory stays locked until the last handle drops, not merely until `shutdown()` returns.

The lock file opens without following symlinks, and a non-regular `.lock` is refused as `NotRegularFile`. Tests cover both cases: `second_open_while_first_lives_refuses_and_reopen_succeeds_after_drop` and `symlinked_lock_file_refuses_start_without_following` in [`crates/node/src/state.rs`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/node/src/state.rs).

## Failure settlement

A fatal storage or apply failure stops the node closed instead of leaving it partially usable. `ChainTransition` checks every apply result, and a fatal classification calls `Chainstate::fail_closed_for_recovery` in [`crates/chain/src/lib.rs`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/chain/src/lib.rs). That call closes admission permanently and requests chainstate shutdown. Because the node latch is a child of the chainstate latch, the whole node stops.

Fatal cases include a failed coin commit, a durable-head commit or lineage failure, block-body or undo persistence failure, and recovery publication failure. These are examples, not a complete list. See `classify_apply_error` and the window flush and invalidation paths in [`crates/chain/src/window.rs`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/chain/src/window.rs), and `ChainTransition::disconnect` in [`crates/chain/src/lib.rs`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/chain/src/lib.rs), which also stops the node for `DisconnectError::Fatal` and `DisconnectError::MarkerStuck`. Retryable failures return to the caller and leave the node running.

Startup failures follow a different rule. `start_node` rolls back through `TeardownMode::StartupAbort`, which never publishes a clean checkpoint, so the next open runs recovery rather than trusting a half-started node.


The daemon log for a clean regtest start and `SIGTERM` shows both ends of the lifecycle:

```text
{"timestamp":"2026-11-01T16:44:24.414833Z","level":"INFO","fields":{"message":"chainstate restore selected","restore_source":"cold","reason":"no_complete_checkpoint"},"target":"bitcoin_rs_chain::recovery"}
{"timestamp":"2026-11-01T16:44:24.418584Z","level":"INFO","fields":{"message":"rpc listener bound","addr":"127.0.0.1:44089","surface":"Shared"},"target":"bitcoin_rs_node::lifecycle"}
{"timestamp":"2026-11-01T16:44:25.821454Z","level":"INFO","fields":{"message":"published clean chainstate checkpoint","generation":1},"target":"bitcoin_rs_node::lifecycle"}
{"timestamp":"2026-11-01T16:44:25.822383Z","level":"INFO","fields":{"message":"bitcoin-rs node exited cleanly"},"target":"bitcoin_rs_node::lifecycle"}
```

Read the [embedding contract](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/embedding.md) for the full invariant list behind `EMB-01` through `EMB-10`.
