# Embedded node lifecycle

The typed in-process surface provides `Node::start`, gateway broadcast, and consuming shutdown. Typed reads include `Node::snapshot`, `Node::sync_progress`, `Node::capabilities`, `Node::tx_by_id`, `Node::block_by_hash`, `Node::block_header`, `Node::mempool_info` and `Node::fee_estimate`. Settled reads include `Node::settled_snapshot`, `Node::subscribe_chain`/`Node::poll_chain`, and `Node::pin_chain`/`Node::replay_chain`. The daemon runner is the first embedder: one lifecycle implementation, not two.

## Invariants

- **EMB-01: One owned lifecycle.**
  - `run()` and `Node::start` MUST boot through `crates/node/src/lifecycle.rs::start_node`.
  - `StartupGuard::finish` transfers the owned `Node` only after every service started.
  - Both paths MUST stop through `NodeServices::teardown` with `TeardownMode` (`StartupAbort` vs `CleanShutdown`).
  - Teardown requests shutdown and wakes the event loop.
  - The node shutdown latch is a child of the chainstate latch, so a chainstate recovery closure stops the node instead of only its P2P, index, and mining users.
  - Teardown drains the commit producers, including the event loop. It then stops the automatic prune worker.
  - Teardown MUST start the bounded join of the derived-index worker only after all commit producers and the prune worker stop.
  - If a producer or the prune worker times out, teardown MUST skip the index join and the clean checkpoint.
  - Teardown then joins all configured RPC/HTTP listeners.
  - Teardown wakes idle RPC connection readers and joins their threads under a bounded drain.
  - Teardown stops metrics.
  - Teardown joins P2P core, ingress, and relay workers.
  - Teardown joins bootstrap, checkpoint, and signal workers before publishing the clean checkpoint if eligible.
  - A clean checkpoint publishes only after every prior stage succeeded.
  - The first failure is remembered while later stages still run.
  - Repeated entry is inert.
  - A shutdown request or cancellation arriving before or during store open keeps worker ownership of the helper thread; the worker joins the helper to completion, drops any acquired store handle, and stops without abandonment or namespace poison. Teardown preserves ordinary backend error or panic reporting without turning non-abandoned failures into fatal poison.
  - The checkpoint publishes and chainstate closes only after the index released its stores.
  - An abandoned join from an expired host teardown deadline or an un-canceled startup open timeout records a teardown error and marks the namespace poisoned.
  - A worker whose backend open was abandoned while a detached open thread still touches the store records a teardown error.
  - Eventual cleanup of a detached abandoned helper drops unowned store handles, but sticky poison prevents the abandoned path from becoming a clean completion.
  - A poisoned namespace entry reclaims only after the owning generation's writer provably exited and dropped its store; a later generation may then claim the namespace.
  - Proof: `crates/index/src/runtime/namespace.rs::namespace_registry_reclaims_poison_only_after_proven_owner_exit`, `crates/index/src/runtime/startup.rs::detached_open_helper_reclaims_the_namespace_after_store_drop`, `crates/index/src/runtime/startup.rs::open_stopped_detach_keeps_the_namespace_poisoned_until_helper_exit`, `crates/node/src/state.rs::abandoned_index_worker_reclaims_the_namespace_for_restart`.
  - The checkpoint never publishes while detached index I/O can still write or when any teardown error or poison is recorded.
- **EMB-02: Caller-owned runtime.**
  - `Node::start` and `Node::shutdown` return futures that the caller polls on its executor.
  - The node never creates, enters, or retains a runtime.
  - The node drives its own threads synchronously.
  - Owner: `crates/node/src/embed.rs`.
- **EMB-03: Internal composition root.**
  - No public embedding signature names a storage backend, `NodeStorage`, index internals, or `NodeState`.
  - Wiring for `state` and `tx_ingress` is private except via non-default `test-seam`.
  - No production feature/dependency edge may enable that seam.
  - Embedders MUST use operation-oriented `Node` methods only.
- **EMB-04: Typed reads mirror the RPC facts.**
  - `snapshot()` returns the coherent `ChainSnapshot`.
  - `sync_progress()` runs the identical `getblockchaininfo` projection via `ChainHandles::sync_progress` (`crates/wire/src/context.rs`) over `ChainProgressReader` (`crates/chain/src/chain/progress.rs`).
  - `capabilities()` returns `CapabilitySnapshot` (`crates/index/src/capabilities.rs`).
- **EMB-05: Broadcast is the shared admission.**
  - `Node::broadcast`, `sendrawtransaction` (`crates/wire/src/handlers/tx.rs`), and Esplora broadcasts all call `MempoolGateway::submit_local_transaction`.
  - `Node::broadcast` passes the default fee-rate cap of `sendrawtransaction`.
  - `Node::broadcast_package` calls `MempoolGateway::submit_local_package` with the same default fee-rate cap (`DEFAULT_MAX_RAW_TX_FEE_RATE_SAT_PER_KVB`).
  - A multi-transaction package contains one child and its independent direct parents. It has at most 25 transactions and a total weight of at most 404,000 weight units. The gateway accepts members in any order. It admits the new members atomically and applies one fee floor to the group. This lets the child pay for its parents (CPFP).
  - RPC `submitpackage` accepts one transaction or up to 24 independent parents followed by their child. It uses the same gateway as `Node::broadcast_package`. Both paths limit replacement to a single transaction or a parent and its child. See [POL-02](mempool-policy.md#pol-02-one-admission-owner-and-admission-mode) and [POL-05](mempool-policy.md#pol-05-replacement-cluster-and-package-policy).
  - The gateway rechecks admission before it commits a mutation. RPC submission can admit an independent parent even if the child fails.
  - Block-connect eviction (`remove_for_block`) commits through the same gateway.
  - Reorg re-admission (`reconsider_disconnected`) commits through the same gateway.
  - In-place prioritise (`prioritisetransaction`) commits through the same gateway.
  - No production path mutates the pool outside it.
  - Gateway invariants: [mempool-mutations.md](mempool-mutations.md).
- **EMB-06: TxLookup gating is honest.**
  - `Node::tx_by_id` reads the mempool first (`MempoolReader::read` into `Mempool::transaction_by_txid`).
  - Next, it reads the confirmed index (`NodeState::esplora_derived_index_query` into `DerivedIndexQuery::transaction`).
  - A disabled index is `NodeError::Unavailable`.
  - A proven-absent transaction is `NodeError::NotFound`.
- **EMB-07: Shutdown consumes.**
  - `Node::shutdown(self)` runs the ordered sequence exactly once.
  - It publishes a clean checkpoint only if all shutdown stages succeed.
  - A node that reopens the same data directory resumes from that checkpoint.
  - An embedded request that misses the drain deadline MUST cause a shutdown error. Teardown MUST NOT wait for it again or save fee history or a mempool snapshot.
  - The request worker MUST retain its context and the data directory lock until it exits. It MUST NOT start queued requests after it observes cancellation.
  - If teardown abandons a commit producer, the node MUST stop new mempool admissions. The writer MUST recheck admission before commit ([MPL-04](mempool-mutations.md#mpl-04-generation-validated-admission-and-chain-change-fencing)).
  - Dropping without `shutdown` runs the same teardown in `StartupAbort` mode with no checkpoint.
  - The data dir stays locked until the last store handle drops.
  - Each store carries the `.lock` guard.
  - That lock reports as typed `DataDirLockError::InUse`, mapped to `NodeError::Startup`.
  - Proof: `crates/node/src/embed.rs::shutdown_times_out_but_keeps_the_directory_locked_during_broadcast` checks the timeout and directory lock.
    It checks that the checkpoint stays unchanged and that no fee history or snapshot is written.
    `crates/node/src/embed.rs::stopping_a_running_request_cancels_it_and_retains_an_overdue_worker` checks that the worker retains its context.
    `crates/node/src/embed.rs::cancelled_queued_requests_never_run_and_overload_does_not_park` checks queued cancellation.
    `crates/node/src/embed.rs::expired_broadcast_cannot_commit_after_shutdown_returns` checks the final admission fence.
- **EMB-08: Mutations wake the template coordinator.**
  - The node-constructed `MiningGenerationSignal` (`crates/wire/src/mining/generation_signal.rs`) fires on every committed gateway mutation.
  - It fires on every applied-tip connect/disconnect to the attached coordinator.
  - Before attach it is a no-op.
- **EMB-09: Shutdown wake cannot block teardown.**
  - An injected shutdown receiver is served by one named forwarder thread.
  - The forwarder waits on that receiver and on the node shutdown latch, so the latch ends it too.
  - Teardown raises the authoritative shutdown flag first.
  - Teardown then triggers the forwarder latch and joins the forwarder.
  - No store handle outlives a successful shutdown, even if the caller keeps its sender open.
  - Owner: `lifecycle.rs::NodeServices::teardown`.

## Startup failure and cancellation

`start_node` records every worker, socket owner, and channel end in a startup guard at creation. Any later bootstrap failure rolls back through the same ordered teardown in `StartupAbort` mode. This mode never publishes a clean checkpoint. Nothing is handed out via tuple or second factory.

### `EMB-10`: Independent runtime-stall evidence

Sync telemetry cadence is elapsed monotonic time, not wake count. `scripts/watch_runtime_stall.py` is an operator-owned process independent of node locks, RPC, and logging. It records one missed cadence plus bounded debugger/kernel/log evidence, then exits. It never mutates chainstate or infers deadlock from a missing log line. Requirements: [runtime-stall.md](../operations/runtime-stall.md). Proof: `event_loop::tests::telemetry_uses_elapsed_time_not_wake_count`, `scripts/tests/test_watch_runtime_stall.py`.

## Typed mining access

`Node::mining_control()` borrows the attached `MiningControl` used by RPC. It never outlives the node. The call duplicates no coordinator, candidate cache, or chainstate authority. Template long-polls and solved-block submission stay synchronous. Embedders own blocking-worker placement. Embedders drain submissions before shutdown. Embedders join workers after the `RuntimeInputs` shutdown latch cancels outstanding waits. Proof: `tools/stratum-sv2/template-provider` `embedded_templates_preserve_wire_data_commit_and_cancel_on_shutdown` (production `Node::start`, no `test-seam`, no internal RPC client).

## Readiness

`Node::start` returns after storage open, recovery, and thread spawn. `Node::snapshot()` and `Node::sync_progress()` report the resumed applied tip. They do not report readiness. `Node::is_ready()` and the `node.ready` gauge report the readiness predicate in [SYNC-01](synchronization.md#sync-01-independent-progress-authorities).

`Node::block_header(hash)` reads the header, height, and cumulative work without a block body. Followers that need a settled tip use `Node::settled_snapshot()` or `Node::pin_chain()`. [EVT-06](chain-events.md) defines the replay and gap bounds.

## Historical prefix reads

Three synchronous `Node` calls expose the confirmed-index prefix contract owned by [`IDX-12`](indexing.md#idx-12-historical-prefix-queries-one-shot-server-selected); consistency rules live there, calling shape here:
```rust
impl Node {
    pub fn transaction_at_prefix(&self, txid: &Txid) -> Result<Answer<Option<(u32, Tx)>>, TxQueryError>;
    pub fn script_history_at_prefix(&self, script: ScriptHash) -> Result<Answer<ScriptIndexSnapshot>, TxQueryError>;
    pub fn spender_at_prefix(&self, outpoint: OutPoint) -> Result<Answer<Option<SpendingRecord>>, TxQueryError>;
}
```
`Answer<T>` carries `coverage.floor`, `coverage.height`, `coverage.hash`, `height`, `block_hash`, `verification_state`, plus `value` (`Some((height, tx))` with `floor <= height <= coverage.height`, `ScriptIndexSnapshot`, or `Some(record)`). The index crate re-exports these types from `bitcoin_rs_index::query_api`. `Txid`/`Tx`/`OutPoint` keep `bitcoin_rs_consensus::primitives` paths, the rest keep projection paths.

These bounded reads block the calling thread. Use a blocking worker when the caller runs on an async executor. `transaction_at_prefix` needs `TxLookup` only (tx-only nodes OK). The script operations need `ScriptHistory`.

Each call returns its own prefix (compare prefixes, never assume one anchor). Absence is scoped to `[coverage.floor, coverage.height]` on `chain(coverage.hash)` (never global absence, unspentness, or existence; no mempool is merged in). A positive floor refuses full history with `Unavailable(HistoryUnproven { floor })` while a standalone spend lookup may return scoped `None`. Ordinary chain extension never produces `Retry` for historical queries (QRY-03); the view epoch is pinned. `Unavailable` names the gap (`OutsideCoverage` or shared budget/body/capability cause; match the variant, never the string). `Storage` reports a durable read failure. `ScriptLive` reads are self-contained and do not take the chain transition reservation (IDX-02 and PRJ-11). Core RPC behavior is unchanged.

## Error behavior

The typed lifecycle, `tx_by_id` and `block_by_hash` (EMB-06), mining access, and broadcast use `NodeError`. `Startup` reports a configuration, storage, recovery, or bind failure. Consuming shutdown can return `Shutdown` for join or checkpoint failures, or `ClosedForRecovery` when a supervisor must restart the node and replay durable state. `Drop` cannot return these errors. `Unavailable` reports a missing capability or an unavailable worker. `NotFound` reports a missing object. `Broadcast` reports a rejected submission. Prefix reads return `TxQueryError`. The daemon's `run()` reports teardown failure as `RunError::Node`.

## Verification boundaries

The public node API, RPC/HTTP consumers, and process lifecycle harness own startup, cancellation, query, and shutdown evidence. Owner-local tests do not substitute for the real process boundary or certify an external embedding.

## Vocabulary

See [../../CONCEPTS.md](../../CONCEPTS.md) for the definition of an embedded node.
