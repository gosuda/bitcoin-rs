# Node runtime internals

The daemon `run()` and the embedded `Node::start` share startup in `crates/node/src/lifecycle.rs` and stop through `NodeServices::teardown`. The event loop wakes the chain writer, which runs block sync. The chain feed supplies settled snapshots. One transaction-ingress worker submits P2P transactions to the mempool. The optional metrics server answers Prometheus scrapes.

The operator view of startup, recovery, and shutdown is in [Shutdown and upgrades](../run/shutdown-and-upgrade.md) and [Logs, metrics, and stalls](../run/observability.md); the embedder view is [Node lifecycle](../embed/lifecycle.md).

## What starts, in what order

The `StartupGuard` records service handles as startup proceeds. A later failure runs `StartupAbort` teardown. Shutdown forwarding or signal handling starts before the node opens state. When enabled, the pool starts after RPC binding but before the RPC listener threads. The table identifies each service and its shutdown owner.

| Step | Spawn site | Thread or socket | Stop site |
|---|---|---|---|
| index workers | `lifecycle.rs` via `state.start_index_workers` | derived-index worker | `bounded_index_shutdown` after commit producers and pruning stop (`lifecycle.rs`) |
| metrics + readiness sampler | `lifecycle.rs` (`init_metrics_services`) | `bitcoin-rs-metrics`, `bitcoin-rs-metrics-readiness` | `MetricsServer::stop_and_join` (`crates/node/src/metrics.rs`) |
| shutdown forwarder or signals | `lifecycle.rs` | `bitcoin-rs-shutdown-forwarder`, signal thread | joined after bootstrap workers (`lifecycle.rs`) |
| mining coordinator + generation signal | `lifecycle.rs` | none, service object | dropped with the node |
| block announce worker | `lifecycle.rs` | p2p-owned thread | `join_core_services` (`lifecycle.rs`) |
| tx relay worker | `lifecycle.rs` | p2p-owned thread | `join_core_services` (`lifecycle.rs`) |
| tx ingress consumer | `lifecycle.rs` | `bitcoin-rs-tx-ingress` | `join_core_services` (`lifecycle.rs`) |
| RPC listeners | `lifecycle.rs` | `bitcoin-rs-wire` per listener, plus `rpc-connection` per connection | `serve_surface_with_shutdown` drain, then join |
| pool service, if `--pool` | `lifecycle.rs` | SV1/SV2 listeners plus `pool-reconcile` | `pool.shutdown` (`lifecycle.rs`) |
| P2P service | `lifecycle.rs` | peer workers | `state.p2p().shutdown()` then joins |
| chainstate maintenance | `lifecycle.rs` | worker thread | joined after the P2P bootstrap drain (`lifecycle.rs`) |
| event loop | `lifecycle.rs` | `bitcoin-rs-event-loop` | joined with commit producers (`lifecycle.rs`) |

The listener spawns the per-connection RPC threads itself, `rpc-connection` with a 2 MiB stack (`crates/wire/src/server.rs`).

At boot, `cap_global_thread_pool` (`lifecycle.rs`) initializes the global Rayon pool to the lower of the available parallelism and 8 threads. If the process already configured the pool, the node keeps it. The node sizes its CPU permit table from the actual pool width ([BUD-04](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/atomic-ownership.md#bud-04-bounded-scheduling-domains), `crates/node/src/state/open.rs`).

## Event loop ticks

The event loop waits for shutdown, the one-second sync timer, or a peer wake. It sends a coalesced wake to the chain writer, which runs `BlockSync::tick` and records its duration in `node.event_loop.tick_seconds`. The writer allows one pending wake. The event loop can continue while the writer applies blocks.

`BlockSync::emit_sync_progress` (`crates/node/src/p2p/sync/telemetry.rs`) logs the applied height, header height, gap, live peers, and IBD state; it logs a `sync progress: frontier cannot advance` warning instead when the plan reports a stall reason other than being at the tip. The trace below shows normal progress during and after IBD, not the stall warning.

## Chain feed: stable hint and settled poll

`settled_snapshot` in `crates/node/src/chain_feed.rs` uses `try_lock_for(Duration::ZERO)` on the chain transition. It returns `chain transition in progress` rather than waiting. `ensure_chain_settled` also refuses reads during shutdown or without a stable mempool generation.

`subscribe_chain` records a cursor. `poll_chain` sets `gap` unless the update is one connected or disconnected block with a matching previous hash, the same epoch, and the next sequence number. Use `pin_chain` to fix the target. `replay_chain` allows up to 256 steps per call and 4,096 ancestry hops. Replay rejects targets from another run. It returns `re-pin replay target after restart` when the epoch differs or the pinned sequence exceeds the current one. The tests `settled_poll_replays_gaps_disconnects_and_pinned_targets` and `unsettled_or_failed_chain_fences_never_publish_a_stable_hint` (`crates/node/src/chain_feed.rs`) pin the gap and fencing rules.

## Transaction ingress: RPC and P2P into the mempool

`sendrawtransaction` (`crates/wire/src/handlers/tx.rs`) and `Node::broadcast` (`crates/node/src/embed.rs`) use `MempoolGateway` with `LocalOrigin::Rpc` and the same default fee-rate cap. `Node::broadcast` runs the request on the embedding worker. [EMB-05](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/embedding.md#invariants) requires every production mutation to use the gateway.

The peer listener sends transactions and packages to a bounded channel (`state.inbound_tx_sender`, `crates/node/src/state.rs`). `spawn_tx_ingress_consumer` starts one `bitcoin-rs-tx-ingress` thread. Its `run_consumer_loop` in `crates/node/src/tx_ingress.rs` runs `maintain_orphans` and `retry_orphans` before reading the next body. After a retry commits, it checks the channel without waiting. Otherwise it waits for a body, shutdown, or the 100 ms poll interval.

For an accepted transaction, `dispatch_common_outcome` announces the txid with its mutation sequence and calls `mining_control.publish_generation()`. The consumer then credits the peer for useful work. `process_package` records any excess of measured heap usage over the planned charge in `node.package_charge_overrun`. ZMQ publication uses a gateway observer (`MempoolSequenceObserver`, `crates/wire/src/zmq.rs`) shared by RPC, P2P, and embedded submissions.

The gateway rejects a transaction spending an unknown prevout for missing inputs. `sendrawtransaction` maps that policy refusal to Core's transaction error:

```console
$ curl -sS -u "$COOKIE" -H 'content-type: application/json' -d '{"method":"sendrawtransaction",
  "params":["0200000001000000...515100000000"],"id":2}' http://127.0.0.1:45553/
{"error":{"code":-25,"message":"bad-txns-inputs-missingorspent"},"id":2,"result":null}
$ curl -sS ... -d '{"method":"getrawmempool","params":[],"id":3}' ...
{"error":null,"id":3,"result":[]}
```

The accepted path, relay wake, mining wake, orphan retry, and package handling are pinned by unit tests in `crates/node/src/tx_ingress.rs`: `accepted_tx_relays_and_wakes_mining`, `rejected_tx_does_not_relay_or_wake_mining`, `retry_poll_evicts_an_orphan_after_its_connection_is_gone`, and `consumer_processes_admitted_package_and_publishes_generation`.

## Metrics endpoint

With `--metrics-bind`, `MetricsServer::bind` (`crates/node/src/metrics.rs`) installs one Prometheus recorder for the process and spawns `bitcoin-rs-metrics` to serve scrapes. The recorder is pinned to an `EvidenceIdentity` (`metrics.rs`): the binary SHA-256, the config digest, backend, durability, and CPU model. A second bind with a different identity fails with `MetricsIdentityMismatch` instead of silently reporting numbers from two configurations under one name. `serve_metrics` admits up to 16 concurrent scrape workers. Each waits up to two seconds for request bytes, checks for cancellation every 100 ms while waiting, and uses a two-second write timeout. `serve_scrape` returns `text/plain; version=0.0.4` and closes the connection. On shutdown, the cancellation handler connects to the listener to wake `accept`. `spawn_readiness_sampler` publishes `node.ready` and one `node.capability.txindex_readiness` label per state every second.

`describe_node_metrics` (`metrics.rs`) declares the metric families. Scraped from the trace node (names as rendered, dots become underscores):

```text
node_event_loop_sync_ticks 217
node_event_loop_tick_seconds ... summary
node_capability_txindex_readiness{state="Ready"} 1
node_capability_txindex_readiness{state="Opening"} 0   (and seven other states)
node_shutdown_requested ...
node_package_charge_overrun ...
node_sync_pending_blocks_high_water ... staged_* and inbound_* queue depths
storage_writes_total{backend="rocksdb",durability="durable"} 105
storage_writes_total{backend="rocksdb",durability="default"} 204
storage_flushes_total ... storage_write_bytes ... storage_cache_capacity_bytes
index_family_planned_write_bytes ...
rpc_connections_active{surface="shared"} ...
rpc_connections_rejected_total{surface="shared"} ...
rpc_http_request_seconds{surface="shared",route="json_rpc"} ... summary
rpc_esplora_expensive_active ... rejected_total ... execution_seconds
```

The operator guide with capture procedures is [Logs, metrics, and stalls](../run/observability.md).

## Embedded node versus daemon

The daemon `run()` (`crates/node/src/run.rs`) installs logging, calls `start_node_with_logging` with `install_signals = true`, waits for shutdown, then calls `shutdown_blocking()`. SIGINT and SIGTERM request shutdown of the node and chainstate. `Node::start` calls `start_node` with `false` on a startup worker and starts an embedding request worker. It installs no signal handlers. With `RuntimeInputs::with_shutdown`, `bitcoin-rs-shutdown-forwarder` listens for the caller's request or a stop signal from teardown (`lifecycle.rs`; [EMB-09](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/embedding.md#invariants)).

The second difference is address visibility. Both paths bind with `RpcServer::bind`, and both log the kernel-assigned address per listener (`lifecycle.rs`, `rpc listener bound addr=127.0.0.1:44895 surface=Shared`, verified in the trace). The parsed addresses are kept in `NodeServices::rpc_addresses`, but the accessor is compiled for tests only, so an embedder that binds port 0 reads the port from the log line, not from the API ([embed lifecycle chapter, Bound addresses](../embed/lifecycle.md)). The metrics listener has no log line at all; the trace below discovered its port with `ss -tlnp` filtered by PID, and an embedder binding `:0` must do the same or choose a fixed port.

The third difference is shutdown ownership: `Node::shutdown(self)` consumes and runs `CleanShutdown`, a drop without it runs the identical teardown as `StartupAbort` and publishes no checkpoint (`crates/node/src/embed.rs`). The node latch is a child of the chainstate latch, so a recovery closure anywhere stops the whole node, not only its P2P or index users ([EMB-01](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/embedding.md#invariants)). In `crates/node/src/lifecycle.rs`, `recovery_closure_stops_the_node_run_loop` checks the latch behavior and `daemon_and_embedded_paths_share_one_teardown` checks that each path runs teardown once.

## Mining and reorg glue

At boot, `MiningCoordinator` in `crates/node/src/mining.rs` supplies `MiningService` with the applied tip, mempool reader, and block tree. `MiningGenerationSignal` wakes `getblocktemplate` long polls and refreshes the candidate after committed gateway mutations, connects, and disconnects ([EMB-08](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/embedding.md#invariants)). Template selection takes the mempool snapshot under the coordinator's expected sequence numbers so a stale template is detected and rebuilt (`MempoolAdapter::select_template`, `mining.rs`).

`MiningCoordinator::submit` calls `chainstate.submit_block` under the same transition rules as block sync. `bip22_reject_reason` maps apply failures to BIP22 errors. `set_pow_valid_block` in `lifecycle.rs` sends solved blocks to the announcer used by both RPC `submitblock` and P2P. Template and generate behavior contracts are [API-05](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/external-api.md#api-05-solo-mining-generate-path) through [API-11](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/external-api.md#api-11-bip22bip23-template-extras); the pool service that serves shares is described in [Mining and the native pool](../use/mining-and-pool.md) and [pool-ledger](pool-ledger.md).

`RpcChainControl` routes `invalidateblock` through `crate::reorg::invalidate_block` to `bitcoin_rs_chain::reorg::invalidate_block`. `ChainFollowers` sees each disconnect and connect. The node collects up to 20,000,000 serialized bytes for re-admission (`MAX_DISCONNECTED_TX_BYTES` in `crates/node/src/reorg.rs`). `settle_node_reorg` reconsiders those transactions, removes conflicts, and trims the pool. `settle_checkpoint_debt` logs `published checkpoint after branch switch` when it publishes. Sync discards invalidated staged blocks and records the demoted tip. See [architecture](architecture.md) and [block-connect-and-reorg](block-connect-and-reorg.md).

## Index worker and pool service shutdown

`DerivedIndexHost::shutdown` (`crates/node/src/state/index.rs`) requests shutdown, joins with a deadline, and on expiry revokes the generation, marks the lifecycle `ShutdownAbandoned`, poisons the namespace, and detaches without joining, which records a teardown error so no checkpoint publishes while detached index I/O could still write ([EMB-01](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/embedding.md#invariants)). After the commit producers and prune worker stop, the index gets the time left in the shared five-second `DRAIN_DEADLINE` (`lifecycle.rs`).

When the pool service is compiled and configured, `PoolService::prepare` opens the ledger under its directory lock (`crates/node/src/pool.rs`). `PoolService::start` starts the configured listeners and the `pool-reconcile` worker. The worker refreshes templates and reconciles chain state, then parks for 250 ms between passes. `PoolService::shutdown` requests cancellation and uses one deadline to wait for the listeners and then the worker. The worker drains its outbox and block-record queue before it exits. The SV2 listener distributes connections across shared workers named `pool-sv2-<index>`. `Sv2Service::stop_join` waits for the listener and workers under one deadline and reports panics as teardown errors (`crates/node/src/pool/sv2.rs`). Pool accounting is owned by [pool-ledger](pool-ledger.md).

## Shutdown, end to end

`NodeServices::teardown` (`lifecycle.rs`) calls `state.request_shutdown()` and `p2p().shutdown()` and requests pool cancellation. It stops the embedding worker, joins the event loop and chain writer, and drains snapshot requests. It then stops the pool and prune worker. Once chain writes have stopped, it shuts down the derived index.

The same five-second deadline also covers the RPC listeners, metrics, readiness sampler, P2P workers, transaction ingress, package claims, relay and block announcements, then bootstrap, maintenance, the shutdown forwarder, and signal handling. Teardown keeps the first error while it continues cleanup.

A clean checkpoint requires `CleanShutdown`, a settled chain, no earlier error, and no recovery closure. Once commit producers have stopped, a clean shutdown saves the current fee-estimator history regardless of `persist_mempool`; a startup abort leaves any existing fee-estimator history file unchanged and creates none when none exists. With persistence enabled, an error-free clean shutdown outside recovery also gives the mempool snapshot worker a ten-second staging budget.

The full trace from the regtest run (SIGTERM at 20:22:48, idle keep-alive RPC connection open, everything drained within 12 ms):

```text
20:22:48.521789 INFO rpc listener exited cleanly
20:22:48.522371 INFO p2p listener exited cleanly
20:22:48.522446 INFO tx ingress consumer exited cleanly
20:22:48.522480 INFO tx relay worker exited cleanly
20:22:48.522513 INFO block announce worker exited cleanly
20:22:48.522569 INFO chainstate maintenance worker exited cleanly
20:22:48.529182 INFO published clean chainstate checkpoint generation=1
20:22:48.529511 INFO saved fee-estimator history path=$DATA/fee-estimator-history.dat bytes=57965
20:22:48.530242 INFO prepared mempool snapshot transactions=0 bytes=84 elapsed_ms=0
20:22:48.533138 INFO bitcoin-rs node exited cleanly
```

The next boot replays nothing and restores from that checkpoint:

```text
chainstate restore selected restore_source=checkpoint checkpoint_generation=1
    checkpoint_height=101 replayed_records=0 replay_seconds=0.000094
restored chainstate checkpoint height=101 hash=03b05555...70ac5
restored fee-estimator history bytes=57965
mempool snapshot revalidation finished restored=0 status=restored
```

Teardown-order tests in `crates/node/src/lifecycle.rs`: `clean_shutdown_publishes_checkpoint_and_returns_success`, `explicit_shutdown_joins_index_worker_before_clean_checkpoint`, `a_queued_shutdown_wake_does_not_block_teardown`, and `repeated_teardown_and_drop_join_workers_once`.

## A start-to-tip trace

From the same run, the lines that show the runtime working, with boot noise removed:

```text
20:17:06.449480 INFO chainstate restore selected restore_source=cold reason=no_complete_checkpoint
20:17:06.477694 INFO opened storage backend with effective cache capacities backend="rocksdb"
    chainstate_cache_bytes=377487360 txindex_cache_bytes=94371840
20:17:06.477874 INFO bitcoin-rs node booting config=NodeConfig { ... esplora_max_queries: 2,
    rest: true, max_connections: 128 }
20:17:15.755125 INFO rpc listener bound addr=127.0.0.1:44895 surface=Shared
20:17:15.761234 INFO p2p listener bound addr=0.0.0.0:18444
20:18:15.819201 INFO sync progress applied_height=0 header_height=0 gap=0 peers=0 ibd=true
20:19:15.856707 INFO sync progress applied_height=101 header_height=101 peers=0 ibd=false
20:20:15.890213 INFO sync progress applied_height=101 header_height=101 peers=0 ibd=false
```

The 101 blocks between the first and second progress lines came from one `generatetoaddress 101` call; the progress line carries `gap` only while in IBD, matching `emit_sync_progress` (`crates/node/src/p2p/sync/telemetry.rs`). No DNS seeds resolve in this sandbox (`DNS bootstrap unavailable`), so `peers=0` throughout; block sync itself, the window and staging machinery, is owned by [header-sync-and-block-download](header-sync-and-block-download.md).

## Where it is proven

Lifecycle clauses live in [docs/contracts/embedding.md](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/embedding.md): `EMB-01` one owned lifecycle and the teardown order, `EMB-02` caller-owned runtime, `EMB-05` shared admission, `EMB-07` shutdown consumes, `EMB-08` mutations wake the coordinator, `EMB-09` shutdown wake cannot block teardown, `EMB-10` independent runtime-stall evidence. Broadcast identity is additionally pinned by `broadcast_publishes_one_ordered_a_event_through_the_shared_gateway` (`crates/node/src/embed.rs`), the event-loop timing rule by `telemetry_uses_elapsed_time_not_wake_count` (`crates/node/src/event_loop.rs`), and prompt latch wake by `wait_for_shutdown_wakes_promptly_on_trigger` (`crates/node/src/run.rs`).

Not exercised here: the P2P side of transaction ingress ran through its unit tests rather than live peers, because the trace node had no reachable peers; `apply_halted` shutdown and the index-worker abandon path are known from source and their tests, not from this run.
