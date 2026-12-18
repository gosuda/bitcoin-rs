# Architecture

A block moves through six stages: the peer connection, the sync loop, the block stager, the chainstate transition, the durable-head commit, and the node followers. Chainstate owns the authoritative mutation; every other stage either feeds it or observes its committed result (`ARCH-07`, [architecture contract](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/architecture.md#arch-07-chainstate-owns-authoritative-applied-chain-mutation)).

```text
peer read loop (crates/p2p/src/listener.rs)
  |  InboundBlock { BlockImage, source, credits }
  v
bounded inbound-block channel (crates/p2p/src/service.rs)
  |  wake
  v
BlockSync::tick (crates/node/src/p2p/sync.rs)
  |  drain, bind body to header, divert historical deliveries
  v
BlockStager::insert (crates/node/src/p2p/block_stager.rs)
  |  dedupe by hash, byte budgets, expected-prefix order
  v
apply_buffered_blocks (crates/node/src/p2p/sync/commit.rs)
  |  p2p::sync::chain::connect_window and close_epoch trait seam
  v
node connect_window (crates/node/src/sync.rs)
  |  held epoch: chain transition + mempool generation fence
  v
chainstate connect_window (crates/chain/src/window.rs)
  |  per block: validate, persist undo/body, build coin delta
  |  per epoch: one durable-head batch on close: retained block+undo+dirty-coin bytes, age, refused staged-image charge, non-fatal block failure, or owner close; fatal failure abandons the epoch
  v
publish_applied (crates/chain/src/lib.rs)
  |  applied-tip cell, ChainEventPublisher sequence
  v
node ChainFollowers::on_connect (crates/node/src/chain_effects.rs)
  |  block log, ZMQ, index wake, sequence, mining generation, mempool
  v
index worker (crates/index/src/runtime) and RPC/ZMQ consumers
```

## Header sync

Headers arrive before bodies and are admitted separately. `BlockSync::tick` retires timed-out requests, drains inbound headers, bootstraps genesis when needed, reconciles peer sessions, advances historical work, then drains inbound blocks.

`request_headers_from_eligible` picks a usable peer, and `send_getheaders_tracked` records the request as `AwaitingResponse` with a five-second timeout for ordinary requests and a two-minute timeout for chain-sync probes. A response before the deadline moves it to `ResponseQueued` without granting height credit (`P2P-05`). A peer page that continues a live presync state passes through `HeadersSyncState::process`. `BlockSync::presync_fork` decides admission for every other nonempty peer page whose first parent is known and valid. A page whose first parent is unknown is refused. A page whose first parent is `Invalid` goes directly to `Chainstate::admit_headers`, which stores none of it. Pages admitted by either path reach `Chainstate::admit_headers`, the final admission check (`P2P-10`, `ARCH-07`).

A body request follows the header. The header embedded in an inbound body also reaches header admission, so a body cannot arrive without its header (`P2P-06`).

## Staging

The peer thread never applies a block. It builds an `InboundBlock`, sends it on a bounded channel, and wakes the sync loop. If the channel is disconnected or the session was cancelled, the block is dropped rather than applied from a stale session.

`BlockStager::insert` in the diagram is the test entry. Production calls `insert_delivery`, which returns `AlreadyStaged` for a duplicate hash. It refuses new entries at the retained-byte or received-byte budget and reports `DroppedForRetry`. `drain_expected_prefix` then yields entries in expected-hash order and stops at the first missing hash, so a later block cannot jump an earlier one.

## Apply and durable commit

Live sync can hold one epoch, its chain transition, and its mempool generation fence across apply passes. Each pass gives `SyncEndpoint::connect_window` the held prefix and the newly drained blocks. The adapter applies only the new suffix and runs followers for each committed outcome. `SyncEndpoint::close_epoch` commits the remaining prefix and releases the transition and fence.

Offline import uses the same transition protocol. It calls `SyncEndpoint::connect_window` once per buffer. It then calls `SyncEndpoint::close_epoch` for any blocks that are not yet durable. Internal limits can commit more than one epoch per buffer.

Inside chainstate, each block is applied with `PublishMode::Epoch`:

1. Consensus gates run before any write.
2. The block body is appended; the undo record is retained for the epoch commit.
3. The staged header tip advances and the window workspace accumulates the block's coin effects. Neither the published applied tip nor the engine coins advance here.
4. At the end of each window, `WindowWorkspace::build_flush_delta` produces a `WindowDelta` for the valid prefix. `WindowWorkspace::stage_prefix` folds it into the epoch's dirty records through `CoinStore::stage`.
5. When the epoch closes, chainstate syncs the appended bodies. `CommitAuthority::commit_prefix` builds the final coin delta from the dirty records. One atomic batch writes the undo rows, body locator rows, block-file maximum heights, script attestation, coin puts and deletes, and the new head. The write checks the previous head. If the store tracks coin statistics and the batch writes a new head, the committing thread reads the committed coin rows in chunks of up to 4,096 keys. The worker pool decodes and hashes the old and new rows. The batch includes the resulting coin statistics row. After the durable write succeeds, `CoinStore::install_committed` updates the clean cache and adds the statistics change to the listener if the batch wrote a statistics row. The receipt returns after installation.
6. `publish_applied` stores the applied tip and advances the event sequence.

The durable receipt exists before the tip is published. The one-shot `ChainTransition::connect_window` wrapper returns only after its epoch-close batch receipt; a live-sync apply pass can return while its epoch remains open and unpublished. A reader that sees the new tip is seeing a head that survives a crash. A head that does not match the restored tip at startup is a replay gap; `matching_durable_head_requires_no_replay` in [`crates/chain/src/durable.rs`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/chain/src/durable.rs) pins that rule.

Coin writes go only through the head batch, into the engine `Coins` keyspace (`ColumnFamily::Coins`). The head batch names the undo and body rows that make those coin writes recoverable. The resident `UtxoSet` receives no coin writes; it parses snapshot input only.

## Publication and followers

`publish_applied` replaces the applied-tip cell under one gate and then records a `ChainSnapshot { epoch, sequence, tip_hash, tip_height }`. The snapshot is the coherent, non-torn view index consumers read (`EVT-01`). `resumed_snapshot_continues_sequence` in `crates/chain/src/events.rs` pins sequence continuity across restart.

`ChainFollowers::on_connect` runs while the transition is still held, in this order:

1. Push the block to the RPC block log.
2. Publish ZMQ `hashblock` and `rawblock`, plus transaction topics when enabled. Sends use `DONTWAIT`, so a slow subscriber cannot block the commit thread.
3. Wake the index worker by bumping a revision and trying a `bounded(1)` send. The wake carries no payload and coalesces.
4. Publish the mempool sequence event.
5. Publish the mining generation.
6. Apply block effects to the mempool, including confirmation eviction.

The index worker does its slow work on its own thread. Node keeps no parallel notifier model: the same live publisher answers `getzmqnotifications` (`ARCH-05`).

## Disconnect and reorg

A reorg takes the same transition lock in the other direction. `ChainTransition::disconnect` refuses a block that is not the applied tip. The disconnect arms a durable disconnect marker, builds the reverse coin delta from the block's undo record (`build_disconnect_delta`), and commits the parent head with that delta in one batch (`commit_disconnect_head`). Chainstate then publishes a `Disconnected` snapshot.

`ChainFollowers::on_disconnect` trims the RPC block log, publishes the ZMQ disconnect topics, wakes the index worker to roll back to the common ancestor, and hands the disconnected transactions to mempool reconsideration. Beyond 100,000 blocks of rollback, the index resets and rebuilds instead of rewinding (`IDX-06`).

## Worked trace

The trace below comes from a regtest node started with `--log-level debug`; its log targets use the current crate names. The block entered through `generatetoaddress`, not a peer, so the P2P stages are absent. The chainstate, publication, and follower stages are the same code path a peer-delivered block takes.

```text
{"timestamp":"2026-11-01T16:44:33.923132Z","level":"DEBUG","fields":{"message":"apply_block: profile","height":1,"input.block_hash":"5c3d99d734b492661bac6a4e3f5c8d78ad097ad42c0fa6e9814ca6692b4e5b24","tx_count":1,"block_rules_us":"8","bip30_bip34_us":"5","script_verify_us":"0","utxo_commit_us":"53","block_body_persist_us":"62","block_tree_insert_us":"16","coin_stats_us":"0","total_us":"482"},"target":"bitcoin_rs_chain::connect"}
{"timestamp":"2026-11-01T16:44:33.923168Z","level":"DEBUG","fields":{"message":"apply_block: tail begin","height":1,"outcome.hash":"5c3d99d734b492661bac6a4e3f5c8d78ad097ad42c0fa6e9814ca6692b4e5b24"},"target":"bitcoin_rs_chain::connect"}
{"timestamp":"2026-11-01T16:44:33.923258Z","level":"DEBUG","fields":{"message":"apply_block: publish profile","height":1,"outcome.hash":"5c3d99d734b492661bac6a4e3f5c8d78ad097ad42c0fa6e9814ca6692b4e5b24","durable_sync_us":"4","durable_commit_us":"67"},"target":"bitcoin_rs_chain::connect"}
{"timestamp":"2026-11-01T16:44:33.923435Z","level":"DEBUG","fields":{"message":"chain_effects: on_connect profile","height":1,"tip_hash":"5c3d99d734b492661bac6a4e3f5c8d78ad097ad42c0fa6e9814ca6692b4e5b24","on_connect_us":"59"},"target":"bitcoin_rs_node::chain_effects"}
{"timestamp":"2026-11-01T16:44:33.923453Z","level":"DEBUG","fields":{"message":"chainstate: transition held","transition_held_us":"807"},"target":"bitcoin_rs_chain"}
```

The order is the contract: apply profile, durable commit receipt, tip publication, follower dispatch, then the transition drops. The block held only a coinbase, so no input scripts ran. The source emits `script_dispatch = "coinbase_only"` for that case (`crates/chain/src/connect.rs`); that is a dispatch selection, not a disabled check.

## Tests that pin the flow

| Invariant | Test | File |
| --- | --- | --- |
| Prefix drain stops at the first missing hash | `drain_expected_prefix_stops_at_first_missing_hash` | [`crates/node/src/p2p/block_stager.rs`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/node/src/p2p/block_stager.rs) |
| A matching durable head needs no replay | `matching_durable_head_requires_no_replay` | [`crates/chain/src/durable.rs`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/chain/src/durable.rs) |
| Followers emit in commit order | `connect_then_disconnect_rewinds_the_rpc_log_and_emits_in_order` | [`crates/node/src/chain_effects.rs`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/node/src/chain_effects.rs) |
| Event sequence survives restart | `resumed_snapshot_continues_sequence` | [`crates/chain/src/events.rs`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/chain/src/events.rs) |
| Apply waits for a pending reorg | `apply_buffered_blocks_waits_for_pending_reorg` | [`crates/node/src/p2p/sync.rs`](https://github.com/gosuda/bitcoin-rs/blob/main/crates/node/src/p2p/sync.rs) |

The chain-events contract owns the fence order and the consumer cursor: [docs/contracts/chain-events.md](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/chain-events.md). The [state and storage](state-and-storage.md) chapter covers the durable records, and the [p2p](p2p.md) chapter covers peer policy before staging.
