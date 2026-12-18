# Block connect and reorg

The connect path turns admitted blocks into a durably committed chain tip: it checks each block in a fixed order, collects the writes of consecutive blocks into one epoch commit, and keeps an undo record so any later reorg can roll back. Reorgs and invalidations run through the same machinery in reverse. Read [how/validation.md](validation.md) for the script rules and [run/sync-and-recovery.md](../run/sync-and-recovery.md) for what the operator sees; this page is the code-level view.

The whole path lives in `crates/chain/src`: `window.rs` owns the apply window and error classification, `connect.rs` owns per-block checks and commit, `reorg.rs` and `disconnect.rs` own rollback, `durable.rs` owns the durable head. The contracts own the guarantees: `SYNC-05` (commit-before-publish), `SYNC-04` (failure classification), `RCV-04` to `RCV-08` (recovery mechanics) in `docs/contracts/synchronization.md`.

## The apply window

The sync layer hands chainstate a batch of consecutive blocks. `apply_window_admitted` in `crates/chain/src/window.rs` validates the blocks in order and stages them in `EpochState`. It builds the undo records, accumulates coin effects in the window workspace, and appends the block bodies. Staging does not advance the durable head or the published tip.

At the end of each window, `WindowWorkspace::build_flush_delta` builds a `WindowDelta` for the valid prefix. `WindowWorkspace::stage_prefix` folds it into the dirty records of `CoinStore`. At epoch close, `CommitAuthority::commit_prefix` builds the final coin delta from the accumulated dirty records. The batch writes the final coin puts and deletes for the whole epoch with its durable head.

Live sync can keep one epoch open across apply passes. Only builds of the chain tests with `prevout-prefetch` can compare bounded cache hints with ordered demand reads. A hint cannot replace a dirty record or suppress a required read.

An epoch commits when, at the end of a window, its retained block, undo, and dirty coin bytes reach 1 GiB or the staged-image charge for undo and dirty coin records is refused, when it is 600 seconds old, when a block fails non-fatally (committing the valid prefix), or when its owner closes it (`EpochLimits` in `crates/chain/src/window_limits.rs`). A fatal failure instead abandons the epoch and its dirty records and closes mutation admission until recovery. `EpochState::commit` in `crates/chain/src/window.rs` then does one epoch commit:

```
each window end: window workspace  --stage_prefix-->  dirty coin records
staged blocks 1..n  --sync_appended_blocks-->  appended bodies durable
dirty coin records  --CoinStore::dirty_delta-->  final coin delta
dirty coin records vs committed rows read by the committing thread
  --global pool decodes and hashes each chunk (tracked store writing a new head)--> coin statistics change
undo rows + body locator rows + block-file maximum heights + attestation + final coin delta + coin statistics row (tracked store writing a new head) + head
  --commit_prefix--> durable batch, then clean cache and any statistics listener update, then receipt
receipt.commit_id backfilled into every ConnectOutcome, then tips published per block
```

Each block in the epoch must continue the previous one: `EpochState::predecessor` in `crates/chain/src/window.rs` returns the last staged tip as the parent and rejects a `prev_hash` mismatch with `PrevHashMismatch { tip, prev }`. This lets validation chain block N+1 against block N's in-memory tip without a storage round trip.

In `crates/chain/src/window.rs`, a successful epoch commit emits the debug log `durable_head: epoch commit blocks=<count> sync_us=<microseconds> commit_us=<microseconds>` and increments `node.durable_head.epoch_commits`. Single-block applies, such as `generatetoaddress` over RPC, route through `ChainTransition::connect` to a one-payload `connect_window` and an epoch close in `crates/chain/src/lib.rs`; `PublishMode::Now` is rejected in `Publication::run`, while `apply_block: profile` logs during per-block validation in `crates/chain/src/connect.rs`.

## Per-block checks and their order

`apply_block_admitted` in `crates/chain/src/connect.rs` runs the same sequence for every block regardless of intent. The order matters because the first failing check decides the error, and because later checks are more expensive.

Window preparation resolves external prevouts in block order. Chain tests with the `prevout-prefetch` feature can warm the coin cache with bounded lookahead before those reads. Production does not use that test path.

1. Locate the predecessor: `application_predecessor` in `crates/chain/src/connect.rs` resolves the parent tip and height, from the open epoch when one holds staged blocks.
3. Contextual header check in `crates/chain/src/connect.rs`: median-time-past, nbits, version gates, reusing `validate_contextual_header` from the chain header-sync module (`crates/chain/src/chain/header_sync.rs`) (see the next chapter).
4. Self proof of work in `crates/chain/src/connect.rs`.
5. `BlockRules::check` in `crates/chain/src/connect.rs`: block rules from `verify_block_rules_precomputed` (merkle roots, size, weight, coinbase structure), signet solution, block finality (`check_block_finality`), an early BIP34 check, the optional pow-valid announce hook, and the combined BIP30/BIP34 scan (`check_bip30_and_bip34`).
6. Script verification (`ScriptVerification::run` in `crates/chain/src/connect.rs`), possibly skipped under assume-valid; see [how/validation.md](validation.md) and clause `VAL-02` of `docs/contracts/validation-default.md`. When it runs on a block with non-coinbase transactions, it also does the input and value checks of each transaction. A coinbase-only block takes the `only_coinbase` fast path without per-transaction input and value checks there; its coinbase value check stays in step 7. When script verification is skipped, step 7 does the input and value checks of the non-coinbase transactions.
7. Spend checks (`SpendChecks::check` in `crates/chain/src/connect.rs`): one walk over the transactions does the input and value checks of a skipped-script block, then sigop cost, coinbase maturity, and BIP68 sequence locks. Then `build_block_changes_checked` builds the UTXO changes, the undo record, and the value totals, and `check_coinbase_value` checks the coinbase amount against subsidy and fees. The checks run rule by rule over the whole block, so the first failing rule decides the error; clause `API-19` of `docs/contracts/external-api.md` owns this order.
8. Commit (`commit_application` in `crates/chain/src/connect.rs`): persist the body with the changes and undo record from step 7, then publish via the mode picked by the caller.

The timing breakdown line `apply_block: profile` from a real regtest run is shown in [how/architecture.md](architecture.md); the `bip30_bip34_us` field in that profile times step 5's combined scan. Single-block RPC applies take the same path; a window commit from the p2p sync layer instead logs one `durable_head: epoch commit` line per epoch, not per block.

## BIP30 and BIP34

BIP30 forbids a second live transaction with a txid that already has live outputs; BIP34 requires the coinbase scriptSig to start with the block height. `check_bip30_and_bip34` in `crates/chain/src/connect.rs` implements both in one pass:

- `bip30_duplicate_scan_required` in `crates/chain/src/chain/deployment.rs` decides whether a live-output scan is needed at all. The scan runs unless the code can cheaply prove duplicates are impossible: it is required above `BIP34_IMPLIES_BIP30_LIMIT = 1_983_702` in `crates/consensus/src/bip30.rs`, below BIP34 activation, and whenever there is no known activation hash, no previous tip, or the ancestor at the activation height does not match the network's expected activation hash (in `crates/chain/src/chain/deployment.rs`). Regtest has no activation hash (in `crates/consensus/src/primitives/network.rs`), so the scan always runs there; mainnet can skip it once BIP34 is active and the ancestor is confirmed.
- When scanning, `handles.utxo.has_live_outputs_for_txid` flags any duplicate; only then does `bip30::check_duplicate_txid` in `crates/consensus/src/bip30.rs` run, which exempts exactly the two historical duplicate-coinbase blocks at heights 91,842 and 91,880 (`BIP30_DUPLICATE_TXID_EXCEPTIONS` in `crates/consensus/src/bip30.rs`).
- `check_bip34` in `crates/chain/src/connect.rs` runs when `network.is_bip34_active(height)` and delegates to `bip34::check_bip34` in `crates/consensus/src/bip34.rs`, which minimally-encodes the height and compares it to the coinbase scriptSig prefix.

In `crates/chain/src/connect.rs`, `BlockRules::check` runs an early `check_bip34` only for `ApplyIntent::Commit`. A block that violates both BIP34 and BIP30 therefore reports BIP34 first on commit. The combined BIP30/BIP34 scan runs for every intent and checks duplicate txids before BIP34. The order changes the reported error, not the verdict.

## Undo records

Every committed block produces an `UndoRecord`: the prevouts its inputs spent, built inside `build_block_changes_checked` in `crates/chain/src/connect.rs`. The window stage holds it as `PendingBlockCommit.undo_record` in `crates/chain/src/window.rs`, and `flush` writes all undo rows in the same `CommitRecords` batch in `crates/storage/src/durable_head.rs` as the body locator rows and durable-head facts. Disconnects load the record back with `load_block_undo_for_block` in `crates/storage/src/utxo/contract.rs` and replay it through `plan_disconnect` and `disconnect_block_admitted` in `crates/chain/src/disconnect.rs`. A disconnect whose removed outpoints differ from the stored undo fails (`undo_validation_matches_the_block_shape` in `crates/storage/src/utxo/contract.rs`); a missing or truncated undo keeps state and refuses (`disconnect_refuses_missing_or_truncated_undo_and_keeps_state` in `crates/chain/src/lib.rs`).

## Reorg attempt and settlement

A reorg is a planned disconnect-then-connect. `plan_reorg` in `crates/chain/src/chain/reorg.rs` walks both tips back to the common ancestor and returns `ReorgPlan { disconnect, connect }`. `switch_to_branch` in `crates/chain/src/reorg.rs` executes it:

1. Plan (`current_reorg_plan` in `crates/chain/src/reorg.rs`), prepare branches (`prepare_branches` in `crates/chain/src/reorg.rs`): resolve both node lists, take a retention lease down to the lowest height touched (`retention_lease_for` in `crates/chain/src/reorg.rs`), and load the connect-side bodies. The streaming windows hold at most 8 disconnect bodies and 8 connect bodies in memory (`DISCONNECT_STREAM_WINDOW` and `CONNECT_STREAM_WINDOW` in `crates/chain/src/reorg.rs`). A missing first connect body stops the plan with `ReorgError::MissingBody { hash, height }` before any mutation. Preparation loads only that first window (`load_available_branch_prefix` in `crates/chain/src/reorg.rs`). A gap inside it executes the loaded prefix first and then reports `ReorgError::MissingBody { hash, height }` for the first absent body (`finish_reorg_attempt` in `crates/chain/src/reorg.rs`). A body missing in a later window surfaces as `ReorgError::ConnectBodyLost` from `execute_connect_stream` in `crates/chain/src/reorg.rs` after the disconnects and the earlier windows have run.
2. Lock the transition and re-plan. If the plan changed under the lock, drop it and loop (in `crates/chain/src/reorg.rs`).
3. `execute_streamed_plan` in `crates/chain/src/reorg.rs` disconnects the old branch (undo per block) and connects the new one (full validation per block, streaming the loaded bodies).
4. `finish_reorg_attempt` in `crates/chain/src/reorg.rs`: if the connect side failed with a `Permanent` disposition after some disconnects and zero connects, `restore_disconnected_branch` in `crates/chain/src/reorg.rs` replays the undo records and puts the old branch back. Restoration failure wraps the error in `RestorationFailed`.
5. Settle (`settle_reorg_transition` in `crates/chain/src/reorg.rs`): run the caller's `settle` callback, then, if `ReorgError::requires_recovery`, call `fail_closed_for_recovery` defined in `crates/chain/src/lib.rs`.

`invalidate_block` (defined in `crates/chain/src/reorg/operator.rs` and re-exported from `crates/chain/src/reorg.rs`) persists the operator invalidation (via `DisconnectMode::Invalidate` during disconnect when on the active chain, or `invalidate_side_branch` for a side branch), marks the subtree with `operator_invalidate`, republishes the remaining tip, records an `OperatorInvalidated` block rejection, and activates the best available branch. Automatic consensus-failure poisoning uses `invalidate_and_republish` in `crates/chain/src/reorg.rs`.

## Fatal versus Operational settlement

`classify_apply_error` in `crates/chain/src/window.rs` sorts every `ApplyError` into one of four dispositions (`WindowApplyDisposition` in `crates/chain/src/lib.rs`):

| Disposition | Cause class | What the node does |
|---|---|---|
| `Permanent` | consensus-invalid block: bad merkle root, `SigopsLimit`, `CoinbaseAmount`, `ProofOfWork`, `NbitsMismatch` | invalidate the block's subtree (`invalidate_permanent_failure` in `crates/chain/src/window.rs`) and return the list of invalidated hashes |
| `BodyMutated` | witness or merkle mutation of a staged body | same as `Operational` for the window; the peer that sent the mutated body is at fault |
| `Operational` | transient or local: `Shutdown`, `ConcurrentChainChange`, disconnect mismatches, missing bodies | stop the window, keep already-committed blocks, let the caller retry |
| `Fatal` | storage engine failures: `UtxoCommit`, `DurableHeadCommit`, `BlockBodyPersistence`, `UndoPersistence`, epoch commit failure | abandon the epoch and its dirty coin records, latch recovery, no retry |

The window treats them asymmetrically (`apply_window_admitted` in `crates/chain/src/window.rs`): a `Fatal` error abandons the epoch and returns immediately; a `Permanent` error first commits the epoch through the block before the failure, then invalidates the offending subtree; an `Operational` error commits the epoch and reports how many blocks landed in `WindowApplyError.applied`. An epoch commit failure is inherently ambiguous (the durable head may or may not name the batch), so `apply_window_admitted` in `crates/chain/src/window.rs` always converts it to `Fatal`.

`ReorgError::requires_recovery` in `crates/chain/src/reorg.rs` maps the same rule: `Fatal`, `OperatorInvalidation`, `OperatorPublication`, `RestorationFailed`, `BodyPersist`, `TransitionSettlement`, a `ConnectFailed` whose inner disposition is `Fatal`, and an `InvalidatedCleanup` whose inner error requires recovery latch the chainstate closed via `fail_closed_for_recovery`; everything else leaves the node retryable. This is the code side of clause `SYNC-04` in `docs/contracts/synchronization.md`: failed undo, body, UTXO, or durable-head writes settle `Fatal` and the event loop shuts the node down; transient failures hand over to the caller.

## Where this is proven

| Invariant | Test | Location |
|---|---|---|
| A window commits every block in order | `a_window_commits_every_block_in_order` | `crates/chain/src/lib.rs` |
| Duplicate live txid refused at any height | `a_block_with_a_duplicate_live_txid_is_refused_at_any_height` | `crates/chain/src/lib.rs` |
| Disconnect refuses a mismatching undo | `undo_validation_matches_the_block_shape` | `crates/storage/src/utxo/contract.rs` |
| Reorg below the retained undo window refuses before mutation | `a_reorg_below_the_retained_undo_window_refuses_before_mutation` | `crates/chain/src/lib.rs` |
| Fatal pre-transition settlement closes admission | `fatal_pretransition_settlement_closes_admission` | `crates/chain/src/reorg.rs` |
| Committed outcome retained, retry forbidden on settlement failure | `committed_connect_settlement_failure_retains_outcome_and_forbids_retry` | `crates/node/src/chain_effects.rs` (clause `SYNC-04` evidence) |

Running the window test at this tree:

```
$ cargo test --offline --locked -p bitcoin-rs-chain \
    a_window_commits_every_block_in_order -- --nocapture
test tests::window_pipeline_tests::a_window_commits_every_block_in_order ... ok
```

Contract clauses named: `SYNC-02`, `SYNC-04`, `SYNC-05`, `RCV-04` to `RCV-08`, `EVT-02` (in `docs/contracts/synchronization.md`), `VAL-02` and `DAA-01` (in `docs/contracts/validation-default.md`).

## Difference from Bitcoin Core

Bitcoin Core flushes coins and connects blocks inside `CoinsViews`/`ApplyChainState` with per-block batch commits and an undo file per block; here the durable head is a single named record advanced by `CommitAuthority::commit_prefix` once per epoch, and the coin writes in the same batch are the only coin authority. A restart replays any gap between the newest checkpoint and that head. See [how/state-and-storage.md](state-and-storage.md) for the on-disk side and `docs/contracts/synchronization.md` clause `SYNC-05` for the commit-before-publish guarantee.

## Limits

- The epoch-commit log line (`durable_head: epoch commit`) was read from source but not observed on regtest. RPC-driven single-block applies route through `ChainTransition::connect` to a one-payload `connect_window` and an epoch close, so it can fire on that path too, not only under p2p window commits.
- `BodyMutated` handling inside reorg connects (poisoning a body whose witness mutated mid-switch) is exercised by fault-injection tests, not by a live network run.
