# Atomic durability

The node commits a block when one atomic key-value batch writes the head, undo records, body locators, attestation, and coin replacements into the storage engine. Bodies reach disk before that batch; the published tip comes after it. A crash before the batch leaves the previous head, a crash after it leaves the new one, and the next start reads the committed head and coins directly from the engine.

[`RCV-02`](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/recovery.md#rcv-02-ordered-commit-protocol) owns the ordered protocol, [`RCV-03`](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/recovery.md#rcv-03-prior-or-whole-proposed-and-orphan-tails) owns prior-or-whole-proposed resolution, and [`SYNC-05`](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/synchronization.md#sync-05-validateddurable-progress-and-coherent-cross-consumer-views) owns commit-before-publish.

## The commit point is one atomic batch

`DurableHead` carries `commit_id`, `height`, `tip`, `chain_tx_count`, an optional body extent, and an optional undo extent (`crates/storage/src/durable_head.rs`). The stored form is a fixed frame: magic `BRSD`, format version 4, CRC32C over the payload, then big-endian fields with the tip hash in little-endian byte order. The former 243-byte snapshot status field is reserved and zeroed in ordinary records. `KvDurableHeadStore::load` refuses a row it cannot decode with `StorageError::IncompatibleData`.

`CommitAuthority::commit_prefix` builds one atomic batch containing:

- undo rows keyed by `block_undo_key(height, block_hash)` in `UndoData`;
- body locator rows keyed by `(height, block_hash)` in `BLOCK_DATA_CF`, each a 16-byte `BlockFilePosition`;
- a `blkfile<file_no>` maximum-height row for every block file named by those locators;
- the 9-byte `node:script-attestation` row, a commit id plus one level;
- coin replacements for every touched txid in `Coins` (deletes for fully spent txids, serialized `UtxoRecord` for surviving outputs);
- for a store tracking coin statistics, when the batch writes a new head, the `node:coin-stats` row: a format version, the new head's `commit_id`, and the coin statistics at the new head ([`RCV-22`](https://github.com/gosuda/bitcoin-rs/blob/main/docs/contracts/recovery.md#rcv-22-coin-statistics-row));
- the new `node:durable-head` row.

The batch goes through `write_durable_if` with `WriteCondition::Equals` on the previous encoded head, or `Absent` for the first commit. If the condition fails, the commit returns `CommitError::PreconditionFailed` and writes nothing. Ambiguous storage failures permanently close admission (`CommitAuthority::close_admission`).

The successful return of that atomic batch is the commit point: cache installation and any coin statistics update (`CoinStore::install_committed`) run strictly after durable success. Every earlier write is preparation, and every later step is derived or publication.

## Write order for one connect

```text
validate -> append body frames (deferred locator rows)
         -> sync block files and their directory
         -> atomic batch: undo rows + locators + max heights + attestation + coins + coin statistics (tracked store writing a new head only) + head
         -> install committed delta into coin cache and, when that batch wrote the coin-statistics row, the statistics change into the listener
         -> receipt certifies the tip
         -> publish the applied tip to readers
```

1. During validation, `IndexedBlockBodyStore::persist_block_body` appends a framed record to `blocks/blkNNNNN.dat` and writes the locator row with `write_deferred`. The frame is a 48-byte header (`BRSZ`, body length, height, hash, stored length), a chunk table, and the block bytes in 64 KiB chunks. Each chunk is a zstd frame, or raw bytes when the chunk is shorter than 1 KiB or when compression does not make it smaller.
2. `sync_appended_blocks` flushes the writer, calls `sync_data` on the active file, and syncs the `blocks` directory when it created a new file.
3. `CommitAuthority::commit_prefix` executes the atomic batch with head, attestation, undo rows, body index, coin replacements, and, for a tracked store writing a new head, the coin statistics row.
4. On success, `CoinStore::install_committed` updates the byte-bounded `CoinCache` and, if that batch wrote the coin-statistics row, adds the statistics change to the coin statistics listener.
5. The returned `DurableReceipt` certifies the cumulative transaction count on the outgoing tip, so publication cannot carry a count the head did not commit.
6. `publish_applied` swaps the applied tip and wakes waiters. Until this line, a concurrent reader sees the previous tip.

Verified blocks collect in one epoch. Their coin changes stay in memory as dirty coin records. The epoch charges its undo and dirty coin bytes to the staged-image budget. Retained bytes are distinct and broader than that charge: they are the block + undo + dirty-coin bytes, whereas the staged-image charge covers only undo and dirty-coin records because, in live sync, block images already carry their drained-stager charge. It commits when that charge is refused, when its retained bytes reach `EPOCH_MAX_BYTES` (1 GiB), when it is `EPOCH_MAX_AGE` (600 seconds) old, or when its owner ends it: live sync keeps one epoch open across apply passes and ends it when another thread waits for the chain transition, when staged-image reclaim asks for memory, after one second without a connected block, when initial block download ends, or when the connected tip matches the selected header tip; offline import splits the corpus into buffers that fit the current staged-image headroom, with a one-block minimum for progress. Each buffer goes to one `connect_window` call and then `close_epoch` for anything still open. If limits are reached inside the call, one buffer can commit several epochs. On a non-fatal block failure, it commits the prefix before the failed block; on a fatal failure, it abandons the epoch without committing it. The epoch syncs the bodies once, then commits the whole prefix in one atomic batch. A crash loses only the blocks above the durable head; the node validates them again.

## What each crash window leaves

| Crash point | On disk after restart | What recovery does |
|---|---|---|
| Mid-frame body append | A tail shorter than one frame in the active block file; no head names it | Scans from the committed extent, truncates the tail, logs `discarding incomplete block-file tail` |
| Body synced, head batch not applied | Body frames and possibly deferred locator rows; old head | Opens at the old head; the unreferenced frame is dead bytes, and the block is appended again when it is next applied |
| Head batch applied, publication lost | New head row, undo rows, locators, attestation, coins | Compares the head with the restored tip and replays the gap; no new head is written for gap blocks |
| Batch outcome ambiguous | Engine resolves to the prior or the wholly proposed root | Admission closes permanently; restart reads whatever the engine made durable |

## Fatal versus operational

`ChainTransition::connect_window` closes the node for recovery when `classify_apply_error` returns `Fatal`. `fail_closed_for_recovery` does two things: `admission.close_permanently()` and `request_shutdown()`. It does not rewrite the head or roll anything back. `getblockchaininfo` then reports `is_apply_halted: true` until the process exits, and the next start replays durable state with a clean engine.

| Class | Examples | Effect |
|---|---|---|
| Fatal | `DurableHeadCommit`, `DurableHeadLineage`, `DurableHeadGapUnrecoverable`, `BlockBodyPersistence`, `UndoPersistence`, `UtxoCommit`, `RecoveryPublication` | Admission closes permanently, shutdown is requested, no retry is scheduled |
| Operational | `Shutdown`, `ConcurrentChainChange`, `PrevHashMismatch`, `UndoLoad`, `DisconnectNotTip` | The caller sees an error; the node keeps running or retries under its owning mechanism |
| Permanent | `ProofOfWork`, invalid chain or consensus outcomes | The block and its descendants are invalid; storage is untouched |

The full mapping is `classify_apply_error` (`crates/chain/src/window.rs`). A failed disconnect after mutation began is separate: `DisconnectError::Fatal` and `MarkerStuck` also call `fail_closed_for_recovery`.
## Failure modes

- Head row undecodable: open refuses with `durable head row is unreadable; refusing to treat it as absent`. Nothing is repaired in place; the [datadir policy](https://github.com/gosuda/bitcoin-rs/blob/main/docs/policies/db-migration.md) applies.
- Failed compare-and-set: `durable head moved since it was read`. The batch wrote nothing, so the loser of a race retries against the new head.
- Wrong lineage: `durable head names tip {head}, not this block's parent {prev}`. The block is not applied and the head is unchanged.
- Unrecoverable gap: `durable head {head_tip} at height {head_height} cannot be reconciled with restored tip ...: {reason}`. Reasons include a missing committed body, a body that does not hash to its committed hash, and a head chain that does not descend from the restored tip. The node fails closed rather than guessing.

## Where the invariant is proven

- `RCV-01`, `RCV-02`, `RCV-03`, `RCV-04`, `RCV-09`, `SYNC-05`, `ARCH-07`, and the datadir policy own the rules above.
- `crates/chain/src/durable.rs::committed_gap_replays_to_head_without_recommitting_it` proves replay reuses the receipt instead of recommitting.
- `committed_gap_with_missing_body_fails_closed`, `committed_gap_body_must_hash_to_the_head_identity`, `committed_gap_must_descend_from_restored_tip`, `committed_gap_replay_failure_fails_closed`, and `cold_replay_attestation_failure_fails_closed` in the same module prove the refusal paths.
- `crates/chain/src/lib.rs::failure_at_block_j_commits_prefix_before_j` proves a failed prefix commits exactly the blocks before the failure, and `crash_between_commit_and_cache_install_reloads_from_engine` proves the restarted node rebuilds the coin cache from the engine rather than from memory.
- `crates/storage/tests.rs::rocksdb_injected_faults_never_mix_families` proves an injected fault at apply, sync, or flush boundaries never leaves a mixed batch.
- `crates/node/crash_recovery_tests.rs::pruned_frontier_survives_sigkill_and_preserves_boundary` proves the process-level kill path; `run_sigkill_scenario` is the driver.

## Boundaries

`SIGKILL` is not power loss. The fault matrix injects lost, failed, and partial writes around apply, sync, and flush, but it runs in one process on one filesystem; device-cache behaviour is unmeasured here. No measurement backs the epoch redo bound; the byte and age ceilings are constants in `crates/chain/src/window_limits.rs`, not measured figures.

Pruning deletes the bodies and undo records this chapter leans on, so the next chapter is [Pruning](pruning.md).
