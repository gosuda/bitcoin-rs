# Recovery contract

This contract specifies how the node recovers an authoritative chainstate.
Recovery handles crashes, lost writes, reorganizations, and incompatible datadirs.
The chainstate is the single durable authority.
`crates/chain` owns the ordered commit protocol over the storage durable head.
That head certifies ordering and high-water bounds, not coin contents.
If startup restores no chainstate while a durable head still exists, `reconcile_at_boot` replays the head chain.
Replay starts from the newest accepted checkpoint out of the durable bodies it certifies.
Replay starts from genesis when no checkpoint is accepted.
Coins commit in the engine `coins` keyspace in the same atomic batch as the durable head.
A missing or mismatched body MUST fail closed.
A replayed gap above no restored checkpoint is a cold rebuild.
A cold rebuild executes the scripts of every block in every validation mode.
A replayed gap above an accepted checkpoint inherits the base script verdicts.
That replay prepares spends from its undo records.
Every other persisted component is derived and reconciles to it.

Owners:
- Authoritative durable root and ordered commit protocol (`crates/chain/src/connect.rs`, `disconnect.rs`, `durable.rs`).
- Recovery and schema admission (`crates/chain/src/recovery.rs`, with process-composition tests in `crates/node/src/state.rs` (`mod tests`)).
- Persistent coin transition boundary (`crates/storage/src/commit.rs`, `crates/storage/src/coins.rs`; durable form in `crates/storage/src/durable_head.rs`).
- Crash and lost-write fault tests (`crates/node/crash_recovery_tests.rs`).
- Reorg and disconnect (`crates/chain/src/reorg.rs`, `disconnect.rs`).
- Checkpoint publication and recovery (`crates/chain/src/checkpoint.rs` and companions, `crates/storage/src/checkpoint/`).
- Index worker recovery (`crates/index/src/runtime.rs`).
- Policy (`docs/policies/db-migration.md`).

## Durable root

The authoritative durable root is:

```text
R = (tip, height, CommitId, coins_version, coins, body_extent, undo_extent, refs,
     historical_checkpoint)
```

- `tip` is the 32-byte block hash of the applied tip.
- `height` is the block height as a compact big-endian integer.
- `CommitId` is a strictly monotonic durable serial advancing on every committed connect and every committed disconnect.
- `coins_version` equals the current `CommitId` at commit time, never derived from coin contents.
- `coins` is the authoritative UTXO set in the engine `coins` keyspace (`ColumnFamily::Coins`). In schema epoch 9, the key alone stores the 32-byte little-endian txid. Each reader MUST validate the key as a `CoinKey` before it decodes the `UtxoRecord` value with that key. The value starts with the output count, not the txid (`crates/storage/src/coins.rs`).
- `body_extent` and `undo_extent` are the committed durable high-water bounds for body and undo segment files.
- `refs` maps `(height, block_hash, Body|Undo)` to the durable byte range in the matching segment file.
- Undo and body references include the block hash, never `height` alone.
- `historical_checkpoint` optionally names a complete historical checkpoint generation with its generation, `height`, and hash.

`DurableHead` is the persisted form, defined in `crates/storage/src/durable_head.rs` as one versioned, CRC32C-framed row in the `UtxoMeta` family of the chainstate key-value store:

```rust
struct DurableHead {
    commit_id: u64,
    height: u32,
    tip: Hash256,
    chain_tx_count: u64,
    body_extent: Option<BodyExtent { file_no: u32, offset: u64 }>,
    undo_extent: Option<(u32, Hash256)>,
}
```

- The row carries a format version byte and a checksum over its payload.
- Any malformed row MUST fail closed at load instead of decoding to absence.
- The head record lives in the chainstate key-value store and the ordered protocol is owned by `crates/chain`.
- One epoch or one disconnect commits one atomic named-family batch.
- The `write_durable_if` receipt covers the head row, the undo rows, the body locator rows, the block-file maximum-height rows, the coin rows, the coin statistics row (`RCV-22`) when the coin store tracks coin statistics and the batch writes a new durable head, and the script attestation row.
- Appended body bytes and the blocks directory are synced before the batch MAY name them.
- Coins commit directly in the engine `coins` keyspace in the atomic storage batch.
- Undo records, body locators, and coin replacements in the batch make the committed tip recoverable.
- No chainstate journal exists; coins and the durable head commit together in the engine store.
- `commit_id` is strictly monotonic on disconnect as well as on connect.
- A reorg lowers `height`, never `commit_id`.

## Clauses

### `RCV-01`: Authority and identity

- The chainstate is the only authoritative position.
- `crates/chain` owns that position and its commit/recovery protocol.
- Block bodies, `txindex`, `scriptindex`, and undo or lookup metadata are derived.
- Every derived position is a `(height, block_hash)` pair, never height alone.
- Off the active chain, stale pairs rewind to the common ancestor, not to a height.
- With an headers-only absent tip, every row rewinds.
- The chain owns no position the chainstate has not durably committed.
- Checkpoints are a durable copy of the chainstate, never a second authority (see `RCV-10`).

### `RCV-02`: Ordered commit protocol

The apply owner collects fully verified windows into one epoch:

1. Hold the chain transition reservation; close admission and mixed reads with the generation fence. The epoch holds this reservation and the fence until it commits. A live epoch holds both across apply passes, so mempool admission does not read the dirty coin records of the open epoch.
2. Verify each window. Build exact forward transitions and undo facts without mutating the public stable view. Merge the coin changes of the valid prefix into the dirty coin records of the coin store. Append the block-body frames. Keep the undo records in the epoch.
3. Close the epoch when one of these occurs:
   - At the end of a window, the retained block and undo bytes plus the dirty coin bytes reach the epoch byte limit.
   - At the end of a window, the budget refuses the `StagedImages` charge for retained undo and dirty coin records (`BUD-06`).
   - The age of the epoch reaches the epoch age limit.
   - A non-fatal block failure commits the valid prefix (`WIN-08`).
   - The epoch owner ends the epoch. `ChainTransition::connect_window` commits one window as one epoch. The live sync owner can keep one epoch open across apply passes. It passes the held prefix and newly drained blocks to `SyncEndpoint::connect_window`. The adapter applies only the new suffix. `SyncEndpoint::close_epoch` ends the epoch under the triggers of `SYNC-03`. An offline import gives each import buffer to `SyncEndpoint::connect_window` and then `SyncEndpoint::close_epoch`. The epoch limits can close an epoch inside a call, so one pass or one buffer can commit more than one epoch.
   To close the epoch, synchronize the block files and required directory entries.
4. Apply one atomic storage batch containing:
   - The durable head row (`UtxoMeta`).
   - The `node:script-attestation` row (and optional suffix row).
   - Block undo rows.
   - Body locator records.
   - Block-file maximum-height rows.
   - The dirty coin records of the epoch, as puts and deletes in the engine `coins` keyspace (`ColumnFamily::Coins = 11`).
   - The coin statistics row (`RCV-22`), when the coin store tracks coin statistics and the batch writes a new durable head.
   Wait for durable batch completion.
   A successful commit on this batch makes prior deferred body-index writes on the same store durable with the head.
5. Mark the committed coin records clean in the resident coin cache (`CoinCache`). When the batch wrote the coin statistics row, add the coin statistics change of the batch to the coin statistics listener. A failed or ambiguous batch drops all dirty coin records.
6. Publish the committed chain head and coin view (applied epoch), one block at a time in commit order.
7. Feed the committed chain update into the mempool canonical lifecycle, update the fee estimator, and reconcile projections using committed facts.
8. Dispatch notifications and relay in the declared observable order outside all domain locks.

Script attestation rules:
- The atomic batch in step 4 holds the `node:script-attestation` row in `UtxoMeta`.
- The row carries the `commit_id` of the head it describes.
- The row carries one level: `Unattested`, `AssumeValid`, or `Full`.
- A commit writes the weakest of the previous level and the level of its own batch.
- A batch is `Full` when every block in it executed scripts.
- A batch is `AssumeValid` when any block skipped script execution.
- A replay above an accepted checkpoint keeps the previous level.
- A row that is absent, or that names another `commit_id`, reads as `Unattested`.
- A row with an invalid length or unknown level fails closed as a corruption error.
- A `Full` startup over a head below `Full` writes the revalidation marker and executes the cold rebuild path.
- When the datadir is pruned, that startup stops instead with resync instructions.
- A cold rebuild that reaches the stored head writes `Full`.
- An `AssumeValid` startup never raises an attestation level.
- The attestation rows do not change the head encoding, preserving schema epoch compatibility.

Commit details:
- Coins commit directly in the engine `coins` keyspace in the atomic storage batch.
- No chainstate journal exists: no writer, segment, rotation, retention, or replay path remains. A legacy `chainstate-journal/` directory in an older datadir is read only to find and clear a leftover full-revalidation marker.
- Coin durability comes from the atomic storage batch; coin durability does not depend on checkpoint export.
- Before the block-file sync in step 3, execution fires an optional staged-tip hook to enqueue prospective work.
- The hook fires in `PublishMode::Now` only for a direct child of the published tip.
- The hook fires in `PublishMode::Epoch` only for the newest block of the epoch immediately before the epoch sync.
- A failing window hands off only the last successful block.
- The hook is gated on the IBD latch in `crates/node/src/state/open.rs`.
- The hook never fires in `PublishMode::Replay`.
- The hook enqueues without waiting.
- Commit order remains strict: block sync in step 3, atomic batch in step 4, clean marking in step 5, publication in step 6, follower dispatch in step 8.
- Blocks above the durable head are not authoritative. A crash loses them, and the node gets them again and validates them fully.
- Speculative projections never advance `tip` or `DurableHead`.
- Speculative projections publish no applied tip, advance no durable serials, and expose no candidate before durable commit.
- Cache installation requires an authoritative committed receipt for the exact tip.
- The receipt matches txids, removal reasons, and the live full generation key.
- Any mismatch or failure discards speculative preparation for lazy assembly.
- In follower dispatch (step 8), a gatewayless connect publishes a truthful empty receipt at the same point.
- Receipt publication releases foreground waiters, including gatewayless connects.
- A failure before stable publication leaves the fence closed until explicit recovery.
- A guard destructor must never quietly reopen the fence after an error.
- A live `submitblock` call waits for durable body, undo, and head completion.
- `apply_block` returns only after receiving the batch receipt.
- The returned `ConnectOutcome.commit_id` is the receipt id.
- An epoch holds a bounded verified prefix.
- Only committed epochs are published.
- The epoch byte limit is a close threshold at the end of a window. Refusal of the `StagedImages` charge for retained undo and dirty coin records also closes the epoch at the end of that window (`BUD-06`).
- If the budget refuses a window reservation while the epoch holds verified blocks, the transition commits the verified prefix and retries the window once from its first unapplied block (`BUD-07`).
- A non-fatal block failure commits the valid prefix. For a permanent validation failure at block j, the transition commits through block j-1 before it marks block j invalid (`WIN-08`).
- A fatal storage or state failure abandons the epoch, discards speculative and dirty state, closes mutation admission until recovery, and commits no prefix.
- An ambiguous storage failure closes mutation admission until recovery resolves the durable outcome (`CMT-04`).
- Proof: `crates/chain/src/lib.rs` (epoch staging and epoch commit failure).
- Proof: `crates/node/src/mining/coordinator.rs` (receipt install, mismatch fallback, waiter release).

Replay validation rules:
- Cold durable-head replay (no accepted checkpoint, including a full-revalidation marker) rechecks scripts for every replayed spend against the rebuilt UTXO view.
- Cold replay rechecks scripts regardless of live script-skip mode.
- Cold replay cannot inherit script trust or undo-derived input preparation from a previous AssumeValid commit.
- Existing undo records still undergo their normal integrity checks.
- Malformed records fail closed instead of being silently replaced.
- Replay from an accepted checkpoint retains its existing committed-gap trust.
- Both paths reuse the durable receipt and preserve replay publication/commit-id semantics.
- The original cold base remains authoritative.
- Script failure stops admission before publishing the invalid block.
- Script failure preserves the durable head and full-revalidation marker.
- Script failure leaves checkpoint publication as the marker-retirement owner.
- Proof: `crates/chain/src/durable.rs` tests script-invalid AssumeValid commits rejected in cold recovery.
- A `Full` start over such a head rebuilds cold.
- A completed rebuild attests `Full`.
- The tests verify valid-spend receipt reuse and corrupt-undo refusal.
- Proof: `crates/chain/src/durable.rs` (committed-gap receipt reuse, future-clock recheck exclusion, fail-closed replay).
### `RCV-03`: Prior-or-whole-proposed and orphan tails

- The storage engine resolves an outstanding atomic batch to the prior root or to the wholly proposed root.
- The engine MUST never resolve to a new head with old coins or a new coins set with old head.
- A durable head never references a body or undo range that has not itself become durable.
- Files MAY hold orphan append tails, which are not authoritative.
- Complete frames past the extent are orphans. A crash can leave at most one epoch of such frames. Startup does not delete them.
- The dirty coin records of an open epoch exist only in memory. The engine holds no dirty coin record before the batch that names its epoch head.
- The root installs only after the required file and directory syncs and the atomic batch finish.
- A partial append past the head is no valid connect or disconnect.
- Startup loads the durable head before opening block files for tail recovery.
- The head extent file MUST hold complete frames through its committed offset.
- A missing file, short prefix, or malformed frame refuses open with `StorageError::IncompatibleData` while preserving every block file.
- Only a torn append beyond that extent MAY be discarded, even when the restored checkpoint already matches the head.
- This framing scan covers the extent file and current append tail, not the historical archive.
- Earlier pruned file gaps stay valid.
- Locator and body integrity checks keep their existing owners.
- On disconnect, `DurableHead.commit_id` advances past its previous value.
- Monotonicity holds for connect and disconnect alike.
- Undo records key by `(height, block_hash)`.
- Replaying a side branch at one height never aliases the active branch undo record.

### `RCV-04`: Crash matrix

Both checkpoint-gap and cold replay retain the shared block admission invariants, including coinbase transaction structure.
A receipt does not exempt an invalid body from these checks.
Refusal preserves the durable head and retained evidence, leaves only the valid prefix published, and closes admission; it does not reset or repair previously committed invalid data.

The crash and error points produce exactly these results:

| Crash or error point | Recovery result |
|---|---|
| Body append mid-frame | The in-progress frame is discarded on next start; no durable head references it. |
| Crash while an epoch is open | Restart at the durable head. The node gets the blocks above the head again and validates them fully. |
| Crash after the epoch block-file sync and before the epoch batch | Restart at the durable head. The synchronized frames are orphans (`RCV-03`). |
| RocksDB: Process kill inside the epoch batch write, after the engine write and before its sync | Restart at the epoch head with its engine coins. A process kill does not remove the write from the operating system. |
| RocksDB: Simulated power loss cuts the engine log inside the epoch batch | Restart at the durable head before the epoch with its engine coins. The engine discards the incomplete batch. |
| Crash after the epoch batch and before publication | Restart at the epoch head with the engine coins of that head. |
| Epoch batch fails | Close admission. Drop all dirty coin records. Do not retry. |
| Undo row written, head batch not committed | An undo row without a committed head reference is not authoritative. The head batch atomically commits the head, coin replacements, and undo rows. |
| Sync before durable batch | The atomic batch contains only data that reached the OS; any missing body or undo prevents commit. Startup restores to the prior committed head. |
| Durable batch ambiguous | Mutation admission closes immediately. Recovery on next startup resolves ambiguity by `CommitId` and full block identity; no mixed head/coins; do not retry an ambiguous batch. |
| Durable batch complete, no publish | Restart reads the authoritative durable head and engine coins; resident cache reloads from storage on demand; mempool and projections reconcile. |
| Publication callback lost | The durable root and engine coins remain authoritative; mempool and projections reconcile after restart. |
| Reorg stage 1: disconnect | Apply the exact per-block inverse; hold the fence until all disconnects commit atomically. |
| Reorg stage 2: reconnect | Apply the new branch using ordinary connect; each connect advances `CommitId`. |
| Index watermark commit failure | The failure does not block ordinary chain progress; the affected capability reconciles from canonical data. |
| Incompatible `CURRENT_SCHEMA` | `incompatible_schema` error at open with migration guidance; existing datadirs stay untouched. |
| Epoch 6 legacy AssumeUTXO status | Refused states leave the head untouched. After canonical recovery and attestation checks, finalized metadata retires through one guarded v4 head write (RCV-09). A crash during this write leaves either the intact finalized legacy head or the retired canonical head. With the same verified checkpoint and attestation, restart can retry retirement or open the canonical head, respectively. |

- Tests must exercise actual process death and storage fault semantics in an isolated local environment.
- A process kill is not a substitute for simulated power loss.
- Fault-injection storage tests must exercise lost writes, partial writes, and failures around sync completion in addition to child-process kill tests.
- A crash test that compares coins with a replay reads the durable head and the engine coins before restart. Restart can replace the engine coins by replaying the block files. A comparison after restart alone proves only the replay.

### `RCV-05`: Deep rollback and selective rebuild

- A rollback deeper than the configured cutover resets the affected capabilities.
- The node rebuilds them from the durable root, never from a checkpoint.
- The rebuild phase stays published until the reset capabilities reach the applied tip again.
- Independent capabilities carry their own watermarks, so one capability MAY rebuild while a sibling rewinds.
- The rebuild leg outlives the rollback loop.
- The rebuild leg stays published until reset rows reach the applied tip.
- The index runtime reconciles against the durable applied tip from `chainstate` and canonical retained bodies, never checkpoint authority.

### `RCV-06`: Tip change during rebuild

- The applied tip moving while a rebuild is in flight neither restarts nor aborts the rebuild.
- The worker converges on the new applied tip.
- The new target is identified by its full block hash and the durable `CommitId` from `chainstate`, never by height alone.
- A rebuild that already consumed canonical bodies re-uses valid prepared work.
- The worker discards stale work.

### `RCV-07`: Missing disconnected body routes to canonical rebuild

- A rewind whose disconnected body is missing cannot produce exact-identity deletions.
- The affected capabilities reset and rebuild from canonical bodies instead of failing the worker.
- The worker fabricates no missing body bytes and substitutes no different block at the same height.
- Rebuild uses retained canonical bodies from the durable `refs` or an explicit archive input.
- A pruned node reports unavailable history.

### `RCV-08`: Exact disconnect and reorg

- Disconnect restores the pre-connect live coins, consensus bookkeeping, and metadata.
- Reconnection applies the new branch with ordinary connect.
- Missing retained undo MUST fail closed.
- Optional consumer lag cannot retain unlimited segments.
- Reorg memory stays bounded while depth grows.
- Restart at each intermediate committed ancestor is valid.
- Streaming reorg uses bounded descriptors, before-images, and committed ancestors with exact inverse transitions, never a whole-branch preload.
- Chainstate owns planning, body loading, mutation, invalidation, and disconnect-debt settlement.
- Chainstate takes the mandatory retention pin each transition needs.
- Storage/pruning owns the retained-history authority those pins draw on (`ARCH-07`).
- Node-owned observers receive each committed connect/disconnect to reconcile mempool, mining, RPC/ZMQ, and index wakes.
- Those observers are never recovery authority and cannot widen chainstate dependency graph.

### `RCV-09`: Fresh replay and schema refusal

- An incompatible change to authoritative chainstate bytes requires a `CURRENT_SCHEMA` increment.
- Except for the same-schema exceptions below, the node MUST keep no translator, legacy reader, or in-place converter.
- The checkpoint header formats in "Checkpoint header artifact and side branches" are approved same-schema exceptions.
- An incompatible datadir returns `incompatible_schema` at open.
- Rejected authoritative data is not reset or upgraded in place.
- The node accepts only schema epoch 9. It MUST refuse an epoch 8 datadir before it opens the authoritative stores. It MUST NOT try a second coin format on a decode error.
- For [offline conversion from epoch 8 to 9](../policies/db-migration.md#epoch-8-to-9-conversion), stop the node and use an empty or absent target. The source and target MUST be disjoint. Neither can contain the other. The converter MUST leave the source unchanged.
- In the live chainstate and each ordinary and historical checkpoint image, the converter MUST validate each 32-byte coin key against the old value's txid prefix. It MUST validate the remaining record with that key and preserve those bytes under the same key. The target row count and digest MUST match the converted source rows. A failure MUST prevent publication of the target `CURRENT_SCHEMA`.
- Epoch 6 durable-head frame v4 keeps its length and checksum algorithm. The checksum covers the status area. The guarded retirement write recomputes the checksum in the same frame. Ordinary heads emit zeroes in the 243-byte reserved area and are admitted without translation. An unfinished or failed AssumeUTXO head, or any activation marker, MUST refuse startup.
- As a same-schema admission exception, a finalized head can retire its status in the same frame only after the ordinary checkpoint image verifies at the durable tip, the anchor matches the applied ancestry, and the canonical script attestation satisfies the requested validation mode. The guarded write MUST preserve the canonical head identity and MUST NOT upgrade attestation.
- A fresh replay uses a separately named directory with explicit resync instructions.
- `CURRENT_SCHEMA` covers only authoritative chainstate bytes.
- Estimator-only, discovery-only, and index-only format evolution keep `CURRENT_SCHEMA` unchanged.
- Each store carries its own owner-local version.
- A corrupt, missing, or unknown owner-local version never fails authoritative startup. The `RULE_PROFILE` identity record is the only exception (`RCV-11`).
- The estimator degrades to insufficient data.
- Discovery degrades to seeded or empty with reseed/rebuild status.
- An affected index capability reports unavailable or rebuilding through the existing `CapabilityState` vocabulary.
- The affected index rebuilds from retained canonical data.
- A rejected owner-local file is left in place until explicit authorized rebuild, never silently deleted.

### `RCV-10`: Checkpoint as engine state image

- A checkpoint is an engine image of the committed durable head state, created through the storage seam `KvStore::checkpoint(&self, dir: &Path)`.
- The engine MUST synchronize the image contents and its containing directory before `KvStore::checkpoint` returns success. A synchronization failure MUST prevent generation publication.
- A checkpoint is not an independent recovery authority.
- The durable root and the ordered atomic commit protocol are the only recovery authority.
- Checkpoints are created as a maintenance and export mechanism, published under the generation protocol (manifest, `CURRENT`, sync, rename).
- Checkpoints do not write a standalone UTXO snapshot file; coins reside directly in the cloned `coins` column family in the engine image.
- An offline conversion MUST recompute the engine artifact for each converted image and the digest of its rewritten manifest. Before it rebinds `CURRENT` or a historical reference in the durable head, it MUST match the source root, generation, and manifest digest. It MUST sync the converted images, manifests, and references before it publishes the target schema marker.
- No code path treats a checkpoint as chainstate authority.
- State restoration uses the accepted checkpoint plus its certified committed suffix replayed from canonical block files and undo records.
- `install_engine_checkpoint` compares checkpoint and live engine rows in key order. It copies only missing rows from the `UndoData`, `BlockBodies`, and `Coins` families. It validates each image coin key. It skips undo and body locator rows below the prune line and leaves the durable head unchanged.
- Proof: `memory_kv::tests::checkpoint_propagates_image_sync_failure` proves that an image-file synchronization failure returns an error. `checkpoint::tests::engine_image::a_published_engine_image_restores_with_its_engine` proves image restoration. `checkpoint::tests::engine_image::runtime_rejects_a_missing_checkpoint_image` proves missing-image refusal. `state::tests::recovery::missing_checkpoint_replays_durable_head_chain_at_startup` proves that startup refusal preserves newer committed state. The RocksDB directory-sync test observes one sync attempt after log removal and checks that the error propagates. The publication test checks that a failed sync leaves the old `CURRENT` in place. The successful checkpoint test reopens the image and reads the committed coin.

### `RCV-11`: Owner-local schema versions

- `CURRENT_SCHEMA` is the authoritative chainstate schema version.
- `CURRENT_SCHEMA` increments only when the durable root format changes.
- The fee estimator carries its own estimator-owned version.
- The P2P discovery store carries its own discovery-owned version.
- The index carries its own durability marker (`[0x00, b'V']`, currently row-format 11) with full-reset rebuild on mismatch.
- None of these increment `CURRENT_SCHEMA`.
- A missing or unknown owner-local version never fails node startup.
- The affected owner degrades to a typed, logged state and rebuilds from canonical or seeded data.
- Exception: `RULE_PROFILE` records the consensus rule profile of the datadir ([db-migration.md](../policies/db-migration.md#rule-profile-marker)). It is an identity record, not a rebuildable store. In a datadir that has `CURRENT_SCHEMA`, a missing file means the default profile. In that datadir, unknown bytes or a recorded profile that differs from the configured profile fail startup before any store opens. A new empty regtest datadir with the `bip360-p2mr-v0.13.0-pqsig` profile gets the file after `CURRENT_SCHEMA` and before any store opens. On each other network, startup refuses that profile before it opens the datadir.
- Both current profiles (`bitcoin` without the experiment and `bip360-p2mr-v0.13.0-pqsig` with it) MUST refuse the earlier markers `bip360-p2mr` and `bip360-p2mr-pqsig` without changing the marker or allocating a process epoch.

### `RCV-12`: Recovery evidence warning and marker ordering

- The storage-owned `RecoveryEvidencePublisher` (`crates/storage/src/recovery_evidence.rs`) owns warning rendering.
- It owns the warning snapshot, the marker/witness codec, and the atomic write protocol.
- It is evidence publication, not chainstate authority.
- It publishes a recovery fact only after the restored authoritative position is known.
- Neither the warning store nor the marker MAY move chainstate.
- The node crate keeps `RecoveryReporter` (`crates/node/src/state/storage.rs`) as the composition adapter.
- That adapter implements `IndexAheadSink` and `RollbackWarningSource` alongside the storage capabilities it adapts.
- For checkpoint fallback and index-watermark-ahead evidence, the publisher first renders/logs the warning.
- The publisher updates the process-visible warning snapshot, then attempts the atomic durable marker write.
- Marker persistence failure returns to the caller and keeps the warning visible for the life of that process.
- Callers needing durable evidence MUST fail closed rather than pretending the marker succeeded.
- Marker and applied-tip-witness payloads are checked against `MAX_FILE_BYTES` after reading.
- Marker publication uses the owner-local atomic write/rename/directory-sync protocol.
- Corrupt or mismatched evidence is rejected instead of silently becoming authority.
- Tests for recovery evidence MUST cite this clause (and `RCV-04` where they exercise crash/failure behavior).
- Citation ensures extracted test modules do not become an independent specification.

### `RCV-13`: Chain transaction count recovery

- The in-memory chain transaction count uses zero as the durable-compatible sentinel for unknown.
- Legacy datadirs predating the counter MUST preserve or restore zero.
- Rewinds that would underflow MUST preserve or restore zero.
- Additions that would overflow MUST preserve or restore zero.
- Implementations MUST never clamp or wrap into a plausible known total.
- A known count advances and rewinds by the exact transaction delta.

### `RCV-14`: Checkpoint reconcile against the durable head

- Publication acquires the exclusive apply fence, then admission's publication mutex, and checks recovery closure before writing artifacts.
- Under the fence, publication captures the state: the marker and head checks, the block-body sync, the engine image, the header artifact, and the `CoinStats` snapshot.
- If the publication is ordinary and no disconnect marker exists, publication releases the fence after the capture. It keeps the publication mutex until it completes.
- The engine image is a copy that the live engine does not change. The digest, the manifest, the commit, and the evidence writes do not read live state.
- The result is equal to a publication at the captured tip, followed by the applies and disconnects that ran after the capture.
- A publication that can retire a disconnect marker keeps the fence until it completes.
- A publication that captured no disconnect marker does not change a marker that a later disconnect arms.
- Proof: the tagged RCV-14 publisher tests stop publication during the engine-image digest. They prove that apply continues during the digest, that a captured marker keeps the fence until retirement, that a marker armed after the capture stays, and that recovery closure waits for admitted publication. Gap: no test bounds the time that the capture holds the fence.
- Recovery closure takes only the publication mutex, so it can run while its caller holds an apply permit. A publication admitted first completes before closure; closure that wins first refuses later publication.
- Recovery closure triggers its latch and wakes waiters under the publication mutex. It releases that mutex before it runs cancellation hooks. A hook can call recovery closure again without a lock cycle.
- Proof: `crates/chain/src/lib.rs::recovery_closure_waits_for_admitted_checkpoint_and_refuses_later_publication` (paused body sync), `checkpoint_refuses_a_closed_for_recovery_chainstate` (closure first), and `crates/chain/src/lib.rs::recovery_closure_does_not_upgrade_an_apply_permit` (lock order) and `recovery_closure_hooks_can_reenter_after_publication_unlocks` (cancellation hooks). A separate publisher test, `failed_disconnect_retirement_retains_both_markers_until_recovery_publication`, injects a disconnect marker retirement failure during publication.
- The checkpoint publisher freezes the published state.
- The published state always trails or meets the durable head, because publication follows the batch.
- Before writing, the publisher loads the head.
- The publisher refuses a checkpoint whose tip is at or above the head without being certified by it.
- A tip below the head is the committed-but-unpublished gap a crash can leave.
- Checkpointing the older state is harmless.
- Older checkpoint state keeps the node operating until replay closes the gap.

### `RCV-15`: Disconnect marker recovery

- A surviving disconnect marker is recovery evidence, never a permanent operator refusal.
- The durable head is the commit point.
- `RCV-14` freezes each checkpoint against the head at its own moment.
- A checkpoint can sit above a head that a later disconnect rewound below it.
- The restored state MAY lead the head, not only trail it.
- Recovery picks the one mode the restored state allows, and the warning names it:
- `cold-replay`: nothing was restored. The certified head chain is the whole state, and `reconcile_at_boot` replays it from genesis.
- `gap-replay`: the restored tip lies on the certified head ancestor chain (the head itself included). The ordinary gap walk closes the committed-but-unpublished lag onto it.
- `checkpoint-rewind`: the restored tip is not on the head ancestor chain.
- The restored tip leads the head, meets its height with another hash, or sits below it on a branch a reorg already left.
- Recovery rolls the restored coins back block by block against the undo rows the head batch certified.
- Recovery rolls back to the head, or to the fork it descends from, where reconciliation takes over.
- Recovery never re-commits the head.
- Every mode warns with the marker identity and the mode chosen.
- Every mode publishes a clean checkpoint, and retires the marker only after that publication is durable.
- The publisher retires the disconnect marker before the full revalidation marker. If disconnect retirement fails, the publisher keeps both markers. A later publication can retry retirement.
- Proof: The publisher test injects a disconnect retirement failure after the checkpoint is durable. It checks that both markers remain and that the next successful recovery publication clears them.
- A restored tip that leads the head is recovery input, not divergence, and the rewind discards it.
- An unreadable marker or head, no head at all, a missing body or undo row, or an unauthenticated chain prefix is divergence.
- Divergence MUST fail closed, retain the marker, and stop startup.
- No partial success serves.
- `InFlight` stays barred from ordinary checkpoint publication.
- The bar applies when the publication captures the state. A disconnect that starts after the capture does not change the captured image (`RCV-14`).
- Only the recovery transaction MAY publish over `InFlight`, and only after the replay succeeded.
- Retirement is an unconditional clearing owned by that recovery path alone.
- Core v31.1 reconstructs interrupted branch state the same way.
- `Chainstate::ReplayBlocks` reads the two persisted heads, rolls restored coins back to the fork point, replays the active chain forward, and flushes the result (`bitcoin-core/src/validation.cpp`).
- An interrupted disconnect is replayed, never deleted.

### `RCV-16`: Consensus quarantine record

- The storage-owned recovery evidence module (`crates/storage/src/recovery_evidence.rs`) owns the `consensus-quarantine.json` codec and its read, write, and clear protocol. Chainstate is its only caller (`ARCH-09`).
- The record is owner-local (`RCV-11`). `CURRENT_SCHEMA` does not cover it, and `tools/storage-convert` has no step for it.
- A set MUST put the state in quarantine first. It then writes the record with the atomic write, rename, and directory-sync protocol. A write MUST NOT replace a record that is present, readable or not. When the record on disk is the record being written, the write only syncs the directory again. Thus a retry after a failed directory sync completes the protocol.
- A clear MUST rename the record to `consensus-quarantine.cleared.json` and sync the directory before the state changes. That one slot keeps the last cleared record as evidence. A later clear replaces it. A clear that finds no record still syncs the directory.
- If the rename succeeds and the directory sync fails, the clear answers with the failure and the state stays quarantined in memory. The record is then already moved aside, so `unsaved_record` is empty and nothing retries the clear. A restart opens clear if the rename reached the disk. If a crash lost the rename, the restart reads the record again and opens quarantined. The operator MUST repeat the clear until it answers without an error.
- When the write fails and no different readable record is on disk, the state stays quarantined and holds the record in memory only. The same holds when the record is on disk but its directory sync failed, because the node cannot know that the record is durable. The node logs the failure and the evidence at error level. The set answers with the failure, and `getconsensusquarantine` reports it as `unsaved_record` (`API-39`).
- A restart loses a quarantine that is not written. Thus the node writes the held record again at each tick of the chainstate maintenance worker and once more at teardown. A killed process gets no teardown write. If the teardown write fails, the node logs the evidence at error level, and the operator MUST set the quarantine again after the restart. The operator MUST also repeat a set until it answers without an error.
- A later set while the record is not written writes the held record again, and it keeps the first evidence. A clear removes the quarantine in the same way as for a written record.
- When the write fails and a different readable record is on disk, chainstate keeps the state quarantined and shows that record. It logs the evidence of the set that it did not record. Thus a failed set never leaves a clear state in memory.
- Startup MUST read the record before mining, RPC, or Esplora start. A missing file is clear. A record MUST open the node quarantined when it is corrupt, larger than `MAX_FILE_BYTES`, of an unknown format, or of another network. The reason MUST name the failure: the read error, or a record that is corrupt, of an unknown format, or of another network. The record MUST NOT fail startup, and startup MUST NOT clear it.
- The reader reads only the current file. It never falls back to a `.prev` file. Thus a corrupt record never reads as clear, and a cleared record never comes back.
- A restart does not clear a quarantine whose record is written. Only an operator clear removes it. A quarantine that is held in memory only does not survive a restart.
- Field limits: `source` is 1 to 64 bytes, `reason` is 1 to 512 bytes, and `detail` is at most 1024 bytes. No field holds a control character. `block_hash` is 64 lowercase hex digits. The read and the write check these limits. A set cleans the text of its evidence before it writes. It cuts `source`, `reason`, and `detail` at the limit on a character boundary, and it replaces each control character with a space. It gives an empty `source` or `reason` the text `unspecified`. Thus a report with unclean text still quarantines the node. A set does not repair `block_hash`: the RPC refuses a malformed `blockhash` before any state changes (`API-39`).
- Proof: `recovery_evidence::tests::consensus_quarantine_record_survives_reopen_until_cleared`, `unreadable_consensus_quarantine_record_never_reads_as_clear`, and `consensus_quarantine_evidence_is_bounded` check the codec. `quarantine::tests::a_set_refused_by_a_record_already_on_disk_publishes_that_record` checks the re-read after a failed set. `quarantine::tests::a_set_whose_record_cannot_be_written_still_quarantines_the_node` checks that a failed write leaves the node quarantined. `quarantine::tests::the_next_set_writes_the_held_record_and_keeps_its_evidence` checks the retry. `quarantine::tests::a_clear_ends_a_quarantine_whose_record_was_never_written` checks the clear. `quarantine::tests::retry_unsaved_keeps_the_quarantine_until_the_fault_clears_and_then_writes_the_record` checks the retry of the held record and its survival of a restart. `maintenance::tests::maintenance_writes_an_unsaved_quarantine_record_once_the_fault_clears` checks the retry at the maintenance tick. `lifecycle::tests::teardown_writes_a_quarantine_record_that_could_not_be_written_when_the_set_answered` checks the last write at teardown through the node lifecycle owner. `lifecycle::tests::a_quarantine_set_whose_record_cannot_be_written_stays_set_and_the_next_set_writes_it` checks the `-32603` answer, the `unsaved_record` field, the refusal of a template, and the retry through the node lifecycle owner. `lifecycle::tests::consensus_quarantine_survives_teardown_and_reopen_and_its_clear_is_durable` checks teardown, reopen, a refused first template, a durable clear, and a corrupt record through the node lifecycle owner. `recovery_evidence::tests::cleaned_evidence_always_passes_the_record_check_and_valid_evidence_is_unchanged` and `quarantine::tests::a_set_with_unclean_text_still_quarantines_with_cleaned_evidence` check the cleaning. `recovery_evidence::tests::the_record_that_is_already_on_disk_can_be_written_again_and_a_different_one_cannot` and `quarantine::tests::a_failed_write_adopts_a_different_record_on_disk_but_not_its_own_unsynced_record` check the repeated write and the classification of a failed write.
- Proof: `recovery_evidence::tests::quarantine_write_sync_failure_after_rename_keeps_the_record_for_a_retry_sync` checks that the record stays readable after the rename. `recovery_evidence::tests::quarantine_clear_sync_failure_sets_record_aside_and_a_retry_sync_makes_it_durable` checks that the cleared file keeps the original record bytes. Both tests check that the caller gets an error if the directory sync fails after the rename. Each retry requests exactly one directory sync.

### `RCV-22`: Coin statistics row

- The coin statistics row is derived data. It is not a chain authority.
- When the node tracks coin statistics, a batch that writes a new durable head MUST write one coin statistics row in the same atomic batch. Connect batches and disconnect batches write the row.
- The row holds a format version, the `commit_id` of its head, and the coin statistics at that head.
- The coin statistics change of a batch is the change from the committed coin rows to the coin rows of the batch. A dirty coin record whose key has no engine row (`WIN-04`) has no committed row, so the change skips that read in release builds.
- The statistics in the row MUST be equal to a full scan of the committed coins at that head.
- A replay batch rebuilds coin rows below the durable head and keeps the head. A coin rewind keeps the head. These batches MUST NOT write the row. Recovery reseeds the listener after replay and rewind. A warm restore can hold both rows already committed at the head and rows supplied by the checkpoint. A cold replay rebuilds the coin rows.
- Recovery reads the row only after replay and rewind, and only when the restore base differed from the durable head.
- Recovery MUST accept the row only when its `commit_id`, height, and transaction count are equal to those of the durable head.
- When recovery does not accept the row, or the row is missing or malformed, recovery MUST do a full scan of the coins at the head.
- An older binary does not write the row. After it commits a new head, the row names an older commit. Thus, the next start does a full scan.
- Proof: `crates/storage/src/utxo/stats/coin_stats.rs::coin_stats_row_is_accepted_only_for_its_own_head` checks row acceptance against the head. `crates/chain/src/window.rs::listener_and_row_equal_a_full_scan_after_every_epoch_commit` and `crates/chain/src/window.rs::reopened_coin_stats_equal_a_full_scan_at_the_durable_head` compare the live and reopened statistics with a full scan. `crates/chain/src/workspace.rs::exception_block_stats_delta_matches_a_full_scan_of_the_resulting_set` checks an exception block against a full coin scan. In `crates/node/crash_recovery_tests.rs`, `older_writer_missing_and_stale_coin_stats_recover_to_the_committed_scan` checks a missing row and a row from the preceding commit after offline conversion. `current_writer_matching_coin_stats_restore_without_scanning` checks the matching-row path.
- The older-writer test is ignored by default. No CI lane runs it. For the older-writer test, build `cargo test --locked -p bitcoin-rs-node --test crash_recovery --no-run` in separate source trees at `e5a4f8d70af273d0395322118162730ac4b0fd9e` and `ba1050563d440df005567586bd025ccd472e171b`. In the first tree, copy only the current test functions `mined_regtest_child_at` and `coinbase_height_push` into `crates/node/crash_recovery_tests.rs`. The current reader requires a version 4 regtest header and the canonical height prefix even at height 1. In the second tree, before the build, add a `"genesis"` arm to `crash_recovery_subprocess_worker` in the test file. Copy the `"publication"` arm only through `state.publish_checkpoint()?;`. Keep the worker ready signal and all production code unchanged.
- Set `BITCOIN_RS_CRASH_RECOVERY_E5A4F8D70A` and `BITCOIN_RS_CRASH_RECOVERY_BA1050563D` to the absolute paths of the respective test executables. Build `cargo build --locked -p bitcoin-rs-storage-convert` on the current revision. Set `BITCOIN_RS_STORAGE_CONVERT` to the absolute path of that binary.
- Run `cargo test --locked -p bitcoin-rs-node --test crash_recovery -- --ignored --exact older_writer_missing_and_stale_coin_stats_recover_to_the_committed_scan`. The test uses temporary regtest directories. It checks that the current reader refuses epoch 6 before it converts each source to a separate target.

### `RCV-17`: Trusted state snapshot export

- `bitcoin-rs-storage-convert snapshot-export` reads a stopped datadir. It MUST hold the datadir lock until it stops.
- The anchor is the durable head. The current checkpoint MUST have the height, hash and chain transaction count of the head. If it does not, the export MUST stop.
- The attestation of the head MUST be `Full` or `AssumeValid`. If the attestation is `Unattested`, the export MUST stop. Thus an imported datadir cannot export its chainstate until a full revalidation gives `Full` to it.
- If the index namespace has the snapshot provenance mark (`IDX-13`), an export with indexes MUST stop. Thus index rows from a snapshot cannot go into a new snapshot, also after a full revalidation of the chainstate.
- An export MUST stop when the source datadir has a `RULE_PROFILE` marker. Snapshot export supports only the default `bitcoin` rule profile.
- A full revalidation marker, a derived index reset intent or a disconnect marker MUST stop the export.
- For each exported index capability, the watermark MUST be at the anchor and the floor MUST be 0. If a capability is not complete at the anchor, the export MUST stop.
- A pruned source MUST stop the export, also with `--utxo-only`. The import needs undo data from height 1.
- The export reads RocksDB stores only. Another engine MUST stop the export before it opens a store.
- An `UndoData` row MUST exist for each height from the undo floor to the anchor.
- The export MUST NOT change the block files or the checkpoint generations of the source datadir.
- The export writes the UTXO artifact from the engine `Coins` rows in Core order. It does not load the UTXO set into memory.
- If the operator does not set `--utxo-only`, the export writes the `ScriptHistory` artifact. The export does not write a `TxLookup` artifact. When the manifest includes index coverage, the import builds that index from the block bodies.
- The export writes the manifest last. Then it publishes the output directory with a no-replace rename.
- Proof: Tagged `RCV-17` tests cover export refusal, source immutability, index provenance, Core byte identity of the UTXO artifact, and manifest-last publication.

### `RCV-18`: Trusted state snapshot verification

- `bitcoin-rs-storage-convert snapshot-import` calculates the SHA-256 digest of the manifest bytes before it uses the manifest.
- The import accepts the digest only when it is equal to the compiled pin for the network and anchor, or to the operator value `--trust-manifest-sha256`. When both values exist, they MUST be equal. Other digests MUST stop the import.
- No compiled pin exists in this release. Only explicit operator trust admits a snapshot.
- The manifest bytes MUST be equal to the canonical encoding of the parsed manifest. Unknown fields MUST stop the import.
- The canonical encoding is compact JSON with the fields in this order: `format`, `version`, `network`, `network_magic`, `genesis_hash`, `anchor` (`height`, `hash`, `chainwork`, `chain_tx_count`), `storage` (`schema`, `undo_codec`, `index_format`), `provenance` (`exporter_attestation`), `utxo` (`coins_count`, `hash_serialized_3`, `muhash`), `coverage` (`undo_floor`, `indexes`), `chunk_bytes`, `artifacts` (`name`, `bytes`, `sha256`, `chunks`). A change to this order or to a field is a format change. It MUST increment `version`.
- The artifacts are `headers.dat`, `utxo.dat` and `undo.dat`, and `scripthistory-v1.dat` when the coverage has indexes, in this order. Each artifact is cut into chunks of `chunk_bytes` (1 GiB) bytes. Only the last chunk can be shorter. Chunk `n` has the name `<artifact>.NNNN`, with `n` as four decimal digits. A manifest MUST list at most 1000 chunks.
- `undo.dat` starts with a 68-byte header: `BRSUNDO1`, the network magic, the schema epoch (u32 LE), the undo codec (u32 LE), the floor (u32 BE), the anchor height (u32 BE), the anchor hash and the record count (u64 LE). Each record has the height (u32 BE), the block hash, the value length (u32 LE, at most 64 MiB) and the stored `UndoData` value. Records MUST follow in height order from the floor to the anchor, with no other bytes after them.
- The network, genesis hash, schema epoch, undo codec and index format MUST be equal to the values of the tool. The exporter attestation MUST be `full` or `assume_valid`.
- Each chunk MUST exist with the length that its position gives. The import MUST verify the SHA-256 digest of each chunk and of each artifact when it reads them.
- The headers MUST connect from genesis with valid proof of work and MUST end at the anchor hash with the anchor chainwork.
- The UTXO artifact MUST give the `hash_serialized_3`, the coin count and the MuHash of the manifest.
- Each restored block MUST have the header of its height and a correct Merkle root. The import MUST apply the witness commitment rules for the network and height. The transaction count of the restored blocks MUST be equal to the anchor chain transaction count.
- Each undo record MUST decode for its block hash. Its restored coin count MUST be equal to the number of inputs that spend coins from earlier blocks.
- These checks prove integrity against a trusted manifest. They do not prove that the UTXO set, the undo data or the indexes are valid.
- Proof: `e2e/tests/snapshot_bootstrap.rs::snapshot_import_refuses_untrusted_mismatched_and_damaged_inputs` and the unit tests in `tools/storage-convert/src/snapshot/`.

### `RCV-19`: Trusted state snapshot assembly

- The destination MUST NOT exist. The import assembles the datadir in a new hidden staging directory beside the destination.
- The import writes `CURRENT_SCHEMA` last. Then it renames the staging directory to the destination with no replace. Thus startup cannot accept an incomplete assembly, and the import does not change an existing destination.
- An error removes the staging directory. A crash before `CURRENT_SCHEMA` leaves a staging directory that startup refuses. A crash after `CURRENT_SCHEMA` and before the rename leaves a complete hidden staging directory. The operator deletes it and runs the import again.
- The import writes the durable head and its attestation row through `CommitAuthority::commit_prefix` in one batch. The attestation level MUST be `Unattested`. The snapshot import MUST NOT write `AssumeValid` or `Full`.
- This offline commit is the one exception to the `SYNC-05` rule that only validation plus a durable commit publishes applied state. No validation made this head. The `Unattested` level and the snapshot provenance mark of the index namespace (`IDX-13`) record that it came from a trusted snapshot. Ordinary startup serves the head as the applied tip.
- The import publishes a checkpoint at the durable head from the assembled engine. Startup restores it with no replay.
- The import writes block locators only for block frames that it appended.
- A full revalidation of an imported datadir gives `Full` to the chainstate only. It does not validate index rows that came from the snapshot. The operator runs `bitcoin-rs-storage-convert rebuild-index` after it, and starts the node once, so that the worker builds `ScriptLive` again.
- Proof: `e2e/tests/snapshot_bootstrap.rs::snapshot_round_trip_matches_an_ordinary_node_and_catches_up` compares the imported node with an ordinary node at the same anchor. Then it proves catch-up, restart, and a reorg that disconnects the anchor block: after the reorg the index answers of both nodes are equal. Then it proves recovery after `SIGKILL`. `independent_exports_agree_and_full_mode_revalidates_an_import` proves that a full revalidation gives `Full` and removes the revalidation marker.
- Proof gap: the `SYNC-05` evidence map has no row for an imported head. The proof above is outside that map.

### `RCV-20`: SwiftSync artifact verification and range validation

- `bitcoin-rs-storage-convert swiftsync-import` calculates the SHA-256 digest of the `manifest.bin` bytes before it uses the manifest.
- The import accepts the digest only when it is equal to the compiled SwiftSync pin for the network, the tip height and the tip hash, or to the operator value `--trust-manifest-sha256`. When both values exist, they MUST be equal. Other digests MUST stop the import.
- The compiled SwiftSync pins are: mainnet, height 150000, tip `0000000000000a3290f20e75860d505ce0e948a1d1d846bec7e39015d242884b`, manifest SHA-256 `2f035d89c2d48beee0c456e289676eb84762081088550f95d656dd0737e057ff`.
- The import MUST stop an operator value when the chainwork of the header chain to the manifest tip is less than the minimum chain work of the network. Thus an operator value cannot select a low-work chain.
- The import accepts mainnet and regtest only. It accepts full-mode artifacts only: each chunk carries every spent coin with its script.
- The import reads each chunk and compares its SHA-256 digest with the manifest entry. It MUST report every missing or different chunk by index in one error before it validates a block. The error writes nothing to the destination.
- The import reads the block bodies from Core-framed block files. It links them from the manifest tip to genesis through the previous-block hashes.
- The headers MUST pass `accept_headers` in historical replay mode from genesis: link, proof of work, difficulty, median time past, BIP94 and the version floors.
- For each height from 0 to the tip, the import applies these `bitcoin-rs-consensus` functions of the node apply path: `verify_block_rules_precomputed`, `check_bip34`, `locktime_cutoff`, `verify_transaction` with the native script engine, `check_sequence_lock`, `check_coinbase_maturity`, `transaction_sigop_cost` against `MAX_BLOCK_SIGOPS_COST` and `verify_coinbase_amount`.
- The script flags of a block are `P2SH`, `WITNESS` and `TAPROOT`, except for the two mainnet blocks of the Core 31.1 `script_flag_exceptions`, plus the height flags of `verify_flags`. The import owns this rule until `verify_flags` gives the same flags.
- A time-based BIP68 input uses the median time past of the parent of the block that created the coin.
- The import adds a salted element for each spent output that a block creates and removes one for each coin that a block spends or a BIP30 exception overwrites. The salt is 32 bytes from the operating system and stays in memory. The residuals of all chunks MUST sum to zero.
- BIP30 MUST hold for every repeated txid, coinbase and non-coinbase, as in Bitcoin Core 31.1 `ConnectBlock`. When a block repeats a txid, each spendable output of the earlier copy MUST be spent at a lower height, or a BIP30 exception at that block MUST overwrite it. Else the import MUST stop.
- Proof: the `swiftsync::tests` module in `tools/storage-convert/src/swiftsync.rs` (16 block variants, the short chain that Bitcoin Core 31.1 accepted with a repeated non-coinbase transaction, and four short-chain variants with Bitcoin Core 31.1 verdicts in `testdata/swiftsync/regtest/`, chunk naming, residuals and trust), and `e2e/tests/swiftsync_import.rs::swiftsync_import_names_every_edited_chunk_and_writes_nothing`.

### `RCV-21`: SwiftSync assembly

- The destination, the staging directory, the `CURRENT_SCHEMA` order, the no-replace rename and the crash behavior are the same as in `RCV-19`.
- The coin set at the tip is the set of spendable outputs that the hints mark unspent. The import writes it through `CoinStore::ingest_sorted`. Before the durable head commit, the coin count, the total amount and the MuHash of the engine coin rows MUST be equal to those of the validated set.
- The import writes an `UndoData` row for each height from 0 to the tip with the storage undo codec. The row restores the coins that the inputs of the block spend from earlier blocks, in input order. These rows are equal to the rows of a node that connected the same blocks.
- The import writes the durable head and its attestation row through `CommitAuthority::commit_prefix` in one batch. The attestation level MUST be `Full`. The validation of `RCV-20` made this head, so the commit obeys the `SYNC-05` rule. The validation runs outside the node apply path, before the node starts.
- The import writes no index rows and no snapshot provenance mark. Thus `snapshot-export --utxo-only` (`RCV-17`) accepts the datadir as a validated source.
- The import publishes a checkpoint at the durable head from the assembled engine.
- Proof: `e2e/tests/swiftsync_import.rs::swiftsync_import_equals_an_ordinary_node_and_catches_up_from_core` compares the `UndoData` and `Coins` rows with a node that synced from Bitcoin Core, compares the UTXO set with Bitcoin Core, then proves catch-up from Bitcoin Core, a reorganization below the tip and a restart. `a_killed_swiftsync_import_leaves_no_datadir_that_startup_accepts` kills the import after it opened the staging chainstate.
- Proof gap: a killed import starts again from the first chunk. The import holds all block files and chunks in memory.

### Checkpoint header artifact and side branches

- The checkpoint header artifact restores the block tree, not only the active chain.
- `crates/chain/src/checkpoint/headers.rs` owns its layout.
- The manifest-bound artifact SHA-256 authenticates every byte.
- The header artifact excludes invalid subtrees. The durable operator invalidation records preserve operator-invalid roots and their known headers.
- If the applied tip is on the best header chain, the writer uses version 2. The header spine is the ancestry of the best header tip.
- If the applied tip is on a different chain, the writer uses version 3. The header spine is the ancestry of the applied tip.
- Versions 2 and 3 have the same layout. They store valid side headers after the header spine. Each side header follows its parent and keeps its relative insertion order.
- Manifest `header_count` and both chain commitments cover only the header spine.
- Restore replays side headers after the authenticated header spine through the same historical contextual header validation.
- Each side header MUST add one new node under a restored valid parent.
- In version 2, side replay MUST NOT change the best header tip.
- In version 3, a better competing chain can change the best header tip. A descendant of the applied tip MUST NOT displace the spine tip. The applied tip MUST NOT change.
- A wrong artifact length, duplicate or orphan header, failed header validation, unexpected tip change, or version mismatch is corruption.
- Side nodes restore as header-valid with unknown chain transaction counts.
- Replay keeps their relative insertion order, which the stale-tip retainer uses as learn order.
- Version 1 (active ancestry only) remains readable and restores no side branches.
- No datadir epoch changes and no existing checkpoint is rewritten or deleted on load.
- A binary that does not read a checkpoint version refuses that checkpoint as corrupt.
- Downgrade needs a fresh resync into a separate datadir.
- Replay reuses a restored node with the record hash and parent instead of inserting a duplicate, as block connection does.

## Verification boundaries

- Storage and chainstate owner tests cover commit/replay/refusal ordering.
- The existing backend crash-worker and node restart lanes retain real persistence evidence.
- In-memory or injected failures do not replace a process crash, backend, or platform result.

## Vocabulary

Shared project vocabulary lives in [`../../CONCEPTS.md`](../../CONCEPTS.md). This contract defines the ordered commit protocol, the durable root, `DurableHead`, and `CommitId` where they first appear; `CapabilityState` is defined in `crates/index/src/capabilities.rs`.

