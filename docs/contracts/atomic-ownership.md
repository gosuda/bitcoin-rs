# Atomic ownership contract

This contract defines atomic ownerships, single-owner representations, window execution, durability boundaries, and snapshot qualification for bitcoin-rs.
Writing standard: ASD-STE100 (Simplified Technical English).
Applies to: `gosuda/bitcoin-rs`.

Owners:
- Block image and layout: `crates/consensus/`
- Script and witness execution: `crates/consensus/src/script/`
- Window execution: `crates/chain/`
- Commit authority and coin storage: `crates/storage/`
- Projections and generation segments: `crates/index/`
- Query views and serving: `crates/wire/`
- Resource budgets: `crates/node/`
- Mempool and mining views: `crates/mempool/`, `crates/wire/src/mining/`

## 1. Terms

- **Block image**: The canonical serialized bytes of one block, with a layout table that records byte spans of each transaction, input, output, and witness item.
- **Borrow**: To read data through a direct reference to the block image without copying bytes to the heap.
- **Window**: A sequence of consecutive blocks that the node executes as one speculative unit.
- **Valid prefix**: The initial sub-sequence of blocks in a window that passed all validation checks before any failure.
- **Transition**: The ordered collection of coin creations, spends, and metadata changes produced by one block.
- **Window delta**: The net difference between the UTXO state before a window and after its valid prefix.
- **Commit authority**: The storage role that writes the canonical atomic batch. Chainstate owns exclusive mutation admission and publishes applied epochs after the batch commits.
- **Applied epoch**: A published chain position identified by block hash, height, and commit identifier.
- **Projection**: A derived index built from committed facts.
- **Committed facts**: The immutable records produced at commit time: transaction identities, byte positions, created coins, spent coins with scripts, and block identifiers.
- **Serving view**: An immutable snapshot captured for queries, naming chain identity, projection generation, and coverage.
- **Coverage**: The height range for which a projection contains complete data on a chain branch.
- **Snapshot manifest**: A document declaring a base block and cryptographic commitments for bootstrap artifacts.
- **Occam's facade**: Each subsystem has one owner and one convenience interface; no layer below the facade re-interprets data.

## 2. Design rule: Occam's facade

Each subsystem must have one owner.
The owner makes each expensive decision once.
Nothing below the owner facade can interpret or copy the same data again.

## 3. Clauses

### `BLK-01`: Canonical block image ownership

- One block image must own the canonical serialized bytes of a block.
- All node components must borrow data from that block image.

### `BLK-02`: Checked layout table ranges

- The block layout table must record the byte span of each transaction, input, output, and witness item.
- References must use checked integer offsets.
- References must not use self-referential pointers.

### `BLK-03`: Structural validation of spans

- Structural validation must verify the bounds of every layout span before trusted processing starts.
- Any out-of-bounds span or malformed header must fail decoding immediately.

### `BLK-04`: Single object graph on normal path

- The normal block processing path must not construct a second, fully owned transaction object graph.
- Validation, admission, and persistence must read through transaction views over the canonical block image.

### `BLK-05`: Single calculation of reusable facts

- The node must compute each reusable block fact once.
- Reusable facts include the transaction id, witness transaction id, serialized byte sizes, and shared signature-hash midstates.

### `BLK-06`: Hash domain separation

- The transaction id and witness transaction id must remain in distinct hash domains.
- Coinbase witness commitment validation rules must not change.

### `BLK-07`: Restricted witness routing

- Witness bytes must flow only to script verification, to archival block storage, and to peer messages that request witnesses.
- UTXO state mutation and standard indexing must consume only non-witness data.

### `BLK-08`: Lifetime separation for block images

- Long-lived consumers must copy small extracted records.
- Long-lived consumers must not retain references to a complete block image.

### `SCR-01`: Taproot witness borrowing

- The Taproot verifier must borrow the script, control block, annex, and signatures directly from the witness.
- The verifier must not copy witness elements to the heap.

### `SCR-02`: Stack item ownership

- Only stack items that the interpreter mutates can be owned.
- Initial stack entries must be borrowed byte spans when consensus rules permit.

### `SCR-03`: Streaming tapleaf hash

- `tapleaf_hash` must stream the leaf version, length prefix, and script directly into the tagged SHA-256 state.
- The implementation must not allocate a temporary script-sized buffer.

### `SCR-04`: Single interpreter semantics

- The interpreter must keep one set of semantics for all scripts.
- The interpreter must not detect inscriptions.
- The interpreter must not use a shortcut that skips an unexecuted branch by byte search.

### `SCR-05`: Inactive branch decoding

- Decoding of an inactive branch must keep consensus rules for malformed pushes, `OP_SUCCESSx`, and opcode positions.

### `SCR-06`: Verification cache binding

- A signature cache entry must bind the exact verification inputs.
- A script-result cache entry must bind the transaction, the resolved prevouts, and the verification flags.
- Cache eviction must not change validation results.
- Locally assembled Native mining candidates MAY read existing script results after resolving inputs from the current snapshot.
- A mining cache read MUST use the block image's exact witness transaction id and the current verification flags.
- The read MUST NOT consume, insert, or refresh an entry.
- Current coin availability, maturity, relative locks, value, and sigop checks MUST still run.
- RPC proposals, non-Native verification, and candidates that need a local UTXO overlay MUST use the full verifier.

### `SCR-07`: Post-quantum signature opcodes in P2MR leaves

- The interpreter must run the opcodes `0xd0` to `0xd8` as post-quantum signature checks only in a P2MR leaf with leaf version `0xc0`, and only when the verification flags contain `P2MR` and `P2MR_PQSIG`. This rule applies at every tree depth, including zero.
- In all other scripts, these opcodes must keep their earlier meaning: `OP_SUCCESSx` in tapscript, and an invalid opcode in other scripts.
- In the node, only the regtest `bip360-p2mr-v0.13.0-pqsig` rule profile can set `P2MR_PQSIG`. A library caller can pass the flag directly. A build without the verifiers must not make that profile.
- A spend that is valid with `P2MR_PQSIG` must also be valid without it. A spend with a changed post-quantum signature must fail only with the flag.
- Each check with a signature that is not empty must charge the validation weight of its scheme before it examines the key or the signature: 150 for ML-DSA-44, 1100 for SLH-DSA-SHA2-128s, and 100 for Falcon-512.
- The signature message must be the BIP 342 signature message with the `key_version` of the scheme: 1, 2, or 3.
- The Falcon-512 check must verify round-3 Falcon with padded 666-byte signatures. It must not verify FIPS 206 signatures.
- With `P2MR_PQSIG`, any other `OP_SUCCESSx` in a P2MR leaf must make the leaf succeed. Its position before or after one of these opcodes must not change this result.
- In a leaf that contains one of these opcodes, the element size limit is 8000 bytes. An executed opcode in that leaf must not copy or hash an element that is longer than 520 bytes.
- A build without the verifiers must reject a leaf that contains one of these opcodes. It must not accept that leaf.
- These rules follow a third-party draft at a pinned commit. The draft is not a BIP and it is not Bitcoin Core.

### `WIN-01`: Ordered transaction resolution

- The execution owner must resolve transactions in consensus order. It reads the window-local creations and spends, then the dirty coin records of the open epoch, then the committed coin state.
- Input lookups must read through the bounded coin cache and batched engine coin lookups.

### `WIN-02`: Immutable input borrowing for script workers

- Workers that verify scripts must receive immutable, resolved inputs.
- Verification workers must not mutate canonical coins, the chain tip, or index records.

### `WIN-03`: Window execution outputs

- Window execution must produce two outputs: ordered block transitions, and one window delta for the valid prefix.
- The window delta must aggregate net coin changes across all admitted blocks in the prefix.
- The valid prefix must merge its window delta into the dirty coin records of the open epoch.

Proof: `crates/chain/src/workspace.rs::exception_block_stats_delta_matches_a_full_scan_of_the_resulting_set` checks an exception block against a full coin scan. `crates/storage/src/utxo/stats/coin_stats.rs::partial_stats_changes_combine_in_any_order` checks that the order of delta aggregation does not change the statistics. `crates/chain/src/lib.rs::every_committed_prefix_equals_sequential_execution` compares the head and coin rows of each committed prefix with sequential execution.

### `WIN-04`: Ephemeral output suppression

- An output that is created and spent inside one epoch must appear in the ordered transitions.
- An output that is created and spent inside one epoch must not enter the persistent coin store.
- Only a dirty coin record whose key has no engine row MAY leave the epoch without a delete. A key has no engine row only when one of these is true:
  - The read of its writer found no record in the dirty coin records or the engine.
  - A non-coinbase transaction of the window created the key, and the window read no record for it. Only a coinbase transaction can repeat a txid, so Bitcoin Core adds the outputs of a non-coinbase transaction as fresh (`AddCoins`).

### `WIN-05`: Packed coin record coalescing

- Several changes to one packed coin record inside an epoch must produce one final record in the epoch batch.
- Intermediate versions of the packed record must not write to persistent storage.

### `WIN-06`: Valid prefix delta bounds

- The window delta must be computed only for the valid prefix.
- The engine must never write or install the endpoint of an invalid window suffix.

### `WIN-07`: Explicit duplicate txid transitions

- Duplicate transaction ids and BIP30 overwrite exceptions must remain explicit transitions.
- The implementation must not compute the delta as a plain set subtraction.

### `WIN-08`: Partial window prefix commitment

- If block j of a window has a non-fatal failure, the engine can commit the valid prefix that ends at block j-1.
- For a permanent validation failure at block j, the engine MUST commit the open epoch through block j-1 before it marks block j invalid.
- A fatal storage or state failure must abandon the epoch, discard speculative and dirty state, close mutation admission, and commit no prefix.
- The engine must discard all speculative state for block j and subsequent blocks.

### `CMT-01`: Single commit authority

- Chainstate owns canonical mutation ordering and applied publication. Its storage commit authority alone writes the canonical coin and head batch. See `ARCH-07` and `EVT-02`.
- Independent coin record groups can be installed in parallel under that authority.

### `CMT-02`: Atomic commit sequence

- The commit protocol must execute in this exact sequence:
  1. Verify each window. Staging accumulates ordered transitions and undo records. At flush, `WindowWorkspace` builds the final `WindowDelta` for the valid prefix. `CoinStore::stage` folds its records into the dirty coin records of the open epoch.
  2. Append the block bytes to persistent files.
  3. At epoch close, flush and synchronize the referenced block files and directory entries.
  4. Commit atomically in one write batch: the dirty coin records in the engine coins keyspace, the undo records, the body index records, the script attestation, and the new chain head. Add the coin-statistics row only for a tracked coin store whose batch writes a new head.
  5. Mark the committed coin records clean in the resident coin cache. Add the listener update only when the batch wrote that row.
  6. Publish the applied epoch.

### `CMT-03`: Durability before publication

- Storage durability must precede public publication.
- After a crash that occurs after batch commit and before publication, restart recovery must restore the committed state from the engine store.
- The EpochCommit model treats `Disconnect` as one atomic batch. The `Crash` action and recovery cover a crash in that batch. The commit phases do not cover it.

### `CMT-04`: Ambiguous storage failure handling

- An ambiguous storage failure must close mutation admission until recovery determines the durable outcome.
- The node must not retry an ambiguous batch write.

### `CMT-05`: Monotonic commit identifier

- The commit identifier must strictly increase on every connect and on every disconnect.
- Block height is never an identity.

### `CMT-06`: Output ownership and recovery records

- The block bytes are the sole owner of created outputs.
- Recovery records MUST contain only spent coins.
- Recovery records MUST NOT contain created outpoints.
- The node MUST derive created outputs from block bytes.
- The undo codec version MUST be 3.
- A version 3 record MUST NOT store the outpoint of a coin that an input of its block spends. The record holds one bit for each non-coinbase input of the block, in block order, and the coins of the set bits in the same order.
- The decoder MUST take the outpoints from the block inputs. It MUST NOT compute a transaction id to decode a record.
- A coin that is not an input of the block MUST keep its outpoint in the record.
- A record with an input count of zero is the explicit form. Each coin in the explicit form keeps its outpoint. Only the offline converter writes the explicit form, for a record whose block body is absent.
- The converter MUST recode version 1 and version 2 rows to version 3 offline.
### `CMT-07`: Publication protocol in configured engine

- The block archive, the recovery records, and the index segments can live in separate physical streams.
- They must share one publication protocol in the configured engine.
- They can have different retention policies.

### `CMT-08`: Checkpoint as engine state image

- A checkpoint is a consistent storage image of one committed state in the configured engine.
- A checkpoint is not a second authority.
- State restoration must use the accepted checkpoint plus its committed suffix.

### `CMT-09`: Deferred secondary representation construction

- The node must not construct a secondary representation before confirming that an active consumer exists.
- State processing must not build speculative serializations or logging records when no consumer is attached.

### `REO-01`: Chain identity transitions

- A reorganization is an ordered transition between two exact chain identities.
- Every reorganization transition must identify both the disconnected fork and the connected branch.

### `REO-02`: Reversible per-block transitions

- A recent rollback must use the reversible per-block transitions.
- A rollback can stop inside a committed window because transitions preserve block boundaries.

### `REO-03`: Ancestor restoration data preservation

- Window coalescing must never remove data required to restore an intermediate ancestor block.
- Undo records must preserve full before-images for all modified coin records.

### `REO-06`: Unbounded reorganization capability

- The node must not enforce an arbitrary limit on acceptable reorganization depth.
- If recovery data is available, the node must restore the state; if missing, the node must reconstruct state from canonical block bodies.

### `PRJ-01`: Live projection consumption of committed facts

- On the normal live path, every enabled projection must consume the committed facts of the window.
- A projection must not load or parse the live block body a second time.

### `PRJ-02`: Recovery path projection reconstruction

- On the recovery path, a projection can rebuild committed facts from retained block bytes and transition data.
- The recovery path must not become the normal path.

### `PRJ-03`: Zero overhead for disabled projections

- A disabled projection must not allocate row buffers.
- A disabled projection must not compute secondary hashes or extract transaction data.

### `PRJ-04`: Non-blocking projection handoff

- A slow projection must not block a consensus commit.
- A slow projection must not retain an unbounded number of block images.
- When its memory allowance is exhausted, the projection must release live images and resume from durable data.

### `PRJ-10`: Selective catch-up data reads

- Index catch-up must read only the non-witness byte ranges and recovery records that it requires.
- Index catch-up must not fetch unneeded inscription payloads or unrequested witness data.

### `PRJ-12`: Ordered transition input for compact filters

- Compact filter construction must consume eligible output scripts and resolved spent scripts from ordered transitions.
- Filter construction must not consume only the window delta.
- A create-and-spend pair that cancels in the delta must remain in the filter input set per BIP158.

### `PRJ-13`: Two independent progress positions

- Canonical chain application and derived projection coverage are distinct facts.
- The node must report these as two independent positions.
- The node must not collapse these positions into one number.

### `PRJ-05`: Immutable sorted segments and mutable tail

- Historical index data must reside in immutable sorted segments.
- Recent index data must reside in one bounded mutable tail.
- The node must publish the tail as immutable views.

### `PRJ-06`: Transaction occurrence identity

- A transaction occurrence must identify its block identity and its transaction position.
- A transaction id alone is not an occurrence.

### `PRJ-07`: Logical directory for segment references

- Segment-local references must resolve through a directory of exact logical identities.
- A directory key can name a transaction by a prefix of its transaction id. A reader must compare the full transaction id before it reports that transaction.
- A local file offset must never become a portable identity or a consensus identity.

### `PRJ-08`: Deduplicated script dictionary and posting entries

- A script identity must be stored once per segment dictionary.
- A posting entry must hold an occurrence reference and flags, not a full script hash and transaction id.
- Store one posting item per funding or spending event. Keep events with the same ordinal separate. The history reader merges their flags for the public transaction occurrence.
- A sealed posting chunk must be keyed by `gen_id` (BE8), `script_id` (BE4), and the inverted absolute ordinal of its first posting (BE4), so that a forward scan from a cursor's ordinal yields chunks newest first. A chunk must never split a run of postings that share one ordinal, and its first posting must carry delta zero.
- A chunk must hold at most 4 KiB of encoded postings, except a chunk holding one transaction's postings for one script, which may be larger because a same-ordinal run is never split.

### `PRJ-09`: Bounded external sort for bulk construction

- Historical index construction must use a bounded external sort: sequential scan, capability records, sorted runs, partitioned merge, and immutable generation output.
- Bulk backfill must not simulate per-block live writes.

### `REO-04`: Retirement of invalidated sealed segments

- A sealed historical segment is immutable, but not final.
- A chain fork that invalidates sealed coverage must retire that generation.
- New queries must not attach the retired generation to the replacement chain.

### `REO-05`: Nearest valid generation rebuild

- Projection repair must rebuild from the nearest valid generation.
- Unaffected index capabilities must continue to serve their valid declared coverage.

### `QRY-01`: Serving view capture

- Every read must capture one immutable serving view.
- The view must name the chain identity, projection generation, coverage range, verification provenance, immutable segment references, and recent-tail snapshot.

### `QRY-02`: Mutation-isolated query traversal

- A query must traverse its serving view without observing concurrent mutations in progress.
- In one transition domain, several `StableRead` guards can be active at the same time. A writer must hold the domain alone.
- When a writer waits, new readers must not join the active readers. The last reader must release its guard before a writer can start.
- When a writer releases the domain, the oldest waiting reader gets one turn before the next writer. If no writer waits, other readers can join it. A timeout must not reserve a turn. `ARCH-07` sets the order of foreground and background writers.
- `DerivedIndexQuery::transaction_block` MUST return the transaction body, occurrence height, and occurrence block hash from one captured read prefix. A caller MUST resolve confirmation metadata by that block hash. It MUST NOT join the occurrence height to a later active-chain publication.
- For a verbose index query, `getrawtransaction` calls `transaction_block` first. The default implementation returns `Ok(None)` for adapters without block data. On `Ok(None)`, the handler calls `transaction`. If the transaction is not a coinbase and verbosity is 2, the handler requires a block record and asks the caller to retry. Otherwise, it returns the transaction without confirmation metadata. If both methods use the same lookup, a missing transaction causes two lookups.

### `QRY-03`: Extension stability for historical queries

- An ordinary chain extension must not invalidate a coherent historical answer from an immutable owner view.
- An endpoint that requires current-tip data must verify that condition explicitly.
- Composed HTTP responses must use a stable applied-tip publication when they combine index state with mempool data.
- Public address and scripthash `txs/mempool` responses include confirmed prevout or unspent index state. They are not pure mempool reads.
- If the publication changes during a composed read, the endpoint must return `503 Service Unavailable`. This includes extension, replacement, and ABA republication.
- This fence must not invalidate immutable historical owner reads or change confirmed-occurrence identity. Pure mempool reads do not require this fence.

### `QRY-04`: Provenance metadata in query responses

- Each query answer must report the block hash, height, coverage range, and verification state of its serving view.
- Every answer reports `ChainVerified` against the captured canonical chain. This label does not imply that AssumeValid was disabled.

### `QRY-05`: Explicit coverage and unavailable status

- Absence has meaning only within complete declared coverage.
- Missing data outside declared coverage must return an unavailable status.
- Missing data must not return an empty answer.

### `QRY-06`: View-qualified pagination cursor

- Pagination must use an occurrence cursor qualified by the serving view.
- A query that presents a retired or expired view must return an explicit expired view result.

### `QRY-07`: Bounded view lifetimes

- A long-running reader must not pin an unlimited number of obsolete generations.
- Each serving view must have one owner and one bounded lifetime.

### `QRY-08`: Post-access serialization

- HTTP and JSON serialization must run after state access finishes.
- Network backpressure must buffer serialized responses; network backpressure must not hold chain locks or mempool locks.

### `PRJ-11`: Self-contained live output projection

- The live-output projection (`ScriptLive`) must hold sufficient data to answer queries at a named projection epoch.
- `ScriptLive` must not acquire the chain-transition authority.
- `ScriptLive` must not resolve output locators through the consensus coin store.

### `SNP-05`: Streaming index segment re-encode

- A verified index artifact attaches through one streaming re-encode into a sealed segment.
- The re-encode holds no more than the stated spill budget of decoded rows in memory at once and spills sorted runs to scratch for the merge.
- The node must not write artifact rows one by one into the live store.
- Digest, header, and base verification precede the attach.

### `SNP-10`: Isolated failure domain for index commitments

- A failed index commitment invalidates that projection only.

### `SNP-11`: Absence of historical transaction bodies

- A snapshot does not claim that historical transaction bodies are available.
- Trusted index records cannot supply a missing raw transaction body.

### `BUD-01`: Upfront ingress resource reservation

- Ingress processing must reserve resources before materializing variable-sized data structures.
- A production receive buffer must reserve its allocation capacity before allocation or growth. A replacement buffer must hold its new receipt while the old buffer and receipt remain live during copying.
- Partial receive state and every final shared raw-byte clone or slice must keep the backing receipt. Encrypted handshake garbage and its AAD allocation have the same ownership rule before a peer exists.
- A bounded replay or history read must check the locator width or total row size before it copies bytes out of the engine snapshot. A bounded prefix seek applies this check to its first row too. `KvSnapshot` returns a typed refusal for an oversized row; it does not skip that row or use an unbounded copy.

### `BUD-02`: Unified accounting model

- Peer quotas, block-byte reservations, and execution-work limits must share one node-wide accounting model.

### `BUD-03`: Resource refusal isolation from consensus

- A refusal caused by resource limits must not be recorded as a consensus-invalid block.

### `BUD-04`: Bounded scheduling domains

- Window validation and index preparation share the global Rayon pool. At node startup and at offline import, the node initializes the pool with the lower of the available parallelism and 8 threads. If a global pool already exists, the node keeps it. The node sizes its CPU permit table from the actual pool width.
- Window parse runs on the global pool as one parallel map over the block payloads.
- Offline import reads the archive on the calling thread. It parses each import buffer as one parallel map on the global pool. One pool task hashes the same buffer while the calling thread connects it.
- A batch of 16 or more script inputs runs on the global pool as one parallel map. A smaller batch starts on the calling thread in input order.
- For a smaller batch, the caller times the first native input with candidate post-quantum signature operations in an enabled P2MR leaf. Let `n` be the estimated number of these operations in that input.
- The caller can dispatch the remaining inputs only if the pool has multiple workers and all checks through that input succeeded.
- The dispatch values are tuning settings. The timed input must take at least 1600 microseconds. At least two remaining inputs must have candidate operations, with at least `max(4, n)` in total. [pqc-feasibility.md](../pqc-feasibility.md#bounded-p2mr-scheduling-experiment) records the measurement basis.
- Time and opcode counts select the schedule only. Input results stay in block order.
- In an enabled P2MR leaf, the interpreter extracts the stack operands and parses the counter operand for an addition check. It charges a nonempty signature before it validates the public key length. For a nonempty signature, it then checks the signature size and sighash type and computes the digest.
- With multiple workers and at least four candidate checks, the interpreter queues nonempty checks from the first one. The queue holds at most 16 jobs. This bound is a tuning setting, and [pqc-feasibility.md](../pqc-feasibility.md#bounded-p2mr-scheduling-experiment) records its measurement basis. It can verify four or more pending jobs on the same pool. It drains the queue at capacity, before a branch can use a result and before it accepts the script or reports a later error. A failed cryptographic check returns `PQ_SIG`. No job crosses a leaf, changes a draft charge or updates a cache.
- The live index worker prepares one body or committed-facts projection per background permit. If permits are in use, it stops at a batch boundary and retries. Offline index builders can use their own allowance.
- The node does not give permits to queued replay jobs. A replay job takes a permit when it starts one projection and releases it when the projection ends.
- A tracked coin store whose batch writes a new head computes the coin statistics change before the write (`RCV-22`). For each chunk of up to 4,096 keys, the calling thread reads the committed coin rows. The global pool decodes and hashes the committed and final rows in that chunk. Pool workers do not read storage.
- A demand coin read (`CoinStore::multi_get`) gets the rows that the dirty records and the cache do not hold from the engine. If at least one and 255 or fewer keys are missing, the calling thread does one engine read. If 256 or more keys are missing, the coin store divides them into 4 contiguous lanes. Each lane is one engine read on the global pool. The rows stay in key order. The statistics change does not use these lanes.
- A full scan of the coin set runs its MuHash lanes on the global pool for large non-cancellable scans. Cancellable scans do the work on the calling thread.
- Foreground validation acquires a foreground permit. While it waits for a permit, foreground validation does not run Rayon jobs. The permit table limits background work to the non-reserved share. On a one-worker host, a waiting foreground job prevents new background work from starting until the foreground job releases its permit.
- Bulk scoring holds a background permit when it runs.
- Blocking body and undo reads run outside the Rayon preparation work.
- The node does not nest worker pools or build per-input task graphs. These permits bound the named preparation work, not all process CPU activity.
- Gap: the pool-width test does not check where offline import parses and hashes its buffers. The buffer bound test checks only the live-headroom flush.
- Gap: no tagged test checks that script dispatch uses the global pool at 16 checks. Batch ordering tests cover both paths without asserting the scheduling domain.

Proof: `crates/consensus/src/verify_tx.rs::pq_dispatch_requires_elapsed_work_and_independent_inputs` checks the time and input requirements for dispatch. `crates/consensus/src/script/eval.rs::pq_batches_queue_the_first_check_and_flush_at_the_bound` checks the first job and the queue limit. In `crates/consensus/tests.rs`, `mixed_pq_units_keep_the_first_block_error_across_worker_counts` checks the first failing block with one and four workers. `deferred_signature_errors_outrank_the_branch_the_result_selects` checks that a bad signature takes precedence over a branch error. `p2mr_many_checks_preserve_the_first_failure_and_the_unexecuted_branch` checks valid leaves, inactive branches and competing errors across the queue limit. In `crates/consensus/src/script/eval.rs`, `PqJob::verify` reads only the scheme, key, signature and digest. It receives no stack or cache. `PqBatch::verify_pending` waits for the jobs before the interpreter returns the leaf result.

Proof: `crates/node/global_pool_tests.rs::node_start_sizes_the_global_rayon_pool_to_the_host_up_to_8_threads` checks the default pool size. `crates/node/offline_pool_tests.rs::offline_import_sizes_the_global_rayon_pool_to_the_host_up_to_8_threads` checks the pool size at offline import in a separate process. `crates/node/global_pool_tests.rs::node_start_preserves_global_rayon_worker_count` checks that startup keeps a pool configured by the caller. `crates/storage/src/coins.rs::committed_reads_of_the_stats_change_run_on_the_calling_thread` checks where the committed reads run. `crates/storage/src/coins.rs::demand_reads_of_256_or_more_missing_keys_run_in_four_ordered_pool_lanes` checks the lane count, the lane size, the key threshold and the row order of a demand read. `crates/chain/src/window.rs::listener_and_row_equal_a_full_scan_after_every_epoch_commit` compares the listener and the row with a full scan at each epoch commit. No test checks when or where the statistics decode and hash run.

### `BUD-05`: Reserved foreground progress

- Foreground chain progress must have reserved execution capacity.
- Background projections receive bounded, fair service.
- Let `S` be the staged-images allocation. The node uses 512 MiB by default and 2,560 MiB with fast sync. `PeerReceive` owns `R = min(320 MiB, S / 8)` and `StagedImages` owns `I = S - R`. This split must not increase the configured node total.
- Image ingress must leave `F = min(foreground_reserve, I - R)` outside its admission ceiling. Its capacity is `I - F`. Global background exclusion continues to use the configured `foreground_reserve`.
- The ingress check must use current `StagedImages` charges and reservations. The check and reservation must occur under one ledger lock.
- Execution can reserve against the full `I` owner cap. Saturated image admission must not consume the distinct raw receive allowance or prevent an otherwise-admissible control message.
- Zero or tiny quotas remain valid. A request that cannot fit must receive a local resource refusal, not an uncharged allocation.

Proof: `crates/node/src/budget.rs::saturated_ingress_preserves_execution_headroom_and_recovers_after_release` checks execution credit at ingress saturation and resumed ingress admission after release. `crates/node/src/budget.rs::receive_partition_preserves_total_for_default_small_and_zero_quotas` checks the receive/image partition preserves the configured total for default, small, and zero quotas.

### `BUD-06`: Unified retained memory budget

- One memory budget must cover all retained allocations: block images and layouts, resolved prevouts, window workspaces, dirty coin records, staged undo records, verification scratch, coin cache, projection buffers, query snapshots, and backend caches. The epoch commit batch serializes the undo and dirty coin records that the epoch accounts for. The batch is temporary and does not remain allocated after the write returns.
- The open epoch charges its staged undo records and its dirty coin records to `StagedImages` at the end of each window. It releases the charge when it commits or when it is abandoned. A refused charge closes the epoch at the end of that window. The epoch charge does not reclaim: it uses a plain reservation, so a growing epoch closes and does not evict staged blocks for its own charge. The epoch does not charge its block images again: a live block drained from the block stager keeps its staged-image credit (`DrainedBlock`) until the epoch that holds it commits. The drained blocks of a live epoch thus count against `StagedImages`. When ingress needs staged-image bytes, the reclaimer evicts staged blocks other than the frontier, requeues them for download, and asks the sync owner to end the live epoch at the end of the current apply pass or on the next sync tick (`SYNC-03`). The commit releases the credits of the epoch blocks. On a loopback sync to height 150,000, this request ended the first live epoch at about 124,000 blocks.
- The epoch byte limit is 1 GiB. It counts the block, undo, and dirty coin bytes of the epoch. The epoch age limit is 600 seconds. These ceilings are not exhaustive. A non-fatal block failure closes the epoch after committing the valid prefix. The live sync owner can close the epoch after an apply pass or on a sync tick when a `SYNC-03` condition is observed.
- Gap: An offline import buffers raw corpus blocks without a charge. Before the import reads the next block, it adds the declared payload length to the buffered bytes. It compares the sum with the live `StagedImages` headroom, capped at 1 GiB. If the sum exceeds the limit, the import submits the nonempty buffer first. An empty buffer admits one block to make progress. If the buffer reaches the 1 GiB cap, the import submits it immediately. The import has no peers, so peer ingress does not use this headroom. The import submits each buffer to `SyncEndpoint::connect_and_close_epoch`. Internal limits can close more than one epoch per buffer.
- Proof: Tagged tests check the epoch charge, release at commit, close on refusal, and batching against changing headroom during offline import. The [evidence index](evidence-index.md) lists these checks under `BUD-06`.
- A shared buffer is charged once to its owner.
- The peer-serving `RecentBlockSlot` reserves the cloned block layout and identities, its transaction index, and its held-owner allocation through the node's existing `BlockMemory` ledger before allocation. Peer-origin shared raw bytes keep their existing receipt. The cache receipt follows the immutable body/index owner until its last reader drops. A local refusal preserves the old cache and does not change validation. `crates/node/src/p2p/block_announce.rs::recent_block_budget_refusal_preserves_slot_and_last_reader` checks refusal, concurrent replacement, and final release.
- Local mining uses the same node `BlockMemory` owner. Generated and witness-rebuilt images reserve their conservative decode bound before serialization. Submitted images reserve their metadata and raw allocation before entering the commit transition. Metadata stays charged through the local image owner. A committed duplicate needs no new reservation.
- `BlockImage::with_owned_backing` normalizes uniquely owned buffers before charging their full allocation capacity. Shared or already receipted input receives a separate exact-sized copy after reservation. The layout, identities, and block hash move unchanged. The raw receipt follows every later byte clone or slice until the final reader drops.
- Compact reconstruction splits the raw allocation capacity from its existing materialization receipt without changing the ledger total. Its inbound envelope retains only the distinct metadata charge. Unexpected shared reconstruction output or an underestimated bound receives a local I/O refusal. The existing full-block receive path retains its original raw receipt.
- Proof: tagged tests cover generation, submission, retained raw readers, unique and shared inputs, previously charged inputs, and witness rebuilding. They check refusal without a change to the durable head, applied tip, pool generation, or admission gate. They check retry and duplicate handling under pressure. They also cover compact completion through delivery and the last raw slice, backing capacity, unique slices, unchanged metadata, credit conservation, and allocation lanes. The evidence index gives the executable references.
- Production raw receive allocations use `PeerReceive` on the same node ledger as image and decoder allocations. Shared raw backing is charged once; decoder receipts cover only distinct heaps.
- Standalone wire `BlockMemory::default` has a bounded 512 MiB image lane plus a bounded 64 MiB receive lane, for a combined 576 MiB allowance. Utilities without a node ledger keep their standalone framing semantics. These are not the production node's allocation policy.
- Outbound-generated handshake garbage and outbound buffers are not receive-origin allocations.
- The libmdbx storage engine relies on the operating system page cache, so its cache memory is accounted by the kernel rather than this budget; the node budget records this engine limitation as an explicit exception to backend cache tracking.

### `BUD-07`: Work refusal on budget exhaustion

- When a resource budget is exhausted, the owner must release resources or refuse new work.
- Temporary receive pressure pauses the socket read and preserves partial backing. Continuous refusal expires the connection after a bounded wait. A receive growth that exceeds the lane capacity fails immediately.
- A completed frame keeps its raw charge while it waits for distinct decoder memory. On wait expiry the connection discards the frame, releases its charges, and reads the next frame. Local budget refusal does not blame the peer. P2P-01 specifies the wait limits.
- A refused coin-cache charge MUST release eligible resident records before one retry. Eviction MUST release their ledger charges before the retry.
- Dirty coin records are not resident cache records. Eviction never removes a dirty coin record. The epoch charge and the epoch byte limit bound them.
- When a `StagedImages` charge of a window is refused while the epoch holds verified blocks, the epoch commits and the window tries again once from its first block that is not applied. A second refusal fails the window with a local resource error. `crates/chain/src/lib.rs::a_refused_window_charge_commits_the_epoch_and_retries_the_window` checks this.
- An owner-cap refusal must reclaim only charges of that owner. If the owner cap has room, a shared background-ceiling refusal may reclaim background owners. A refusal caused only by the node total may reclaim any registered owner. A request above its applicable owner or background ceiling or unsupported by its backend must not reclaim queued work.
- Receive-to-image transfer preserves the node total and must reclaim only staged images. Reclaim callbacks must run without the ledger lock, and the final reservation or transfer retry decides admission.
- Staged-image reclamation must stop once the requested ledger release or attributed eviction work is reached. Attributed eviction bytes are not released credit; admission still requires the ledger's reservation retry.
- The component must not add unbounded memory buffering.

The node-total fallback is defensive. `BudgetCaps::total` is the sum of the owner caps, including the receive/image partition in `BUD-05`. Every public ledger mutation preserves each owner's combined charge and reservation bound. `sample_engine_cache` also caps its charge at the owner cap minus live reservations. A request that fits its owner therefore fits the node total. If the configured total saturates, the final saturating sum cannot exceed `u64::MAX`. Total-only pressure has no public-API fixture under these invariants.

Proof: `crates/p2p/src/inbound/block_memory.rs::message_loop_retries_receive_pressure_and_releases_backing_on_cancellation` checks that both transports retry receive pressure and release their charge after cancellation. `crates/p2p/src/inbound/block_memory.rs::raw_admission_pauses_before_reading_body_and_resumes_same_frame` checks that both transports resume the same frame after credit returns. The `decode_admission_resumes_after_image_credit_is_released` and `decode_admission_yields_after_bounded_wait_on_retained_raw_memory` tests check decoder recovery and bounded refusal. `crates/p2p/src/inbound/block_memory.rs::cancellation_precedes_typed_decode_and_malformed_decode_releases_credit` checks cancellation before decoder admission and credit release after malformed decoding. `crates/node/src/p2p/block_stager.rs::reclaim_work_stays_bounded_when_admissions_replace_released_credit` checks the eviction work limit under replacement charges and zero requests. `crates/node/src/budget.rs::transfer_reclaims_staged_image_and_retries_once` checks the authoritative transfer retry and conserved receive credit on refusal. `crates/node/src/facts_queue.rs::image_and_permanent_refusals_do_not_reclaim_queued_facts` checks that unrelated and permanent refusals preserve queued facts. `crates/node/src/facts_queue.rs::shared_background_pressure_reclaims_facts_for_another_owner` and `crates/node/src/facts_queue.rs::ensure_available_reclaims_queued_facts` check applicable shared and owner pressure.

### `MPS-01`: Mempool dependency graph and settlement

- The mempool must own its transaction dependency graph and policy state.
- A chain commit must supply ordered transaction and spend effects to settle mempool transactions.

### `MPS-02`: Shared immutable transaction data

- Transaction bytes and computed cryptographic facts must be shared immutable objects between consensus and the mempool.
- Consensus checks and mempool admission policies remain distinct.

### `MPS-03`: Atomic mining template views

- Mining template generation must consume a matched pair: one applied epoch and one settled mempool generation.
- A template must never combine a new chain state with an obsolete dependency graph.


### `MPS-04`: Event delivery

- Notifications describe committed blocks.
- Notifications do not guarantee availability of intermediate UTXO states.
- Chain consumers pull the chain feed. The node keeps no event queue for them. A poll sets `gap` when the epoch changes, when the sequence is not consecutive, or when the tips are not adjacent.
- A replay call returns at most the requested number of steps. The node refuses a step limit of 0 or more than 256.
- Mempool observers are synchronous callbacks. The mempool delivers committed mutations to observers in commit order, one at a time.
- A mutation that an observer commits during a callback is delivered after that callback returns.
- The mempool delivery queue holds at most 100 producer envelopes. A producer that finds a full queue waits until the drain thread makes room. A reentrant mutation from the drain thread never waits. It queues past the bound, up to 108 envelopes. Past that ceiling the mutation is refused with DeliveryQueueFull before it commits. Nothing is committed and nothing is dropped.
- An observer panic does not roll back the committed mutation. Delivery continues with the next queued mutation.
- Each committed change has a sequence number. A subscriber detects a gap when a sequence number is skipped.

### `MOD-01`: Owner crates and exclusive responsibilities

- Each node concern has one owner crate. The owner crate holds the exclusive responsibility for that concern.
- `p2p` owns transport framing, peer admission, and immutable byte ownership.
- `consensus` owns validation rules, script execution, and cryptographic checks.
- `chain` owns ordered resolution, window transitions, prefix selection, and the window delta.
- `storage` owns coin persistence, append streams, the commit authority, and checkpoint recovery.
- `index` owns index construction, generation publication, and coverage.
- `mempool` owns policy admission, dependency state, and settlement.
- `wire` owns snapshot-bound queries, mining views, and protocol serialization.
- `node` owns lifecycle, shared budgets, and composition.

### `MOD-02`: Ownership types encode pipeline stages

- Rust ownership types must encode the pipeline stages: parsed input, resolved work, accepted prefix, durable receipt, and published view.
- A function that needs an accepted prefix must take the accepted-prefix type.
- The function must not take a block instead.

### `MOD-03`: Backend and wire detail confinement

- Storage backend details stay inside the storage owner.
- Wire types stay at the protocol boundaries.
- An optional projection cannot call authoritative mutation.

### `MOD-04`: No second frameworks on the hot path

- The hot path must not contain a generic event bus.
- The hot path must not contain a per-record serialization layer.
- The hot path must not contain a capability-independent row-building framework.

### `MOD-05`: Five-layer dependency direction

- The five-layer dependency direction stays in force (`ARCH-01`).
- The CI gate `g17_dependency_direction` must pass.
