# Mempool policy contracts

The mempool owner implements the selected Core 31.1 replacement and preview profile.
[The policy matrix](../policies/mempool-policy.md) records behavior, reference evidence, and intentional unsupported cases.
Compatibility claims live in the RPC registry (`crates/wire/src/registry.rs`).
The deviation notes in that registry carry the rationale.
[core-compat.toml](../../crates/wire/core-compat.toml) holds the reference pins and the admission-profile evidence.

## Clauses
### `POL-01`: Core 31.1 policy pin and versioned `AdmissionPolicy`

- Core source and binary identities are pinned by the reference-set manifest.
- `MempoolLimits` sets the relay fees, memory limit, cluster limits, and `StandardnessPolicy` at startup.
- The minimum and incremental relay fees each default to 100 sat/kvB, as in Core 31.1.
- The minimum fee sets the relay floor. The incremental fee sets the replacement charge and the fee increase after eviction.
- The default memory limit is 300,000,000 bytes.
- By default, a cluster can contain at most 64 transactions and 101,000 virtual bytes (404,000 weight units).
- A replacement can involve at most 100 distinct direct-conflict clusters.
- The dust relay fee defaults to 3,000 sat/kvB.
- By default, the aggregate nulldata budget is 83 bytes per transaction. It includes each script's CompactSize length.
- If `max_datacarrier_bytes` is `None`, admission rejects all nulldata outputs. `MempoolPolicySnapshot` reports a zero budget.
- The node permits bare multisig outputs by default.
- `MAX_PACKAGE_COUNT` is 25.
- Raw trusted insertion MAY supply a policy vsize.
- Production admission derives sigop-adjusted weight and size.
- The preparation stamp captures the enforced settings. The writer rechecks them before admission.
- The replacement implementation introduces no new configuration or persistence authority.

### `POL-02`: One admission owner and admission mode

- `MempoolGateway` owns RPC, Esplora, and peer submission.
- It also owns preview, reorg reconsideration, typed policy verdicts, and publication.
- Producers do not repeat replacement rules.
- Single preview follows the same preparation, graph, and script verification as a single commit, stopping before mutation.
- Multi-transaction preview uses Core's `PackageTestAccept` semantics.
- Replacement and fee aggregation are disabled in multi-transaction preview.
- Native `submit_local_package` admits a child and its independent direct parents atomically, in arbitrary input order.
- New members pay one aggregate relay and pressure floor.
- Resident fees and positively confirmed fees are excluded.
- Native package admission uses the same preparation, scripts, graph/TRUC, and ephemeral-spend owners.
- Native and RPC submissions use the replacement and capacity rules in `POL-05`.
- `submit_rpc_package` accepts a singleton or one child after its independent direct parents.
- Like pinned Core `AcceptPackage`, it first admits individually eligible members.
- If the child and at least one parent qualify for reconsideration, it retries them together.
- The qualifying reconsideration reasons are low relay fee, missing inputs, missing ephemeral spends, package cluster refusal, mempool conflict, and full pool.
- An independently accepted parent survives child refusal.
- Each successful attempt contributes only its own new members to [fee estimation](#fee-estimation-and-history).
- Chain reads, script execution, and fee-diagram solving run outside write locks.
- Callbacks run after pool and lifecycle locks are released.

### `POL-03`: Admission pipeline, stamp, and precedence

- Preparation captures chain generation, membership sequence, enforced settings, and the owner's private fee-delta sequence.
- Any mismatch makes the result retryable.
- Four attempts bound the shared producer.
- Exhaustion of attempts is typed.
- Fee-only prioritisation changes do not advance the public mempool sequence.
- They invalidate prepared graphs and contextual rejection-cache entries.
- Standardness, available inputs, sigop limits, modified fee floors, next-block finality, and graph policy precede scripts.
- The dust output count stays with `IsStandardTx` before the available-inputs refusal.
- Core's ephemeral zero-fee dust rule (`PreCheckEphemeralTx`) follows the available-inputs refusal.
- A dust transaction with an unknown parent answers `bad-txns-inputs-missingorspent` and MAY be held as an orphan.
- The caller maximum fee guard runs only after successful admission verification.
- It compares the base fee to `CFeeRate::GetFee(vsize)` rather than a rounded rate quote.
- An invalid transaction cannot select a more convenient maximum-fee error.
- The `submit_rpc_package` pre-script `check_package_max_feerate` is an explicit exception.
- For over-cap members, `MaxFeeExceeded` precedes script-failure reporting.
- It compares the captured signed modified fee/vsize ratio exactly against maxfeerate/1,000, as Core 31.1's `CFeeRate` comparison does.
- It does so without rounding the quote or applying `GetFee`'s one-satoshi minimum.
- An absent cap or RPC maxfeerate=0 disables the guard.
- After TRUC checks, RPC aggregate minimum-fee failure precedes cluster and ephemeral-spend checks.
- Cluster-limit failure then precedes an ephemeral-spend failure in native and RPC submission.
- Other planner errors retain their existing precedence.
- A verified plan carries prepared insertion and ordered removals.
- The writer rechecks its stamp before any mutation.
- Capacity refusal, stale preparation, or a rejected replacement changes no pool membership.
- They change no fee overlay, estimator input, or observer sequence.
- Successful mutations use the ordered gateway publication seam in [MPL-01](mempool-mutations.md#mpl-01-single-mutation-gateway-ordering-invariant).
- `MempoolLimits::max_total_bytes` (RPC `maxmempool`) limits dynamic memory usage in bytes, as Bitcoin Core `-maxmempool` does.
- `dynamic_memory_usage` (RPC `getmempoolinfo.usage`) is the sum over live entries of the heap, one record in each index, and link records.
- The pool updates `dynamic_memory_usage` at each insert and removal in constant time.
- Eviction, replacement, package admission, and reorg trimming compare this value with the limit, and each stops when it fits.
- `getmempoolinfo.bytes`, every fee rate, every package fee rate, and the cluster size limit keep their virtual-size meaning.
- The rolling minimum fee decays against the same memory value that eviction bounds.

### `POL-04`: Owner-computed sigop cost

- The gateway computes BIP141 sigop cost against copied resolved outputs.
- Caller-provided sigop counts MUST NOT reach stored entries.
- More than 16,000 is a typed rejection.
- Exact policy weight is `max(wire_weight, sigop_cost * 20)`.
- Virtual size is the ceiling of that weight divided by four.
- Cluster sums and fee diagrams retain weight precision rather than summing rounded virtual sizes.
- Confirmed inputs, admitted parents, and earlier package outputs feed the same accounting owner.
- Missing input facts are preserved.

### `POL-05`: Replacement, cluster, and package policy

- Signaling and the old new-unconfirmed-input restriction do not gate replacement.
- The system considers at most 100 distinct direct-conflict clusters.
- Victims include every descendant.
- The candidate MUST NOT spend an evicted dependency.
- Modified fees retain the existing signed i128 representation of a u64 base fee plus i64 prioritisation.
- Large legal priority overlays cannot disable template construction.
- Only actual fees contribute to the coinbase.
- Modified fees, including priority deltas, cover all victims plus the integer incremental relay charge.
- Exact checked arithmetic rejects an unrepresentable fee or weight.
- Equality or crossing of complete affected fee diagrams rejects.
- Surviving relatives and newly joined clusters participate in the comparison.
- Existing entries and their dependency links are the graph authority.
- The pool keeps each cluster's exact linearization current on every insert, removal, and fee-delta change.
- For a cluster of N members, at most N − 1 maximum-flow calculations split the cluster into ordered chunks.
- Each split separates a nonempty prefix from the remaining members. Equal-rate members use dependency order.
- One index orders all chunks by feerate, then equal-feerate prefix weight, then greatest member txid.
- Mining and eviction walk that maintained order instead of re-solving.
- Replacement keeps its own projection and re-solves affected diagrams before and after.
- If admission exceeds capacity, the projection also reads the lowest indexed chunks of unaffected clusters. It stops when these chunks cover the excess.
- Eviction counts both sides of each dependency link when it removes the child. This includes links to parents that stay in the pool.
- Work per mutation is bounded by the cluster limits.
- A from-scratch re-solve of the whole pool is the test oracle, not a runtime path.
- Mining treats every derived fee chunk as indivisible.
- If its finality, weight, serialized-size, or sigop check fails, all members are skipped.
- Dependent later chunks remain unavailable.
- Configured candidate limits are inclusive.
- Top-chunk selection reads only the pool owner's maintained index under one read guard (`chunks_by_feerate`).
- Generate/ordered and RPC mining paths instead take one whole-pool `mining_snapshot` with the lock released.
- They remap ancestors through `snapshot_for_selection`.
- The snapshot carries the pool's own ancestor topology.
- There is no independently solved graph to validate.
- Core 31.1 `node/miner.cpp::addChunks` supplies the independent reference for whole-chunk skipping.
- Local configured limits and BIP68 checks follow this contract and POL-06.
- The pool intentionally does not emulate Core's bounded, history-dependent SFL work behavior.
- The exact solver and checked arithmetic do not prove Core parity in non-optimal transient states.
- This difference remains a recorded `Deviation` in the registry.
- It prevents a whole-surface `Supported` claim.
- Combined package previews enforce count, weight, txid uniqueness, dependency order, internal consistency, and projected cluster bounds.
- The first precheck failure leaves other rows unfinished.
- Script failures preserve only earlier script-success rows.
- `submitpackage` accepts up to 25 transactions. For multiple transactions, the last transaction must spend an output from each preceding transaction.
- The parents must not spend one another's outputs.
- More than 25 transactions cause `PackageCount`. An invalid child-with-parents topology causes `PackageTopology`.
- Esplora `/txs/package` stays 404.
- RPC submission excludes resident fees, reports different-witness residents, and caps each new member's modified feerate before scripts.
- Native submission retains its existing base-fee guard and confirmed-member deduplication.
- RPC treats confirmed transactions as new input-resolution attempts.
- Replacement is limited to singletons and one-parent, one-child packages. It can include direct conflicts and eligible TRUC siblings.
- Removing resident members from the submission does not make a wider package eligible for replacement.
- Capacity trimming can remove lower-ranked resident chunks. If the trim would remove a new member, the pool refuses the attempt before insertion.
- TRUC requires matching unconfirmed versions and at most one ancestor or descendant.
- TRUC requires at most 10,000 adjusted vB for a root.
- TRUC requires at most 1,000 adjusted vB for a child.
- An eligible sole sibling joins single-transaction RBF and remains subject to its fees and diagrams.
- Multi-transaction preview forbids sibling eviction.
- At most one ephemeral dust output is standard.
- Both actual and modified fees MUST be zero.
- Any child of that unconfirmed transaction MUST spend its dust.
- At the default relay floor, a zero-fee parent cannot enter the pool alone.

### `POL-06`: Preview purity and finality

- Preview changes no membership, estimator state, fee overlay, relay state, admission sequence, or victims.
- Preview MAY populate safe verification caches.
- Absolute locktime evaluates at tip+1.
- BIP68 evaluates confirmed height and MTP metadata.
- BIP68 treats unconfirmed parents as the next block.
- The CSV gate controls these relative locks.
- Coinbase spends require depth at least 100.
- Completed preview rows use the pinned v31 response type.
- Unfinished package rows contain identities and optional package error.
- Unfinished package rows contain no fabricated `allowed` value or fee.
- Generic script-detail and numeric-error differences are listed in the manifest.

### `POL-07`: Core input and witness standardness

- Admission resolves every input through the mempool and chain view.
- Admission then runs `is_standard_spend` on the complete list.
- A partial list is a missing-input refusal.
- The check never reads a coin that the caller did not resolve.
- Input standardness refuses four cases.
- First, it refuses an outpoint script that Core `Solver` cannot classify.
- Second, it refuses a witness program whose version and length Core does not define.
- Third, it refuses a P2SH redeem script above 15 accurate sigops.
- Fourth, it refuses a transaction whose executable legacy sigops exceed BIP54's 2,500.
- The reason is `bad-txns-nonstandard-inputs`.
- A bare multisig outpoint stays standard up to Core's 20-key shape.
- New bare multisig outputs can have at most three keys.
- If `permit_bare_multisig` is false, admission rejects new bare multisig outputs. It still permits spends of existing bare multisig outputs.
- Witness standardness requires a direct or P2SH-wrapped witness program for every non-empty witness.
- It refuses a witness on a P2A output.
- It refuses a taproot annex.
- It refuses an empty taproot control block.
- It refuses a P2WSH witness script above 3,600 bytes.
- It refuses more than 100 P2WSH stack items below that script.
- It refuses P2WSH or tapscript items above 80 bytes.
- For a P2MR leaf, the large-item rule below replaces this limit.
- The reason is `bad-witness-nonstandard`.
- A tapscript initial stack of 1,000 empty items stays standard.
- Consensus caps that stack at 1,000, and Core caps only the size of each item.
- Both checks run before sigop cost, fee floors, and script verification, in Core's order.
- Standardness reads the next-block script flags from the admission request.
- It keeps no other copy of the rule profile.
- The `bip360-p2mr-v0.13.0-pqsig` rule profile adds `P2MR` and `P2MR_PQSIG` to these flags.
- Without `P2MR`, a witness version 2 output and a witness version 2 prevout stay non-standard.
- With `P2MR`, a new output with witness version 2 and a 32-byte program is standard.
- With `P2MR`, a direct witness version 2 prevout with a 32-byte program is standard.
- A P2SH-wrapped witness version 2 prevout is not a P2MR prevout, and this clause adds no rule for it.
- For a P2MR spend, witness standardness refuses an annex.
- It refuses a control block with no path node, which is a depth-zero tree.
- This restriction is relay policy only. BIP360 version 0.13.0 applies the same script rules at all depths.
- It also refuses a non-empty witness with fewer than two items, which BIP360 consensus refuses too.
- An empty witness skips witness standardness, as in Core `IsWitnessStandard`.
- The standard script pass refuses an empty P2MR witness, which BIP360 consensus refuses too.
- At depth one or more, the standard script pass refuses a P2MR leaf version other than `0xc0`.
- `DISCOURAGE_UPGRADABLE_TAPROOT_VERSION` in `STANDARD` causes this refusal.
- Admission reports it as `SubmitError::Consensus`, as for each failure of the standard script pass.
- Section 4 of the third-party draft `DarkincStudio/bitcoin-pq-softfork` at commit `486de72` lists non-standard P2MR cases.
- The list has three cases: an annex, a depth-zero tree, and an unknown leaf version.
- In a P2MR leaf with leaf version `0xc0`, an item below the leaf script that is larger than 80 bytes is a large item.
- The consensus function `p2mr_pq_signature_opcodes` gives a static upper bound on the number of post-quantum signature checks.
- It counts the post-quantum signature opcodes in the leaf script, including opcodes in branches that do not run.
- It returns zero when consensus does not enable post-quantum signature checks for the leaf.
- The number of large items must not be more than this count.
- Each large item is at most the consensus element limit, `MAX_PQ_SCRIPT_ELEMENT_SIZE` (8,000 bytes).
- Thus a leaf without post-quantum signature checks keeps the 80-byte item limit.
- An executed post-quantum signature opcode takes one signature from the stack.
- A public key larger than 80 bytes in the witness also counts as a large item.
- Putting ML-DSA-44 and round-3 Falcon-512 public keys in the leaf script leaves the large-item allowance for signatures.
- The draft applies no item limit to P2MR spends.
- The 80-byte limit for leaves without post-quantum checks and the large-item count are bitcoin-rs deviations from the draft.
- The draft lists unused 8,000-byte items in post-quantum leaves as open item R15.
- The large-item count does not close R15.
- No policy limit applies to the size of the leaf script.
- No other policy limit applies to the P2MR witness size.
- Consensus caps the stack at 1,000 items, and the standard transaction weight is at most 400,000.
- The standard script pass uses `STANDARD` together with the next-block script flags.
- For the default profile, this union is equal to `STANDARD`.
- The second script pass and its `ScriptExecutionCache` key use the next-block script flags without change, as [the validation contract](validation-default.md#admission-signature-cache) states.
- The node holds an orphan only if `is_standard_tx` accepts it under the same next-block script flags.
- A block template that the node builds from the mempool selects only admitted transactions. A raw transaction that an operator gives to `generateblock` does not go through admission.
- Template validation and block connection compute the block flags from the same chain rule profile.

## Fee estimation and history

`FeeEstimator` in `crates/mempool/src/fee_estimator.rs` uses local observations of mempool admissions and block confirmations.
The estimator tracks at most 10,000 pending transactions. If the pending set is full, it skips new samples without refusing admission.
A tracked transaction that confirms by a target counts as a success for that target.
A transaction still pending at the deadline counts as a miss.
Admission alone does not count as a confirmation.
[MPL-04](mempool-mutations.md#mpl-04-generation-validated-admission-and-chain-change-fencing) defines which admissions supply samples.

| Horizon | Exact targets for smart estimates (blocks) | Maximum raw target (blocks) | Raw scale (blocks) | Decay per block |
| --- | ---: | ---: | ---: | ---: |
| `short` | 1–12 | 12 | 1 | 0.962 |
| `medium` | 13–48 | 48 | 2 | 0.9952 |
| `long` | 49–1008 | 1008 | 24 | 0.99931 |

Each horizon weights older observations by its own decay factor.
The estimator combines each observed fee bucket with all higher buckets.
The cumulative weight of resolved observations must be at least 1.
It returns the lowest observed bucket rate whose cumulative success fraction meets the query threshold and whose weight meets this minimum.
The lowest bucket starts at 100 sat/kvB (0.1 sat/vB). This is not a fallback estimate or a check of the current relay floor.
[API-26](external-api.md#api-26-estimatesmartfee-parameters-and-esplora-fee-estimates) specifies the thresholds, rounding, units, and results when no rate qualifies.

`fee_history` loads `fee-estimator-history.dat` at startup and writes version 2 on a successful save.
This file is independent of `mempool-snapshot.dat` and `CURRENT_SCHEMA`.
When it reads version 1, the estimator retains the original bucket boundaries starting at 1,000 sat/kvB.
It imports measured counts for targets through 25 into each horizon that covers them.
It preserves pending entries and confirmation records. It does not copy the 25-block counts to later targets.
Missing history gives no initial estimate.
If the file is unreadable, corrupt, or has an unknown version, the node starts without estimates and leaves the file intact.
The save path rechecks the file and does not overwrite rejected history.

## Restart snapshots

`mempool::snapshot` owns the optional `mempool-snapshot.dat` artifact.
The artifact is a set of admission candidates and operator fee deltas.
It is never a second membership or Chainstate authority.
The snapshot version, genesis identity, checksum, and size limits are independent of `CURRENT_SCHEMA`.
The default file limit is 64 MiB and is configurable. A transaction cannot exceed 400,000 bytes.
Record counts are bounded by file bytes and format u32 count fields.
There is no separate 100,000-record cap.
Format version 2 also stores each member's pending initial-broadcast flag.
No cluster/chunk graph, computed fee, policy stamp, sequence, orphan, or per-peer relay state is persisted.

Startup revalidates after authoritative recovery.
It revalidates before RPC/P2P workers or external mempool observers are exposed.
Snapshot membership is optional.
Restoration does not promise to reproduce historical admission cohorts.
Restoration does not promise to maximize membership across the whole pool.
Recovered Chainstate and the fee overlay are quiescent during this startup phase.

- **Admission selection**: Restore forms saved dependency families in deterministic parent-first seed order.
- One immutable, symmetric graph of saved input references defines their partition.
- Current confirmation does not erase a historical fee-sharing association.
- Current confirmation does not let a later family revisit an earlier decision.
- Expired and positively confirmed members remain graph connectors.
- They are excluded from new membership.
- Restore considers each complete family up to the configured cluster count (64 by default) as a unit.
- The gateway tries nonempty subsets atomically in descending transaction count, using the cluster count and weight limits rather than the ordinary 25-member package limit.
- Deterministic parent-first ordering is used inside each subset.
- Failed attempts change no live membership, operator priorities, or public mutation sequence.
- The first successful subset is committed once.
- Rejected members of that family are not subsequently admitted singly.
- The gateway retains all fee, script, finality, TRUC, ephemeral-spend, cluster, and capacity checks.
- Resident fees and confirmed fees are never counted again.
- Restore uses non-evicting package admission even for a singleton.
- A later family cannot evict an earlier committed choice.

- **Guarantee and limits**: With stable Chainstate and policy, and enough cooperative time, a committed subset has the greatest number of newly admitted members.
- This applies among subsets of that complete family against the live pool prefix at that point.
- This is a per-family cardinality guarantee.
- It is not a choice of maximum fees, global optimality, or a Core-equivalence claim.
- It does not promise preservation of every individually valid alternative.
- At most 256 package attempts are made per family.
- For eight or fewer members, all 255 or fewer nonempty subsets fit this attempt budget.
- Time or changing admission fences can still stop the search.
- Larger families may find a maximal subset before the attempt budget runs out, but are not guaranteed to do so.
- If the next member exceeds the cluster count limit, collection stops without admitting a truncated family.
- This bound counts saved connectors as well as new-membership candidates.
- These search limits are independent of the file-byte budget and timeout settings.
- Search exhaustion, unavailable admission facts, an unstable fence, or a family above the cluster count limit leaves that search uncommitted.
- Any of those events increments the `limited` candidate count.
- There is no fallback that commits a parent before higher-cardinality alternatives have been rejected.

Graph construction reads confirmation facts of each saved transaction at most once.
Family collection then walks the same saved dependency projection.
The gateway re-reads current inputs for every subset.
Spent confirmed ancestors are not forced back into membership.
Subsets omitting spent ancestors remain eligible.
The system checks the deadline before chain reads, input visits, neighbor visits, and each subset attempt.
A running gateway operation or chain read is cooperative and cannot be preempted.
On timeout, the current family has no tentative membership to roll back.
Previous successful families remain committed.
Reports distinguish `timed_out`, `limited`, `package_attempts`, and total `skipped`.
Candidates not restored remain in the existing artifact until a subsequent save.
The next clean shutdown still saves only the then-current live pool and all priorities.
It can therefore omit these unrestored candidates.
There is no deferred-candidate journal.

Ages use saved wall-clock admission seconds.
Future-dated candidates and candidates older than fourteen days are excluded.
Each committed member retains its own saved time.
Fee deltas, including absent-txid overlays, retain their operator meaning even when membership is refused.
After decoding and dependency validation succeed, all saved fee deltas are applied before candidate admission.
They are applied independently of candidate admission deadline.
Timeout cannot leave a priority prefix for the next save to publish.

Restored transactions MUST NOT register fresh estimator samples or blanket relay announcements.
Successfully re-admitted members retain their saved initial-broadcast flags.
The P2P relay worker retries only pending local bodies through ordinary peer, fee, and inventory policy.
Fresh local RPC and Esplora commits mark the live entry pending before publication.
Successful getdata body responses clear that flag through the gateway without changing membership or sequence.
The pool maintains an ordered index derived from these flags.
Retry batches resume strictly after the last witness id.
Retry batches visit at most 1,024 indexed pending entries.
An empty index does not scan ordinary membership.
Removal drops the flag with the entry.
Ordinary gateway sequence assignment and mining wakes still run.
Fee-estimator history remains a separately owned file.

Saving captures shared transaction handles and scalar metadata under one bounded read.
Saving then encodes and writes the data without the pool lock.
If transaction bytes or count exceed the snapshot budget, saving keeps a prefix of complete connected families.
It logs the omitted count.
It never saves a CPFP parent without its connected paying child.
All fee deltas are reserved first.
If operator overlays alone exceed their bound, saving fails without truncating them.
The snapshot budget is independent of the live pool virtual-size limit.
`mempool_snapshot_max_mb` (CLI `--mempool-snapshot-max-mb`, environment `BITCOIN_RS_MEMPOOL_SNAPSHOT_MAX_MB`) raises the shared read/write budget.
A large enough budget retains every live family, subject to the cooperative deadline.
Selection stops at the first family that does not fit.
`mempool_snapshot_restore_timeout_secs` (CLI `--mempool-snapshot-restore-timeout-secs`, environment `BITCOIN_RS_MEMPOOL_SNAPSHOT_RESTORE_TIMEOUT_SECS`) configures the startup restore deadline in seconds.
When unset, its default scales with the configured byte budget (`max(60, mempool_snapshot_max_mb)`).
An explicit value is used as configured.
Zero and durations outside the platform clock range are configuration errors.
The deadline is cooperative and can expire before all candidates have been revalidated.

Clean teardown waits at most ten seconds for a staging worker.
The staging worker cannot touch the live file.
Mempool persistence applies exclusively to clean, graceful shutdowns (`TeardownMode::CleanShutdown`).
Abrupt termination such as power failure, crash, or SIGKILL does not record a snapshot.
The shutdown thread owns publication and completes publication before returning.
Abandoning a worker therefore cannot overwrite a later run.
Deadline checks are cooperative.
Individual OS calls, including publication, cannot be preempted.
A synced staging file is renamed before syncing the directory where supported.
Incompatible or corrupt ordinary live files are moved intact into a unique `mempool-snapshot-rejected-*` directory before publishing a fresh snapshot.
Unreadable files, directories, and symlinks are not replaced.
Interrupted staging files are never loaded.
Startup aborts and failed clean checkpoints do not save.

Restore reports missing, restored, partially restored, or rejected status.
It does not retry indefinitely.
Restore commits each selected multi-generational CPFP subset atomically in topological order. The cluster count and cluster weight limits apply. The 25-member package limit still applies to ordinary package submission and preview.
Each candidate record persists precomputed BIP16/BIP141 `sigop_cost` in format version 2, validated upfront against standardness limits before script execution.
Successfully re-admitted entries survive budget exhaustion.

Setting `persist_mempool=false` disables startup restore, shutdown save, and both snapshot RPCs. It leaves the snapshot file untouched. There is no periodic writer.

The authenticated [snapshot RPCs](external-api.md#authenticated-management-methods) use the same bounded native file, not Core's `mempool.dat`. Neither RPC accepts a caller-selected path.
`savemempool` saves the live pool. `importmempool` checks the file and dependency order before changing membership.
Unlike startup restore, live import submits eligible candidates individually in parent-first order through `MempoolGateway`.
It does not apply saved fee deltas, restore pending broadcast flags, or replace or evict resident transactions.
If the admission deadline expires, earlier commits remain in the pool. The `skipped` count includes retry-limited and unprocessed candidates.
`live_import_only_publishes_new_members_and_preserves_local_priorities` and `live_import_never_replaces_expires_or_trims_residents` in `crates/mempool/src/snapshot.rs` cover these membership rules.

## Verification boundaries

Admission, cluster/chunk selection, fee/expiry, reorg, and snapshot tests own the policy boundaries.
Native consensus/script and independent reference evidence remain separate.
Policy fixtures do not establish new consensus or product compatibility.

## Vocabulary

[Chain generation](../../CONCEPTS.md), [MempoolGateway](../../CONCEPTS.md).
