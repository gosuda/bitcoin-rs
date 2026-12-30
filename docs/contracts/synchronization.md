# Synchronization contract

Node-level, cross-crate synchronization contract.
Each domain owns its local mechanics.
`p2p` owns peer and download policy.
`chainstate` owns the applied-chain transition.
`chain` owns the header tree and IBD latch.
`index` owns derived capabilities.
`storage` owns the durable head.
`node` owns the composition.
This page owns only invariants across those boundaries.
Local rules stay with their owners; they are cited, not copied.
Its purpose is regression protection for **the whole node**: a feature can be correct in isolation and still stall or invalidate node-wide synchronization.
New features and refactors MUST preserve the guarantees here even when component-local correctness holds.

## Top-level conditional convergence property

> **CONV-1**: Assume a stable valid chain target.
> Assume at least one responsive source of its required blocks.
> Assume retained or retrievable prerequisites (bodies, undo records, history the target's validation and serving need).
> Assume recoverable storage and fair opportunities for node-owned work.
> Under these conditions, the node eventually applies that target and durably publishes the applied tip, without a process restart or manual intervention.
>
> "Fair opportunities" excludes starvation the node itself causes.
> A lock, queue, or scheduler the node owns MUST NOT indefinitely deny foreground progress.
> A hold bounded by construction or by explicit evidence-backed statement satisfies this rule.
> An unbounded optional-consumer hold over a required lock does not.
>
> Each clause owns one pipeline obligation.
> The term "eventually" in any clause means the owning mechanism retries, releases, or terminates the work item.
> No clause MAY consume another clause's discharge as its own proof.

## Outcomes and mechanisms

- The obligations on this page bind outcomes: safety, ownership, resource bounds, conditional liveness, and scoped recovery.
- A cited clause can also describe the mechanism that currently gives an outcome. Examples are a timeout value, a threshold, a priority order, and a retry or hedge count.
- A change can replace such a mechanism. The change updates the text of the owner's clause and keeps the evidence for each outcome in the convergence evidence map.
- [Test evidence](test-evidence.md) owns the rewrite or deletion of a test that pins only a replaced mechanism.

## Convergence evidence map

| Stage | Obligation | Discharged by | Smallest evidence | Open condition |
| :--- | :--- | :--- | :--- | :--- |
| Discovery | An unapplied required block is always discoverable from the authoritative frontier. A lost or cancelled frontier request becomes requestable again. | `SYNC-02`: the frontier owns the next block, and transient work is a hint. `BlockSync` sweeps (`P2P-05`). | `crates/node/src/p2p/sync.rs` frontier and handover regressions | None recorded |
| Scheduling/execution | When required work is eligible, the scheduler sends or executes it, or the tick records why not. | `SYNC-06`: each work item has a driver that ticks or wakes it. Discoverability alone is not sufficient. The event-loop sync tick wakes the chain-owned network writer. The writer runs `BlockSync::tick`. | `crates/node/src/p2p/sync.rs::tick_fetches_new_tip_headers_from_at_tip_peers`, `crates/node/src/p2p/sync.rs::header_backlog_yields_to_block_apply_and_request_scheduling`, `crates/node/src/p2p/sync.rs::sufficient_work_chain_syncs_presync_then_redownload`, `crates/node/src/p2p/sync.rs::cold_start_stall_hedges_front_without_reassigning_owner`, `crates/node/src/p2p/sync.rs::tick_demotes_peer_after_expired_pending_and_retries_on_alternate_peer`, `crates/node/src/p2p/sync.rs::tick_retries_when_all_selected_peers_have_expired_pending` | None recorded |
| Recovery closure | Cancellation, timeout, failed delivery, peer replacement, reorg, backfill, and restart cannot lose work permanently. Every outstanding item completes, is retried or released, or reaches an explicit terminal or unavailable outcome. A peer loss, timeout, or failed delivery ends in retry, handover, or a terminal outcome without restart. Recovery keeps unrelated valid work, its owner, and its progress. After the failure clears, no lower peer rank or reduced scheduling mode stays. | `SYNC-04`: typed outcomes and scoped recovery. `RCV-04` to `RCV-08` own the durable mechanics. `P2P-05` owns strike, expiry, and peer handover. `IDX-07` isolates a capability failure. Startup dialing recovers from the persisted AddrMan. `RCV-08` covers only chainstate reorg disconnect and reconnect. | `crates/node/src/p2p/sync.rs` expiry strikes. `bin/bitcoin-rs/tests/addrman_restart_e2e.rs` restart reconnection. Scoped recovery: the `SYNC-04` tags in `crates/node/src/p2p/sync.rs`, `crates/node/src/p2p/download_window.rs`, and `crates/p2p/src/inbound/block_memory.rs`. Capability failure isolation: `crates/index/src/runtime.rs::filter_failure_refuses_filters_but_preserves_durable_progress_and_tx_queries` (`SYNC-03`). | The combined live reorg and expiry lane is main-only. No test runs one healthy multi-peer scenario with and without one injected failure and compares the unrelated work. Receive pressure ends the connection without a misbehavior score. |
| Non-starvation | Optional index, historical, mining, or RPC activity cannot indefinitely deny foreground progress under the stated assumptions. A foreground commit lands while optional work runs, on paths that the fences bound. | `SYNC-03`: bounded holds, with open gaps recorded and not assumed away. Apply fences (`EVT-02`) and immutable artifact or replay seeding. | `EVT-02` fencing tests. Paused-seed concurrent-apply proof. | No live-UTXO seed lock. Scoped `ScriptLive` unavailability is isolated from other work. |
| Index delay/failure | Queries refuse honestly during index worker failure. | `IDX-07` supervision and `SYNC-01` authorities. | `unusable_worker_makes_queries_unavailable` marks the worker failed and asserts `TxQueryError::Unavailable`. `crates/node/src/state/index.rs::foreground_submission_commits_while_the_real_index_open_is_paused` checks that the foreground block commits durably before the test releases the index open. | No test covers queries during index delay or rebuild. The paused-open test does not prove foreground isolation during index replay or against every index failure. General apply isolation rests on the `SYNC-03` fences and the `EVT-02` evidence. |
| Durable convergence | A successful apply is durably committed, correctly published, and recoverable. It survives restart at the published tip. | `SYNC-05`: commit before publish, and coherent consumer views. Durable head and checkpoint (`RCV-01` to `RCV-04`). | `crates/node/crash_recovery_tests.rs` `RCV-04` matrix | Formal temporal runs are not completed proofs. |
| Snapshot import provenance | A trusted snapshot import stays `Unattested` (0) at its anchor while an ordinary full replay at the same anchor is `Full` (2); full revalidation promotes chain attestation only and indexed export still refuses `index_from_snapshot`; only `rebuild-index` plus worker catch-up to the anchor with index answers equal to the ordinary node promotes index provenance and lets indexed export reproduce the ordinary manifest digest. | `RCV-19` in [recovery.md](recovery.md) | `e2e/tests/snapshot_bootstrap.rs::independent_exports_agree_and_full_mode_revalidates_an_import` and `e2e/tests/snapshot_bootstrap.rs::snapshot_round_trip_matches_an_ordinary_node_and_catches_up`, contrasted with `e2e/tests/swiftsync_import.rs::swiftsync_import_equals_an_ordinary_node_and_catches_up_from_core` (validated import attests `full` at the same anchor) | None recorded for this clause |

## Ownership map

| Work item | Role authority | Consumers/read capability | Stale when | Permissible failure/recovery | Owning clause/proof |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Header tip | Header admission inside the chainstate transition (`ARCH-07`) | `TipReader`; P2P frontier planning | A newer admitted header supersedes it | Invalid header rejected per `P2P-10`; ancestry not admitted | `SYNC-01` / `P2P-10` |
| Applied-tip commit | Chainstate transition owning mutation and durability (`EVT-02` steps 1 to 5) | Applied `TipReader`; status RPC snapshots; generation-fenced readers | A newer durable commit publishes | Commit failure publishes nothing; crash replays via `RCV-04` | `SYNC-02`, `SYNC-05` / `EVT-02`; `crates/node/crash_recovery_tests.rs` |
| Reorg | Chainstate transition branch switch (`RCV-05`, `RCV-08`) | Chain tip and applied-tip readers observe the new best only after commit | A heavier valid branch commits | Invalid branch poisons the block and descendants; transient failures hand over | `SYNC-04` / `crates/chain/src/reorg.rs`; `crates/node/src/p2p/sync.rs::branch_switch_retries_after_refused_epoch_close_without_new_announcements` |
| Post-commit followers | Committed chain effects in commit order (`EVT-02` step 7) | Index worker wakes; mining/announce; mempool followers | The next commit supersedes the prior outcome | Settlement failure closes admission for recovery; the committed outcome is retained | `SYNC-06` / `crates/node/src/chain_effects.rs` |
| Index watermark/backfill | `IndexWriter` atomic commit paths (`IDX-01`–`IDX-12`) | Watermark-gated queries; RPC readiness projections | A new capability commit or rollback moves the watermark | Worker failure renders queries `Unavailable`; backfill resumes and never signals complete when disabled | `SYNC-01`, `SYNC-03`, `SYNC-05`, `SYNC-07` / `crates/index/src/runtime.rs` |
| Retained history | Retention/pruning authority (`ARCH-08`) with `RCV-07` rebuild | Sync, reorg, and historical-validation consumers requiring bodies/undo records | Explicitly permitted pruning; otherwise retained until consumed | A missing prerequisite is reported `Unavailable`/recoverable, never empty success | `SYNC-07` / `RCV-07` |
| Settlement closure | Chainstate commit retains the outcome; `ConnectMutationError::CommittedButSettlementFailed` closes admission | Mining submission and admission callers observe the error, never a retry | Never stale within the process: the committed tip stands and retry is forbidden | A restart retains the committed child after settlement failure. A failed durable commit reopens at its parent. | `SYNC-04` / `crates/node/src/chain_effects.rs::committed_connect_settlement_failure_retains_outcome_and_forbids_retry`, `committed_settlement_failure_survives_reopen_and_next_block_extends_it`, `durable_commit_failure_reopens_at_parent_and_block_still_applies` |

## Existing authoritative contracts

These contracts remain authoritative. This page adds no second source of truth for their content:
- [architecture.md](architecture.md) (`ARCH-07`/`ARCH-07a` chainstate transitions; `ARCH-08` pruning/retention; `ARCH-09` read-only capability boundaries).
- [p2p-wire.md](p2p-wire.md) (`P2P-03`/`P2P-05`/`P2P-06`/`P2P-10` capability, frontier recovery, admission, presync gating).
- [recovery.md](recovery.md) (`RCV-01`–`RCV-22`; `RCV-07` missing-body recovery, `RCV-05` deep rollback).
- [indexing.md](indexing.md) (`IDX-01`–`IDX-12`).
- [chain-events.md](chain-events.md) (`EVT-01`–`EVT-06`; `EVT-02` owns post-durable-commit applied-tip publication).
- [mempool-mutations.md](mempool-mutations.md) (`MPL-01`–`MPL-04` chain-change generation fencing).
- [embedding.md](embedding.md) (`EMB-*` startup/shutdown/worker lifecycle and readiness).
- [../CONSTRAINTS.md](../../CONSTRAINTS.md) (bounded-resource and data-safety invariants).

## Clauses
### `SYNC-01`: Independent progress authorities

- The header tip, applied tip, and each derived-index watermark describe different facts.
- One authority does not prove the others.
- Header admission publishes the header tip inside the chainstate transition (`ARCH-07`). A header reader does not prove apply progress.
- The chainstate transition publishes the applied tip through `EVT-02` steps 1 to 5. The applied tip reader returns this independent position.
- `P2P-05` owns only selection of the next required body.
- `IndexWriter` atomic commit paths own publication of capability watermarks.
- Publication uses `commit_block` for selected capabilities, and `seed_script_live_stream` with bounded batch commits for `ScriptLive`.
- Node readiness is false during initial block download or after shutdown begins. Node readiness requires the durable applied tip to match the selected header target. It requires the script attestation for the configured validation mode. Each configured `TxLookup`, `ScriptHistory`, and `ScriptLive` index must cover the same tip. Every configured RPC listener must have started, whether or not any of these indexes are configured. `Node::is_ready` and `node.ready` report this result. Compact filter and RPC capability status remain separate.
- No consumer may derive "fully synchronized", "validated", or "ready" from a different frontier.
- `sync_progress` reports blocks and headers separately for this reason (`crates/wire/src/context.rs`).

### `SYNC-02`: Canonical applied progress; transient work is a hint

- The selected header ancestry plus the connected frontier decide what block must be applied next. The connected frontier is the newest verified block of the open live epoch, or the committed applied frontier when no epoch is open.
- Download-window cursors, scheduled requests, peer claims, staged bodies, and cached snapshots are transient work.
- Transient work MUST NOT act as a chain authority.
- Verified blocks above the durable head are transient work. They do not publish progress. When the epoch that holds them fails or a crash drops them, the connected frontier falls back to the durable head.
- `P2P-05` owns the rule that an unowned frontier becomes discoverable again after cancellation, peer replacement, rejection, rollback, or reorg.
- A stalled or cancelled scheduler run never leaves the node without a discoverable next block.
- No transient completed state is read back as chain progress.
- Discoverable is necessary but not sufficient.
- `SYNC-06` discharges the remaining pipeline obligation, with the eligible work item actually reaching its driver to be sent or executed.

### `SYNC-03`: Foreground progress, resource, and failure isolation

- Optional subsystems (derived-index backfill, RPC/observer work, mining) MUST NOT prevent authoritative chain synchronization from making progress under `CONV-1`.
- Optional components acquire no authority to publish active-chain transitions.
- Optional components never route historical effects through live mempool, mining, RPC/ZMQ, or index-event publication.
- Resource use and backpressure have an owner and a bound (`CONSTRAINTS.md`).
- Component failure stays isolated unless it compromises shared authoritative data or a required commit (`IDX-07`, `EVT-04`).
- A shared lock's hold time MUST be bounded by construction or by explicit evidence.
- Known bounded holds: apply holds both fences only around the mutation window (`EVT-02`).
- The live sync epoch holds the chain transition reservation across apply passes (`RCV-02`). The epoch keeps the blocks that the passes took from the block stager. A pass takes at most the staged count. The stager evicts to its block budget on insert, so the staged count normally stays at that budget; a failed commit restores the epoch's blocks without eviction, so the staged count can exceed it when blocks arrive during an epoch. The stager's retained-byte cap counts block bytes plus decoded bytes and equals the staged-image ingress limit, which bounds each pass's bytes (`BUD-05`). Inside a pass, `connect_window` splits the blocks into sub-windows bounded by block count and byte limit (`WindowLimits::script_batch_defaults`) and by the staged-image headroom that remains; a single block larger than that bound forms its own sub-window. The receive policy limits that cap received and retained bytes are owned by `p2p`, and each is capped at the ingress limit. The epoch limits of `RCV-02` bound the epoch. A `StagedImages` charge refusal and a non-fatal block failure also close an epoch.
- The sync owner ends the live epoch when one listed condition is observed, either after an apply pass or on a sync tick:
  - Another thread waits for the transition domain (a transition or a stable read) or for the admission barrier.
  - Staged-image reclaim asks for memory (`BUD-06`).
  - The node is not in initial block download.
  - The connected tip matches the selected header tip by hash, even during initial block download.
  - No block connected during the last second.
  The sync owner also ends the epoch before it switches branch and when the event loop stops. A waiter waits for the current apply pass, or for at most one sync tick (1 second) when no pass runs. It then waits for the epoch commit and the follower settlement of the epoch blocks. This hold is longer than one apply pass: on a loopback sync to height 150,000, one epoch commit took 0.9 to 1.7 seconds.
- A reader that only tries the stable read without a wait (`chain_feed`) does not count as a waiter. It answers `Unavailable` while the live epoch is open.
- Header admission by the sync owner runs under the reservation that the live epoch holds.
- The sync owner schedules downloads from the connected tip: the newest block of the open epoch, or the durable head. The connected tip is never published (`SYNC-02`).
- `ScriptLive` seeding never holds the live UTXO stable-view lock.
- Seeding consumes an accepted immutable snapshot artifact or replays retained block bodies and undo records through the existing worker.
- Missing history produces a scoped `ScriptLive` `Unavailable` response.
- Missing history does not block the worker, other indexes, or authoritative chain commits.

### `SYNC-04`: Failure classification and recovery semantics

Distinguish, and never conflate:

- **Invalid header**: rejected by header admission (`P2P-10`); the peer's ancestry is not admitted.
- **Invalid body**: rejected by the chain transition with two outcomes.
  - A body/header **binding** failure (`BodyMutated`) preserves the header branch, clears the body gate, and lets another peer serve the body (`P2P-05`).
  - A consensus-**invalid** body (`Permanent`) poisons the failed block and every descendant, so the header branch does not survive for retry.
- **Transient delivery failure**: strike/retry/handover under the existing header-request and window rules; no chain-state change.
- **Unavailable history**: missing or pruned bodies; reported as unavailable or recoverable, never as an empty successful answer.
  - `RCV-07` missing-body recovery owns the canonical rebuild.
  - `IDX-03` reports `TxQueryError::Unavailable`.
- **Durable corruption**: fail closed with the owning recovery story (`RCV-01`).
- If the block bodies supplied for a held epoch differ from its verified prefix, the chainstate discards the uncommitted epoch and closes admission for recovery.
- **Unusable storage engine**: a failed undo, block-body, coin, or durable-head write, and a failed recovery checkpoint publication settle `Fatal`. `fail_closed_for_recovery` closes the chainstate admission latch, schedules no retry, and the event loop requests node shutdown; a supervisor restart replays the durable state with a clean engine (`SYNC-06`). Teardown of a closed chainstate publishes no checkpoint and saves no mempool snapshot, the process exits nonzero, and `getblockchaininfo` reports `is_apply_halted` until the process exits.
- Every outstanding work item ends in one of these outcomes or is retried under the owning mechanism (`RCV-08` reconnection, `RCV-07` reconstruction).
- This is the recovery-closure obligation of `CONV-1`.
- Failed validation publishes nothing.
- Recovery closure also keeps healthy progress:
  - Recovery acts on the failed work item, its failed source, and the work that depends on them.
  - Recovery MUST keep the owner, the live request, the staged body, and the index capability ownership of all other valid work.
  - Broader recovery is permitted only when shared state, a resource bound, or an authoritative chain transition requires it.
  - The node MUST NOT record its own budget pressure or apply delay as peer misbehavior or peer silence.
  - Recovery state that lowers the rank of a peer applies to that peer only. Its time is bounded, or it ends with the work or the connection that caused it.
  - After the failure clears, no recovery state stays as a lower peer rank or a reduced scheduling mode.

### `SYNC-05`: Validated/durable progress and coherent cross-consumer views

- Received, staged, and decoded bytes are not validated or committed progress.
- Only authoritative validation plus durable commit publishes applied state and corresponding ordered events.
- Durability precedes publication (`EVT-02` step 4–5: durability before publication).
- **Status RPC** (`getblockchaininfo`, mining info, wait responses) retain one applied publication and answer from it.
- A later commit behind the capture is not an error, and the response stays coherent at that snapshot.
- **Generation-fenced reads** (wallet-facing/Esplora reads under `WF-02`) return the declared unavailable response when the chain generation moves between capture and read.
- A moved generation never produces a mixed-tip page.
- **Generation-fenced admission** is not a read.
- `MPL-04` gives `submit_transaction` four bounded attempts that retry with newly resolved facts when the captured generation or sequence moved.
- It answers `SubmitError::RetryExhausted` only once the attempts are spent (`crates/mempool/src/admission.rs`).
- A moved generation never admits against a stale tip.
- **Index queries** gate on watermark identity and runtime revision and refuse torn reads (`IDX-03`).
- A feature MUST NOT introduce mixed-tip or mixed-generation responses, stale admission, or false-ready projections.

### `SYNC-06`: Work drivers and proof obligations

- **Driver obligation**: every outstanding work item has an owning driver that actually ticks or wakes it.
- Discoverability alone is not progress.
- This clause, not `SYNC-02`, rules out the execution gap where the next block is unowned but the request never reaches a peer.
- Only the named execution evidence below discharges it.
- The event loop sends a coalesced wake to the chain-owned network writer. The writer runs `BlockSync::tick`. A queued wake does not hold an apply or follower fence.
- The sync tick does not drive the index worker.
- Index worker work: the worker has its own wake-driven reconciliation loop (`crates/index/src/runtime/reconciliation.rs`, with a 100 ms revision-coalesced quiet wait, a 100 ms buffered-batch deadline, and `IDX-08`).
- Committed chain effects send its wakes (`crates/node/src/chain_effects.rs::wake_index`).
- Sync tick and index wakes are separate drivers.
- Post-commit mining/announce: committed chain effects drive them in commit order (`EVT-02` step 7).
- **Liveness distinction** (observability and assumptions, not a proof):
- **Safety**: invalid or uncommitted states are never promoted, and stale cross-domain views are refused; unconditional.
- **Conditional liveness**: under `CONV-1`'s assumptions, bounded failed requests and lost work eventually permit fresh scheduling and progress.
- This is not promised with unavailable block history, unusable peers, or terminal fail-closed conditions.
- Progress is observable through `getchainstates`, `getindexinfo`, and `getblockchaininfo`.
- No new global sync manager, mirrored cursor, persistent verdict, or extra state machine is implied.
- Cross-crate composition proof: `crates/node/tests.rs::tick_recovers_rejected_frontier_without_publishing_unapplied_blocks` feeds admitted headers and a malformed frontier body through the real delivery channels.
- It asserts applied progress, the in-memory `ChainEventPublisher::snapshot()`, UTXO/CoinStats, and the RPC block log.
- It asserts that both admitted tree nodes keep `NodeStatus != Invalid`.
- It then asserts that resending only the correct parent applies its already-staged successor.
- It proves the channel-fed, in-memory composition across `SYNC-01`/`SYNC-02`/`SYNC-05`.
- It does **not** prove live peer sockets, durable crash recovery, or eventual progress under real index contention (those keep their owning deep lanes).

### `SYNC-07`: Required history remains available until consumed

- New features, optional indexes, snapshots, or pruning MUST NOT discard block bodies, undo records, validated historical receipts, or other required history.
- This rule protects that history while an authoritative, currently required synchronization/recovery operation still depends on it.
- Retained bytes alone do not certify historical validity.
- Certification follows the owning durable/recovery policy (`RCV-*`, `ARCH-07`).
- A missing prerequisite is reported as unavailable/recoverable (`RCV-07` owns the missing-body rule), never as successful progress or a proven-absent object.
- The retention/pruning authority stays in `ARCH-08`/storage; the index-specific consequences stay in `IDX-*`.
- This clause owns only the system-level consequence: a feature MUST NOT destroy the prerequisites of already-supported sync, reorg, or authorized catch-up/recovery.
- Explicitly permitted pruning and a documented inability to serve pruned history are not violations; do not promise archival availability on a pruned node.

## Review guidance by change class

Change-class review aid (not a demand for new tests):
- An optional read/index BIP MUST NOT block authoritative apply or signal complete while disabled or unavailable (relevant: `SYNC-01`, `SYNC-03`, `SYNC-05`, `SYNC-07`).
- Relay/transport work MUST NOT strand the body frontier or bypass header/body admission (relevant: `SYNC-02`, `SYNC-04`, `SYNC-06`).
- A recovery, hedge, demotion, or scheduling change MUST keep scoped recovery. Its evidence asserts the recovered work and the unrelated work that the recovery keeps (relevant: `SYNC-04`, `SYNC-06`).
- Download/validation/storage performance changes MUST preserve the consensus outcome plus failure, reorg, and restart recovery.
- A benchmark delta is not proof of correctness (relevant: the affected `SYNC-*` clauses and their owner contracts).

## Formal models

- The `PeerLeases` and `ChainAdmission` models declare `ConditionalProgress` (`docs/models/`), and their configurations carry explicit fairness constants.
- Per the verification contract, a declared model property with an exhausted or non-completed temporal run is **not** a convergence discharge.
- `docs/contracts/formal-verification.md` owns the run status; treat declared properties as design evidence only.
