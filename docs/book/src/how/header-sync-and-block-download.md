# Header sync and block download

The node checks headers before it downloads and applies block bodies in order. `crates/chain/src/chain/header_sync.rs` and `crates/node/src/p2p/sync/headers_presync.rs` check headers. `crates/chain/src/chain/deployment.rs` and `progress.rs` track deployments and progress. `crates/node/src/p2p/sync/frontier.rs` plans work for `crates/node/src/p2p/download_window.rs` and `block_stager.rs`. `crates/node/src/p2p/sync/stale_tips.rs`, `staletip.rs`, and `eviction.rs` handle competing tips and peer eviction. [how/p2p.md](p2p.md) covers the wire protocol; [run/sync-and-recovery.md](../run/sync-and-recovery.md) covers operator-facing behavior. Contract clauses: `P2P-10` in `docs/contracts/p2p-wire.md`, `SYNC-01`, `SYNC-02`, `SYNC-06` in `docs/contracts/synchronization.md`.

## Header admission

`accept_headers` (`crates/chain/src/chain/header_sync.rs`) admits each header in wire order:

```
already known -> reuse node id; Invalid parent chain -> KnownInvalidHeader
validate_pow (header_sync.rs:245)         PoW target, zero and overflow targets
first header must be genesis              MissingParent otherwise
parent lookup, Invalid parent -> InvalidParent
validate_contextual_header (header_sync.rs:131)
insert as NodeStatus::HeaderValid
```

`validate_contextual_header` first compares nbits with `next_work_required` (`NbitsMismatch`). It checks `header.time > median_time_past` (`TimestampTooEarly`), then the BIP94 floor at retarget boundaries on networks that enforce it (`minimum_candidate_time`, `TimewarpAttack`). Live admission limits future timestamps to `MAX_FUTURE_TIME_SECONDS = 7200` (`TimestampTooFarAhead`). Active BIP34, BIP66, and BIP65 rules require versions of at least 2, 3, and 4 respectively.

## The presync anti-DoS gate

A peer with no stake can announce an endless low-difficulty header chain. Before the node admits any of it, `HeadersSyncState` (`crates/node/src/p2p/sync/headers_presync.rs`) runs the same headers twice, the scheme Bitcoin Core uses in `headerssync.cpp` and clause `P2P-10` specifies:

1. **Presync.** Every header gets three cheap checks: continuity (`NonContinuous`), permitted difficulty transition (`permitted_difficulty_transition`, `DifficultyTransition`), and its own proof of work (`InvalidPow`). Nothing is stored. At every `commitment_period` heights, the state records one bit: a salted hash of the header, where the salt-derived offset keeps a malicious peer from predicting commitment positions. `max_commitments` scales with time since the anchor at six commitments per hour, so a peer cannot stretch the pass forever (`MaxCommitments`).
2. **Redownload.** Once accumulated work crosses `minimum_work`, the state rewinds to the fork point and demands the headers again (`begin_redownload`, `headers_presync.rs`). Now each header is re-verified and its commitment bit must match the recorded bit (`CommitmentMismatch`); headers are released from a bounded buffer only after the re-check (`pop_ready_headers`, `headers_presync.rs`).
3. **Final.** The release gate opens and the remaining headers are admitted through `SyncEndpoint::admit_headers` (`crates/node/src/sync.rs`). With no sync epoch held, that call reaches `Chainstate::admit_headers` (`crates/chain/src/lib.rs`), which takes the chain transition lock. While an epoch is held, it goes through `HeldEpoch::admit_headers` (`crates/chain/src/mutation.rs`), which calls `admit_headers_held` under the reservation the epoch already holds, without taking the transition lock again.

`is_peer_fault` in `headers_presync.rs` returns false only for `NonContinuous`: a stale batch boundary can break continuity. Every other failure ends presync and disconnects the peer.

Recorded phase-transition test:

```
$ cargo test --offline --locked -p bitcoin-rs-node \
    sufficient_work_chain_syncs_presync_then_redownload -- --nocapture
test sync::tests::headers_presync::sufficient_work_chain_syncs_presync_then_redownload ... ok
```

`SyncEndpoint::minimum_chain_work` takes its floor from `Network::minimum_chain_work` (`crates/node/src/sync.rs`). Chains below the anti-DoS work threshold are collected, not admitted. The threshold is that floor or, once a tip is applied, the applied tip's work minus 144 blocks of the tip's work, whichever is larger (`BlockSync::anti_dos_work_threshold`, `crates/node/src/p2p/sync/headers.rs`). When the applied tip is missing from the block tree, the threshold is the larger of `minimum_chain_work` and the full applied tip work, with no 144-block subtraction.

The threshold goes up when the block tree keeps many side-branch headers. When 2,000 or more stored headers are off the best header chain (`BlockTree::off_best_node_count`, `MAX_OFF_BEST_HEADERS`), a new side branch must also have more work than the best header tip. A branch with less work is collected, not admitted. A header that a peer delivers inside a block body takes the same work check; below the threshold it is neither admitted nor stored. The node does not delete stored headers, so the raised threshold usually stays on in the running process. The count can still go down, for example when a longer branch of lower-difficulty headers becomes the best chain.

## Difficulty, deployments, and progress

`next_work_required` (`header_sync.rs`) computes retarget bits on interval boundaries and `expected_non_retarget_bits` otherwise; the algorithm is pinned by clause `DAA-01` of `docs/contracts/validation-default.md` ("Bitcoin Core 31.1 difficulty adjustment"). Forks inherit their own retarget path, exercised by `crates/node/src/p2p/sync.rs`.

`softfork_state` in `crates/chain/src/chain/deployment.rs` uses `deployment_active` to evaluate CSV and SegWit on the block tree. It uses the static network schedule when signalling data is unavailable. `signalling_deployments` reports whether `csv` and `segwit` are `Started` or `LockedIn` at a height. `validation_contexts` in `crates/chain/src/connect.rs` selects witness rules and version gates for each block.

`ChainProgressReader` (`crates/chain/src/chain/progress.rs`) supplies block and header heights, bits, median time, `verification_progress`, and `chain_work` to `getblockchaininfo`. `InitialBlockDownload` (`crates/chain/src/chain/ibd.rs`) ends IBD when the applied tip reaches `network.minimum_chain_work` and its timestamp is within `MAX_TIP_AGE_SECONDS = 24h`. The node never re-enters IBD. Relayers delay announcements until then (`with_ibd` in `crates/node/src/lifecycle.rs`).

## The download window and stager

`DownloadWindow` (`crates/node/src/p2p/download_window.rs`) owns in-flight body requests; `BlockStager` (`crates/node/src/p2p/block_stager.rs`) holds received blocks until their predecessors are applied. `SyncBudget` uses the limits in `crates/node/src/p2p/download_window/policy.rs`:

| Constant | Value | Meaning |
|---|---|---|
| `PENDING_BUDGET` | 256 blocks | maximum requests in flight |
| `RECEIVED_BLOCK_BUDGET` | 4,096 blocks | pending requests and staged bodies combined |
| `PENDING_BLOCK_BYTE_ESTIMATE` | 2 MiB | size used to set the 512 MiB wire budget |
| `RECEIVED_BLOCK_TIMEOUT` | 1 minute | a staged block older than this is dropped |
| `MAX_BLOCKS_IN_TRANSIT_PER_PEER` | 16 | minimum stripe size for the default per-peer limit |
| `MIN_PEERS_FOR_FANOUT` | 2 | peers needed before requests fan out |
| `FAST_BLOCKS_IN_TRANSIT_PER_PEER` | 8, fanout at 2 | `--fast-sync` profile |

When one peer owes the next block, others can keep delivering small blocks. With 4,095 bodies staged and the next block pending, the window is full. The pending request keeps its slot. Large bodies can fill the window sooner: the scheduler counts staged wire bytes and estimates the size of pending blocks from recent deliveries. The stager separately limits wire bytes plus decoded memory. The node caps both budgets at its image ingress allowance.

One staged descendant can start stall detection after the scheduler measures the interval between deliveries. Before that measurement, staging must also reach half the in-flight limit (128 blocks) or half the retained-byte limit. A competing branch cannot start the timer. The stall timeout adapts to observed delivery speed. If it expires, the scheduler puts the stalling peer on cooldown and can request its blocks from other peers. The separate owner timeout scales with the number of active downloaders up to the greater of 20 minutes and one target block interval.

The chain writer runs `BlockSync::tick` (`crates/node/src/p2p/sync.rs`) when the one-second timer fires or a peer becomes ready (see [startup.md](startup.md)). Each tick retires timed-out header syncs, drains inbound headers and blocks, builds the frontier, and sends `getdata` per `frontier.plan()`.

## The frontier

`SyncFrontier` (`crates/node/src/p2p/sync/frontier.rs`) matches required work to available peers on each tick. `ChainFrontier` holds the applied and header tips, the height and hash of the `next_required` body, and `closed_for_recovery`. `UsablePeer` records the peer's demonstrated tips and resolved height. `body_capability(claimed, active_height)` uses the higher available height. It ignores a negative claim and returns `None` if neither height is available.

`plan()` returns either scheduled work or a `NoProgressReason`: `AtTip`, `ApplyHalted`, `ChainViewUnavailable`, `FrontierUnresolvable`, `NoUsablePeers`, or `NoCapablePeer`. When the header tip is ahead of the applied tip and `next_required` is unowned, the plan either schedules recovery work or names the reason it cannot. This is `SYNC-02` (transient work is a hint; the frontier owns the next block) and `SYNC-06` (eligible work reaches a driver) in code.

## Stale tips

`StaleTipRetainer` (`crates/node/src/p2p/sync/stale_tips.rs`) keeps up to `MAX_RETAINED_STALE_TIPS = 64` tips ranked by work and sequence. Only forks within `STALETIP_RECENT_WINDOW = 1000` blocks qualify. `prune` removes entries that are no longer stale forks. `mark_known` records which peers serve each tip. `pending_for` selects the requests.

`staletip.rs` defines `STALETIP_COMMAND = "staletip"`. Each message carries up to `MAX_STALETIP_HEADERS = 20` compressed 48-byte headers. The per-peer limit is `MAX_ADVERTISED_STALETIPS = 10` tips. A peer can use `reconstruct` to recover a competing chain after a reorg. Relay is opt-in per peer (`--p2p-stale-tip-relay`, `note_stale_tip_relay` in `peer_table.rs`).

## Eviction

When inbound slots fill, `select_inbound_to_evict` (`crates/p2p/src/eviction.rs`) protects groups of candidates before choosing a victim:

1. 4 by keyed netgroup diversity then 8 by lowest minimum ping time
2. 4 by recent transaction relay time
3. 8 by block-relay behavior, restricted to block-relay-only peers with relevant services
4. 4 by recent block service
5. half the remaining candidates, with a shared quota for I2P, local, and onion peers (`protect_by_ratio`)
6. the newest peer in the largest netgroup evicted (`newest_in_largest_netgroup`)

`try_register_inbound` enforces slot limits in `crates/p2p/src/peer_table.rs`. The `note_*` methods record announcements, minimum ping time (`note_ping_time`), useful deliveries, and compact relay activity.

## Where this is proven

| Invariant | Test | Location |
|---|---|---|
| Presync transitions to redownload on sufficient work | `sufficient_work_chain_syncs_presync_then_redownload` | `crates/node/src/p2p/sync.rs` |
| Low-work chains never reach the block tree | `low_work_headers_do_not_reach_block_tree` | `crates/node/src/p2p/sync.rs` |
| A substituted redownload header disconnects | `a_substituted_redownload_header_disconnects_the_connection` | `crates/node/src/p2p/sync.rs` |
| Continuity break spends the sync state | `a_midbatch_continuity_break_spends_the_sync` | `crates/node/src/p2p/sync.rs` |
| Stale-tip behavior | `tests` modules | `crates/node/src/p2p/sync/stale_tips.rs`, `crates/p2p/src/staletip.rs` |
| Eviction selection | `tests` module | `crates/p2p/src/eviction.rs` |

## Limits

- The exact `minimum_chain_work` byte values per network live in `crates/consensus/src/primitives` network parameters; this page does not restate them.
- The `staletip` relay behavior against real Core peers is UNMEASURED; Core does not implement this message, so it only helps bitcoin-rs peers.
- Per-peer EWMA stall recovery is exercised by `crates/node/src/p2p/sync.rs`, not by a live multi-peer run on this page.
