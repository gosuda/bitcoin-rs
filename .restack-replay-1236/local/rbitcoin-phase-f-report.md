# Phase F step 16 — Core rolling minimum fee (independent portion)

Lane: `PhaseFMempool` · worktree `/home/alpha/blockchain/btcrs/.worktrees/rbitcoin-phase-f` · base `a11021788affe9dc35c08e40b6a8f292cfa67dac`. All edits carry absolute worktree paths. Edit-only per lane contract: **no builds, tests, lints, formatters, or commits were run**; parent owns every gate.

## What landed (independent portion)

Step 16 items complete here:

1. **Module** `crates/mempool/src/rolling_min_fee.rs` (new, 306 lines): `pub(crate) struct RollingMinFee` with Core's exact fields and methods:
   - `current(now, usage, limit, incremental) -> u64` — line-for-line Core `CTxMemPool::GetMinFee` (`bitcoin-core/src/txmempool.cpp:877-914`, re-read before porting):
     early return of `llround(rate)` when `!block_since_bump || rate == 0.0` (no incremental floor on that path); decay only when `now > last_update.saturating_add(10)`; halflife `12*60*60` s divided by **4** when `usage < limit / 4` else by **2** when `usage < limit / 2` (strict `<`, boundaries pick the slower divisor); `rate /= 2f64.powf(elapsed / halflife)`; `last_update = now`; reset to `0` (returning `0`) when `rate < incremental as f64 / 2.0` (strict `<`, exactly half survives); final `max(rate.round(), incremental)`.
   - `track_package_removed(removed)` — Core `trackPackageRemoved` (`txmempool.cpp:917-924`): strict `>` raises the rate and clears `block_since_bump`; equal/lower bumps change nothing and leave decay armed.
   - `note_block(now)` — Core `removeForBlock` rolling-fee postamble (`txmempool.cpp:423-424`): `last_update = now; block_since_bump = true`.
   - `rounded_rate()` = `llround` (f64::round, half away from zero), with documented `as` conversions under workspace `as_conversions` allow, mirroring Core's double storage.
2. **Constant** `crates/mempool/src/policy.rs:58-60`: `pub(crate) const ROLLING_FEE_HALFLIFE_SECS: u64 = 12 * 60 * 60;` (plan item 1; Core `txmempool.h:213`). Also widened `DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_KVB` to `pub(crate)` (needed by the pool accessor).
3. **Pool state + API** `crates/mempool/src/pool.rs`:
   - `Mempool.rolling_min_fee: parking_lot::Mutex<RollingMinFee>` as the struct's last field (`pool.rs:157-164`); initialized in `new()` (`:599-601`); `parking_lot` already a dependency.
   - `pub fn min_fee_sat_per_kvb(&self, now: u64) -> u64` (`pool.rs:675-690`): locks the rolling state **after** the pool data (no pool lock is held here; the caller holds whatever it holds), never across another pool call, and returns `max(rolling.current(now, total_vsize, limits.max_total_bytes, DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_KVB), limits.min_relay_fee_sat_per_kvb)` — plan item 3, with btcrs capacity = total virtual size.
4. **CONCEPTS.md** `## Mempool` → `### Rolling minimum fee` (`CONCEPTS.md:353-354`), verbatim plan item 7 sentence: "Core differs: Core measures capacity as allocator usage with a 100 sat/kvB incremental fee; btcrs measures total virtual size with 1000 sat/kvB, so its floor rises in larger steps."

## Tests (adversarial, formula-verified)

12 state-machine tests in `rolling_min_fee.rs`, each expectation cross-checked against an independent Python model of the Core formula (all matched):

- fresh state reads 0 at any clock/usage (incl. `u64::MAX`); `note_block` alone never raises it;
- bumped floor holds at any elapsed time while `block_since_bump == false` (100 days, `u64::MAX - 1`);
- strict 10-second boundary: at exactly `last_update + 10` no decay; at `+11` one 11-second decay (5_000 → 4_999), and the decay itself restamps `last_update` (same-second re-read idempotent);
- usage-boundary halflife selection: `usage == limit/2` → full halflife (2_500), `== limit/4` → 6 h (1_250), `limit/2 - 1` → 6 h (1_250), `limit/4 - 1` → 3 h (1_250 at 6 h);
- reset threshold: 900 → 0 (return 0, not min-relay — pool caller floors), 1_500 → incremental floor 1_000 (750 survives strict `<`), 8_000 over four halvings → exactly `incremental/2` survives at floor 1_000; post-reset short-circuit holds across `u64::MAX` clocks and stamps;
- rounding half-away-from-zero: 3_001 → 1_501;
- ignored bumps (lower/equal) leave decay armed (2_500 after 12 h), strictly higher bump re-holds (6_000);
- Core's early return has **no** incremental floor: held 600 reads 600;
- reads never raise the floor: chained reads with rising usage still decay (2_000 → 1_682 → 1_414), proving read-side state transition.

Pool-level API test in `pool.rs` (`min_fee_floors_at_min_relay_while_the_rolling_rate_is_zero`): fresh pool → 1_000 at clocks 0 and `u64::MAX`.

Not yet testable (see dependency): the eviction-bump pool test and `Full`-refusal pool test from plan item 4's test list, plus retargeting of the pressure-floor rejects — these need the commit-path wiring below.

## Exact caller manifest for step 16 completion (after PhaseC index)

Every production caller of the retired heuristic `eviction::mempool_min_fee_sat_per_kvb` (all verified this run; line numbers at base):

| # | File:line | Call | Step-16 target |
|---|---|---|---|
| 1 | `crates/mempool/src/gateway.rs:871` | admission preview floor for `sendrawtransaction`-style paths | → `pool.min_fee_sat_per_kvb(unix_time_secs())` |
| 2 | `crates/mempool/src/pool/package.rs:39` (`prepare_package`) | package-submit floor | gains `now: u64`; `submit_local_package` passes `unix_time_secs()` |
| 3 | `crates/rpc/src/handlers/mempool.rs:32` (`getmempoolinfo`) | projected floor | → `pool.min_fee_sat_per_kvb(unix_time_secs())` |
| 4 | `crates/p2p/src/tx_policy/relay.rs:336` | relay floor under a pool read guard | → `pool.min_fee_sat_per_kvb(unix_time_secs())` |
| 5 | `crates/rpc/src/registry.rs:173` | text | step 16 item 6 |
| 6 | `crates/rpc/core-compat.toml:152` | text | step 16 item 6 |
| 7 | `crates/mempool/src/eviction.rs:115-131` | the heuristic itself (`lowest_fee_rate` + half-full projection) | **delete**; old callsites die with it |
| 8 | `crates/mempool/src/eviction.rs` tests (`:143-260`) + `crates/mempool/tests/policy_contract.rs:20,701` + `crates/rpc/tests/policy_contract.rs:18,400,1410` | callers/asserts | delete `mempool_min_fee_rises_above_cheapest_when_at_least_half_full`; rewrite `eviction_raises_lowest_fee_rate_and_mempool_min_fee`; retarget pressure-floor rejects to a prior eviction |
| 9 | `crates/mempool/src/standardness.rs:295` | parameter `mempool_min_fee_sat_per_kvb: Option<u64>` (name only; value comes from gateway) | unchanged signature, new value |

Cross-crate `remove_for_block` callers that must pass `now: u64` and stamp `note_block` (gateway wrapper `gateway.rs:1087` gains the parameter and calls `note_block(now)` after `commit_infallible` success, matching Core order — update-then-commit is Core's, but the gateway commits before publishing):

| # | File:line | Call |
|---|---|---|
| 10 | `crates/node/src/chain_effects.rs:231` | `gateway.remove_for_block(AdmissionOrigin::Rpc, ...)` — passes `unix_time_secs()` |
| 11 | `crates/node/src/reorg.rs` | `remove_for_reorg` is a different method; **no** stamp (Core stamps only in `removeForBlock`) |
| 12 | `crates/node/src/mining.rs` (ZMQ publisher path, if it routes through the gateway) | pass `unix_time_secs()` |
| 13 | `crates/rpc/src/handlers/submitpackage.rs` (if it routes a block-connection path) | pass `unix_time_secs()` |
| 14 | Test callers: `crates/mempool/src/gateway.rs` tests, `crates/mempool/src/admission.rs` tests, `crates/node/src/esplora.rs:2171`, `crates/node/src/progress.rs:280`, `crates/node/src/fee_estimator.rs` tests, `crates/p2p/tests/...`, `crates/rpc/tests/...` | explicit test times |

Rows 10-14 need a final `rg -n 'remove_for_block' crates` sweep at integration time; rows 1-9 are exact today.

## Bump integration (mapped, NOT implemented)

The rolling-floor **bump** wiring spans exactly four sites; none is implemented here (they need PhaseC's `ChunkView` and the plan's `now`-parameter migration, and the lane contract forbids a `fee_chunks`-based temporary bump):

1. **`EvictionInputs::verify`** (`crates/mempool/src/eviction.rs:14-64`): after the chunk selection loop, compute `R = floor(modified_fee * 1000 / ceil(policy_weight / 4)) + incremental` per evicted chunk (Core `ToFeePerVSize`/`policy.h:197`; `MempoolChunk` exposes `modified_fee: i128`, `policy_weight: u32` — the formula is `R = chunk.modified_fee.saturating_mul(1000) / u64::from(chunk.policy_weight.div_ceil(4))` floored, then `+ DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_KVB`), track the max, and set `rolling_fee_bump: Option<u64>` on `PreparedPoolChange` (new field, `rbf.rs:53`). `commit_pool_change` (`rbf.rs:441`) calls `track_package_removed(bump)` once when `Some`. Zero-fee chunk → `R = 0 + incremental` (verified against Core: a zero-fee chunk bumps to exactly the incremental fee).
2. **Replacement trim** (`rbf.rs:244-268`): inside the `needs_trim` loop, accumulate the max `R` over the trim chunks; `Full` refusal at `rbf.rs:251-254` and `:259-261` carries the **candidate chunk's** `R` in the error (plan: "The `Full` refusal carries the candidate chunk's R"), and the gateway calls `track_package_removed` on that refusal path (pool entries untouched). Success path stores the max into `PreparedPoolChange.rolling_fee_bump` like eviction.
3. **`remove_for_block`**: gains `now: u64`; after `finish_mutation` success the gateway wrapper (`gateway.rs:1087`) calls `rolling_min_fee.lock().note_block(now)`; production passes `unix_time_secs()`.
4. **`submit_package.rs:58`** and admission-success paths: no rolling interaction (expiry order is step 17; the estimator is untouched).

`MempoolChunk.policy_weight` is the correct denominator per `accounting.rs:19-24` (`charged_weight = max(wire_weight, sigop_cost*20)` when it matches vsize*4, else `vsize*4`), matching Core's `ToFeePerVSize` rounding.

## Required PhaseC interface (to preserve)

PhaseC's `chunks_by_feerate() -> impl DoubleEndedIterator<Item = ChunkView>` must expose, per chunk, in this exact shape so the bump wiring needs no second pass:

```rust
pub struct ChunkView<'a> {
    /// Chunk members in linearization order: (tx, actual fee, wire weight,
    /// serialized size, sigop cost, txid) per plan item 3 of step 19.
    pub members: ...,
    /// Modified fee (fee + fee_delta) in satoshis, i128.
    pub modified_fee: i128,
    /// Exact policy weight (Core `ToFeePerVSize` denominator), in weight
    /// units, 4 per vbyte — the bump formula divides by ceil(this / 4).
    pub charged_weight: u64,
}
```

The bump needs `modified_fee` + `charged_weight` **per chunk** (not per member); members only for eviction topological order which already exists via `EvictionInputs`. `select_packages` consumes from the high end; eviction from the low end; both stay `DoubleEndedIterator` as the plan requires.

**Contract frozen with PhaseCThroughput (both directions, 2026-10-16):** `Mempool::chunks_by_feerate()` (high-to-low) / `chunks_by_feerate_ascending()` (low-to-high) and `chunk_index::chunks_descending()` / `chunks_ascending()` all carry an explicit `DoubleEndedIterator` bound; `ChunkView { members: &[EntryId], txids: &[Txid], modified_fee: i128, charged_weight: u64 }` where `modified_fee` is the chunk sum of `fee + fee_delta` and `charged_weight` the chunk sum of `accounting::charged_weight` (exact 4-per-vbyte). Agreed bump read: `R = floor(chunk.modified_fee * 1000 / chunk.charged_weight.div_ceil(4)) + DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_KVB`; negative-fee chunks floor at `incremental` (Core's `CFeeRate` floors the rate at 0 before the `+ incremental`). Step 16 completion consumes this view only — no second pass, no `fee_chunks` temporary.

## Old behaviors preserved

- `mempool_min_fee_sat_per_kvb` and all four production callsites are untouched and still compile against the old heuristic; the new `Mempool::min_fee_sat_per_kvb` sits beside them (no callsite changed, so behavior is unchanged until integration).
- `remove_for_block` signature unchanged; the stamp site is a documented placeholder comment, not a behavior change.
- `policy.rs` visibility widening is additive (`pub(crate)` on an existing private const).

## Residue removed

None yet — deletion of `eviction.rs`'s heuristic and `mempool_min_fee_rises_above_cheapest_when_at_least_half_full` is step-16-completion work after the index arrives (plan: "Delete the old path in the same step", so the step is not complete and not claimed complete).

## Unresolved / dependency

- **PhaseC `ChunkView` contract** (above) is the gate for bump integration and old-callsite deletion. Without it, step 16's items 4-6 (bump value per evicted chunk, `Full`-refusal bump, text updates, tests retargeting) cannot land without a `fee_chunks`-based temporary bump, which the lane contract forbids.
- Plan item 6 text updates (`docs/policies/mempool-policy.md:46`, `:94-96`, `crates/rpc/src/registry.rs:173`, `crates/rpc/core-compat.toml:152`, `crates/rpc/src/handlers/mempool.rs:28-31`) plus `docs/rpc-reference.md` regen: held for the single integration pass (regen requires `cargo test`, parent-gated).
- Parent gate: step16 is **not** gate-ready as complete; the independent portion is returned for parent inspection. Step 17 remains held per parent instruction.

## Verification for parent (when measurement epoch lifts)

```sh
cd /home/alpha/blockchain/btcrs/.worktrees/rbitcoin-phase-f
cargo test -p bitcoin-rs-mempool --lib rolling_min_fee
cargo test -p bitcoin-rs-mempool --lib pool::tests::min_fee_floors_at_min_relay
cargo fmt --check -- crates/mempool/src/rolling_min_fee.rs crates/mempool/src/pool.rs crates/mempool/src/policy.rs crates/mempool/src/lib.rs
```

No green claim is made: nothing was run (parent measurement epoch active).
