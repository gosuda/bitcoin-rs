# Brainstorm: mining efficiency, BIP interoperability, and the rbitcoin cherry-pick

Origin of the amended plan `local://rbitcoin-cherry-pick-plan.md`. Plan mode
forbids working-tree writes, so this file stands in for
`plans/brainstorm-mining-and-bip-interop.md`; copy it there when write access
returns.

## Captured dump

Type: team chat transcript (Korean, 2026-10-16, "방장아님" and "붉은미래"),
plus the user's follow-up "Make mining extremely performant."

## Extracted elements (users' wording, translated)

Problem in one sentence: btcrs should win share from Bitcoin Core by staying
Core-compatible while being faster for miners and quicker to adopt BIPs, and
rbitcoin's designs help only where they do not cost that extensibility.

- Decisions to make:
  - What to cherry-pick from rbitcoin without hurting extensibility
    ("그대로 적용하면 확장성 쓰레기되네요": applied as-is, extensibility is garbage).
  - Whether to keep the database (keep it; "디비 버리는건 비추요"); a DB-less or
    own-DB mode is "later, low priority".
  - Index storage: fjall vs redb (B-tree) vs separate DB vs tuning for
    txindex/scriptindex backfill.
- Priorities stated: "지금 우선순위는 ibd 가 아니라 채굴 효율이랑 bip 상호운용성
  개선이에요" (priority is mining efficiency and BIP interoperability, not IBD).
- Strategy floated: accept BIPs Core is slow on while keeping sync; contact
  BIP authors to try their BIPs here first; 3 to 5 percent usage share counts as
  success; Rust developers frustrated with Core are the audience; Korea angle.
- Constraints: Core compatibility (all but scriptindex); performance only needs
  to be "bench-level"; stabilize first, benchmark first; no complex designs;
  announcement soon (domain `bitcoin-rs.org` bought).
- Data points: assumeutxo makes chain IBD fast; txindex/scriptindex backfill is
  the slow part; fjall is untuned; LSM write amplification on non-append-only
  scriptindex.
- Ops already done: Greptile auto-approve turned off.

## Prior knowledge (read this session)

Directly relevant:
- `docs/benchmarks/scriptindex-format.md`: backfill throughput and
  amplification cells are `planned_not_executed`; the top row-family table is
  stale versus `crates/index/src/types.rs` (format 5).
- `docs/benchmarks/end-to-end-sync.md`: optional indexes are off in the
  specified lanes; no current backfill wall exists. The claim "backfill is the
  largest IBD cost" is not yet measured.
- `docs/contracts/indexing.md` (IDX-10 fenced durable commits), and
  `docs/policies/db-migration.md` (index key change bumps `[0x00, b'V']`, not
  `CURRENT_SCHEMA`).
- Code: chainstate and indexes are already separate fjall databases
  (`crates/node/src/state/open.rs:52-61`); only `cache_size` and LZ4 are tuned
  (`crates/storage/src/fjall_impl.rs:44-51`).
Tangential: rbitcoin `docs/peer-clients.md` (its own "steal from peers" list).
`docs/solutions/` and `plans/` do not exist in btcrs: no other prior context.

## Themes, tensions, gaps

- Theme: compatibility is the moat; performance must not erode it.
- Tension: rbitcoin's speed comes from a non-Core storage thesis; copying it
  breaks BIP attachability. Resolved: port only compatible fixes and Core
  mechanisms btcrs lacks.
- Tension: "IBD is fine" (UTXO) vs "backfill is slow" (indexes). Gap: no
  measurement of backfill exists; first action is the measurement.
- Gap found by survey: btcrs lacks Core's script-execution cache and
  `NewPoWValidBlock`, the two largest mining-latency mechanisms.

## Load-bearing questions

None asked. Under the spine-driven run each remaining fork was reversible and
local, and the user's messages already fixed direction (mining efficiency and
BIP interoperability first; consensus correctness is never deferred).

## Direction

Core question: how to make btcrs the better miner's node without leaving
Core's compatibility envelope. Main tension: speed versus extensibility.
Suggestion: land the consensus fixes first, then a measured mining campaign
built on Core mechanisms btcrs lacks (script-execution cache, early compact
announce, extra reconstruction pool, template assembly profiling), then the
remaining compatibility fixes; keep index backfill as a measured follow-up
TODO (`local://todo-add.md#idx-backfill-01`). Caveat: every speed claim waits
for its benchmark; the campaign reverts any change below 1.05x.
