# IBD performance and hot-path attribution

This contract owns whole-node Initial Block Download (IBD) performance evidence, matched workload comparability, and overlap-aware hot-path attribution on the single-chainstate architecture.
It succeeds the pre-refactor `hot-path-attribution.md` contract without prescribing a fixed scheduling algorithm or reviving retired storage engines.

Owners:
- Contract clauses: this page (`IBD-01`..`IBD-06`)
- In-process local/scheduler replay harness and evidence schema: `crates/node/benches/sync_pipeline.rs`, `crates/node/benches/evidence.rs`, `tools/benchmark-support/disk_backed_tmpdir.rs`, `tools/benchmark-support/percentiles.rs`
- Campaign runner, Core-framed corpus preparation/verification, real TCP P2P loopback (`p2p-loopback`), offline replay (`offline_import`), and revision comparison: `tools/benchmark-campaign/ibd_bench.py`, `tools/benchmark-campaign/evidence.py`

Existing authoritative owners remain unchanged:
- [synchronization.md](synchronization.md) (`CONV-1`, `SYNC-01`..`SYNC-07`)
- [atomic-ownership.md](atomic-ownership.md) (`BUD-01`..`BUD-07`, `WIN-01`..`WIN-08`, `CMT-01`..`CMT-09`)
- [indexing.md](indexing.md) (`IDX-01`..`IDX-12`)
- [recovery.md](recovery.md) (`RCV-01`..`RCV-15`)
- [reference-set.md](reference-set.md) (`REF-04`, `REF-07`)
- [../observability.md](../observability.md) (`OBS-01`..`OBS-06`)

## Clauses

### `IBD-01`: Matched IBD workload variants and modern-corpus requirement

- IBD investigations and regression comparisons MUST separate three matched workload domains on the same hardware, release profile, corpus, validation mode, cache budget, and storage backend:
  1. **Local replay with indexes disabled**: validation plus durable chainstate storage without derived index maintenance (`local-no-index` in `crates/node/benches/sync_pipeline.rs` and `offline_import` via `tools/benchmark-campaign/ibd_bench.py`).
  2. **Local replay with indexes enabled**: the same local corpus with derived indexes (`txindex`, `scriptindex`, `blockfilterindex`) active (`local-indexed`), measuring both tip application and index readiness.
  3. **Controlled P2P IBD**: end-to-end wire download, decode, window scheduling, validation, and commit against a deterministic serving peer profile over TCP loopback (`p2p-loopback` in `tools/benchmark-campaign/ibd_bench.py`), alongside in-process scheduler/stager replay (`scheduler-replay` in `crates/node/benches/sync_pipeline.rs`).
- Early-chain coinbase-only fixtures alone MUST NOT be used to close a modern block, UTXO, script, or commit-window claim; hot-path measurements MUST include signed spend-heavy blocks or a pinned modern mainnet interval with a prepared starting state.
- Runs MUST build or clone fresh per-run data directories rather than mutating operator chainstate.
- For a genesis-rooted public-network corpus, `run-binary` MUST check the final header chain work before it starts either arm. The check MUST use the minimum chain work from the binary's identity probe. The runner MUST refuse a missing minimum or a corpus below that minimum. The node still checks headers during replay. For a seeded corpus, the node adds the new header work to the chain work of the restored tip.
- `prepare-corpus` MUST refuse an existing archive or manifest path. It MUST NOT replace either output.
- Proof: `crates/node/benches/evidence.rs::ledger_declares_all_three_matched_ibd_workload_domains` and `tools/benchmark-campaign/test_ibd_bench.py` (`scripts/ci-ibd.sh check`).

### `IBD-02`: Six-identity sample custody and comparability

- Every recorded benchmark sample MUST carry six identities:
  1. Binary SHA-256 and source commit.
  2. Resolved `NodeConfig` digest, feature set, allocator, and validation mode (`assume_valid_height`, `validation.mode`, `validation.engine`).
  3. Corpus identity (`CorpusIdentity`), height range, starting-state seed height, and stop hash.
  4. Storage backend, durability mode, and cache budget (`dbcache_mb`).
  5. Toolchain and build profile (`debug` vs `release`).
  6. Hardware, OS, and mount identity.
- Samples missing a corpus or required identity field MUST be refused. The Rust ledger requires the fields declared by `crates/node/benches/evidence.rs::Sample`. `Sample::check` rejects a missing corpus, blank identity strings, and the `unknown` identity value. It also rejects stop hashes that are not 64 lowercase hexadecimal characters.
- The in-process harness MUST identify the source commit, tracked changes, compiler, Cargo profile family, and optimization level at build time. The launch directory and the compiler available at run time MUST NOT supply this identity. Each workload MUST identify the same executable as its campaign. The binary campaign uses a separate build-identity probe.
- Revision-to-revision comparisons MUST refuse duplicate workload modes. They MUST refuse missing or different hardware, OS, mount, resolved configuration, feature set, allocator, storage durability, toolchain, or build profile identities. They MUST refuse different mode sets, backend, cache budget, index configuration, validation mode or engine, and corpus or starting-state identities. For each workload, both reports MUST identify the corpus ID, manifest digest, start and stop heights, and stop hash. An explicit diagnostic-unmatched comparison MAY report identity differences (`tools/benchmark-campaign/ibd_bench.py::compare_reports`).
- Durable commit benchmarks MUST refuse volatile `tmpfs` and `ramfs` temporary mounts by default (`tools/benchmark-support/disk_backed_tmpdir.rs`).
- Proof: `crates/node/benches/evidence.rs::evidence_without_an_identity_is_refused` and `tools/benchmark-campaign/test_ibd_bench.py` (`scripts/ci-ibd.sh check`).

### `IBD-03`: Overlap-aware attribution and single-source-of-truth telemetry

- Benchmark harnesses MUST reuse existing `metrics::` counters, gauges, and histograms (`OBS-01`, `OBS-04`) and existing `tracing::` window and epoch commit events (`transition_held_us`, `commit_us`) rather than adding duplicate production instrumentation.
- Nested and concurrent intervals MUST NOT be summed (`crates/node/benches/evidence.rs`). Parallel worker spans and inclusive stage histograms sit beside wall time, never added to it.
- Benchmark tooling MUST stay outside production runtime ownership. The binary provides the identity probe only with the `ibd-bench` feature (`bin/bitcoin-rs/src/benchmark_identity.rs::print`). After configuration resolution, the probe exits without starting the node or offline import (`bin/bitcoin-rs/src/main.rs::main`). The probe reports the configured network's minimum chain work as a 64-digit hexadecimal string.
- When `run-binary` uses the identity probe, it MUST wait for the probe to finish before it starts the timer for that run.
- Proof: `crates/node/benches/evidence.rs::nested_and_concurrent_intervals_are_not_addends` (`scripts/ci-ibd.sh check`). For probe timing, see `tools/benchmark-campaign/ibd_bench.py::_run_binary_command` and `tools/benchmark-campaign/ibd_bench.py::_run_binary_p2p_arm`. Both wait for the probe before they read the start time.

### `IBD-04`: Forbidden product-weakening probes

- No candidate measurement or optimization may weaken consensus validation (`assume_valid_height = 0` for full-validation arms), Merkle or witness checks, undo or block-body persistence, durable window commits, `NodeBudget` bounds (`BUD-01`..`BUD-07`), crash/restart recovery (`RCV-*`), or enabled index readiness (`IDX-*`).
- A source-level neutralization probe is diagnostic only and MUST NOT supply a promotion or baseline result.
- Proof: `crates/node/benches/evidence.rs::full_validation_samples_reject_nonzero_assume_valid` (`scripts/ci-ibd.sh check`).

### `IBD-05`: Tip, index readiness, and resource attribution

- Every indexed IBD measurement MUST report **time to applied tip** separately from **time to fully ready enabled indexes** (`CapabilityState::Ready` across every enabled projection).
- Index readiness is an elapsed-from-start milestone. Samples with an index readiness milestone MUST NOT be summed.
- Block, transaction, and byte throughput MUST use the same measured range. This range excludes genesis.
- Reports MUST capture useful committed throughput (blocks/s, transactions/s, block bytes/s), network bytes per unique accepted block, duplicate block deliveries and retries, peer disconnects, stage high-water occupancy, actual commit group block count, storage flushes and write bytes, process CPU time, peak RSS, and disk I/O where readable.
- Proof: `crates/node/benches/evidence.rs::indexed_samples_require_both_tip_and_index_readiness` (`scripts/ci-ibd.sh check`).

### `IBD-06`: Statistical repeatability and regression accountability

- Reports MUST retain raw per-run samples beside their summaries. Each summary MUST give the sample count `n`, nearest-rank quantiles `p50`, `p95`, and `p99`, and the maximum `max`. If `n >= 100`, the summary MUST set `p99_supported` to true. If `n < 100`, the summary MUST set `p99_supported` to false and retain the observed `p99` value. For `n > 0`, sort the samples in ascending order. The quantile for fraction `p` is the value at one-based rank `ceil(p * n)`, where `0 < p <= 1`. Use `tools/benchmark-support/percentiles.rs` or `tools/benchmark-campaign/evidence.py`.
- Repeated runs MUST stay attached to their cells; samples MUST NOT be collapsed or silently dropped (`crates/node/benches/evidence.rs`).
- Establish measured baselines and host noise ranges before choosing numerical regression thresholds. Do not fabricate throughput targets or absolute wall-clock guarantees.
- Material hot-path regressions or deliberate resource/performance trade-offs require matched baseline-vs-candidate measurements and an explicit explanation in review evidence.
- Proof: `crates/node/benches/evidence.rs::quantiles_are_exact_order_statistics_with_a_support_floor` and `crates/node/benches/evidence.rs::repeated_samples_and_empty_cells_survive_a_round_trip` (`scripts/ci-ibd.sh check`).

## Evidence and checks

- `scripts/ci-ibd.sh check` runs the evidence tests, the campaign tests, and Clippy for the opt-in benchmark targets. The workflow also supports manual dispatch.
- The workflow runs `check` when a pull request changes any of these paths:
  - `.github/workflows/ibd-performance.yml`
  - `bin/bitcoin-rs/**` or `crates/**`
  - `Cargo.toml`, `Cargo.lock`, or `rust-toolchain.toml`
  - `scripts/ci-setup.sh` or `scripts/ci-ibd.sh`
  - `docs/benchmarks/**` or `docs/contracts/ibd-performance.md`
  - `tools/benchmark-campaign/**` or `tools/benchmark-support/**`
- `scripts/ci-ibd.sh smoke` runs deterministic local, scheduler, and window attribution workloads. This stage is available on manual dispatch.
- `scripts/ci-ibd.sh measure` records release-profile evidence on disk-backed storage. This stage is available on manual dispatch. Review of a material IBD performance claim MUST use matched evidence.
- The product CI gate runs the contract index check. The IBD performance workflow owns benchmark execution and evidence artifacts independently of that gate.
- The scheduled minimal dependency range check compiles the benchmark targets through `--all-features`. It does not run the targets.
