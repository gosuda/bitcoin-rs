# IBD Benchmarks and Evidence Rules

See the normative contract in [`../contracts/ibd-performance.md`](../contracts/ibd-performance.md) (`IBD-01`..`IBD-06`) and the harness guide in [`ibd-harness.md`](ibd-harness.md).

## Required identities per sample

`IBD-02` requires the six identities below. The Rust ledger requires its sample-schema fields and checks their values in `Sample::check`. The binary campaign checks matching identities in `compare_reports`. `evidence.py` publishes and summarizes evidence; it does not enforce these identities.

1. Artifact binary SHA-256 and source commit.
2. Resolved `NodeConfig` digest, feature set, allocator, and validation mode.
3. Corpus digest, height range, starting-state seed height, and stop hash.
4. Storage backend (`rocksdb`, `surrealkv`, `mdbx`), durability mode, and `dbcache_mb`.
5. Rust toolchain and build profile (`release` for measured runs).
6. Hardware model, core count, OS, and disk-backed filesystem mount (`tools/benchmark-support/disk_backed_tmpdir.rs`).

The in-process harness records the compiler and source revision at build time. A prebuilt harness keeps that identity when another checkout runs it. The binary campaign reads the corresponding fields through the node's build-identity probe.

## Reporting and comparison rules

- Retain raw per-run records beside every summary (`p50`, `p95`, `p99`, `max`).
- Separate time to applied tip from time to fully ready enabled indexes (`CapabilityState::Ready`).
- Never add nested stage histograms (`node.window.*`, `node.apply_block.*`) or parallel worker durations to wall time.
- Compare only matched configurations (`tools/benchmark-campaign/ibd_bench.py` refuses mismatched workload mode sets, build profiles, backends, `dbcache_mb`, index flags, validation modes, or corpus/starting-state pairs unless `--allow-unmatched` is passed for diagnostic output).
