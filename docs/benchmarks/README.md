# IBD Benchmarks and Evidence Rules

See the normative contract in [`../contracts/ibd-performance.md`](../contracts/ibd-performance.md) (`IBD-01`..`IBD-06`) and the harness guide in [`ibd-harness.md`](ibd-harness.md).

## Required identities per sample

Every benchmark sample records six identities enforced by `crates/node/benches/evidence.rs` and `tools/benchmark-campaign/evidence.py`:

1. Artifact binary SHA-256 and source commit.
2. Resolved `NodeConfig` digest, feature set, allocator, and validation mode.
3. Corpus digest, height range, starting-state seed height, and stop hash.
4. Storage backend (`rocksdb`, `surrealkv`, `mdbx`), durability mode, and `dbcache_mb`.
5. Rust toolchain and build profile (`release` for measured runs).
6. Hardware model, core count, OS, and disk-backed filesystem mount (`tools/benchmark-support/disk_backed_tmpdir.rs`).

## Reporting and comparison rules

- Retain raw per-run records beside every summary (`p50`, `p95`, `p99`, `max`).
- Separate time to applied tip from time to fully ready enabled indexes (`CapabilityState::Ready`).
- Never add nested stage histograms (`node.window.*`, `node.apply_block.*`) or parallel worker durations to wall time.
- Compare only matched configurations (`tools/benchmark-campaign/ibd_bench.py` refuses mismatched workload mode sets, build profiles, backends, `dbcache_mb`, index flags, validation modes, or corpus/starting-state pairs unless `--allow-unmatched` is passed for diagnostic output).
