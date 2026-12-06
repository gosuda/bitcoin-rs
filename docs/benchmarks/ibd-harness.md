# IBD Benchmark Harness Guide

This guide documents the restored IBD measurement harnesses on the post-#1938 single-chainstate architecture.
Normative requirements live in [`../contracts/ibd-performance.md`](../contracts/ibd-performance.md).

## 1. In-process Rust harness (`crates/node/benches/sync_pipeline.rs`)

Runs matched in-process replay workload variants (`local-no-index`, `local-indexed`, `scheduler-replay`) plus `--window-attribution` using production `NodeState`, `BlockSync`, `apply_window`, `NodeBudget`, and `DerivedIndexWorker` without adding production runtime dependencies.

> Note: `scheduler-replay` injects decoded `InboundBlock` messages into `BlockSync` channels to exercise scheduler/stager/apply behavior. For full wire P2P loopback against `bitcoin-rs`, use `ibd_bench.py run-binary`.

### Fast deterministic smoke check (CI)

```bash
cargo test --locked -p bitcoin-rs-node --no-default-features --features zmq --bench evidence
cargo bench --locked -p bitcoin-rs-node --no-default-features --features test-seam,zmq --bench sync_pipeline -- --smoke --allow-volatile-tmp
```

### Release measurement across all three IBD variants (spend-heavy corpus)

Set `TMPDIR` to a disk-backed filesystem (the harness refuses `tmpfs`/`ramfs` on measured runs):

```bash
TMPDIR=/var/tmp cargo bench --locked -p bitcoin-rs-node --no-default-features --features zmq --bench sync_pipeline -- \
  --mode all \
  --corpus-profile spend-heavy \
  --seed-blocks 100 \
  --blocks 64 \
  --warmup 1 \
  --runs 5 \
  --backend rocksdb \
  --dbcache 256 \
  --output target/benchmarks/dev-spend-heavy.json
```

### Pinned Core-framed archive + prepared starting state

To measure a modern mainnet interval or Core-framed corpus (`C150`, `Cmodern`, or a sliced interval), prepare or verify the Core-framed archive with `tools/benchmark-campaign/ibd_bench.py prepare-corpus` / `verify-corpus` and pass `--archive`, `--manifest`, and `--seed-blocks` (the prefix applied from genesis outside the timed interval to populate UTXO/chainstate):

```bash
TMPDIR=/var/tmp cargo bench --locked -p bitcoin-rs-node --no-default-features --features zmq --bench sync_pipeline -- \
  --mode all \
  --archive /path/to/corpus.dat \
  --manifest /path/to/corpus.manifest.json \
  --seed-blocks 500 \
  --warmup 1 \
  --runs 3 \
  --dbcache 4096 \
  --output target/benchmarks/archive-run.json
```

### Window pipeline and durable commit attribution

```bash
TMPDIR=/var/tmp cargo bench --locked -p bitcoin-rs-node --no-default-features --features zmq --bench sync_pipeline -- \
  --window-attribution candidate spend_heavy
```

## 2. Campaign runner, binary P2P loopback, and revision comparator (`tools/benchmark-campaign/ibd_bench.py`)

### Run harness with git revision & SHA-256 custody

```bash
TMPDIR=/var/tmp python3 tools/benchmark-campaign/ibd_bench.py run \
  --mode all \
  --corpus-profile spend-heavy \
  --seed-blocks 100 \
  --blocks 64 \
  --warmup 1 \
  --runs 5 \
  --dbcache 256 \
  --output target/benchmarks/baseline.json
```

### Run full `bitcoin-rs` binary (offline replay + real TCP P2P loopback with `/metrics` scrape)

```bash
cargo build --locked --release -p bitcoin-rs
python3 tools/benchmark-campaign/ibd_bench.py run-binary \
  --binary target/release/bitcoin-rs \
  --archive /path/to/corpus.dat \
  --manifest /path/to/corpus.manifest.json \
  --dbcache 4096 \
  --txindex --scriptindex full --blockfilterindex \
  --runs 3 \
  --output target/benchmarks/binary-run.json
```

### Compare two revisions

```bash
python3 tools/benchmark-campaign/ibd_bench.py compare \
  --baseline target/benchmarks/baseline.json \
  --candidate target/benchmarks/candidate.json \
  --json-out target/benchmarks/compare.json \
  --markdown-out target/benchmarks/compare.md
```

### Prepare and verify Core-framed corpora

```bash
python3 tools/benchmark-campaign/ibd_bench.py prepare-corpus \
  --network regtest \
  --input /path/to/raw-blocks.dat \
  --archive-out /path/to/corpus.dat \
  --manifest-out /path/to/corpus.manifest.json

python3 tools/benchmark-campaign/ibd_bench.py verify-corpus \
  --archive /path/to/corpus.dat \
  --manifest /path/to/corpus.manifest.json
```
