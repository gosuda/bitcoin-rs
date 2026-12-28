# IBD Benchmark Harness Guide

This guide documents the restored IBD measurement harnesses on the post-#1938 single-chainstate architecture.
Normative requirements live in [`../contracts/ibd-performance.md`](../contracts/ibd-performance.md).

## 1. In-process Rust harness (`crates/node/benches/sync_pipeline.rs`)

Runs matched in-process replay workload variants (`local-no-index`, `local-indexed`, `scheduler-replay`) plus `--window-attribution` using production `NodeState`, `BlockSync`, `apply_window`, `NodeBudget`, and `DerivedIndexWorker` without adding production runtime dependencies.

> Note: `scheduler-replay` injects decoded `InboundBlock` messages into `BlockSync` channels to exercise scheduler/stager/apply behavior. For full wire P2P loopback against `bitcoin-rs`, use `ibd_bench.py run-binary`.

Archive replay answers requests for the headers in the archive. Synthetic replay can add a regtest header suffix. Set `--arm control` or `--arm candidate` with `--mode window-attribution` to label all scenarios in that run.

### Local and GitHub workflow stages

```bash
scripts/ci-ibd.sh check
scripts/ci-ibd.sh smoke
TMPDIR=/var/tmp scripts/ci-ibd.sh measure
```

The `IBD performance` workflow runs `check` on pull requests that touch the workflow itself, node binary, crates, workspace manifest or lockfile, Rust toolchain pin, `scripts/ci-setup.sh`, `scripts/ci-ibd.sh`, benchmark tools, benchmark documentation, or the IBD performance contract. The path list is in `.github/workflows/ibd-performance.yml`. All three stages are available on manual dispatch. `smoke` and `measure` write artifacts to `target/benchmarks/ibd` by default. For each local `smoke` or `measure` run, set `IBD_OUTPUT_DIR` to a fresh directory if any output path for that run already exists, even as a symlink. `smoke` checks `smoke.json` and `smoke-window.json`; `measure` checks `measure.json` and, with a baseline, `compare.json` and `compare.md`. To compare a measurement with a matched baseline, pass its JSON path as the second argument to `measure` locally or supply its workflow run ID on manual dispatch. The first attempt uses the artifact name `ibd-smoke` or `ibd-measure`. Reruns append the attempt number, for example `ibd-measure-2`. Set `baseline_attempt` to that number to compare against a rerun. It defaults to 1.

The Rust targets require the `ibd-bench` feature. The Python `run` command enables it when it builds the harness.

### Release measurement across all three IBD variants (spend-heavy corpus)

Set `TMPDIR` to a disk-backed filesystem (the harness refuses `tmpfs`/`ramfs` on measured runs):

```bash
TMPDIR=/var/tmp cargo bench --locked -p bitcoin-rs-node --no-default-features --features ibd-bench,zmq --bench sync_pipeline -- \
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

The in-process `sync_pipeline` harness requires a Core-framed archive that starts at genesis (height 0), such as `C150` or `Cmodern`. Prepare or verify the archive with the `prepare-corpus` or `verify-corpus` command of `tools/benchmark-campaign/ibd_bench.py`. Pass the archive and manifest to the harness. Use `--seed-blocks` to set how many blocks after genesis the harness applies before timing starts.

For a sliced archive that starts above height 0, use the `run-binary` instructions below.

```bash
TMPDIR=/var/tmp cargo bench --locked -p bitcoin-rs-node --no-default-features --features ibd-bench,zmq --bench sync_pipeline -- \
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
TMPDIR=/var/tmp cargo bench --locked -p bitcoin-rs-node --no-default-features --features ibd-bench,zmq --bench sync_pipeline -- \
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

Use `--harness-bin` to measure a prebuilt `sync_pipeline` executable. Build it in a Git checkout. The source revision, branch, tracked changes, compiler, profile family and optimization level describe the build, not the directory that starts the run. The runner checks the executable's SHA-256 against every workload. If the harness does not report its build identity, rebuild it before using `run`.

### Run full `bitcoin-rs` binary (offline replay + real TCP P2P loopback with `/metrics` scrape)

```bash
cargo build --locked --release -p bitcoin-rs --features ibd-bench
TMPDIR=/var/tmp python3 tools/benchmark-campaign/ibd_bench.py run-binary \
  --binary target/release/bitcoin-rs \
  --archive /path/to/corpus.dat \
  --manifest /path/to/corpus.manifest.json \
  --dbcache 4096 \
  --txindex --scriptindex full --blockfilterindex \
  --runs 3 \
  --output target/benchmarks/binary-run.json
```

For a sliced archive that starts at height `N > 0`, pass `--seed-datadir` with a directory certified by offline import at height `N - 1`. The certified tip must be the parent of the first archive block. Keep the seed free of auxiliary indexes for offline replay. For an archive that starts at genesis, omit `--seed-datadir`. Each arm must reach the stop height and hash in the manifest.

Both binary arms use the same temporary mount. The runner refuses tmpfs, ramfs, and mounts it cannot identify. Use `--allow-volatile-tmp` for diagnostic runs. The loopback arm uses v1 transport because the corpus peer implements v1 framing.

A replay must measure at least one block after genesis. For the in-process harness, the measured range starts after the seed height. For `run-binary`, the first archive entry counts unless it is genesis. A one-block archive above genesis is valid with its predecessor as the seed. The loopback peer must serve every measured block. A repeated delivery cannot replace a missing block.

Before each timed run, the runner asks the benchmark-enabled executable for its build, hardware, and resolved configuration identities using the same arguments as that run. The configuration digest excludes the temporary data path and the loopback port numbers chosen for the harness. The SHA-256 of the probed executable must match the measured binary. The report records the source commit and whether the binary's build checkout had tracked changes. It does not read the commit of the runner's checkout. The runner excludes genesis from the block, transaction, and byte counts.

Use a new report filename. The runner creates missing output directories and checks the destination before timing either arm.

### Child-process timeouts

`run` stops the harness command, including the cargo build, after `--timeout-s` seconds. The default is 3600 seconds. `run-binary` stops each offline import after `--offline-timeout-s` seconds and bounds each loopback readiness wait after `--timeout-s` seconds. The defaults are 3600 seconds and 300 seconds. On expiry of a `run` or offline-import deadline, the runner stops the whole child process group and exits with status 2. On expiry of a loopback readiness wait, the runner terminates only the `bitcoin-rs` process and exits with status 1. The runner publishes no report for an expired run.

### Compare two revisions

```bash
python3 tools/benchmark-campaign/ibd_bench.py compare \
  --baseline target/benchmarks/baseline.json \
  --candidate target/benchmarks/candidate.json \
  --json-out target/benchmarks/compare.json \
  --markdown-out target/benchmarks/compare.md
```

Matched comparison requires complete and equal build, hardware, mount, and resolved configuration identities. Each report must identify its own build. The two revisions and executable digests can differ. To inspect older harness reports that lack build metadata, use `--allow-unmatched` for a diagnostic comparison only. To measure an older executable that cannot report these identities, pass `--diagnostic-no-identity` to `run-binary` and `--allow-unmatched` to `compare`.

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
