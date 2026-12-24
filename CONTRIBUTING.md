# Contributing to bitcoin-rs

This guide covers the development workflow, coding standards, and verification commands used across the project.

## Prerequisites

- Use the current stable Rust toolchain (Rust 2024 edition).
- Install C/C++ build tools (C++17 compiler such as `g++`), `clang`,
  `libclang-dev`, and `cmake` for native dependencies (RocksDB and bundled ZeroMQ).
  The default binary excludes `libbitcoinkernel`, but RocksDB and ZeroMQ require
  native build tooling.
- Kernel-enabled checks additionally require Boost headers
  (`libboost-dev` on Debian/Ubuntu). No manifest enables `kernel` by default: the feature is
  an opt-in capability on the consensus, script, chainstate, node, and binary
  crates, and engine
  selection is the runtime `validation.engine` setting. The exact defaults are
  owned by the
  [validation-default contract](docs/contracts/validation-default.md).

The Rust gates need a [host that supports Forge](#forge). On those hosts,
install the tools for the local gates from the repository root.

```sh
rustup toolchain install stable --component rustfmt --component clippy
./forge setup
cargo install --locked cargo-deny
cargo install --locked cargo-nextest --version 0.9.154  # optional; ci-pr.sh can use ./forge test
```

### Forge

Use [`./forge`](forge) from the repository root. The command uses
[0xtlt/forge](https://github.com/0xtlt/forge/releases/tag/v0.2.3) and Cargo.
It never searches `PATH` for a command named `forge`.
On x86-64 or Arm64 Linux with glibc 2.39 or later, or on Apple silicon,
install Bash, rustup, curl, tar and either `sha256sum` or `shasum`.
On macOS, install the Xcode Command Line Tools.

Run `./forge setup` once per checkout and after a version change.
The Forge backend requires Rust 1.100.1. If rustup does not have
that toolchain with Clippy, setup installs both in `.forge/rustup`.
Setup compares the release archive with
the SHA-256 in `./forge` before it extracts the tools into `.forge/`.
It leaves the Rust default and the shell path unchanged.

Use `./forge build --locked --workspace` for a normal build.
For an offline build, first run `./forge fetch --locked` with
network access. Then run `./forge build --frozen --workspace`.
Forge puts intermediate files in `target/forge-build` by default and
keeps the usual binary paths. If you set a custom target or build directory,
use a separate one for each compiler. Direct builds disable the shared
store, native cache and replay. Nextest uses the store in this checkout
because Forge cannot forward `--no-store` to that plugin.

On Apple silicon, Forge can retry individual crates with LLVM for
`test`, `nextest` and the `pq_block_validation` gate under the test profile.
The test suites and that benchmark use NEON instructions that this
Forge release cannot compile. Forge reports each retry. Set
`FORGE_NO_LLVM_FALLBACK=1` to refuse retries there too. All other
commands and hosts refuse retries.

If your host does not support Forge, skip setup. Use Cargo directly for
individual commands such as `cargo build --locked --workspace`.
The Bookworm images use Cargo because their glibc cannot run the Forge CLI.
Rust 1.99.0 checks and dependency range checks keep their pinned compilers.
Formatting, the contract index, dependency policy, fuzzing and formal tools
use Cargo directly. The IBD measurement campaign keeps its Cargo compiler
for comparisons with existing measurements. The repository toolchain for
Cargo remains [stable](rust-toolchain.toml).

Start with the affected package or test while developing, then run the
applicable CI checks before submitting. The workflow files define the complete
job set.

## Pull-request verification

[CI](.github/workflows/ci.yml) runs on GitHub Actions with Depot runners.
It checks pull requests from forks and this repository against any base,
including stacked branches. A base change starts a new check. A title or
description change alone does not cancel or replace it. The timeout depends on the job.
Use the `timeout-minutes` setting for that job in the linked workflow.
The deployment job and the final CI gate have separate limits. Queue time
is excluded.

Run the Rust profiles locally with [`scripts/ci-pr.sh`](scripts/ci-pr.sh):

```sh
./scripts/ci-pr.sh fmt            # format check
./scripts/ci-pr.sh clippy [lane]     # kernel-free Clippy profiles, optional lane: services, node-runtime
./scripts/ci-pr.sh test-crates [lane] # per-crate tests; selectors below
./scripts/ci-pr.sh test-binary    # binary profile
./scripts/ci-pr.sh test-workspace # workspace kernel-free pass
./scripts/ci-pr.sh test           # every test lane in sequence, smallest first
./scripts/ci-pr.sh deny           # full dependency graph, metadata only
./scripts/ci-pr.sh contracts      # contract index drift check
./scripts/ci-pr.sh book           # book build and link check
./scripts/ci-pr.sh deep           # every profile, collecting all failures
./scripts/ci-pr.sh all            # fmt + deep + deny + contracts
```

`test-crates` accepts `silent-payments`, `storage-engine`, `index`,
`consensus-chain`, `node`, and `wire`. CI runs them separately.
Use `storage` to run `storage-engine` and `index` together, or `node-wire`
to run `node` and `wire`. Omit the selector to run all six.
A failing profile stops its PR job. Other matrix jobs keep running.

CI installs mold, Forge and cargo-nextest with
`bash scripts/ci-setup.sh apt forge nextest`. The test lanes use
`./forge nextest run --locked --no-fail-fast` when cargo-nextest is available.
Otherwise, the script runs `./forge test --locked --no-fail-fast`.

`./forge test --workspace` and `./forge clippy --workspace` also enable the
library defaults, which are now kernel-free (the `kernel` feature is an opt-in
capability; the engine a run uses is `validation.engine` at runtime), so plain
workspace commands need no kernel toolchain. The script passes the kernel-free
feature selection. The mandatory default RocksDB storage engine still requires
a C++ toolchain, even for kernel-free commands. The binary and workspace test
lanes expect the
pinned Core fixture:
`bash scripts/provision-ci-reference-fixtures.sh core`.

Formal evidence has its own lane: provision with
`bash scripts/provision-ci-reference-fixtures.sh formal`, then run
`python3 scripts/check_models.py`. A `--check-only` invocation checks custody,
not model properties.

The [pre-commit configuration](.pre-commit-config.yaml) runs the same script,
so local hooks are the kernel-free PR gate, not the C++ full-node lane.

### Merge queue and integration contract

All merges to `dev` must pass through the GitHub merge queue. Direct merges
bypassing the queue are disallowed for standard pull requests.

The merge queue enforces the integration contract on the latest combined ref
(`merge_group`) before updating `dev`:
- **Pull request**: `ci-gate` requires lint, the test and Clippy matrix,
  fuzz, both template-provider checks, deployment checks, and the exposure
  explorer. Steps can exit early for unrelated paths. A failed comparison
  fails the job.
- **Merge group**: `ci-gate` requires lint, the matrix, and the fuzz
  lockfile check. [Deep](.github/workflows/deep.yml) adds the book,
  binary, workspace, and kernel checks. `deep-gate` requires all four.
- **Push to main**: CI runs all jobs. Deep also requires the pinned Rust
  checks and the Core comparison.

GitHub Actions also owns Pages publication, which uses the `github-pages`
environment, and the daily fuzz campaign, which publishes to the separate
corpus repository with `FUZZ_CORPUS_TOKEN`. It also owns the container image
and Helm chart publication in [`image.yml`](.github/workflows/image.yml) and
[`chart.yml`](.github/workflows/chart.yml), which push to GHCR with
`GITHUB_TOKEN`, and the IBD performance check in
[`ibd-performance.yml`](.github/workflows/ibd-performance.yml), whose manual
`measure` stage downloads its baseline artifact by GitHub run ID. All of
them use Depot runners; the IBD check uses `depot-ubuntu-24.04-4` so its
measurements keep one host size. Keep these publication
permissions separate from read-only validation: only the publish job of each
workflow gets write permissions.

The repository rulesets do not currently require these gates by name. The
remaining owner step is requiring `ci-gate` on pull requests and `deep-gate`
with `kernel` on the merge queue; `deep.yml` never runs on pull requests, so
its jobs cannot be required as pull-request checks.

### Deployment files

`deploy/compose` holds the Docker Compose files and `deploy/helm/bitcoin-rs`
holds the Helm chart. [`scripts/deploy-check.sh`](scripts/deploy-check.sh)
tests them:

```sh
./scripts/deploy-check.sh lint            # helm lint, kubeconform, and refused values
./scripts/deploy-check.sh compose IMAGE   # regtest node: health, clean stop, restart, volume
./scripts/deploy-check.sh kind IMAGE      # kind cluster: install, helm test, pod replacement, upgrade
```

The stages need these tools:

- `lint`: `helm` and `kubeconform`.
- `compose`: Docker with Docker Compose v2.24 or later.
- `kind`: Docker, `kind`, `helm`, and `kubectl`.

On Linux, `scripts/ci-setup.sh helm kind kubeconform` installs the pinned
versions of the first three tools. It does not install `kubectl`, because the
CI runner image has it. Each stage uses its own
Compose project, cluster, and kubeconfig, and removes them at the end.

The `deploy` CI job runs all three stages when a pull request changes
`Dockerfile`, `.dockerignore`, `deploy/`, `scripts/deploy-check.sh`, or the
Rust sources and build settings that go into the image (`bin/`, `crates/`,
`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/`). The
image workflow also runs the `compose` stage on each candidate image before it
pushes the image.

A change to the deployment files must also update the book chapters
[Run with Docker Compose](docs/book/src/run/docker-compose.md) and
[Run on Kubernetes with Helm](docs/book/src/run/kubernetes.md), and the
agent skills in [`.agents/skills`](.agents/skills). The skills repeat the
commands of the chapters, so they go stale together.

## Post-merge CI lanes

[Deep](.github/workflows/deep.yml) runs on merge groups, pushes to `main`,
and manual dispatch. Only pushes and manual runs execute the `pinned`
matrix and the full kernel tests. The `script` lane includes witness
activation and the SegWit-v0 kernel oracle. The `core-differential` lane
compares the node with the pinned Core release.

### Full-node feature set

Compiles with the mandatory default RocksDB storage engine and the
`libbitcoinkernel` verification oracle (requires `cmake` and `libboost-dev`):

```sh
./forge test -p bitcoin-rs --no-fail-fast \
  --features "kernel"

./forge clippy -p bitcoin-rs --all-targets \
  --features "kernel" -- -D warnings

./forge clippy -p bitcoin-rs-node --all-targets --features kernel -- -D warnings
./forge clippy -p bitcoin-rs-consensus --all-targets --features kernel -- -D warnings
```

### Consensus test vectors and parity gate

```sh
# Run deterministic consensus vectors
./forge test -p bitcoin-rs-consensus --no-fail-fast -- --include-ignored

# Run differential kernel parity verification (requires kernel feature)
./forge test -p bitcoin-rs-consensus --features kernel \
  --test suite -- kernel_block_parity:: kernel_boundary_parity:: kernel_vector_parity:: --nocapture
```

The tests in all three parity modules are not ignored. Passing `--ignored`
would skip them rather than run the oracle checks.

### Kernel-enabled checks

On merge groups, the `kernel` job in [`deep.yml`](.github/workflows/deep.yml) runs kernel clippy and the kernel oracle parity tests; on `main` pushes and manual runs, the pinned `script` lane in the same workflow also runs the witness-activation kernel regression and the SegWit-v0 kernel oracle.

### Fuzzing

Fuzz targets live under `fuzz/` and run against imported corpora:

```sh
# Install the fuzz toolchain and runner if not present
rustup toolchain install nightly
cargo install cargo-fuzz

# Run a target (options: p2p_message, block_validate, tx_validate, script_eval, utxo_snapshot)
cargo +nightly fuzz run block_validate --target x86_64-unknown-linux-gnu -- -runs=10000
```

[CI](.github/workflows/ci.yml) builds all fuzz targets for changes to the
harness, crate sources, test data, manifests, or shared build inputs.
[Daily fuzz](.github/workflows/daily-fuzz.yml) runs the targets. See
[`fuzz/README.md`](fuzz/README.md) for local fuzzing, the
[campaign automation](fuzz/README.md#campaign-automation),
and the companion [corpus repository](https://github.com/gosuda/bitcoin-rs-fuzz-corpus).

### Dependency-range check

Prove the declared ranges, not only the committed lockfile
(`docs/contracts/dependency-range.md`):
This lane changes `Cargo.lock`. Run it in a disposable checkout, with the
pinned nightly toolchain and kernel build dependencies installed
(`bash scripts/ci-setup.sh nightly` installs the pin that the script resolves):

```sh
# Oldest allowed direct-dependency versions (nightly, mutates Cargo.lock)
scripts/check-dep-range.sh minimal

# Newest versions still inside each declared range (mutates Cargo.lock)
scripts/check-dep-range.sh maximum
```

The original `Cargo.lock` is restored on exit unless `KEEP_LOCK=1`.
Each lane also runs `cargo deny check bans` against the mutated lockfile.
Optional native storage backends are owned by the named feature matrix, not
this script.
CI runs these endpoints in the scheduled/manual
[`scheduled.yml`](.github/workflows/scheduled.yml).

### Bitcoin Core differential

Live observable-behavior check against a pinned Core 31.1 `bitcoind`
([`docs/contracts/core-differential.md`](docs/contracts/core-differential.md),
reproduction details in [`docs/validation-tooling.md`](docs/validation-tooling.md#1-live-bitcoin-core-p2p-and-chain-identity-differential)):

```sh
./forge build --locked -p bitcoin-rs --profile quickstart --features zmq
scripts/run-p2p-core-interop.sh \
  --bitcoind-command "$(scripts/install-bitcoind.sh --print-path)" \
  --bitcoin-rs-command target/quickstart/bitcoin-rs
```

### Feature combinations

The supported combinations are the rows in
`scripts/feature-matrix.tsv`, not a feature powerset:

```sh
scripts/check-feature-matrix.sh        # every row (needs cmake/libboost for kernel)
scripts/check-feature-matrix.sh pure   # kernel-free and C++-engine-free crate rows
```

CI runs the matrix and the MSRV gate in the scheduled/manual
[`scheduled.yml`](.github/workflows/scheduled.yml).

## Architecture and contribution scope

Read [AGENTS.md](AGENTS.md), the relevant issue or PR, and the owning
[contract](docs/contracts/README.md) before changing a subsystem. The
[architecture contract](docs/contracts/architecture.md) owns the five-layer
crate assignments, dependency direction, storage isolation, and their
verification gate. The [validation-default contract](docs/contracts/validation-default.md)
owns script-engine selection and its promotion criteria.

Keep implementation guidance with its owner instead of adding another
architecture or validation specification here.

Follow the [source and test organization policy](docs/policies/source-organization.md)
when adding or reorganizing modules, tests, and fixtures.

## Proposing and implementing BIPs

External BIP authors and implementers are welcome to propose, prototype, and
implement BIP-based capabilities in `bitcoin-rs`. The
[BIP adoption policy](docs/policies/bip-adoption.md) governs evaluation and
lifecycle decisions; contributors can follow this lightweight path:

1. **Propose:** Open an ordinary GitHub issue (or join an existing discussion)
   with the `research` label, a link to the BIP or pinned draft revision, the
   intended node-facing use case, and an initial validation or interoperability
   idea. Non-consensus BIPs are explicitly welcome **before Bitcoin Core merges
   or ships them**; a Core merge is not a prerequisite for proposing or
   exploring an idea here.
2. **Isolate and experiment:** Place unactivated consensus changes,
   experimental historical-validation paths, and unstable relay protocols in a
   dedicated `research/<topic>` branch cut from a recorded `dev` commit rather
   than merging them into `dev`. Keep competing proposals in separate topic
   branches, sync `dev` into `research/<topic>` by controlled merge or rebase,
   and target `experiment/*` PRs at `research/<topic>` (the lint job fails for direct `research/*` or `experiment/*`
   PRs against `dev` or `main`). Read-only analytics and justified
   non-consensus extensions may target `dev` behind small, reversible,
   default-off PRs with zero consensus impact. State which existing crate and
   state owner the implementation extends, and provide the first bounded proof
   (reference vectors, codecs, or a regtest prototype).
3. **Backport, promote, or retire:** Return generally useful fixes or
   performance gains from a research branch through focused production PRs
   targeting `dev` under ordinary production gates. Promotion of a protocol
   capability requires explicit PRs reviewed against the
   [BIP adoption policy](docs/policies/bip-adoption.md#8-branch-release-and-promotion-isolation)
   (`Shipped` external-consumer evidence, sync safety, and measured resource
   costs). Record negative results in the tracking issue and retire obsolete
   research branches (`archive/research/<topic>` tag when worth preserving, then delete branch).

This workflow is intentionally lightweight: there is no separate BIP registry,
governance committee, scorecard, mandatory proposal template, or prototype validation gate.
See [`docs/policies/bip-adoption.md`](docs/policies/bip-adoption.md) for detailed
lifecycle criteria and [docs/bip-support.md](docs/bip-support.md) for the
current coverage map.

## Commit and PR conventions

- Commit style: capitalized imperative subject line under 72 characters (for example, `Own Bitcoin protocol primitives natively`).
- Commit body: explain what changed and why. Include relevant issue numbers in footers (`Closes #N` or `Fixes #N`).
- Atomic changes: keep commits self-contained and bisectable; the workspace should compile and pass tests at each step.
- Tests first: bug fixes should include regression tests proving the defect is resolved.

### Architectural changes

The project boundary is stable external contracts and replaceable internal
architecture. Internal breaking changes are acceptable with a clear rationale.
Breaking a supported external contract is a regression. Reviewers evaluate
these questions for a change that reshapes internals:

1. **External contract preserved?** Consensus, P2P, and every affected
   supported external API keep observable behavior, proven with the
   regression, differential, or black-box evidence the owning contract names.
2. **Better internals?** A concrete improvement, clearer ownership, simpler
   boundaries, reduced duplication, measurable performance, or more reliable
   recovery, with its migration/resync and operational cost assessed.
3. **No compatibility debt without a requirement?** No legacy adapters, dual
   paths, migration layers, or dead internal interfaces kept solely to avoid
   an intentional internal break.
4. **Fail safely?** Durable-format changes keep explicit format gates, crash
   consistency, and fail-closed recovery; external contracts do not regress.

A breaking change is permitted, not a goal. The more aggressively internals
are redesigned, the stronger the external validation evidence must be.


## Documentation references

- [docs/README.md](docs/README.md): documentation index
- [docs/contracts/README.md](docs/contracts/README.md): normative architectural and protocol contracts
- [docs/validation-tooling.md](docs/validation-tooling.md): validation tooling and differential evidence lanes
- [docs/getting-started.md](docs/getting-started.md): node setup and configuration
- [CONSTRAINTS.md](CONSTRAINTS.md): repository-wide project invariants
- [CONCEPTS.md](CONCEPTS.md): domain terminology and concepts

Documentation follows the [ownership policy](docs/policies/documentation.md). Keep requirements with their enforcing owners, and keep current execution evidence with CI or the PR.
