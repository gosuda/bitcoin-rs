# Build and test

Run the smallest gate that covers your change, then run the full gate before you open a pull request. The gate command is [`scripts/ci-pr.sh`](https://github.com/gosuda/bitcoin-rs/blob/main/scripts/ci-pr.sh), which CI uses for the Rust profiles.

## Toolchain and build

The workspace uses edition 2024. [`rust-toolchain.toml`](https://github.com/gosuda/bitcoin-rs/blob/main/rust-toolchain.toml) pins the stable channel with `rustfmt` and `clippy`, and a minimal profile. Cargo uses that toolchain.

The Rust gates require a [host that supports Forge](../run/install.md#what-the-build-needs). On those hosts, run `./forge setup` once from the repository root. The [Forge launcher](https://github.com/gosuda/bitcoin-rs/blob/main/CONTRIBUTING.md#forge) selects Rust 1.100.1 for its code generator. On other hosts, skip setup and replace `./forge` with `cargo` for individual builds and tests.

The default build is kernel-free. `./forge build -p bitcoin-rs` uses the native Rust interpreter and links no C++ engine. The `kernel` feature compiles Bitcoin Core's engine in, and it needs `cmake` and `libboost-dev`. The feature is a capability, not a selection: `validation.engine` still chooses the engine at runtime, and `native` stays the default in every build.

## The gates

`./scripts/ci-pr.sh` takes one subcommand:

| Subcommand | What it runs |
| :--- | :--- |
| `fmt` | `cargo fmt --all -- --check` |
| `clippy [lane]` | Kernel-free clippy profiles (`all`, `services`, `node-runtime`) with a production `./forge check` of the `bitcoin-rs` binary in `services` |
| `test-crates [lane]` | Library test lanes (`all`, `silent-payments`, `storage-engine`, `index`, `consensus-chain`, `node`, `wire`); local groups `storage` and `node-wire` run the storage and index pair or the node and wire pair |
| `test-binary` | Node binary test lane |
| `test-workspace` | Workspace test lane |
| `test` | `test-crates`, then `test-binary`, then `test-workspace` |
| `deny` | `cargo deny` over the full dependency graph, including the kernel feature |
| `contracts` | `cargo run --locked -p contract-index -- --check` |
| `book` | mdBook build of the handbook plus the link check |
| `proofs` | Kani, the Lean pipeline, and the TLA+ model checker |
| `deep` | Clippy and all three test lanes, collecting every failure |
| `all` | `fmt`, `deep`, `deny`, and `contracts` |

`all` deliberately omits `proofs`. CI runners carry no Kani, Lean, or Aeneas toolchain. Run `proofs` yourself when you change a module with a `proofs.rs` file, a `*_model.rs` model, or a Lean file.

The Clippy checks split into lanes: `services` and `node-runtime`. Run both by default or select one by name. The `services` lane runs clippy over the workspace except `bitcoin-rs`, `bitcoin-rs-node`, `bitcoin-rs-consensus`, `bitcoin-rs-chain`, `bitcoin-rs-e2e`, and `bitcoin-rs-p2p`, with the `silent-payments` and `zmq` features of `bitcoin-rs-wire` enabled, then checks `bitcoin-rs-chain` natively, checks `bitcoin-rs-node` with `zmq`, `silent-payments`, and `p2mr-pqsig`, and adds a production check of the `bitcoin-rs` binary. The `node-runtime` lane checks `bitcoin-rs`, `bitcoin-rs-e2e`, and `bitcoin-rs-p2p` directly, runs the `bitcoin-rs` process suite with default features, and checks `bitcoin-rs-consensus` with native and `p2mr-pqsig` features. Keeping the syn host-feature graphs in separate jobs avoids building RocksDB twice in one job. A clippy run over only the workspace misses those per-crate feature sets.

CI passes the individual `test-crates` selectors `storage-engine`, `index`, `node`, and `wire` alongside `silent-payments` and `consensus-chain`; locally, `storage` still combines the `storage-engine` and `index` profiles, and `node-wire` still combines the `node` and `wire` profiles. The test lanes use `./forge nextest` when it is installed and fall back to `./forge test --no-fail-fast` without it. The two runners are not identical in coverage: `./forge nextest` does not run doctests, while `./forge test` in `test-workspace` runs library doctests such as the `compile_fail` examples in `crates/storage/src/commit.rs`.

`cargo deny` failures are bug reports, not lint noise. The deny lane resolves the storage backends and the kernel graph without building the kernel.

## The smallest meaningful run

For a change in one crate, start with the narrow test target:

```
./forge test --locked -p bitcoin-rs-consensus --lib
```

Replace the package and target with the owner you changed. A single test name narrows it further:

```
./forge test --locked -p bitcoin-rs-consensus --lib superfluous_segwit_marker_is_rejected
```

The exact filter is useful when a contract test names the behavior.

For a formatting-only change, run `./scripts/ci-pr.sh fmt`. For a contract or evidence-index change, run `./scripts/ci-pr.sh contracts`. For a proof-owning change, run `./scripts/ci-pr.sh proofs`.

## What CI runs

[CI](https://github.com/gosuda/bitcoin-rs/blob/main/.github/workflows/ci.yml) runs on GitHub Actions with Depot runners. It checks pull requests from this repository and forks, merge groups, pushes to `main`, and manual runs. A base change starts validation. A title or description change alone does not.

The `lint` job checks formatting, dependency policy, the contract index, and script tests. The matrix runs the Clippy and test selectors above. Pull requests also check affected fuzz targets, template providers, deployment files, and the exposure explorer. Merge groups check the fuzz lockfile without building the fuzz targets. `ci-gate` rejects a failure or an unexpected skip.

[Deep checks](https://github.com/gosuda/bitcoin-rs/blob/main/CONTRIBUTING.md#post-merge-ci-lanes) add book, binary, workspace, and kernel checks on merge groups. Pushes to `main` and manual Deep runs also test the full node with the C++ kernel, run ignored consensus vectors, and compare the node with Core. [Scheduled checks](https://github.com/gosuda/bitcoin-rs/blob/main/CONTRIBUTING.md#feature-combinations) cover compatibility. The model checker runs only on request. See [the verification rules](https://github.com/gosuda/bitcoin-rs/blob/main/CONTRIBUTING.md#pull-request-verification).

> **Warning** A local `./forge test` is not lane parity. The required GitHub Actions checks must pass on the branch revision. A local approximation with different features or a different runner never counts.

## Read a gate result

The fmt gate prints nothing when it passes. The contracts gate prints the build line and the checker invocation:

```
$ ./scripts/ci-pr.sh contracts
    Finished `dev` profile [optimized + debuginfo] target(s) in 0.13s
     Running `target/debug/contract-index --check`
```

A nonzero exit names the failing profile. `deep` keeps going after a failure and reports every failing profile at the end. `all` runs only `fmt`, `deep`, `deny`, and `contracts` and reports the total at the end.

A skipped test is not a pass. A lane that cannot run for a host reason is reported as `BLOCKED` by its owner, and `BLOCKED` is never green.

Owner: [`scripts/ci-pr.sh`](https://github.com/gosuda/bitcoin-rs/blob/main/scripts/ci-pr.sh). Next: [Contracts and evidence](contracts.md) explains the clause tags, and [Report a security problem](security.md) covers the reporting route that exists.
