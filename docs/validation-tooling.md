# Validation tooling and evidence index
Operator entry point to the validation, verification, and differential evidence lanes. Each lane is owned by its scripts, crates, suites, and contracts; this index adds no runner, framework, or test-only state.
## Evidence tier distinction
Per [ecosystem-compatibility](contracts/ecosystem-compatibility.md) (`ECO-02`, `ECO-08`, `ECO-09`): **externally verified** means an unmodified external program exercises `bitcoin-rs` via public P2P/RPC/REST/ZMQ/CLI. **implemented / tested** means in-tree reference vectors, differentials, oracles, fuzz, and fault-injection suites.
## Evidence lanes summary
| Lane | Evidence status |
| --- | --- |
| [Live Core P2P](#1-live-bitcoin-core-p2p-and-chain-identity-differential) | Externally verified |
| [Live Core acceptance](#2-live-core-block-and-transaction-acceptance-differential) | Curated cases tested |
| [Core vectors](#3-bitcoin-core-script-and-transaction-vectors) | Script evaluation / tx parsing |
| [Sighash differential](#4-native-sighash-checks-against-independent-implementation) | Implemented / tested |
| [Kernel oracle & parity](#5-libbitcoinkernel-oracle-and-scoped-native-parity) | Tested; scoped differential |
| [Consensus rules](#6-contextual-consensus-rule-tests) | Implemented / tested |
| [Fuzzing & corpus](#7-daily-fuzz-targets-and-qa-assets-corpus-provenance) | Implemented / tested |
| [Crash recovery & reorgs](#8-chainstate-crash-recovery-and-reorg-evidence) | Implemented / tested |
| [Ecosystem compatibility](#9-external-ecosystem-compatibility-matrix) | Per-surface evidence |
| [USDT observability](#10-usdt--bpftrace-observability-validation) | ABI tested; live bpftrace runs recorded |
| [Core functional suite](#11-core-functional-suite-against-the-node-binary) | Measured baseline: 8 pass / 5 skip / 33 fail of 46 selected |
| [Divergence monitor](#12-out-of-process-divergence-monitor-against-live-core) | Implemented / tested |
| [Local synchronization lifecycle](#13-local-synchronization-lifecycle-evidence) | Proposed local evidence |
| [Accounting and public-response lifecycle](#14-accounting-and-public-response-lifecycle-evidence) | Proposed local and interface evidence |

## Check recovery across subsystems

Use this procedure to plan a regression test that crosses an ownership boundary.
Select the row for the change. Extend the test that owns the first affected
operation. Use the existing process harness for restart cases.

1. Use a disposable data directory. Record the revision, feature set, backend
   and initial block hash. Use the owning contract to define the expected result.
   Run the same input without the fault for comparison.
2. Stop one operation at a named boundary. Use a barrier to prove that the
   operation reached it. Use a watchdog to terminate a stuck test.
3. While the operation waits, check the state that another caller can observe.
   If the contract requires independent progress, check it before release.
4. Release the barrier or inject the planned fault at that boundary. For a
   crash test, inspect a copy of the store before node startup can replay
   blocks. Restart the original directory twice. Compare each observation
   with the prefix allowed at that point. Check hashes where branches differ.

| Boundary | Check while the operation waits | Check after recovery |
| --- | --- | --- |
| [Durable write and publication](contracts/recovery.md) | Record the last published head separately from the last successful durable write. | Run process death and simulated power loss separately under RCV-04. Before replay and after each restart, check that the durable head, engine coins and referenced undo belong to the prefix allowed for that fault. |
| [Pruning and retained history](contracts/architecture.md) | Set a lease floor below an otherwise eligible prune height. Check that the first leased row survives pruning. | Release the lease and prune again. Under ARCH-08, check that newly eligible rows retire atomically with the executed frontier. A row at the remaining floor must still be readable. |
| [Download and handover](contracts/synchronization.md) | Expire one request. Track an unrelated request and a staged successor that the node still needs. | Check the new owner or terminal outcome under SYNC-04. Verify that the node kept the unrelated work and reached the expected hash. |
| [Index rebuild and queries](contracts/indexing.md) | For current-tip reads, match each required watermark to the captured tip by height and hash. For IDX-12 prefix reads, verify ancestry on the captured chain and restrict results to the returned floor and anchor. | Check the documented response for unavailable coverage. Compare the same covered range with a fresh build on the winning branch under [SYNC-05](contracts/synchronization.md). |
| [Shutdown and admission](contracts/embedding.md) | Distinguish a pending admission from an observer that runs after commit. | If teardown abandons the producer, check that no admission commits after shutdown returns and no clean checkpoint appears. Verify that the last store releases the directory lock. |
| [Pool accounting and replies](contracts/pool.md) | Delay a ledger write in a disposable PPLNS pool. Track pending records and the reply separately. | Check the durable record before the protocol reply under POOL-05. Retry the same record and check that the ledger counts it once. |

Record the first failed assertion, the last completed operation and the control
result. A run that did not reach the barrier cannot establish the outcome.
Use the [test evidence guide](contracts/test-evidence.md) to place the test.
Keep the run record outside the source tree.

## 1. Live Bitcoin Core P2P and chain-identity differential
Tier: externally verified. Contract: [core-differential](contracts/core-differential.md) (`CORE-01`, `CORE-02`, `CORE-03`, `CORE-05`, `CORE-06`). Owners: `scripts/install-bitcoind.sh` (`scripts/install-bitcoind.ps1` on Windows), `scripts/run-p2p-core-interop.sh`, `crates/p2p/tests.rs`. Fixtures: BIP324 vectors `testdata/wire/data/bip324/README.md`; AddrMan/ASMap `testdata/wire/support/README.md`, `testdata/wire/data/asmap-core-v31.1.README.md`, `testdata/wire/data/asmap-linked-ipv4-core-v31.1.README.md`; no historical-schema migration fixtures; pre-release AddrMan freeze: [p2p-compatibility](policies/p2p-compatibility.md) section 7. Verifies pinned Core 31.1 (SHA-256 in `crates/wire/core-compat.toml`) regtest handshake, IBD, BIP152 A-C, and tip agreement (`getblockcount`, `getbestblockhash`, `getblockchaininfo.{chain,blocks}`). Also verifies direct `inv`/`headers`/`cmpctblock` wire comparison across a reorg and bidirectional BIP324 v2 (main node stays v1) with Core ping replies. Compact-block relay counts are diagnostic per `ECO-09`.
```sh
scripts/install-bitcoind.sh --print-path && cargo build --locked -p bitcoin-rs --profile quickstart --no-default-features --features zmq
scripts/run-p2p-core-interop.sh --bitcoind-command "$(scripts/install-bitcoind.sh --print-path)" --bitcoin-rs-command target/quickstart/bitcoin-rs --workdir target/core-differential/run --evidence target/core-differential/evidence.json
P2P_CORE_INTEROP_EVIDENCE=target/core-differential/evidence.json cargo test --locked -p bitcoin-rs-p2p --test suite core_interop_live:: -- --ignored
```
Artifacts: CI keeps `core-differential-<run_attempt>` for 14 days. It includes the available `build-ids.txt`, `evidence.json`, and `evidence.json.verdict.json` from `target/core-differential/<run_id>-<run_attempt>/` and the top-level node logs from `target/core-differential/run/`. If the interop script fails before it writes `evidence.json`, CI uploads the available files. An installation or build failure before the script starts can leave no files to upload.

## 2. Live Core block and transaction acceptance differential
Tier: in-tree live-reference differential (in-repo `ProcessNode` drives both public RPCs; unmodified pinned Core is the behavioral oracle), not external-consumer verification. Contract: [core-differential](contracts/core-differential.md) (`CORE-04`). Owners: `e2e/tests/acceptance.rs`, `e2e::differential`, `ProcessNode`. Verifies identical accept/reject on regtest for coinbase-only blocks, bad merkle roots, multiple coinbases, short scriptSig, and excessive values. Also covers BIP34 height mismatches, MTP boundaries, mature/immature spends, duplicate inputs, overspends, and relative locktimes (`submitblock`, `testmempoolaccept`). Broader fuzzing/rule coverage is not implemented.
```sh
scripts/install-bitcoind.sh --print-path && cargo build --locked --release -p bitcoin-rs
BITCOIN_RS_NODE="$PWD/target/release/bitcoin-rs" BITCOIN_RS_REFERENCE_BITCOIND="$(scripts/install-bitcoind.sh --print-path)" cargo test --locked -p bitcoin-rs-e2e --test suite acceptance::
```
Artifacts: `acceptance-*.json` under the test process evidence directory.
## 3. Bitcoin Core script and transaction vectors
Tier: in-tree reference vector evidence. Owners: `crates/consensus/tests.rs` (`script_tests.json`, `tx_valid.json`, `tx_invalid.json` script-verification columns). Its runnable rows are pinned as executed/skipped/mismatch. Its tx columns check script verification only, and `BADTX` non-script rows are skipped. The same file also covers vector loading/deserialization, script flag parsing, and legacy sighash, with no accept/reject comparison against expected validity.
```sh
cargo test --locked -p bitcoin-rs-consensus --test suite core_vectors:: && cargo test --locked -p bitcoin-rs-consensus --test suite vectors::
```
## 4. Native sighash checks against independent implementation
Tier: in-tree differential evidence. Owners: `crates/consensus/tests.rs::shared_sighash` (native vs `rust-bitcoin` `sighash::SighashCache`), `crates/consensus/tests.rs::script_proptest` (`rust-bitcoin` sighash/Schnorr oracle), `crates/consensus/tests.rs::primitives_differential` (`sighash.json` legacy vectors), `crates/consensus/tests.rs::primitives_bip_vectors` (BIP143/BIP341; provenance `testdata/consensus/vectors/sighash-vector-provenance.md`). Verifies exact digest equality for `SIGHASH_ALL/NONE/SINGLE/ANYONECANPAY/DEFAULT` across legacy, BIP143, BIP341.
```sh
cargo test --locked -p bitcoin-rs-consensus --test suite shared_sighash:: && cargo test --locked -p bitcoin-rs-consensus --test suite script_proptest::
cargo test --locked -p bitcoin-rs-consensus --test suite primitives_differential:: && cargo test --locked -p bitcoin-rs-consensus --test suite primitives_bip_vectors::
```
## 5. libbitcoinkernel oracle and scoped native parity
Tier: in-tree oracle and differential evidence. Related: [validation-default](contracts/validation-default.md) (`VAL-02` proof boundaries). Owners: `crates/consensus/tests.rs` (Core vectors via `verify_tx_scripts`; `BADTX` excluded; kernel-vs-vector oracle, not native-vs-kernel over the full corpus). The same file also covers kernel vs native accept/reject on six mainnet fixtures (`legacy_p2pk/p2pkh`, `p2sh_spend`, `segwit_v0_spend`, `taproot_keypath/scriptpath_spend`, all `interpreter_parity: true`, plus Taproot script-path non-vacuity; provenance `testdata/consensus/vectors/scripts/README.md`). It also covers native vs kernel on synthetic consensus-limit boundaries (10000-byte script, 201 ops, 520-byte push, 1000-deep stack, 20-key multisig, taproot control-block size and annex shapes, nonstandard-but-valid NOP1, OP_CODESEPARATOR). Prerequisites: `libboost-dev`, `cmake`, C++ toolchain.
```sh
cargo test --locked -p bitcoin-rs-consensus --features kernel --test suite -- kernel_block_parity:: kernel_boundary_parity:: kernel_vector_parity:: --nocapture
```
## 6. Contextual consensus-rule tests
Tier: in-tree consensus verification. Owners: `crates/chain/src/chain/header_sync.rs` (`contextual_header_tests`: nBits, MTP, BIP94 timewarp, version floors), `crates/consensus/src/verify_block.rs` (BIP30 duplicate txids, BIP34 coinbase height, BIP68 locktimes, BIP141 commitments, weight limits). Third owner: `crates/chain/src/lib.rs` (mutation failure boundaries, undo atomicity, BIP30 overwrite undo-coin removal).
```sh
cargo test --locked -p bitcoin-rs-chain header_sync::contextual_header_tests && cargo test --locked -p bitcoin-rs-consensus verify_block::tests
cargo test --locked -p bitcoin-rs-chain --lib persistence_tests
```
## 7. Daily fuzz targets and QA-assets corpus provenance
Tier: in-tree fuzzing and corpus regression. Contract: [qa-corpus](contracts/qa-corpus.md) (`QAC-01`..`QAC-05`). Provenance: [fuzz/CORPUS_PROVENANCE.md](../fuzz/CORPUS_PROVENANCE.md). bitcoinfuzz-module integration ([bitcoinfuzz/bitcoinfuzz#662](https://github.com/bitcoinfuzz/bitcoinfuzz/issues/662)) is in progress, not completed verification. Prerequisites: `jq`, `sha1sum`, `cargo-fuzz`, nightly Rust + `llvm-tools-preview`; writable companion corpus checkout on the same filesystem. Owners: `scripts/import-qa-assets.sh`, `scripts/import-reference-corpora.sh`, `scripts/validate-corpus-seeds.sh` (filesystem only: non-symlink regular files named by own SHA-1, no larger than `FUZZ_MAX_SEED_BYTES`, positive count, modes `0644`; no codec/verdict check; nonzero on first refusal). Additional owners: `scripts/run-fuzz-campaign.sh`, `crates/consensus/tests.rs` (`QAC-05`: every seed vs pinned verdicts `accepted` byte-identical / `rejected:<kind>`; absent corpus skips loudly, absent `verdicts.json` degrades to shape check). Seeds from `rust-bitcoin/qa-assets`, `bitcoin/bitcoin`, `btcsuite/btcd` feed `p2p_message`, `block_validate`, `tx_validate`, `script_eval`, `utxo_snapshot`.
```sh
# Native codec roundtrip check over corpus seeds:
BITCOIN_RS_FUZZ_CORPUS=../bitcoin-rs-fuzz-corpus/corpus cargo test --locked -p bitcoin-rs-consensus --test suite primitives_differential::
# Run a bounded fuzz campaign with target, seconds, corpus, and output paths:
./scripts/run-fuzz-campaign.sh p2p_message 60 ../bitcoin-rs-fuzz-corpus/corpus/p2p_message target/fuzz-campaign/p2p_message
```
## 8. Chainstate crash recovery and reorg evidence
Tier: in-tree durability and recovery verification. Contract: [recovery](contracts/recovery.md). Owners: `crates/chain/src/lib.rs`, `crates/chain/src/durable.rs`. Additional owners: `crates/storage/tests.rs`, `crates/storage/src/checkpoint.rs`, `e2e/tests/reorg.rs`, `e2e/tests/reorg_state.rs`. The engine-image unit case `checkpoint::tests::engine_image::an_engine_image_with_a_non_utf8_file_name_fails_the_load_closed` (checked source citation: `crates/chain/src/checkpoint.rs::an_engine_image_with_a_non_utf8_file_name_fails_the_load_closed`) also needs byte-capable `/tmp`: it pins its fixture with `tempfile::tempdir_in("/tmp")`, which ignores `TMPDIR`, and writes the non-UTF-8 image name under `/tmp`; a `/tmp` that rejects non-UTF-8 names fails the fixture during `fs::write`, before the load runs. The converter case `storage-convert::convert_contract::offline_conversion_refuses_invalid_admissions_and_preserves_inputs` has the same host prerequisite for its non-UTF-8 namespace probe: its source fixture pins `tempfile::tempdir_in("/tmp")` while the destination stays on the configured tempdir. Node datadir and global `TMPDIR` stay on configured disk-backed filesystems. Record an incapable lane as `BLOCKED`.
```sh
cargo test --locked -p bitcoin-rs-chain --lib recovery_marker_order_tests && cargo test --locked -p bitcoin-rs-chain --lib durable::tests
cargo test --locked -p bitcoin-rs-storage --test suite durable_head_store::
cargo test --locked -p bitcoin-rs-e2e --test suite reorg::
```

### Compare a recovered store with a clean replay

Status: proposed test designs except where a row names existing coverage.
Rows without such coverage are not implemented or run; the `Implemented / tested`
status of lane 8 does not cover them. Two rows are already implemented:
`crates/index/src/runtime.rs::tweak_queries_require_opt_in_and_the_current_applied_branch_without_rereading_inputs`
covers query-capacity exhaustion, release and retry, and
`crates/index/src/runtime.rs::cancelling_a_filter_read_leaves_other_readers_and_the_worker_live`
covers cancellation of one of two filter readers.

Use the [recovery procedure](#check-recovery-across-subsystems) on a copy of a
disposable store. Keep a second copy for a clean replay. Record the branch hash,
the committed prefix and the [index coverage](contracts/indexing.md) for each
copy. Select one case at a time. Use the applicable contract to judge the result.

For a storage error, also record which writes the caller could read before
the fault. A read can succeed before a write reaches stable storage.

#### Files, checkpoints and offline tools

| Test condition | Observation and control |
| --- | --- |
| Prune a rotated file. Let the batch become visible and fail its sync. | Run automatic reclamation. Simulate loss of the unsynced batch. Read every surviving locator. Repeat with a confirmed prune and check that the eligible file is gone. |
| Use a file with blocks at heights 9 and 10. Set its recorded maximum to 9 and hold a lease at 10. | Read block 10 after the pass and after restart. Correct the maximum. Release the lease and advance the prune line before the control run. |
| Create a checkpoint with a log to remove. Fail the sync of the image directory after removal. | Read `CURRENT` before restart. Compare the previous generation with the failed run. Reopen the new image only in the successful control. |
| Fail marker retirement after a disconnect checkpoint. Start a recovery waiter during the digest. | Check the error, the retained marker and completion of the waiter. Reopen at the same head. Compare the marker with a successful retirement. |
| Fail directory sync after a quarantine rename. Repeat for removal. | Retry the set and check the first record. Retry the clear with the file absent. Check quarantine before and after the successful sync. |
| Delay checkpoint capture and digest in separate runs on the same database. | Measure the time that apply waits. Compare ordinary publication with marker recovery. Report the median and variance for each case. |
| Have another process hold the node directory lock without opening a database. The rebuild path must acquire `DataDirLock` before checking reset intent or opening a backend. | Expect refusal before backend open. Compare the store and scratch files with their initial contents to prove no mutation. Release the lock and repeat the rebuild as the positive control. |
| Give startup, rebuild and export the same noncanonical spelling of the current schema. | Compare the decisions and check for writes on refusal. Use the exact current marker as a positive control. Keep historical migration separate. |
| Place an unrelated file in an existing scratch directory. Interrupt staging and then repeat with a cleanup error. | Check the unrelated file after both runs. Identify any remaining temporary files. Check that cleanup did not repeat a completed reset. |
| Stop a rebuild before reset, after ingestion and before publication in separate runs. | Check the old generation before reset and the advertised coverage after reset. Complete a new rebuild. Compare rows and watermarks with replay. Check the original chainstate. |
| Replay one archive with different file boundaries. Repeat with two damaged chunks. | Measure peak live input bytes. Compare coins and undo with replay. Check that the diagnostic identifies both chunks before any destination is published. |
| Import a trusted snapshot and a validated chain at the same anchor. | Compare chain and index provenance separately. Repeat after chain validation and after an explicit index rebuild. |
| Open a compatible store from a writer that predates the statistics row. Restore from below the head. | Compare the first totals with an independent scan. Extend one block and reopen. Check row identity against a current-writer control. |

#### Index publication and queries

| Test condition | Observation and control |
| --- | --- |
| Put an incomplete posting between valid rows. Try both seal paths. | Check the decode result, tail, descriptors and watermarks. Repair the row. Compare the complete history with a bulk build. |
| Reopen with no markers, staging alone and a matching pair. Then shorten one marker or change one identity field. | Check the valid states twice. On refusal, compare the stored bytes with the state before recovery. |
| Read a complete generation record through listing and query. Then truncate the key or value. | Compare the two decisions and the metadata after each read. Include a value with a complete coverage prefix and a missing suffix. |
| Leave one ordinal available. Supply one new transaction, then two, in separate live and bulk runs. | Check publication and the reverse mapping. Repeat with a known transaction that needs no new ordinal. |
| Stop a seal after ingestion. Prove that candidate rows exist before reopening. | Check that the old tail remains readable. Compare a new seal with a bulk build. Use a stop after commit to check retention of the new generation. |
| Fail a coalescing write once before it persists and once after it persists. | Reopen twice. Check the complete source set or its replacement according to the stored commit. Compare history, spends and filters with replay. |
| Page across repeated heights and posting chunks with a nonzero ordinal base. | Compare each page with the same slice of a full listing. Disable reverse seek and measure the probes. Inject a distinct I/O error and check its propagation. |
| Use two adjacent oversized ordinals. Repeat at the row limit and one event above it. | Check chunk key order, event order and flags. Count distinct ordinals in each row that exceeds the limit. |
| Stop a child before the durable batch and again in a separate run after the batch but before index publication. | Check the engine state before replay. Compare the recovered chain, history and filters with the allowed prefix. Repeat the read after a second restart. |
| Pause one capability during replay. Commit another block. | Read the affected and unaffected capabilities. Distinguish unavailable coverage from an empty result. Resume to the exact block hash and compare with a fresh build. |
| Switch branches during export. Try to restore on both branches. | Check the identity of any completed bundle. Test a compatible receiver, a receiver with an off-chain base and one with a missing body. |
| Enable the build feature first. Enable the optional tweak index in a separate run. | Compare disabled mode, partial restart coverage and a missing body with the capability settings in the [index guide](../crates/index/README.md#features). |
| Exhaust query capacity at a matching tip. Release it and retry. Implemented: `tweak_queries_require_opt_in_and_the_current_applied_branch_without_rereading_inputs`. | Compare the RPC error with a branch mismatch. Check that the retry returns the indexed row and releases its capacity. |
| Wait for two filter subscriptions to become active. Cancel one reader. Implemented: `cancelling_a_filter_read_leaves_other_readers_and_the_worker_live`. | Publish the requested block. Check cancellation of the first reader and delivery to the second. |
| Retain a disconnected filter header. Add a sibling at the same height. | Request each block by full identity. Compare the active result, the retained result and the case where both copies have the same hash. |

## 9. External ecosystem compatibility matrix
Tier: strategic compatibility tracking. Contract/matrix: [ecosystem-compatibility](contracts/ecosystem-compatibility.md) (`ECO-08`), [api/ecosystem-compat.toml](api/ecosystem-compat.toml). Status: externally verified for P2P v1, BIP152, BIP157/158 (runner [tools/compact-filter-interop/README.md](../tools/compact-filter-interop/README.md)), and BIP324 v2. Partially compatible: peer lifecycle/address management, with deviations in P2P policy. Implemented: JSON-RPC, REST, ZMQ, Esplora API (Compose example [tools/btc-mempool-explorer/README.md](../tools/btc-mempool-explorer/README.md)), GetBlockTemplate, block submission, and USDT tracepoints. Experimental: [BIP352 Silent Payments](silent-payments.md), the regtest-only Stratum V2 adapter (no production qualification; [tools/stratum-sv2/README.md](../tools/stratum-sv2/README.md)), and the standalone LDK L1 adapter ([tools/ldk/README.md](../tools/ldk/README.md)). Intentionally unsupported: Core IPC adapters.

The experimental BIP352 index backfills from retained history. Authenticated `getblocktweaks` reads one saved row only when the index and applied tip match in height and hash. It never falls back to reading block bodies or undo records at query time. [In-tree tests](../bin/bitcoin-rs/tests/silent_payments.rs) cover signed spends, reorgs and restarts without txindex. The [BlindBit Oracle run](silent-payments.md#evidence-and-interoperability) used REST with the native feature disabled. It did not verify the index, RPC or funded wallet discovery.

Lightning is evidence-gated, not a lane verdict. LND `v0.21.4-beta` shows five cells `not exercised`. Only record `parent-live-4` is unretained gitignored scratch: 61-dirty source, `.outline` runner copy diverging from the tracked script, unverified manifest signature, no fresh Core comparison ([lightning-interop-matrix](lightning-interop-matrix.md) section 2 through 3.1).

Historical CLN evidence: CLN `v26.06.9` startup `failed` in retained qualified `run-2` (`.outline/evidence/lightning-live-cln/run-2/evidence.json`). The version gate refused `1400` below `220000`, while Core 31.1 reached `getinfo` ready. The other 4 cells are `not exercised` on causal startup, and `getblockfrompeer` reported `rs=method_not_found`/`core=rpc_error` (fallback only). Source HEAD `aab50bd64` with 7 dirty entries and 758 inputs (`stale_allowed:false`), node `48129ac5`, runner frozen `86eba76` with parent job `bg_543` checksum chain and exit `0` in `.outline/evidence/lightning-live-cln/run-2/verification.json`.

For the current [network RPCs](../crates/wire/src/handlers/network.rs), `getnetworkinfo.version` encodes the bitcoin-rs release (`0.15.0` gives `1500`), not a Core compatibility level. [The registry](../crates/wire/src/registry.rs) classifies `getblockfrompeer` as a `Deviation`: `{}` means the named peer's outbound queue accepted the request, not that the block arrived. Neither the release calculation nor the handler tests update the CLN verdict. That requires a new retained run with the pinned binaries.
```sh
# Inspect rows and status vocabulary
cat docs/api/ecosystem-compat.toml
# CLN live cell with pinned artifacts; see docs/lightning-interop-matrix.md section 4 for the exact command
timeout --signal=TERM --kill-after=30 900 bash scripts/verify-lightning-interop.sh --target cln --bitcoin-rs-bin <path-to-built-bitcoin-rs> --bitcoind-bin <path-to-bitcoin-core-31.1> --cln-bin <extract-dir>/usr/bin/lightningd --cln-release-archive <dir>/clightning-v26.06.9-Ubuntu-26.04-amd64.tar.xz --cln-library-path <dir>/libpq-probe/root/usr/lib/x86_64-linux-gnu
```

## 10. USDT / bpftrace observability validation
Tier: in-tree probe ABI inspection; live bpftrace runs recorded. Docs: [tracing](tracing.md). Owners: `crates/consensus/probes.d`, `crates/consensus/sdt_notes_tests.rs`, `docs/tracing/smoke.bt` (from Core `contrib/tracing`). Verifies static USDT probe notes (`net`, `validation`, `mempool`) match Core probe ABI; live `bpftrace` runs are recorded in that document's Smoke test section with `net:*` and `validation:block_connected` fired and no mempool event delivery claimed, while BCC tracing remains planned.
```sh
# Verify enabled probe SDT notes in the test binary (or set SDT_ELF=$PWD/target/release/bitcoin-rs):
cargo test --locked -p bitcoin-rs-consensus --features usdt --test sdt_notes
# Separately verify that a feature-off build contains no probe notes:
cargo test --locked -p bitcoin-rs-consensus --no-default-features --test sdt_notes
```
## 11. Core functional suite against the node binary
Tier: in-tree harness. Contract: [core-differential](contracts/core-differential.md) (`CORE-07`). Owners: `tools/core-functional/` (extraction `fetch-core-tests.sh`, runner `run.sh` + `tools/core-functional/bin/runner.py`, adapter `bin/bitcoind-wrapper`, client shims `shim/sitecustomize.py`); measured record [tools/core-functional/README.md](../tools/core-functional/README.md). Runs Bitcoin Core v31.1's `test/functional` suite, extracted from a local checkout at a verified tag with a `PROVENANCE` stamp (no Core code is vendored or modified), against a built bitcoin-rs binary through an argv/conf/cookie adapter with disclosed client shims (the RPC no-op and stop-wait patches carry disable env vars; the MiniWallet patch is unconditional). Status: measured campaign baseline. Runs 1-5b, one published execution per candidate (run 4's discarded first attempt on a stray-slash subversion binary and run 5's isolated same-binary rerun of `rpc_validateaddress` after a host port collision are disclosed in the record), 8/46 pass with every failure triaged to a numbered node gap (gap ledger NG-1..NG-20, issue #1757). No claim extrapolates beyond the selected candidates. Host prerequisite: a local Core checkout; CI does not run the lane.
```sh
python3 tools/core-functional/tests/wrapper_smoke.py
```
## 12. Out-of-process divergence monitor against live Core
Tier: in-tree live-reference test (unmodified pinned Core is the witness), not external-consumer verification. Contract: [core-differential](contracts/core-differential.md) (`CORE-08`, `CORE-09`). Owners: `tools/divergence-monitor/src/monitor.rs` (classification and quarantine request), `tools/divergence-monitor/src/rpc.rs` (JSON-RPC client), `tools/divergence-monitor/tests/suite.rs` (process pair); operator guide [run/divergence-monitor.md](book/src/run/divergence-monitor.md). Unit tests use fake RPC nodes. The process test injects each direction with `invalidateblock` and checks the status, the exit code, the named block, and the quarantine state, also when the node cannot write the quarantine record. Only fake RPC tests cover a local `consensus-invalid` verdict on a real block or a `setconsensusquarantine` request that gets no answer before its deadline. Fake RPC tests also cover rejection entries without a string category and a local reorganization during confirmation of a rejected branch.
```sh
cargo test --locked -p bitcoin-rs-divergence-monitor --bin divergence-monitor
cargo build --locked -p bitcoin-rs && BITCOIN_RS_REFERENCE_BITCOIND="$(scripts/install-bitcoind.sh --print-path)" cargo test --locked -p bitcoin-rs-divergence-monitor --test suite
```

### Decide what a test run establishes

Use a new directory for each attempt. Keep the command, revision, input
identity and terminal status together. For [Core comparisons](contracts/core-differential.md),
record the reference identity and client changes. A synthetic case checks
the runner only. A live comparison needs the selected program and its result.

The following controls help distinguish missing evidence from a measured
failure. Keep each control separate from the reported reference run.

#### Reference tests and artifacts

| Test condition | Observation and control |
| --- | --- |
| Run a passing case. Fail cache creation before a second attempt under the same parent. Start two attempts on the same clock tick. | Identify each attempt by its own path. Compare the original report before and after the failure. Reject any result inherited from an earlier attempt. |
| Omit the extraction stamp. Then omit each required identity field in turn. | Check the source tag and commit before qualifying a result. Keep a valid reference as the control. |
| Pass one test name twice, with and without its suffix. Use one worker and then two. | Count distinct cases. Check log and temporary paths. Repeat with two different names. |
| Run a required case that passes, fails or skips. Then omit it from the selection. | Compare the required set with the executed set. An all-skipped run supplies no passing comparison even when the shell returns success. |
| Start a new process for each client adapter. Disable only that adapter. | Check wallet generation, RPC handling and shutdown waiting separately. Record each switch and the behavior it changed. |
| Run the verifier on a capture. Select a passing test, a failing test and zero tests in separate runs. | Keep the capture result and verifier result separate. Check the positive case count. Retain the scoped logs without the node data directory. |
| Run the check and measurement modes separately. Omit a required measurement artifact and then change the workload. | Use the [IBD comparison rules](contracts/ibd-performance.md). Check artifact completeness and input identity before comparing throughput. |
| Build with and without the configured replay dependency. | Record whether the [strict replay target](lean/lakefile.lean) ran and its exit status. Keep compilation and replay results separate. |
| Give archive replay a malformed block file and a missing mempool file. Repeat with an existing malformed mempool file. | Identify the input named by the first error. Correct only the mempool input and check that the block error is now visible. |

#### Service continuity

| Test condition | Observation and control |
| --- | --- |
| Report a healthy container after an unexpected restart. Repeat while the container is still starting. | Check the container identity and restart count at each phase. Compare with a clean start and an intentional stop and start. |
| Create a non-genesis block and a known output. Restart, replace the pod and restore a stopped-volume archive in separate trials. | Check the block hash and the output in each trial. Use an empty volume as a negative control. Leave the stopped source unchanged. |
| Let the service start on the last permitted poll. Repeat with a connection that stays refused. | Record the start and end of each phase. Check that the connection probe gets its own budget. Check the enclosing job limit in the [workflow](../.github/workflows/ci.yml). |
| Hold a node guard while a monitor request reaches its deadline. Keep the monitor running. | Check the unresolved result and count state changes. Release the guard and check the final record. Repeat without delay. |
| Restart the same receiver identity. Run a backend-only control after the same interval. | Record whether header and block delivery occurs; treat missing same-key I2P readmission as an unqualified failure until the known case is fixed. Vary one sender property at a time and report each [overlay backend](p2p-overlay-interop.md) separately. |

## 13. Local synchronization lifecycle evidence
Tier: proposed in-tree local evidence; no externally verified evidence. Contract: [synchronization](contracts/synchronization.md). Owners: no implemented runner; each case stays a proposal for the synchronization test owner.

Use disposable regtest nodes. Keep the blocks, peer capabilities and starting
hash fixed across the two runs. Use a barrier to confirm each pause. For a
timeout, record the last completed operation and its owner. These proposed
tests supplement the [synchronization evidence map](contracts/synchronization.md).
A simulated peer or clock supplies local test evidence only.

### Startup, readiness and shutdown

| Test condition | Observation and control |
| --- | --- |
| Bind two required listeners. Fail poll registration for the second. | Check the startup result. Reuse both addresses and reopen the data directory. Compare the checkpoint with the initial state. Serve a request on each listener in the control. |
| After one successful RPC, inject a terminal listener error. Repeat with an interrupted accept. | Check the daemon outcome without a stop request. Check the reported cause and checkpoint. Serve a second request after the interrupted accept. |
| Hold a required transaction index one tip behind. Catch up and then replace the tip at the same height. | After each sampler update, compare embedded readiness, the HTTP response and the gauge. Repeat with only the optional filter index behind. |
| In a child process, fail signal thread creation after registration. | Check the error and the remaining registrations. Retry in the same child and deliver one signal. Run the case on each supported platform. |
| Hold the admission lock and request shutdown. Confirm that the worker attempted to take that lock. | Check the latch before and after release. Use a control without contention to verify that the test can detect a missing wait. |
| Drop the startup future before reply delivery. Separately drop a shutdown future before polling and after dispatch. | Check directory ownership and the number of checkpoint publications. Release a blocked publication after the caller leaves. |
| Occupy the final bind address after genesis. Repeat with and without a saved fee history. | Compare the prior file or its absence after rollback. Free the address and verify that a clean run saves history with mempool persistence disabled. |
| Park a producer and a core worker on separate gates. | Compare their absolute join deadlines. Record total elapsed time, the first failure and the checkpoint. Release both gates and verify that both workers exit. |
| Wait for metrics accept to block. Trigger only the parent shutdown latch. | Check the worker before the explicit join. Repeat during backoff. In a live control, perform a scrape. |
| Start with an event loop error. Then fail a metrics worker and close admission for recovery. | Compare the returned cause with the shutdown record. Check that secondary failures remain visible and the clean checkpoint did not advance. |

### Peer ownership, branch changes and observations

| Test condition | Observation and control |
| --- | --- |
| Complete the ready exchange at equal heights. Exhaust the shared outbound byte budget while keeping the peer session and its local send queue below their limits, then announce one known hash and one new hash. | Drain and check that the session stays live. Free shared capacity and drain again without a new announcement. Count header requests. Repeat with known hashes only and with a replacement session. |
| Make the test peer fail its first header or block write. Repeat with a deadline that already expired. | Check for the original write error before a tip timeout. Count writes past the deadline. In the control, check that a staged block is applied once. |
| Stage a successor and pause a healthy owner. Expire a different owner in one run. | Compare the healthy request, retained bytes and repeated downloads. Resume and compare the committed hash and peer eligibility. |
| Change the selected branch after an on-demand request. Deliver the old response and a missing-block reply in both orders. | Check the reservation for the new hash and the number of applications. Repeat on the original branch. |
| Disable networking while another node advances. Reconnect without mining. | Compare the old and new hashes. Add a block to test continued progress. Keep networking off in a separate control. |
| Split and rejoin the pinned reference network with filters enabled and disabled. | Stop mining at rejoin. Compare the winning hash on both nodes. Check the exact filter or the documented unavailable result. Keep the stage that timed out. |
| Fail a dependent operation after the block commits. Repeat with a failure before commit. | Check admission in the first child. After restart, identify the parent of the next block. Count applications of the original block. |
| Refuse the first epoch close during a branch switch. Permit the retry without another announcement. | Check the durable prefix before retry. Compare the final hash and remaining reservations with a successful first close. |
| Fail subtree invalidation after a rejected block. Retry from a clean copy with storage available. | Distinguish an operational failure from a block verdict. Check the root block rejection category, verify that descendants are invalidated without rejection entries, and compare the durable head. |
| Connect three blocks above a durable genesis in an open epoch. Trigger a stall report. | Compare the connected height with the durable height before and after epoch close. |
| Remove the only owner of a pending request. Run one scheduler pass without deliveries. | Compare pending count and bytes with the live reservations. Repeat with a second owner. Check the peak separately. |
| Offer a peer that can serve headers but cannot supply the next body during initial download. | Record the reason for the idle request. Add a full peer. Compare the result with a local queue that has no capacity. |
| During a reorg, allow exactly two eligible transactions by size. Reduce the budget by one byte. | Compare the truncation report, pool use and final chain. Exclude coinbase and transactions on the new branch. |
| Replay fixed deliveries with a test clock. Delay local apply and peer delivery separately. | Compare scheduling order, repeated bytes, request depth and final hash. Keep the wire and memory budgets fixed. |
| Delay the first body and stage small successors. Sample below, at and above the model horizon. | Continue to the configured production limit. Release the first body and drain. Repeat with larger bodies to exercise the byte limit. |
| Leave one pending request and enough small staged bodies to fill the combined count budget. | Keep byte capacity available. Follow the [worked example](book/src/how/header-sync-and-block-download.md). Check that the pending request keeps its slot. |
## 14. Accounting and public-response lifecycle evidence
Tier: proposed in-tree local and interface evidence; no externally verified evidence. Owners: no implemented runner; each case stays a proposal for the service or API owner. Contracts: [pool](contracts/pool.md), [mempool policy](contracts/mempool-policy.md), [external API](contracts/external-api.md).

Use a disposable ledger and a regtest chain. Save the initial block hash and
the case-specific block, transaction, share or PSBT identifier. Record when the ledger
commits and when the client gets a reply. Use the [pool contract](contracts/pool.md)
and [mempool policy](contracts/mempool-policy.md) to interpret the result.

These cases describe proposed checks. For an interface comparison, get the
pinned Bitcoin Core 31.1 product reference from the [reference set](contracts/reference-set.md).
Record a difference against the [API contract](contracts/external-api.md)
before proposing a change to a public response.

### Ledger, mempool and template work

| Test condition | Observation and control | Status |
| --- | --- | --- |
| Pause a block write after a share is recorded. Submit a stale parent through each pool protocol. | Check for a reply before and after durable completion. Count replies and ledger records. Send a separate rejection to verify that the session still works. | Unverified proposal from #2204 |
| Keep one ledger write in flight. Exhaust the count and byte allowances in separate runs. | Attempt the same reservation while the write waits, after requeue and after completion. Check that the retry keeps its original charge exactly once. | Unverified proposal from #2204 |
| Return an inconclusive result through the last permitted retry. Repeat with acceptance on the last retry. | Compare the final reply, outstanding waiters and available reservation capacity. Check that another maintenance pass does not repeat a completed submission. | Unverified proposal from #2204 |
| Pause payout reconciliation at the write boundary. Set quarantine before release. | Compare the batch revision, balance and reservation. Clear quarantine and run reconciliation twice. Count the committed transitions. | Unverified proposal from #2204 |
| Fail the last ledger write with both queues nonempty. | Check the primary error and both pending counts. Compare with a clean drain. Watch for ledger work after the worker is abandoned. | Unverified proposal from #2204 |
| Start two sends of a local transaction and save before either completes. Fail both sends. | Restore into a fresh gateway and count pending entries. Repeat after one successful send and with a transaction from a peer. | Unverified proposal from #2204 |
| Drain a second gateway from an observer of the first. Call back into the first with a full queue. | Check both event sequences and completion of the outer drain. Repeat with a caught observer panic. Check the next independent call on the same thread. | Unverified proposal from #2204 |
| Expire the test clock while a restore snapshot returns. | Observe whether a confirmation read starts after expiry. Compare the result with a run that has time left and one with unavailable chain facts. | Unverified proposal from #2204 |
| Use a missing chain fact, an oversized family and a bounded search that exhausts its attempts. | Compare the reported stop reason and number of attempts in each run. Keep the search budget fixed. | Unverified proposal from #2204 |
| Pause an import after commit. Evict the entry through a separate mutation. | Compare the imported count with current membership. Repeat with a known entry and with a candidate that would displace a resident. | Unverified proposal from #2204 |
| Pause shared template assembly. Attach two followers and cancel one. | Check the cancelled caller before releasing the producer. Compare the surviving reply with the shared template. Count selection passes. | Unverified proposal from #2204 |
| Replay identical tip changes with and without membership churn. | Count completed template builds. Measure the delay from each tip change to the first usable job. Report worker wakes separately. | Unverified post-merge check A12 from #2163 |

### RPC and REST comparisons

| Test condition | Observation and control | Status |
| --- | --- | --- |
| Give the transaction index and the captured view different block hashes at the same height. | Check the transaction, block hash, time and confirmations as a unit. Repeat with the same hash. A retry must not attach metadata from a different occurrence. | Unverified proposal from #2204 |
| Pause a mempool-aware output lookup after the pool read. Replace the tip with a different spend state. | Compare with both complete views and a retry. Check the stable result against REST. Repeat with the pool excluded. | Unverified proposal from #2204 |
| Use a block with at least 500 bytes. Read the complete `/rest/blockpart/{hash}.bin` and `.hex` responses. | Compare them with the raw body and record status codes for JSON, an unknown hash and an oversized stored body. | Unverified proposal from #2204 |
| Use the same hash with the documented `/rest/headers/{hash}.{format}` route and `count` query parameter. | Compare JSON, binary and hex results for the default, zero, maximum and one-above-maximum counts against the pinned reference count-before-hash request. | Unverified proposal from #2204 |
| Read genesis and its first child through each verbose block and header interface. | Compare parent field presence and value across RPC and REST. Check the raw headers separately. | Unverified proposal from #2204 |
| Use one block with a high version bit set. Read headers and both block representations. | Compare target width and coinbase fields with the reference. Check the transaction identifiers in the compact response. | Unverified proposal from #2204 |
| Send a large PSBT through the HTTP listener using `utxoupdatepsbt` and feed its returned PSBT back to `utxoupdatepsbt` with the same descriptor/input. | Include the complete request envelope in the size. Compare metadata at the largest accepted size. Increase the encoded payload by one base64 quantum and record the error boundary. | Unverified proposal from #2204 |
| Divide matching parent and output metadata between two PSBTs. Repeat with a one-satoshi difference. | Combine, decode and analyze the result. Record the first refusal or verify that every successful result is internally consistent. | Unverified proposal from #2204 |
| Join the two PSBTs in both orders with shared proprietary and unknown keys. | Check key precedence with identical extended-key origins. Change one origin. Compare the errors in both orders. | Unverified proposal from #2204 |
| Give the analysis and decode methods the same PSBT with nine satoshis in and ten out. | Compare the signed fee. Check the analysis role, error field and size estimate independently of transaction acceptance. | Complete post-merge check W10 from #2163; supersedes the earlier rejection proposal |
