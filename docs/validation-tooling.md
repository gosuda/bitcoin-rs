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
| [Accounting and public-response lifecycle](#13-accounting-and-public-response-lifecycle-evidence) | Proposed local and interface evidence |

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
Artifacts: CI retains `target/core-differential/*.log`, `evidence.json` in `core-differential-<run_attempt>` for 7 days.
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
Tier: in-tree durability and recovery verification. Contract: [recovery](contracts/recovery.md). Owners: `crates/chain/src/lib.rs`, `crates/chain/src/durable.rs`. Additional owners: `crates/storage/tests.rs`, `crates/storage/src/checkpoint.rs`, `e2e/tests/reorg.rs`, `e2e/tests/reorg_state.rs`. The engine-image unit case `checkpoint::tests::engine_image::an_engine_image_with_a_non_utf8_file_name_fails_the_load_closed` (checked source citation: `crates/chain/src/checkpoint.rs::an_engine_image_with_a_non_utf8_file_name_fails_the_load_closed`) also needs byte-capable `/tmp`: it pins its fixture with `tempfile::tempdir_in("/tmp")`, which ignores `TMPDIR`, and writes the non-UTF-8 image name under `/tmp`; a `/tmp` that rejects non-UTF-8 names fails the fixture during `fs::write`, before the load runs. The converter case `storage-convert::engine_rejection::non_utf8_filename_only_namespace_is_rejected_and_preserves_source` has the same host prerequisite: its source fixture pins `tempfile::tempdir_in("/tmp")` while the destination stays on the configured tempdir. Node datadir and global `TMPDIR` stay on configured disk-backed filesystems. Record an incapable lane as `BLOCKED`.
```sh
cargo test --locked -p bitcoin-rs-chain --lib recovery_marker_order_tests && cargo test --locked -p bitcoin-rs-chain --lib durable::tests
cargo test --locked -p bitcoin-rs-storage --test suite durable_head_store::
cargo test --locked -p bitcoin-rs-e2e --test suite reorg::
```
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

## 13. Accounting and public-response lifecycle evidence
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
| Join the two PSBTs in all 24 prescribed orders with shared proprietary and unknown keys. | Check key precedence with identical extended-key origins. Change one origin. Compare the errors in every order. | Unverified proposal from #2204 |
| Give the analysis and decode methods the same PSBT with nine satoshis in and ten out. | Compare the signed fee. Check the analysis role, error field and size estimate independently of transaction acceptance. | Complete post-merge check W10 from #2163; supersedes the earlier rejection proposal |
