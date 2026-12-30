# Formal verification contract

This file owns the formal toolchain pins, the run rules, and the per-module checker table. Apalache archive and JAR hashes are also recorded in `crates/wire/core-compat.toml`.

## Toolchain pins

| Tool | Pin |
| --- | --- |
| Apalache | `apalache-mc` 0.62.4, release `https://github.com/apalache-mc/apalache/releases/tag/v0.62.4` |
| Archive | `apalache-0.62.4.zip`, SHA256 `3b6b7ebf24e778535bf47e0cb3f0799c9ab9048df41119c7d3091c6ca1760bc1` (matches the release `sha256sum.txt` and the GitHub asset digest) |
| Jar | `lib/apalache.jar`, SHA256 `e5223915507b65cc5f1638bd037ede60f8a4fc1644aff46355779f9b05df9262` |
| Apalache home | `${APALACHE_HOME}`, default `target/tools/apalache-0.62.4` (untracked) |
| Java | release and build `25.0.5+8` |
| Solver | `SMT_SOLVER=z3`, `JVM_ARGS` default `-Xmx4096m` |
| SMT encoding | `funArrays` (`--smt-encoding=funArrays`) |
| Lean | `leanprover/lean4:v4.35.0` (`docs/lean/lean-toolchain`) |
| Verificable | 0.4.0 with cargo-hax 0.5.1, Rust `nightly-2026-11-25` (`rustc-dev`, `rust-src`, `llvm-tools`, `miri`) and `leanprover/lean4:v4.36.0` for the three Rust transaction models |
| Kani | [0.68.0](https://github.com/model-checking/kani/releases/tag/kani-0.68.0), stable, released 2026-09-16. Checked 2026-12-14. No previous pin or floor. Use the latest stable release because no LTS track was identified. [Support end](https://endoflife.date/api/v1/products/kani/) unconfirmed (404). The [repository](https://github.com/model-checking/kani) is active and distributes Linux binaries. [Published advisories](https://github.com/model-checking/kani/security/advisories) listed none for 0.68.0. Follow the [release instructions](https://github.com/model-checking/kani/blob/kani-0.68.0/README.md) with `cargo install --locked kani-verifier --version '=0.68.0'`, then `cargo kani setup`. |
| Aeneas | nightly `2026.10.30-de16f3c`, asset `aeneas-linux-x86_64.tar.gz`, SHA256 `0963dc77cab890de16b213b903091721961afca6303b9b0ea05ff8d76013f624` |
| Charon | 0.1.301 at commit `373d84044d80f6eb44285c2c349bae1453f5b6ca` (the Aeneas revision's `charon-pin`) |
| Aeneas Lean library | `backends/lean` at `de16f3cf877976e966906dc890f63dcb418884fa` for `leanprover/lean4:v4.35.0` |

The Java row owns the runtime release and build number. The manual workflow reads this row through `scripts/resolve_reference_identity.py java .`. Formal provisioning reads the selected runtime's `java.runtime.version` property and removes only an exact trailing `-LTS` label. The remaining value MUST match the Java row exactly. Other suffixes and different build numbers fail validation.

The moving `ghcr.io/apalache-mc/apalache:main` image is not accepted evidence. A run begins only after the pinned archive and JAR digests match.

## Run rules

The pinned Kani and Charon compilers report Rust 1.100.0 nightly and reject `allocator_api`.
The locked `zerocopy` 0.8.66 selects that API by compiler version.
For these tools, `scripts/proof-rustflags.sh` sets `no_zerocopy_allocator_api_1_100_0` to use the same fallback as Rust 1.99.

`PROOFS_JOBS` sets the worker limit for each of the Kani and model schedulers. An explicit value MUST contain decimal digits and have a numeric value from 1 through 9223372036854775807. Leading zeroes are normalized as decimal. Empty, zero, malformed, and overflow values fail before proof workers start. When unset, the existing CPU and crate-count default applies. This limit applies to each scheduler separately; it does not bound the combined Kani, model, and Lean process count.

Proof: `scripts/tests/proofs_crate_paths.py::test_decimal_limit_reaches_both_schedulers` checks decimal normalization and forwarding to both schedulers. `test_invalid_limit_refuses_before_launching_proof_jobs` checks fail-fast refusal before proof workers start. Both tests run in the manual proofs stage, not in CI.

`python3 scripts/check_models.py` checks safety and temporal evidence for every module in the inventory.
The checker engine is configured per module in the `checker` column below (`tlc` or `apalache`), and can be selected via `--checker {configured,apalache,tlc}` (default `configured`).

When a module runs under `tlc`:

The model scheduler uses the available CPU count as its CPU budget.
If specified, `--jobs` limits this budget.
The proofs stage passes the `PROOFS_JOBS` value or its default to `--jobs`.
Each TLC module is one job that produces both safety and temporal results.
Each configured Apalache property is one job per module.
By default, the number of concurrent model jobs cannot exceed the smaller of the CPU budget and the selected job count.
If set, `PROOFS_MODEL_LANES` further limits concurrent model jobs without reducing the CPU budget or omitting any selected job.
Each TLC process gets the CPU budget divided by the resulting concurrency limit, rounded down to a whole number of workers.
`PROOFS_MODEL_LANES` MUST contain only ASCII decimal digits and have a value from 1 through 9223372036854775807.
Leading zeroes are permitted.
For an empty or invalid value, `scripts/check_models.py` prints usage and exits with status 2 before tool lookup or model job launch.
If at least 24 CPUs are available, `PROOFS_JOBS=24 PROOFS_MODEL_LANES=1 ./scripts/ci-pr.sh proofs` runs one model job at a time with 24 workers per TLC process.

```text
java -Xmx4096m -cp <apalache.jar> tlc2.TLC -workers <workers> -fp 1 -metadir <out>/states -noGenerateSpecTE -teSpecOutDir <out>/te -config <generated_cfg> docs/models/<Owner>/<Machine>.tla
```

- A per-run `.cfg` copies the pinned `.cfg` verbatim and appends `INVARIANT TypeOK`, `INVARIANT Safety`, and `PROPERTY ConditionalProgress`.
- The pinned `.cfg` must define `INIT` and `NEXT` (exact sections, not `SPECIFICATION`), and must not define state or action constraints (`CONSTRAINT`/`CONSTRAINTS`, `ACTION_CONSTRAINT`/`ACTION_CONSTRAINTS`), state abstraction (`VIEW`), symmetry, fairness, simulation limits, or deadlock disabling (`CHECK_DEADLOCK`).
- One exhaustive breadth-first exploration covers both safety and temporal verification and projects results into `safety` and `temporal` lanes with `k = null` and exact state counts.
- Complete graph evidence required for success (evidence code 0): native return code 0, complete graph marker (`Model checking completed. No error has been found.`), 0 states left on queue, positive distinct state count, and a per-run configuration specifying `PROPERTY ConditionalProgress`.
- TLC MUST print the completion marker on its own line, then one complete final count line. A progress sample MUST NOT supply the final counts. Duplicate markers, duplicate summaries, or an error line invalidate a success claim.
- `identity.json` records the per-run limit in `timeout_seconds`. In `result.json`, `last_progress` contains the last complete progress sample, if any. Only the final summary supplies `states_generated`, `distinct_states`, and `queue_left` at the top level. These fields are `null` when the summary is missing.
- Native return codes for TLC map to evidence codes:
  - Exit 0 with verified complete graph, zero queue, positive count, and configured temporal property maps `0 -> 0` on both lanes.
  - Deadlock maps `11 -> 13` (safety counterexample; temporal unavailable 14).
  - Invariant violation maps `12 -> 13` (safety counterexample; temporal unavailable 14).
  - Assumption or assertion violation maps `10` or `14 -> 13` (safety counterexample; temporal unavailable 14).
  - Temporal property violation maps `13 -> 13` (temporal counterexample; safety unavailable 14).
  - Syntax or configuration error maps `150` or `151 -> 12`.
  - Resource exhaustion, timeout, or incomplete output maps `-> 14`. On timeout, record `null` for the native return code. Native code 14 means an assertion violation.
  - A non-zero exit or uncompleted graph never claims evidence code 0 on any lane.

When a module runs under `apalache`:

```text
apalache-mc check --config=docs/models/<Owner>/<Machine>.cfg --inv=TypeOK,Safety --length=<K> --smt-encoding=funArrays --out-dir=target/apalache/<Owner>/<Machine>/safety/k<K> docs/models/<Owner>/<Machine>.tla
apalache-mc check --config=docs/models/<Owner>/<Machine>.cfg --temporal=ConditionalProgress --length=<K> --smt-encoding=funArrays --out-dir=target/apalache/<Owner>/<Machine>/temporal/k<K> docs/models/<Owner>/<Machine>.tla
```

- Every lane starts at K = 128 or the row's K floor, whichever is larger.
- The row's K column is the evidence floor for the module.
- A pass below the floor is evidence return code 16, not a pass.
- Resource exhaustion (evidence return code 14 from a timeout, an out-of-memory kill, or incomplete output) halves K down to the floor, never below it.
- A native return code 75 (spec evaluation) or 255 (system error) never halves K.
- The run records the last K attempted and its return codes.
- Native return codes map to evidence codes:
  - Success maps `0 -> 0`.
  - Parse maps `150 -> 12`.
  - Typecheck maps `120 -> 12`.
  - A counterexample maps `12 -> 13`.
  - Spec evaluation maps `75 -> 14` and does not halve K.
  - System error maps `255 -> 14` and does not halve K.
  - Timeout or incomplete output maps `-> 14` and halves K down to the floor.
  - A bound below the row's K floor maps `-> 16`.
  - A model identity mismatch maps `-> 15`.
  - A tool identity mismatch maps `-> 11`.

General rules:
- `--check-only` verifies the tool and module identities and the registered checker column without evaluating properties.
- `target/apalache/summary.json` records the bound and return codes of every lane.
- The model-checker run belongs to the operator-invoked `model-check-manual` workflow and to the `proofs` stage.
- Normal Cargo suites do not run the external checker.

The transaction check uses two Lean toolchains.
Install [Verificable 0.4.0 and its proof tools](https://github.com/gosuda/verificable/blob/v0.4.0/README.md#install-the-proof-tools), `jq` and the toolchain in `docs/lean/lean-toolchain`.
Run `scripts/check_verificable.sh` from the repository root.
To keep the extracted Lean files, give the script a new directory under a private parent.

The Cargo tests compare the transaction checks with `crates/consensus/src/verify_tx_model.rs`.
They check coinbase script lengths, spend heights and lock times with two input sequences.
The script adds contracts to a temporary copy of these model functions.
The script requires 1,000 generated inputs per contract before Verificable replays the three proofs with Lean 4.36.0.
Lean 4.35.0 checks the separate arithmetic model in `Primitives/VerifyTx.lean`.
These proofs cover the models. The comparisons with the implementation cover only the test inputs.
The Verificable workflow caches the tools and repeats the checks when the transaction rules change.

`env -C docs/lean lake build` checks the independent models, `Extracted/`, and `Bridges/`.
Lake pins the Aeneas Lean library to the revision in the table above.
The first build needs network access if the pinned dependencies are missing.

To include strict replay in the default build, build the pinned Aeneas Lean backend with its own `lake-manifest.json` and the matching Lean toolchain.
Set `AENEAS_LEAN_PATH` to the absolute library search path from the backend's `lake env printenv LEAN_PATH`.
Without this variable, the default build skips only strict replay.
To require strict replay, run `env -C docs/lean lake build extractedProofs`.
This target MUST fail if the path is absent or the backend cannot load.
`scripts/check_extracted_lean.sh` compiles the three domain modules, three generated modules and five bridges in an empty directory with warnings as errors.
It replays each module with `leanchecker`.

- For positive weights and signed cross products that fit in `i128`, `Bridges.Rate.rate_cmp` proves that the extracted result agrees with `Mempool.FeeDiagram.rateCmp`. For valid inputs, `Bridges.Rate.compare_valid` and `Bridges.Rate.transitive` derive the product bounds from the weight and fee checks in `FeeWeight::checked_add`. The external conversion from `u32` to `i128` must preserve the numeric value.
- `Bridges.Encoding.encode_into_spec` covers every `u64` value and every initial nine-byte buffer. The encoder returns the correct length, writes the canonical bytes and preserves every original byte after the written prefix. `encoded_prefix` derives the length and the prefix from this result. `selected_bytes_decode` uses that prefix to prove that the model decoder recovers the input and the byte count.
- `Bridges.Decoding.decode_spec` checks all input slices, including truncated and noncanonical encodings. It compares a value and its consumed length or a rejection, not error text. For the extracted decoder, `split_first` must return the exact head and tail or report an empty slice. Under this law, `Bridges.Decoding.roundtrip` proves that the extracted decoder recovers the value and byte count from the extracted encoder's output.
- `Bridges.Compress.compress_amount_spec` assumes that `MAX_COMPRESSIBLE_AMOUNT` returns the value `maxMoney` in satoshis. The compressor maps zero to zero. For each positive amount within the limit, the proof gives canonical factors `n` and `e` with `n * 10 ^ e` equal to the amount. The factor `n` is positive and the exponent `e` is at most nine. If `e` is less than nine, `n` is not divisible by ten. The compressor returns `enc n e`. For every amount within the limit, the model decoder recovers the input. For an amount `a` above the limit, the compressor returns `Err (AmountOutOfRange a)`.
- `Bridges.Decompress.roundtrip` uses `compress_amount_spec` and `decompress_amount_spec` to prove that the extracted decoder recovers every amount from zero through `MAX_MONEY`. `Bridges.Compress.limit_spec` derives the limit from the laws for `Amount.MAX_MONEY` and `Amount.to_sat`. The decoder also requires the other laws in `Bridges.Decompress.PrimitiveLaws`. For exponents below ten, conversion and index selection must succeed. The decoder requires successful `Option` branches for amounts up to the limit and `then_some` only for positive amounts within the limit. The round trip does not specify the decoder for out-of-range codes.

The proofs cover the extracted definitions. They assume that Charon and Aeneas preserve Rust semantics.
A bridge MUST state its input bounds and any required laws for external operations. The bridge MUST NOT assume the extracted algorithm's result.
An external operation declared but not defined by the extraction remains a trust assumption. The proofs do not verify the compiler or the linked Rust executable.

`NodeBudget.Safety` proves safety for any finite action list from a safe state and exact restoration of the previous accounting after an admitted staged execution.
`Storage.EpochCommit` projects each transition onto one coin key. The idle and pending phases distinguish an open epoch with no pending blocks from one with pending blocks.
An atomic disconnect supplies the previous coin value. The model does not verify the undo source, block heights, or file durability.
For every reachable state, committed reads MUST match the durable head. A public read MUST return the published value in the idle phase and MUST report unavailability in all other phases.
A delayed fill MUST NOT install an old coin after the durable batch changes or disconnects. The model distinguishes an unavailable read from a successful read of an absent coin.
`Storage.EpochCommit.conditional_progress` covers infinite traces of this projection, including repeated states and cache operations.
If the trace remains in the synced, written, or flipped phase from some point onward, the corresponding write, flip, or publication transition MUST occur arbitrarily late.
Under these fairness assumptions, each synced epoch eventually reaches an idle state where a public read returns the durable head.
A crash can restore the previous head instead of publishing the pending write. The theorem does not bound the delay or guarantee that a specific pending write persists.
These proofs supplement the registered TLC runs. They do not change the required constants or replace a timeout with a pass.
`scripts/extract_lean.sh` runs Charon and Aeneas for the listed functions and writes `docs/lean/Extracted/`.
With `--check` it writes to a temporary directory and fails when the output differs from `docs/lean/Extracted/`.
It also fails with exit 67 on any crate whose status is not `extracted`, except the crates named in `EXTRACT_UNEXTRACTED_ALLOW` (unset by default), and it prints each allowed failure.
The chainstate admission model step implements the state machine verified in `docs/lean/ChainAdmission/Safety.lean`.

## Per-module checker table

| module | .tla sha256 | .cfg sha256 | CONSTANT values | K | last recorded outcome | native rc | evidence rc | checker |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| BlockDownload/Window | f639cb9fa2554c5605a54c0add1564826671132811386ece0ed0778174eca2f5 | 17571fe8949a91c19eb54ebcfab91e14c4d0127e10cd57399511678ae78366ba | N=4, Big={2}, C=4, MaxW=2, Est=1, Depth=2, Horizon=3, GoodLat=1, Idle=2, Stall=2, TApply=1, Backstop=4, MaxWedges=1 | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 6818663 distinct states, depth 49. HeadProgress assumes weak fairness of Tick, Plan, Deliver, Answer, Hedge, ApplyBound, Take, IdleRelease, Convict, and BackstopRelease, and at most one apply wedge. The timed backstop carries it: it still passes with hedge, conviction, and idle release removed. Head wait is not checked. OnTime restates the Plan, Convict, and ApplyBound guards as deadlines. A []~StopHorizon probe fails in 16 distinct states, so StopHorizon is reachable and the N=4 Horizon=3 instance checks bounded-window planning. These mutants each produced a counterexample: funding from the whole planner pool, an admitted frame keeping its reservation, and admission without the excess-credit check (Safety); no conviction, no apply bound rule, and a conviction guard one tick past its deadline (Safety via the overdue latch); no Take, and an ApplyBound removal that keeps its deadline armed (deadlock, so progress needs both rules). Design model only | 0 | 0 | tlc |
| ChainAdmission/Commit | bc7827ed1d8f53a129815999c0b7c1002858416be198d7908ccee6cb605a786b | 139dfe3312a4363c2b0a8f48fb41fd60b97f3e06dda010e03dfbbcdb17bd471a | MaxAttempts=4, CounterBound=1024, FrameBound=72 | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 275788 distinct states, depth 5642. TypeOK overflow repaired; WindowDelta and PublishPrefix verified. Cache install before commit, publish without commit, create-spend leakage, and prefix overcommit negative controls each produced counterexamples. Design model only | 0 | 0 | tlc |
| ChainAdmission/Frontier | 711d4d86314f2098eccc235e726f10dd84a5d6423e5a45388cbc8d4243157db3 | 1495f0d4223a7c40ba955736066a59689a4e018998f6fd36f00804102e6662ce | JobSlots=12, ReqSlots=12, EventBudget=12 | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 3302 distinct states. Both Apalache lanes timed out | 0 | 0 | tlc |
| DatadirSchema/Marker | 441097ec432b5cd506b4f7d46bf8e7f424ca3fb59dbb0fed26e1ec87ecf36c11 | 0c79f0462da0d1e70ed7b24594478108ae80de8aa32dc87485fdd2c96c5863ab | CellBound=4, ContentBound=2 | 128 | TLC exhaustive checks passed: 120852 distinct states. Both Apalache K128 lanes passed. ConditionalProgress is TRUE; no liveness claim. Bypassed verification and premature success each produced a counterexample. Design model only | 0 | 0 | tlc |
| DatadirSchema/MarkerEpoch4 | c2df23c07934a62d6b23a24eb338f2f6d65c7b516e31993b09224b6f14b9a873 | 299520a4099bd596cbdcb082e884c5316bc6382969b3b1969b02f2d6c05a6a06 | CellBound=4, ContentBound=1, HeightBound=1, CoinCellBound=1 | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 217216 distinct states, depth 17. ConditionalProgress is TRUE; no liveness claim. Guard-removal mutants for TypeOK, source immutability, marker soundness, refusal cleanliness, sync-before-success, oracle-derived coins, and journal absence each produced a counterexample. Design model only | 0 | 0 | tlc |
| DatadirSchema/MarkerEpoch9 | f015e1aa866c5938f028173f07fc092fba45a905dae626449f57f5ff48e589b5 | ea9bc9a520aaabeae3f9c97592849bf442e3249c8910603fd102a9531e07f97f | none | 128 | TLC checked TypeOK, Safety, and ConditionalProgress: 3499 distinct states, depth 9, empty queue. Design model only. | 0 | 0 | tlc |
| IndexOpen/Open | 83816bf75f5cd461941c0171262dee0a2eb8fa0fba640a4c6f4fc08c770c7b49 | c68b2aadd0e582fc50e8f291c75f34444fc64dd8f646faaabdcc0bbb1e963006 | none | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 161 distinct states, depth 11. Premature worker completion produced a counterexample. Both Apalache lanes timed out. Design model only | 0 | 0 | tlc |
| PeerLeases/Lease | de734ebefb70a8532c4103eb519170e171cf8d405c59b36c9d95c43dc03ce2de | 4adabd58221c2ce894e092d198d3cfd6f5df26c402c97b01053a4e80a817284c | R0="R0", R1="R1", F0="F0", F1="F1" | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 881 distinct states. Both Apalache lanes timed out | 0 | 0 | tlc |
| PeerLeases/Session | 84952eb83bfe66978ba54afcbbeba7dbe41620674241fb627fb8bfd1425d1c4c | 1d5e4c42b59427a1f80984449fec537e8f6bc6bae2beb0c3cf177b2f8d2d6c76 | S0="S0", S1="S1", ExternalBudget=12 | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 21 distinct states. Both Apalache lanes timed out | 0 | 0 | tlc |
| ProjectionMining/Mining | cb8c2e36bf5cc89027c195c157e1925bcee06040b5b597e3f4817afe5f75521a | 10194af480821b515b499250bf76b117481632637589d50460b0d704bc848dc0 | TipGen=4, ShareCap=2 | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 8 distinct states. Apalache K128 safety passed; its temporal lane timed out | 0 | 0 | tlc |
| ProjectionMining/Projection | 6af2dd2741d21528475ccc46e090d45ef1b3b9dc56f3341d61b8ad8e81224e1b | 43768a52de0a9e1032ab534d3ffc4c916c288b5f9b2b849fde92a2d265f0e31a | AppliedHeight=12, CounterBound=1024 | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 26 distinct states. Both Apalache lanes timed out | 0 | 0 | tlc |
| ProjectionIndex/CommittedFactsHandoff | da2b8418226428ddf573931cb715a985c1e56c4578a2d69026aeb270954fa8a2 | 551a3336dfa023c1297e2923710f1ad36e4f21028bab3a5ae034ad18095beec4 | MaxHeight=3, QueueBudget=2 | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 65 distinct states, depth 12, empty queue. The retired historical verification position is not part of this model. ConditionalProgress is TRUE; no liveness claim. Design model only | 0 | 0 | tlc |
| ProjectionIndex/IndexGenerations | 1f49e232fa2983a92e655a0d9a91cf5e6deed841b5e11ce491055ccf49c95d61 | e91878c9b6cd95019848a85ded351850b742e69b8fc231f480a81bff3dbdf933 | MaxTip=4, TailBound=2, MaxReorgs=1 | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 5964 distinct states, depth 20. Omission of deep reorg retirement guard produced a counterexample (active generation covers blocks above fork tip). ConditionalProgress is TRUE; no liveness claim. Design model only | 0 | 0 | tlc |
| ServingView/ServingView | 0e609d8827fe72aa008b8d6724d71ac392dd46e7e8e9e3ee76581b2e1c8b6fab | f02ba8df40b403b8a24771f9c1c906c8184b47e58c2459c6094a1cecc3cf98c6 | MaxHeight=2, MaxViews=2, MaxGenerations=2 | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 30684 distinct states, depth 14. LockState has no transition lock; all six Safety conjuncts retained. Removed coverage guard produced a Safety counterexample (native 12, evidence 13). Both Apalache K128 lanes unavailable on a pre-existing Snowcat record-typing error also present on the parent model (native 255, evidence 14). Design model only | 0 | 0 | tlc |
| MempoolSettlement/MempoolSettlement | 0d8d7e367717889473cefd13546729e0c2f77a8b06445e616676a935183c28cf | cf0fc7ca6874b72571cb4c3dc7475c28c5b823d1861283babe1546b7eefcf4cc | TxIds={"tx1", "tx2"}, MaxEpoch=3, MaxBlockId=2 | 128 | TLC exhaustive TypeOK, Safety, and ConditionalProgress passed: 6306 distinct states, depth 13. Negative control produced a counterexample at depth 2 (native rc 12, evidence rc 13). Design model only | 0 | 0 | tlc |
| NodeBudget/NodeBudget | 3db47c30269045bd0f1aa5d1dedacc8fdb9a3b750376ce6101d83573fa5a2e86 | 15002287dda808a1caabadd5fd3046616aa83e6cd6f1ff18a3e451ae9225a073 | TotalBudget=8, ForegroundReserve=1, StagedBudget=8, ReceiveCeiling=1, MaxBlockId=2, IsMdbx=FALSE | 128 | TLC checked TypeOK, Safety, and ConditionalProgress on the complete graph. It generated 197905441 states and found 14883840 distinct states at depth 23. The queue was empty. ConditionalProgress is TRUE, so this check does not establish liveness. No TLC negative control was run for this model identity. Lean checks staged execution reservation, allocation, and release. The Rust differential test distinguishes execution from ingress at reservation and shares the allocation and release transitions. This finite model does not prove production lifecycle equivalence or the configured limits for each owner. | 0 | 0 | tlc |
| EpochCommit/Commit | 6e15b0e665761d4944b06ca27f87717ade49ff6f712022fb1bca7318a70bf57c | d9f59cdfb81075d2c0b73a92c7c5f452506e6f29f6a7e21c7002f6a400270242 | MaxHeight=4 | 128 | At MaxHeight=4, TLC checked TypeOK, Safety, and ConditionalProgress on the complete graph. It generated 6812130 states and found 1599553 distinct states at depth 18. The queue was empty. A separate MaxHeight=1 TLC run passed TypeOK, Safety, and ConditionalProgress: 670 distinct states, empty queue, depth 14, native exit 0. With public-read admission removed at MaxHeight=1, Safety failed after WriteBatch advanced the durable head before publication, native exit 12. The smaller run does not prove MaxHeight=4. Committed reads use the clean cache or engine and match the durable head. Successful public coin reads require an open phase with no pending blocks and match the published head. Unavailable means no successful observation, not an absent coin. The model folds reservation acquisition into Connect and publication, settlement, and release into Publish. WriteBatch and Crash model atomic head and coin updates only; they do not prove all RCV-03 obligations. Design model only. Random traces compare `CoinStore` with the reference model. They do not prove phase ordering, public admission, or full refinement | 0 | 0 | tlc |

These outcomes use the pinned Apalache JAR. The NodeBudget model adds the receive-partition constants StagedBudget and ReceiveCeiling. CommittedFactsHandoff removes MaxVerified with the retired historical verification position. Other registered constants are unchanged. The original full runs used a 3500 s limit per invocation. The MarkerEpoch9, CommittedFactsHandoff, and Projection checks used a 14 s limit. EpochCommit and NodeBudget used 16 workers and Java 25.0.5+8. The time limits were 285 s for EpochCommit and 3600 s for NodeBudget. All these checks used a 4096 MiB JVM heap limit. Each completed TLC graph had an empty queue. An Apalache timeout has evidence code 14.

On the superseded EpochCommit model, TLC with the pinned Apalache JAR reached 1599553 distinct states at depth 18. The queue was empty on Java 27.0.1.1 and 25.0.5.1. Neither runtime matches the pinned Java 25.0.5+8. The runs and their negative controls are not evidence.

A row with evidence return code 14 is unavailable evidence. It is not a counterexample and not a verified pass.
A row with evidence return code 16 has no run at or above its K floor.
Evidence return code 13 (a counterexample) takes priority over 14 and 16 in the process exit status.

## Per-module Kani and Lean table

This table shows the status of each Kani harness and each property that moved to Lean.

| Module | Property | Status | Lean theorem path |
| --- | --- | --- | --- |
| primitives | 4 harnesses | Verified (under 1 s each) | None |
| consensus verify_tx | Script size, maturity, absolute finality and their joint bounds | Independent arithmetic and three Rust model contracts | `docs/lean/Primitives/VerifyTx.lean` and `scripts/check_verificable.sh` |
| primitives sighash | `tapleaf_hash_input_stream_matches_concatenation_and_spec` (`SCR-03`) | Kani covers script lengths 0 through 253. It compares the length and an arbitrary byte of each input stream with the BIP341 format. It checks the tag and substitutes a fixed digest for SHA-256. The wallet vectors in `tapleaf_hash_matches_bip341_wallet_vectors` check actual digests. | None |
| CompactSize | Canonical bytes, consumed length, preservation of the unwritten suffix, and rejection | Only the extracted decoder requires the split law | `docs/lean/Primitives/Varint.lean::decode_encode`, `docs/lean/Bridges/Encoding.lean::encode_into_spec`, `encoded_prefix`, `selected_bytes_decode`, `docs/lean/Bridges/Decoding.lean::decode_spec`, `roundtrip` |
| mempool chunk_index | `chunk_key_cmp_is_antisymmetric` | Verified (489 s) | None |
| mempool chunk_index | `chunk_key_cmp_is_transitive` | Moved to Lean (>1800 s) | `docs/lean/Mempool/ChunkIndex.lean::chunkKey_strict_total_order` |
| mempool fee_diagram | `fee_weight_rate_cmp_is_transitive` | Moved to Lean (>1800 s); extracted proofs under the external-operation laws above | `docs/lean/Mempool/FeeDiagram.lean::rateCmp_total_preorder`, `docs/lean/Bridges/Rate.lean::rate_cmp`, `compare_valid`, `transitive` |
| utxo compress | `compressed_amounts_round_trip_inside_the_money_supply` | Moved to Lean (>1800 s). The extracted proofs use the external-operation laws above. | `docs/lean/Utxo/Compress.lean::dec_enc`, `decimal_form`, `docs/lean/Bridges/Compress.lean::compress_amount_spec`, `docs/lean/Bridges/Decompress.lean::roundtrip`, `decompress_amount_spec` |
| storage lease | `refusal_line_never_passes_a_mandatory_floor` | Moved to Lean (>1800 s) | `docs/lean/Storage/Lease.lean::refusal_line_never_passes_floor` |
| storage schema epoch 3 | retired lifecycle (`RCV-09`) | Independent Lean model compiled | `docs/lean/Storage/Schema.lean::invariant_step` |
| storage schema epoch 4 | retired lifecycle (`RCV-09`, `RCV-10`) | Independent Lean model compiled | `docs/lean/Storage/SchemaEpoch4.lean::invariant_step` |
| storage schema epoch 9 | Admission, supported routes, verification, and sync before success (`RCV-09`, `RCV-10`) | Independent Lean model checked | `docs/lean/Storage/SchemaEpoch9.lean::supported_routes`, `trace_invariant`, `success_requires_sync`, `conversion_completes` |
| index startup | 11 lifecycle harnesses (`EMB-01`) | Kani verified; independent Lean model compiled | `docs/lean/IndexOpen/Safety.lean::safety_inductive` |
| projection handoff | 8 lifecycle harnesses (PRJ-01, PRJ-02, PRJ-04, PRJ-13, IDX-08) | Kani verified; independent Lean model compiled | docs/lean/ProjectionIndex/HandoffSafety.lean::safety_inductive |
| projection generations | 7 lifecycle harnesses (PRJ-05, PRJ-07, PRJ-09, REO-04, REO-05) | Kani verified; independent Lean model compiled | docs/lean/ProjectionIndex/GenerationsSafety.lean::safety_inductive |
| serving view | 7 lifecycle harnesses (`QRY-01..08`, `PRJ-11`) | Kani verified; independent Lean model compiled | `docs/lean/ServingView/Safety.lean::safety_inductive` |
| node budget | 35 bounded Rust model harnesses (`BUD-01..07`) | Kani checked 33 properties and two expected-panic controls. Lean checks the independent accounting model. | `docs/lean/NodeBudget/Safety.lean::safety_inductive`, `safety_after_actions`, `staged_execution_restores_accounting` |
| storage epoch commit | Per-key read visibility, recovery, and conditional progress (`CMT-03`, `SYNC-05`) | Lean checked the single-key projection. Progress requires the fairness assumptions above. The separate TLC check covers the two-key model. Neither proof establishes that the Rust implementation refines the model. | `docs/lean/Storage/EpochCommit.lean::committed_matches_head`, `public_matches_publication`, `recovery_restores_head`, `delayed_fill_after_disconnect`, `docs/lean/Storage/EpochProgress.lean::conditional_progress`, `stalled_writer`, `crash_before_write` |
| mempool settlement | 8 lifecycle harnesses (`MPS-01`, `MPS-03`) | Kani verified; independent Lean model compiled | `docs/lean/MempoolSettlement/Safety.lean::safety_inductive` |
| node download model | The admission rule keeps the head pool in reserve. In the two-height model, `take` hands off each height once and in order. It advances by the requested count on success and keeps the front on refusal. Covers exercise counts 0, 1 and 2 and a refused request. Each property has a separate `should_panic` negative control. | Kani verified (design model only). Whole-step harnesses on `plan` and `frame` exhaust memory. | None |
| storage coin view | 9 harnesses (`coins_model/proofs.rs`): a creation is fresh only over a confirmed miss and never over an existing entry, spending a fresh entry writes no row, spending any other coin leaves a dirty tombstone, a BIP30 overwrite is never fresh, an epoch commit emits exactly the dirty rows and leaves no dirty entry, and write, fill and evict keep the view consistent | Kani covers the reference model. Random traces compare `CoinStore` with that model. This comparison is not a refinement proof | None |

The node accepts the exact Epoch 9 marker (`9\n`). For initialization, the marker must be absent. Only a regular `.lock` file and a stale `.CURRENT_SCHEMA.tmp` file may be present. The offline converter reads a numeric epoch. It converts Epochs 3 through 8 directly to Epoch 9. It also supports `9 -> 9` for an engine change. Epoch 2 requires two separate runs: `2 -> 3`, then `3 -> 9`. For an Epoch 8 input, the converter performs the key-derived coin rewrite for epoch 8 without rewriting block or undo records. The node refuses the intermediate Epoch 3 datadir. Instead of conversion, the operator can replay the chain in a separate empty datadir. See the [datadir format policy](../policies/db-migration.md#operator-resync-procedure).

The Lean `Storage/SchemaEpoch9` and TLA+ `DatadirSchema/MarkerEpoch9` models cover one invocation. They assume a quiescent source and stable paths. Each target must be empty. All source and target roots, including optional pool roots, must be distinct. No root can contain another root. The Lean model checks row counts and compares digests for families that the converter copies without a change. The TLA+ model represents mismatches as faults. Both models take the result of checkpoint verification as an input. They do not verify the codecs, digest computation, or replay algorithm. The converter must complete these checks, remove scratch data, and sync the target files before marker publication. A failed directory sync after rename can leave a visible marker without success. A failed report can also leave a published target.

The Rust model in `crates/storage/src/schema_model.rs` groups the direct routes to Epoch 9. Its Kani harnesses are in `crates/storage/src/schema_model/proofs.rs`. The Lean `Storage/Schema` and TLA+ `DatadirSchema/Marker` models describe retired Epoch 3. The Lean `Storage/SchemaEpoch4` and TLA+ `DatadirSchema/MarkerEpoch4` models describe retired Epoch 4. These models do not prove implementation refinement or physical durability.

The index startup models specify helper thread ownership, joined cancellation, startup timeout abandonment, host teardown deadlines, and checkpoint gating under EMB-01. The models cover one open attempt; owner and generation arbitration across namespace reuse is enforced by the Rust NamespaceRegistry claim, release, and reclaim owner checks and their tests, not by the transition models. These design models MUST NOT be reported as implementation refinement proofs or OS durability proofs. Lean phase definitions specify the sequential transition system; they do not establish physical thread execution guarantees.

The serving view query lifecycle model in `crates/index/src/runtime/query/proofs.rs` specifies view capture, extension immunity, explicit coverage and unavailable status, retired view expiration, lock-free self-contained ScriptLive, and post-access serialization without locks under QRY-01..08 and PRJ-11. This design model MUST NOT be reported as an implementation refinement proof.


The index startup TLC check MUST use `INIT Init`, `NEXT Next`, `INVARIANT TypeOK`, `INVARIANT Safety`, and `PROPERTY ConditionalProgress`. The checker is `tlc2.TLC` in the pinned Apalache JAR. The check MUST use exhaustive breadth-first search without a depth limit, state constraints, or fairness assumptions. `ConditionalProgress` specifies sticky failure and abandonment safety, not liveness. Poison is not sticky: reclaim clears poison only after proven writer exit. The reclaim transition requires the helper exited or joined with the store dropped; it does not model a second-generation claim.
