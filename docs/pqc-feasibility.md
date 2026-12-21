# Post-quantum migration feasibility

## Decision

Bitcoin-RS can host an isolated experiment for a post-quantum (PQ) soft fork.
At the assessment date, the implementation had the required consensus
extension points, but no PQ signature validation and no PQ migration
deployment. The regtest experiment of issue #1896 now adds draft PQ signature
checks in P2MR leaves. It is not a migration deployment. Its status is in
[the evidence section](#evidence-required-before-an-experimental-implementation-claim).

Use an output commitment with no elliptic-curve-only spending path.
Add a separately specified PQ authorization rule through a reserved extension.
Keep activation and legacy-output restrictions explicit.
Start on regtest with native validation and a separate data directory.
The [BIP adoption policy](policies/bip-adoption.md) limits unactivated consensus
experiments to regtest or explicitly isolated test networks.

A later migration deadline can restrict the transactions that adopting nodes
accept. Such a restriction can remain a soft fork.
A soft fork cannot make unchanged nodes accept a later hard-fork block.
Do not use a scheduled chain halt to make adoption compulsory.
It creates an availability dependency without deciding which replacement rules
operators will accept.

The proposed circuit breaker starts in soft mode and can enter hard mode.
These names describe enforcement modes. A stricter hard mode can remain a
soft fork. Use manual review of external risk and automatic enforcement of
an agreed activation rule. Local monitoring has no consensus authority.

This is a research assessment. It defines no activation height, deployed BIP
support, mainnet rule change, or production cryptographic suite.
PQC here means transaction authorization. Proof of work, transport security,
and the remaining hash assumptions need their own assessment.

## Evidence and scope

Assessment date: **2026-11-13**. Source re-check date: **2026-12-05**.

| Input | Revision |
| --- | --- |
| Bitcoin-RS default branch `dev` | [`8ac057ac9935615080b028c166a4a38328b9cf91`][baseline] |
| Bitcoin BIPs at the assessment re-check | [`c597d68e983096f623817c9feb1692d46722eb89`][bips-snapshot] |
| BIP360 implementation and vectors | [`c1adae92e056679a24d0849d46a9909e5f3cbf93`][bip360] |
| ML-DSA specification | [NIST FIPS 204][fips204], final publication |
| SLH-DSA specification | [NIST FIPS 205][fips205], final publication |

The review traced validation, activation, policy, and wallet ownership in source.
It also inspected existing tests and the pinned proposal texts.
Searches covered `crates`, `bin`, `docs`, `Cargo.toml`, and `Cargo.lock`.
No PQ verifier, BIP360 implementation, or BIP361 deployment was found in those
surfaces. At the assessment date, the broad `pqc` search matched only an
address substring in a fixture.

The re-check compared each row of the table below with the pinned revision.
Each row still applies. Three linked files moved, and the links below show the
new paths. The re-check also ran `./scripts/ci-pr.sh test-crates consensus-chain`
at the pinned revision. All four profiles passed. That result is evidence for
existing behavior only. That lane does not run the mempool standardness tests.
The 2026-12-05 re-check produced no PQ transaction, activation run,
interoperability result, or benchmark. Existing test names below identify
evidence to reuse; they are not PQ results.

## What the repository already provides

All code links in this table point to the reviewed revision. The table
describes that revision, not the regtest experiment of issue #1896.

| Boundary | Observed implementation | Consequence for PQ work |
| --- | --- | --- |
| Witness dispatch | [`verify_witness_program`][interpreter] preserves acceptance of unknown nonzero witness versions under consensus flags. Policy can discourage them. | A new witness rule can restrict an existing extension point. |
| Script extensions | [The interpreter][interpreter] preserves future leaf versions and scans for `OP_SUCCESS`. [The evaluator][eval] preserves unknown tapscript public-key types. | Extension points exist. They do not verify PQ signatures. |
| Current signatures | [The signature checker][checker] verifies ECDSA and Schnorr using `secp256k1`. | A PQ verifier and its exact signature message remain to be specified. |
| Taproot authorization | [`verify_taproot`][interpreter] accepts either a key path or a script path. | A PQ script leaf alone leaves an elliptic-curve authorization path. |
| Deployment | [BIP9 code][bip9-code] computes activation states. [Deployment wiring][deployment] names only CSV and SegWit. Taproot uses a network height. | PQ activation, flags, RPC reporting, and mining signals need explicit wiring. |
| Resource limits | [Ordinary script elements][eval] are limited to 520 bytes. [Standard tapscript arguments][standardness] are limited to 80 bytes. | Large PQ objects need new bounded semantics and matching relay policy. |
| Engine selection | [Kernel dispatch][kernel] selects native or `libbitcoinkernel` verification. | A native-only rule does not enforce PQ checks in the kernel path. |
| Wallet boundary | [The wallet contract][wallet] keeps keys and signing in external processes. | Consensus support does not supply wallet migration or PQ signing. |
| Existing quantum research | [The adoption decision for issue #1625][adoption] retains a read-only P2PK scan. | Enumeration is not PQ validation, a freeze, or a migration mechanism. |

The native path is the boundary for the first experiment because it owns script
validation. It is not evidence that a mainnet PQ deployment is ready.
The [validation contract][validation] identifies the current engine and its
existing reference evidence.

## Why a soft fork can add PQ authorization

Compare rules at the same predecessor chain and validation context.
Let `V_old` be the set of next blocks accepted by the existing rules.
Let `V_pq` be the set accepted after the proposed restriction.

- A soft fork requires `V_pq` to be a subset of `V_old`.
- A hard fork permits at least one block outside `V_old`.

These are the compatibility definitions used by the
[Bitcoin developer guide][fork-guide]. They concern block validity, not
transaction relay policy or wallet support.

[BIP141][bip141] reserves witness versions for future interpretation.
An older node can accept a block containing such a spend without checking the
future authorization rule. An upgraded node can additionally require a valid
PQ proof. If every accepted block still satisfies the old rules, the change
is restrictive.

This does not make an unactivated output safe to fund.
Nodes that do not enforce the proposed rule do not enforce its authorization.
Activation and sufficient adoption are part of the security argument.

[BIP342][bip342] also provides future key types and `OP_SUCCESS` extensions.
It permits suitable `OP_SUCCESS` upgrades to define larger stack elements.
That is why a signature larger than 520 bytes does not, by itself, require a
hard fork. Merely changing the verifier for ordinary existing `CHECKSIG`
operations would not define all the necessary semantics.

The experiment must preserve the existing block envelope. In this revision,
[block validation][verify-block] limits weight to **4,000,000 WU**.
Allowing blocks above that existing limit would require separate compatibility
analysis and would be a hard fork relative to nodes enforcing it.

### Recommended authorization structure

Use a hash commitment without a spendable elliptic-curve output key.
Place the PQ verifier in a versioned leaf or an equivalent reserved witness
rule. Require PQ authorization on every usable spending path.

This replaces a PQ leaf inside ordinary Taproot as the first experiment.
The reason is the remaining Taproot key path. A classical assumption that no
party knows an internal private key does not remove the exposed output key.
Adding PQ requirements to one branch does not constrain another accepted
branch. This follows from the current [key-path dispatch][interpreter] and
the [BIP341 authorization rules][bip341].

A hybrid condition can require both classical and PQ authorization.
A classical-or-PQ condition leaves a classical-only route.
Recovery branches need the same review. This assessment recommends no
classical-only fallback for outputs described as PQ protected.

Keep signature encoding, transaction commitments, algorithm identifiers, and
verification cost in the consensus owner. Reuse existing transaction and
prevout representations. Do not add another UTXO authority.

### Current proposal status

[BIP360][bip360] is **Draft**, version **0.13.0**, titled
**Pay-to-Merkle-Root (P2MR)**. It proposes witness version 2 and removes the
Taproot key path. It does not define PQ signatures.

[bitcoin/bips#2388][bips-2388] removed automatic success for depth-zero
trees. For a single leaf, the control block has one byte. The witness
program must match the TapLeaf hash. The verifier then applies the same
script rules as for a deeper leaf. Relay policy can still reject the spend.

The pinned [spend-path vectors][bip360-vectors] contain three valid
transactions and eleven invalid spends. They include a signed depth-zero
`CHECKSIG` input and a depth-zero spend with a missing signature.
One invalid vector has a control byte with a zero low bit. The specification
says the bit must be 1 but states no failure for it.
[bitcoin/bips#2382][bips-2382] proposes to make the failure explicit.

[BIP361][bip361] is **Draft** and **Informational**.
It depends on a still unspecified PQ signature BIP.
It proposes restrictions on new vulnerable destinations, followed by tighter
legacy-spend conditions with a rescue protocol.
The proposed timing is about three years for Phase A and two additional years
for Phase B. Neither timing is an activated Bitcoin schedule.
Rescue coverage remains an open research question.
At the assessment re-check, the BIP361 text had not changed since
revision `b34d9f751791d4feb22feff4f2ed00bcac83961b`.

BIP362 (Output Public Key Exposure Classification) has an assigned number.
Its text is an open pull request, [bitcoin/bips#2294][bips-2294], at revision
`e6550b9fc0383959ad75ec54017d8ceda4a41b08`. It is **Draft** and
**Informational**, and it changes no consensus rule.
It classifies P2MR as exposed on spend until a confirmed spend reveals a leaf.
It states that no deployed output type requires a PQ signature on every
spending path, and that P2MR does not.

No PQ signature specification has a BIP number at the pinned revision.
BIP361 gives its signature dependency as "TBD Post Quantum Signature BIP".
On 2026-12-03, nine developers, signing as individuals, published a
[joint statement][pq-statement]. They intend to draft proposals by the end of
January 2027 that include a PQ signature scheme, its integration into Bitcoin
Script, and at least one new output type. The statement names no scheme and
no output type.

Treat these documents as separate inputs: an output commitment, a migration
policy, and an exposure classification. None supplies a complete, deployed PQ
signature system.

## Work required in Bitcoin-RS

### Consensus and resource rules

Specify the accepted public-key and signature encodings, exact algorithm
parameters, signature-message format, and failure results.
Bind authorization to the transaction and the relevant spent-output facts.
Define domain separation and the selected signature interface explicitly.
A library default must not decide consensus behavior.

Set bounds for witness bytes, element counts, decoding work, and verification
work. Charge the PQ operation according to measured costs.
The present [tapscript budget][eval] does not establish the cost of a different
signature algorithm.

Use borrowed input bytes where the representation permits them.
Validate lengths before allocation or cryptographic work.
Use typed errors at the parser and verifier boundary.
Reuse the transaction preparation owner and its immutable prevouts.

### Activation and every validation entry point

The existing `SoftforkState` contains CSV and SegWit fields only.
The deployment list is not a general PQ configuration interface.
An experiment needs a rule state derived from the candidate branch.
That state must reach block connection, transaction admission, mining
templates, and deployment reporting.

Reorganizations must recompute or retrieve state for the candidate ancestry.
The existing [deployment cache][deployment] uses branch anchors.
Preserve that property when adding a deployment.
Never use the active tip's state to validate an unrelated side branch.

Review script-execution cache keys when adding a rule flag.
The [validation contract][validation] keys reusable script outcomes by witness
transaction identity and verification flags.
An outcome checked under weaker rules must not stand for a stronger check.

The first experiment should support native validation only.
Reject unsupported engine and network combinations at startup.
Do not silently route an enabled PQ experiment through an unchanged kernel.
A later kernel configuration needs the same additional enforcement or an
updated kernel implementation. The existing kernel checks only old Bitcoin
validity. It does not implement a PQ rule.

### Relay, mining, and external wallets

The [standardness owner][standardness] rejects unknown witness programs and
limits ordinary tapscript arguments. Mempool support therefore needs a
separate change from block consensus.
Mining templates must use the same active consensus rules and the intended
relay policy.

External wallets need output encoding, PQ key management, signing, recovery,
and transaction construction. Descriptor and PSBT support require explicit
formats and interoperability evidence. The existing [wallet boundary][wallet]
remains authoritative; the node should not acquire wallet secrets.

Ordinary migration spends an old output under its existing authorization and
creates a protected new output. A new address format cannot retroactively
attach a PQ key to an old UTXO.

### Synchronization and durable state

The regtest experiment of issue #1896 changes validation only under its
opt-in rule profile, and the data directory records that profile in its
`RULE_PROFILE` file. The #1896 entries in the
[BIP adoption policy](policies/bip-adoption.md) state its boundaries. With
the default profile, validation and commit behavior do not change.
A deployment beyond regtest would affect [synchronization obligations][sync],
particularly `SYNC-03`, `SYNC-04`, `SYNC-05`, and `SYNC-07`.

Verification work must remain bounded. Invalid inputs must not publish state.
Restart, replay, reorganization, and historical validation must apply the
correct rules. AssumeValid needs an explicit review under the
experimental rule schedule. It must not silently certify an incompatible
experimental history.

Use a separate data directory and an explicit experiment identity.
Refuse incompatible rule settings on reopen unless the documented rebuild or
replay path is used. Reuse block, undo, and UTXO owners.
Introduce no new durable representation unless the experiment requires one.

## Size evidence and its limits

These standardized parameter sets illustrate the bandwidth problem.
They are not a selection of the production Bitcoin signature scheme.
Their security categories differ, so the table is not an equal-security
performance comparison.

| Parameter set | NIST category | Public key | Signature | Key plus signature |
| --- | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 2 | 1,312 bytes | 2,420 bytes | 3,732 bytes |
| SLH-DSA-SHA2-128s | 1 | 32 bytes | 7,856 bytes | 7,888 bytes |

Sources: [FIPS 204, Tables 1 and 2][fips204] and
[FIPS 205, Table 2][fips205]. ML-KEM is a key-encapsulation mechanism; it is
not a transaction signature scheme. [NIST's PQ standards list][nist-pqc]
separates these functions.

Assume that each spend reveals one full public key and one signature in its
witness, with no aggregation or compression. Under existing witness weight,
these bytes alone contribute 3,732 WU or 7,888 WU.
Those contributions equal 933 or 1,972 virtual bytes before other transaction
and proof data.

Dividing 4,000,000 by those contributions gives absolute payload-only ceilings
of 1,071 and 507 spends per block. Actual capacity is lower because blocks
also contain base transaction data, witness framing, proofs, and coinbase
data. These figures are arithmetic bounds, not throughput measurements.
The experiment must measure validation time, memory, relay behavior, and full
block costs before it selects operational limits.

### Measured script validation of full blocks on one host

The regtest P2MR experiment enforces a third-party draft that is
not a BIP ([bip-adoption.md](policies/bip-adoption.md), #1896). The draft
charges a validation weight of 150, 1100, or 100 for each ML-DSA-44,
SLH-DSA-SHA2-128s, or Falcon-512 check. The budget of an input is 50 plus its
witness bytes. A leaf cannot copy an element that is longer than 520 bytes, so
each check needs its own signature in the witness. The charge thus uses at most
7% (ML-DSA-44: 150 of 2,423 bytes), 14% (SLH-DSA: 1,100 of 7,859 bytes), or
15% (Falcon-512: 100 of 669 bytes) of the budget that the signature adds. The
block weight limit sets the number of checks. The draft weights do not.

Each block holds one spending transaction with `<key> CHECKSIGVERIFY` checks
in P2MR leaves. The table gives the weight of that transaction. Each signature
is valid. The time is for `verify_block_input_scripts_with_signature_cache`
with `None` passed as the signature cache. It does not include parsing,
Merkle checks, coin access, or commit.

The peak memory is the peak resident set size (RSS) of a separate process.
That process reads and decodes the block and its prevouts, starts the rayon
worker pool, and then resets its peak RSS through `/proc/self/clear_refs`. At
that point its RSS is 6.2 to 8.3 MiB: the program, the decoded block, the
prevouts, and the idle workers. The process then validates the block seven
times. Each time, it serializes the block again, parses it, and validates its
scripts. The peak includes these copies, the parsed block, and script
validation. It does not include block construction, signing, or the start of
the worker pool.

| Signature scheme | Transaction weight (WU) | Checks | Inputs | rayon threads | Script validation time: median (minimum to maximum) | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 3,997,485 | 1,069 | 2 | 80 | 327 ms (197 to 331 ms) | 12.5 MiB |
| SLH-DSA-SHA2-128s | 3,994,145 | 506 | 1 | 80 | 482 ms (395 to 690 ms) | 12.5 MiB |
| Falcon-512 | 3,997,923 | 2,546 | 3 | 80 | 222 ms (220 to 228 ms) | 12.5 MiB |
| BIP 342 Schnorr, same leaf layout | 3,997,989 | 40,298 | 41 | 80 | 152 ms (151 to 154 ms) | 53.9 MiB |
| BIP 342 Schnorr, same leaf layout | 3,997,989 | 40,298 | 41 | 1 | 1.77 s (1.69 to 2.96 s) | 12.1 MiB |
| BIP 342 Schnorr, same leaf layout | 3,072,368 | 30,969 | 31 | 80 | 1.37 s (1.35 to 2.27 s) | 12.2 MiB |

The historical results show the size of each rayon pool. They do not show
which workers ran the checks or which dispatch threshold the measured binary
used. The stack limit allows at most 999 such checks in one input. The
31-input Schnorr block is below the block weight limit because 31 inputs hold
at most 31 × 999 checks.

Use the 41-input Schnorr row with a one-thread pool for the serial
comparison. Do not use an 80-thread pool as a single-thread baseline.

The current node counts prepared input checks, not inputs in the block.
With fewer than 16 prepared input checks (`MIN_PARALLEL_SCRIPT_CHECKS`), it
runs the checks in sequence. With 16 or more, it uses a parallel iterator.
The PQ research candidate can also dispatch selected smaller PQ batches
in parallel.

The displayed peak RSS for the 41-input Schnorr block was 53.9 MiB with
an 80-thread pool and 12.1 MiB with a one-thread pool. The worker pool
started before the reset, so the start of the pool is not in this
difference. The harness does not divide it between thread stacks and allocator
state. This peak also depends on the number of validations: one diagnostic run
of one validation on 80 threads had a peak of 36.2 MiB. On one thread, one
validation had a peak of 12.0 MiB. The table gives the peak over seven
validations.

Falcon-512 is round-3 Falcon with padded 666-byte signatures, not FIPS 206.
The Falcon-512 signatures come from `fn-dsa-sign` 0.3.0, a dev dependency.
The measured path uses only the verifier. Before it measures a block, the
harness changes one bit of the signature of the last input. It makes sure that
validation then fails at that input with `PQ_SIG` (post-quantum rows) or
`SCHNORR_SIG` (Schnorr rows).

Run these commands from the repository root:

```sh
cargo bench --locked -p bitcoin-rs-consensus \
  --features p2mr-pqsig,fn-dsa-vrfy/no_avx2 \
  --bench pq_block_validation --profile release -- rounds=7
RAYON_NUM_THREADS=1 cargo bench --locked -p bitcoin-rs-consensus \
  --features p2mr-pqsig,fn-dsa-vrfy/no_avx2 \
  --bench pq_block_validation --profile release \
  -- rounds=7 schnorr
cargo bench --locked -p bitcoin-rs-consensus \
  --features p2mr-pqsig,fn-dsa-vrfy/no_avx2 \
  --bench pq_block_validation --profile release -- rounds=7 max-inputs=31 schnorr
```

The benchmark times the same uncached call to
`verify_block_input_scripts_with_signature_cache` for valid signatures and
for a changed first or last signature. The timer
excludes block parsing and the comparison of the error with the expected
input and error code. The parent process tests rejections. The child
process measures valid signatures and reports its peak RSS.

On Linux, set `PQ_BENCH_PROCESS_RSS=1` if the process cannot write to
`/proc/self/clear_refs`. In this mode and on macOS, the peak includes
child process setup. On macOS, the benchmark converts the byte count
from `getrusage` to KiB. Other platforms report timings without RSS.

Host: two Intel Xeon Gold 6138 (2.0 GHz, 40 cores, 80 threads in total),
shared with other builds. The one-minute load average was 11.7 to 15.5 before
and after each command. The processes were not pinned to cores. Build: rustc 1.100.1, the
workspace `release` profile (`opt-level` 3, fat LTO, one codegen unit), and
the `p2mr-pqsig` verifiers `ml-dsa` 0.1.2, `slh-dsa` 0.2.0, and
`fn-dsa-vrfy` 0.3.0 with `no_avx2`. Each row comes from one run of seven
validations on 2026-12-06. The other load on the host can make a validation
slower, so the minimum is the value with the least interference. The ML-DSA-44
and SLH-DSA rows have medians 66% and 22% above their minimums. These numbers
come from one host. They do not give a bound for other hardware.

### Bounded P2MR scheduling experiment

A batch of 16 or more input checks uses the Rayon pool. For a smaller
batch, the native verifier starts on the calling thread. It times the
first enabled P2MR input with at least one candidate PQ opcode. Let `n`
be the candidate count for that input. The verifier can dispatch the
remaining inputs only if all these conditions hold:

- The pool has more than one worker.
- All checks through the timed input succeeded.
- The timed input took at least 1600 microseconds.
- At least two remaining inputs have candidate PQ opcodes in enabled
  P2MR leaves. Together they have at least `max(4, n)` candidates.

The time threshold uses the [reference cost of about 100 microseconds
per script check](../CONCEPTS.md#parallel-granularity-per-item-cost-rule)
for 16 checks. It does not establish a speedup. The count excludes
data in pushes but can include inactive branches. Neither the count nor
the elapsed time affects validity, charges or the order of results.

Within one leaf, an invalid nonempty signature is fatal. The interpreter can
therefore queue its verification while it reads more key pushes and checks.
It computes each digest at the original opcode. It drains pending work before
a control-flow change, another kind of operation, a later error or success.
If cryptographic verification fails, the interpreter returns `PQ_SIG`.
With multiple workers and at least four candidate checks, the interpreter
queues the first nonempty check with the others. The queue holds at
most 16 jobs. Four or more pending jobs can share the existing Rayon
pool. A signature worker cannot accept an input or change a cache entry.

#### Matched ML-DSA-44 runs

For each workload, every candidate run had a lower median time than every
parent run. Using only ML-DSA-44 excludes the effect of Falcon SIMD. These
results cover valid scripts only. They do not isolate the effect of any
one scheduling threshold or measure full-chain validation.

| `max-inputs` | `max-checks` | Parent median (µs) | Candidate median (µs) | Parent sample variance (µs²) | Candidate sample variance (µs²) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 33 | 11767 | 4759 | 462406.40 | 566119.77 |
| 4 | 8 | 11926.5 | 4803.5 | 874650.27 | 279808.40 |

Both builds used rustc 1.100.1 and the optimized `test` profile on the
shared dual Xeon Gold 6138 host. Use separate checkouts for parent A
(`6920e93ae635f154c0d97f3a209df657c19c4690`) and candidate B
(`f96d8aca606c202bda4fef31026bc1efb6f81e36`). Copy only
`crates/consensus/pq_block_validation_bench.rs` from B into A.

For each row, run three blocks. In each block, run the command in the
order A, B, B, A from the corresponding checkout root. For the second row, replace the
limits with `max-inputs=4 max-checks=8`.

```sh
RAYON_NUM_THREADS=4 PQ_BENCH_PROCESS_RSS=1 taskset -c 20-23 \
  cargo bench --locked -p bitcoin-rs-consensus --no-default-features \
  --features p2mr-pqsig --bench pq_block_validation --profile test \
  -- rounds=7 max-inputs=1 max-checks=33 ml-dsa-44
```

Record the median of the seven valid script validation times from each
run. For each revision and workload, calculate the median and sample
variance of those six run medians.

#### Mixed inputs and script cache

Use `mixed` for one transaction with four inputs, in this order: ML-DSA-44,
SLH-DSA-SHA2-128s, Falcon-512 and Schnorr. Each input has the same number of
checks. The harness reduces that count to fit the spending weight limit.
It rejects `max-inputs` below four. Before timing the scripts, the child
checks the spending weight and the number of signatures in the leaves against
the requested count. Without `mixed`, the four schemes still run separately.

```sh
PQ_BENCH_PROCESS_RSS=1 RAYON_NUM_THREADS=4 \
  cargo bench --locked -p bitcoin-rs-consensus --no-default-features \
  --features p2mr-pqsig --bench pq_block_validation --profile test \
  -- rounds=7 max-inputs=4 max-checks=4 mixed
```

Each mixed input must fail at its own index after a signature bit changes.
A cached result for the valid transaction must not mask that failure.
The child measures uncached scripts before it inserts the verified witness
transaction ID and flags for each cache hit. It checks that each hit consumes
the entry. The cache time excludes insertion. This is whole-transaction
script reuse, not a cache of individual post-quantum signatures. The RSS
sample precedes the cache trials. Neither timing measures chain commitment.

For each changed signature, the benchmark reports two medians from the
same uncached runs. The scripts-only timer covers
`verify_block_input_scripts_with_signature_cache` on both success and
rejection. The longer
interval also includes serialization, parsing, and setup of the block
view. Neither interval includes signing or the error comparison. The
position names identify the changed signature. They do not count the
checks that ran: a batch can run other checks before it reports failure.
In a mixed transaction, the SLH-DSA and Falcon probes change the last
signature checked in their respective inputs.

#### Script time and stack use on small inputs

These measurements use `038116b24243ac1385a012624d79a18db8f7bb4a`, a separate
later small-input benchmark revision that is not candidate B, on a shared
x86-64 host with two Xeon Gold 6138 processors, rustc 1.100.1 and the
optimized `test` profile.
Each timing shows the median of five run medians and their range in
microseconds. Each run used five uncached validations per case. The
valid case ran in a separate child. The rejection cases ran in the
parent. All columns time only the uncached
`verify_block_input_scripts_with_signature_cache` boundary, including
failure selection. They exclude serialization, parsing and `BlockView`
setup. The separate rejection interval labelled `including parsing`
includes those costs. No column isolates the cost of one opcode.

| Workload | Workers | Valid | First signature changed | Last signature changed |
| --- | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 1 | 4946 (3798–5436) | 808 (585–1052) | 3021 (2246–4047) |
| SLH-DSA-SHA2-128s | 1 | 7352 (6624–7597) | 1418 (1051–1428) | 5278 (4078–5555) |
| Padded Falcon-512 | 1 | 432 (262–567) | 104 (72–106) | 279 (193–295) |
| Schnorr | 1 | 594 (550–1155) | 152 (56–153) | 581 (221–587) |
| Mixed | 1 | 9459 (8139–9963) | 5218 (5146–6915) | 9130 (6780–9247) |
| Mixed | 4 | 6485 (4982–8095) | 6068 (5622–7857) | 5392 (5048–6320) |

Run each case from the repository root. For example, this command runs
one ML-DSA-44 input with four checks on one worker:

```sh
PQ_BENCH_PROCESS_RSS=1 RAYON_NUM_THREADS=1 \
  cargo bench --locked -p bitcoin-rs-consensus --no-default-features \
  --features p2mr-pqsig --bench pq_block_validation --profile test \
  -- rounds=5 max-inputs=1 max-checks=4 ml-dsa-44
```

Run `ml-dsa-44`, `slh-dsa-sha2-128s`, `falcon-512`, `schnorr` and `mixed`
separately, in that order. For `mixed`, set `max-inputs=4 max-checks=4`
for a total of 16 checks.
For each case, set `RAYON_NUM_THREADS` first to `1`, then to `4`.
Repeat the sequence five times. Reverse both the case order and the
worker order on the second and fourth passes. The table shows both
worker counts for `mixed` and only the single-worker results for the
other cases.

Each post-quantum input repeats one signature four times. These runs do
not justify a change to validation weights or predict full-block throughput.

For a separate stack measurement, use the `measure` mode of the same
benchmark executable. Read each row by ID from the `vectors` array in
[pinned draft vectors](../testdata/consensus/vectors/p2mr-pq-draft-vectors.json).
Write two binary files, concatenating bytes in the order shown:

- `block`: hex `04000000`, 76 zero bytes, hex `01`, then the decoded `tx`.
  The header only frames the script check. This is not a valid mined block.
- `prevouts`: hex `0200000001`, 32 zero bytes, hex `ffffffff00ffffffff01`,
  `spent_amount` as eight little-endian bytes, hex `22`, the decoded
  `scriptPubKey`, then four zero bytes. This transaction holds one output
  even for the four-check input.

Set `PQ_BENCH_PROCESS_RSS=1` and `RAYON_NUM_THREADS=1`. Run Valgrind
3.26.0 with `--tool=massif --heap=no --stacks=yes --time-unit=B` and
`--peak-inaccuracy=0 --max-snapshots=150`, the executable and
`measure block prevouts 1 N`. Set `N` to the check count. Take the largest
`mem_stacks_B` in each of five profiles. This includes process startup,
decoding, one uncached validation and one script-cache hit. It excludes
signing. The samples cover all thread stacks together. They are not a
per-thread limit or a worst-case bound.

| Vector ID | Checks | Median recorded peak (bytes) | Range (bytes) |
| --- | ---: | ---: | ---: |
| `ml_valid_hashtype_00` | 1 | 137392 | 137392–137664 |
| `slh_valid_hashtype_00` | 1 | 36632 | 36632–36632 |
| `falcon_valid_hashtype_00` | 1 | 35888 | 35888–35888 |
| `p2mr_slh_4_checks_ok` | 4 | 36632 | 36632–36632 |

#### Earlier schedule

The table below shows an earlier schedule for one input with 33 checks.
On multiple workers it ran the first check synchronously, then two groups
of 16. The current schedule can queue two groups of 16 and one final
check. The table does not measure the current schedule or predict
full-block throughput. To run the same workload, use:

```sh
for threads in 1 4; do
  PQ_BENCH_PROCESS_RSS=1 RAYON_NUM_THREADS=$threads \
    cargo bench --locked -p bitcoin-rs-consensus --no-default-features \
    --features p2mr-pqsig --bench pq_block_validation --profile test \
    -- rounds=7 max-inputs=1 max-checks=33 ml-dsa-44 falcon-512 slh-dsa-sha2-128s schnorr
done
```

These are medians in microseconds from one run per pool width on a shared
dual Xeon Gold 6138 (rustc 1.100.1, optimized test profile, x86-64 with
AVX2). Valid times cover script validation only. The earlier benchmark
included parsing in rejection times.
The last column gives the validation child's peak RSS in KiB from process
start, **including** setup. Omit `PQ_BENCH_PROCESS_RSS` to reset the peak
after setup on a host that permits writes to `/proc/self/clear_refs`.

| Scheme | Workers | Valid | Invalid first | Invalid last | Peak KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 1 | 9999 | 1577 | 12874 | 3904 |
| ML-DSA-44 | 4 | 5490 | 1934 | 6670 | 4360 |
| Falcon-512 | 1 | 2140 | 725 | 2225 | 3560 |
| Falcon-512 | 4 | 2107 | 763 | 1791 | 3852 |
| SLH-DSA-SHA2-128s | 1 | 55724 | 3849 | 66809 | 4288 |
| SLH-DSA-SHA2-128s | 4 | 15995 | 3675 | 18575 | 4452 |
| Schnorr | 1 | 3250 | 178 | 3282 | 4628 |
| Schnorr | 4 | 3446 | 173 | 3438 | 4700 |

For the CPU-cost experiment, let `t` be the larger of the valid and
last-invalid single-worker medians in microseconds. The valid single-worker
Schnorr median is 3250 microseconds. The time estimate is
`50 × ceil(t / 3250)`. Use the larger of this estimate and the draft
charge. These measurements alone do not justify a lower charge.

| Scheme | t (µs) | Time estimate | Draft charge | Charge to test |
| --- | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 12874 | 200 | 150 | 200 |
| SLH-DSA-SHA2-128s | 66809 | 1050 | 1100 | 1100 |
| Falcon-512 | 2225 | 50 | 100 | 100 |

These are **not** rule changes. The estimate mixes parsing and script
time and does not isolate CPU cycles. Even the proposed test charges
are below each signature's byte contribution. To bound aggregate CPU cost,
evaluate a separate block work limit against mixed blocks and slower
machines before proposing any consensus limit. These measurements do not
establish a portable speedup or a worst-case memory bound.

### Alternative leaf version

The draft reuses `0xc0` and assigns `0xd0` through `0xd8` to its checks.
A separate leaf version could keep the new operation table, larger stack
elements and digest domain out of existing tapscript. The leaf version
already contributes to the TapLeaf commitment. A new specification would
still need to assign the version and bind each signature scheme, without
assuming that BIP 342 key-version values are available. It would need new
construction, spending and policy vectors. An older verifier accepts a
committed unknown leaf version without checking the signatures. Thus a
version change does not protect funds if a wallet starts using that leaf
before enforcement. This experiment keeps both rules together and does
not allocate a version or activate a new spending path.

### Independent verifier comparison

The test emits the six raw signatures with a published digest from the
[pinned draft vectors](../testdata/consensus/vectors/pq-vector-provenance.md).
For each key, message and signature, it flips the low bit of one byte at
a time. The zero-based offsets are `0`, `length // 2` and `length - 1`.
The checker requires all six originals and all 54 mutations exactly once,
in any order.

To reproduce the corpus fingerprint from the vectors, encode the vector ID,
decimal key version and verdict as ASCII. Append one space after each
field. Use `1` for an original and `0` for a mutation. Append the raw key,
32-byte digest and signature without the optional hash-type byte. Compute
the SHA-256 hash of each record. Sort the 60 binary hashes in byte order
and compute the SHA-256 hash of their concatenation.

Run the comparison from the workspace root:

```sh
set -o pipefail
BITCOIN_RS_PQ_ORACLE=1 cargo test --locked -p bitcoin-rs-consensus \
  --no-default-features --features p2mr-pqsig --lib \
  script::pq::tests::one_changed_key_message_or_signature_bit_fails_each_valid_signature \
  -- --exact --nocapture | python3 scripts/check_pq_verifiers.py
```

The script uses OpenSSL with ML-DSA and SLH-DSA support and a separate
[Falcon v1.2](https://falcon-sign.info/falcon.pdf) verifier. The latter
implements algorithms 3, 16 and 18 with integer polynomial multiplication
and Python's SHAKE-256. Repeat with the features
`p2mr-pqsig,fn-dsa-vrfy/no_avx2` to force the scalar path. To use the
draft's library instead, append `--liboqs /absolute/path/to/liboqs.so` to
the Python command. This requires a trusted liboqs 0.16.0 build with all
three algorithms. Missing algorithms, version differences, incomplete
output and disagreements fail the comparison.

[FIPS 206 planning](https://csrc.nist.gov/presentations/2025/fips-206-fn-dsa-falcon)
describes changes including little-endian encoding, pure and prehashed
messages, key binding and an additional norm limit. Do not reinterpret the
draft's padded round-3 signatures as FN-DSA. A new rule requires its own
specification pin, domain and positive and negative vectors.

## Circuit breaker: soft mode to hard mode

This section specifies the proposed design boundary. It adds no runtime
breaker, trigger authority, quantum detector, or activation parameters.
The target is a prepared transition into stricter spending rules when an
emergency justifies it.

### Mode semantics

PQ output rules must already be active before an output is described as PQ
protected. Emergency activation is a later restriction on legacy use.
Soft mode never means accepting an unchecked PQ signature.

| State | PQ outputs | Legacy outputs | Transition condition |
| --- | --- | --- | --- |
| `SOFT` | Full PQ authorization on every usable path | Existing permitted operations remain available | A valid activation schedule or event is adopted. |
| `ARMED` | The same full PQ authorization | Soft-mode rules continue until the boundary | The candidate block reaches the specified activation boundary. |
| `HARD` | The same full PQ authorization | The predefined restrictions apply | No discretionary reset or rule relaxation. |

`ARMED` is the pending activation state, not a third authorization regime.
For the same predecessor context, a soft-fork design requires
`V_hard` to be a subset of `V_soft`, and `V_soft` to be a subset of
`V_Bitcoin`. A mode name does not change this requirement.

Define the mode of candidate block `B` from the adopted rule profile,
`parent(B)` ancestry, and the candidate height.
Identical inputs must produce identical modes on every implementing node.
An on-chain event takes effect at a specified descendant boundary.
It must not change the interpretation of the block that contains it.
[BIP9][bip9] provides the relevant ancestor-based deployment pattern.
It does not provide a quantum-risk detector.

### Detection and immediate local protection

Use anomaly detection to raise alerts and preserve evidence.
Local service protection can act immediately under the operator's policy.
For example, a wallet can pause signing or a service can pause outgoing
payments. Bitcoin-RS can expose observations to that external consumer.
Signing remains outside the node under the [wallet contract][wallet].

Local admission or mining exclusions remain policy decisions.
They do not authorize rejection of otherwise consensus-valid received blocks.
A local service pause also cannot prevent another party from spending an
output whose authorization it can satisfy.

| Signal | Permitted automatic use in this design | Consensus limitation |
| --- | --- | --- |
| Unusual spends or dormant-output movements | Alert and apply local service policy | The movement does not prove theft or identify how a signature was produced. |
| Research publications or quantum-hardware announcements | Inform human risk assessment | Sources and interpretation are not committed chain data. |
| Local mempool, peer, clock, or model observations | Alert and preserve diagnostics | Honest nodes can observe different inputs. |
| A specified chain-derived activation predicate | Apply the predetermined transition | The predicate, evidence format, and trust assumptions must be adopted first. |

A normal valid ECC signature does not identify the method used to produce it.
The [P2PK research issue][p2pk-issue] already separates exposure, movement,
and proof of theft. A cryptographic challenge could prove a defined
capability under its assumptions. It would not by itself identify quantum
hardware or justify every proposed restriction.

Do not let a web feed, local anomaly score, or runtime administrative flag
change block validity. Such a change would make the same chain depend on
each node's observation history.

### Manual decision with automatic enforcement

Choose coordinated manual activation for the first design.
Automate detection and execution at the agreed boundary.
This avoids assigning a new standing emergency authority to a key holder.

For the first isolated prototype, fix the height in the experiment profile
before the run. All participating nodes must use the same profile.
An actual risk-driven activation needs a coordinated activation release or a
separately adopted chain-derived activation mechanism.
Preinstalled hard-mode code reduces implementation work during an incident.
It does not make a locally changed activation setting a network decision.

Specify the exact hard-mode rules, affected output classes, network identity,
and activation boundary. Operators must be able to inspect those facts.
The activation must affect future validation only.
It does not undo spends already accepted before the boundary.

Existing miner signaling can report readiness under a specified deployment.
It does not measure quantum capability. Its thresholds and delay must not be
presented as a ready-made emergency response.
Detection, coordination, trigger inclusion, and activation each add delay.
A block-height boundary also has no guaranteed wall-clock arrival time.
The design cannot promise containment before the first loss.

### A remote trigger without another release

If the requirement is a remote manual switch that preinstalled clients obey,
a preauthorized quorum certificate can supply an activation event.
That mechanism adds a consensus authority. It requires explicit adoption of
that trust model and is not the default Bitcoin-compatible recommendation.

The certificate may select only the one predefined stricter transition.
It must not install arbitrary code, change coin ownership, choose new
cryptographic parameters, or relax hard-mode rules.
Fix membership, quorum, network and ruleset binding, canonical encoding,
replay handling, conflict rules, verification limits, and activation delay.

The authorization must survive the threat that motivates the breaker.
Do not rely solely on ECC credentials for a quantum emergency trigger.
PQ-authenticated independent approvals can implement a quorum policy.
That does not require or establish a PQ threshold-signature protocol.
A hybrid authorization must require its PQ component.

Commit an accepted event to the chain before it affects consensus.
Receiving a certificate from an API or peer is insufficient.
Its authentication proves that the designated authority approved activation.
It does not prove that the authority's scientific assessment is correct.

### Fully automatic consensus activation

A fully automatic global switch requires a separately specified predicate
that all validators can evaluate from the same chain evidence.
The predicate must be deterministic, bounded, and reproducible during replay.
The trigger must also remain admissible before hard mode begins.

No such quantum-capability predicate is defined by this assessment.
A deterministic unusual-spend threshold is not automatically sound evidence
of quantum compromise. Normal activity can satisfy an ill-chosen threshold.
The resulting restriction could prevent legitimate spending.

Add an automatic consensus trigger only after its evidence and failure cases
are independently reviewed. Automatic local alerts can exist before that
work is complete. They must not be labeled automatic network protection.

### Hard mode must constrain authorization

Requiring a legacy spend to create a PQ output is insufficient after its
legacy secret is compromised. Any holder of that secret can choose a new
PQ destination. A secure destination does not establish legitimate source
authorization.

For each protected class, hard mode must require previously bound PQ
authorization, a specified rescue condition, or rejection of unsupported
legacy spends. A rescue must still satisfy old rules if soft-fork
compatibility is required. A freeze affects legitimate owners too.

Prefer actual migration into protected outputs during soft mode.
A binding first created after the old authorization becomes forgeable does
not, by itself, identify the original owner.
Do not infer universal recovery from [BIP361][bip361]; its coverage remains
unresolved. Specify treatment of change, coinbase outputs, and recovery
paths so that hard mode has a defined continuing transaction model.

### Reorganizations, restart, and reset

Make escalation monotonic along descendants of a given activation history.
Do not implement consensus mode as a permanent local "ever activated" flag.

A reorganization can remove a chain-derived activation event.
Recompute mode from the replacement ancestry, as [BIP9][bip9] requires for
deployment state. A newly synchronized node and an existing node must agree.
Report a reorg-driven mode change explicitly.
An independent local service pause may remain latched until an operator
acknowledges it. That local latch must not change block validity.

Making consensus activation irreversible across arbitrary reorganizations
would require another finality or checkpoint assumption.
Do not introduce that assumption through the breaker implementation.
Reopening permanently frozen outputs also requires the compatibility review
in the recovery section below; it is not an ordinary reset button.

### Implementation and evidence boundary

The current [deployment owner][deployment] supplies branch-aware state.
The consensus owner defines mode-dependent validity.
Admission and mining must use the next candidate block's mode.
Revalidate affected mempool entries and templates when that mode changes.
Key script-execution reuse by every relevant rule flag.
The [validation contract][validation] and [synchronization contract][sync]
remain authoritative for those boundaries.

Monitoring has no mutation authority over chainstate or consensus parameters.
Keep its work bounded and outside authoritative validation locks.
Do not create another UTXO set or global synchronization controller.
Reject unsupported validation-engine combinations for the experiment.
Replay, restart, and snapshot paths must preserve the adopted profile and
derive the same mode as ordinary block validation.

The experiment must show agreement despite different local alerts, correct
activation boundaries, reorg removal of a trigger, and restart equivalence.
It must also show that hard mode continues to accept valid protected spends
while rejecting the specified unsupported legacy class.
No such execution evidence is established by this documentation change.

## What can be mandatory

The classifications below follow from the validity-set test above.
They are design conclusions, not claims of implemented migration rules.

| Intended requirement | Feasibility | Limit |
| --- | --- | --- |
| Require PQ authorization for a newly defined output | Soft fork is possible | Older nodes do not independently check the new proof. |
| Disallow specified vulnerable new outputs after a height | Soft fork is possible | The rule needs an exact output definition, including change and coinbase treatment. |
| Restrict legacy spends after a deadline | Soft fork is possible | Every permitted spend must still satisfy the old rules. Owners can lose access. |
| Make Bitcoin-RS enforce a future schedule | Implementable for adopting clients | Operators can choose another release or another rule set. |
| Make an unchanged node accept a block its rules reject | Not possible through a soft fork | Its validation rules must change. |
| Guarantee adoption of a later hard fork | Not possible from repository code | Adoption and a possible chain split remain external coordination questions. |

[BIP9][bip9] supplies activation inputs to software that implements the new
rules. Miner signaling does not update other software.
The [Bitcoin developer guide][fork-guide] selects the chain with the most work
from chains that pass local validity checks.
More work does not make an invalid block valid.

An isolated stricter node also needs a source of blocks that satisfy its rules.
Without such blocks, it can stop advancing.
Local enforcement alone does not establish a viable network fork.

### A scheduled hard fork

A release can contain a soft-fork rule for one height and incompatible rules
for a later height. Installing that release adopts both schedules.
Nodes that never install it retain their old rules.
The first upgrade cannot provide their consent to the second.

If the later change only constrains an extension point that old nodes already
accept, it can remain another soft fork. Its label does not determine the
classification; accepted blocks do.

An expiration rule can pressure operators to replace software.
It cannot select their replacement rules or guarantee continued chain
progress. Operators can reject the expiration, change it, or stop.
This is why a deliberate halt is rejected as the migration design.

### Freeze first, recovery later

An unconditional freeze removes spends from the accepted set.
Allowing one of those spends later is a relaxation relative to clients that
enforce the freeze. That change is a hard fork relative to those clients,
even if pre-freeze clients would accept the spend.

An exit already encoded in the original rules has a different result.
Using that exit does not violate those rules.
A note promising future recovery does not encode such an exit.
Compare every proposed stage against all relevant deployed rule sets.

A rescue that preserves soft-fork compatibility with a legacy output must
retain the authorization that old nodes require and add restrictions.
Replacing a required ECDSA signature with an unrelated PQ signature alone
does not meet that condition.

After compromise of a key assumption, possession of the same recovered key
does not distinguish the original owner from another holder.
Recovery needs additional evidence, such as an earlier commitment or a
different secret that remains protected.
A hard fork alone does not supply that evidence.
Do not promise universal recovery of dormant or lost outputs.
The existing [P2PK research issue][p2pk-issue] also separates exposure from
proof of theft.

## Evidence required before an experimental implementation claim

The existing tests are:

- [Taproot spend rules][taproot-tests] cover complete spends, activation,
  wrapped witness behavior, and `OP_SUCCESS` ordering.
- [BIP9 tests][bip9-code] cover activation windows and candidate signaling.
- [Deployment tests][deployment] cover history and branch-specific signaling.
- [Standardness tests][standardness-tests] reject undefined witness inputs.

A PQ experiment must add independent evidence for the new behavior.
The required results are:

1. Pinned cryptographic vectors and an independent verifier agree on accepted
   and rejected encodings and signatures.
2. A block accepted under the experimental rules also passes the old Bitcoin
   rules in an unmodified reference implementation.
3. Activation boundaries and reorganizations select the correct rule state.
   Inactive operation retains existing Bitcoin behavior.
4. Supported validation engines enforce the same rule. Unsupported experiment
   combinations fail before the node opens normal operation.
5. A valid experimental spend passes the intended wallet, admission, mining,
   block-validation, and restart path on an isolated network.
6. Measured full-block costs support explicit CPU, memory, and byte bounds.
   Measurements identify hardware, build profile, and algorithm parameters.
7. Any legacy restriction has a separate compatibility matrix for owners,
   recovery eligibility, and clients from each migration stage.
8. Circuit-breaker state is identical for the same profile and ancestry,
   despite different local alerts. Activation, reorg, and restart preserve
   that result without reusing a weaker validation outcome.

Status of each result for the regtest experiment of issue #1896 (the #1896
entries in the [BIP adoption policy](policies/bip-adoption.md)). Its rule
profile has no activation boundary: it is active from the genesis block. The
wallet path is out of scope, because the [wallet contract][wallet] keeps keys
and signing in external processes.

1. Partly established. The verifiers pass pinned NIST ACVP subsets and the
   vectors of a third-party draft. The
   [independent comparison](#independent-verifier-comparison) covers six valid
   signatures and 54 mutations, not every encoding. A Falcon-512 spend signed
   with `fn-dsa-sign` 0.3.0 passes, and a changed signature fails. That signer
   has the same author as the verifier and shares its `fn-dsa-comm` crate, so
   it is not an independent check.
2. Established. The evidence is only the blocks in the process test file
   `bin/bitcoin-rs/tests/bip360_p2mr.rs`. Their P2MR spends use ML-DSA-44,
   SLH-DSA-SHA2-128s, padded Falcon-512, and BIP 340 Schnorr leaves.
   Unmodified Bitcoin Core 31.1 accepts the signed blocks, including one
   built from a bitcoin-rs template. The tests submit changed signatures
   for all three post-quantum schemes. Core and the default profile accept
   the proposals. The experimental profile rejects the proposals and
   blocks before and after a restart. The build without the verifiers
   accepts blocks with changed signatures, as Core does.
   Core does not know witness version 2, so this result does not check the
   post-quantum rules (see item 1).
3. There is no activation boundary to test. Regtest node tests cover
   reorganization and restart under the profile. A heavier branch whose first
   block has a forged post-quantum signature in a P2MR leaf stops the
   reorganization at that block. The old tip, the UTXO set, and the block log
   stay unchanged, and the forged block has no undo record. The followers
   receive connect events only for the restored blocks of the old branch. The
   default profile accepts the same branch. With the default profile, the node
   accepts a P2MR spend that the profile refuses.
   A second branch connects a valid P2MR spend before the forged signature.
   The node keeps that block as its durable tip. It invalidates the failed
   block and its descendants. After restart, the UTXO hash, coin statistics
   and durable head match the committed prefix.
   The test `a_heavier_branch_with_a_forged_post_quantum_signature_leaves_the_old_tip` in `crates/node/src/state.rs` covers this branch and the restart check.
   In the process test file,
   the default profile and the default build accept each block that Core
   connects.
4. Established for startup. Only the native engine enforces the profile.
   Startup refuses the profile with the `kernel` engine, on each network
   other than regtest, and in a build without the post-quantum verifiers.
5. Partly established. Regtest node tests cover block validation and restart
   for P2MR spends, and block validation for a post-quantum signed spend. They
   also cover admission and mining of P2MR and post-quantum signed spends. The
   process test file covers these paths with node processes:
   - Two tests restart the node after blocks with post-quantum signed spends.
   - One test sends signed ML-DSA-44, SLH-DSA-SHA2-128s, and padded
     Falcon-512 spends with `sendrawtransaction` and mines them from
     `getblocktemplate`. After restart, the tip and all three new outputs
     remain. All three original outputs stay spent.
   - Before admission, the test changes one signature bit in each spend.
     Each changed spend must fail on its own. The mempool stays empty and
     the original output stays unspent.
   - The default profile and Core refuse the valid ML-DSA-44 spend with the
     same reply, `bad-txns-nonstandard-inputs`.
   - A loopback peer sends a changed signature for each scheme. After the
     node admits a separate valid spend from that peer, only that spend is
     in the mempool. The peer then sends the original three spends. Each
     keeps the same transaction ID as its changed version. The test reads
     back the full transaction, including the witness, and compares it
     with the signed bytes.

   The peer test covers admission, not forwarding to a second peer. The
   wallet path is not covered.
6. Partly established. One host measured the script validation time and the
   peak memory of full blocks
   ([measurement](#measured-script-validation-of-full-blocks-on-one-host)).
   The time does not include parsing, coin access, or commit. The memory
   includes parsing, but not coin access or commit. Neither gives a bound for
   other hardware.
7. Not applicable. The experiment adds no legacy restriction.
8. Not applicable. The experiment has no circuit breaker.

The isolated regtest experiment for issue #1896 checks draft PQ signatures
in P2MR leaves. The commitment and verifier experiment runs on regtest
and does not activate new rules on public networks. It is not a migration
deployment. Legacy sunsets and any hard fork require separate decisions.

[baseline]: https://github.com/gosuda/bitcoin-rs/tree/8ac057ac9935615080b028c166a4a38328b9cf91
[bips-snapshot]: https://github.com/bitcoin/bips/tree/c597d68e983096f623817c9feb1692d46722eb89
[interpreter]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/crates/consensus/src/script/interpreter.rs
[eval]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/crates/consensus/src/script/eval.rs
[checker]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/crates/consensus/src/script/checker.rs
[bip9-code]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/crates/consensus/src/bip9.rs
[deployment]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/crates/chain/src/chain/deployment.rs
[standardness]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/crates/mempool/src/standardness.rs
[kernel]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/crates/consensus/src/kernel.rs
[wallet]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/docs/contracts/wallet-facing.md
[adoption]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/docs/policies/bip-adoption.md
[validation]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/docs/contracts/validation-default.md
[verify-block]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/crates/consensus/src/verify_block.rs
[sync]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/docs/contracts/synchronization.md
[taproot-tests]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/crates/consensus/tests.rs
[standardness-tests]: https://github.com/gosuda/bitcoin-rs/blob/8ac057ac9935615080b028c166a4a38328b9cf91/crates/mempool/tests.rs
[p2pk-issue]: https://github.com/gosuda/bitcoin-rs/issues/1625
[bip141]: https://github.com/bitcoin/bips/blob/c597d68e983096f623817c9feb1692d46722eb89/bip-0141.mediawiki
[bip341]: https://github.com/bitcoin/bips/blob/c597d68e983096f623817c9feb1692d46722eb89/bip-0341.mediawiki
[bip342]: https://github.com/bitcoin/bips/blob/c597d68e983096f623817c9feb1692d46722eb89/bip-0342.mediawiki
[bip360]: https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0360.mediawiki
[bip361]: https://github.com/bitcoin/bips/blob/c597d68e983096f623817c9feb1692d46722eb89/bip-0361.mediawiki
[bip9]: https://github.com/bitcoin/bips/blob/c597d68e983096f623817c9feb1692d46722eb89/bip-0009.mediawiki
[bip360-vectors]: https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0360/ref-impl/common/tests/data/p2mr_spending.json
[bips-2294]: https://github.com/bitcoin/bips/pull/2294
[bips-2382]: https://github.com/bitcoin/bips/pull/2382
[bips-2388]: https://github.com/bitcoin/bips/pull/2388
[pq-statement]: https://delvingbitcoin.org/t/joint-statement-on-post-quantum-signature-prioritization/3166
[fork-guide]: https://developer.bitcoin.org/devguide/block_chain.html#consensus-rule-changes
[fips204]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
[fips205]: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
[nist-pqc]: https://csrc.nist.gov/projects/post-quantum-cryptography
