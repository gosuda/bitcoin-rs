# Experimental BIP352 public scan material

`getblocktweaks` returns public BIP352 scan data for one applied block. The
authenticated JSON-RPC method reads a saved index row. It does not read the
block body or undo record at query time. The receiver keeps the wallet keys
and performs ECDH and payment discovery locally.

## Enable the index

Build with `cargo build --locked -p bitcoin-rs --features silent-payments`.
Start the node with `--silent-payments`, set `BITCOIN_RS_SILENT_PAYMENTS=true`,
or use `silent_payments = true` in TOML. The option is off by default.
Without the build feature, the node rejects the option before opening node
data. You do not need `--txindex`, a script index, compact filters, or REST.

Use an unpruned data directory. The node rejects both active pruning and
previously pruned stores. Turning off pruning does not restore lost history.

On first use, the index worker backfills one row per block from genesis
through the applied tip. Allow time and disk space for this work. The worker
saves its progress as a height and block hash, independently of txindex.
After a restart, it resumes after the last matching block. Disabling the
option stops indexing and disables the RPC without deleting the rows.
When you enable it again, the worker checks the saved chain and resumes indexing.

After a reorganization, the worker removes rows from the old branch and
indexes the replacement blocks. Until the saved tip matches the applied tip
in **both height and hash**, even a request for an older block is unavailable.
The RPC never falls back to computing the result from undo on demand.

## RPC usage and publication

Send one positional or named `block` parameter: an applied-chain height or
a block hash. The RPC rejects unknown or extra parameters. It accepts no
ranges, subscriptions, wallet keys, or interest filters.

```json
{"jsonrpc":"2.0","id":1,"method":"getblocktweaks","params":{"block":850000}}
```

The result contains `height` and `hash` for the selected block, `tip_height`
and `tip_hash` for the applied tip, `taproot_active` at the selected height,
and `transactions`. Each transaction contains its display `txid`, a compressed
33-byte `tweak` in hex, and all candidate `outputs`. Each output contains
`vout` and the 32-byte hex `output_key`. Dust and duplicate candidates remain.

A successful `"transactions": []` means the block has no eligible transactions.
This includes blocks before Taproot activation. Missing inputs or incomplete
index coverage never produce an empty or partial success. A candidate proves
neither ownership nor unspentness. Verify it against the full transaction,
its block, and subsequent spends.

| Condition | RPC outcome |
| --- | --- |
| Unknown hash | `-5` |
| Stale/header-only hash or height above the applied tip | `-8` |
| Index not caught up, row for a different block hash, missing applied tip, or incomplete ancestry | `-1` (unavailable) |
| Query budget exhausted | `-1` (`query budget exhausted; retry`) |
| Chain transition in progress, recovery, or tip change during the request | `-1` (unavailable) |
| Missing row within indexed coverage, corrupt row, inconsistent Taproot activation in a row, or storage read failure | `-32603` (internal details withheld) |
| Runtime disabled / feature absent / initial block download | `-32603` / `-32601` / `-10` |

The RPC selects the block against one applied tip. Ancestry lookup allows
at most 4,096 fallback parent hops. The index reader checks the saved tip
and the requested row in one snapshot. After rendering the JSON, the RPC
checks the applied tip and recovery state again without waiting for a chain
transition. The chain can change after this check. Keep block hashes and
rewind your scan to the common ancestor after a reorganization.

## Historical inputs and limits

The worker uses the authenticated block body and committed input data.
For historical backfill it reads retained bodies and native undo under a
history lease. Genesis needs no undo. For a spend of an earlier output in
the same block, the worker uses that block's transactions. It needs the
exact previous output for every input, even if the funding transaction
predates the wallet. Neither today's UTXO set nor txindex can replace this
history.

If required history is missing, backfill stops at the gap. Restore or
replay the missing history before relying on this RPC. For a snapshot,
historical inputs must be available from archived validation. Retrying a
query does not repair missing data or bypass a resource limit.

The worker limits block bodies to 4,000,000 bytes and bounds historical
undo reads by the block's contents. The [BIP352 codec](../crates/index/src/silent_payments.rs)
limits the combined previous-output scripts to 64 MiB per block. A valid
block can exceed a limit and prevent the index from catching up. Use
another complete source in that case. The separate 64 MiB undo read limit
for `getblock` verbosity 3 and `/rest/spenttxouts` applies to those
[retained-input queries](contracts/external-api.md#retained-block-inputs),
not to `getblocktweaks` requests. These limits do not bound heap use or
JSON size.

The codec uses [BIP352 and its reference vectors](https://github.com/bitcoin/bips/blob/c597d68e983096f623817c9feb1692d46722eb89/bip-0352.mediawiki)
at `c597d68e983096f623817c9feb1692d46722eb89` (BIP352 1.1.3). The
[WIP server specification](https://github.com/silent-payments/BIP0352-index-server-specification/blob/dc705a055e72024e332e232cf038c96afd42d50e/README.md)
is pinned separately to `dc705a055e72024e332e232cf038c96afd42d50e`.
The codec determines eligibility, aggregates keys, selects the lowest
serialized outpoint among all inputs, hashes the inputs, and preserves
candidate output indices. It requires consensus-validated transactions and
exact previous-output scripts in input order. It does not execute consensus
scripts or authenticate caller-supplied previous outputs.

## Evidence and interoperability

[Vector provenance](../testdata/projection/data/bip352-public-scan-fixture.md)
records the codec's 32 receiving-vector projections and pinned Python
reference run. The `bin/bitcoin-rs/tests/silent_payments.rs` process test
uses a signed mature P2PKH spend with three P2TR candidates. It checks
the exact tweak and outputs over authenticated HTTP without txindex,
including historical reads, a reorganization, and a restart. The
`bin/bitcoin-rs/tests/block_inputs.rs` case checks a block with 12,500 P2TR
outputs through `getblock` verbosity 3, spent-output REST, and `getblocktweaks`.
These tests do not establish complete mainnet coverage, backfill cost,
query performance, or funded wallet discovery.

A recorded standalone REST probe ran unmodified [BlindBit Oracle](https://github.com/setavenger/blindbit-oracle/blob/f9ab7fd8bc35467c492324f743ba1b69049a2bb6/internal/server/README.md), pinned to `f9ab7fd8bc35467c492324f743ba1b69049a2bb6`, through existing REST with no native tweak feature or runtime option. Oracle consumed `/rest/chaininfo.json`, `/rest/blockhashbyheight/101.bin`, `/rest/block/<hash>.bin`, and `/rest/spenttxouts/<hash>.bin`. Its `/tweaks/101` published the confirmed block hash and a nonempty tweak matching the independently expected value. The recorded configuration, logs, and response were stored in `target/process-harness/e2e/run-*/blindbit*`, and the pinned binary passed the REST probe on 2026-10-16 under WSL/Linux (Go 1.25.0, Rust 1.99.0) with SHA256 `0d386c6920ed3582c38b9f541cf9e57c761e3c9979c63f07193ad42af6bde4f4`. The Oracle runner is not part of the active tests. Reproduce the recorded probe from its immutable historical checkout (Go and a C compiler required):

```sh
git clone https://github.com/setavenger/blindbit-oracle target/consumer-evidence/blindbit-oracle
git -C target/consumer-evidence/blindbit-oracle checkout --detach f9ab7fd8bc35467c492324f743ba1b69049a2bb6
go -C target/consumer-evidence/blindbit-oracle build -o ../blindbit-oracle-bin ./cmd/blindbit-oracle
git worktree add --detach target/consumer-evidence/l1-rest 12116e7390fc88d3f3dcbe570f051152c864716b
BLINDBIT_ORACLE="$PWD/target/consumer-evidence/blindbit-oracle-bin" cargo test --manifest-path target/consumer-evidence/l1-rest/Cargo.toml --locked -p bitcoin-rs --no-default-features --features fjall --test silent_payments_interop -- --ignored
```

This probe covered only the REST-to-sidecar path, not the native index or
RPC. The probe spent a P2PKH output and created a P2TR candidate. It did not generate a wallet-derived Silent Payment.
The sidecar still depends on the REST input limits. Oracle's wallet-facing
API prefers gRPC. Its legacy `block_identifier`/`index` shape also differs
from the WIP specification, which the native RPC does not implement.
Interoperability with an unmodified wallet and any cost benefit over existing
APIs remain unverified. The [ecosystem inventory](api/ecosystem-compat.toml)
classifies this extension as experimental.

The node stores no wallet secrets, address subscriptions, or per-user scan
history in the index. Height queries and network or query logs can still
reveal wallet birthdays and access patterns.
