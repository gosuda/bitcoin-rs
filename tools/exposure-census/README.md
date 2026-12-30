# Offline public-key exposure census

`exposure-census` counts unspent outputs and integer satoshis by output type,
exposure level and source at one block height and hash. It implements the
informational BIP 362 v0.8.1 draft. [Research issue #1894](https://github.com/gosuda/bitcoin-rs/issues/1894)

## Run the regtest reference

Run from the repository root. The Linux measurement command prepares the
genesis-to-200 block export, runs the CLI against it and the original Core v2
snapshot, writes the deterministic census to stdout and writes resource measurements
to stderr.

```sh
cargo test --locked -p bitcoin-rs-exposure-census
cargo build --locked -p bitcoin-rs-exposure-census
python3 tools/exposure-census/measure-regtest.py \
  > target/exposure-census-regtest200.json \
  2> target/exposure-census-regtest200.metrics.json
```

The script stops the census process and exits nonzero after `--timeout-seconds` (default: 600 seconds).

Compare the report's `hash_serialized_3` with the commitment recorded by
Bitcoin Core v31.1. Run the same fixture with only the snapshot to see how the
available history affects classification. [Core fixture and provenance](../../testdata/storage/fixtures/core-v2/README.md)

```sh
target/debug/exposure-census --network regtest --height 200 \
  --block-hash 385901ccbd69dff6bbd00065d01fb8a9e464dede7cfe0372443884f9b1dcf6b9 \
  --snapshot testdata/storage/fixtures/core-v2/core200.dat --snapshot-format core-v2
```

## Observe a local regtest node

Build the census as above. Supply one line of local regtest RPC authentication
(`user:password`) to the observer on standard input. Do not put it in arguments
or in a shell command, where history can retain it. Store the line in an
owner-only file outside the repository and replace the path in this example:

```sh
python3 tools/exposure-census/observe_regtest.py \
  --rpc-port 18443 --binary target/debug/exposure-census \
  --dormant-blocks 144 --burst-outputs 3 < /path/to/regtest-rpc-auth
```

Each successful run writes a Prometheus text exposition with nine gauge
samples to stdout. Schedule the observer outside the node. Replace the
collector's file only on success. Monitor sample freshness separately.
If a read or replay fails, or if the tip, mempool sequence or membership
changes, the observer writes nothing to stdout. It compares endpoints,
not an atomic RPC snapshot. It cannot detect a change that restores every
observed value between reads. It starts from genesis on every run, so the
next successful collection reflects the active branch after a reorg.

`bitcoin_exposure_height` records the replay tip height.
`bitcoin_exposure_at_rest_outputs` and `bitcoin_exposure_at_rest_sats` count
confirmed `EXPOSED_AT_REST` outputs. For each source `tip` and `mempool`,
`bitcoin_exposure_dormant_p2pk_<source>_outputs` and
`bitcoin_exposure_dormant_p2pk_<source>_sats` count direct P2PK outputs spent in
the tip block or confirmed outputs spent by pending transactions at the next
block height. `bitcoin_exposure_dormant_p2pk_<source>_burst` is 1 when that
source's output count reaches the configured burst threshold. The example counts
spends at least 144 blocks old and uses a threshold of three outputs. These are
operator choices, not evidence of theft. No signal changes transaction
admission, mining or consensus.

The driver connects only to loopback. It accepts at most height 100,000,
256 MiB of block hex lines and 10,000 transactions in 32 MiB of mempool text,
and refuses a regtest node whose `getdeploymentinfo` `script_flags` activate
`P2MR` or `P2MR_PQSIG`.
`--timeout-seconds` sets one time budget for all RPC calls and the replay
(default: 120 seconds). For offline replay, pair `--blocks`
with `--dormant-blocks N --mempool FILE` on the census command. Supply one
`txid raw-transaction-hex` pair per line in any order, or an empty file.
Treat these files as sensitive. The optional `dormant_p2pk` report contains
only aggregate counts and satoshis by source.

## Supply a chain and a snapshot

- Supply a read-only export from a previously validated active chain. Put one
  raw block in hex per line, starting with the network genesis and ending at
  the requested anchor, inclusive. `--blocks -` reads stdin. An archival node
  can export each height with `getblockhash` and `getblock <hash> 0`. Obtain the
  height and expected hash independently. The CLI checks genesis, parent links,
  transaction Merkle roots, witness commitments and the final hash. The source
  node supplies historical consensus validation, including scripts and proof of work.
- `--rule-profile` defaults to `bitcoin` (`RuleProfile::BITCOIN`) and refuses
  the regtest `bip360-p2mr-v0.13.0-pqsig` profile before opening any inputs or
  scratch database, because BIP 362 v0.8.1 specifies pre-BIP-360,
  pre-post-quantum disclosure rules.
- During replay the tool uses the storage crate's block-change, spent-output and
  coin contracts in a fresh temporary database. This preserves prevouts spent
  earlier in the same block and excludes the genesis reward from the UTXO set.
  Disclosure extraction includes genesis and spendable and unspendable output
  scripts. Each surviving outpoint contributes to one final row.
- Replay computes `hash_serialized_3`. Pass `--utxo-hash <hash>` to check it
  against the validated node at the same block. With `--snapshot <file>` the
  aggregate comes from the supplied snapshot after its commitment is matched
  to the reconstructed state. A wrong anchor, commitment, missing block, missing
  prevout or extra block stops the run before it emits a report.
- The default snapshot format is bitcoin-rs native v4. For a native snapshot
  without blocks, supply its independently obtained `--utxo-hash`, network,
  height and block hash. Native v4 does not encode the network. Core portable
  v2 uses the [existing compiled network anchors](../snapshot/README.md).
  For height 975,019 use block replay or a matching native v4 snapshot from
  an isolated validated node. Leave production nodes at their current tip.
- Snapshot-only mode first records keys visible in the surviving outputs. It
  then reads the same committed state again to classify them. Positive evidence
  can establish direct or historical exposure. Missing history leaves other
  hash-committed outputs undetermined.
- Put `--scratch-dir` on a filesystem with space for reconstructed coins and
  derived matches. Each invocation creates a unique child directory. A new run
  starts from its inputs. All input checks finish before the CLI writes JSON.
  After a hard kill, the temporary child directory can remain.

## Pinned rules and verification

The [draft](https://github.com/duncan0k/bips/blob/368072350c18c441693c096ec2b9e94089262413/bip-0362.md)
owns the four levels. The [reference implementation](https://github.com/duncan0k/pubkey-exposure-classification/tree/735bb6fc7022ef3f644e7b27fe92083ddb5e60b7)
specifies parsing conventions where the draft leaves a choice. The Rust test
reads the unmodified CC0 [reference vectors](../../testdata/exposure-census/bip362-v0.8.1.json),
SHA-256 `625d77388e292d5c11cb607824277b0bdfbf6031e76b16ff06ad2bd28b9edc9a`.
It checks all 14 script, 20 history, 75 classification and 36 extraction
vectors, including raw evidence, follow-on classifications and pre-activation flags.
For the Python comparison, run `python3 -I -B exposure_classification.py` in a
checkout of the reference revision with `bip-0362.md` from the pinned draft
beside the program.

The classifier checks curve points, six SEC encodings for each published
x-coordinate, P2SH/P2WSH commitments and P2MR leaf and intermediate branch
hashes. A confirmed spend of the exact hash-committed script also supplies
evidence for P2PKH, P2WPKH, P2SH and P2WSH. P2MR needs a revealed path. The
supported networks use the draft's pre-BIP-360 rules and set the P2MR flag.
No deployed type qualifies for `NOT_EXPOSED` in this revision. Mempool,
stale-chain and off-chain disclosures are outside the census. A change of
active chain can change the result even when an observer retains an old key.

## Compare height 975,019

```sh
target/debug/exposure-census --network mainnet --height 975019 \
  --block-hash 0000000000000000000158c9898f947463d71d98c97f1dad1639e25114a1dae6 \
  --blocks /archive/mainnet-through-975019.hex --scratch-dir /research/work \
  --legacy-tables /research/btc-exposure-index/tables > census-975019.json
```

The draft result derives its own history. The optional `legacy` section applies
the earlier census rules and identifies its reused upstream disclosure evidence.
It verifies the byte length and SHA-256 of the three immutable, sorted
membership tables before using them. Supply the tables from the published
archive or reproduce them with the pinned upstream scanner. Keep them
immutable throughout the run. The older result includes structural exposure
by shape, restricted bare multisig, and the union of two tables for P2SH.
The delta is against the upstream binary exposed count and amount. The draft
result has its own four-level distribution. [Extraction rules §§5.5 and 10](https://github.com/duncan0k/btc-exposure-index/blob/2a0f4b053cad2ae3dc101a4e4c154ac2b4706f25/docs/extraction-rules.md) · [Published comparison data](https://github.com/duncan0k/btc-exposure-index/blob/2a0f4b053cad2ae3dc101a4e4c154ac2b4706f25/results/975019/utxo-census-stats.json)
