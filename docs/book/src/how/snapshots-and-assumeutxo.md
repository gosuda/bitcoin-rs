# UTXO snapshot export and offline block replay

The node runs one canonical chainstate. Bootstrap by ordinary initial block download, or replay a pinned block archive offline. UTXO snapshot export does not admit a snapshot to the node.

## Export a Core-format UTXO snapshot

The dumptxoutset RPC writes a Core-compatible version 2 snapshot at the canonical tip. It reports the base hash, height, number of coins, transaction count, and UTXO commitment. This is an export of the current UTXO set, not an export of indexes or historical block bodies. The node does not expose loadtxoutset. The getchainstates RPC reports only the canonical chainstate.

## Offline import

`--corpus`, `--manifest`, and `--state` (`bin/bitcoin-rs/src/config.rs`) must be given together; any one alone is a config error. This is `run_offline_import` (`crates/node/src/offline_import.rs:396`): replay a pinned archive of blocks offline, validate it fully, and certify the resulting state.

Preconditions (`validate_offline_import_config_and_manifest`): assume-valid height must be 0, auxiliary indexes (txindex, blockfilterindex, script index) must be off, and no stale persisted index may remain. The manifest must be one of two schemas, `core-framed-archive-manifest-v1` or `bitcoin-rs-corpus-manifest` v1, with the node's network name and magic, contiguous heights from `start_height` to `stop_height`, and the archive's SHA-256 and byte count.

The import then walks the archive record by record: each 80-byte header must hash to the manifest's entry hash, each framed record must sit inside consensus payload bounds, the whole archive must be consumed exactly, and the running SHA-256 must match the manifest. Blocks connect in batches of 128 under full validation. If the node already sits inside the manifest range, the resume check requires the applied tip to match that height's entry hash and the datadir to carry full-validation provenance; otherwise it refuses.

Certification (`verify_and_certify`, `offline_import.rs:969`) runs after the last block: the tip must equal the manifest stop entry, the stop block's body must be present, `verify_recent_blocks` with `CheckLevel::CheckUndoAndCommitments` must pass, and a stable-view scan recomputes txouts, total amount, MuHash, and `hash_serialized_3`. The result is a `CertifiedState` JSON written to `--state`, with `bodies_available` and `disconnect_ready` both true, plus a production checkpoint and a full-validation provenance row in the datadir. The import certifies the chainstate; it never activates a snapshot.

The pinned corpus this flow expects is a release-custody artifact owned by the reference-set campaign (`docs/contracts/reference-set.md`, `REF-*` clauses) and is not present on this machine. This chapter describes the flow from source and from `crates/node/src/offline_import.rs`; the end-to-end run was not exercised here.

## Trusted state snapshot (export and import)

A trusted state snapshot lets you start a node with a full UTXO set and, if the snapshot includes them, full indexes without replaying history. You trust whoever made the snapshot. Initial block download stays the way to check everything yourself.

The tool is `bitcoin-rs-storage-convert`. The node itself has no trusted-state snapshot import code and no snapshot download code. You assemble a new data directory offline, then start the node on it as usual.

### What a snapshot holds

| File | Content |
|---|---|
| `manifest.json` | Network, anchor block, storage versions, exporter validation level, UTXO commitments, index coverage and the SHA-256 of every chunk. |
| `chunks/headers.dat.NNNN` | Block headers from genesis to the anchor. |
| `chunks/utxo.dat.NNNN` | The UTXO set at the anchor in the Core `dumptxoutset` format. |
| `chunks/undo.dat.NNNN` | The undo data for every block, so the node can reorganize below the anchor. |
| `chunks/scripthistory-v1.dat.NNNN` | The script history index, if the snapshot includes indexes. |

Each chunk is at most 1 GiB. When the snapshot includes indexes, the import builds the transaction index from the block bodies. Block bodies are not in the snapshot. You get them separately: copy the `blocks/` directory of another bitcoin-rs node of the same storage version, or download the block files that a checkpoint publisher shares.

### Export

Stop the node cleanly first. A clean stop publishes a checkpoint at the tip. If you want indexes in the snapshot, run the node with `--txindex=true --scriptindex=full` until both indexes reach the tip, then stop it. `getindexinfo` reports only the transaction index. The script indexes are at the tip when the `/api/scripthash/{hash}` and `/api/scripthash/{hash}/utxo` routes answer 200 instead of 503. If an index is behind the tip, the export refuses with `index_not_at_anchor`, and you can start the node again and wait.

```sh
bitcoin-rs-storage-convert snapshot-export \
  --datadir /srv/node --network regtest --out /srv/snapshot
```

`--network` takes `mainnet`, `testnet` (or `testnet3`), `testnet4`, `signet` or `regtest`. Add `--utxo-only` to leave out the indexes. The export refuses a running node, a node that is not at a clean checkpoint, a pruned node, a data directory that does not use RocksDB, a data directory with a `RULE_PROFILE` marker, or an imported chain state that has not passed full revalidation. If you export indexes, the tool also refuses an index that is behind the tip or came from a trusted snapshot. See First start. It prints a JSON report that includes `manifest_sha256`. Publish that value through a channel your users trust, separately from the files.

### Import

```sh
bitcoin-rs-storage-convert snapshot-import --network regtest \
  --manifest /srv/snapshot/manifest.json --chunks /srv/snapshot/chunks \
  --blocks /srv/blocks --to /srv/new-node \
  --trust-manifest-sha256 <value from the trusted channel>
```

- `--to` must not exist. The tool builds the data directory in a hidden folder next to it and renames it into place only when everything passed.
- The tool checks the manifest digest against your `--trust-manifest-sha256` value. This release has no built-in digests, so the flag is required. Do not compute the value from the files you downloaded; that checks nothing.
- The tool then checks every chunk, the header chain, the UTXO commitments, every block body against its header, every undo record against its block, and the transaction count of the blocks against the manifest. When the snapshot includes index coverage, it builds and attaches the transaction index from the restored blocks; a UTXO-only snapshot attaches no indexes. Any failure stops the import and removes the hidden folder. The JSON error line names the failed check.
- If the tool is killed, delete any `.<name>.staging-*` folder next to `--to` and run it again.

### First start

Start the node on the new directory with the same index options that the snapshot covers. It opens the imported checkpoint with no replay and catches up from peers.

The imported state is marked "not script-validated". In the default `assume-valid` mode the node logs a warning about this at each start. That is expected and correct.

If you start with `--validation-mode full`, the node replays and checks every block from genesis with the block bodies you supplied. That turns the chain state into fully validated state, but not the index rows that came from the snapshot. After a full revalidation, run `bitcoin-rs-storage-convert rebuild-index --datadir <dir>` while the node is stopped, then start the node once so that it rebuilds the live script index.

The imported index keeps a mark with the manifest SHA-256. While the mark is there, `snapshot-export` refuses to export the indexes; `--utxo-only` works once the chain state is fully validated. `rebuild-index` removes the mark.

### Limits

- Pruned imports are not supported yet. The import needs every block body from genesis.
- The import writes RocksDB, and the export reads RocksDB only. Use the ordinary converter to move between engines.
- A reorganization that disconnects the snapshot block makes the node build the transaction and script indexes again from genesis.
- A snapshot is bound to one storage version and one index format. A newer tool refuses an older snapshot.
- The import verifies integrity against the manifest you trust. It does not prove that the UTXO set or the indexes are correct.

The clauses are `RCV-17`, `RCV-18`, `RCV-19` and `IDX-13`.

## SwiftSync import

A SwiftSync import checks every block from genesis to a known tip, scripts included, and writes a new data directory at that tip. Unlike a trusted snapshot, the result is fully validated: the node marks it `Full`. The help files only make the check fast. A wrong help file makes a valid chain fail; it cannot make an invalid chain pass.

You need two inputs:

- The block bodies from genesis to the tip, in Core block-file framing: Bitcoin Core `blk*.dat` files written with `-blocksxor=0`, or one block archive in the same framing.
- A SwiftSync release: `manifest.bin` and `chunk-NNNNN.bin` files. For each block, a chunk holds one bit per output (still unspent at the tip or not) and the coins that the block spends.

```sh
bitcoin-rs-storage-convert swiftsync-import --network mainnet \
  --manifest /srv/swiftsync/manifest.bin --chunks /srv/swiftsync \
  --blocks /srv/archive/blocks.dat --to /srv/new-node
```

- `--network` takes `mainnet` or `regtest`.
- `--blocks` can be given more than once.
- `--to` must not exist. The tool builds the data directory in a hidden folder next to it and renames it into place only when everything passed.
- The tool has a built-in digest for the mainnet release at height 150,000. For another release, add `--trust-manifest-sha256` with a value from a channel you trust. On mainnet the tool refuses such a value when the header chain to the tip has less work than the network minimum.
- The tool first checks every chunk against the manifest. If some chunks are missing or changed, it names all of them in one error, for example `chunks [1, 3]`. Download those chunks again and run the tool again.
- If the tool is killed, delete any `.<name>.staging-*` folder next to `--to` and run it again. The tool starts again from the first chunk.

Start the node on the new directory. It opens the imported checkpoint and catches up from peers above the tip.

`bitcoin-rs-storage-convert swiftsync-export --network regtest --blocks <file> --tip <hash> --height <height> --chunk-blocks <count> --out <dir>` writes a release for the chain in the block files and prints the manifest SHA-256.

Limits:

- Only full-mode releases exist. There is no assumevalid mode that skips scripts.
- The tool holds all block files and chunks in memory. The mainnet range at height 150,000 holds about 1.8 GiB of inputs, and total process memory runs higher. Provision memory above that number.
- The tool does not read obfuscated Bitcoin Core block files.

The clauses are `RCV-20` and `RCV-21`.

## Compare a SwiftSync replay with full validation

Build `bitcoin-rs-storage-convert` with `--features ibd-research`. The `swiftsync-ibd` command replays blocks in memory without creating a node data directory. It does not compare the two results for you.

For the mainnet release at height 150,000, run:

```sh
bitcoin-rs-storage-convert swiftsync-ibd --network mainnet \
  --blocks /srv/archive/blocks.dat --height 150000 \
  --tip 0000000000000a3290f20e75860d505ce0e948a1d1d846bec7e39015d242884b --hints /srv/swiftsync
```

For a release without a built-in digest, add `--trust-manifest-sha256` with a value from a channel you trust.

Check `route` in the JSON report. If it is `"hinted"`, the hints passed and the tool skipped full replay. If it is `{"fallback":"genesis_hints"}`, for example, the tool rejected the hints at height 0 and reported the full replay instead. A fallback is not a hinted result.

To compare, run the same command without `--hints` or `--trust-manifest-sha256`. Check that `route` is `"full"` and that `height` and `tip` match the hinted run. Compare `coins`, `total_amount` (satoshis) and `muhash` in the two reports.

If replay fails, the command exits with a nonzero status and writes one JSON line with `error` and `message` to standard output.
