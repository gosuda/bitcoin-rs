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
