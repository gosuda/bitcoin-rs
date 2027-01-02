# Current datadir format policy

`bitcoin-rs` supports one persistent datadir format for authoritative chainstate bytes. It does not migrate, translate, or repair incompatible state in place. A breaking schema change updates `CURRENT_SCHEMA`; each supported offline conversion is documented explicitly (currently `9 -> 1`), alongside same-epoch backend changes (`N -> N`). Older retired epochs require a fresh replay into a separately named datadir.

## CURRENT_SCHEMA scope

`CURRENT_SCHEMA` covers only authoritative chainstate bytes: the durable head, the coin set, body and undo extents and references, and identity metadata. Owner-local state (fee estimator, peer discovery, mempool snapshots, index layouts) carries its own versions and never moves this marker. The current epoch is `1` (`1\n`). On an empty datadir, the node writes and syncs the marker before it opens any authoritative store. The offline converter writes the target marker last. The node never deletes authoritative operator data automatically. A rebuildable derived-index namespace is the sole exception: worker startup can recreate that namespace under `IDX-05`.

| Datadir state | Startup action |
| --- | --- |
| Empty directory | Create and sync `1\n`, then initialize the current schema |
| Marker equals `1\n` | Continue startup (no durable head yet starts cold) |
| Missing marker (implicit epoch `0`), malformed marker, other epoch (including `9\n`), or head referencing missing or corrupt bytes | Refuse open with `incompatible_schema`; never open, convert, reset, or repair in place |

`rebuild-index` and `snapshot-export` require the same exact marker as startup: ASCII `1` followed by one LF. They reject `01` with LF, a missing LF, CRLF, and any other epoch before opening a backend. Neither command creates or repairs the marker.

## Rule profile marker

`RULE_PROFILE` is an owner-local file in the datadir root. `initialize_data_dir` in `crates/chain/src/events.rs` owns it. It is not authoritative chainstate bytes, so it does not move `CURRENT_SCHEMA`. It records the consensus rule profile that validated the stored history. Only regtest accepts the `bip360-p2mr-v0.13.0-pqsig` profile. On each other network, startup refuses the profile before it opens the datadir.

| Datadir state | Startup action |
| --- | --- |
| No `RULE_PROFILE` file in an existing datadir | Treat as the default `bitcoin` profile; refuse with `RuleProfileMismatch` if the configured profile is experimental |
| Empty regtest datadir and `bip360-p2mr-v0.13.0-pqsig` | Write `CURRENT_SCHEMA`, then write `RULE_PROFILE` (`bip360-p2mr-v0.13.0-pqsig\n`) via temp file, fsync, rename, and directory fsync before any store opens |
| Recorded profile equals configured profile | Continue startup |
| Recorded profile differs from configured profile | Refuse open with `RuleProfileMismatch` |
| Other bytes (including retired `bip360-p2mr` and `bip360-p2mr-pqsig`) | Refuse open with `RuleProfileUnrecognized` |

The node never adds, removes, or rewrites `RULE_PROFILE` in an existing datadir. The operator MUST NOT remove, rename, or edit the file. `tools/storage-convert` copies `RULE_PROFILE` byte-for-byte.

## Operator resync procedure

1. Stop the node on the old datadir. Keep the old datadir untouched; incompatible code never opens it.
2. Create a separately named datadir for the current schema epoch.
3. Replay the chain from the network (or use `snapshot-import` / `swiftsync-import` into a new destination) with the new binary.
4. Verify identity before use: pinned stop identity (height, block hash), durable head hash, and recorded body/undo digests.

The durable head (`DurableHead`, format version `5`, 102-byte payload, 111-byte CRC32C frame) is the only commit point. Body frames are appended and synced before one atomic named-family batch commits the head, script attestation, undo rows, body locators, coin replacements in `ColumnFamily::Coins`, and optional coin statistics. Crash residue is ignored: file length and valid frames past the head extent never promote a head.

## Offline conversion

Stop all node processes before conversion. Keep the source offline and give the converter exclusive access to each target. All roots, including optional pool roots, MUST be distinct. No root can contain another. Each target MUST be empty or absent with an existing parent.

```text
bitcoin-rs-storage-convert --from <old-datadir> --to <new-datadir> [--to-engine rocksdb|surrealkv|mdbx] [--pool-from <old-pool-datadir> --pool-to <new-pool-datadir>]
```

| Source epoch | Target epoch | Conversion |
| --- | --- | --- |
| `9` | `1` | Rewrite settled format-v4 (354-byte) `DurableHead` rows to format-v5 (111-byte) frames in live `chainstate` and `chainstate-checkpoints/gen-*` images; rebind checkpoint manifests and `CURRENT`; copy coins, undo, blocks, indexes, and owner-local files. |
| `1` | `1` | Change or copy the storage engine (`rocksdb`, `surrealkv`, `mdbx`) without changing authoritative record bytes. |

Epochs `2` through `8` and the `fjall` and `redb` engines are retired and refused before opening any backend. For `9 -> 1`, the converter requires a zeroed 243-byte legacy status tail in every v4 `DurableHead` and refuses any `node:snapshot-activation` row before publication.

The converter MUST leave the source unchanged. It opens each persistent source engine only on a scratch copy under `<to>/.convert-src/`. It copies rows in ascending key order through `write_durable` in batches targeting 64 MiB (larger rows write alone). For each unchanged family, source and destination row counts and SHA-256 digests (`len(key)_LE4 || key || len(val)_LE4 || val`) MUST match. For `UtxoMeta` during `9 -> 1`, the expected digest covers the compacted v5 head bytes.

The converter copies `blocks/`, `peers.dat`, network-scoped `peers-<magic>.dat` address books, `mempool-snapshot.dat`, `fee-estimator-history.dat`, `RULE_PROFILE`, and any root `full-revalidation` marker (at most 9 bytes). It skips `.lock`, `process-epoch*`, `.CURRENT_SCHEMA.tmp`, retired `assumeutxo/` and `chainstate-journal/` directories, and unknown files.

For each checkpoint generation under `chainstate-checkpoints/`, the converter converts the generation `chainstate/` engine image to the target backend, recomputes `EngineArtifactV1` and the rewritten manifest SHA-256, verifies per-family digests, and rebinds `CURRENT` after authenticating the source generation and manifest digest. After verification, it removes scratch files and publishes `<to>/CURRENT_SCHEMA` as `1\n` last (temp file, fsync, rename, directory fsync).

## Owner-local versions and degrade behavior

Authoritative startup never fails because of an owner-local version (except `RULE_PROFILE`, `RCV-11`). The consensus quarantine record (`consensus-quarantine.json`, format 1, `RCV-16`), fee estimator history, AddrMan v1 peer discovery, and mempool snapshots degrade or quarantine independently of `CURRENT_SCHEMA`. The derived index durability marker (`[0x00, b'V']`, format 11) gates `txindex` under `IDX-05`: worker startup recreates an incompatible index namespace via `.txindex.reset` without touching chainstate, while `rebuild-index` refuses any pending `.txindex.reset` entry before opening backends.

## Current persisted formats

KV chainstate uses the current schema `1` layout with no translation layer: `DurableHead` frame version `5` (111 bytes), `ColumnFamily::Coins` with txid in the 32-byte key only, `BRSZ` block records with 64 KiB zstd chunks, and `UndoData` format version `3`. RocksDB is mandatory and always compiled; SurrealKV and libmdbx are optional (`surrealkv`, `mdbx` features). `fjall` and `redb` are removed from both runtime and offline tooling.

## Approved checkpoint header compatibility

The writer emits version 2 or 3 (`crates/chain/src/checkpoint/headers.rs`); the reader accepts versions 1, 2, and 3 under manifest, digest, ancestry, commitment, and contextual header validation. Unknown versions and corrupt artifacts fail closed.

## Schema history

| Epoch | Change | Status |
| --- | --- | --- |
| `0` | Unmarked non-empty datadirs (implicit epoch `0`, refused) | retired |
| `2` through `8` | Pre-release historical development epochs (`fjall`/`redb`, utxo-v4 checkpoint payloads, uncompressed `BRSB` blocks, undo v1/v2, embedded-txid coin rows) | retired |
| `9` | Key-only coin rows with 354-byte v4 `DurableHead` (243-byte zeroed reserved tail); accepted only as `9 -> 1` source in `tools/storage-convert` | supported conversion source |
| `1` | Reset pre-release schema baseline: compact 111-byte v5 `DurableHead`, AssumeUTXO fences and historical checkpoint root removed, `rocksdb`/`surrealkv`/`mdbx` engine set | current (`N`) |

## Removed settings and changed input syntax

Removed settings get no alias and unknown TOML keys or CLI flags fail startup (`BITCOIN_RS_*` unknown environment variables are skipped; `bitcoin.conf` ignores unmapped keys). Removed with no replacement: `--assumeutxo-manifest` / `assumeutxo_manifest`, `--validation-mode fast`, `--storage-backend fjall|redb` (accepted values: `rocksdb`, `surrealkv`, `mdbx`), `[chainstate_journal]`, `--index-rollback-rebuild-cutover`, and flat `zmqpub*` keys.
